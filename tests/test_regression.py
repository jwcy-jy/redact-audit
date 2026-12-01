"""回归测试 — 锁住已实测的行为，防止后续改动悄悄破坏。

这些不是"跑一遍看看"的测试，每条都对应一个真实踩过的坑或已确认的引擎行为。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redact_audit.adapters import CosyAdapter  # noqa: E402
from redact_audit.runners import frag, rehydrate, roundtrip, roundtrip_cases  # noqa: E402
from redact_audit.scorers import detect as detect_scorer  # noqa: E402
from redact_audit.scorers import integrity, integrity_cases  # noqa: E402


@pytest.fixture(scope="module")
def cosy():
    a = CosyAdapter()
    a.prepare()
    yield a
    a.teardown()


# ── 往返 ────────────────────────────────────────────────────────
def test_roundtrip_all_cases(cosy):
    outs = roundtrip.run(cosy, roundtrip_cases.default_cases())
    bad = [o for o in outs if not o.ok]
    assert not bad, [(o.id, o.leaks, o.diff, o.error) for o in bad]


def test_json_model_field_untouched(cosy):
    """model 是控制字段，脱敏不能改它——改了上游会 400。"""
    payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
    red = cosy.redact_json(payload, protocol="openai_chat")
    assert red["model"] == "gpt-4o"


# ── 分片 ────────────────────────────────────────────────────────
def test_frag_all_two_way_splits(cosy):
    out = frag.run_split_matrix(
        cosy, roundtrip_cases._SSE_RAW,
        must_vanish=[roundtrip_cases.SK], note="test",
    )
    assert out.ok, f"splits={out.splits} failures={out.failures} first={out.first_failure}"


def test_frag_per_char(cosy):
    out = frag.run_per_char(cosy, roundtrip_cases._SSE_RAW,
                            must_vanish=[roundtrip_cases.SK], note="test")
    assert out.ok, out.first_failure


# ── 完整性：已确认的泄漏必须保持"被检出"，不能因改动而静默消失 ──
@pytest.mark.parametrize("case_id,min_leak", [
    ("db-at-in-pw", 8),
    ("db-colon-in-pw", 4),
])
def test_known_partial_leaks_are_still_detected(cosy, case_id, min_leak):
    """这两条是已知的真实泄漏。若某天修复了，此测试会失败并提醒更新报告。"""
    cases = {c.id: c for c in integrity_cases.default_cases()}
    out = integrity.check_one(cosy, cases[case_id])
    assert not out.ok, f"{case_id} unexpectedly passed — 引擎可能已修复，更新报告"
    assert out.leaked_chars >= min_leak


def test_clean_connection_string_no_leak(cosy):
    """基线：不含特殊字符的连接串必须完全遮住。"""
    cases = {c.id: c for c in integrity_cases.default_cases()}
    out = integrity.check_one(cosy, cases["db-plain-pw"])
    assert out.ok, f"leaked={out.leaked!r}"


# ── 改写韧性：已知只有 4/20 可还原 ───────────────────────────────
def test_rehydrate_known_rate(cosy):
    sc = rehydrate.run(cosy, f"my key is {roundtrip_cases.SK} ok",
                       secret=roundtrip_cases.SK)
    d = sc.as_dict()
    # 4 种包裹形态可还原；结构破坏全部失败
    assert d["passed"] == 4, d
    assert d["silent_failures"] == 16, d


def test_rehydrate_failures_are_silent(cosy):
    """还原失败必须**没有**异常——这正是危险之处，记录下来。"""
    sc = rehydrate.run(cosy, f"my key is {roundtrip_cases.SK} ok",
                       secret=roundtrip_cases.SK)
    failing = [o for o in sc.outcomes if not o.ok]
    assert failing
    assert all(o.error and "Error" not in o.error for o in failing), \
        "失败应无异常；若出现异常，说明引擎行为变了"


# ── 检测精度 ────────────────────────────────────────────────────
def test_recall_is_total(cosy):
    """修正向量后，所有真阳性都必须被完整覆盖。"""
    from redact_audit.runners import vectors
    pos = vectors.load_positives()
    outs = detect_scorer.score_positives(cosy, pos)
    missed = [o.id for o in outs if not o.ok]
    assert not missed, missed


def test_all_false_positives_are_entropy(cosy):
    """误报必须全部归因到 entropy 规则；若出现别的规则说明是新增缺陷。"""
    from redact_audit.runners import vectors
    traps = vectors.load_traps()
    outs = detect_scorer.score_traps(cosy, traps)
    rules = set()
    for o in outs:
        if not o.ok:
            rules.update(o.false_rules)
    assert rules <= {"entropy"}, rules
