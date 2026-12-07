"""基线 diff：逐向量比对的判据。

这里的测试用**手工构造的**结果 JSON，不跑引擎。理由：要验证的是
"LEAK / MASKED / MISSING / ERROR 四种状态怎么判定"，不是"cosy 检不检出
某条向量"。跑真引擎会让测试依赖向量集内容，改一条向量就得改测试。

真引擎的那条链路（`--diff` 端到端）单独用真实基线目录跑一次，
放在 `test_diff_cli_roundtrip` 里 —— 它验证的是"两份真实结果能比出东西"，
而不是具体数字。
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from redact_audit.report.diff import diff_dirs, render_diff, write_diff

REPO = Path(__file__).resolve().parent.parent


def _result(adapter: str, *, failures: list[dict],
            version: str = "1.0", started: str = "2026-12-01T10:00:00",
            mode: str = "offline") -> dict:
    """造一份最小可用的审计结果 JSON。"""
    return {
        "adapter": adapter,
        "mode": mode,
        "version": version,
        "started_at": started,
        "duration_s": 1.0,
        "detect": {"failures": failures},
        "integrity": {}, "roundtrip": {}, "frag": {},
        "rehydrate": {}, "egress": {}, "errors": [], "skipped": "",
    }


def _leak(vid: str, kind: str = "positive", cat: str = "cloud",
          detail: str = "covered by kinds=none") -> dict:
    return {"id": vid, "kind": kind, "category": cat, "detail": detail,
            "missed": ["<redacted:known:40 chars>"], "spans": 0,
            "false_rules": [], "error": None}


def _error(vid: str, msg: str = "ValueError: bad input") -> dict:
    return {"id": vid, "kind": "positive", "category": "cloud",
            "detail": "", "missed": [], "spans": 0,
            "false_rules": [], "error": msg}


def _write(d: Path, name: str, data: dict) -> None:
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.json").write_text(
        json.dumps(data, ensure_ascii=False), encoding="utf-8")


# ── 四种状态的判定 ──────────────────────────────────────────────

def test_regression_masked_to_leak(tmp_path: Path) -> None:
    """以前能遮、现在漏了 —— 最严重的一类，必须被单独数出来。"""
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[]))
    _write(a, "eng", _result("eng", failures=[_leak("tp-x")]))

    d = diff_dirs(b, a, known_ids={"tp-x"})
    assert d.total_regressions == 1
    assert d.total_fixes == 0
    assert d.has_regressions
    assert d.adapters[0].regressions[0].vector_id == "tp-x"


def test_fix_leak_to_masked(tmp_path: Path) -> None:
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[_leak("tp-x")]))
    _write(a, "eng", _result("eng", failures=[]))

    d = diff_dirs(b, a, known_ids={"tp-x"})
    assert d.total_fixes == 1
    assert d.total_regressions == 0
    assert not d.has_regressions


def test_regression_and_fix_are_counted_separately(tmp_path: Path) -> None:
    """净额会骗人：修好 1 条 + 弄坏 1 条，F1 可能不变，但回归必须报出来。"""
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[_leak("tp-old")]))
    _write(a, "eng", _result("eng", failures=[_leak("tp-new")]))

    d = diff_dirs(b, a, known_ids={"tp-old", "tp-new"})
    assert d.total_regressions == 1
    assert d.total_fixes == 1
    assert d.has_regressions, "有回归就不能因为净额为零而判通过"


def test_error_state_is_distinct_from_leak(tmp_path: Path) -> None:
    """崩溃 ≠ 漏检：修法完全不同（查入参 vs 查规则）。"""
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[]))
    _write(a, "eng", _result("eng", failures=[_error("tp-x")]))

    d = diff_dirs(b, a, known_ids={"tp-x"})
    assert len(d.adapters[0].new_errors) == 1
    # 崩溃不算回归：它不是"漏了"，是"没判定"
    assert d.total_regressions == 0


def test_vanished_vector_is_not_a_fix(tmp_path: Path) -> None:
    """一条失败向量从 after 里消失，不能记成"修好了"。

    它可能是引擎真的通过了，也可能是向量被删了/改了 id。结果 JSON 里
    两者长得一样（都不在 failures 里），分不出来就不能往好里报。
    """
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[_leak("tp-gone")]))
    _write(a, "eng", _result("eng", failures=[]))

    # known_ids 里没有 tp-gone → after 侧判 MISSING
    d = diff_dirs(b, a, known_ids={"tp-other"})
    assert len(d.adapters[0].vanished) == 1
    assert d.total_fixes == 0, "向量消失不能算修复"


def test_trap_semantics_are_inverted(tmp_path: Path) -> None:
    """陷阱向量的 LEAK/MASKED 含义与正例相反。

    陷阱被遮 = 误报（坏事）；陷阱放行 = 正确。如果套用正例的判断，
    "误报修好了"会被报成"回归"。
    """
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[_leak("tr-x", kind="trap")]))
    _write(a, "eng", _result("eng", failures=[]))

    d = diff_dirs(b, a, known_ids={"tr-x"})
    ad = d.adapters[0]
    assert len(ad.fp_fixed) == 1, "陷阱被放行应当是误报修好"
    assert not ad.regressions, "不能把误报修好算成回归"


def test_new_false_positive_is_reported(tmp_path: Path) -> None:
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[]))
    _write(a, "eng", _result("eng", failures=[_leak("tr-x", kind="trap")]))

    d = diff_dirs(b, a, known_ids={"tr-x"})
    assert len(d.adapters[0].fp_introduced) == 1
    assert not d.adapters[0].regressions


# ── 数据来源的局限必须显式化 ────────────────────────────────────

def test_missing_known_ids_degrades_with_warning(tmp_path: Path) -> None:
    """不给全集时只能比共同失败项，必须挂 warning 而不是装作完整。"""
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[_leak("tp-x")]))
    _write(a, "eng", _result("eng", failures=[]))

    d = diff_dirs(b, a)  # 不给 known_ids
    assert d.warnings
    assert any("只能比对共同失败项" in w for w in d.warnings)
    # 降级后判不出 after 侧是"通过"还是"没跑"，所以不能报修复
    assert d.total_fixes == 0
    assert len(d.adapters[0].unresolved) == 1
    assert d.adapters[0].deltas[0].after == "UNKNOWN"


def test_only_one_side_has_engine(tmp_path: Path) -> None:
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[]))
    _write(a, "other", _result("other", failures=[]))

    d = diff_dirs(b, a, known_ids=set())
    assert any("只在 after 里出现" in w for w in d.warnings)
    assert any("只在 before 里出现" in w for w in d.warnings)
    assert d.adapters == []


def test_picks_latest_result_per_adapter(tmp_path: Path) -> None:
    """同目录多份同名引擎结果时取最新（与 --compare 口径一致）。"""
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng-old", _result("eng", failures=[_leak("tp-x")],
                                 started="2026-12-01T10:00:00"))
    _write(b, "eng-new", _result("eng", failures=[],
                                 started="2026-12-02T10:00:00"))
    _write(a, "eng", _result("eng", failures=[],
                             started="2026-12-03T10:00:00"))

    d = diff_dirs(b, a, known_ids={"tp-x"})
    # 取的是 eng-new（无失败）→ 没有修复可报
    assert d.total_fixes == 0
    assert not d.has_regressions


def test_only_filter_limits_adapters(tmp_path: Path) -> None:
    b, a = tmp_path / "b", tmp_path / "a"
    for name in ("eng1", "eng2"):
        _write(b, name, _result(name, failures=[_leak("tp-x")]))
        _write(a, name, _result(name, failures=[]))

    d = diff_dirs(b, a, known_ids={"tp-x"}, only=["eng1"])
    assert [x.adapter for x in d.adapters] == ["eng1"]


# ── 渲染与落盘 ──────────────────────────────────────────────────

def test_render_puts_regressions_first(tmp_path: Path) -> None:
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[_leak("tp-fixed")]))
    _write(a, "eng", _result("eng", failures=[_leak("tp-broke")]))

    d = diff_dirs(b, a, known_ids={"tp-fixed", "tp-broke"})
    md = render_diff(d)
    assert md.index("回归") < md.index("修复")
    assert "tp-broke" in md


def test_written_diff_has_no_plaintext_and_lf(tmp_path: Path) -> None:
    b, a = tmp_path / "b", tmp_path / "a"
    _write(b, "eng", _result("eng", failures=[_leak("tp-x")]))
    _write(a, "eng", _result("eng", failures=[]))

    d = diff_dirs(b, a, known_ids={"tp-x"})
    out = write_diff(d, tmp_path / "out")
    for key in ("markdown", "json"):
        raw = Path(out[key]).read_bytes()
        assert raw.endswith(b"\n")
        assert b"\r\n" not in raw


def test_empty_dirs_produce_warnings_not_crash(tmp_path: Path) -> None:
    d = diff_dirs(tmp_path / "nope1", tmp_path / "nope2", known_ids=set())
    assert d.adapters == []
    assert len(d.warnings) == 2
    assert render_diff(d)  # 不抛


# ── 端到端：真实基线目录 ────────────────────────────────────────

def test_diff_cli_roundtrip(tmp_path: Path) -> None:
    """`--diff` 端到端跑一遍真实基线。

    只断言"能跑通、两份产物都落盘、退出码是 0/1 之一"。
    **不断言具体条数**：那会把测试绑死在当前向量集与当前引擎行为上，
    改一条向量就红，而它想守的是"这条路能走通、且没有回归就退出 0"。
    """
    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run(
        [sys.executable, "-m", "redact_audit",
         "--diff", "redact_audit/data/baseline/0.1.1",
         "redact_audit/data/baseline",
         "--out", str(tmp_path)],
        cwd=str(REPO), env=env, capture_output=True, timeout=300,
    )
    assert p.returncode in (0, 1), p.stderr.decode("utf-8", "replace")
    assert (tmp_path / "diff.md").exists()
    assert (tmp_path / "diff.json").exists()
    data = json.loads((tmp_path / "diff.json").read_text(encoding="utf-8"))
    assert "totals" in data and "regressions" in data["totals"]


def test_diff_cli_rejects_uncomparable_dirs(tmp_path: Path) -> None:
    """两个空目录 → 2（用法/数据错误），不是 0。"""
    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run(
        [sys.executable, "-m", "redact_audit",
         "--diff", str(tmp_path / "x"), str(tmp_path / "y"),
         "--out", str(tmp_path / "out")],
        cwd=str(REPO), env=env, capture_output=True, timeout=120,
    )
    assert p.returncode == 2
