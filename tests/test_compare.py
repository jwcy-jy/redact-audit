"""compare 与 skipped 的口径测试。

这些测试守的不是"函数能跑"，而是**三处最容易骗自己的地方**：

1. 缺依赖的引擎必须显示成「跳过」，不能显示成一排 0 分 ——
   0 分会被读成"它很差"，而事实是"我没装"。
2. `None` 必须显示成 `n/a`，不能显示成 0% 或 100% ——
   分母为 0 时这个比率在数学上没有定义。
3. 负对照（cf-proxy）不能进排名 —— 它的作用是验证审计器自身。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from redact_audit.report.compare import (
    _fmt,
    _sort_key,
    load_results,
    render_compare,
    write_compare,
)
from redact_audit.runners.audit import AuditResult


def _mk(name: str, *, f1=None, skipped: str = "", egress=None, frag=None) -> AuditResult:
    res = AuditResult(adapter=name, mode="offline", version="v", started_at="2026-01-01T00:00:00")
    if f1 is not None:
        res.detect = {"precision": f1, "recall": f1, "f1": f1, "specificity": f1}
    if egress is not None:
        res.egress = egress
    if frag is not None:
        res.frag = {"ok": frag}
    res.skipped = skipped
    return res


# ── _fmt：None 不等于 0 ─────────────────────────────────────
def test_fmt_none_is_na_not_zero():
    assert _fmt(None, "pct") == "n/a"
    assert _fmt(None, "int") == "n/a"
    assert _fmt(None, "bool") == "n/a"


def test_fmt_pct_and_bool():
    assert _fmt(0.835, "pct") == "83.5%"
    assert _fmt(True, "bool") == "✅"
    assert _fmt(False, "bool") == "❌"


# ── headline 带 skipped ─────────────────────────────────────
def test_headline_exposes_skipped():
    assert _mk("a").headline()["skipped"] is None
    assert _mk("b", skipped="缺 torch").headline()["skipped"] == "缺 torch"


# ── 排序：跳过与负对照沉底 ───────────────────────────────────
def test_sort_puts_skipped_last():
    good = _mk("good", f1=0.9)
    skip = _mk("skipme", skipped="缺依赖")
    assert _sort_key(good) < _sort_key(skip)


def test_sort_puts_control_last():
    good = _mk("good", f1=0.9)
    control = _mk("cf-proxy", f1=0.9)   # 即使分数一样，也必须排在后面
    assert _sort_key(good) < _sort_key(control)


def test_sort_by_f1_desc():
    hi = _mk("hi", f1=0.9)
    lo = _mk("lo", f1=0.3)
    assert _sort_key(hi) < _sort_key(lo)


# ── 渲染 ────────────────────────────────────────────────────
def test_render_skipped_row_has_no_fake_zero():
    out = render_compare([_mk("llm-guard", skipped="缺 torch")])
    assert "跳过" in out
    # 关键：跳过行不能出现 ❌ 或 0，那会被读成"跑了但很差"
    assert "— 跳过 —" in out
    assert "缺 torch" in out


def test_render_control_selfcheck_section():
    out = render_compare([
        _mk("cf-proxy", egress={"leaked_chars": 53, "passed": 0, "total": 6},
            frag=False),
    ])
    assert "负对照自检" in out
    assert "符合预期" in out


def test_render_control_flagged_when_no_leak():
    # 负对照零泄漏 = 链路没接对，必须报异常而不是报通过
    out = render_compare([_mk("cf-proxy", egress={"leaked_chars": 0}, frag=False)])
    assert "异常" in out


def test_render_na_for_undefined_rate():
    out = render_compare([_mk("x", f1=None)])
    assert "n/a" in out
    assert "0.0%" not in out


# ── 读写往返 ────────────────────────────────────────────────
def test_load_results_roundtrip(tmp_path: Path):
    res = _mk("cosy", f1=0.835)
    res.integrity = {"pass_rate": 0.846, "leaked_chars_total": 12}
    (tmp_path / "a.json").write_text(
        json.dumps(res.as_dict(), ensure_ascii=False), encoding="utf-8"
    )
    back = load_results([tmp_path / "a.json"])
    assert len(back) == 1
    assert back[0].adapter == "cosy"
    assert back[0].headline()["f1"] == pytest.approx(0.835)
    assert back[0].headline()["integrity_leaked_chars"] == 12


def test_load_results_keeps_skipped(tmp_path: Path):
    res = _mk("llm-guard", skipped="缺 torch")
    p = tmp_path / "b.json"
    p.write_text(json.dumps(res.as_dict(), ensure_ascii=False), encoding="utf-8")
    back = load_results([p])
    assert back[0].skipped == "缺 torch"
    assert back[0].headline()["skipped"] == "缺 torch"


def test_write_compare_creates_both_files(tmp_path: Path):
    out = write_compare([_mk("cosy", f1=0.8)], tmp_path)
    assert Path(out["markdown"]).is_file()
    assert Path(out["json"]).is_file()
    assert Path(out["markdown"]).name == "compare.md"


def test_write_compare_json_is_loadable(tmp_path: Path):
    out = write_compare([_mk("cosy", f1=0.8)], tmp_path)
    data = json.loads(Path(out["json"]).read_text(encoding="utf-8"))
    assert data[0]["adapter"] == "cosy"
    assert "headline" in data[0]
