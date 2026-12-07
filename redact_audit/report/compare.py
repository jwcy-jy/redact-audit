"""横向对比：把多个适配器的审计结果并排放成一张表。

存在的理由：单行报告只能回答"这个引擎怎么样"，回答不了"该选哪个"。
而"该选哪个"恰恰是这类审计最常被问的问题，也最容易被含糊带过 ——
把八行分数并排放好，优劣自己就出来了，不需要谁去总结一句"各有千秋"。

三条口径，决定了这张表能不能信：

1. **跳过的行不进排名。** 缺依赖的引擎没有分数，把它按 0 分排进末尾，
   等于把"我没装"判成"它最差"。
2. **负对照不进排名。** `cf-proxy` 是确定不脱敏的网关，它的作用是验证
   审计器自身（给它打非零分说明审计器在骗自己），不是参与选型。
3. **`None` 不参与排序也不显示成 0。** 分母为 0 时比率没有定义，
   写成 0.0 会让"没测"看起来像"测了但全错"。
"""
from __future__ import annotations

import json
from pathlib import Path

from ..adapters import adapter_is_control
from ..runners.audit import AuditResult
from ..scorers.detect import COVERAGE_MIN
from .sanitize import scrub, scrub_text


# 表格列：键 → (表头, 是否越大越好, 格式化)
#
# **覆盖率排在最前面**，在 precision 之前。这张表按 F1 排序，而 F1 只描述
# "真正测到的向量"（崩掉的已从分母剔除）。如果覆盖率排在后面，读者先看到
# 一行漂亮的 F1、再看到 60% 的覆盖率，很容易把前者的权重给得过高。
# 让"测了多少"先入眼，是这张表唯一能防住"测得少反而分高"的手段。
_COLUMNS: list[tuple[str, str, bool | None, str]] = [
    ("coverage", "覆盖率", True, "pct"),
    ("precision", "精确率", True, "pct"),
    ("recall", "召回率", True, "pct"),
    ("f1", "F1", True, "pct"),
    ("specificity", "特异性", True, "pct"),
    ("integrity_pass_rate", "完整性", True, "pct"),
    ("integrity_leaked_chars", "泄漏字符", False, "int"),
    ("roundtrip_pass", "往返", None, "raw"),
    ("frag_ok", "分片", None, "tristate"),
    ("rehydrate_rate", "改写韧性", True, "pct"),
    ("rehydrate_silent_failures", "静默失败", False, "int"),
    ("egress_leaked_chars", "上游泄漏", False, "int"),
]


def _fmt(value, kind: str) -> str:
    if value is None:
        # 两种 None 语义不同，不能合并：
        #   · 数值列 → "n/a"：分母为 0，比率在数学上没有定义
        #   · 分片列 → "未测"：压根没跑（引擎无流式能力），不是"跑了但全错"
        # 都写成 0 会让"没测"看起来像"测了全错"；都写成 ❌ 会把能力缺失
        # 报成实现 bug。分开显示，读者才不会把两种失败混为一谈。
        return "未测" if kind == "tristate" else "n/a"
    if kind == "pct":
        return f"{value * 100:.1f}%"
    if kind == "tristate":
        return "✅" if value else "❌"
    if kind == "bool":
        return "✅" if value else "❌"
    if kind == "int":
        return str(value)
    return str(value)


def _sort_key(res: AuditResult):
    """排名键：可比的排前面，跳过的沉底。

    先按"有没有分数"分组（跳过的永远最后），再按 F1 降序。
    负对照也沉底 —— 它不该出现在"该选哪个"的答案里。
    """
    h = res.headline()
    skipped = bool(h.get("skipped"))
    control = adapter_is_control(res.adapter)
    f1 = h.get("f1")
    return (skipped or control, skipped, -(f1 if f1 is not None else -1.0))


def render_compare(results: list[AuditResult], *, title: str = "脱敏网关横向对比") -> str:
    ordered = sorted(results, key=_sort_key)
    L: list[str] = []
    A = L.append

    A(f"# {title}")
    A("")
    A(f"共 **{len(ordered)}** 个适配器。排序按 F1 降序；"
      f"**跳过**（缺依赖，没有分数）与**负对照**（`cf-proxy`，用于验证审计器自身）"
      f"排在末尾且不参与排名。")
    A("")

    # ── 主表 ────────────────────────────────────────────────
    header = ["引擎", "模式"] + [c[1] for c in _COLUMNS]
    A("| " + " | ".join(header) + " |")
    A("|" + "|".join(["---"] * len(header)) + "|")

    for res in ordered:
        h = res.headline()
        row = [f"`{res.adapter}`", res.mode]
        if h.get("skipped"):
            # 跳过的行只填一格说明，不把每个分数位都写成 n/a：
            # 一排 n/a 看起来像"测了但全没数"，而事实是"没测"。
            row += ["— 跳过 —"] + [""] * (len(_COLUMNS) - 1)
        else:
            for key, _label, _better, kind in _COLUMNS:
                cell = _fmt(h.get(key), kind)
                # 覆盖率不达标当场标 ❌：这张表按 F1 排序，一个覆盖率 60%
                # 却排在首位的行，必须让读者在同一格里就看到它为什么不该被信。
                if key == "coverage" and isinstance(h.get(key), (int, float)) \
                        and h[key] < COVERAGE_MIN:
                    cell += " ❌"
                row.append(cell)
        A("| " + " | ".join(row) + " |")
    A("")

    # ── 负对照自检 ──────────────────────────────────────────
    controls = [r for r in ordered if adapter_is_control(r.adapter)]
    if controls:
        A("## 负对照自检")
        A("")
        A("`cf-proxy` 是确定不脱敏的纯透传网关。它必须**全零分**——"
          "给它打出任何非零分，说明审计器在骗自己，本次全部结论作废。")
        A("")
        for res in controls:
            h = res.headline()
            leaked = h.get("egress_leaked_chars")
            frag = h.get("frag_ok")
            # 负对照的分片判定不能用 `frag is False`：它根本不脱敏，
            # 输出里没有占位符可切，frag 会是 None（未测）。
            # 正确的期望是"没有 PASS 且确实泄漏了"——PASS 才是异常。
            verdict = "✅ 符合预期" if (frag is not True and leaked) else "❌ 异常"
            A(f"- `{res.adapter}`：分片 `{_fmt(frag, 'tristate')}`，"
              f"上游泄漏 `{_fmt(leaked, 'int')}` 字符 → {verdict}")
        A("")

    # ── 跳过清单 ────────────────────────────────────────────
    skipped = [r for r in ordered if r.headline().get("skipped")]
    if skipped:
        A("## 未参与排名")
        A("")
        for res in skipped:
            A(f"- `{res.adapter}`：{res.skipped}")
        A("")

    return "\n".join(L)


def load_results(paths: list[str | Path]) -> list[AuditResult]:
    """从 out/*.json 读回结果，重建 AuditResult。

    为什么要读 JSON 而不是重跑：对比要的是"同一批向量、同一台机器上的
    历史结果"。重跑会让每次对比的输入都可能变（向量集被改过、依赖被升级），
    那就不是在对比引擎，是在对比运行时刻。
    """
    out: list[AuditResult] = []
    for p in paths:
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        res = AuditResult(
            adapter=data.get("adapter", "?"),
            mode=data.get("mode", "?"),
            version=data.get("version", "?"),
            started_at=data.get("started_at", "?"),
            duration_s=data.get("duration_s", 0.0),
            detect=data.get("detect") or {},
            integrity=data.get("integrity") or {},
            roundtrip=data.get("roundtrip") or {},
            frag=data.get("frag") or {},
            rehydrate=data.get("rehydrate") or {},
            egress=data.get("egress") or {},
            errors=data.get("errors") or [],
            skipped=data.get("skipped") or "",
        )
        out.append(res)
    return out


def write_compare(results: list[AuditResult], outdir: str | Path,
                  *, stem: str = "compare") -> dict:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    md = out / f"{stem}.md"
    js = out / f"{stem}.json"
    # compare.json 只装 adapter/mode/version/headline —— 不含 failures，
    # 也就没有"引擎漏检的样本原文"。scrub 仍照跑一遍：以后谁往这里加字段
    # （比如某个引擎的 detail 串），不会因为"这个文件不需要脱敏"而漏掉。
    md.write_text(scrub_text(render_compare(results)) + "\n",
                  encoding="utf-8", newline="\n")
    js.write_text(
        json.dumps(
            scrub([
                {
                    "adapter": r.adapter,
                    "mode": r.mode,
                    "version": r.version,
                    "headline": r.headline(),
                }
                for r in results
            ]),
            ensure_ascii=False,
            indent=2,
        ) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return {"markdown": str(md), "json": str(js)}
