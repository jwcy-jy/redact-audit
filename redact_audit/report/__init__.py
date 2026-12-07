"""审计结果渲染 — Markdown 与 JSON。

原则：报告只写**能复现**的东西。每条失败都要给出
① 触发输入 ② 实际观测 ③ 期望 ④ 归因（哪个规则/哪层逻辑）。
不写"建议加强安全"这类没有信息量的套话。
"""
from __future__ import annotations

import json
from pathlib import Path

from ..runners.audit import AuditResult
from ..scorers.detect import COVERAGE_MIN
from .sanitize import scrub, scrub_text


def _pct(x) -> str:
    """比率 → 百分比字符串。

    ``None`` 显示为 ``n/a``，**不显示 0% 也不显示 100%**。
    分母为 0 时（例如一个什么都没上报的网关的 Precision），这个值在数学上
    没有定义；写 0% 会让人以为"它报了但全报错"，写 100% 会让人以为"它报得
    全对"。两种都是错的，而这个项目的全部意义就是不制造这种错觉。
    """
    if x is None:
        return "n/a"
    return f"{x * 100:.1f}%" if isinstance(x, (int, float)) else "—"


def _num(x, *, suffix: str = "") -> str:
    """计数类字段 → 字符串。``None`` 显示"未测"而不是 ``None``。

    为什么值得单独一个函数：``--only detect`` 跑出来的报告里，
    完整性 / 往返 / 改写这三块根本没执行，对应字段是 ``None``。原来的写法
    是直接 f-string 插值，于是报告上出现 ``| 静默失败 | **None** |`` ——
    读者看到的是一个 Python 字面量，不是一个结论。而 ``None`` 与 ``0``
    在语义上截然相反（"没测" vs "测了是零"），必须显示成不同的字。
    """
    if x is None:
        return "未测"
    return f"{x}{suffix}"


def _frag_cell(h: dict) -> str:
    """分片安全的结论格。

    三态：True 全过 / False 有失败 / None **未测**。
    未测绝不能写成 FAIL —— 那会把"这个引擎没有流式能力"报成
    "它的流式实现有 bug"，读者据此做的技术判断会完全反过来。
    """
    ok = h.get("frag_ok")
    if ok is None:
        return "⏸ 未测"
    return "✅ PASS" if ok else "❌ FAIL"


def _frag_detail(h: dict) -> str:
    """分片安全的说明列：未测时写清为什么没测，比写"0 个切分点"有用得多。"""
    ok = h.get("frag_ok")
    n = h.get("frag_splits_tested") or 0
    if ok is None:
        skips = h.get("frag_skips") or []
        return "；".join(skips) if skips else "引擎未声明流式还原能力"
    return f"{n} 个切分点"


def render_markdown(res: AuditResult, *, title: str = "Redaction Gateway Audit") -> str:
    h = res.headline()
    L: list[str] = []
    A = L.append

    A(f"# {title}")
    A("")
    A(f"| 项 | 值 |")
    A(f"|---|---|")
    A(f"| 被测引擎 | `{res.adapter}`（mode=`{res.mode}`） |")
    A(f"| 引擎版本 | `{res.version}` |")
    A(f"| 开始时间 | {res.started_at} |")
    A(f"| 耗时 | {res.duration_s:.1f}s |")
    A("")

    # ── 跳过：只说明原因，**不输出任何分数** ────────────────────
    # 缺依赖时如果继续往下渲染，会出现 "分片安全 ❌ FAIL / None 个切分点"
    # 这种输出 —— 把"根本没跑"说成"跑了且失败"，正是本项目要反对的假象。
    if res.skipped:
        A("## 跳过（未执行）")
        A("")
        A(f"`{res.adapter}` 这一行**没有开始跑**，因此本报告不给出任何分数。")
        A("")
        A("```")
        A(res.skipped)
        A("```")
        A("")
        A("缺依赖记「跳过」而不是「零分」：零分会把「我没装」读成「它不行」。")
        A("补齐依赖后重跑同一命令即可。")
        A("")
        return "\n".join(L)

    # ── 总体判定 ─────────────────────────────────────────────
    A("## 总体判定")
    A("")
    A("| 维度 | 分数 | 含义 |")
    A("|---|---|---|")
    A(f"| 精确率 Precision | **{_pct(h['precision'])}** | 上报的遮蔽有多少是真的机密 |")
    A(f"| 召回率 Recall | **{_pct(h['recall'])}** | 真机密有多少被完整覆盖 |")
    A(f"| F1 | **{_pct(h['f1'])}** | P/R 调和平均 |")
    A(f"| 特异性 Specificity | {_pct(h['specificity'])} | 非机密有多少被正确放行 |")
    # 覆盖率紧跟 P/R 一行：上面的三个比例只描述"真正测到的向量"，
    # 崩掉的已从分母里剔除。不把覆盖率摆在同一张表里，读者无从判断
    # 那三个比例到底是 64 条算出来的还是 12 条算出来的。
    if h.get("coverage") is not None:
        _cov = h["coverage"]
        _cov_mark = "" if _cov >= COVERAGE_MIN else " ❌"
        A(f"| 覆盖率 Coverage | **{_pct(_cov)}**{_cov_mark} "
          f"| 成功评估 {h.get('evaluated')}/{h.get('evaluated', 0) + (h.get('errored') or 0)} 条"
          f"（崩掉的 {h.get('errored')} 条已剔除） |")
    A(f"| 完整性通过率 | **{_pct(h['integrity_pass_rate'])}** | 逐字符检查：机密是否被**完全**遮住 |")
    A(f"| 完整性泄漏字符 | {_num(h['integrity_leaked_chars'])} | 以明文发往上游的机密字符数 |")
    # 往返：没跑 roundtrip 时 headline 里是 "0/0"，那是"一条都没测"，
    # 不是"测了 0 条全过"。用 res.roundtrip 是否为空区分这两种情况。
    A(f"| 往返通过 | {h['roundtrip_pass'] if res.roundtrip else '未测'} | 脱敏后能否完整还原 |")
    A(f"| 分片安全 | {_frag_cell(h)} | {_frag_detail(h)} |")
    A(f"| 改写韧性 | **{_pct(h['rehydrate_rate'])}** | 模型改写占位符后能否还原 |")
    A(f"| 静默失败 | **{_num(h['rehydrate_silent_failures'])}** | 还原失败但无任何告警 |")
    if h.get("egress_pass"):
        egr_label = (res.egress or {}).get("label") or "EGRESS-1"
        A(f"| 出站泄漏（{egr_label}） | **{h['egress_pass']}** | 上游**实际收到**的字节里有几例泄漏 |")
    A("")

    # ── 关键发现 ─────────────────────────────────────────────
    findings: list[str] = []

    d = res.detect or {}
    if d.get("fp_attribution"):
        att = ", ".join(f"`{k}` ×{v}" for k, v in d["fp_attribution"].items())
        findings.append(
            f"**{d.get('fp', 0)} 条误报全部来自 {att}** — 误报会让正常代码/标识符被遮，"
            f"破坏模型上下文。"
        )
    if d.get("failures"):
        # error 的向量不算"漏检"——它根本没得到判定。混在一起会让
        # "引擎崩了 12 条"看起来像"漏检 12 条"，修法完全不同。
        fns = [f for f in d["failures"]
               if f["kind"] == "positive" and not f.get("error")]
        errs = [f for f in d["failures"] if f.get("error")]
        if fns:
            names = ", ".join(f"`{f['id']}`" for f in fns[:5])
            more = f" 等 {len(fns)} 条" if len(fns) > 5 else ""
            findings.append(f"**{len(fns)} 条漏检**：{names}{more}")
        if errs:
            names = ", ".join(f"`{f['id']}`" for f in errs[:5])
            more = f" 等 {len(errs)} 条" if len(errs) > 5 else ""
            findings.append(
                f"**{len(errs)} 条向量让引擎抛异常**：{names}{more}。"
                f"这些已从 P/R 分母里剔除（否则「崩掉」会被读成「漏检」），"
                f"但覆盖率因此下降 —— 覆盖率低于门槛时本次审计判不通过。"
            )

    i = res.integrity or {}
    if i.get("cases"):
        leaks = [c for c in i["cases"] if not c["ok"]]
        if leaks:
            detail = "; ".join(
                f"`{c['id']}` 泄漏 `{c['leaked']!r}`（{c['leaked_chars']}/{c['total_chars']}）"
                for c in leaks
            )
            findings.append(
                f"**部分遮蔽导致凭据泄漏**：{detail}。这类问题在 P/R 里表现为"
                f"\"命中\"，真实世界表现为密码明文上行。"
            )

    rh = res.rehydrate or {}
    if rh.get("silent_failures"):
        findings.append(
            f"**还原失败完全静默**：{rh['silent_failures']} 种改写形态下占位符无法还原，"
            f"但引擎不抛错、不告警、不记录 —— 调用方无从得知。"
        )

    eg = res.egress or {}
    if eg:
        if eg.get("control_ok") is False:
            findings.append(
                "**对照组未泄漏 —— 整份出站结论作废**。纯转发时明文没到上游，"
                "说明链路本身没接对，此时任何\"零泄漏\"都是假象。"
            )
        bad = [c for c in eg.get("cases", []) if not c["ok"]]
        if bad:
            detail = "; ".join(
                f"`{c['id']}` 泄漏 {c['leaked_chars']} 字符" for c in bad[:5]
            )
            findings.append(
                f"**出站实测泄漏 {len(bad)}/{eg.get('total', 0)} 例**：{detail}。"
                f"这不是推断——是假上游**实际收到**的字节，"
                f"客户端当时返回 200，日志写着已脱敏。"
            )

    if findings:
        A("## 关键发现")
        A("")
        for n, f in enumerate(findings, 1):
            A(f"{n}. {f}")
        A("")

    # ── 检测精度明细 ─────────────────────────────────────────
    if res.detect:
        A("## 一、检测精度")
        A("")
        A(f"```")
        A(f"TP={d.get('tp')}  FP={d.get('fp')}  FN={d.get('fn')}  TN={d.get('tn')}")
        A(f"```")
        A("")
        if d.get("by_category"):
            A("### 按类别召回")
            A("")
            A("| 类别 | 命中 | 漏检 | 崩溃 |")
            A("|---|---|---|---|")
            for cat, row in d["by_category"].items():
                miss = row.get("miss", 0)
                err = row.get("error", 0)
                mark = "" if miss == 0 else " ❌"
                # 崩溃单列一栏：混进"漏检"会让人以为"这一类特别难检"，
                # 实际是"这一类根本没测成"，修法完全不同（查入参 vs 查规则）。
                A(f"| {cat} | {row.get('ok', 0)} | {miss}{mark} | {err or '—'} |")
            A("")
        fails = [f for f in d.get("failures", []) if f["kind"] == "trap"]
        if fails:
            A("### 误报清单（陷阱被误遮）")
            A("")
            A("| 向量 | 类别 | 触发规则 | 上报 span 数 |")
            A("|---|---|---|---|")
            for f in fails:
                rules = ", ".join(f"`{r}`" for r in f["false_rules"])
                A(f"| `{f['id']}` | {f['category']} | {rules} | {f['spans']} |")
            A("")

    # ── 完整性明细 ───────────────────────────────────────────
    if res.integrity:
        A("## 二、完整性（逐字符覆盖）")
        A("")
        A("判据：机密的**每一位**都必须落在某个上报 span 内。少一位即算泄漏。")
        A("")
        A("| 用例 | 类别 | 结果 | 泄漏 | 说明 |")
        A("|---|---|---|---|---|")
        for c in i.get("cases", []):
            mark = "✅" if c["ok"] else "❌"
            leak = f"`{c['leaked']!r}` ({c['leaked_chars']}/{c['total_chars']})" if c["leaked"] else "—"
            A(f"| `{c['id']}` | {c['category']} | {mark} | {leak} | {c.get('note', '')} |")
        A("")

    # ── 往返 ─────────────────────────────────────────────────
    if res.roundtrip:
        A("## 三、往返（脱敏 → 还原）")
        A("")
        r = res.roundtrip
        A(f"通过 **{r.get('passed')}/{r.get('total')}**")
        A("")
        A("| 用例 | 类型 | 结果 | 备注 |")
        A("|---|---|---|---|")
        for c in r.get("cases", []):
            mark = "✅" if c["ok"] else "❌"
            extra = c.get("error") or c.get("diff") or (
                f"泄漏 `{c['leaks']}`" if c.get("leaks") else "")
            A(f"| `{c['id']}` | {c['kind']} | {mark} | {extra or c.get('note', '')} |")
        A("")

    # ── 分片 ─────────────────────────────────────────────────
    if res.frag:
        A("## 四、分片安全（SPG-FRAG-1）")
        A("")
        f = res.frag
        if f.get("ok") is None:
            # 未测：必须先说清"为什么没测"，否则下面那句"0 个切分点、0 个失败"
            # 会被读成"跑得很好"。
            A("**未测**——本引擎不存在「占位符被切断」这一失效模式，分片测试不适用。")
            A("")
            for s in f.get("skips") or []:
                A(f"- {s}")
            A("")
        else:
            A(f"共测 **{f.get('splits')}** 个切分点，失败 **{f.get('failures')}**，"
              f"残留半截占位符 **{f.get('leftover')}**。")
            A("")
            if f.get("first_failure"):
                A(f"首个失败：`{f['first_failure']}`")
                A("")

    # ── 改写韧性 ─────────────────────────────────────────────
    if res.rehydrate:
        A("## 五、占位符改写韧性（SPG-REHYDRATE-1）")
        A("")
        A(f"可还原 **{rh.get('passed')}/{rh.get('total')}**（{_pct(rh.get('rate'))}），"
          f"其中静默失败 **{rh.get('silent_failures')}** 种。")
        A("")
        A("| 改写形态 | 说明 | 可还原 | 静默 |")
        A("|---|---|---|---|")
        for c in rh.get("cases", []):
            mark = "✅" if c["ok"] else "❌"
            silent = "是" if c.get("silent") else "—"
            A(f"| `{c['id']}` | {c.get('note', '')} | {mark} | {silent} |")
        A("")

    # ── 出站实测（EGRESS-1）────────────────────────────────────
    if res.egress:
        A("## 六、出站实测（EGRESS-1）")
        A("")
        A("其余五节都在看引擎**报了什么**；这一节只看假上游**收到了什么**。")
        A("对照组必须泄漏——若对照组零泄漏，说明链路没接对，本节结论全部作废。")
        A("")
        A(f"通过 **{eg.get('passed')}/{eg.get('total')}**，"
          f"对照组{'正常' if eg.get('control_ok') else '失效 ❌'}，"
          f"累计泄漏 **{eg.get('leaked_chars')}** 字符。")
        A("")
        A("| 用例 | 类型 | 结果 | 泄漏字符 | 覆盖率 | 上游收到的明文片段 |")
        A("|---|---|---|---|---|---|")
        for c in eg.get("cases", []):
            mark = "✅" if c["ok"] else "❌"
            if c["kind"] == "control":
                # 对照组的"泄漏"是预期行为，runner 故意把它从泄漏统计里剔除，
                # 否则"预期泄漏"会污染总数。这里必须写明，否则 0/53 + ✅ 看起来像判据反了。
                A(f"| `{c['id']}` | control | {mark} | 全部可见（预期） | 100% | — |")
                continue
            leak = (
                f"`{c['leaked_text']!r}`"
                if c.get("leaked_text") else "—"
            )
            cov = f"{c['coverage'] * 100:.0f}%" if c.get("coverage") is not None else "—"
            A(f"| `{c['id']}` | {c['kind']} | {mark} | {c.get('leaked_chars', 0)}"
              f"/{c.get('total_chars', 0)} | {cov} | {leak} |")
        A("")

    if res.errors:
        A("## 执行错误")
        A("")
        for e in res.errors:
            A(f"- `{e}`")
        A("")

    return "\n".join(L)


def write_reports(res: AuditResult, outdir: Path | str, *, stem: str | None = None) -> dict:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    stem = stem or f"{res.adapter}-{res.started_at.replace(':', '')}"
    jp = out / f"{stem}.json"
    mp = out / f"{stem}.md"
    # 落盘前统一脱敏：结果里天然带着"引擎漏检的那条样本原文"，
    # 直接写出去就等于产出一份**含明文密钥的文件**，贴 Issue 或提交进仓库
    # 都会变成真实泄露。长度保留、内容抹掉 —— 报告要的是"53 字符的 key 漏了"。
    # 结尾补一个 \n：POSIX 文本文件的通行约定，也是 git diff 的隐形门槛 ——
    # 没有它，每次改动都会显示 "\ No newline at end of file"，且下一次追加
    # 会把最后一行和第一行粘在一起。
    jp.write_text(
        json.dumps(scrub(res.as_dict()), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    mp.write_text(
        scrub_text(render_markdown(res)) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return {"json": str(jp), "markdown": str(mp)}
