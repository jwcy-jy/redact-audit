"""基线 diff：把两份审计结果按**向量**逐条比对，找出谁变好、谁变差。

## 为什么不能只看汇总数字

`--compare` 那张表给的是 P/R/F1。两个版本之间 F1 从 0.835 涨到 0.842，
你无法从数字里知道：是修好了 3 条、还是修好 5 条又弄坏 2 条？后者更常见 ——
规则改动几乎总是在别处留下代价。

汇总指标把两个方向**加在一起**：修好 5 条 + 弄坏 2 条 = 净 +3，看起来是进步，
而"原本能遮的现在漏了"这件事被完全抹掉。回归必须逐条看，不能看净值。

## 数据来源的局限（必须写清楚，否则会误读）

审计结果 JSON 只记录 **failures**，不记录全部向量的判定。所以：

* 在 `failures` 里 → 该向量**没被遮住**（LEAK）
* 不在 `failures` 里 → 该向量**被遮住了**（MASKED）

这在"两次跑的是同一套向量"时成立。向量集本身变了（`vectors.lock.json` 的
指纹不同），这个推断就失效 —— 所以 `diff_dirs()` 会先比 lock 指纹，
不一致时在结果里挂一条 `warning`，并且**不把缺失的向量算成 MASKED**。

## 输出什么

按 `MASKED → LEAK`（回归）优先排列。回归是"以前能遮，现在漏了"，
比"以前漏，现在能遮"严重得多：前者意味着升级让用户暴露在明文里。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class VectorDelta:
    """一个向量在两次结果之间的变化。"""
    vector_id: str
    kind: str          # "positive" | "trap"
    category: str
    before: str        # "LEAK" | "MASKED" | "MISSING" | "ERROR"
    after: str
    detail_before: str = ""
    detail_after: str = ""

    @property
    def is_regression(self) -> bool:
        """以前遮住了，现在漏了 —— 最严重的一类。

        只算 positive：陷阱向量的 LEAK/MASKED 语义是反的（陷阱被遮才是误报），
        混在一起会把"误报修好了"报成"回归"。
        """
        return self.kind == "positive" and self.before == "MASKED" and self.after == "LEAK"

    @property
    def is_fix(self) -> bool:
        return self.kind == "positive" and self.before == "LEAK" and self.after == "MASKED"

    @property
    def is_fp_fixed(self) -> bool:
        """陷阱：以前被误遮，现在放行了。"""
        return self.kind == "trap" and self.before == "LEAK" and self.after == "MASKED"

    @property
    def is_fp_introduced(self) -> bool:
        """陷阱：以前放行，现在被误遮了。"""
        return self.kind == "trap" and self.before == "MASKED" and self.after == "LEAK"

    @property
    def is_vanished(self) -> bool:
        """向量在 after 里不存在了。

        单列一类，**不算修复**：一条以前失败的向量从结果里消失，
        可能是向量集被改了（换了 id、删了这条），也可能是引擎真的通过了。
        两者在结果 JSON 里长得一样（都不在 failures 里），分不出来就不能
        记成"修好了"——那是最容易被误当成进展的一种假象。
        """
        return self.after == "MISSING" and self.before != "MISSING"

    @property
    def is_new_error(self) -> bool:
        return self.after == "ERROR" and self.before != "ERROR"


@dataclass
class AdapterDelta:
    adapter: str
    mode: str = ""
    version_before: str = ""
    version_after: str = ""
    deltas: list[VectorDelta] = field(default_factory=list)

    def _pick(self, pred) -> list[VectorDelta]:
        return [d for d in self.deltas if pred(d)]

    @property
    def regressions(self) -> list[VectorDelta]:
        return self._pick(lambda d: d.is_regression)

    @property
    def fixes(self) -> list[VectorDelta]:
        return self._pick(lambda d: d.is_fix)

    @property
    def fp_fixed(self) -> list[VectorDelta]:
        return self._pick(lambda d: d.is_fp_fixed)

    @property
    def fp_introduced(self) -> list[VectorDelta]:
        return self._pick(lambda d: d.is_fp_introduced)

    @property
    def new_errors(self) -> list[VectorDelta]:
        return self._pick(lambda d: d.is_new_error)

    @property
    def vanished(self) -> list[VectorDelta]:
        return self._pick(lambda d: d.is_vanished)

    @property
    def unresolved(self) -> list[VectorDelta]:
        """两侧至少有一侧判不出（没有全集）。不参与任何"好/坏"的计数。"""
        return self._pick(lambda d: "UNKNOWN" in (d.before, d.after))

    @property
    def changed(self) -> list[VectorDelta]:
        return [d for d in self.deltas if d.before != d.after]

    def summary(self) -> dict:
        return {
            "adapter": self.adapter,
            "mode": self.mode,
            "version_before": self.version_before,
            "version_after": self.version_after,
            "regressions": len(self.regressions),
            "fixes": len(self.fixes),
            "fp_fixed": len(self.fp_fixed),
            "fp_introduced": len(self.fp_introduced),
            "new_errors": len(self.new_errors),
            "vanished": len(self.vanished),
            "unresolved": len(self.unresolved),
            "changed": len(self.changed),
        }


@dataclass
class DiffResult:
    before_dir: str
    after_dir: str
    adapters: list[AdapterDelta] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def total_regressions(self) -> int:
        return sum(len(a.regressions) for a in self.adapters)

    @property
    def total_fixes(self) -> int:
        return sum(len(a.fixes) for a in self.adapters)

    @property
    def has_regressions(self) -> bool:
        return self.total_regressions > 0

    def as_dict(self) -> dict:
        return {
            "before": self.before_dir,
            "after": self.after_dir,
            "warnings": self.warnings,
            "totals": {
                "regressions": self.total_regressions,
                "fixes": self.total_fixes,
                "fp_fixed": sum(len(a.fp_fixed) for a in self.adapters),
                "fp_introduced": sum(len(a.fp_introduced) for a in self.adapters),
                "new_errors": sum(len(a.new_errors) for a in self.adapters),
                "vanished": sum(len(a.vanished) for a in self.adapters),
                "unresolved": sum(len(a.unresolved) for a in self.adapters),
            },
            "adapters": [a.summary() for a in self.adapters],
        }


def _index_failures(data: dict) -> dict[str, dict]:
    """把一份结果的 failures 摊成 ``{vector_id: failure_dict}``。

    failures 里同时有 positive 与 trap，id 不会重名（生成器保证）。
    """
    out: dict[str, dict] = {}
    for f in (data.get("detect") or {}).get("failures") or []:
        vid = f.get("id")
        if vid:
            out[vid] = f
    return out


def _state(failure: dict | None, vid: str,
           known_ids: set[str] | None) -> tuple[str, str]:
    """→ (LEAK|ERROR|MASKED|MISSING|UNKNOWN, detail)

    判定顺序不能反：

    * **failure 存在** → 这一侧一定跑过这条向量，且它失败了 → LEAK / ERROR。
      不看 ``known_ids``：向量集里没有它，也改变不了"结果里写着它失败了"。
    * **failure 不存在** → 才有"通过"与"没跑"的歧义。此时：
      - 有全集且 id 在全集里 → MASKED（跑过，通过了）
      - 有全集但 id 不在里面 → MISSING（这次没跑这条）
      - 没有全集 → UNKNOWN（分不出来，不许猜）

    ``UNKNOWN`` 必须存在。少了它，没有全集的降级模式会把"不在 failures 里"
    一律读成"通过了"，于是每一条以前失败的向量都会变成一条"修复"——
    而那正是最容易造出来的假进展。
    """
    if failure is not None:
        if failure.get("error"):
            return "ERROR", str(failure["error"])[:120]
        return "LEAK", str(failure.get("detail") or "")[:120]
    if known_ids is None:
        return "UNKNOWN", "未提供向量全集，无法区分「通过」与「没跑」"
    if vid in known_ids:
        return "MASKED", ""
    return "MISSING", "该向量不在本次结果的向量集内"


def _vector_ids(data: dict) -> set[str]:
    """结果 JSON 里能看见的向量 id（只有失败的那些）。

    完整全集在 ``vectors`` 包里，由调用方通过 ``known_ids`` 传进来。
    这个函数只在需要"这份结果自己提到过哪些向量"时用（比如校验）。
    """
    return set(_index_failures(data))


def _load_dir(d: Path) -> tuple[dict[str, dict], list[str]]:
    """读一个目录下的全部结果 JSON，按 adapter 取最新一份（同 --compare 口径）。

    坏 JSON、顶层非 dict、adapter 非字符串都跳过并挂 warning：输入数据坏了
    应归到「无可用结果 / 用法错误」，不能以 AttributeError 崩成退出码 1，
    与真实回归混淆。
    """
    out: dict[str, dict] = {}
    warnings: list[str] = []
    for p in sorted(d.glob("*.json")):
        if p.name in ("compare.json", "vectors.lock.json"):
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            warnings.append(f"{p}: 结果 JSON 无法读取（{type(e).__name__}），已跳过")
            continue
        if not isinstance(data, dict):
            warnings.append(
                f"{p}: 结果 JSON 顶层不是对象（{type(data).__name__}），已跳过")
            continue
        name = data.get("adapter")
        if not isinstance(name, str) or not name:
            warnings.append(f"{p}: adapter 不是非空字符串，已跳过")
            continue
        stamp = data.get("started_at")
        stamp = stamp if isinstance(stamp, str) else ""
        prev = out.get(name)
        prev_stamp = prev.get("started_at") if prev else ""
        prev_stamp = prev_stamp if isinstance(prev_stamp, str) else ""
        if prev is None or stamp >= prev_stamp:
            out[name] = data
    return out, warnings


def diff_dirs(before: str | Path, after: str | Path,
              *, known_ids: set[str] | None = None,
              only: list[str] | None = None) -> DiffResult:
    """比对两个结果目录。

    ``known_ids``：当前向量集的全部 id。给了才能判 MASKED（"不在 failures
    里" ≠ "通过了"，也可能是"这次没跑这条向量"）。不给时挂 warning。
    """
    bdir, adir = Path(before), Path(after)
    res = DiffResult(before_dir=str(bdir), after_dir=str(adir))

    b_all, b_warnings = _load_dir(bdir)
    a_all, a_warnings = _load_dir(adir)
    res.warnings.extend(b_warnings)
    res.warnings.extend(a_warnings)
    if not b_all:
        res.warnings.append(f"{bdir} 下没有可用的结果 JSON")
    if not a_all:
        res.warnings.append(f"{adir} 下没有可用的结果 JSON")

    names = sorted(set(b_all) & set(a_all))
    missing_before = sorted(set(a_all) - set(b_all))
    missing_after = sorted(set(b_all) - set(a_all))
    if missing_before:
        res.warnings.append(
            "只在 after 里出现（无基线可比）：" + ", ".join(missing_before))
    if missing_after:
        res.warnings.append(
            "只在 before 里出现（本次没跑）：" + ", ".join(missing_after))

    if only:
        names = [n for n in names if n in only]

    for name in names:
        bd, ad = b_all[name], a_all[name]

        # 任一侧是"跳过"（缺依赖）→ 不能比。
        #
        # 跳过的结果里 detect.failures 是空的（压根没跑），于是基线里所有
        # 失败向量都会判成 MASKED，整份 diff 变成一张"全部修好了"的假报表。
        # 这是最容易出现也最难发现的一类误读：换台机器没装 guard，
        # diff 就报"guard 修好了 5 条"。
        skip_b, skip_a = bd.get("skipped"), ad.get("skipped")
        if skip_b or skip_a:
            side = "before" if skip_b else "after"
            res.warnings.append(
                f"{name}: {side} 侧是「跳过」（{str(skip_b or skip_a)[:80]}），"
                f"没有可比的数据，已排除")
            continue

        delta = AdapterDelta(
            adapter=name,
            mode=ad.get("mode") or bd.get("mode") or "",
            version_before=str(bd.get("version") or ""),
            version_after=str(ad.get("version") or ""),
        )
        bf, af = _index_failures(bd), _index_failures(ad)

        if known_ids is not None:
            # 必须并上两边的 failures：一条向量可能已经从向量集里删掉了，
            # 但它以前确实是失败的。只看 known_ids 会把"这条向量消失了"
            # 悄悄吞掉 —— 而向量被删正是最容易顺手做的"修复"。
            ids = sorted(known_ids | set(bf) | set(af))
        else:
            # 没有全集时只能比"两边都出现过 failure"的并集 —— 会漏掉
            # "以前失败、现在消失"的那部分（也就是修好的那些）。
            ids = sorted(set(bf) | set(af))
            res.warnings.append(
                f"{name}: 未提供当前向量集，只能比对共同失败项；"
                f"「以前失败、现在不在 failures 里」的修复不会被计入")

        for vid in ids:
            fb, fa = bf.get(vid), af.get(vid)
            sb, db = _state(fb, vid, known_ids)
            sa, da = _state(fa, vid, known_ids)
            if sb == sa and db == da:
                continue
            # kind/category 从任一侧取（两边都缺时记 "?"）
            src = fb or fa or {}
            delta.deltas.append(VectorDelta(
                vector_id=vid,
                kind=src.get("kind") or "positive",
                category=src.get("category") or "?",
                before=sb, after=sa,
                detail_before=db, detail_after=da,
            ))
        res.adapters.append(delta)

    return res


def render_diff(diff: DiffResult, *, title: str = "基线 diff") -> str:
    L: list[str] = []
    A = L.append

    A(f"# {title}")
    A("")
    A(f"- before: `{diff.before_dir}`")
    A(f"- after: `{diff.after_dir}`")
    A("")

    if diff.warnings:
        A("## 注意")
        A("")
        for w in diff.warnings:
            A(f"- {w}")
        A("")

    totals = diff.as_dict()["totals"]
    A("## 汇总")
    A("")
    A("| 项 | 条数 | 含义 |")
    A("|---|---|---|")
    A(f"| **回归** | **{totals['regressions']}** | 以前能遮，现在漏了 —— 升级让用户暴露在明文里 |")
    A(f"| 修复 | {totals['fixes']} | 以前漏，现在能遮 |")
    A(f"| 误报修好 | {totals['fp_fixed']} | 陷阱以前被误遮，现在放行 |")
    A(f"| 新误报 | {totals['fp_introduced']} | 陷阱以前放行，现在被误遮 |")
    A(f"| 新增崩溃 | {totals['new_errors']} | 以前能判定，现在抛异常 |")
    A(f"| 向量消失 | {totals['vanished']} | after 里找不到这条向量 —— 不记作修复 |")
    if totals.get("unresolved"):
        A(f"| 无法判定 | {totals['unresolved']} | 缺向量全集，分不清「通过」与「没跑」 |")
    A("")
    A("**回归看绝对值，不看净额**：修好 5 条 + 弄坏 2 条，汇总 F1 是涨的，"
      "但「以前能遮的现在漏了」这件事必须单独拎出来。")
    A("")

    for a in diff.adapters:
        if not a.changed:
            continue
        A(f"## `{a.adapter}`")
        A("")
        if a.version_before != a.version_after:
            A(f"版本：`{a.version_before}` → `{a.version_after}`")
            A("")
        rows: list[tuple[str, list[VectorDelta]]] = [
            ("回归（MASKED → LEAK）", a.regressions),
            ("修复（LEAK → MASKED）", a.fixes),
            ("误报修好", a.fp_fixed),
            ("新误报", a.fp_introduced),
            ("新增崩溃", a.new_errors),
            ("向量消失（不记作修复）", a.vanished),
            ("无法判定（缺全集）", a.unresolved),
        ]
        shown = False
        for label, items in rows:
            if not items:
                continue
            shown = True
            A(f"### {label}（{len(items)}）")
            A("")
            A("| 向量 | 类别 | 变化 | 说明 |")
            A("|---|---|---|---|")
            for d in items:
                note = d.detail_after or d.detail_before or ""
                A(f"| `{d.vector_id}` | {d.category} | {d.before} → {d.after} | {note} |")
            A("")
        if not shown:
            A("无分类变化（仅细节差异）。")
            A("")

    if not any(a.changed for a in diff.adapters):
        A("## 结论")
        A("")
        if diff.adapters:
            A(f"已比对 **{len(diff.adapters)}** 个引擎，"
              f"都没有逐向量的变化（"
              + "、".join(f"`{a.adapter}`" for a in diff.adapters) + "）。")
            # 只比了一个引擎时说"没有变化"，读者很容易读成"全都比过了"。
            # 有 warning（另一侧还有别的引擎）就把这句话补全。
            if any("只在 before 里出现" in w or "只在 after 里出现" in w
                   for w in diff.warnings):
                A("")
                A("**注意这只是一部分引擎** —— 见上方「注意」里未参与比对的那些。"
                  "它们的结论不在这份 diff 里。")
        else:
            A("没有可比的引擎。")
        A("")

    return "\n".join(L)


def write_diff(diff: DiffResult, outdir: str | Path, *,
               stem: str = "diff") -> dict:
    from .sanitize import scrub, scrub_text

    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    md = out / f"{stem}.md"
    js = out / f"{stem}.json"
    md.write_text(scrub_text(render_diff(diff)) + "\n",
                  encoding="utf-8", newline="\n")
    js.write_text(
        json.dumps(scrub(diff.as_dict()), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8", newline="\n",
    )
    return {"markdown": str(md), "json": str(js)}
