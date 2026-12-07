"""审计执行器 — 把四类测试跑成一份统一结果。"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..adapters import AdapterUnavailable, unavailable
from ..adapters.base import Adapter
from ..scorers import detect as detect_scorer
from ..scorers import integrity as integrity_scorer
from ..scorers import integrity_cases
from . import egress as egress_runner
from . import frag, rehydrate, roundtrip, roundtrip_cases, vectors


@dataclass
class AuditResult:
    adapter: str
    mode: str
    version: str
    started_at: str
    duration_s: float = 0.0
    detect: dict = field(default_factory=dict)
    integrity: dict = field(default_factory=dict)
    roundtrip: dict = field(default_factory=dict)
    frag: dict = field(default_factory=dict)
    rehydrate: dict = field(default_factory=dict)
    egress: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    # 非空表示**根本没开始跑**（缺依赖 / 被测模块不存在）。与 errors 分开：
    # errors 是"跑了但某项崩了"（算失败），skipped 是"没能开始"（不算分）。
    # 混在一起会让缺依赖的引擎在报告里显示成一排 0 分。
    skipped: str = ""

    def as_dict(self) -> dict:
        return {
            "adapter": self.adapter, "mode": self.mode, "version": self.version,
            "started_at": self.started_at, "duration_s": round(self.duration_s, 2),
            "detect": self.detect, "integrity": self.integrity,
            "roundtrip": self.roundtrip, "frag": self.frag,
            "rehydrate": self.rehydrate, "egress": self.egress,
            "errors": self.errors,
            "skipped": self.skipped,
        }

    # ── 汇总：给一个能一眼看懂的总体判定 ──────────────────────
    def headline(self) -> dict:
        d = self.detect or {}
        i = self.integrity or {}
        r = self.roundtrip or {}
        f = self.frag or {}
        h = self.rehydrate or {}
        e = self.egress or {}
        return {
            # 跳过时**所有分数位一律 None**，不是 0：0 会被读成"跑了但很差"，
            # 而实际情况是"根本没开始跑"。报告与 compare 都靠这个键区分。
            "skipped": self.skipped or None,
            "precision": d.get("precision"),
            "recall": d.get("recall"),
            "f1": d.get("f1"),
            "specificity": d.get("specificity"),
            # 覆盖率：崩掉的向量已从 P/R/F1 里剔除，这里必须把"到底测了多少"明说，
            # 否则一个只跑成 60% 的引擎会拿着漂亮的 P/R 排在第一位。
            "errored": d.get("errored"),
            "evaluated": d.get("evaluated"),
            "coverage": d.get("coverage"),
            "integrity_pass_rate": i.get("pass_rate"),
            "integrity_leaked_chars": i.get("leaked_chars_total"),
            "roundtrip_pass": f"{r.get('passed', 0)}/{r.get('total', 0)}",
            # 三态：True 全过 / False 有失败 / None 未测（引擎声明无还原能力）
            "frag_ok": f.get("ok"),
            "frag_splits_tested": f.get("splits"),
            "frag_skips": f.get("skips") or [],
            "rehydrate_rate": h.get("rate"),
            "rehydrate_silent_failures": h.get("silent_failures"),
            "egress_pass": f"{e.get('passed', 0)}/{e.get('total', 0)}" if e else None,
            "egress_control_ok": e.get("control_ok"),
            "egress_leaked_chars": e.get("leaked_chars"),
        }


def run_audit(
    adapter: Adapter,
    *,
    vector_root=None,
    include: set[str] | None = None,
    vectors_filter: str | None = None,
) -> AuditResult:
    """include 控制跑哪些：{'detect','integrity','roundtrip','frag','rehydrate','egress'}

    egress 需要真实 TLS 链路（起 socket、签发临时证书）。纯函数式适配器
    （Cosy）没有"上游"这个概念，强行跑只会得到一堆无关失败。

    但**支持 egress 的适配器默认就该跑**：不跑 egress 的报告只能证明
    "引擎说自己遮了"，而这正是本项目要反对的东西。默认值按
    ``adapter.capabilities().get("egress")`` 决定，调用方显式传 include 时才覆盖。

    ``vectors_filter`` 控制用哪半套向量：``None``/``"all"`` 全跑、
    ``"positives"`` 只跑真阳性、``"traps"`` 只跑陷阱。**只作用于 detect**：
    integrity / roundtrip / frag / rehydrate / egress 用的是各自写死的用例，
    与向量集无关，按"向量集"过滤它们没有意义。
    """
    if include is None:
        include = {"detect", "integrity", "roundtrip", "frag", "rehydrate"}
        if adapter.capabilities().get("egress"):
            include.add("egress")
    t0 = time.time()
    started = time.strftime("%Y-%m-%dT%H:%M:%S")

    res = AuditResult(adapter=adapter.name, mode=adapter.mode,
                      version=adapter.version, started_at=started)

    # prepare 阶段才 import 重依赖的引擎（llm-guard 要 torch、mitmproxy 要整包）
    # 会在这里才抛 ImportError。不在这里拦住的话，整轮审计直接中止，
    # 连"这一行是跳过而不是零分"都表达不出来。
    try:
        adapter.prepare()
    except AdapterUnavailable as e:
        res.skipped = str(e)
        res.duration_s = time.time() - t0
        return res
    except ImportError as e:
        res.skipped = str(unavailable(adapter.name, cause=f"ImportError: {e}"))
        res.duration_s = time.time() - t0
        return res
    except FileNotFoundError as e:
        res.skipped = str(unavailable(adapter.name, cause=f"FileNotFoundError: {e}"))
        res.duration_s = time.time() - t0
        return res

    # version 必须在 prepare() 之后重新取一次。
    # 适配器的类属性只能写一个静态串（"dsh-redact-guard"），真实版本号要
    # 起完 bridge 读了 package.json 才知道 —— 而上面第 99 行快照的是**类属性**。
    # 少了这一行，结果 JSON 里的 version 永远停在静态串上，基线就无法自证
    # 是哪个引擎版本跑出来的，且不会报任何错。
    res.version = adapter.version

    # 1. 检测精度
    if "detect" in include:
        try:
            pos = vectors.load_positives(vector_root)
            trp = vectors.load_traps(vector_root)
            # --vectors 的过滤放在这里：只用一半向量时，P/R 的分母本来就该只算那一半。
            vf = (vectors_filter or "all").strip().lower()
            if vf == "positives":
                trp = []
            elif vf == "traps":
                pos = []
            sc = detect_scorer.score(adapter, pos, trp)
            res.detect = sc.as_dict()
        except Exception as e:
            res.errors.append(f"detect: {type(e).__name__}: {e}")

    # 2. 完整性（逐字符覆盖）
    if "integrity" in include:
        try:
            sc = integrity_scorer.run(adapter, integrity_cases.default_cases())
            res.integrity = sc.as_dict()
        except Exception as e:
            res.errors.append(f"integrity: {type(e).__name__}: {e}")

    # 3. 往返
    if "roundtrip" in include:
        try:
            cases = roundtrip_cases.default_cases()
            outs = roundtrip.run(adapter, cases)
            res.roundtrip = {
                "passed": sum(1 for o in outs if o.ok),
                "total": len(outs),
                "cases": [
                    {"id": o.id, "kind": o.kind, "ok": o.ok, "note": o.note,
                     "leaks": o.leaks, "diff": o.diff, "error": o.error}
                    for o in outs
                ],
            }
        except Exception as e:
            res.errors.append(f"roundtrip: {type(e).__name__}: {e}")

    # 4. 分片安全
    if "frag" in include:
        try:
            sse = roundtrip_cases._SSE_RAW
            fo = frag.run_split_matrix(
                adapter, sse, case_id="frag-sse-all-splits",
                must_vanish=[roundtrip_cases.SK],
                note="SSE 全部二段切分点",
            )
            pc = frag.run_per_char(
                adapter, sse, case_id="frag-sse-per-char",
                must_vanish=[roundtrip_cases.SK], note="逐字符投递",
            )
            # ok 三态合并：只要有一项真跑且失败 → False；
            # 两项都没跑 → None（不是 False）；否则 True。
            # 用 `fo.ok and pc.ok` 会把 None 当 False 处理（None 是 falsy），
            # 结果"没测"被静默降级成"失败"，正是要避免的那种错误。
            oks = [x for x in (fo.ok, pc.ok) if x is not None]
            if not oks:
                merged_ok: bool | None = None
            else:
                merged_ok = all(oks)
            res.frag = {
                "ok": merged_ok,
                "splits": fo.splits + pc.splits,
                "failures": fo.failures + pc.failures,
                "leftover": fo.leftover + pc.leftover,
                "first_failure": fo.first_failure or pc.first_failure,
                # 未测原因要逐条保留：读者要能分清"没这个能力"和"遮都没遮住"
                "skips": [s for s in (fo.skip, pc.skip) if s],
                "cases": [
                    {"id": x.id, "ok": x.ok, "splits": x.splits,
                     "failures": x.failures, "leftover": x.leftover,
                     "first_failure": x.first_failure, "note": x.note,
                     "error": x.error, "skip": x.skip}
                    for x in (fo, pc)
                ],
            }
        except Exception as e:
            res.errors.append(f"frag: {type(e).__name__}: {e}")

    # 5. 占位符改写韧性
    if "rehydrate" in include:
        try:
            seed = f"my key is {roundtrip_cases.SK} ok"
            sc = rehydrate.run(adapter, seed, secret=roundtrip_cases.SK)
            res.rehydrate = sc.as_dict()
        except Exception as e:
            res.errors.append(f"rehydrate: {type(e).__name__}: {e}")

    # 6. EGRESS-1：上游实际收到了什么（需要真实 TLS 链路）
    #    把 adapter 传进去，测的才是**被测引擎**的输出；不传就是参考网关自检。
    if "egress" in include:
        try:
            sc = egress_runner.run(adapter=adapter)
            res.egress = {
                "label": sc.label,
                "passed": sc.passed,
                "total": sc.total,
                "control_ok": sc.control_ok,
                "leaked_chars": sc.leaked_chars,
                "by_kind": {k: list(v) for k, v in sc.by_kind().items()},
                "cases": [
                    {"id": o.id, "kind": o.kind, "ok": o.ok, "note": o.note,
                     "leaked_chars": o.leaked_chars, "total_chars": o.total_chars,
                     "leaked_text": o.leaked_text,
                     "coverage": round(o.coverage, 4), "error": o.error}
                    for o in sc.outcomes
                ],
            }
        except Exception as e:
            res.errors.append(f"egress: {type(e).__name__}: {e}")

    res.duration_s = time.time() - t0
    adapter.teardown()
    return res
