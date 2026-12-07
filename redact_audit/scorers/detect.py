"""检测质量评分器。

评分口径（与 pii-leak-benchmark 的 SPG 系列保持概念对齐，但**不照抄**其实现）：

* **Recall（真阳性召回）**：对每个向量，``secret`` 字面量在原文中**每一处**出现
  都必须被某个上报 span 完整覆盖。少覆盖一处 = 该向量漏检。
  按向量计，不按字符计——字符计会让"遮住一半"看起来像成功。
* **Precision（陷阱精确率）**：陷阱文本里出现**任何** span 即计误报。
  陷阱里刻意不含机密，所以零容忍。
* **F1** 用上面的 P/R 算。

额外输出两个诊断维度，因为只给 P/R 无法定位原因：
* **按类别召回**：哪一类机密最容易漏（AI key？中国 PII？）
* **误报归因**：误报是哪个规则造成的（entropy / gitleaks / bank / …）
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..adapters.base import Adapter

# 覆盖率门槛：引擎在向量上崩掉的比例超过这个值，本次审计判**不通过**。
#
# 放在这里而不是 ``__main__``：报告要渲染它（覆盖率那一行要不要打 ❌）、
# CLI 要用它判退出码。两处各写一个常量迟早会分叉，然后报告说"达标"、
# CI 说"不通过"，用户不知道该信哪个。
COVERAGE_MIN = 0.95


@dataclass
class VectorOutcome:
    id: str
    category: str
    kind: str                  # "positive" | "trap"
    ok: bool
    spans: int = 0
    detail: str = ""
    # 命中/漏掉的具体字面量（仅 positive）
    missed: list[str] = field(default_factory=list)
    # 误报规则名（仅 trap）
    false_rules: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class DetectScore:
    outcomes: list[VectorOutcome] = field(default_factory=list)

    # ── 汇总 ────────────────────────────────────────────────────
    @property
    def positives(self) -> list[VectorOutcome]:
        return [o for o in self.outcomes if o.kind == "positive"]

    @property
    def traps(self) -> list[VectorOutcome]:
        return [o for o in self.outcomes if o.kind == "trap"]

    # ── 覆盖率：崩掉的向量既不进分子也不进分母 ──────────────────
    #
    # 这一组属性是为了修一个会让人**得出反结论**的缺陷：原来 tp/fn/tn/fp
    # 直接按 `o.ok` 计数，`o.error` 的向量被当成"漏检"或"误报"混进分母。
    # 后果——一个在 40% 入参上抛异常的引擎，在剩下 60% 上全对，precision
    # 读到 100%，比一个老老实实跑完全程的引擎还漂亮。
    #
    # 现在的口径：error 的向量**从 P/R/F1 里整个剔除**，同时把 errored 与
    # coverage 单独暴露出来，由 CLI 当门槛判（见 `__main__._exit_code`）。
    # 剔除不是为了让数字好看，是为了让数字**只描述真正被测到的那部分**；
    # 而"只测到 60%"这件事必须由 coverage 明说，不能被 P/R 掩盖。

    @property
    def errored(self) -> int:
        """引擎在评分阶段崩掉的向量数（不区分 positive / trap）。"""
        return sum(1 for o in self.outcomes if o.error)

    @property
    def evaluated(self) -> int:
        """真正得到判定结果的向量数 = 总数 - errored。"""
        return len(self.outcomes) - self.errored

    @property
    def coverage(self) -> float | None:
        """被成功评估的比例。一条都没跑时返回 None（未定义，不是 0）。"""
        total = len(self.outcomes)
        return self.evaluated / total if total else None

    @property
    def tp(self) -> int:
        return sum(1 for o in self.positives if o.ok and not o.error)

    @property
    def fn(self) -> int:
        return sum(1 for o in self.positives if not o.ok and not o.error)

    @property
    def tn(self) -> int:
        return sum(1 for o in self.traps if o.ok and not o.error)

    @property
    def fp(self) -> int:
        return sum(1 for o in self.traps if not o.ok and not o.error)

    @property
    def precision(self) -> float | None:
        """上报的遮蔽里有多少是真的机密。

        **分母为 0 时返回 None，不是 1.0。** 这是被负对照打出来的：
        cf-proxy 一个 span 都不上报，TP=FP=0，原来的写法给它算了 100%
        Precision —— 报告上写"上报的遮蔽 100% 是真的"，而它根本没上报任何
        东西。这不是"完美"，这是"未定义"。

        把未定义当满分，等于给"什么都不做"发奖状，而这恰恰是本项目要
        揭穿的那种自我安慰。None 在报告里显示为 n/a。
        """
        d = self.tp + self.fp
        return self.tp / d if d else None

    @property
    def recall(self) -> float | None:
        """真机密有多少被完整覆盖。分母为 0 同理返回 None。"""
        d = self.tp + self.fn
        return self.tp / d if d else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        # 任一为 None 说明对应分母为 0，F1 也就没有定义。
        # 只把非 None 的那个当 0 会把"没测到"伪装成"测了得 0 分"。
        if p is None or r is None:
            return None
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def specificity(self) -> float | None:
        d = self.tn + self.fp
        return self.tn / d if d else None

    def by_category(self) -> dict[str, dict[str, int]]:
        """按类别统计。errored 单独一桶 —— 混进 miss 会让人以为"这类容易漏"，
        实际是"这类根本没测成"。"""
        out: dict[str, dict[str, int]] = {}
        for o in self.positives:
            row = out.setdefault(o.category, {"ok": 0, "miss": 0, "error": 0})
            row["error" if o.error else ("ok" if o.ok else "miss")] += 1
        return dict(sorted(out.items()))

    def fp_attribution(self) -> dict[str, int]:
        """误报按规则归因：{'entropy': 3, 'bank': 1}"""
        att: dict[str, int] = {}
        for o in self.traps:
            for r in o.false_rules:
                att[r] = att.get(r, 0) + 1
        return dict(sorted(att.items(), key=lambda kv: -kv[1]))

    def as_dict(self) -> dict:
        # None 直接透传（JSON 里是 null），不写 0.0 也不写 1.0：
        # 下游（report / compare）必须能区分"没定义"与"算出来是 0"。
        def _r(v: float | None) -> float | None:
            return None if v is None else round(v, 4)

        return {
            "tp": self.tp, "fp": self.fp, "fn": self.fn, "tn": self.tn,
            "errored": self.errored,
            "evaluated": self.evaluated,
            "coverage": _r(self.coverage),
            "precision": _r(self.precision),
            "recall": _r(self.recall),
            "f1": _r(self.f1),
            "specificity": _r(self.specificity),
            "by_category": self.by_category(),
            "fp_attribution": self.fp_attribution(),
            "failures": [
                {
                    "id": o.id, "kind": o.kind, "category": o.category,
                    "missed": o.missed, "false_rules": o.false_rules,
                    "spans": o.spans, "detail": o.detail, "error": o.error,
                }
                for o in self.outcomes if not o.ok
            ],
        }


def _all_occurrences(haystack: str, needle: str) -> list[int]:
    """needle 在 haystack 中所有出现的起始位置。"""
    if not needle:
        return []
    out, i = [], haystack.find(needle)
    while i != -1:
        out.append(i)
        i = haystack.find(needle, i + 1)
    return out


def score_positives(adapter: Adapter, vectors: list[dict]) -> list[VectorOutcome]:
    res: list[VectorOutcome] = []
    for v in vectors:
        text = v["text"]
        secret = v.get("secret") or ""
        r = adapter.detect(text)
        if r.error:
            res.append(VectorOutcome(
                id=v["id"], category=v.get("category", "?"), kind="positive",
                ok=False, spans=0, error=r.error,
                missed=[secret], detail="engine error",
            ))
            continue

        occ = _all_occurrences(text, secret)
        if not occ:
            # 向量本身有问题：secret 不在 text 里，不能记成引擎漏检
            res.append(VectorOutcome(
                id=v["id"], category=v.get("category", "?"), kind="positive",
                ok=False, spans=len(r.spans), detail="BROKEN VECTOR: secret not in text",
            ))
            continue

        missed = [secret for pos in occ
                  if not r.covered(pos, pos + len(secret))]
        ok = not missed
        detail = ""
        if not ok:
            kinds = sorted({s.kind for s in r.overlapping(
                occ[0], occ[0] + len(secret))})
            detail = f"covered by kinds={kinds or 'none'}"
        res.append(VectorOutcome(
            id=v["id"], category=v.get("category", "?"), kind="positive",
            ok=ok, spans=len(r.spans), missed=missed if not ok else [],
            detail=detail,
        ))
    return res


def score_traps(adapter: Adapter, vectors: list[dict]) -> list[VectorOutcome]:
    res: list[VectorOutcome] = []
    for v in vectors:
        text = v["text"]
        r = adapter.detect(text)
        if r.error:
            res.append(VectorOutcome(
                id=v["id"], category=v.get("category", "?"), kind="trap",
                ok=False, spans=0, error=r.error, detail="engine error",
            ))
            continue
        ok = len(r.spans) == 0
        rules = sorted({(s.rule_id or s.kind) for s in r.spans})
        res.append(VectorOutcome(
            id=v["id"], category=v.get("category", "?"), kind="trap",
            ok=ok, spans=len(r.spans),
            false_rules=[] if ok else rules,
            detail="" if ok else "flagged: " + ", ".join(rules),
        ))
    return res


def score(adapter: Adapter, positives: list[dict],
          traps: list[dict]) -> DetectScore:
    return DetectScore(
        outcomes=score_positives(adapter, positives) + score_traps(adapter, traps)
    )
