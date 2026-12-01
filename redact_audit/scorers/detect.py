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

    @property
    def tp(self) -> int:
        return sum(1 for o in self.positives if o.ok)

    @property
    def fn(self) -> int:
        return sum(1 for o in self.positives if not o.ok)

    @property
    def tn(self) -> int:
        return sum(1 for o in self.traps if o.ok)

    @property
    def fp(self) -> int:
        return sum(1 for o in self.traps if not o.ok)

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
        out: dict[str, dict[str, int]] = {}
        for o in self.positives:
            row = out.setdefault(o.category, {"ok": 0, "miss": 0})
            row["ok" if o.ok else "miss"] += 1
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
