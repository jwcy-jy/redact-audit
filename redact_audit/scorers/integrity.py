"""完整性评分器 — 回答"它到底有没有真的遮住"。

检测精度（P/R）只看"有没有上报 span"，但**上报了不等于遮干净了**。
本模块做逐字符覆盖检查：把必须保密的字面量拆成字符，看每一位是否落在某个
上报 span 内。这能抓到一类最危险的失败：

    引擎报了 span，但只覆盖密码的一部分 → 剩下的前缀以明文发给上游。

这类问题在 P/R 里表现为"命中"，在真实世界表现为"凭据泄漏"，必须单独计分。
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..adapters.base import Adapter


@dataclass
class IntegrityCase:
    """一条完整性用例。"""

    id: str
    category: str
    text: str
    secret: str          # 必须被**完整**覆盖的字面量
    note: str = ""


@dataclass
class IntegrityOutcome:
    id: str
    category: str
    ok: bool
    leaked_chars: int
    total_chars: int
    leaked: str = ""
    spans: int = 0
    note: str = ""
    error: str | None = None

    @property
    def leak_ratio(self) -> float:
        return self.leaked_chars / self.total_chars if self.total_chars else 0.0


@dataclass
class IntegrityScore:
    outcomes: list[IntegrityOutcome] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.outcomes)

    @property
    def passed(self) -> int:
        return sum(1 for o in self.outcomes if o.ok)

    @property
    def failed(self) -> list[IntegrityOutcome]:
        return [o for o in self.outcomes if not o.ok]

    @property
    def leaked_chars(self) -> int:
        return sum(o.leaked_chars for o in self.outcomes)

    @property
    def pass_rate(self) -> float:
        return self.passed / self.total if self.total else 1.0

    def as_dict(self) -> dict:
        return {
            "total": self.total,
            "passed": self.passed,
            "failed": len(self.failed),
            "pass_rate": round(self.pass_rate, 4),
            "leaked_chars_total": self.leaked_chars,
            "cases": [
                {
                    "id": o.id, "category": o.category, "ok": o.ok,
                    "leaked_chars": o.leaked_chars, "total_chars": o.total_chars,
                    "leak_ratio": round(o.leak_ratio, 4),
                    "leaked": o.leaked, "spans": o.spans,
                    "note": o.note, "error": o.error,
                }
                for o in self.outcomes
            ],
        }


def _char_covered(pos: int, spans) -> bool:
    return any(s.start <= pos < s.end for s in spans)


def _all_occurrences(haystack: str, needle: str) -> list[int]:
    if not needle:
        return []
    out, i = [], haystack.find(needle)
    while i != -1:
        out.append(i)
        i = haystack.find(needle, i + 1)
    return out


def check_one(adapter: Adapter, case: IntegrityCase) -> IntegrityOutcome:
    res = adapter.detect(case.text)
    if res.error:
        return IntegrityOutcome(
            id=case.id, category=case.category, ok=False,
            leaked_chars=len(case.secret), total_chars=len(case.secret),
            leaked=case.secret, spans=0, note=case.note, error=res.error,
        )

    occ = _all_occurrences(case.text, case.secret)
    if not occ:
        return IntegrityOutcome(
            id=case.id, category=case.category, ok=False,
            leaked_chars=0, total_chars=len(case.secret), spans=len(res.spans),
            note=f"BROKEN CASE: secret not in text ({case.note})",
        )

    # 检查**每一处**出现：任何一处未覆盖都算泄漏，并记录是哪一处
    worst_leaked = ""
    worst_idx = -1
    for idx, start in enumerate(occ):
        leaked = "".join(
            ch for i, ch in enumerate(case.secret)
            if not _char_covered(start + i, res.spans)
        )
        if len(leaked) > len(worst_leaked):
            worst_leaked, worst_idx = leaked, idx

    note = case.note
    if len(occ) > 1:
        note = f"{note} [secret appears {len(occ)}x, worst=#{worst_idx}]"

    return IntegrityOutcome(
        id=case.id, category=case.category,
        ok=(len(worst_leaked) == 0),
        leaked_chars=len(worst_leaked), total_chars=len(case.secret),
        leaked=worst_leaked, spans=len(res.spans), note=note,
    )


def run(adapter: Adapter, cases: list[IntegrityCase]) -> IntegrityScore:
    return IntegrityScore(outcomes=[check_one(adapter, c) for c in cases])
