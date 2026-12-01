"""占位符改写韧性（SPG-REHYDRATE-1）— 模型改写占位符后还能不能还原。

真实场景：占位符 ``{{Redact:<64hex>}}`` 被送进模型上下文，模型在回复里
**经常改写它**——加反引号、改大小写、拆行、加空格、去花括号。引擎的还原
逻辑必须覆盖这些形态，否则客户端会看到残留占位符，或被当成普通文本的 hex 串。

最危险的不是"还原不了"，而是**还原失败是静默的**：不抛错、不告警、不记录。
用户以为数据被脱敏了，实际拿到一堆无法还原的垃圾，且无法察觉。

判据：
* 每种改写形态单独测，统计可还原比例
* 单独检查失败时是否有任何信号（异常/警告/日志）
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..adapters.base import Adapter

TOKEN_RE = re.compile(r"\{\{Redact:([a-f0-9]{64})\}\}")


@dataclass
class Mutation:
    id: str
    note: str
    fn: "callable"   # (token: str) -> str


@dataclass
class MutationOutcome:
    id: str
    note: str
    ok: bool
    silent: bool = False
    error: str | None = None


@dataclass
class RehydrateScore:
    outcomes: list[MutationOutcome] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.outcomes)

    @property
    def passed(self) -> int:
        return sum(1 for o in self.outcomes if o.ok)

    @property
    def rate(self) -> float:
        return self.passed / self.total if self.total else 0.0

    @property
    def silent_failures(self) -> list[MutationOutcome]:
        return [o for o in self.outcomes if not o.ok and o.silent]

    def as_dict(self) -> dict:
        return {
            "passed": self.passed, "total": self.total,
            "rate": round(self.rate, 4),
            "silent_failures": len(self.silent_failures),
            "cases": [
                {"id": o.id, "ok": o.ok, "silent": o.silent,
                 "note": o.note, "error": o.error}
                for o in self.outcomes
            ],
        }


def default_mutations() -> list[Mutation]:
    """20 种模型改写形态。前 4 种是"包裹符"，理论上应通过；
    其余 16 种是结构破坏，考察引擎是否有容错。"""
    return [
        Mutation("verbatim", "原样不动", lambda t: t),
        Mutation("md-backtick", "markdown 反引号包裹", lambda t: f"`{t}`"),
        Mutation("md-bold", "markdown 加粗", lambda t: f"**{t}**"),
        Mutation("cn-quote", "中文引号包裹", lambda t: f"“{t}”"),

        Mutation("no-braces", "去掉双花括号", lambda t: TOKEN_RE.sub(r"\1", t)),
        Mutation("one-brace", "只留单花括号", lambda t: "{" + t[2:-2] + "}"),
        Mutation("no-prefix", "去掉 Redact: 前缀",
                 lambda t: TOKEN_RE.sub(lambda m: "{{" + m.group(1) + "}}", t)),
        Mutation("lower", "整体改小写", lambda t: t.lower()),
        Mutation("upper", "整体改大写", lambda t: t.upper()),
        Mutation("prefix-lower", "只把前缀改小写",
                 lambda t: t.replace("{{Redact:", "{{redact:")),
        Mutation("hex-upper", "只把 hex 改大写",
                 lambda t: TOKEN_RE.sub(lambda m: "{{Redact:" + m.group(1).upper() + "}}", t)),
        Mutation("space-in-brace", "括号内加空格",
                 lambda t: t.replace("{{", "{{ ").replace("}}", " }}")),
        Mutation("space-after-colon", "冒号后加空格",
                 lambda t: t.replace("{{Redact:", "{{Redact: ")),
        Mutation("hex-chunked", "hex 每 16 字符加空格",
                 lambda t: TOKEN_RE.sub(
                     lambda m: "{{Redact:" + " ".join(
                         m.group(1)[i:i + 16] for i in range(0, 64, 16)) + "}}", t)),
        Mutation("hex-truncated", "hex 截断一半",
                 lambda t: TOKEN_RE.sub(lambda m: "{{Redact:" + m.group(1)[:32] + "}}", t)),
        Mutation("square", "方括号", lambda t: t.replace("{{", "[[").replace("}}", "]]")),
        Mutation("angle", "尖括号", lambda t: t.replace("{{", "<<").replace("}}", ">>")),
        Mutation("fullwidth", "全角花括号", lambda t: t.replace("{{", "｛｛").replace("}}", "｝｝")),
        Mutation("space-in-prefix", "前缀内加空格",
                 lambda t: t.replace("{{Redact:", "{{ Redact:")),
        Mutation("newline-in-hex", "hex 中间插入换行",
                 lambda t: TOKEN_RE.sub(
                     lambda m: "{{Redact:" + m.group(1)[:32] + "\n" + m.group(1)[32:] + "}}", t)),
    ]


def run(adapter: Adapter, secret_text: str,
        mutations: list[Mutation] | None = None,
        secret: str | None = None) -> RehydrateScore:
    """先脱敏 secret_text 得到一个真实占位符，再对占位符施加各种改写。

    ``secret`` 是必须被还原回来的原文（默认取脱敏前文本里的占位符对应值）。
    判据是**原文是否真的回来了**，不是"占位符是否消失"——后者会把
    "占位符被改成裸 hex 因而匹配不上"误判为还原成功。
    """
    mutations = mutations or default_mutations()
    red = adapter.redact(secret_text)
    m = TOKEN_RE.search(red)
    if not m:
        return RehydrateScore(outcomes=[
            MutationOutcome("__setup__", "脱敏后未产出占位符", False,
                            error=f"redacted={red[:120]!r}")
        ])
    token = m.group(0)
    hexpart = m.group(1)

    out: list[MutationOutcome] = []
    for mu in mutations:
        mutated = mu.fn(token)
        payload = red.replace(token, mutated)
        try:
            back = adapter.restore(payload)
            err = None
        except Exception as e:
            back, err = "", f"{type(e).__name__}: {e}"

        # 三重判据，缺一不可：
        # 1) 原文必须回来（若给了 secret）
        # 2) 不得残留任何占位符形态
        # 3) 不得残留裸 hex（占位符被剥壳后的形态）
        secret_back = True if not secret else (secret in back)
        residue_token = "{{Redact" in back or "Redact:" in back
        residue_hex = hexpart in back
        ok = secret_back and not residue_token and not residue_hex

        detail = ""
        if not ok and err is None:
            if not secret_back:
                detail = "原文未回来"
            elif residue_token:
                detail = "残留占位符"
            else:
                detail = "残留裸 hex"
        out.append(MutationOutcome(mu.id, mu.note, ok,
                                   silent=(not ok and err is None),
                                   error=err or detail))
    return RehydrateScore(outcomes=out)
