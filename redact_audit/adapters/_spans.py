"""从「引擎改写后的文本」反推它在原文里动了哪几段。

这个模块存在的原因，是八个引擎里有一半根本给不出区间：

* ``llm-guard`` 的 ``Sensitive.scan()`` 只返回一个 sanitized 字符串；
* ``mitmproxy`` 的 addon 只拿到改写后的 body，上游原文在它手里已经没了；
* ``detect-secrets`` 只给 ``line_number`` 和 ``hashed_secret``，字面量要靠
  ``plugins.analyze_string`` 二次提取；
* ``cf-proxy`` 压根不改写。

而审计器的全部检测指标（precision / recall / F1 / specificity）都建立在
"这条机密有没有被某个 span 完整覆盖"之上。所以必须有一层把
「原文 + 观测文本」还原成 span 的通用逻辑，否则这些引擎只能报"引擎说它遮了"，
而本项目要证的恰恰是"它到底遮住了什么"。

**为什么不能用字符级 diff。** 试过 ``difflib.SequenceMatcher`` 直接对齐整串，
结果是：密钥里的 ``138`` 和占位符 hex 里的 ``138`` 被判定为"相等"，
于是 span 只覆盖了密钥中间一段，检测指标凭空多出假 FN（实测 tp-phone 的
11 字符密钥只被判覆盖 6 字符）。字符级对齐天然会被**巧合重复**骗过，
而占位符里恰好塞满了十六进制字符，这种巧合是常态而非例外。

**解法是锚点分段。** 脱敏产物是**可识别**的（``{{Redact:…}}``、``[REDACTED]``、
``███``、``<PERSON>``、``***``）。以产物为分隔符切开观测文本，得到的每段
普通文本必然被逐字保留，于是可以在原文里**顺序定位**；段与段之间的空隙
就是被改写的区间。只有定位失败（引擎重排了整个句子）才退回 difflib 兜底，
宁可 span 粗糙也不要漏报。
"""

from __future__ import annotations

import difflib
import re

from .base import Span

# 各引擎的产物形态汇总。加新引擎时先确认它的占位符能在这里被认出来，
# 否则整段文本会被当成"普通文本"，反推出的 span 会漏掉真正的替换区间。
_ARTIFACT_RE = re.compile(
    r"\{\{[A-Za-z]+:[0-9a-fA-F]{16,}\}\}"      # {{Redact:<hex>}} / 同类 token
    r"|\[REDACTED[^\]]*\]"                      # [REDACTED] / [REDACTED:private-key]
    r"|<REDACTED>"
    r"|[*·█▓▒░]{3,}"                            # 掩码串
    r"|<[A-Z_]{3,}>"                            # presidio：<PERSON> <PHONE_NUMBER>
    r"|<[a-z_]+>"                               # scrubadub：<email> <phone>
    r"|\*\*\*"                                  # llm-guard：***REDACTED***
)

# 单字符占位符（cosy 的 █、部分引擎的 *）。它们不构成"产物"，
# 但足以让文本段在原文里定位失败，进而触发 difflib 兜底。
_MASK_CHARS = frozenset("█*·xX")


def _artifact_kind(art: str) -> str:
    if art.startswith("{{"):
        return "placeholder"
    if art[0] in "*·█▓▒░":
        return "mask"
    return "rewritten"


def spans_from_diff(original: str, observed: str) -> list[Span]:
    """对齐原文与观测文本，把被替换的区间还原成 span。

    1. 用 ``_ARTIFACT_RE`` 把 ``observed`` 切成 [文本][产物][文本]… 序列
    2. 每段文本在 ``original`` 里从 cursor 往后找（顺序定位，不是单次 find）
    3. 段与段之间的空隙 = 被改写区间；空隙紧跟在产物之后则用该产物的
       kind，否则说明是纯删除，记 ``deleted``

    任一文本段在原文里定位失败 → 说明引擎不只替换了机密（例如重排了
    整个句子），此时退回 ``_spans_from_difflib`` 兜底。
    """
    if original == observed:
        return []

    segments: list[tuple[str, str]] = []      # (kind, payload)
    pos = 0
    for m in _ARTIFACT_RE.finditer(observed):
        if m.start() > pos:
            segments.append(("text", observed[pos:m.start()]))
        segments.append((_artifact_kind(m.group()), m.group()))
        pos = m.end()
    if pos < len(observed):
        segments.append(("text", observed[pos:]))

    spans: list[Span] = []
    cursor = 0
    pending = ""            # 上一个产物决定的 kind
    for kind, payload in segments:
        if kind == "text":
            idx = original.find(payload, cursor)
            if idx < 0:
                return _spans_from_difflib(original, observed)
            if idx > cursor:
                spans.append(Span(cursor, idx, pending or "deleted"))
            cursor = idx + len(payload)
            pending = ""
        else:
            pending = kind

    if cursor < len(original):
        spans.append(Span(cursor, len(original), pending or "deleted"))
    return spans


def _spans_from_difflib(original: str, observed: str) -> list[Span]:
    """兜底：文本段定位失败时的粗糙对齐。"""
    sm = difflib.SequenceMatcher(None, original, observed, autojunk=False)
    raw: list[Span] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal" or i2 <= i1:
            continue
        raw.append(Span(i1, i2, kind=_kind_of(observed[j1:j2])))
    return _merge_spans(raw, max_gap=2)


def _merge_spans(spans: list[Span], max_gap: int = 2) -> list[Span]:
    """合并间隔不超过 max_gap 的相邻 span（只给 difflib 兜底用）。"""
    if not spans:
        return []
    out = [Span(spans[0].start, spans[0].end, spans[0].kind, spans[0].rule_id)]
    for s in spans[1:]:
        if s.start - out[-1].end <= max_gap:
            out[-1].end = max(out[-1].end, s.end)
        else:
            out.append(Span(s.start, s.end, s.kind, s.rule_id))
    return out


def _kind_of(replacement: str) -> str:
    stripped = replacement.strip()
    if not stripped:
        return "deleted"
    if set(stripped) <= _MASK_CHARS:
        return "mask"
    if _ARTIFACT_RE.fullmatch(stripped):
        return "placeholder"
    return "rewritten"


__all__ = [
    "spans_from_diff",
    "_ARTIFACT_RE",
    "_artifact_kind",
    "_merge_spans",
    "_spans_from_difflib",
    "_kind_of",
]
