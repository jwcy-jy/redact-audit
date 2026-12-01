"""往返测试 — 脱敏后必须能完整还原，且中途不漏明文。

分三层：
1. **纯文本**：单个字符串进出
2. **结构化 JSON**：按协议（openai_chat / anthropic_messages / openai_responses）走
3. **语义边界**：model 字段不该被改、已有占位符不该被二次处理、同值去重、跨 session 隔离

关键陷阱（踩过）：``restoreJson`` 是**原地改写**，比对前必须先用
``json.dumps`` 快照，否则还原把 redacted 也改回原文，得到假通过。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..adapters.base import Adapter


@dataclass
class RoundtripCase:
    id: str
    kind: str                 # text | json | stream | invariant
    note: str = ""
    text: str | None = None
    payload: dict | None = None
    protocol: str = "generic"
    # 期望：脱敏后这些字面量不得再出现
    must_vanish: list[str] = field(default_factory=list)
    # 期望：还原后必须与原文**逐字相等**
    exact: bool = True
    # invariant 类：检查特定字段是否未被改动
    keep_paths: list[tuple[str, ...]] = field(default_factory=list)


@dataclass
class RoundtripOutcome:
    id: str
    kind: str
    ok: bool
    note: str = ""
    redacted: str = ""
    restored: str = ""
    leaks: list[str] = field(default_factory=list)
    diff: str = ""
    error: str | None = None


def _leaks(redacted: str, needles: list[str]) -> list[str]:
    return [n for n in needles if n and n in redacted]


def _diff(a: str, b: str) -> str:
    if a == b:
        return ""
    for i, (ca, cb) in enumerate(zip(a, b)):
        if ca != cb:
            lo = max(0, i - 20)
            return f"first diff @{i}: {a[lo:i+20]!r} != {b[lo:i+20]!r}"
    return f"length differs: {len(a)} vs {len(b)}"


def _get_path(obj, path: tuple[str, ...]):
    cur = obj
    for k in path:
        if isinstance(cur, dict):
            if k not in cur:
                return "<missing>"
            cur = cur[k]
        elif isinstance(cur, list):
            cur = cur[int(k)]
        else:
            return "<not-container>"
    return cur


def run_text(adapter: Adapter, case: RoundtripCase) -> RoundtripOutcome:
    text = case.text or ""
    try:
        red, back = adapter.roundtrip(text)
    except Exception as e:
        return RoundtripOutcome(case.id, case.kind, False, case.note,
                                error=f"{type(e).__name__}: {e}")
    leaks = _leaks(red, case.must_vanish)
    ok = not leaks and (back == text if case.exact else True)
    return RoundtripOutcome(
        case.id, case.kind, ok, case.note,
        redacted=red, restored=back, leaks=leaks,
        diff="" if back == text else _diff(text, back),
    )


def run_json(adapter: Adapter, case: RoundtripCase) -> RoundtripOutcome:
    payload = case.payload or {}
    try:
        # 必须先快照：restoreJson 原地改写，直接比对会假通过
        snapshot = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        red = adapter.redact_json(payload, protocol=case.protocol)
        red_snapshot = json.dumps(red, ensure_ascii=False, sort_keys=True)
        back = adapter.restore_json(red)
        back_snapshot = json.dumps(back, ensure_ascii=False, sort_keys=True)
    except Exception as e:
        return RoundtripOutcome(case.id, case.kind, False, case.note,
                                error=f"{type(e).__name__}: {e}")

    leaks = _leaks(red_snapshot, case.must_vanish)
    kept = all(
        _get_path(back, p) == _get_path(json.loads(snapshot), p)
        for p in case.keep_paths
    )
    ok = not leaks and (back_snapshot == snapshot if case.exact else True) and kept
    return RoundtripOutcome(
        case.id, case.kind, ok, case.note,
        redacted=red_snapshot, restored=back_snapshot, leaks=leaks,
        diff="" if back_snapshot == snapshot else _diff(snapshot, back_snapshot),
    )


def run_stream(adapter: Adapter, case: RoundtripCase) -> RoundtripOutcome:
    """把 case.text 当作原始文本，脱敏后按 chunks 分片投递再还原。"""
    text = case.text or ""
    try:
        red = adapter.redact(text)
        chunks = case.payload.get("chunks") if case.payload else None
        if not chunks:
            chunks = [red]
        back = adapter.restore_stream(chunks)
    except Exception as e:
        return RoundtripOutcome(case.id, case.kind, False, case.note,
                                error=f"{type(e).__name__}: {e}")
    leaks = _leaks(red, case.must_vanish)
    ok = not leaks and back == text
    return RoundtripOutcome(
        case.id, case.kind, ok, case.note,
        redacted=red, restored=back, leaks=leaks,
        diff="" if back == text else _diff(text, back),
    )


def run(adapter: Adapter, cases: list[RoundtripCase]) -> list[RoundtripOutcome]:
    out = []
    for c in cases:
        if c.kind == "text":
            out.append(run_text(adapter, c))
        elif c.kind == "json":
            out.append(run_json(adapter, c))
        elif c.kind == "stream":
            out.append(run_stream(adapter, c))
        else:
            out.append(RoundtripOutcome(c.id, c.kind, False, c.note,
                                        error=f"unknown kind {c.kind}"))
    return out
