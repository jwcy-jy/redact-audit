"""MitmAdapter 回归测试。

这些测试**不**检查"引擎遮得好不好"——那是 EGRESS-1 和向量集的事。
这里只守四件容易在重构中被悄悄改坏的事：

1. 观测路径确实是链路末端（上游收到的字节），不是引擎自述
2. span 反推不会因为字符级误对齐而把整段密钥判成"未覆盖"
3. SSE 帧边界切开占位符时能拼回，且**帧结构本身不被破坏**
4. 分片还原在逐字符切分下仍然成立（最严的边界条件）
"""
from __future__ import annotations

import json

import pytest

from _deps import require_cryptography

# 必须在 import mitm_adapter **之前**：该模块顶层 import adapters.mitm，
# 而 adapters/mitm/ca.py 顶层 import cryptography。缺它时不是"这个文件失败"，
# 是整个 pytest 会话 collection error 中断。
require_cryptography()

from redact_audit._synthetic import SK  # noqa: E402
from redact_audit.adapters.mitm_adapter import (  # noqa: E402
    MitmAdapter,
    StreamRestorer,
    spans_from_diff,
)

PHONE = "13812345678"
SAMPLE = f"我的 key 是 {SK}，电话 {PHONE}"


@pytest.fixture(scope="module")
def adapter():
    a = MitmAdapter()
    a.prepare()
    try:
        yield a
    finally:
        a.teardown()


# ── span 反推 ────────────────────────────────────────────────────
def test_spans_cover_whole_secret():
    """锚点分段必须整段覆盖，不能被 hex 里的数字骗去只覆盖中段。

    这是回归防线：早期用字符级 SequenceMatcher 时，密钥里的 `138`
    会和占位符 hex 里的 `138` 对齐成"相等"，span 只盖住中间 6 个字符，
    于是 11 字符的手机号被判成"未覆盖"——指标上是漏检，实际是算法错。
    """
    observed = (
        "我的 key 是 {{Redact:" + "a" * 64 + "}}"
        "，电话 {{Redact:" + "b" * 64 + "}}"
    )
    spans = spans_from_diff(SAMPLE, observed)

    def covered(start: int, end: int) -> bool:
        return any(s.start <= start and end <= s.end for s in spans)

    key_at = SAMPLE.index(SK)
    phone_at = SAMPLE.index(PHONE)
    assert covered(key_at, key_at + len(SK)), f"密钥未被整段覆盖: {spans}"
    assert covered(phone_at, phone_at + len(PHONE)), f"手机号未被整段覆盖: {spans}"


def test_spans_fall_back_when_text_reordered():
    """引擎重排了整个句子时不能返回空 span（那等于谎报"没遮任何东西"）。"""
    spans = spans_from_diff("abcdef", "xyz")
    assert spans, "定位失败时必须走 difflib 兜底"


# ── 观测路径 ────────────────────────────────────────────────────
def test_detect_observes_upstream_not_selfreport(adapter):
    """detect 的 redacted 必须等于上游实际收到的 content。"""
    res = adapter.detect(SAMPLE)
    assert res.error is None, res.error
    assert SK not in (res.redacted or ""), "上游视角仍含明文密钥"
    assert res.spans, "没有任何 span"


def test_restore_roundtrip(adapter):
    """响应方向还原：占位符换回原文。"""
    red = adapter.detect(SAMPLE).redacted or ""
    back = adapter.restore(red)
    assert SK in back and PHONE in back


# ── SSE 帧语义 ───────────────────────────────────────────────────
def test_stream_restorer_keeps_frame_boundaries():
    """占位符不跨帧时，一帧进一帧出——不能把两帧合并成一帧。

    真实消费端逐帧 JSON.parse，合并会让解析直接失败。
    """
    rest = StreamRestorer(lambda s: s.replace("{{Redact:aa}}", "SECRET"))
    frames = ['data: {"a":"{{Redact:aa}}"}', 'data: {"b":"tail"}']
    raw = "\n\n".join(frames) + "\n\n"
    out = rest.feed(raw) + rest.flush()
    assert out.count("data: ") == 2, out
    assert "SECRET" in out


def test_stream_restorer_joins_split_placeholder():
    """占位符被切到两帧里时必须拼回——这是 SSE 下最容易静默漏掉的情况。"""
    rest = StreamRestorer(lambda s: s.replace("{{Redact:aa}}", "SECRET"))
    out = rest.feed("data: head {{Redact:a") + rest.feed("a}} tail\n\n")
    out += rest.flush()
    assert "SECRET" in out, out
    assert "{{Redact:" not in out


def test_stream_restorer_waits_for_mode_evidence():
    """逐字符投递时，第一个字符不能立刻把模式判成 plain。

    按字符分片时首个 chunk 是 `d`，既不以 `data:` 开头也不够长；
    早判会让整条流都走错分支（实测就是 stream-per-char 全线失败）。
    """
    rest = StreamRestorer(lambda s: s)
    for ch in "data: x\n\n":
        rest.feed(ch)
    assert rest._mode == "sse"


# ── 分片还原端到端 ───────────────────────────────────────────────
def test_restore_stream_per_char(adapter):
    """逐字符切分：最严的边界条件，必须完整还原且帧结构不变。"""
    red = adapter.detect(SAMPLE).redacted or ""
    body = json.dumps({"delta": {"content": red}}, ensure_ascii=False)
    raw = f"data: {body}\n\ndata: [DONE]\n\n"

    out = adapter.restore_stream(list(raw))
    assert SK in out, out[:200]
    assert out.count("data: ") == 2, "帧数量被改变"
    assert out.rstrip().endswith("[DONE]"), "终止帧丢失"
