"""MitmproxyAdapter 回归测试。

这里守的不是"引擎遮得好不好"（那是 EGRESS-1 与向量集的事），而是
**本适配器自己的还原管线**。四个 bug 都是在这条管线上被踩出来的，
每一个都曾经让分数看起来"平台不行"，实际是适配器写错了：

1. `_ChunkRestorer.feed()` 挂起时忘了清 `_buf` → 已发出的字节被重复拼入。
   症状有辨识度：任意切分点大量失败（75/303），逐字符投递反而"基本能过"。
2. `_hold_length()` 用 hex 正则匹配半截占位符 → 占位符嵌在 JSON 里时
   半截 token 后跟 `"` 等结构字符，正则失配，于是"该挂起"被判成"普通文本"，
   半截占位符直接发给客户端，不可逆。
3. `stream` 回调返回 `b""` → 被 chunked 编码当成**零长度块 = 消息结束**，
   客户端只收到开头 `data: `（实测 out 从 129 字符塌到 6）。
4. `stream` 回调返回 `None` → mitmproxy 里 `for chunk in None` 抛 TypeError，
   流断在中间，客户端读超时（实测 roundtrip 8/8 → 6/8，两个 case 都是
   TimeoutError）。**正确答案是空列表**。

因此下面的用例全部围绕"返回值的语义"和"挂起边界"写，不测引擎能力。
"""
from __future__ import annotations

import pytest

from _deps import require_cryptography

# 同 test_mitm_adapter：缺 cryptography 时跳过整个模块，不要让 collection 中断。
require_cryptography()

from redact_audit._synthetic import SK  # noqa: E402
from redact_audit.adapters.mitmproxy_adapter import (  # noqa: E402
    _TOKEN_FULL_LEN,
    _TOKEN_START,
    _ChunkRestorer,
    _hold_length,
)

TOKEN = "{{Redact:" + "a" * 64 + "}}"


def fake_restore(text: str) -> str:
    """把完整占位符换回密钥；半截占位符原样留着（真实引擎也是这样）。"""
    return text.replace(TOKEN, SK)


# ── _hold_length：挂起边界 ──────────────────────────────────────
def test_hold_length_zero_for_plain_text():
    assert _hold_length("hello world") == 0


def test_hold_length_holds_partial_token():
    """占位符没收全就整段挂起，长度按缓冲区末尾算。"""
    buf = f"key is {_TOKEN_START}abc123"
    assert _hold_length(buf) == len(_TOKEN_START) + 6


def test_hold_length_releases_complete_token():
    """占位符收全（后面已有 `}}`）就不再挂起。"""
    assert _hold_length(f"key is {TOKEN} done") == 0


def test_hold_length_holds_single_open_brace():
    """末尾单个 `{` 必须挂 1 字符——它可能是 `{{` 的前半。

    这是回归防线：实测切点落在两个 `{` 之间时（split@56），chunk1 尾是
    `"key is {"`、chunk2 头是 `"{Redact:a868..."`。不挂这 1 个字符，
    两半永远拼不回来，占位符就永久漏在客户端。
    """
    assert _hold_length("key is {") == 1


def test_hold_length_holds_unclosed_double_brace():
    """`{{` 之后没有 `}}` 就整段挂起，哪怕后面已经有普通文字。

    `"key is {{ done"` 看起来像"普通文本里有个 `{{`"，但那 7 个字符
    （`{{ done`）也可能是占位符的前半——只有 `}}` 才能证明它不是。
    宁可多挂：挂起一定会在 flush 时吐出，提前发出则不可逆。
    """
    assert _hold_length("key is {{") == 2
    assert _hold_length("key is {{ done") == 7


def test_hold_length_releases_after_closing_braces():
    """出现 `}}` 之后才放开——这时才能确认前面的 `{{` 是完整占位符。"""
    assert _hold_length("key is {{abc}} done") == 0


def test_hold_length_survives_json_trailing_char():
    """半截占位符后面跟 JSON 结构字符时仍要挂起。

    这是 bug 2 的核心：`...{{Redact:aaa"}` 里，按 `[0-9a-f]{0,64}` 匹配
    会在 `"` 上失配，于是被判成"普通文本"，半截 token 直接发出。
    正确做法只看"最后一个 `{{` 之后有没有 `}}`"，不猜 token 内容。
    """
    buf = '{"content":"key is {{Redact:aaa'
    assert _hold_length(buf) > 0


# ── _ChunkRestorer：增量还原 ────────────────────────────────────
def _drive(chunks: list[str], restore=fake_restore) -> str:
    r = _ChunkRestorer(restore)
    out = "".join(r.feed(c.encode()).decode() for c in chunks)
    out += r.flush().decode()
    return out


def test_restorer_whole_chunk():
    text = f"key is {TOKEN} done"
    assert _drive([text]) == f"key is {SK} done"


def test_restorer_split_inside_token():
    text = f"key is {TOKEN} done"
    cut = text.index(_TOKEN_START) + 10
    assert _drive([text[:cut], text[cut:]]) == f"key is {SK} done"


def test_restorer_per_char():
    """逐字符投递：最严的边界条件。"""
    text = f"key is {TOKEN} done"
    assert _drive(list(text)) == f"key is {SK} done"


def test_restorer_split_between_braces():
    """切点落在两个 `{` 之间（bug 2 的原始现场）。"""
    text = f"key is {TOKEN} done"
    cut = text.index(_TOKEN_START) + 1
    assert _drive([text[:cut], text[cut:]]) == f"key is {SK} done"


def test_restorer_no_duplicate_emit():
    """挂起过的字节不能被重复拼入（bug 1 的原始症状）。

    bug 1 时 `feed()` 挂起分支只设 `_tail` 不清 `_buf`，下一轮
    `_buf += _tail + chunk` 把已发出的部分又拼一遍，输出比输入长。
    这里逐字符跑一段带占位符的文本，长度必须严格相等。
    """
    text = f"a{TOKEN}b" * 3
    out = _drive(list(text))
    assert len(out) == len(f"a{SK}b" * 3), f"长度不符，说明有重复拼入: {len(out)}"
    assert out == f"a{SK}b" * 3


def test_restorer_flush_releases_pending():
    """流结束时挂起的尾部必须吐出，不能吞掉。"""
    r = _ChunkRestorer(fake_restore)
    r.feed(b"tail {{Redact:abc")
    tail = r.flush()
    assert tail, "flush 没有吐出挂起内容"


def test_restorer_flush_empty_when_nothing_pending():
    r = _ChunkRestorer(fake_restore)
    r.feed(b"plain text")
    assert r.flush() == b""


def test_restorer_emits_unrestorable_token_as_is():
    """还原不了就原样发出——吞掉会让完整性测试误判"没泄漏"。"""
    r = _ChunkRestorer(lambda s: s)  # 引擎什么都不做
    out = r.feed(TOKEN.encode()) + r.flush()
    assert TOKEN.encode() in out, "不可还原的占位符被静默吞掉了"


# ── stream 回调返回值语义（bug 3 / bug 4）────────────────────────
def test_stream_callback_returns_list_not_empty_bytes():
    """回调必须返回 list；`b""` 会被 chunked 当成消息结束。

    依据 mitmproxy/proxy/layers/http/__init__.py:447-456：
        if isinstance(chunks, bytes): chunks = [chunks]
        for chunk in chunks: yield SendHttp(ResponseData(...))
    `b""` → `[b""]` → 写一个零长度块 → 客户端认为 body 到此为止。
    """
    from redact_audit.adapters.mitmproxy_adapter import _RedactAddon

    addon = _RedactAddon.__new__(_RedactAddon)  # 不跑 __init__，只取回调逻辑
    addon.stream_used = False
    addon.responses = 0

    # 用一个只做恒等还原的假引擎，直接驱动 responseheaders 里那段闭包
    class _Engine:
        def restore(self, text: str) -> str:
            return text

    addon._engine = _Engine()

    class _Headers(dict):
        def pop(self, k, default=None):
            return super().pop(k, default)

    class _Resp:
        headers = _Headers({"Content-Length": "10"})
        stream = False

    class _Flow:
        response = _Resp()

    flow = _Flow()
    addon.responseheaders(flow)
    cb = flow.response.stream
    assert callable(cb), "responseheaders 没挂上 stream 回调"

    # 正常块：有内容时给 list[bytes]
    got = cb(b"hello")
    assert isinstance(got, list), f"必须返回 list，实际 {type(got)}"
    assert got == [b"hello"]

    # 关键：无内容时必须给 []，不能给 b""（消息结束）也不能给 None（TypeError）
    empty = cb(b"")
    assert isinstance(empty, list), f"结束信号必须返回 list，实际 {type(empty)}"
    assert empty == [], f"无内容时应为空列表，实际 {empty!r}"
