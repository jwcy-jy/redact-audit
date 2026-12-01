"""分片安全（SPG-FRAG-1）— 流式响应在任意字节边界被切断后必须能完整还原。

这是流式网关最容易崩的地方：占位符 ``{{Redact:<64hex>}}`` 有 74 字符，
SSE 传输层按 TCP 分段到达时几乎一定会被切开。若引擎"看到不完整的占位符就
先吐出去"，客户端会看到半截占位符，且**原文永远补不回来**。

判据（严格）：
1. 任意二段切分点 → 全部还原出完整原文
2. 逐字符投递 → 同上
3. 还原结果里不得残留任何 ``{{Redact:`` 前缀或孤立 ``}}``

**``ok`` 是三态，不是布尔。** 这是本模块最容易写错的地方：

- ``True``  —— 真跑了，全过
- ``False`` —— 真跑了，有切分点失败（例：guard 的 95 个点全败）
- ``None``  —— **一个切分点都没跑**（引擎没有 ``restore_stream()``，
              或脱敏根本没生效导致没有占位符可分片）

把 ``None`` 写成 ``False`` 会把"这个引擎没有流式能力"报成"它的流式实现有 bug"，
读者据此得出的结论完全相反。同理 ``splits=0`` 时也不该显示成"0/0 失败"。
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..adapters.base import Adapter


@dataclass
class FragOutcome:
    id: str
    ok: bool | None            # 三态：True 全过 / False 有失败 / None 未测
    splits: int = 0
    failures: int = 0
    first_failure: str = ""
    leftover: int = 0
    note: str = ""
    error: str | None = None
    # 非空表示**这项没测**（而不是测了失败）。与 error 分开：error 是跑了但崩了，
    # skip 是根本没开始。两者在报告里的含义完全相反。
    skip: str = ""


def _has_leftover(text: str) -> bool:
    return "{{Redact:" in text or "{{Redact" in text


def run_split_matrix(
    adapter: Adapter,
    text: str,
    *,
    case_id: str = "frag",
    must_vanish: list[str] | None = None,
    note: str = "",
) -> FragOutcome:
    """对 text 做所有二段切分，逐点验证还原完整性。

    ``ok=None``（未测）有三种成因，**判定顺序有讲究**，先判的优先：

    1. **脱敏没生效**（输出里还有明文）—— 测试的前置条件就不成立。
       放在最前面，因为它是最根本的原因：分片有没有 bug 已经无关紧要，
       这个引擎连遮都没遮住。
    2. **没有流式还原能力**（``capabilities()["streaming"]`` 为假，或
       ``restore_stream()`` 抛 ``NotImplementedError``）—— 能力缺失，
       不是实现 bug。用能力声明做闸门，而不是去猜占位符长什么样：
       固定占位符（guard 的 ``[REDACTED:api-key]``）同样会被切断，
       它的问题不在"没有可变 token"，而在"根本没有还原能力"。
    3. **输出里没有任何占位符** —— 脱敏确实生效了但没留下可切的标记，
       这种引擎不存在"半截 token"这一失效模式。
    """
    must_vanish = must_vanish or []
    try:
        red = adapter.redact(text)
    except Exception as e:
        return FragOutcome(case_id, False, note=note,
                           error=f"redact failed: {type(e).__name__}: {e}")

    if must_vanish and any(m in red for m in must_vanish):
        # 脱敏没生效：不是分片失败，是**前置条件没满足**。
        # 记成 False 会让 cf-proxy 这类"根本没遮"的引擎看起来"分片实现有 bug"。
        #
        # skip 文案里只写**位置**不写明文：这条消息会进 compare.json / 报告，
        # 一旦带上完整密钥，结果文件本身就变成了"泄露凭据的文件"，
        # 既过不了 GitHub push protection，也违背了本项目的立论。
        leaked = next(m for m in must_vanish if m in red)
        at = red.find(leaked)
        return FragOutcome(
            case_id, None, note=note,
            skip=f"脱敏未生效：输出里仍含明文（{len(leaked)} 字符，起始于偏移 {at}），"
                 f"分片无从谈起",
        )

    if not adapter.capabilities().get("streaming", False):
        return FragOutcome(
            case_id, None, note=note,
            skip="引擎声明不支持流式还原（capabilities.streaming=False），"
                 "分片安全不适用；这是能力缺失，不是实现缺陷",
        )

    if "{{Redact:" not in red and "[REDACTED" not in red:
        return FragOutcome(
            case_id, None, note=note,
            skip="脱敏后输出里没有任何占位符，本引擎不存在 token 被切断的失效模式",
        )

    failures = 0
    first = ""
    leftover = 0
    n = 0
    unsupported = ""
    for i in range(len(red) + 1):
        n += 1
        chunks = [red[:i], red[i:]]
        try:
            back = adapter.restore_stream(chunks)
        except NotImplementedError as e:
            # 能力声明说支持、实现却抛 NotImplementedError：两边打架。
            # 按"未测"处理但把矛盾记下来 —— 这是适配器自己的 bug，不是被测引擎的。
            if not unsupported:
                unsupported = str(e) or "restore_stream() 未实现"
            continue
        except Exception as e:
            failures += 1
            if not first:
                first = f"split@{i}: {type(e).__name__}: {e}"
            continue
        if back != text:
            failures += 1
            if not first:
                got = back[:60].replace("\n", "\\n")
                first = f"split@{i}: got {got!r}"
        if _has_leftover(back):
            leftover += 1

    if unsupported and failures == 0:
        return FragOutcome(case_id, None, 0, 0, "", 0, note,
                           skip=f"引擎不支持流式还原：{unsupported}")

    return FragOutcome(case_id, failures == 0 and leftover == 0, n, failures,
                       first, leftover, note)


def run_per_char(adapter: Adapter, text: str, *, case_id: str = "frag-per-char",
                 must_vanish: list[str] | None = None, note: str = "") -> FragOutcome:
    must_vanish = must_vanish or []
    try:
        red = adapter.redact(text)
    except Exception as e:
        return FragOutcome(case_id, False, note=note,
                           error=f"redact failed: {type(e).__name__}: {e}")

    if must_vanish and any(m in red for m in must_vanish):
        return FragOutcome(case_id, None, note=note,
                           skip="脱敏未生效：输出里仍含明文，逐字符投递无从谈起")
    # 能力声明优先于占位符形态：guard 用固定占位符 [REDACTED:api-key]，
    # 它同样会被逐字符切开，真正的原因是"没有还原能力"而不是"没有可变 token"。
    if not adapter.capabilities().get("streaming", False):
        return FragOutcome(
            case_id, None, note=note,
            skip="引擎声明不支持流式还原（capabilities.streaming=False），"
                 "逐字符投递不适用；这是能力缺失，不是实现缺陷",
        )
    if "{{Redact:" not in red:
        return FragOutcome(case_id, None, note=note,
                           skip="输出里没有可变占位符，本引擎不存在 token 被切断的失效模式")

    try:
        back = adapter.restore_stream(list(red))
    except NotImplementedError as e:
        return FragOutcome(case_id, None, note=note,
                           skip=f"引擎不支持流式还原：{e or 'restore_stream() 未实现'}")
    except Exception as e:
        return FragOutcome(case_id, False, note=note,
                           error=f"{type(e).__name__}: {e}")

    ok = back == text and not _has_leftover(back)
    return FragOutcome(case_id, ok, len(red), 0 if ok else 1,
                       "" if ok else f"got {back[:60]!r}",
                       1 if _has_leftover(back) else 0, note)
