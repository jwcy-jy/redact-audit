"""按**已知向量集**的字面量反查擦除。

## 为什么形状规则不够

`report/sanitize.py` 的 `_PATTERNS` 是按"凭据长什么样"写的，它对**没长成那个形状**
的样本无能为力。实测：拿仓库自带向量集跑一遍 `scrub_text()`，33 条真阳性里有 7 条
原样留下——

- ``tp-generic-assign``：40 字符纯字母数字，没有任何前缀，任何前缀规则都抓不到
- ``tp-email``：``zhangsan.test@example.com``，当时连 email 规则都没有
- ``tp-slack-webhook``：webhook URL 不是 ``xox?-`` 那种 token
- ``tp-sendgrid``：只有一段 ``SG.<66>``，规则要求两段
- ``tp-twilio``：``SK`` + 32 hex，既不是 ``sk-`` 也不是 ``sk_live_``
- ``tp-jwt``：首段是 ``eyT`` 不是 ``eyJ``
- ``tp-bank-unionpay``：19 位，卡号规则只认 16 位

后五条可以用放宽形状覆盖，前两条（无前缀长串、邮箱）只能靠"我知道这个字面量是样本"
来擦。而"我知道"这件事，向量集本身就写着 —— 每条真阳性都带 ``secret`` 字段。

## 做法

读 ``runners.vectors.load_positives()``，取出每条 ``secret``，**按长度降序**做字面量
替换。降序是必须的：短串先替换会把长串切成两半，剩下那半截照样泄漏。

## 边界

- 向量集读不到（没生成且生成失败、用户 ``REDACT_AUDIT_VECTORS`` 指向空目录）时
  **静默降级为纯形状规则**。报告不能因为向量缺失就写不出来。
- 只收长度 ≥ ``_MIN_LEN`` 的 secret：太短的串（例如 4 字符）在报告正文里可能作为
  普通单词出现，字面量替换会误伤一大片。
- 这是"已知样本"的兜底，不替代形状规则 —— 用户拿自己的向量集跑审计时，这里一条
  都命中不了，全靠形状规则。
"""
from __future__ import annotations

import functools

# 短于这个长度的 secret 不做字面量替换：报告里可能作为普通词出现，误伤面太大。
_MIN_LEN = 12


@functools.lru_cache(maxsize=1)
def known_secrets() -> tuple[str, ...]:
    """已知真阳性的 ``secret`` 字面量，按长度降序（长串优先替换）。

    读不到向量集时返回空元组，绝不抛异常 —— 调用方是报告落盘路径。
    """
    try:
        from ..runners.vectors import load_positives

        items = load_positives()
    except Exception:
        # VectorsMissing / JSON 坏了 / 权限不足 —— 全部降级，不让报告写不出来。
        return ()
    found = set()
    for v in items:
        s = v.get("secret")
        if isinstance(s, str) and len(s) >= _MIN_LEN:
            found.add(s)
    return tuple(sorted(found, key=lambda s: (-len(s), s)))


def reset_cache() -> None:
    """清掉缓存。向量集被重新生成后，同进程内需要重新读一次。"""
    known_secrets.cache_clear()


def scrub_known(text: str) -> str:
    """把文本里出现的已知样本字面量换成 ``<redacted:known:N chars>``。"""
    if not text or not isinstance(text, str):
        return text
    try:
        secrets = known_secrets()
    except Exception:
        # 双保险：known_secrets() 内部已经吞了 load_positives 的异常，但调用方是
        # 报告落盘路径 —— 这里再兜一次，任何意外都不该让报告写不出来。
        return text
    if not secrets:
        return text
    out = text
    for s in secrets:
        if s in out:
            out = out.replace(s, f"<redacted:known:{len(s)} chars>")
    return out


__all__ = ["known_secrets", "reset_cache", "scrub_known"]
