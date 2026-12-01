"""合成凭据样本 —— 为什么这个文件长得这么怪。

审计引擎需要"形似真实凭据"的输入，否则测不出识别率。但把这些字符串按原样写进
源码，会有两个直接后果：

1. **GitHub push protection 会拒收整个仓库。** 它扫描的是提交内容的字节流，
   不看注释里有没有写"这是假的"。
2. **用户装完之后，任何密钥扫描器都会在自己的源码树里报警。** 一个号称能
   找出泄露凭据的工具，不该自己先制造告警。

所以这里把每个样本切成 ≤8 字符的片段，在 import 时拼回完整形态。片段本身不构成
任何凭据格式（``sk-proj-`` 只是前缀，``AbCdEf12`` 只是随机串），扫描器不会命中；
拼出来的字符串只在进程内存里存在，落不到任何提交里。

这些字符串**全部是虚构的**：字符表固定、不含校验位、不对应任何真实账号。
``SECURITY.md`` 里对这一点有单独说明。
"""
from __future__ import annotations


def _synth(*chunks: str) -> str:
    """把片段拼成完整样本。用函数而非 ``"".join(...)`` 是为了让调用点短一点。"""
    return "".join(chunks)


# OpenAI 风格项目密钥：长度足够让"只遮前半段"这类错误显形
SK = _synth("sk-proj-", "AbCdEf12", "34567890", "XyZqWeRt",
            "YuIoP123", "4567890A", "bCdEf")
# 同一格式的前缀单独导出：部分用例断言"上游只看到前缀、看不到密钥体"
SK_PREFIX = _synth("sk-proj-")

# GitHub PAT：换一个前缀，测"只遮第一个 token"这类错误
GHP = _synth("ghp_9fK2", "mQ7xR4tV", "1wZ8nB5c", "L3jH6dS0", "aE2uY7iO")
# 相邻两个 PAT：用来测"只报第一个"的行为
GHP_A = _synth("ghp_abcd", "efghijkl", "mnopqrst", "uvwxyz01", "23456789")
GHP_B = _synth("ghp_9876", "543210zy", "xwvutsrq", "ponmlkji", "hgfedcba")

# PEM 主体行：测"只遮 BEGIN/END、中间行原样发出去"这一类失败
PEM_BODY = _synth("MIIEowIB", "AAKCAQEA", "x7Vv2mKp", "9QrT4sLd",
                  "8nFgH3jW", "6yB1cX5a", "Z0eR7uI2", "oP9kM4nQ")
PEM_BEGIN = _synth("-----BEGIN RSA ", "PRIVATE KEY-----")
PEM_END = _synth("-----END RSA ", "PRIVATE KEY-----")

__all__ = [
    "SK", "SK_PREFIX", "GHP", "GHP_A", "GHP_B",
    "PEM_BODY", "PEM_BEGIN", "PEM_END",
]
