"""结果文件脱敏：让审计产物本身不再是一份"泄露凭据的文件"。

## 为什么需要这一层

审计的结论必须能说明"哪个引擎漏了哪种密钥"，所以结果里天然会出现**样本原文**：

- `detect.failures[i].missed` —— 引擎没检出来的那条样本
- `integrity.cases[i].leaked` —— 没遮住、原样漏出去的片段
- `rehydrate.cases[i].error` —— 还原失败时的上下文

这些东西留在本机 `out/` 里没问题，但**一旦提交进仓库或贴进 Issue 就变了性质**：
读者会看到一串形似真实密钥的字符串，GitHub 的 push protection 也会直接拦。
把结果目录加进 `.gitignore` 只挡住了第一条路径，贴日志、发 issue、附证据都绕得过去。

## 做法

按**形状**匹配，把命中的字面量换成 `<redacted:N 字符>`。
保留长度而不保留内容：报告要讲的是"53 字符的 key 漏了"，
这个数字对结论有用，那串字符对结论没用。

PII（手机号、身份证、卡号）同样处理 —— 它们不是凭据，但一样不该进仓库。

## 边界

这是**兜底**，不是替代。样本本身仍应在源码里碎片化拼装
（见 `redact_audit/_synthetic.py`），否则源码树先被拦，轮不到这里。
"""
from __future__ import annotations

import re

# 顺序有意义：先长后短，避免 PEM 头被单个 token 规则先切碎。
# 每条都只匹配**形状**，不匹配具体样本 —— 加新向量不需要改这里。
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # ── 私钥块：连正文一起吃掉，否则正文会单独命中下面的 base64 规则 ──
    ("pem", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.S)),
    ("pem-head", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    # ── 各家 key 前缀 ──
    ("openai", re.compile(r"sk-(?:proj-|ant-[a-z0-9]+-|live-|test-)?[A-Za-z0-9_\-]{16,}")),
    ("github", re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}")),
    ("gitlab", re.compile(r"gl(?:pat|dt|rt|ptt|ft|imt|soat|cbt|agent)-[A-Za-z0-9_\-]{16,}")),
    ("aws", re.compile(r"(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{12,}")),
    ("aliyun", re.compile(r"LTAI[A-Za-z0-9]{12,}")),
    ("slack", re.compile(r"xox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("npm", re.compile(r"npm_[A-Za-z0-9]{30,}")),
    ("sendgrid", re.compile(r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")),
    ("shopify", re.compile(r"shp(?:at|ca|pa|ss)_[A-Za-z0-9]{16,}")),
    ("stripe", re.compile(r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("huggingface", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("perplexity", re.compile(r"pplx-[A-Za-z0-9]{20,}")),
    ("digitalocean", re.compile(r"dop_v1_[A-Za-z0-9]{32,}")),
    ("generic-key", re.compile(r"\bkey-[A-Za-z0-9]{20,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    # ── 连接串里的口令（只吃口令那一段，保留 host/user 便于读报告）──
    ("db-url", re.compile(
        r"(?<=://)[^:/@\s]{1,64}:(?P<pw>[^@\s]{1,128})(?=@)", re.I)),
    # ── PII ──
    ("cn-id", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
    ("cn-phone", re.compile(r"(?<!\d)(?:\+?86)?1[3-9]\d{9}(?!\d)")),
    ("card", re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}\d{4}(?!\d)")),
)


def _mask(kind: str, s: str) -> str:
    return f"<redacted:{kind}:{len(s)} chars>"


def scrub_text(text: str) -> str:
    """把一段文本里所有凭据/PII 形状换成 `<redacted:类型:N 字符>`。"""
    if not text or not isinstance(text, str):
        return text
    out = text
    for kind, pat in _PATTERNS:
        if kind == "db-url":
            # 只替换捕获组里的口令，避免把 user:host 一起抹掉
            def _pw(m: re.Match[str]) -> str:
                return ":" + _mask("password", m.group("pw"))
            out = pat.sub(_pw, out)
        else:
            out = pat.sub(lambda m, k=kind: _mask(k, m.group(0)), out)
    return out


def scrub(obj):
    """递归脱敏：dict / list / str，其余原样返回。"""
    if isinstance(obj, str):
        return scrub_text(obj)
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub(v) for v in obj]
    return obj


__all__ = ["scrub", "scrub_text"]
