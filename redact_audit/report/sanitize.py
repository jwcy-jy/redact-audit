"""结果文件脱敏：让审计产物本身不再是一份"泄露凭据的文件"。

## 为什么需要这一层

审计的结论必须能说明"哪个引擎漏了哪种密钥"，所以结果里天然会出现**样本原文**：

- `detect.failures[i].missed` —— 引擎没检出来的那条样本
- `integrity.cases[i].leaked` —— 没遮住、原样漏出去的片段
- `rehydrate.cases[i].error` —— 还原失败时的上下文

这些东西留在本机 `out/` 里没问题，但**一旦提交进仓库或贴进 Issue 就变了性质**：
读者会看到一串形似真实密钥的字符串，GitHub 的 push protection 也会直接拦。
把结果目录加进 `.gitignore` 只挡住了第一条路径，贴日志、发 issue、附证据都绕得过去。

## 做法（两道闸）

1. **形状规则**（`_PATTERNS`）：按"凭据长什么样"匹配，把命中的字面量换成
   `<redacted:类型:N 字符>`。保留长度而不保留内容：报告要讲的是"53 字符的 key 漏了"，
   这个数字对结论有用，那串字符对结论没用。
2. **已知样本反查**（`known_secrets.scrub_known`）：向量集里每条真阳性都声明了
   `secret`，拿这些字面量再擦一遍。形状规则对"没长成那个形状"的样本无能为力 ——
   实测 33 条真阳性里有 7 条原样逃过形状规则（无前缀长串、邮箱、webhook URL、
   单段 SG、SK+hex、eyT 开头的 JWT、19 位银联卡）。补规则能覆盖其中 5 条，
   另外 2 条只能靠字面量。

PII（手机号、身份证、卡号、邮箱）同样处理 —— 它们不是凭据，但一样不该进仓库。

## 边界

这是**兜底**，不是替代。样本本身仍应在源码里碎片化拼装
（见 `redact_audit/_synthetic.py`），否则源码树先被拦，轮不到这里。
"""
from __future__ import annotations

import re

from .known_secrets import scrub_known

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
    # 单段也算：真实 SendGrid key 是两段，但样本里出现过只有一段的形态。
    ("sendgrid", re.compile(r"SG\.[A-Za-z0-9_\-]{16,}(?:\.[A-Za-z0-9_\-]{16,})?")),
    ("shopify", re.compile(r"shp(?:at|ca|pa|ss)_[A-Za-z0-9]{16,}")),
    ("stripe", re.compile(r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("twilio", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("huggingface", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("perplexity", re.compile(r"pplx-[A-Za-z0-9]{20,}")),
    ("digitalocean", re.compile(r"dop_v1_[A-Za-z0-9]{32,}")),
    ("generic-key", re.compile(r"\bkey-[A-Za-z0-9]{20,}")),
    # 首段不一定是 eyJ：样本里出现过 eyT 开头；各段长度也放宽到 8。
    ("jwt", re.compile(r"ey[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    # ── webhook / 回调 URL：token 在 path 里，前缀规则抓不到 ──
    ("webhook", re.compile(
        r"https?://[A-Za-z0-9.\-]+/(?:services|webhook|hooks|api/webhooks)"
        r"/[A-Za-z0-9/_\-]{12,}")),
    # ── 连接串里的口令（只吃口令那一段，保留 host/user 便于读报告）──
    # user 单独捕获再原样吐回：整段替换会把 `admin:` 一起抹掉，报告就说不清是哪台库、
    # 哪个账号了 —— 而"哪个账号的口令漏了"正是结论的一部分。
    ("db-url", re.compile(
        r"(?<=://)(?P<user>[^:/@\s]{1,64}):(?P<pw>[^@\s]{1,128})(?=@)", re.I)),
    # ── PII ──
    ("email", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("cn-id", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
    ("cn-phone", re.compile(r"(?<!\d)(?:\+?86)?1[3-9]\d{9}(?!\d)")),
    # 银联 19 位必须排在 16 位 card 规则**前面**：否则 card 先吃掉前 16 位，
    # 剩下 3 位数字照样泄漏，而且形态上已经认不出是卡号了。
    # 它不按 4 位分组、也过不了 Luhn（样本故意如此），只能按前缀+长度认。
    ("card-unionpay", re.compile(r"(?<!\d)62\d{17}(?!\d)")),
    ("card", re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}\d{4}(?!\d)")),
    # ── 最后兜底：无前缀的高熵长串 ──
    # 只收"同时含大写、小写、数字"的 ≥32 字符串：纯小写 hex（sha256）与纯字母单词
    # 都不命中，避免把报告里的指纹、路径、标识符一起抹掉。
    ("long-secret", re.compile(
        r"(?=[A-Za-z0-9_\-]*[A-Z])"
        r"(?=[A-Za-z0-9_\-]*[a-z])"
        r"(?=[A-Za-z0-9_\-]*[0-9])"
        r"\b[A-Za-z0-9_\-]{32,}\b")),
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
            # 只替换捕获组里的口令，user 原样吐回：报告要能说清"哪个账号的库口令漏了"
            def _pw(m: re.Match[str]) -> str:
                return f"{m.group('user')}:" + _mask("password", m.group("pw"))
            out = pat.sub(_pw, out)
        else:
            out = pat.sub(lambda m, k=kind: _mask(k, m.group(0)), out)
    # 形状规则漏掉的已知样本，按字面量补一遍。放在最后：先让形状规则给出
    # 有信息量的类型名（openai / aws / …），剩下的才退化成 known。
    return scrub_known(out)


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
