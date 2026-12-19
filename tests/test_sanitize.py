"""报告脱敏的回归测试。

这个文件存在的原因是一次实测：拿仓库自带的 33 条真阳性喂 `scrub_text()`，
**7 条 secret 原样留下**，其中 6 条已经随基线 JSON 提交进了公开仓库
（合计 33 处明文）。一个"审计脱敏网关"的工具，自己的报告在漏凭据，
这件事比任何单项指标都严重。

所以这里的断言是**穷举式**的：不是"抽查几条能不能遮住"，而是
"每一条真阳性的 secret 都必须消失"。加新向量时自动被覆盖。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from redact_audit.report import known_secrets
from redact_audit.report.sanitize import scrub, scrub_text
from redact_audit.runners import vectors


@pytest.fixture(scope="module")
def positives():
    return vectors.load_positives()


@pytest.fixture(scope="module")
def secrets(positives):
    return [v["secret"] for v in positives if v.get("secret")]


# ── 穷举：每条真阳性的 secret 都必须被遮住 ──────────────────────────────

def test_every_positive_secret_is_scrubbed(secrets):
    """33 条真阳性逐条断言。这条挂了就是报告在泄漏。"""
    leaked = []
    for s in secrets:
        out = scrub_text(s)
        if s in out:
            leaked.append((s[:24] + "…", len(s)))
    assert not leaked, f"{len(leaked)} 条 secret 没被遮住：{leaked}"


def test_secret_survives_inside_a_sentence(secrets):
    """真实场景不是裸串，而是嵌在一句话里（`missed` 字段就是这样）。"""
    leaked = []
    for s in secrets:
        text = f'{{"missed": ["{s}"], "detail": "covered by kinds=none"}}'
        if s in scrub_text(text):
            leaked.append(len(s))
    assert not leaked, f"{len(leaked)} 条 secret 在 JSON 上下文里漏了：{leaked}"


def test_scrub_recurses_into_nested_structure(secrets):
    """`scrub()` 要能钻进 detect.failures[].missed[] 这种嵌套。"""
    sample = secrets[0]
    obj = {"detect": {"failures": [{"id": "x", "missed": [sample]}]}}
    dumped = json.dumps(scrub(obj), ensure_ascii=False)
    assert sample not in dumped


# ── 形状规则：每条都是当初实测漏掉的那一类 ─────────────────────────────

@pytest.mark.parametrize("text,kind", [
    # 无 email 规则 -> 现在有
    ("zhangsan.test@example.com", "email"),
    # 19 位银联，且过不了 Luhn
    ("6222020200112233446", "card-unionpay"),
    # webhook URL：token 在 path 里，前缀规则抓不到
    ("https://hooks.slack.com/services/F8VV2xjCnzvz/d8hO3mvRFbzupZJn48DPn5UcxeX1auG",
     "webhook"),
    # 单段 SG（规则原本要求两段）
    ("SG.Ryvr2GhlShhmeZV_R2gMwNRxovC14Hqrjz16A8eXXJg5tfiL8vA7orfo1hXLnqe3ye",
     "sendgrid"),
    # SK + 32 hex：既不是 sk- 也不是 sk_live_
    ("SK99B456b93A27e713699d894ef560044F", "twilio"),
    # 首段 eyT 不是 eyJ，各段也不足 10
    ("eyTDAoQNCvMKjjzvHFb5ss.eyScv057EnOpIKZhEreZc1.IFsFsM94XuwyDecOD4pf6nb2",
     "jwt"),
    # 16 位标准卡
    ("4111111111111111", "card"),
    # 身份证 / 手机号
    ("110101199003074477", "cn-id"),
    ("13800138000", "cn-phone"),
    # 各家前缀
    ("AKIAJPJOMKEFOIUC5LGT", "aws"),
    ("ghp_8xvS6abcdefghijklmnopqrstuvwxyz012345", "github"),
    ("npm_abcdefghijklmnopqrstuvwxyz0123456789", "npm"),
])
def test_shape_rule_masks(text, kind):
    out = scrub_text(text)
    assert text not in out
    assert out == f"<redacted:{kind}:{len(text)} chars>"


def test_db_url_only_masks_password():
    """连接串只吃口令，host/user 要留着 —— 报告要能说清"哪台库"。"""
    out = scrub_text("postgres://admin:hunter2hunter2@db.internal:5432/prod")
    assert "admin" in out and "db.internal:5432/prod" in out
    assert "hunter2hunter2" not in out


def test_unionpay_runs_before_16_digit_card():
    """19 位银联若先被 16 位规则吃掉，会剩 3 位数字在正文里。"""
    out = scrub_text("6222020200112233446")
    assert "3344" not in out and "6222" not in out
    assert "card-unionpay" in out


# ── 负例：不能把报告里正常的东西也遮了 ─────────────────────────────────

@pytest.mark.parametrize("text", [
    # 内容哈希是 sha256：纯小写十六进制，long-secret 必须放过它
    "0493fcaed52f2f3782a256b789a7354bd1aff14a5b05cef8ee1db5e2c1299ae5",
    "hello world",
    "redact_audit/report/sanitize.py",
    "0.1.1",
    "2026-12-01T17:00:37",
    "脱敏网关审计报告",
    # 单一字符类别的长串都不该被当成密钥
    "abcdefghijklmnopqrstuvwxyzabcdefgh",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGH",
    "12345678901234567890123456789012",
    "content-security-policy-report-only",
])
def test_benign_text_is_untouched(text):
    assert scrub_text(text) == text


def test_empty_and_none_are_safe():
    assert scrub_text("") == ""
    assert scrub("") == ""
    assert scrub(None) is None
    assert scrub(123) == 123


# ── 降级：向量集读不到时不能把报告写崩 ─────────────────────────────────

def test_scrub_known_degrades_with_warning(monkeypatch):
    """向量集缺失/损坏时，`scrub_known` 返回原文、发警告，而不是抛异常或静默。"""
    def boom():
        raise RuntimeError("no vectors")

    known_secrets.reset_cache()
    monkeypatch.setattr(known_secrets, "known_secrets", boom)
    try:
        with pytest.warns(RuntimeWarning, match="degraded to shape rules only"):
            assert known_secrets.scrub_known("anything at all") == "anything at all"
    finally:
        monkeypatch.undo()
        known_secrets.reset_cache()


# ── 已提交的基线：磁盘上的字节里必须零明文 ────────────────────────────

def test_committed_baselines_have_no_plaintext(secrets):
    """6 份基线曾含 33 处明文。

    这里查的是**磁盘上的原始字节**，不是"再 scrub 一遍之后"。

    早先这版写的是 `json.dumps(scrub(data))` 再查 —— 那测的是 scrub 能不能
    擦干净，而不是仓库里到底干不干净。两个问题都真存在时它会变绿：
    文件里躺着明文，测试却因为自己顺手擦了而通过。要守的是"仓库里没有"，
    所以必须读原文。
    """
    base = Path(__file__).resolve().parent.parent / "redact_audit" / "data" / "baseline"
    files = sorted(base.rglob("*.json"))
    assert files, "基线目录不该是空的"

    offenders = {}
    for p in files:
        raw = p.read_text(encoding="utf-8")
        hits = [s for s in secrets if s in raw]
        if hits:
            offenders[str(p.relative_to(base))] = len(hits)
    assert not offenders, f"基线里还有明文：{offenders}"
