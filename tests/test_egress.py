"""EGRESS-1 回归测试。

这些测试跑真实 socket、真实 TLS，比 P1 的纯函数测试慢，但它们是
"上游到底收到了什么"的唯一证据来源。

三条必须守住的：
1. 对照组必须泄漏（否则链路不可信）
2. 全遮必须零泄漏
3. 部分遮蔽必须被抓到（这类最危险：客户端 200、日志说已脱敏，明文已出去）
"""
from __future__ import annotations

import pytest

from _deps import require_cryptography

# egress.run() 要签临时证书起真 TLS，缺 cryptography 时整个模块跳过。
require_cryptography()

from redact_audit._synthetic import SK_PREFIX  # noqa: E402
from redact_audit.runners import egress  # noqa: E402


@pytest.fixture(scope="module")
def score():
    """整套 EGRESS-1 只跑一次——每个用例都要起三次握手，别重复跑。"""
    return egress.run()


def test_control_leaks_by_design(score):
    """对照组：纯转发时明文必须到达上游。"""
    ctl = [o for o in score.outcomes if o.kind == "control"]
    assert ctl, "缺少对照组"
    assert all(o.ok for o in ctl), f"对照组失效: {[(o.id, o.error) for o in ctl]}"
    assert score.control_ok is True


def test_full_redact_has_zero_leak(score):
    """全遮：上游一个字符都看不到。"""
    full = [o for o in score.outcomes if o.kind == "full-redact"]
    assert len(full) == 2
    for o in full:
        assert o.ok, f"{o.id} 泄漏 {o.leaked_chars} 字符: {o.leaked_text!r}"
        assert o.leaked_chars == 0
        assert o.coverage == 1.0


def test_partial_redaction_is_caught(score):
    """部分遮蔽必须全部被抓到——这是这套测试存在的理由。"""
    part = [o for o in score.outcomes if o.kind == "partial"]
    assert len(part) == 3
    for o in part:
        assert not o.ok, f"{o.id} 应被判失败却通过了"
        assert o.leaked_chars > 0
        assert o.leaked_text, "判失败必须给出泄漏片段"


def test_prefix_leak_names_the_prefix(score):
    """前缀泄漏要能指认出泄漏的正是前缀。"""
    o = next(x for x in score.outcomes if x.id == "egress-partial-prefix")
    assert o.leaked_text == SK_PREFIX
    assert o.leaked_chars == len(SK_PREFIX)


def test_tail_leak_names_the_tail(score):
    """尾部泄漏要能指认出泄漏的正是尾巴。"""
    o = next(x for x in score.outcomes if x.id == "egress-partial-tail")
    assert o.leaked_text == "7890AbCdEf"
    assert o.leaked_chars == 10


def test_first_only_leaks_whole_second_key(score):
    """只遮第一个 → 第二个密钥整体泄漏。"""
    o = next(x for x in score.outcomes if x.id == "egress-partial-first-only")
    assert o.leaked_text == egress.GHP
    assert o.leaked_chars == len(egress.GHP)


def test_coincidence_filter_does_not_flag_phone(score):
    """SK 里含 1234567890，正文里的手机号不应被误判成泄漏。"""
    o = next(x for x in score.outcomes if x.id == "egress-full-multi")
    assert "13812345678" not in o.leaked_text
    assert o.ok


def test_leaked_in_rejects_short_coincidence():
    """少于 MIN_RUN 字符的巧合不算泄漏。"""
    body = "some text with 'ro' inside"
    leaked, total, frag = egress._leaked_in(body, [egress.SK], "x")
    assert leaked == 0, f"2 字符巧合被误判为泄漏: {frag!r}"


def test_leaked_in_detects_full_secret():
    """整体存活必须报满长度。"""
    body = f"key={egress.SK}"
    leaked, total, frag = egress._leaked_in(body, [egress.SK], f"key={egress.SK}")
    assert leaked == len(egress.SK)
    assert frag == egress.SK
