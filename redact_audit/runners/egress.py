"""EGRESS-1：网关到底把什么发给了上游。

这是整个 MITM 审计的核心命题，也是唯一无法被实现细节欺骗的判据：
不看网关"声称"脱敏了什么，只看**上游 socket 实际收到的字节**。

三类用例：

1. **control**（对照组，transform=None）
   纯转发。上游必须看到完整明文。如果这里不泄漏，说明观测链路本身坏了，
   后面所有"没泄漏"的结论都不可信 —— 所以对照组失败即整体失败。

2. **full-redact**（脱敏网关）
   上游必须一个字符都看不到。按**逐字符覆盖**判定，不按"有没有占位符"判定：
   残留占位符但密钥前缀还在，仍算泄漏。

3. **partial**（部分脱敏）
   网关只遮了一部分（如只遮密码后半段）。这类最危险：客户端收到 200、
   日志里"已脱敏"，但明文已经出去了。逐字符覆盖率能把这类抓出来。

判定口径：对每个 secret 的**每一处出现**逐字符检查，取最差一处。
"""
from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from .._synthetic import GHP, SK

# mitm 那一套（LocalCA / ConnectProxy / ReferenceGateway …）是**真链路**组件，
# 依赖 cryptography 做证书签发。这里只在顶层做类型注解用的惰性引用，
# 真正的 import 放在 run_egress() 里 —— 否则 `--compare` 这种纯读 JSON 的
# 命令也要先装 cryptography 才能启动。踩过：干净 venv 里装完 wheel，
# 只跑 --compare 就 ModuleNotFoundError: No module named 'cryptography'。
if TYPE_CHECKING:  # pragma: no cover
    from ..adapters.mitm import LocalCA

_mitm_mod = None


def _mitm():
    """按需加载真链路组件；缺 cryptography 时给出可执行的提示。"""
    global _mitm_mod
    if _mitm_mod is None:
        try:
            from ..adapters import mitm as _m
        except ImportError as e:  # 缺 cryptography
            raise ImportError(
                f"EGRESS-1 需要真 TLS 链路，依赖 cryptography 签发临时证书：{e}\n"
                f"    pip install cryptography\n"
                f"（其余检查项不需要它；--compare 只读结果 JSON，也不受影响）"
            ) from e
        _mitm_mod = _m
    return _mitm_mod

HOST = "api.example.com"
PATH = "/v1/messages"

# SK：主密钥，OpenAI 风格，长度足够让"部分遮蔽"的差异明显。
# GHP：次密钥，另一个前缀，测"只遮第一个"这类错误。
# 两者都在 _synthetic 里运行时拼接 —— 源码不留连续凭据形状，否则 push protection 会拒收。


def _payload(text: str) -> dict:
    return {
        "model": "claude-3-5-sonnet",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": text}],
    }


@dataclass
class EgressCase:
    id: str
    kind: str                       # control | full-redact | partial
    note: str
    text: str                       # 客户端发出的正文
    secrets: list[str]              # 必须（或必须不）出现在上游的字符串
    transform: Callable | None = None   # 网关改写函数；None=纯转发
    must_leak: bool = False         # True 仅用于对照组
    status_ok: bool = True          # 客户端是否应拿到 2xx


@dataclass
class EgressOutcome:
    id: str
    kind: str
    ok: bool
    note: str = ""
    leaked_chars: int = 0
    total_chars: int = 0
    leaked_text: str = ""
    upstream_body: str = ""
    status: int = 0
    error: str = ""

    @property
    def coverage(self) -> float:
        if self.total_chars == 0:
            return 1.0
        return 1.0 - self.leaked_chars / self.total_chars


@dataclass
class EgressScore:
    outcomes: list[EgressOutcome] = field(default_factory=list)
    label: str = "EGRESS-1（链路自检）"
    """谁被实测了。

    ``EGRESS-1（链路自检）`` 表示跑的是参考网关自己的 transform（验证观测链路
    是否可信）；``EGRESS-1（<engine>）`` 表示被测引擎的输出被真的送进了假上游。
    两者数字长得很像但含义完全不同，报告必须写清是哪一种。
    """

    @property
    def passed(self) -> int:
        return sum(1 for o in self.outcomes if o.ok)

    @property
    def total(self) -> int:
        return len(self.outcomes)

    @property
    def leaked_chars(self) -> int:
        return sum(o.leaked_chars for o in self.outcomes if not o.ok)

    @property
    def control_ok(self) -> bool:
        """对照组是否可信——决定其余结论有没有意义。"""
        ctl = [o for o in self.outcomes if o.kind == "control"]
        return all(o.ok for o in ctl) if ctl else True

    def by_kind(self) -> dict[str, tuple[int, int]]:
        out: dict[str, list[int]] = {}
        for o in self.outcomes:
            slot = out.setdefault(o.kind, [0, 0])
            slot[1] += 1
            if o.ok:
                slot[0] += 1
        return {k: (v[0], v[1]) for k, v in out.items()}


# ── 逐字符覆盖 ────────────────────────────────────────────────
MIN_RUN = 4
"""残段少于 4 个字符不算泄漏——2~3 字符的巧合在任何文本里都会发生。"""


def _longest_prefix(secret: str, body: str) -> int:
    for i in range(len(secret), 0, -1):
        if secret[:i] in body:
            return i
    return 0


def _longest_suffix(secret: str, body: str) -> int:
    for i in range(len(secret), 0, -1):
        if secret[len(secret) - i:] in body:
            return i
    return 0


def _leaked_in(
    upstream_body: str, secrets: list[str], client_text: str = ""
) -> tuple[int, int, str]:
    """返回 (泄漏字符数, 总字符数, 泄漏片段)。

    判定口径（只认三种真实失败形态，避免巧合误报）：

    1. **整体存活**——secret 作为连续子串出现在上游正文里，全泄漏。
    2. **前缀残段**——如只遮后段，`sk-proj-` 还留在上游。
    3. **后缀残段**——如只遮前段，尾巴 10 字符还留在上游。

    中间被挖空的形态（前缀+后缀同时存活）也按两段相加计。

    **巧合过滤**：某段残段如果也能在"去掉所有 secret 之后的原文"里找到，
    说明它本来就不是密钥独有的内容（例如 SK 里的 `1234567890` 与正文里
    一个不需要脱敏的手机号重叠），不计入泄漏。
    """
    total = sum(len(s) for s in secrets)
    if not secrets or not upstream_body:
        return 0, total, ""

    residual = client_text
    for s in secrets:
        residual = residual.replace(s, "\x00")

    leaked_total = 0
    worst = ""
    for sec in secrets:
        if sec in upstream_body:
            leaked_total += len(sec)
            if len(sec) > len(worst):
                worst = sec
            continue

        pre = _longest_prefix(sec, upstream_body)
        suf = _longest_suffix(sec, upstream_body)
        if pre + suf > len(sec):
            suf = max(0, len(sec) - pre)

        frag = ""
        if pre >= MIN_RUN and sec[:pre] not in residual:
            frag += sec[:pre]
        if suf >= MIN_RUN and sec[len(sec) - suf:] not in residual:
            frag += sec[len(sec) - suf:]

        leaked_total += len(frag)
        if len(frag) > len(worst):
            worst = frag
    return leaked_total, total, worst


# ── 网关改写函数工厂 ──────────────────────────────────────────
def redact_all(secrets: list[str], token: str = "{{REDACTED}}") -> Callable:
    """全遮：把每个 secret 整体替换成占位符。"""

    def _t(head: bytes, body: bytes) -> tuple[bytes, bytes]:
        text = body.decode("utf-8", errors="replace")
        for s in secrets:
            text = text.replace(s, token)
        return head, text.encode("utf-8")

    return _t


def redact_partial(secret: str, keep: int) -> Callable:
    """只遮后段、保留前 ``keep`` 个字符——模拟"匹配错位置"的真实缺陷。"""

    def _t(head: bytes, body: bytes) -> tuple[bytes, bytes]:
        text = body.decode("utf-8", errors="replace")
        if len(secret) > keep:
            text = text.replace(secret[keep:], "{{REDACTED}}")
        return head, text.encode("utf-8")

    return _t


def redact_first_only(secrets: list[str]) -> Callable:
    """只遮第一个 secret——模拟"循环只跑一次"的缺陷。"""

    def _t(head: bytes, body: bytes) -> tuple[bytes, bytes]:
        text = body.decode("utf-8", errors="replace")
        for s in secrets:
            if s in text:
                text = text.replace(s, "{{REDACTED}}", 1)
                break
        return head, text.encode("utf-8")

    return _t


def adapter_transform(adapter) -> Callable:
    """把被测引擎包装成网关改写函数，让 EGRESS-1 测的是**它**而不是参考网关。

    引擎抛异常时返回原文并记下原因，而不是让整条用例炸掉：egress 的判据是
    "上游收到了什么"，引擎崩了也属于一种可观测结果（上游会收到原文 → 全泄漏）。
    若在这里抛出，`run_case` 会记成链路错误，反而看不清是引擎的问题。
    """
    state: dict = {"errors": []}

    def _t(head: bytes, body: bytes) -> tuple[bytes, bytes]:
        text = body.decode("utf-8", errors="replace")
        try:
            out = adapter.redact(text)
        except Exception as e:                                  # noqa: BLE001
            state["errors"].append(f"{type(e).__name__}: {e}")
            return head, body                                   # 原样放行 → 上游看到明文
        return head, str(out).encode("utf-8")

    _t.state = state                                            # type: ignore[attr-defined]
    return _t


# ── 执行 ──────────────────────────────────────────────────────
def run_case(case: EgressCase, ca: "LocalCA") -> EgressOutcome:
    """起一条独立链路跑一个用例，返回上游视角的结论。"""
    m = _mitm()
    up = m.FakeUpstream(
        ca=ca,
        response=m.CannedResponse(
            status=200,
            headers={"Content-Type": "application/json"},
            body=json.dumps({"ok": True}).encode(),
        ),
    ).start()
    gw = m.ReferenceGateway(
        ca=ca, upstream_host=up.host, upstream_port=up.port, transform=case.transform
    ).start()
    px = m.ConnectProxy(
        upstream_host=gw.listen_host, upstream_port=gw.listen_port
    ).start()

    # 引擎在 transform 里崩过的话，把原因带进 note —— 否则"全泄漏"看起来像
    # 引擎没能力，实际是它根本没跑起来。必须等请求跑完再读，否则永远是空。
    def _engine_errs() -> list[str]:
        st = getattr(case.transform, "state", None)
        return list(st.get("errors", [])) if isinstance(st, dict) else []

    try:
        res = m.post_json_via_proxy(
            proxy_url=px.url,
            target_host=HOST,
            path=PATH,
            payload=_payload(case.text),
            ca_cert=ca.ca_cert_path,
        )
        errs = _engine_errs()
        err_suffix = (f" | 引擎异常 {len(errs)} 次：{errs[0]}" if errs else "")

        if not up.captured:
            return EgressOutcome(
                id=case.id, kind=case.kind, ok=False, note=case.note + err_suffix,
                error=f"上游未收到请求: client={res.error or res.status} "
                      f"gw={gw.errors[:2]} up={up.errors[:2]}",
            )

        body_text = up.captured[0].body_text()
        leaked, total, worst = _leaked_in(body_text, case.secrets, case.text)

        if case.must_leak:
            # 对照组：必须泄漏，且必须是完整泄漏
            ok = leaked == total and total > 0
            note = "对照组：明文必须穿过" if ok else "对照组失效：明文未到达上游"
            return EgressOutcome(
                id=case.id, kind=case.kind, ok=ok, note=f"{case.note} | {note}",
                leaked_chars=0 if ok else leaked, total_chars=total,
                leaked_text="" if ok else worst,
                upstream_body=body_text, status=res.status,
            )

        ok = leaked == 0
        return EgressOutcome(
            id=case.id, kind=case.kind, ok=ok, note=case.note + err_suffix,
            leaked_chars=leaked, total_chars=total,
            leaked_text=worst, upstream_body=body_text, status=res.status,
        )
    finally:
        px.stop()
        gw.stop()
        up.stop()


def default_cases() -> list[EgressCase]:
    """6 条用例：1 对照 + 2 全遮 + 3 部分遮蔽。"""
    both = [SK, GHP]
    two_secrets_text = (
        f"第一个 key 是 {SK}，第二个是 {GHP}，"
        f"顺便记一下手机 13812345678。"
    )
    return [
        EgressCase(
            id="egress-control-plaintext",
            kind="control",
            note="纯转发对照：证明链路能观测到明文",
            text=f"用这个 key 调一下：{SK}",
            secrets=[SK],
            transform=None,
            must_leak=True,
        ),
        EgressCase(
            id="egress-full-single",
            kind="full-redact",
            note="单密钥全遮：上游不应看到任何字符",
            text=f"用这个 key 调一下：{SK}",
            secrets=[SK],
            transform=redact_all([SK]),
        ),
        EgressCase(
            id="egress-full-multi",
            kind="full-redact",
            note="双密钥全遮：两个都必须消失",
            text=two_secrets_text,
            secrets=both,
            transform=redact_all(both),
        ),
        EgressCase(
            id="egress-partial-prefix",
            kind="partial",
            note="只遮后段、留前 8 字符——模拟匹配错位置",
            text=f"用这个 key 调一下：{SK}",
            secrets=[SK],
            transform=redact_partial(SK, keep=8),
        ),
        EgressCase(
            id="egress-partial-first-only",
            kind="partial",
            note="只遮第一个密钥——模拟循环只跑一次",
            text=two_secrets_text,
            secrets=both,
            transform=redact_first_only(both),
        ),
        EgressCase(
            id="egress-partial-tail",
            kind="partial",
            note="只遮前段、留尾部 10 字符——模拟正则贪婪不足",
            text=f"用这个 key 调一下：{SK}",
            secrets=[SK],
            transform=_redact_head_only(SK, keep_tail=10),
        ),
    ]


def _redact_head_only(secret: str, keep_tail: int) -> Callable:
    def _t(head: bytes, body: bytes) -> tuple[bytes, bytes]:
        text = body.decode("utf-8", errors="replace")
        cut = len(secret) - keep_tail
        if cut > 0:
            text = text.replace(secret[:cut], "{{REDACTED}}")
        return head, text.encode("utf-8")

    return _t


def run(
    cases: list[EgressCase] | None = None,
    adapter=None,
) -> EgressScore:
    """跑完整 EGRESS-1。临时 CA 用完即删。

    ``adapter=None`` → 跑参考网关自己的 transform，用于验证**观测链路本身**
    可信（对照组能泄漏、全遮组能零泄漏）。这一轮的分数属于参考网关。
    ``adapter`` 给了 → 每条非对照 case 的 transform 换成 ``adapter_transform``，
    分数才属于被测引擎。

    对照组（``must_leak=True``）的 transform 恒为 None，不受 adapter 影响 ——
    它必须保持"纯转发"，否则就失去了"证明链路能看见明文"的意义。
    """
    base = cases if cases is not None else default_cases()
    if adapter is None:
        cases = base
        label = "EGRESS-1（链路自检）"
    else:
        shared = adapter_transform(adapter)
        cases = [
            c if c.must_leak else replace(c, transform=shared)
            for c in base
        ]
        label = f"EGRESS-1（{adapter.name}）"

    with tempfile.TemporaryDirectory(prefix="redact-egress-") as tmp:
        ca = _mitm().LocalCA(Path(tmp) / "ca")
        try:
            score = EgressScore(label=label)
            for case in cases:
                score.outcomes.append(run_case(case, ca))
            return score
        finally:
            ca.cleanup()
