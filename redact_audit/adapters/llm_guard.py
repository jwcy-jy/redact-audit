r"""LLM Guard 适配器（Protect AI 的 ``Anonymize`` 扫描器）。

**它只给结果文本，不给区间。** ``Anonymize.scan(text)`` 返回
``(sanitized_text, is_valid, risk_score)`` —— 没有任何字符偏移。所以
``detect()`` 必须走 ``spans_from_diff`` 反推，这是本文件唯一的技术难点，
也是它的分数比 scrubadub / presidio 多一层误差的原因。

**为什么仍然值得测。** 它是 LLM 网关里最常见的一类"提示词脱敏前置"
实现（NVIDIA / Protect AI 生态），而且它的 anonymizer 后端可换
（``replace`` / ``redact`` / ``mask`` / ``hash`` / 加密）。本适配器用默认的
``replace``，产物形如 ``[REDACTED_PERSON_1]``，这正好能被 ``_ARTIFACT_RE``
里的 ``\[REDACTED[^\]]*\]`` 匹配 —— 锚点分段能正常工作。

**torch 依赖。** ``llm-guard`` 会拉 2GB 的 torch，本机没装。按计划它属于
``engines-full`` 可选组：``prepare()`` 里 ``import llm_guard`` 失败就抛
``ImportError``，注册表转成 ``AdapterUnavailable`` → 报告里记 SKIP 而不是
FAIL。这样"我没装"和"它不行"在报告里是两件事。
"""

from __future__ import annotations

from ._spans import spans_from_diff
from .base import Adapter, DetectResult, EngineError, Span

# Anonymize 的默认实体集合。显式列出来而不是用 "all"：
# "all" 在不同版本里含义会变，报告里的"它测了哪些实体"就没法复现。
DEFAULT_ENTITIES = (
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "URL",
    "US_SSN",
    "IBAN_CODE",
    "CRYPTO",
)


class LlmGuardAdapter(Adapter):
    """LLM Guard Anonymize（只给 sanitized 文本，区间靠 diff 反推）。"""

    name = "llm-guard"
    mode = "offline"
    version = "llm-guard"

    def __init__(
        self,
        entities: tuple[str, ...] = DEFAULT_ENTITIES,
        *,
        name: str | None = None,
    ) -> None:
        if name:
            self.name = name
        self.entities = tuple(entities)
        self._scanner = None
        self._meta: dict = {}
        self._diff_fallbacks = 0

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> "LlmGuardAdapter":
        if self._scanner is not None:
            return self

        try:
            from llm_guard.input_scanners import Anonymize
        except ImportError as e:
            # 这里**故意**让 ImportError 冒出去：注册表会把它转成
            # AdapterUnavailable（SKIP），而不是让整轮审计崩掉。
            raise ImportError(f"llm-guard 未安装（需要 torch，约 2GB）：{e}") from e

        self._scanner = Anonymize(
            entities=list(self.entities),
            use_faker=False,          # faker 会产出随机假名，区间更不可预测
            threshold=0.5,
        )
        self._meta = {
            "entities": list(self.entities),
            "backend": "Anonymize(replace)",
            "native_spans": False,    # 关键口径：区间是反推的，不是引擎给的
            "caveat": (
                "LLM Guard 只返回 sanitized 文本，不含字符偏移；"
                "本行区间由 spans_from_diff 反推，比原生区间的引擎多一层误差。"
            ),
        }
        self.version = f"llm-guard(entities={len(self.entities)})"
        return self

    def teardown(self) -> None:
        self._scanner = None

    # ── 检测 ────────────────────────────────────────────────────
    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        if self._scanner is None:
            return DetectResult(text=text, error="adapter not prepared")

        try:
            sanitized, _is_valid, _risk = self._scanner.scan(text)
        except Exception as e:  # noqa: BLE001
            return DetectResult(text=text, error=f"{type(e).__name__}: {e}")

        if sanitized == text:
            return DetectResult(text=text, spans=[])

        spans = spans_from_diff(text, sanitized)
        self._diff_fallbacks += 1
        return DetectResult(text=text, spans=spans, redacted=sanitized)

    # ── 脱敏 ────────────────────────────────────────────────────
    def redact(self, text: str, *, session: str | None = None) -> str:
        """返回引擎真实产物（``[REDACTED_PERSON_1]``），不用审计器的掩码。"""
        res = self.detect(text, session=session)
        if res.error:
            raise EngineError(f"{self.name}: {res.error}")
        return res.redacted if res.redacted is not None else text

    def restore(self, text: str, *, session: str | None = None) -> str:
        raise NotImplementedError(
            "LLM Guard Anonymize 的 replace 后端产出 [REDACTED_ENTITY_N]，"
            "不带 token→原文映射，因此没有还原能力。往返测试会如实失败。"
        )

    # ── 元信息 ──────────────────────────────────────────────────
    def capabilities(self) -> dict:
        caps = super().capabilities()
        caps.update({
            "roundtrip": False,
            "streaming": False,
            "json": False,
            "placeholder_mutation": False,
            "egress": False,
            "entities": list(self.entities),
            "native_spans": False,
        })
        return caps

    def engine_meta(self) -> dict:
        return dict(self._meta)

    def stats(self) -> dict:
        return {"diff_fallbacks": self._diff_fallbacks}
