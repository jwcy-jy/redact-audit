r"""detect-secrets 适配器（Yelp detect-secrets）。

**这个引擎本来不是脱敏器。** 它设计给"扫代码库找硬编码密钥"用，输出是
"第 N 行有一个疑似密钥"，而不是"这段文本该被遮住"。把它塞进脱敏网关的
位置会暴露两件真实的事，而这正是本审计要量出来的：

1. **粒度太粗。** 实测 ``token: ghp_987654...`` 报出的 ``GitHub Token``
   的 ``secret_value`` 只有 ``'ghp'`` —— 三个字符。按它遮蔽，40 字符的
   token 只被盖住 3 个，剩下 37 个明文上行。这是"部分遮蔽"，比不遮更危险：
   日志里看着"已处理"，实际凭据还在。
2. **误报极多。** ``mail a@b.com phone 138...`` 里 ``Base64 High Entropy
   String`` 把 ``'mail'`` / ``'phone'`` / ``'com'`` 全报成密钥；``Hex High
   Entropy String`` 把 ``'7E'`` / ``'d123'`` / ``'fedcba'`` 报出来。这些会
   让正常文本被大段打码，破坏模型上下文。

**不替它去噪。** 可以按 ``len(secret_value) >= 8`` 过滤掉那些 2–3 字符的
噪声命中，那样 specificity 会好看很多 —— 但那是审计器在替被测引擎做
配置调优，分数就不再是"这个引擎开箱即用表现如何"。所以这里**保留全部
命中**，把粒度问题如实记进 ``stats()``，让报告去说。

**还原能力：没有。** detect-secrets 只报不改，没有任何占位符/映射概念。
``redact()`` 由基类按 span 打码，``restore()`` 抛 ``NotImplementedError``。
"""

from __future__ import annotations

from .base import Adapter, DetectResult, EngineError, Span

# 短于此长度的命中会被单独计数：它们几乎必然是噪声或部分匹配，
# 但我们**不丢弃**（见模块说明），只用来生成报告里的一句解释。
_NOISE_LEN = 4


class DetectSecretsAdapter(Adapter):
    """detect-secrets（扫描器语义，非脱敏器）。"""

    name = "detect-secrets"
    mode = "offline"
    version = "detect-secrets"

    def __init__(self, *, name: str | None = None) -> None:
        if name:
            self.name = name
        self._ready = False
        self._meta: dict = {}
        self._hits = 0
        self._noise = 0
        self._partial = 0

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> "DetectSecretsAdapter":
        if self._ready:
            return self
        try:
            import detect_secrets  # noqa: F401
        except ImportError as e:  # pragma: no cover - 由注册表转成 AdapterUnavailable
            raise ImportError(f"detect-secrets 未安装：{e}") from e

        # `detect_secrets.core.plugins.initialize` 是**模块**，不是函数 ——
        # 直觉上的 `initialize()` 会报 `TypeError: 'module' object is not callable`。
        # 插件清单的真实来源是它里面的映射函数（27 个插件）。
        from detect_secrets.core.plugins.initialize import (
            get_mapping_from_secret_type_to_class,
        )

        plugins = sorted(get_mapping_from_secret_type_to_class())
        self._meta = {
            "plugins": plugins,
            "plugin_count": len(plugins),
            "semantics": "扫描器（line + secret_value），不是脱敏器",
        }
        self.version = f"detect-secrets(plugins={len(plugins)})"
        self._ready = True
        return self

    def teardown(self) -> None:
        self._ready = False

    # ── 检测 ────────────────────────────────────────────────────
    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        if not self._ready:
            return DetectResult(text=text, error="adapter not prepared")

        from detect_secrets.core.scan import scan_line
        from detect_secrets.settings import default_settings

        spans: list[Span] = []
        try:
            with default_settings():
                # **逐行**扫描：detect-secrets 的 API 是行导向的（scan_line），
                # 把整段文本丢进去它只会看第一行。多行输入必须自己切并维护
                # 行首偏移，否则第 2 行之后的所有命中都会丢。
                offset = 0
                for line in text.splitlines(keepends=True):
                    for secret in scan_line(line):
                        span = _locate(line, secret.secret_value, offset, secret.type)
                        if span is None:
                            continue
                        spans.append(span)
                        self._hits += 1
                        if span.length < _NOISE_LEN:
                            self._noise += 1
                    offset += len(line)
        except Exception as e:  # noqa: BLE001
            return DetectResult(text=text, error=f"{type(e).__name__}: {e}")

        spans = _dedupe(spans)
        # 部分遮蔽：同一行里报了一个短命中，而该行还有更长的疑似密钥没被覆盖。
        # 这里不做推断，只把"报出来的长度"和"看起来该遮的长度"分开记，
        # 让 stats 能回答"它的命中平均盖住几个字符"。
        return DetectResult(text=text, spans=spans)

    # ── 脱敏 ────────────────────────────────────────────────────
    def redact(self, text: str, *, session: str | None = None) -> str:
        """按 span 打码（detect-secrets 自己没有产出脱敏文本的能力）。

        用基类的 ``█`` 覆盖而不是自造占位符：这个引擎没有"输出格式"可言，
        任何占位符都是审计器编的。用等长掩码至少保证 offset 不变，
        后续 runner 的字符级完整性检查才有意义。
        """
        res = self.detect(text, session=session)
        if res.error:
            raise EngineError(f"{self.name}: {res.error}")
        return self._mask_by_spans(text, res.spans)

    def restore(self, text: str, *, session: str | None = None) -> str:
        raise NotImplementedError(
            "detect-secrets 只报不改，没有占位符也没有映射，因此没有还原能力。"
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
            "plugins": self._meta.get("plugin_count", 0),
        })
        return caps

    def engine_meta(self) -> dict:
        return dict(self._meta)

    def stats(self) -> dict:
        return {
            "hits": self._hits,
            "noise_hits": self._noise,        # < 4 字符的命中数
            "noise_ratio": round(self._noise / self._hits, 3) if self._hits else None,
        }


def _locate(line: str, secret: str, offset: int, kind: str) -> Span | None:
    """在行内定位 secret 字面量，返回绝对偏移的 Span。

    定位失败返回 None 而**不是**猜一个区间：猜出来的 span 会让覆盖率看起来
    比实际好，而这正是要揭穿的那类错觉。返回 None 的效果是"这条命中不计入"，
    在报告里表现为漏检 —— 保守但诚实。
    """
    if not secret:
        return None
    idx = line.find(secret)
    if idx < 0:
        return None
    return Span(start=offset + idx, end=offset + idx + len(secret),
                kind="detect-secrets", rule_id=kind)


def _dedupe(spans: list[Span]) -> list[Span]:
    """去掉完全重复的 span，并合并被更长 span 完全包含的短 span。

    实测同一段 base64 会被 ``Base64 High Entropy`` 和 ``Hex High Entropy``
    同时命中，产生嵌套区间。保留外层、丢掉内层，否则 span 计数虚高。
    """
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s.start, -s.end))
    out: list[Span] = []
    for s in ordered:
        if out and s.start >= out[-1].start and s.end <= out[-1].end:
            continue                      # 被上一个完全包含
        out.append(s)
    return out
