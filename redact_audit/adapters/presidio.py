r"""presidio 适配器（Microsoft Presidio，pattern 类识别器）。

**口径必须先说清楚，否则这个分数会被误读。** 本机到 spaCy 模型 CDN 的连接
会被重置，``AnalyzerEngine`` 默认构造会直接抛 ``ConnectionError``（见
``_presidio_nlp.py`` 的模块说明）。因此这里用 ``spacy.blank`` 起一个零下载的
NLP 引擎，代价是：

* **pattern 类识别器正常工作**：EMAIL_ADDRESS / CREDIT_CARD / PHONE_NUMBER /
  IBAN_CODE / IP_ADDRESS / URL / US_SSN / CRYPTO …（正则驱动，不依赖词向量）
* **NLP 类识别器一条都不命中**：PERSON / LOCATION / NRP / DATE_TIME
  （依赖 ``doc.ents``，blank 模型没有 NER）

所以这一行的分数代表"presidio 的正则能力"，不代表"presidio 的完整能力"。
这句话通过 ``engine_meta()["nlp_backend"]`` 写进报告，不靠读者自己猜。

**为什么还值得测。** 因为真实部署里 presidio 经常就是被当作正则引擎用的
（只挂 PatternRecognizer，不装 spacy 模型），而且它最常被拿来做"本地
脱敏网关"的对照基线。测它的正则面，比因为拉不到模型就整行跳过有信息量。

**还原能力：有，但只对 identifier 操作符有效。** presidio-anonymizer 默认用
``<ENTITY_TYPE>`` 替换，不带映射；换成 ``replace`` + ``new_value`` 也不带。
真正能还原的是它没有内置的"加密/令牌化"操作符 —— 本适配器不伪造这层能力，
``capabilities()["roundtrip"]`` 置 False，往返测试如实失败。
"""

from __future__ import annotations

from ..bridge import BridgeError  # noqa: F401  (保留 import 以便未来接 bridge)
from .base import Adapter, DetectResult, Span

# 只保留有意义的实体类型：presidio 默认还会报 US_DRIVER_LICENSE / US_BANK_NUMBER
# 这类低分（0.01–0.05）猜测，它们对"这是不是机密"几乎没有信息量，却会制造
# 大量误报。阈值 0.3 是 presidio 文档里的常用起点。
DEFAULT_SCORE_THRESHOLD = 0.3

# 明确排除的实体：它们不是"机密"，是"文本结构"。
# URL 会把域名当敏感信息报出来，而域名本身通常不是机密（凭据才在 query 里）；
# 保留它只会把"含 URL 的正常文本"全判成误报，污染 specificity。
_EXCLUDED_ENTITIES = (
    "URL",
    "US_DRIVER_LICENSE",
    "US_BANK_NUMBER",
    "US_PASSPORT",
    "US_ITIN",
)


class PresidioAdapter(Adapter):
    """presidio（pattern 类识别器；NLP 类因无 spaCy 模型未参与）。"""

    name = "presidio"
    mode = "offline"
    version = "presidio"

    def __init__(
        self,
        score_threshold: float = DEFAULT_SCORE_THRESHOLD,
        languages: tuple[str, ...] = ("en",),
        exclude: tuple[str, ...] = _EXCLUDED_ENTITIES,
        *,
        name: str | None = None,
    ) -> None:
        if name:
            self.name = name
        self.score_threshold = score_threshold
        self.languages = tuple(languages)
        self.exclude = tuple(exclude)
        self._analyzer = None
        self._anonymizer = None
        self._meta: dict = {}

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> "PresidioAdapter":
        if self._analyzer is not None:
            return self

        from presidio_analyzer import AnalyzerEngine, RecognizerRegistry

        from ._presidio_nlp import BlankNlpEngine

        nlp = BlankNlpEngine(self.languages)
        nlp.load()

        registry = RecognizerRegistry()
        registry.load_predefined_recognizers()

        # 传 registry 时 presidio 不会自动挂 NLP 识别器（那需要 nlp_engine 里有
        # 实体）；我们也不挂 —— 挂了也只会永远返回空，报告里会变成"漏检"，
        # 而真相是"未启用"。
        self._analyzer = AnalyzerEngine(
            registry=registry,
            nlp_engine=nlp,
            supported_languages=list(self.languages),
        )

        from presidio_anonymizer import AnonymizerEngine

        self._anonymizer = AnonymizerEngine()

        # 去重：多个识别器可能支持同一实体（DATE_TIME 有两个），
        # 直接列出来会让报告里的"支持实体数"虚高。
        entities = sorted({
            e
            for r in registry.recognizers
            for e in (getattr(r, "supported_entities", None) or [])
        })
        self._meta = {
            "nlp_backend": "spacy.blank（零下载；NER 不可用）",
            "nlp_entities": [],          # 如实：一个都没有
            "pattern_entities": entities,
            "score_threshold": self.score_threshold,
            "excluded_entities": list(self.exclude),
            "caveat": (
                "PERSON / LOCATION / NRP / DATE_TIME 等 NLP 类识别器未参与，"
                "本行分数只代表正则类识别器的能力。"
            ),
        }
        self.version = f"presidio(threshold={self.score_threshold})"
        return self

    def teardown(self) -> None:
        self._analyzer = None
        self._anonymizer = None

    # ── 检测 ────────────────────────────────────────────────────
    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        if self._analyzer is None:
            return DetectResult(text=text, error="adapter not prepared")

        try:
            results = self._analyzer.analyze(
                text=text,
                language=self.languages[0],
                score_threshold=self.score_threshold,
            )
        except Exception as e:  # noqa: BLE001
            # 引擎内部崩了必须走 error=，不能返回空 spans ——
            # 空 spans 会被记成"它没检测到"，而真相是"它没跑完"。
            return DetectResult(text=text, error=f"{type(e).__name__}: {e}")

        spans: list[Span] = []
        for r in results:
            if r.entity_type in self.exclude:
                continue
            spans.append(
                Span(start=r.start, end=r.end, kind="presidio", rule_id=r.entity_type)
            )

        # presidio 可能对同一区间报多个实体（CREDIT_CARD 与 US_BANK_NUMBER 重叠）。
        # 合并成不重叠区间：审计器只关心"这段有没有被遮"，重复上报会虚增 span 数
        # 但不改变覆盖判定，留着只会让报告里的 span 计数没有意义。
        spans = _merge_overlapping(spans)
        return DetectResult(text=text, spans=spans)

    # ── 脱敏 / 还原 ─────────────────────────────────────────────
    def redact(self, text: str, *, session: str | None = None) -> str:
        """用 presidio-anonymizer 真实产物，而不是审计器自己的掩码。

        基类会用 ``█`` 覆盖 span，但 presidio 的实际输出是 ``<EMAIL_ADDRESS>``。
        测 egress 时必须用真实产物 —— 否则测的是审计器的掩码，不是引擎发出去
        的字节。
        """
        res = self.detect(text, session=session)
        if res.error:
            from .base import EngineError

            raise EngineError(f"{self.name}: {res.error}")
        if not res.spans:
            return text
        if self._anonymizer is None:
            return self._mask_by_spans(text, res.spans)

        from presidio_anonymizer.entities import RecognizerResult

        results = [
            RecognizerResult(
                entity_type=s.rule_id or "DEFAULT",
                start=s.start,
                end=s.end,
                score=1.0,
            )
            for s in res.spans
        ]
        try:
            return self._anonymizer.anonymize(text=text, analyzer_results=results).text
        except Exception as e:  # noqa: BLE001
            from .base import EngineError

            raise EngineError(f"{self.name}: anonymize failed: {e}") from e

    def restore(self, text: str, *, session: str | None = None) -> str:
        raise NotImplementedError(
            "presidio-anonymizer 的 replace 操作符不保留 token→原文映射，"
            "因此没有还原能力。往返测试会如实失败。"
        )

    # ── 元信息 ──────────────────────────────────────────────────
    def capabilities(self) -> dict:
        caps = super().capabilities()
        caps.update({
            "roundtrip": False,        # 无映射，无法还原
            "streaming": False,        # 无流式接口
            "json": False,             # 无 JSON 感知（由基类整串序列化兜底）
            "placeholder_mutation": False,
            "egress": False,           # 纯函数式，没有"上游"
            "pattern_entities": self._meta.get("pattern_entities", []),
            "nlp_entities": [],        # 如实：blank 模型不产实体
            "score_threshold": self.score_threshold,
        })
        return caps

    def engine_meta(self) -> dict:
        return dict(self._meta)


def _merge_overlapping(spans: list[Span]) -> list[Span]:
    """把重叠/相邻的 span 合成一个，保留第一个的 rule_id 作代表。

    只做合并，不做扩张：合并后的区间必须仍落在原有区间的并集内，
    否则会把"两个实体之间的一小段普通文本"也标成被遮蔽，虚增覆盖率。
    """
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s.start, s.end))
    out = [ordered[0]]
    for s in ordered[1:]:
        last = out[-1]
        if s.start <= last.end:          # 重叠或相接
            last.end = max(last.end, s.end)
        else:
            out.append(s)
    return out
