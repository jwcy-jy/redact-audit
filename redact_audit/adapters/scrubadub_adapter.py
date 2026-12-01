r"""scrubadub 适配器（Leap Beyond / Dean Malmgren 的 PII scrubber）。

**它给原生区间，这是八个引擎里少数几个能直接对齐的。** ``iter_filth()``
返回的对象带 ``beg`` / ``end`` / ``text`` / ``type``，不需要 diff 反推，
也不会有"区间算错"这层误差 —— 因此它的分数最干净，可以和 Cosy 的
原生 span 直接比较。

**但它的检测面很窄。** 实测默认 Scrubber 挂了 7 个 detector
（credential / credit_card / email / phone / social_security_number /
twitter / url），其中：

* ``email`` / ``credit_card`` 命中正常
* ``phone`` **只认美式号码**，``13812345678``（11 位中国手机号）不命中
* ``credential`` 认 ``password=`` 这类赋值形态，**不认** ``sk-proj-...``
  这种裸 token
* 中国身份证 ``110101199003074477`` **不命中**

这些不是"配置没开"，是它的 detector 本身就只覆盖这些形态。adapter 如实
上报，不加自定义正则 —— 加了就变成"我帮它补齐了能力再给它打分"。

**还原能力：有占位符但无映射。** ``{{EMAIL}}`` 是固定字符串，同一类实体
全用同一个占位符，原文不可恢复。``roundtrip`` 置 False。
"""

from __future__ import annotations

from .base import Adapter, DetectResult, EngineError, Span


class ScrubadubAdapter(Adapter):
    """scrubadub（原生 beg/end 区间；检测面窄）。"""

    name = "scrubadub"
    mode = "offline"
    version = "scrubadub"

    def __init__(self, *, name: str | None = None) -> None:
        if name:
            self.name = name
        self._scrubber = None
        self._meta: dict = {}
        self._filth = 0

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> "ScrubadubAdapter":
        if self._scrubber is not None:
            return self

        import scrubadub

        self._scrubber = scrubadub.Scrubber()
        detectors = sorted(self._scrubber._detectors.keys())
        self._meta = {
            "detectors": detectors,
            "detector_count": len(detectors),
            "native_spans": True,          # 与 Cosy 同类：给原生区间
        }
        try:
            from importlib.metadata import version as _v

            ver = _v("scrubadub")
        except Exception:  # noqa: BLE001
            ver = "unknown"
        self.version = f"scrubadub({ver}, {len(detectors)} detectors)"
        return self

    def teardown(self) -> None:
        self._scrubber = None

    # ── 检测 ────────────────────────────────────────────────────
    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        if self._scrubber is None:
            return DetectResult(text=text, error="adapter not prepared")

        spans: list[Span] = []
        try:
            for filth in self._scrubber.iter_filth(text):
                # beg/end 是**字符**索引（scrubadub 内部按 str 切片），
                # 与 Span 的约定一致，不需要编码转换。
                spans.append(
                    Span(
                        start=filth.beg,
                        end=filth.end,
                        kind="scrubadub",
                        rule_id=getattr(filth, "type", None),
                    )
                )
                self._filth += 1
        except Exception as e:  # noqa: BLE001
            return DetectResult(text=text, error=f"{type(e).__name__}: {e}")

        return DetectResult(text=text, spans=_merge(spans))

    # ── 脱敏 ────────────────────────────────────────────────────
    def redact(self, text: str, *, session: str | None = None) -> str:
        """用 scrubadub 的真实产物 ``{{EMAIL}}``，而不是审计器的掩码。

        理由同 guard：测 egress 时上游收到的必须是引擎真正发出去的字节。
        """
        if self._scrubber is None:
            raise EngineError(f"{self.name}: adapter not prepared")
        try:
            return self._scrubber.clean(text)
        except Exception as e:  # noqa: BLE001
            raise EngineError(f"{self.name}: clean failed: {e}") from e

    def restore(self, text: str, *, session: str | None = None) -> str:
        raise NotImplementedError(
            "scrubadub 的 {{EMAIL}} 是固定占位符，同类实体共用同一个串，"
            "不保留 token→原文映射，因此没有还原能力。往返测试会如实失败。"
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
            "detectors": self._meta.get("detector_count", 0),
            "native_spans": True,
        })
        return caps

    def engine_meta(self) -> dict:
        return dict(self._meta)

    def stats(self) -> dict:
        return {"filth": self._filth}


def _merge(spans: list[Span]) -> list[Span]:
    """合并重叠区间。

    scrubadub 的 detector 之间会重叠（``url`` 覆盖整条链接，``email`` 覆盖
    其中一段）。不合并会让同一段文本被算两次覆盖。
    """
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s.start, s.end))
    out = [ordered[0]]
    for s in ordered[1:]:
        last = out[-1]
        if s.start <= last.end:
            last.end = max(last.end, s.end)
        else:
            out.append(s)
    return out
