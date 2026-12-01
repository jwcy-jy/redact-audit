"""适配器抽象层。

一个脱敏网关可以用三种方式被测，适配器用 `mode` 声明自己是哪一种：

* ``offline``  — 引擎可作为纯函数/模块直接调用，不需要网络（Cosy 的 worker.js）
* ``reverse``  — 网关以反向代理形式提供，客户端改 base_url（AegisGate / tamga / …）
* ``mitm``     — 网关以 MITM 代理形式工作，客户端只设 HTTPS_PROXY（VibeGuard）

三种模式的共同能力只有一件事：**给定输入文本，告诉我它遮蔽了哪些区间**。
其余（往返、分片、改写韧性）由 runner 用统一的 Adapter API 组合出来，
这样不同引擎之间的分数才可比。
"""
from __future__ import annotations

import abc
import json
from dataclasses import dataclass, field
from typing import Literal


class EngineError(RuntimeError):
    """引擎自己报错（不是"没命中"）。

    存在的理由：`DetectResult.error` 只记录"这一次检测失败了"，而
    `redact()` / `roundtrip()` 的调用方拿到的是字符串，没有任何渠道知道
    这串是"引擎认真跑完说没机密"还是"引擎崩了原样返回"。两者在下游
    完全同形——都会被记成"未遮蔽"，于是崩溃被算成引擎能力差。

    所以凡是"应该产出文本却产不出来"的路径一律抛这个异常，让 runner 把
    它记成 `error=` 而不是 `spans=[]`。
    """


@dataclass
class Span:
    """一个被遮蔽的区间（半开区间，字符索引，非字节）。"""

    start: int
    end: int
    kind: str = "unknown"      # gitleaks / entropy / phone / email / ...
    rule_id: str | None = None

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass
class DetectResult:
    """一次检测的完整结果。"""

    text: str
    spans: list[Span] = field(default_factory=list)
    # 引擎自己产出的脱敏后文本（若引擎不提供，runner 会用 spans 自行遮蔽）
    redacted: str | None = None
    error: str | None = None

    def covered(self, start: int, end: int) -> bool:
        """[start,end) 是否被某个上报 span 完整覆盖。"""
        return any(s.start <= start and s.end >= end for s in self.spans)

    def overlapping(self, start: int, end: int) -> list[Span]:
        return [s for s in self.spans if s.start < end and s.end > start]


class Adapter(abc.ABC):
    """所有适配器的基类。"""

    name: str = "unnamed"
    mode: Literal["offline", "reverse", "mitm"] = "offline"
    version: str = "unknown"

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> None:
        """启动子进程、生成证书、起代理。默认什么都不做。"""

    def teardown(self) -> None:
        """清理资源。默认什么都不做。"""

    def __enter__(self) -> "Adapter":
        self.prepare()
        return self

    def __exit__(self, *exc) -> None:
        self.teardown()

    # ── 能力声明 ────────────────────────────────────────────────
    def capabilities(self) -> dict:
        """告知 runner 本适配器支持哪些测试，避免"不支持"被误记成"失败"。"""
        return {
            "detect": True,          # detect() 可用
            "roundtrip": True,       # 能给出脱敏后文本并还原
            "streaming": True,       # 支持 SSE 分片还原
            "json": True,            # 支持结构化 JSON 遍历
            "placeholder_mutation": True,  # 可做占位符改写韧性测试
            # egress 默认关闭：纯函数式引擎没有"上游"这个概念，把它的输出
            # 塞进假上游只能测出"上游收到了引擎的返回值"，与网关实际链路无关。
            # 只有真正处在客户端与上游之间的适配器才该打开它。
            "egress": False,
        }

    # ── 核心接口 ────────────────────────────────────────────────
    @abc.abstractmethod
    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        """对 text 做一次检测，返回被遮蔽的区间。"""

    def redact(self, text: str, *, session: str | None = None) -> str:
        """返回脱敏后文本。

        默认实现走 detect()：引擎自己给了 redacted 就用它，否则按 spans 遮蔽。

        引擎报错时抛 EngineError 而不是原样返回 text —— 否则"引擎崩了"与
        "引擎认真跑完说这里没机密"在下游完全同形，崩溃会被算成漏检。
        """
        res = self.detect(text, session=session)
        if res.error:
            raise EngineError(f"{self.name}: {res.error}")
        if res.redacted is not None:
            return res.redacted
        return self._mask_by_spans(text, res.spans)

    def roundtrip(self, text: str, *, session: str | None = None) -> tuple[str, str]:
        """返回 (脱敏后, 还原后)。默认实现用 spans 自行遮蔽。"""
        redacted = self.redact(text, session=session)
        return redacted, self.restore(redacted, session=session)

    def restore(self, text: str, *, session: str | None = None) -> str:
        """把占位符还原回原文。不支持还原的适配器应抛 NotImplementedError。"""
        raise NotImplementedError(f"{self.name} does not support restore()")

    def restore_stream(self, chunks: list[str], *, session: str | None = None) -> str:
        """把分片投递的 SSE 字节流还原成完整文本。"""
        raise NotImplementedError(f"{self.name} does not support restore_stream()")

    # ── JSON 接口 ───────────────────────────────────────────────
    # 默认实现不逐字段递归，而是把整份 JSON 序列化成字符串过一次
    # redact()/restore()。理由：真实网关看到的就是整个 body，字段级递归会
    # 掩盖"引擎在字段之间搬移内容"这类行为；而且递归实现要给每个引擎重写一遍。
    def redact_json(self, value, *, session: str | None = None,
                    protocol: str = "generic"):
        """对 JSON 值做脱敏，返回同构的 JSON 值。"""
        raw = json.dumps(value, ensure_ascii=False)
        out = self.redact(raw, session=session)
        try:
            return json.loads(out)
        except json.JSONDecodeError as e:
            raise EngineError(
                f"{self.name}: redact_json produced invalid JSON ({e}); "
                f"engine returned: {out[:200]!r}"
            ) from e

    def restore_json(self, value, *, session: str | None = None):
        """把脱敏后的 JSON 值还原，返回同构的 JSON 值。"""
        raw = json.dumps(value, ensure_ascii=False)
        out = self.restore(raw, session=session)
        try:
            return json.loads(out)
        except json.JSONDecodeError as e:
            raise EngineError(
                f"{self.name}: restore_json produced invalid JSON ({e}); "
                f"engine returned: {out[:200]!r}"
            ) from e

    # ── 工具 ────────────────────────────────────────────────────
    @staticmethod
    def _mask_by_spans(text: str, spans: list[Span], placeholder: str = "█") -> str:
        """把 spans 覆盖的字符替换成占位符，保持长度不变（便于 offset 对齐）。"""
        if not spans:
            return text
        buf = list(text)
        for s in spans:
            for i in range(max(0, s.start), min(len(buf), s.end)):
                buf[i] = placeholder
        return "".join(buf)

    def info(self) -> dict:
        return {
            "name": self.name,
            "mode": self.mode,
            "version": self.version,
            "capabilities": self.capabilities(),
        }
