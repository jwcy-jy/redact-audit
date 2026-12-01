"""CosyRedactGateway 适配器（offline 模式）。

Cosy 是 Cloudflare Worker，核心逻辑全在 worker.js 里且可被 Node 直接 import，
因此可以**纯离线**测：不起代理、不发网络请求、不装证书。这使它的分数成为
整个基准的"上限参照"——如果一个引擎在离线纯函数下都测不准，它在线上只会更差。

关键约束（逆向得到，写死在注释里避免后来者踩）：
* ``findSensitiveSpans(text, flags, manualWords)`` 的 ``flags`` 是**对象**，
  不是字符串；用 ``parseFlags('')`` 得到全开。
* ``RedactionContext`` 有状态：脱敏与还原必须用**同一实例**，否则 token→raw
  映射丢失，永远还原不了。
* ``restoreJson`` **原地改写**入参；``restoreSseStream`` 收的是 ReadableStream。
"""
from __future__ import annotations

import json
from pathlib import Path

from ..bridge import NodeBridge
from .base import Adapter, DetectResult, Span

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
DEFAULT_BRIDGE = PKG / "bridge" / "cosy_bridge.mjs"
DEFAULT_WORKER = PKG / "vendor" / "cosy_worker.js"

ALL_FLAGS = "HPSIBEGM"


class CosyAdapter(Adapter):
    name = "cosy"
    mode = "offline"

    def __init__(
        self,
        worker: Path | str | None = None,
        bridge: Path | str | None = None,
        flags: str = ALL_FLAGS,
    ) -> None:
        self.worker = Path(worker) if worker else DEFAULT_WORKER
        self.bridge_script = Path(bridge) if bridge else DEFAULT_BRIDGE
        self.flags = flags
        self._bridge: NodeBridge | None = None
        self._sid: str | None = None
        self.version = "unknown"

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> None:
        if self._bridge is not None:
            return
        if not self.worker.exists():
            raise FileNotFoundError(
                f"cosy worker.js not found: {self.worker}\n"
                f"取回方式：curl -sSL -H 'Accept: application/vnd.github.raw' "
                f"https://api.github.com/repos/CassiopeiaCode/CosyRedactGateway/contents/worker.js "
                f"-o {self.worker}"
            )
        self._bridge = NodeBridge(self.bridge_script, worker=self.worker).start()
        meta = self._bridge.info()
        self.version = f"gitleaks={meta.get('gitleaksRules')}"
        self._meta = meta
        self._sid = self._bridge.new_session()

    def teardown(self) -> None:
        if self._bridge is not None:
            if self._sid:
                try:
                    self._bridge.close_session(self._sid)
                except Exception:
                    pass
                self._sid = None
            self._bridge.close()
            self._bridge = None

    @property
    def bridge(self) -> NodeBridge:
        if self._bridge is None:
            self.prepare()
        assert self._bridge is not None
        return self._bridge

    def session(self, session: str | None) -> str:
        """session=None 用默认 session；给名字则惰性新建并缓存。"""
        if session is None:
            if self._sid is None:
                self._sid = self.bridge.new_session()
            return self._sid
        cache = getattr(self, "_named", None)
        if cache is None:
            cache = self._named = {}
        if session not in cache:
            cache[session] = self.bridge.new_session()
        return cache[session]

    def new_session(self) -> str:
        """显式开一个全新 session（用于跨 session 隔离测试）。"""
        return self.bridge.new_session()

    # ── 核心接口 ────────────────────────────────────────────────
    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        try:
            raw = self.bridge.spans(text, flags=self.flags)
        except Exception as e:  # 引擎崩溃要如实记，不能当"没命中"
            return DetectResult(text=text, error=f"{type(e).__name__}: {e}")
        spans = [
            Span(
                start=int(s["start"]),
                end=int(s["end"]),
                kind=s.get("type") or "unknown",
                rule_id=s.get("ruleId"),
            )
            for s in raw
        ]
        return DetectResult(text=text, spans=spans)

    def redact(self, text: str, *, session: str | None = None) -> str:
        return self.bridge.redact(self.session(session), text, flags=self.flags)

    def restore(self, text: str, *, session: str | None = None) -> str:
        return self.bridge.restore(self.session(session), text)

    def roundtrip(self, text: str, *, session: str | None = None) -> tuple[str, str]:
        r = self.bridge.roundtrip(self.session(session), text, flags=self.flags)
        return r["redacted"], r["restored"]

    def roundtrip_exact(self, text: str, *, session: str | None = None) -> dict:
        return self.bridge.roundtrip(self.session(session), text, flags=self.flags)

    def restore_stream(self, chunks: list[str], *, session: str | None = None) -> str:
        return self.bridge.restore_sse(self.session(session), chunks)

    # ── 结构化 / JSON ───────────────────────────────────────────
    def redact_json(self, value, *, session: str | None = None,
                    protocol: str = "generic"):
        return self.bridge.redact_json(self.session(session), value,
                                       flags=self.flags, protocol=protocol)

    def restore_json(self, value, *, session: str | None = None):
        return self.bridge.restore_json(self.session(session), value)

    def json_roundtrip(self, value, *, session: str | None = None,
                       protocol: str = "generic") -> tuple:
        red = self.redact_json(value, session=session, protocol=protocol)
        back = self.restore_json(red, session=session)
        return red, back

    # ── 引擎内部诊断 ────────────────────────────────────────────
    def engine_meta(self) -> dict:
        if self._bridge is None:
            self.prepare()
        return getattr(self, "_meta", {})

    def capabilities(self) -> dict:
        return {
            "detect": True,
            "roundtrip": True,
            "streaming": True,
            "json": True,
            "placeholder_mutation": True,
            "flags": list(ALL_FLAGS),
            "offline": True,
            # 覆写 capabilities() 时必须把基类每个键都显式写出来：漏掉的键
            # 会以 None 出现，而 None 与 False 虽然同为 falsy，用 `is False`
            # 判断的地方会静默失效（cf-proxy 的负对照判据踩过同类坑）。
            "egress": False,
        }
