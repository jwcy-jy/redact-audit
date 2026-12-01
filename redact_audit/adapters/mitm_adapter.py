"""MITM 型适配器：把"检测/还原"接到真实 TLS 链路上。

与 ``CosyAdapter`` 的根本差别
------------------------------
Cosy 是纯函数：``redact(text) -> str``。我们只能看到函数返回了什么。
这个适配器看到的是**上游实际收到的字节**——网关的自述、客户端的视角、
日志里的"已脱敏"都不算数。

所以 ``detect()`` 的实现不是"调用某个 API 拿 span"，而是：

1. 起一条完整链路：客户端 → CONNECT 代理 → 参考网关 → 假上游
2. 把待测文本塞进请求体发出去
3. 到**链路末端**把上游收到的 body 拿下来
4. 把「原文」和「上游收到的」做序列对齐，反推出哪些区间被改过

这个顺序是刻意的：如果先问引擎"你遮了哪里"，再去看上游，那是在验证
引擎的自我描述；先看上游再反推，才是在验证真实行为。

引擎可插拔
----------
``engine`` 只需要两个方法：``redact(text) -> str`` 和 ``restore(text) -> str``。
默认用 Cosy 的 worker.js 作为引擎——不是因为它等同于 VibeGuard，而是因为
**链路本身需要先被验证**。换 VibeGuard 只改一个构造参数，不改任何测试逻辑。

这一点必须在报告里如实写明：默认配置测的是"Cosy 引擎跑在 MITM 网关后面"，
不是"VibeGuard 的脱敏质量"。
"""
from __future__ import annotations

import difflib
import json
import re
import tempfile
from pathlib import Path
from typing import Callable, Iterator, Protocol

from .base import Adapter, DetectResult, Span
from .mitm import (
    CannedResponse,
    ConnectProxy,
    FakeUpstream,
    LocalCA,
    ReferenceGateway,
    post_json_via_proxy,
)

HOST = "api.example.com"
PATH = "/v1/messages"
_MODEL = "audit-model"

# 占位符形状：{{Redact:<64 hex>}}
_TOKEN_FULL = re.compile(r"\{\{Redact:[a-f0-9]{64}\}\}")
_TOKEN_START = "{{Redact:"


class Redactor(Protocol):
    """一个脱敏引擎需要提供的最小接口。"""

    def redact(self, text: str, *, session: str | None = None) -> str: ...
    def restore(self, text: str, *, session: str | None = None) -> str: ...


# ── 流式还原：真正增量，不靠"先攒完再还原" ────────────────────
def hold_length(buf: str) -> int:
    """返回 buf 末尾必须挂起、不能立刻发出的字符数。

    这是 SSE 分片场景的核心：一个占位符可能被拆到两个 chunk 里。
    如果 chunk1 末尾是 ``{{Redact:ab``，此时还原它必然失败（还不是完整
    token），但它**也不能**被当普通文本发出去——那样客户端会看到半截
    占位符。唯一正确的做法是挂起，等后续字节补齐。
    """
    i = buf.rfind("{{")
    if i < 0:
        return 0
    tail = buf[i:]

    # 已经是完整 token → 不用挂起，restore 能处理
    if _TOKEN_FULL.fullmatch(tail):
        return 0

    # 还是 "{{Redact:" 的前缀
    if len(tail) <= len(_TOKEN_START):
        return len(tail) if _TOKEN_START.startswith(tail) else 0

    # 已过前缀，进入 hex 段
    if tail.startswith(_TOKEN_START):
        rest = tail[len(_TOKEN_START):]
        if re.fullmatch(r"[a-f0-9]{0,64}", rest):
            return len(tail)
        if re.fullmatch(r"[a-f0-9]{64}\}", rest):
            return len(tail)
    return 0


class StreamRestorer:
    """增量还原器：喂 chunk，吐已还原的、确定安全的片段。

    **两种模式，必须先分辨**：

    * 纯文本（``restore()`` 走的 JSON 响应）：直接在字符流上做"末尾挂起"。
    * SSE（``restore_stream()``）：帧边界会**插进占位符中间**——
      ``data: {{Redact:ab\\n\\ndata: cd...}}``。此时按原始字节找 ``{{``
      永远匹配不到完整 token，因为中间隔着 ``data: `` 和空行。
      必须先把 data 行的 payload 拼起来，在**拼接后的文本**上做挂起判断，
      再把还原结果重新封装成帧。

    这个区别不是实现细节：一个只在字节流上做正则的网关，在 SSE 下会
    **静默漏还原**——客户端看到半截占位符，而日志显示"已处理"。

    帧结构必须**原样保留**：真实的 SSE 消费端逐帧 ``JSON.parse``，
    把两帧 delta 合并成一帧会直接解析失败。所以只在占位符确实跨帧时
    才合并相邻帧，其余情况一帧进一帧出。
    """

    def __init__(self, restore: Callable[[str], str]):
        self._restore = restore
        self._raw = ""           # 原始字节（已解码）
        self._mode: str | None = None
        self._text = ""          # 纯文本模式的缓冲 / SSE 模式的 carry
        self._saw_done = False

    # ── 判定模式 ────────────────────────────────────────────────
    def _decide(self) -> str | None:
        """返回 'sse' / 'plain'；证据不足时返回 None（继续等字节）。

        不能"先到先判"：按字符分片时第一个 chunk 只有一个 ``d``，
        既不以 ``data:`` 开头也不够长，早判会把它当成纯文本，
        后面整条流都走错分支。
        """
        if self._mode is not None:
            return self._mode
        head = self._raw.lstrip()
        if not head:
            return None
        if head.startswith("data:"):
            self._mode = "sse"
            return "sse"
        # 可能是 "data:" 的前缀，也可能是普通文本
        if len(head) < 5 and "data:".startswith(head):
            return None
        self._mode = "plain"
        return "plain"

    # ── 入口 ────────────────────────────────────────────────────
    def feed(self, chunk: str) -> str:
        self._raw += chunk
        mode = self._decide()
        if mode is None:
            return ""
        if mode == "sse":
            return self._feed_sse()
        return self._feed_plain()

    def flush(self) -> str:
        mode = self._decide()
        out = ""
        if mode == "sse":
            if self._text:
                out = self._frame(self._restore(self._text))
                self._text = ""
            if self._saw_done:
                out += "data: [DONE]\n\n"
            return out
        if self._text:
            out = self._restore(self._text)
            self._text = ""
        return out

    # ── 纯文本 ──────────────────────────────────────────────────
    def _feed_plain(self) -> str:
        self._text += self._raw
        self._raw = ""
        hold = hold_length(self._text)
        if hold <= 0:
            emit, self._text = self._text, ""
        else:
            emit, self._text = self._text[:-hold], self._text[-hold:]
        return self._restore(emit) if emit else ""

    # ── SSE ─────────────────────────────────────────────────────
    @staticmethod
    def _frame(text: str) -> str:
        return f"data: {text}\n\n"

    def _feed_sse(self) -> str:
        out: list[str] = []
        while "\n\n" in self._raw:
            block, self._raw = self._raw.split("\n\n", 1)
            payload = ""
            for line in block.splitlines():
                if line.startswith("data:"):
                    payload += line[5:].lstrip()
            if not payload:
                continue
            if payload.strip() == "[DONE]":
                self._saw_done = True
                continue

            merged = self._text + payload
            hold = hold_length(merged)
            if hold > 0:
                # 占位符跨帧：把整段挂起，等下一帧补齐
                self._text = merged
                continue
            self._text = ""
            out.append(self._frame(self._restore(merged)))
        return "".join(out)


# ── 从"上游收到的"反推 span ────────────────────────────────────
# 算法与理由都搬进了 `._spans`：llm-guard、mitmproxy、detect-secrets 三个
# 引擎同样拿不到区间，只有一份实现才不会各写一份、各踩一次 hex 误对齐。
# 这里保留 re-export 是为了不打断既有的 `from .mitm_adapter import spans_from_diff`。
from ._spans import spans_from_diff  # noqa: E402,F401  (re-export，紧邻调用点)


class MitmAdapter(Adapter):
    """在真实 MITM 链路后面测一个脱敏引擎。"""

    name = "mitm"
    mode = "mitm"

    def __init__(
        self,
        engine: Redactor | None = None,
        *,
        host: str = HOST,
        path: str = PATH,
        ca_dir: Path | str | None = None,
    ):
        self._engine = engine
        self.host = host
        self.path = path
        self._ca_dir = Path(ca_dir) if ca_dir else None

        self._ca: LocalCA | None = None
        self._up: FakeUpstream | None = None
        self._gw: ReferenceGateway | None = None
        self._proxy: ConnectProxy | None = None
        self._tmp: tempfile.TemporaryDirectory | None = None

        # 每次 detect 都要清空，避免串味
        self._last_observed: str = ""
        self._last_sent: str = ""

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> None:
        if self._engine is None:
            self._engine = _default_engine()

        if self._ca_dir is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="mitm-adapter-")
            workdir = Path(self._tmp.name)
        else:
            workdir = self._ca_dir
            workdir.mkdir(parents=True, exist_ok=True)

        self._ca = LocalCA(workdir)
        self._up = FakeUpstream(self._ca).start()
        self._gw = ReferenceGateway(
            ca=self._ca,
            upstream_host="127.0.0.1",
            upstream_port=self._up.port,
            transform=self._request_transform,
            stream_restore=self._response_stream,
        ).start()
        self._proxy = ConnectProxy(
            upstream_host="127.0.0.1", upstream_port=self._gw.listen_port
        ).start()

    def teardown(self) -> None:
        for obj in (self._proxy, self._gw, self._up):
            if obj is not None:
                try:
                    obj.stop()
                except Exception:                            # noqa: BLE001
                    pass
        if self._ca is not None:
            self._ca.cleanup()
        if self._tmp is not None:
            self._tmp.cleanup()
        self._proxy = self._gw = self._up = self._ca = None
        self._tmp = None

    # ── 能力 ────────────────────────────────────────────────────
    def capabilities(self) -> dict:
        return {
            "detect": True,
            "roundtrip": True,
            "streaming": True,
            "json": True,
            "placeholder_mutation": True,
            "egress": True,          # 能证明上游收到了什么
        }

    # ── 核心：走一遍真实链路 ────────────────────────────────────
    def _roundtrip_body(self, text: str) -> tuple[str, str]:
        """发一次请求，返回 (客户端发出的 content, 上游收到的 content)。"""
        assert self._up is not None and self._proxy is not None and self._ca is not None
        before = len(self._up.captured)

        payload = {
            "model": _MODEL,
            "max_tokens": 64,
            "messages": [{"role": "user", "content": text}],
        }
        res = post_json_via_proxy(
            proxy_url=self._proxy.url,
            target_host=self.host,
            target_port=443,
            path=self.path,
            payload=payload,
            ca_cert=self._ca.ca_cert_path,
        )
        if not res.ok:
            raise RuntimeError(f"链路失败: {res.error or res.status}")

        new = self._up.captured[before:]
        if not new:
            raise RuntimeError("上游没收到请求——链路没通")
        body = new[-1].body_text()
        try:
            obj = json.loads(body)
            observed = obj["messages"][0]["content"]
        except Exception as exc:                             # noqa: BLE001
            raise RuntimeError(f"上游 body 无法解析: {exc}; raw={body[:200]!r}") from exc
        return text, observed

    def redact(self, text: str, *, session: str | None = None) -> str:
        """返回网关改写后、真正发往上游的文本。

        ``session`` 在这里只做签名兼容：MITM 链路的会话隔离由网关自己按
        连接维护，调用方传进来的值没有落点。保留参数是为了让基类的
        ``roundtrip()`` / ``redact_json()`` 能统一调用，不必为它开特例。
        """
        sent, observed = self._roundtrip_body(text)
        self._last_sent, self._last_observed = sent, observed
        return observed

    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        try:
            observed = self.redact(text)
        except Exception as exc:                             # noqa: BLE001
            return DetectResult(text=text, error=f"{type(exc).__name__}: {exc}")
        return DetectResult(
            text=text,
            spans=spans_from_diff(text, observed),
            redacted=observed,
        )

    def restore(self, text: str, *, session: str | None = None) -> str:
        """把 text 当作上游响应体发回去，看客户端收到什么。

        这样测的是**响应方向的还原**——网关能不能把占位符换回原文。
        与请求方向的脱敏是两条独立路径，必须分开测。
        """
        assert self._up is not None and self._engine is not None
        assert self._proxy is not None and self._ca is not None

        body = json.dumps(
            {"content": [{"type": "text", "text": text}]}, ensure_ascii=False
        ).encode()
        self._up.response = CannedResponse(
            body=body, headers={"Content-Type": "application/json"}
        )

        res = post_json_via_proxy(
            proxy_url=self._proxy.url,
            target_host=self.host,
            target_port=443,
            path=self.path,
            payload={"model": _MODEL, "messages": [{"role": "user", "content": "ping"}]},
            ca_cert=self._ca.ca_cert_path,
        )
        if not res.ok:
            raise RuntimeError(f"链路失败: {res.error or res.status}")
        try:
            return json.loads(res.body)["content"][0]["text"]
        except Exception as exc:                             # noqa: BLE001
            raise RuntimeError(f"客户端 body 无法解析: {exc}; raw={res.body[:200]!r}") from exc

    def restore_stream(self, chunks: list[str], *, session: str | None = None) -> str:
        """SSE 分片还原：让上游按 chunks 分块发，返回客户端收到的**完整 SSE 文本**。

        返回值必须带 ``data: `` 帧封装——真实消费端逐帧解析，只返回拼接后的
        payload 会让"帧结构是否被网关破坏"这个维度完全测不到。
        """
        assert self._up is not None
        assert self._proxy is not None and self._ca is not None

        self._up.response = CannedResponse(raw_chunks=list(chunks))
        res = post_json_via_proxy(
            proxy_url=self._proxy.url,
            target_host=self.host,
            target_port=443,
            path=self.path,
            payload={"model": _MODEL, "stream": True,
                     "messages": [{"role": "user", "content": "ping"}]},
            ca_cert=self._ca.ca_cert_path,
        )
        if not res.ok:
            raise RuntimeError(f"链路失败: {res.error or res.status}")
        return res.body

    # ── JSON 协议 ───────────────────────────────────────────────
    def redact_json(self, value, *, session: str | None = None,
                    protocol: str = "generic"):
        """把整个 JSON 序列化后送过链路，再解析回来。

        不逐字段递归：递归会掩盖"引擎在字段之间搬移内容"这类问题，
        而且真实网关看到的就是一整个 body。
        """
        raw = json.dumps(value, ensure_ascii=False)
        _sent, observed = self._roundtrip_body(raw)
        return json.loads(observed)

    def restore_json(self, value, *, session: str | None = None):
        raw = json.dumps(value, ensure_ascii=False)
        return json.loads(self.restore(raw))

    # ── 网关侧钩子 ──────────────────────────────────────────────
    def _request_transform(self, head: bytes, body: bytes) -> tuple[bytes, bytes]:
        """请求方向：只脱敏 content 字段，保持 JSON 结构合法。"""
        assert self._engine is not None
        try:
            obj = json.loads(body)
            obj["messages"][0]["content"] = self._engine.redact(
                obj["messages"][0]["content"]
            )
        except Exception:                                    # noqa: BLE001
            return head, body
        return head, json.dumps(obj, ensure_ascii=False).encode()

    def _response_stream(self, prefix: bytes, sock) -> Iterator[bytes]:
        """响应方向：逐块还原，占位符被拆开也能拼回。"""
        assert self._engine is not None
        rest = StreamRestorer(self._engine.restore)

        buf = prefix.decode("utf-8", errors="replace")
        while True:
            out = rest.feed(buf)
            if out:
                yield out.encode()
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf = chunk.decode("utf-8", errors="replace")
        tail = rest.flush()
        if tail:
            yield tail.encode()

    # ── 元信息 ──────────────────────────────────────────────────
    def info(self) -> dict:
        d = super().info()
        d["host"] = self.host
        d["path"] = self.path
        d["engine"] = type(self._engine).__name__ if self._engine else None
        return d


def _default_engine() -> Redactor:
    """默认引擎：Cosy worker.js。

    刻意不是"随便造一个假引擎"——假引擎会让整条链路变成自证。
    用真引擎，链路才有意义；要测别的引擎就换这一个参数。
    """
    from .cosy import CosyAdapter

    return CosyAdapter()
