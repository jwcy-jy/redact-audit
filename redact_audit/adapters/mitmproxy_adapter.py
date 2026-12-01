r"""用真实 mitmproxy 承载同一条脱敏任务。

## 为什么要有这一行

`mitm` 适配器测的链路是审计器**自己写的**参考网关（`mitm/gateway.py`）。
它跑出好分数时，第一个该问的问题是：这个分数是"这类网关能做到"，
还是"我们自己那份实现恰好这么写"？自家实现给自己打分，是无法自证的。

mitmproxy 是独立的第三方 MITM 实现（12.3.1），不共享本项目一行代码。
把它放在同一条任务上，两份分数才有对照意义：
分数接近 → 说明参考网关的行为是这类网关的常态，不是自家怪癖；
分数差异大 → 差异点本身就是信息（谁在缓冲、谁在改写 Host、谁丢帧）。

这与 guard / guard-all 是同一个思路：同引擎不同配置能暴露"配置差异"，
同任务不同实现能暴露"实现差异"。

## mitmproxy 自己不是脱敏器

它开箱零脱敏能力 —— 不挂 addon 就是纯透传。所以本适配器**必须**挂一个
addon 才有被测对象。addon 用的引擎默认与 `mitm` 适配器相同（Cosy），
这样两份分数的差异只来自"承载平台"，不来自"引擎换了"。

## 三个实测得到的硬约束

1. **CONNECT 目标必须是真实可解析地址。** 拿 `api.example.com:443` 当
   CONNECT 目标，mitmproxy 会去真实 DNS 解析然后 `502 Bad Gateway`。
   正确做法是 CONNECT 到 `127.0.0.1:<假上游端口>`，虚拟主机身份用请求行
   里的 `Host` 头表达 —— 这样 addon 看到的 `pretty_url` 仍是
   `https://api.example.com/v1/messages`，与 `mitm` 适配器口径一致。

2. **不要用 `map_remote` 做重定向。** `mapremote` 已由 DumpMaster 默认
   加载，再 add 一次直接
   `AddonManagerError: An addon called 'mapremote' already exists`；
   而且它重写 URL 时会改 Host 头，假上游按 Host 分证书的路径就跟着变。

3. **`flow.response.stream` 是可写属性**（`bool | Callable`），默认 `False`。
   不设它，mitmproxy 会先把上游响应整包缓冲再交给 addon —— 那时
   "SSE 分片"根本没发生过，分片还原测试会给出假通过。必须设成回调，
   让每个上游 chunk 逐个经过还原器。

## 本机没有 openssl 命令

`FileNotFoundError: [WinError 2]`。假上游的证书只能用项目自己的
`LocalCA` 签 —— 正好也是 `mitm_adapter` 验证过的路径，不必再造一份。
"""
from __future__ import annotations

import asyncio
import json
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path

from .base import Adapter, DetectResult, EngineError
from ._spans import spans_from_diff
from .mitm import CannedResponse, FakeUpstream, LocalCA

HOST = "api.example.com"     # 虚拟主机身份（写在 Host 头里）
PATH = "/v1/messages"
_MODEL = "audit-model"

_DEFAULT_TIMEOUT = 20.0
_READY_TIMEOUT = 20.0


# ── 客户端：走 CONNECT + 自签 TLS ────────────────────────────────
def _post_via_proxy(
    *,
    proxy_port: int,
    target_port: int,
    path: str,
    vhost: str,
    payload: dict,
    ca_cert: Path,
    timeout: float = _DEFAULT_TIMEOUT,
) -> bytes:
    """经 mitmproxy 发一次 HTTPS 请求，返回**客户端收到的原始响应字节**。

    返回原始字节而不是解析后的 JSON：SSE 分片测试要看的正是"帧结构有没有
    被破坏"，解析成对象就把这层信息丢了。
    """
    body = json.dumps(payload, ensure_ascii=False).encode()
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    try:
        # CONNECT 目标是 IP（真实可解析），虚拟主机身份靠 Host 头
        sock.sendall(
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n\r\n".encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError("CONNECT 阶段连接被关闭")
            head += chunk
        status = head.split(b"\r\n")[0].decode("latin-1")
        if " 200 " not in status:
            raise RuntimeError(f"CONNECT 失败: {status}")

        ctx = ssl.create_default_context(cafile=str(ca_cert))
        # server_hostname 必须与 CONNECT 目标一致（127.0.0.1），否则 SNI
        # 对不上 mitmproxy 现签的那张证书，握手直接失败
        tls = ctx.wrap_socket(sock, server_hostname="127.0.0.1")
        try:
            req = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {vhost}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode() + body
            tls.sendall(req)
            out = b""
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                out += chunk
        finally:
            tls.close()
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return out


def _body_of(raw: bytes) -> bytes:
    """取响应 body；chunked 传输时先拆掉分块封装。

    为什么要拆：addon 把 `Transfer-Encoding` 改成了 chunked（还原会改长度，
    上游的 `Content-Length` 必然对不上），客户端收到的就是带
    `5c\r\n{...}\r\n0\r\n\r\n` 封装的数据。不拆的话所有 JSON 解析都会失败，
    而且失败信息看起来像"引擎输出坏了"，其实是本适配器没解封装。
    """
    if b"\r\n\r\n" not in raw:
        return raw
    head, _, body = raw.partition(b"\r\n\r\n")
    lowered = head.lower()
    if b"transfer-encoding:" in lowered and b"chunked" in lowered:
        return _dechunk(body)
    return body


def _dechunk(data: bytes) -> bytes:
    out = b""
    while True:
        i = data.find(b"\r\n")
        if i < 0:
            return out
        try:
            size = int(data[:i].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            # 分块头解析不了就把剩下的原样交出：宁可让上层看到坏数据，
            # 也不要静默丢掉已经收到的部分
            return out + data
        data = data[i + 2:]
        if size == 0:
            return out
        out += data[:size]
        data = data[size + 2:]


# ── addon：请求方向脱敏 / 响应方向还原 ───────────────────────────
class _RedactAddon:
    """挂在 mitmproxy 上的最小脱敏 addon。

    只在 `messages[0].content` 这一个位置动手，保持 JSON 结构合法 ——
    与 `mitm_adapter._request_transform` 同一口径，两份分数才可比。

    同步阻塞提醒：hook 在 mitmproxy 的 event loop 线程里同步执行，
    调用 `engine.redact()` 会把 loop 卡住几百毫秒。审计是单请求串行的，
    这个代价可以接受；但如果哪天要做并发压测，这里必须先改成
    `asyncio.to_thread`，否则所有连接会互相等。
    """

    def __init__(self, engine: Adapter) -> None:
        self._engine = engine
        self.requests = 0
        self.responses = 0
        self.errors: list[str] = []
        self.stream_used = False

    # 请求方向：脱敏后放行
    def request(self, flow) -> None:                       # noqa: ANN001
        self.requests += 1
        try:
            obj = json.loads(flow.request.get_content() or b"{}")
            content = obj["messages"][0]["content"]
            obj["messages"][0]["content"] = self._engine.redact(content)
            flow.request.set_content(
                json.dumps(obj, ensure_ascii=False).encode()
            )
        except Exception as exc:                           # noqa: BLE001
            # 不改写、只记录：真实网关遇到不认识的 body 也是原样放行。
            # 但必须留痕，否则"这条请求没被脱敏"会被误读成"引擎漏检"。
            self.errors.append(f"request: {type(exc).__name__}: {exc}")

    # 响应方向：占位符还原。用 stream 回调才能看到真实分片
    def responseheaders(self, flow) -> None:               # noqa: ANN001
        # 还原会改变长度（占位符 75 字符 vs 原文长短不一），上游给的
        # Content-Length 必然与实际不符 —— 而 mitmproxy 在
        # start_response_stream() 里是**先**把响应头发给客户端、**后**才
        # 逐片传 body 的，头部一旦发出去就改不了。所以必须换成 chunked：
        # 长度由每个分块自己声明，与上游声明无关。
        flow.response.headers.pop("content-length", None)
        flow.response.headers["transfer-encoding"] = "chunked"
        self.responses += 1

        # 还原器必须**按 flow 绑定**：mitmproxy 的 stream 回调是逐 chunk
        # 调用的（`stream(event.data)`），拿不到 flow 参数，跨 chunk 的
        # 挂起状态只能靠闭包携带。写成实例属性会让并发请求互相踩。
        #
        # 单一还原器，**不按 Content-Type 分流**：曾经按 text/event-stream
        # 分出一个"先合并帧 payload 再还原"的实现，实测发现它是错的 ——
        # 合并两帧 payload 得到 `{"content":"…"}{"content":"…"}`，不是合法
        # JSON，真实客户端一解析就失败。而且真实 SSE 里占位符不会跨帧
        # （帧以 \n\n 分隔，完整帧才发出）。字节级挂起已经覆盖了所有真实情形。
        restorer = _ChunkRestorer(self._engine.restore)

        # 返回值语义只有一个正确答案：**`list[bytes]`，不转发就给空列表**。
        # 依据 mitmproxy/proxy/layers/http/__init__.py:447-456：
        #     chunks = self.flow.response.stream(event.data)
        #     if isinstance(chunks, bytes): chunks = [chunks]
        #     for chunk in chunks: yield SendHttp(ResponseData(...))
        # 三种返回值实测后果：
        #   b""  → 包成 [b""] → 写出一个**长度为 0 的 chunked 块** = 消息结束。
        #          客户端当场认为 body 到此为止，逐字符投递只剩开头 `data: `。
        #   None → `for chunk in None` 抛 TypeError，流断在中间，客户端读超时
        #          （实测 roundtrip 从 8/8 掉到 6/8，两个 case 都是 TimeoutError）。
        #   []   → 循环 0 次，什么也不发，流继续。这才是"这一块先扣着"。
        def _stream(chunk: bytes) -> list[bytes]:
            self.stream_used = True
            if not chunk:
                # 上游结束信号：ResponseEndOfMessage 时 mitmproxy 会以
                # `stream(b"")` 收尾，这是唯一能把挂起尾部吐出去的时机
                tail = restorer.flush()
                return [tail] if tail else []
            out = restorer.feed(chunk)
            return [out] if out else []

        flow.response.stream = _stream


class _ChunkRestorer:
    """字节级增量还原：占位符被拆到两个 chunk 里也能拼回。

    **只用于纯文本响应**（`restore()` 走的 JSON body）。

    为什么不按 Content-Type 再分出一个 SSE 版本：曾经写过 `_SseRestorer`
    （先把各帧 payload 拼起来再还原），实测证明它是错的 —— 合并两帧 payload
    得到 `{"content":"…"}{"content":"…"}`，不是合法 JSON，真实客户端一解析
    就失败。而真实 SSE 里占位符不会跨帧（帧以 `\n\n` 分隔，只有完整帧才
    发出），字节级挂起已经覆盖全部真实情形。多一层"聪明"处理只会引入
    新的破坏点。
    """

    def __init__(self, restore) -> None:                    # noqa: ANN001
        self._restore = restore
        self._buf = ""
        self._tail = ""       # 可能是半个占位符的尾部

    def feed(self, chunk: bytes) -> bytes:
        self._buf += self._tail + chunk.decode("utf-8", errors="replace")
        self._tail = ""
        hold = _hold_length(self._buf)
        if hold > 0:
            emit, self._tail = self._buf[:-hold], self._buf[-hold:]
        else:
            emit, self._buf = self._buf, ""
        # 无论是否挂起尾部，`_buf` 都必须清空：挂起的那部分已经存进 `_tail`，
        # 下一轮开头会把它拼回来。不清空的话下一轮 `_buf += _tail + chunk`
        # 会把**已经发出去的部分**再拼一遍 —— 表现为任意切分点大量失败，
        # 而逐字符投递反而"基本能过"（重复段被逐字节切碎后不易命中判据）。
        self._buf = ""
        if not emit:
            return b""
        try:
            return self._restore(emit).encode()
        except Exception:                                  # noqa: BLE001
            # 还原失败时**原样发出**而不是吞掉：宁可让客户端看到占位符，
            # 也不能让它看到"什么都没有"。吞掉会让完整性测试误判为通过。
            return emit.encode()

    def flush(self) -> bytes:
        rest = self._buf + self._tail
        self._buf = self._tail = ""
        if not rest:
            return b""
        try:
            return self._restore(rest).encode()
        except Exception:                                  # noqa: BLE001
            return rest.encode()


_TOKEN_START = "{{Redact:"
_TOKEN_FULL_LEN = len(_TOKEN_START) + 64 + 2   # {{Redact:<64 hex>}}


def _hold_length(buf: str) -> int:
    """返回末尾必须挂起、不能立刻发出的字符数。

    两条判据，缺一不可：

    1. **末尾是单个 ``{``** → 挂 1 个字符。它可能是 ``{{`` 的前半，
       提前发出后下一块以 ``{Redact:`` 开头，客户端就永远拼不回占位符了。
       （实测就是这样漏的：切点落在两个 ``{`` 之间，152 个切分点里挂 1 个。）
    2. **最后一个 ``{{`` 之后还没出现 ``}}``** → 整段挂起，等后续字节补齐。

    为什么不按 ``{{Redact:[0-9a-f]{0,64}`` 精确匹配：占位符嵌在 JSON 里时，
    半截 token 后面还跟着 JSON 结构字符（``...{{Redact:aaa"}``），按 hex
    正则会在这些尾随字符上失配，于是"该挂起"被误判成"普通文本"，
    半截占位符被直接发出去。这里宁可多挂：挂起是安全的（flush 一定会吐出），
    提前发出是不可逆的。
    """
    if buf.endswith("{") and not buf.endswith("{{"):
        return 1
    i = buf.rfind("{{")
    if i < 0:
        return 0
    if buf.rfind("}}") > i:
        return 0
    return len(buf) - i


# ── 适配器 ──────────────────────────────────────────────────────
class MitmproxyAdapter(Adapter):
    """在真实 mitmproxy 后面测一个脱敏引擎。"""

    name = "mitmproxy"
    mode = "mitm"

    def __init__(
        self,
        engine: Adapter | None = None,
        *,
        host: str = HOST,
        path: str = PATH,
        ca_dir: Path | str | None = None,
    ):
        self._engine = engine
        self.host = host
        self.path = path
        self._ca_dir = Path(ca_dir) if ca_dir else None

        self._tmp: tempfile.TemporaryDirectory | None = None
        self._ca: LocalCA | None = None
        self._up: FakeUpstream | None = None
        self._master = None
        self._thread: threading.Thread | None = None
        self._addon: _RedactAddon | None = None
        self._proxy_port = 0
        self._mp_ca: Path | None = None
        self._ready = threading.Event()
        self._startup_error: str | None = None

        self._probes = 0

    # ── 生命周期 ────────────────────────────────────────────────
    def prepare(self) -> None:
        if self._engine is None:
            self._engine = _default_engine()

        if self._ca_dir is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="mitmproxy-adapter-")
            workdir = Path(self._tmp.name)
        else:
            workdir = self._ca_dir
            workdir.mkdir(parents=True, exist_ok=True)

        self._ca = LocalCA(workdir / "upstream-ca")
        self._up = FakeUpstream(self._ca).start()

        # mitmproxy 的 CA 必须落在临时 confdir：默认写 ~/.mitmproxy，
        # 多次运行会复用旧 CA，客户端信任的根证书与本次签发的对不上
        mp_confdir = workdir / "mitmproxy"
        self._mp_ca = mp_confdir / "mitmproxy-ca-cert.pem"
        self._proxy_port = _free_port()

        self._thread = threading.Thread(
            target=self._run_master,
            args=(mp_confdir, self._proxy_port),
            daemon=True,
            name="mitmproxy-master",
        )
        self._thread.start()

        if not self._ready.wait(_READY_TIMEOUT):
            raise EngineError(f"mitmproxy 未在 {_READY_TIMEOUT}s 内就绪")
        if self._startup_error:
            raise EngineError(f"mitmproxy 启动失败: {self._startup_error}")

        # CA 文件由 mitmproxy 在启动时写出，等它落盘
        deadline = time.time() + _READY_TIMEOUT
        while time.time() < deadline:
            if self._mp_ca.exists():
                break
            time.sleep(0.05)
        if not self._mp_ca.exists():
            raise EngineError(f"mitmproxy CA 未生成: {self._mp_ca}")

    def _run_master(self, confdir: Path, port: int) -> None:
        """在独立线程的独立 event loop 里跑 DumpMaster。

        mitmproxy 的 Master 要求"构造时已有运行中的 event loop"，
        所以必须在这个线程里 new 一个 loop 并 set 为当前。
        """
        from mitmproxy import options
        from mitmproxy.tools.dump import DumpMaster

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _start() -> None:
            try:
                opts = options.Options(
                    listen_host="127.0.0.1",
                    listen_port=port,
                    confdir=str(confdir),
                    # 假上游是自签证书；这里不校验是**测试夹具**的一部分，
                    # 不是"绕过安全检查"——被测的是脱敏行为，不是 TLS 校验
                    ssl_insecure=True,
                )
                master = DumpMaster(
                    opts, loop=loop, with_termlog=False, with_dumper=False
                )
                self._addon = _RedactAddon(self._engine)   # type: ignore[arg-type]
                master.addons.add(self._addon)
                self._master = master
            except Exception as exc:                       # noqa: BLE001
                self._startup_error = f"{type(exc).__name__}: {exc}"
                self._ready.set()
                return

            self._ready.set()
            await master.run()

        try:
            loop.run_until_complete(_start())
        finally:
            # Windows 的 ProactorEventLoop 会在 close() 时留下未收尾的
            # accept 协程，报 "Task was destroyed but it is pending!"。
            # 不是功能故障，但会污染审计输出、也会让"退出是否干净"没法判断。
            # 先取消所有遗留任务并跑一圈 loop 让取消生效，再关。
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(
                        asyncio.gather(*pending, return_exceptions=True)
                    )
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:                              # noqa: BLE001
                pass
            try:
                loop.close()
            except Exception:                              # noqa: BLE001
                pass

    def teardown(self) -> None:
        if self._master is not None:
            try:
                self._master.shutdown()
            except Exception:                              # noqa: BLE001
                pass
            # 等 event loop 真正退出，否则端口还占着，下一次 prepare 会撞车
            if self._thread is not None:
                self._thread.join(timeout=10)
        for obj in (self._up,):
            if obj is not None:
                try:
                    obj.stop()
                except Exception:                          # noqa: BLE001
                    pass
        if self._ca is not None:
            self._ca.cleanup()
        if self._tmp is not None:
            self._tmp.cleanup()
        self._master = self._addon = self._up = self._ca = None
        self._tmp = None
        self._thread = None

    # ── 能力 ────────────────────────────────────────────────────
    def capabilities(self) -> dict:
        return {
            "detect": True,
            "roundtrip": True,
            "streaming": True,
            "json": True,
            "placeholder_mutation": True,
            "egress": True,
            # 下面三项是本行特有的口径，报告里要能读到
            "engine": type(self._engine).__name__ if self._engine else None,
            "platform": "mitmproxy",
            # 已知局限：占位符若被拆在两个 SSE 帧之间（帧封装插进 token 中间），
            # 字节级挂起判断救不回来。不写这一条等于默认它全能。
            "stream_caveat": "占位符跨 SSE 帧（帧头插进 token 中间）时无法拼接",
        }

    # ── 核心：走一遍真实链路 ────────────────────────────────────
    def _probe(self, text: str) -> str:
        """发一次请求，返回**上游实际收到的 content**。"""
        assert self._up is not None and self._mp_ca is not None
        self._probes += 1
        before = len(self._up.captured)

        raw = _post_via_proxy(
            proxy_port=self._proxy_port,
            target_port=self._up.port,
            path=self.path,
            vhost=self.host,
            payload={
                "model": _MODEL,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": text}],
            },
            ca_cert=self._mp_ca,
        )
        new = self._up.captured[before:]
        if not new:
            raise RuntimeError(
                f"上游没收到请求——链路没通; client={_body_of(raw)[:200]!r}"
            )
        body = new[-1].body_text()
        try:
            return json.loads(body)["messages"][0]["content"]
        except Exception as exc:                           # noqa: BLE001
            raise RuntimeError(
                f"上游 body 无法解析: {exc}; raw={body[:200]!r}"
            ) from exc

    def redact(self, text: str, *, session: str | None = None) -> str:
        """返回 addon 改写后、真正发往上游的文本。"""
        try:
            return self._probe(text)
        except Exception as exc:                           # noqa: BLE001
            raise EngineError(f"{self.name}: {exc}") from exc

    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        try:
            observed = self.redact(text)
        except Exception as exc:                           # noqa: BLE001
            return DetectResult(text=text, error=f"{type(exc).__name__}: {exc}")
        return DetectResult(
            text=text,
            spans=spans_from_diff(text, observed),
            redacted=observed,
        )

    def restore(self, text: str, *, session: str | None = None) -> str:
        """把 text 当上游响应体发回去，看客户端收到什么。

        测的是**响应方向的还原**：addon 的 stream 回调能不能把占位符
        换回原文。与请求方向脱敏是两条独立路径，必须分开测。
        """
        assert self._up is not None and self._mp_ca is not None
        body = json.dumps(
            {"content": [{"type": "text", "text": text}]}, ensure_ascii=False
        ).encode()
        self._up.response = CannedResponse(
            body=body, headers={"Content-Type": "application/json"}
        )

        raw = _post_via_proxy(
            proxy_port=self._proxy_port,
            target_port=self._up.port,
            path=self.path,
            vhost=self.host,
            payload={
                "model": _MODEL,
                "messages": [{"role": "user", "content": "ping"}],
            },
            ca_cert=self._mp_ca,
        )
        payload = _body_of(raw)
        try:
            return json.loads(payload)["content"][0]["text"]
        except Exception as exc:                           # noqa: BLE001
            raise EngineError(
                f"{self.name}: 客户端 body 无法解析: {exc}; raw={payload[:200]!r}"
            ) from exc

    def restore_stream(self, chunks: list[str], *, session: str | None = None) -> str:
        """SSE 分片还原：让上游按 chunks 分块发，返回客户端收到的**完整 SSE 文本**。

        返回值保留 ``data: `` 帧封装 —— 只返回拼接后的 payload 会让
        "帧结构是否被平台破坏"这一维完全测不到。
        """
        assert self._up is not None and self._mp_ca is not None
        self._up.response = CannedResponse(raw_chunks=list(chunks))

        raw = _post_via_proxy(
            proxy_port=self._proxy_port,
            target_port=self._up.port,
            path=self.path,
            vhost=self.host,
            payload={
                "model": _MODEL,
                "stream": True,
                "messages": [{"role": "user", "content": "ping"}],
            },
            ca_cert=self._mp_ca,
        )
        return _body_of(raw).decode("utf-8", errors="replace")

    # ── JSON 协议 ───────────────────────────────────────────────
    def redact_json(self, value, *, session: str | None = None,
                    protocol: str = "generic"):
        """整个 JSON 序列化后送过链路，再解析回来。

        不逐字段递归：递归会掩盖"平台在字段之间搬移内容"这类问题，
        而且真实网关看到的就是一整个 body。
        """
        raw = json.dumps(value, ensure_ascii=False)
        observed = self._probe(raw)
        return json.loads(observed)

    # ── 元信息 ──────────────────────────────────────────────────
    def info(self) -> dict:
        d = super().info()
        d["host"] = self.host
        d["path"] = self.path
        d["proxy_port"] = self._proxy_port
        d["upstream_port"] = self._up.port if self._up else None
        d["engine"] = type(self._engine).__name__ if self._engine else None
        try:
            import importlib.metadata as md
            d["mitmproxy"] = md.version("mitmproxy")
        except Exception:                                  # noqa: BLE001
            d["mitmproxy"] = None
        return d

    def stats(self) -> dict:
        a = self._addon
        return {
            "probes": self._probes,
            "addon_requests": a.requests if a else 0,
            "addon_responses": a.responses if a else 0,
            "addon_errors": len(a.errors) if a else 0,
            "stream_used": bool(a.stream_used) if a else False,
        }


# ── 辅助 ────────────────────────────────────────────────────────
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _default_engine() -> Adapter:
    """默认引擎与 `mitm` 适配器保持一致（Cosy）。

    刻意不用"随便造一个假引擎"：假引擎会让整条链路变成自证。
    两边引擎相同，分数差异才只能归因于承载平台。
    """
    from .cosy import CosyAdapter

    return CosyAdapter()
