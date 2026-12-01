"""参考 MITM 网关：终止 TLS、读请求、可选改写、转发上游。

为什么需要它：EGRESS-1 的命题是"网关有没有把明文发给上游"。要回答这个问题，
必须真的有一条链路——客户端 → 网关 → 上游。真实网关（VibeGuard 等）未必在
当前机器上，所以这里给一个行为等价的参考实现，把"网关该做的事"显式化。

关键设计：``transform`` 是可插拔的。

- ``transform=None``（默认）→ **纯转发**。这是**对照组**：上游必须收到完整明文。
  如果这一步都抓不到密钥，说明观测链路本身坏了，后面所有"没泄漏"的结论都不可信。
- 传一个脱敏函数 → 变成"脱敏网关"。上游收到什么，就是脱敏做得好不好的唯一证据。

网关对上游**验证证书**（信任 LocalCA），对客户端**出示 LocalCA 签发的叶证书**。
两端都不绕过 TLS，这样测出来的才是真实部署下会发生的事。
"""
from __future__ import annotations

import socket
import ssl
import threading
from dataclasses import dataclass, field
from typing import Callable

Transform = Callable[[bytes, bytes], tuple[bytes, bytes]]
"""transform(head, body) -> (head, body)。head 含请求行与头部（不含结尾空行）。"""


def read_http_request(sock: socket.socket, limit: int = 8 << 20) -> tuple[bytes, bytes] | None:
    """从（已解密的）socket 读一个完整 HTTP 请求，返回 (head, body)。

    支持 Content-Length 与 chunked。读不到完整请求时返回 None。
    """
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > limit:
            return None

    head, rest = buf.split(b"\r\n\r\n", 1)
    lower = head.lower()

    if b"transfer-encoding:" in lower and b"chunked" in lower:
        body = b""
        while True:
            while b"\r\n" not in rest:
                chunk = sock.recv(65536)
                if not chunk:
                    return None
                rest += chunk
            size_line, rest = rest.split(b"\r\n", 1)
            try:
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                return None
            while len(rest) < size + 2:
                chunk = sock.recv(65536)
                if not chunk:
                    return None
                rest += chunk
            body += rest[:size]
            rest = rest[size + 2:]
            if size == 0:
                return head, body
    else:
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    length = 0
                break
        while len(rest) < length:
            chunk = sock.recv(65536)
            if not chunk:
                return None
            rest += chunk
        return head, rest[:length]


@dataclass
class GatewayEvent:
    """网关经手的一次请求——用于证明"网关确实看到了这段明文"。"""

    host: str
    method: str
    path: str
    in_body: bytes
    out_body: bytes
    changed: bool


def read_http_response(sock: socket.socket, limit: int = 8 << 20) -> tuple[bytes, bytes] | None:
    """读一个完整响应，返回 (head, 已解块 body)。

    上游用 ``Connection: close`` 时读到 EOF 即可；chunked 会在返回前解块，
    这样调用方拿到的一定是裸 body，改长度时不用再管分块框架。
    """
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > limit:
            return None

    head, rest = buf.split(b"\r\n\r\n", 1)
    lower = head.lower()
    chunked = b"transfer-encoding:" in lower and b"chunked" in lower

    length = None
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                length = None
            break

    while True:
        if chunked:
            if rest.endswith(b"0\r\n\r\n"):
                break
        elif length is not None and len(rest) >= length:
            break
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk

    if chunked:
        return head, _dechunk(rest)
    if length is not None:
        return head, rest[:length]
    return head, rest


def _dechunk(data: bytes) -> bytes:
    out = b""
    while True:
        i = data.find(b"\r\n")
        if i < 0:
            return out
        try:
            size = int(data[:i].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return out
        data = data[i + 2:]
        if size == 0:
            return out
        out += data[:size]
        data = data[size + 2:]


def _rewrite_response_head(head: bytes, body: bytes) -> bytes:
    """响应头同样要重算 Content-Length，并去掉 chunked 标记。"""
    lines = head.split(b"\r\n")
    out = [lines[0]] if lines else [b"HTTP/1.1 200 OK"]
    for line in lines[1:]:
        low = line.lower()
        if low.startswith(b"content-length:") or low.startswith(b"transfer-encoding:"):
            continue
        out.append(line)
    out.append(b"Content-Length: " + str(len(body)).encode())
    return b"\r\n".join(out)


def read_response_head(sock: socket.socket, limit: int = 65536) -> tuple[bytes, bytes] | None:
    """只读响应头，把已经读到的 body 前缀一并返回（流式改写要用）。"""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > limit:
            return None
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head, rest


def _strip_framing(head: bytes) -> bytes:
    """去掉 Content-Length / chunked，改 Connection: close —— 流式改写后长度未知。"""
    lines = head.split(b"\r\n")
    out = [lines[0]] if lines else [b"HTTP/1.1 200 OK"]
    for line in lines[1:]:
        low = line.lower()
        if low.startswith(b"content-length:") or low.startswith(b"transfer-encoding:"):
            continue
        if low.startswith(b"connection:"):
            continue
        out.append(line)
    out.append(b"Connection: close")
    return b"\r\n".join(out)


@dataclass
class ReferenceGateway:
    """最小可用 MITM 网关。"""

    ca: object                                   # LocalCA，鸭子类型
    upstream_host: str = "127.0.0.1"
    upstream_port: int = 0
    listen_host: str = "127.0.0.1"
    listen_port: int = 0
    transform: Transform | None = None
    # 响应侧改写：网关"还原"发生在这里（上游返回占位符，客户端应看到原文）
    response_transform: Transform | None = None
    # 流式还原：stream_restore(prefix, sock) 是生成器，逐段 yield 已还原字节。
    # 给了它就优先于 response_transform —— SSE 必须走这条，否则分片占位符拼不回来。
    stream_restore: object | None = None

    events: list[GatewayEvent] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    _sock: socket.socket | None = field(default=None, init=False, repr=False)
    _stop: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _thread: threading.Thread | None = field(default=None, init=False, repr=False)
    _workers: list[threading.Thread] = field(default_factory=list, init=False, repr=False)
    _ctxs: dict[str, ssl.SSLContext] = field(default_factory=dict, init=False, repr=False)

    # ── 生命周期 ────────────────────────────────────────────────
    def start(self) -> "ReferenceGateway":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.listen_host, self.listen_port))
        s.listen(64)
        self._sock = s
        self.listen_port = s.getsockname()[1]
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        for t in self._workers:
            t.join(timeout=2.0)

    def __enter__(self) -> "ReferenceGateway":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    @property
    def url(self) -> str:
        return f"http://{self.listen_host}:{self.listen_port}"

    # ── 内部 ────────────────────────────────────────────────────
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()
            self._workers.append(t)

    def _ctx_for(self, host: str) -> ssl.SSLContext:
        if host in self._ctxs:
            return self._ctxs[host]
        issued = self.ca.issue(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(issued.cert_path), str(issued.key_path))
        self._ctxs[host] = ctx
        return ctx

    def _handle(self, conn: socket.socket) -> None:
        tls = None
        try:
            # 1) CONNECT 握手
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(8192)
                if not chunk:
                    conn.close()
                    return
                head += chunk
            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = line.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                conn.close()
                return
            hostport = parts[1]
            host = hostport.rsplit(":", 1)[0] if ":" in hostport else hostport
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

            # 2) 终止 TLS（用该 host 的叶证书）
            ctx = self._ctx_for(host)
            tls = ctx.wrap_socket(conn, server_side=True)
            # 3) 读请求
            req = read_http_request(tls)
            if req is None:
                return
            rhead, rbody = req
            rline = rhead.split(b"\r\n", 1)[0].decode("latin-1")
            rparts = rline.split()
            method = rparts[0] if rparts else "?"
            path = rparts[1] if len(rparts) > 1 else "/"

            # 4) 可选改写
            ohead, obody = rhead, rbody
            if self.transform is not None:
                ohead, obody = self.transform(rhead, rbody)
            self.events.append(
                GatewayEvent(host, method, path, rbody, obody, obody != rbody)
            )

            # 5) 转发上游（验证上游证书，不绕过）
            up_ctx = ssl.create_default_context()
            up_ctx.load_verify_locations(cafile=str(self.ca.ca_cert_path))
            up_ctx.check_hostname = True
            raw = socket.create_connection(
                (self.upstream_host, self.upstream_port), timeout=15
            )
            with up_ctx.wrap_socket(raw, server_hostname=host) as up:
                fixed = _rewrite_head(ohead, obody)
                up.sendall(fixed + b"\r\n\r\n" + obody)
                # 6) 回传响应。优先级：流式还原 > 整体改写 > 裸透传。
                #    顺序不能反：response_transform 为 None 时若先判它，
                #    stream_restore 就永远轮不到（踩过这个坑）。
                if self.stream_restore is not None:
                    # 流式：逐块还原，占位符被拆开也能正确拼回（SSE 场景必走这条）
                    rh = read_response_head(up)
                    if rh is not None:
                        shead, prefix = rh
                        tls.sendall(_strip_framing(shead) + b"\r\n\r\n")
                        for out in self.stream_restore(prefix, up):
                            if out:
                                tls.sendall(out)
                elif self.response_transform is not None:
                    resp = read_http_response(up)
                    if resp is not None:
                        shead, sbody = resp
                        o_shead, o_sbody = self.response_transform(shead, sbody)
                        tls.sendall(
                            _rewrite_response_head(o_shead, o_sbody)
                            + b"\r\n\r\n" + o_sbody
                        )
                else:
                    while True:
                        data = up.recv(65536)
                        if not data:
                            break
                        tls.sendall(data)
        except Exception as exc:                             # noqa: BLE001
            self.errors.append(f"gateway: {type(exc).__name__}: {exc}")
        finally:
            for s in (tls, conn):
                if s is None:
                    continue
                try:
                    s.close()
                except OSError:
                    pass


def _rewrite_head(head: bytes, body: bytes) -> bytes:
    """把 Content-Length 对齐到实际 body 长度——改写后长度几乎必然变化。"""
    lines = head.split(b"\r\n")
    out = [lines[0]]
    for line in lines[1:]:
        low = line.lower()
        if low.startswith(b"content-length:"):
            continue
        if low.startswith(b"transfer-encoding:"):
            continue
        out.append(line)
    out.append(b"Content-Length: " + str(len(body)).encode())
    return b"\r\n".join(out)
