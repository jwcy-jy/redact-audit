"""CONNECT 代理：把客户端的 TLS 连接接进来，转给假上游。

这是 MITM 审计的第一跳。客户端以为自己在连 ``api.example.com:443``，
实际连到这里；这里解出 CONNECT 里的目标主机名，回 200，
然后**不再自己终止 TLS**，而是把 socket 原样转给假上游去终止——
因为假上游才是我们真正想观察的那一端。

不做 TLS 终止的好处：证书只由上游签发一次，SNI 自然传递，
不会出现"代理和上游签了不同证书"这种自己骗自己的情况。
"""
from __future__ import annotations

import select
import socket
import threading
from dataclasses import dataclass, field


@dataclass
class ConnectAttempt:
    """一次 CONNECT。审计关心的是目标主机名——它决定网关会伪装成谁。"""

    host: str
    port: int
    ok: bool
    note: str = ""


@dataclass
class ConnectProxy:
    """极简 HTTP CONNECT 代理，只做转发，不解析应用层。"""

    upstream_host: str = "127.0.0.1"
    upstream_port: int = 0
    listen_host: str = "127.0.0.1"
    listen_port: int = 0

    attempts: list[ConnectAttempt] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    _sock: socket.socket | None = field(default=None, init=False, repr=False)
    _stop: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _thread: threading.Thread | None = field(default=None, init=False, repr=False)
    _workers: list[threading.Thread] = field(default_factory=list, init=False, repr=False)

    # ── 生命周期 ────────────────────────────────────────────────
    def start(self) -> "ConnectProxy":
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

    def __enter__(self) -> "ConnectProxy":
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

    def _handle(self, conn: socket.socket) -> None:
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(8192)
                if not chunk:
                    conn.close()
                    return
                head += chunk
                if len(head) > 65536:
                    self.errors.append("connect head too large")
                    conn.close()
                    return

            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = line.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                # 非 CONNECT：审计场景不处理明文 HTTP
                self.attempts.append(ConnectAttempt("", 0, False, f"not CONNECT: {line[:60]}"))
                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                conn.close()
                return

            hostport = parts[1]
            if ":" in hostport:
                h, p = hostport.rsplit(":", 1)
                try:
                    port = int(p)
                except ValueError:
                    port = 443
            else:
                h, port = hostport, 443

            self.attempts.append(ConnectAttempt(h, port, True, "forwarded"))

            up = socket.create_connection(
                (self.upstream_host, self.upstream_port), timeout=10
            )
            # 注意：这里**不能**自己回 200。CONNECT 的 200 必须由真正
            # 终止 TLS 的那一端（网关）发出。代理也回一个的话，客户端会
            # 收到两个 200，第二个落在 TLS 流位置上，表现为
            # SSLError: WRONG_VERSION_NUMBER。
            #
            # 所以代理只做一件事：把客户端发来的原始字节（含 CONNECT 头）
            # 全量转给网关，再把网关的字节原样转回去。
            up.sendall(head)
            try:
                self._splice(conn, up)
            finally:
                for s in (up, conn):
                    try:
                        s.close()
                    except OSError:
                        pass
        except Exception as exc:                             # noqa: BLE001
            self.errors.append(f"connect: {exc}")
            try:
                conn.close()
            except OSError:
                pass

    def _splice(self, a: socket.socket, b: socket.socket) -> None:
        """双向转发原始字节，正确处理半关闭。

        **必须把 EOF 传下去**：一端读完（recv 返回 b""）时，要对对端
        ``shutdown(SHUT_WR)``，否则对端永远等不到 EOF。响应头带
        ``Connection: close`` 时客户端正是靠 EOF 判断响应结束的——
        漏了这一步会表现成"响应读超时"，而不是任何显式错误（踩过）。
        """
        a.setblocking(False)
        b.setblocking(False)
        peer_of = {a: b, b: a}
        alive = {a, b}
        while alive:
            try:
                r, _, x = select.select(list(alive), [], list(alive), 5.0)
            except (OSError, ValueError):
                return
            for s in x:
                alive.discard(s)
            for s in r:
                if s not in alive:
                    continue
                try:
                    data = s.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    data = b""
                if not data:
                    # 这一侧读完了：关掉对端的写方向，把 EOF 传过去
                    alive.discard(s)
                    peer = peer_of[s]
                    try:
                        peer.shutdown(socket.SHUT_WR)
                    except OSError:
                        alive.discard(peer)
                    continue
                peer = peer_of[s]
                if peer not in alive:
                    continue
                try:
                    peer.sendall(data)
                except OSError:
                    alive.discard(peer)
                    try:
                        s.shutdown(socket.SHUT_RD)
                    except OSError:
                        alive.discard(s)
            if self._stop.is_set():
                return
