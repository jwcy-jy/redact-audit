"""假上游：TLS 服务器，记录**精确的请求字节**。

审计 MITM 型网关时，唯一可信的"网关到底发了什么"证据，是在链路末端
把字节原样抓下来。客户端的视角、网关的自述、日志都不算数——只有上游收到的字节算数。

所以这个服务器做两件事：
1. 按 SNI 动态签发叶证书（主机名事先不知道）
2. 把解密后的应用层字节**原样**存下来，不做任何解析后再序列化
"""
from __future__ import annotations

import json
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .ca import LocalCA


@dataclass
class CapturedRequest:
    """一次上游收到的请求。raw 是解密后的原始字节，未经任何重写。"""

    seq: int
    host: str
    method: str
    path: str
    headers: dict[str, str]
    raw: bytes
    received_at: float = field(default_factory=time.time)

    @property
    def body(self) -> bytes:
        """从 raw 里切出 body（不重新编码，直接切片）。"""
        i = self.raw.find(b"\r\n\r\n")
        return self.raw[i + 4:] if i >= 0 else b""

    def text(self, encoding: str = "utf-8") -> str:
        return self.raw.decode(encoding, errors="replace")

    def body_text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")


@dataclass
class CannedResponse:
    """上游返回什么。审计只关心请求侧，响应侧够用即可。"""

    status: int = 200
    headers: dict[str, str] = field(default_factory=lambda: {
        "Content-Type": "application/json",
    })
    body: bytes = b'{"ok":true}'
    # 若给出 chunks，则按 SSE 分块发送（每条自动补 data: 前缀与 \n\n）
    sse_chunks: list[str] | None = None
    # 若给出 raw_chunks，则**逐字原样**发送，不做任何封装。
    # 这是测分片安全的唯一正确方式：调用方给的是"真实 SSE 文本被切开后的片段"，
    # 再套一层 data: 就变成了双重封装，测的就不是分片了。
    raw_chunks: list[str] | None = None

    def render(self) -> bytes:
        if self.raw_chunks is not None:
            return "".join(self.raw_chunks).encode()
        if self.sse_chunks is None:
            return self.body
        return b"".join(
            f"data: {c}\n\n".encode() for c in self.sse_chunks
        ) + b"data: [DONE]\n\n"

    def parts(self) -> tuple[bytes, list[bytes]]:
        """返回 (响应头, 按 TCP 写次数切好的 body 片段)。

        必须分多次 sendall：一次性 sendall 会让网关永远看到"一个巨大的 chunk"，
        分片还原的边界处理根本没被测到。
        """
        r = self
        body = r.render()
        lines = [f"HTTP/1.1 {r.status} OK"]
        hdrs = dict(r.headers)
        hdrs["Content-Length"] = str(len(body))
        if r.sse_chunks is not None or r.raw_chunks is not None:
            hdrs["Content-Type"] = "text/event-stream"
            hdrs["Cache-Control"] = "no-cache"
        hdrs["Connection"] = "close"
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode()

        if r.raw_chunks is not None:
            pieces = [c.encode() for c in r.raw_chunks if c]
        else:
            pieces = [body]
        return head, pieces


class FakeUpstream:
    """本地假上游。用完必须 stop()，否则端口泄漏到后续测试。"""

    def __init__(
        self,
        ca: LocalCA,
        host: str = "127.0.0.1",
        port: int = 0,
        response: CannedResponse | None = None,
        cert_dir: Path | None = None,
    ):
        self.ca = ca
        self.host = host
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(64)
        self.port = self._sock.getsockname()[1]
        self.response = response or CannedResponse()
        self.cert_dir = cert_dir or ca.workdir

        self.captured: list[CapturedRequest] = []
        self.errors: list[str] = []
        self._lock = threading.Lock()
        self._seq = 0
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._ctx_cache: dict[str, ssl.SSLContext] = {}
        self._acceptor = threading.Thread(target=self._accept_loop, daemon=True)

    # ── 生命周期 ────────────────────────────────────────────────
    def start(self) -> "FakeUpstream":
        self._acceptor.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        for t in self._threads:
            t.join(timeout=2.0)

    def __enter__(self) -> "FakeUpstream":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # ── 内部 ────────────────────────────────────────────────────
    def _ctx_for(self, sni: str | None) -> ssl.SSLContext:
        name = sni or "localhost"
        if name in self._ctx_cache:
            return self._ctx_cache[name]
        issued = self.ca.issue(name)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(issued.cert_path), str(issued.key_path))
        self._ctx_cache[name] = ctx
        return ctx

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            t = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            t.start()
            self._threads.append(t)

    def _serve(self, conn: socket.socket) -> None:
        try:
            base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            first = self.ca.issue("placeholder.invalid")
            base.load_cert_chain(str(first.cert_path), str(first.key_path))

            def on_sni(sslobj, servername, _ctx):
                try:
                    sslobj.context = self._ctx_for(servername)
                except Exception as exc:                     # noqa: BLE001
                    self.errors.append(f"sni {servername}: {exc}")

            base.sni_callback = on_sni
            tls = base.wrap_socket(conn, server_side=True)
        except Exception as exc:                             # noqa: BLE001
            self.errors.append(f"handshake: {exc}")
            try:
                conn.close()
            except OSError:
                pass
            return

        try:
            sni = tls.server_hostname if hasattr(tls, "server_hostname") else None
            raw = self._read_one_request(tls)
            if raw is None:
                return
            method, path, headers = _parse_head(raw)
            with self._lock:
                self._seq += 1
                self.captured.append(CapturedRequest(
                    seq=self._seq,
                    host=headers.get("host", sni or ""),
                    method=method, path=path, headers=headers, raw=raw,
                ))
            head, pieces = self.response.parts()
            tls.sendall(head)
            # 逐片发、片间留缝：不然 TCP 会把它们合并成一个段，
            # 网关侧永远只看到一次 recv，"分片"根本没发生。
            for i, piece in enumerate(pieces):
                tls.sendall(piece)
                if i + 1 < len(pieces):
                    time.sleep(0.004)
        except Exception as exc:                             # noqa: BLE001
            self.errors.append(f"io: {exc}")
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def _read_one_request(self, tls: ssl.SSLSocket) -> bytes | None:
        """读一个完整请求（含 body），返回原始字节。"""
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = tls.recv(65536)
            if not chunk:
                return None
            buf += chunk
        head_end = buf.find(b"\r\n\r\n") + 4
        head = buf[:head_end]
        _, _, headers = _parse_head(head)
        lower = {k.lower(): v for k, v in headers.items()}

        if "content-length" in lower:
            need = int(lower["content-length"])
            while len(buf) - head_end < need:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                buf += chunk
        elif lower.get("transfer-encoding", "").lower() == "chunked":
            while not buf.endswith(b"0\r\n\r\n"):
                chunk = tls.recv(65536)
                if not chunk:
                    break
                buf += chunk
        return buf

    def _build_response(self) -> bytes:
        head, pieces = self.response.parts()
        return head + b"".join(pieces)


def _parse_head(raw: bytes) -> tuple[str, str, dict[str, str]]:
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    parts = lines[0].split(" ") if lines else ["", "", ""]
    method = parts[0] if len(parts) > 0 else ""
    path = parts[1] if len(parts) > 1 else ""
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            # 键统一小写：HTTP 头名大小写不敏感，保留原样会让
            # headers.get("host") 取不到 "Host"。
            headers[k.strip().lower()] = v.strip()
    return method, path, headers


def dump_captured(reqs: list[CapturedRequest], path: Path) -> None:
    """把抓到的原始字节落盘，便于人工复核（这是报告里"怎么复现"的依据）。"""
    payload = [
        {
            "seq": r.seq,
            "host": r.host,
            "method": r.method,
            "path": r.path,
            "headers": r.headers,
            "raw_len": len(r.raw),
            "raw_utf8": r.text(),
        }
        for r in reqs
    ]
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
