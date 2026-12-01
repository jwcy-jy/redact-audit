"""客户端：经 HTTPS 代理发一次真实请求。

用 ``http.client`` 的 ``set_tunnel`` 走 CONNECT——不引第三方依赖，
也不依赖任何 SDK 的代理实现细节。审计要的是"客户端视角发生了什么"，
所以这里必须走真实的 TLS + 真实的 HTTP/1.1。

**关键**：信任锚通过显式 ``SSLContext`` 传入，绝不改系统信任库。
"""
from __future__ import annotations

import http.client
import json
import ssl
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ClientResult:
    ok: bool
    status: int = 0
    body: str = ""
    error: str = ""
    # 客户端这一侧看到的东西（用于对比上游视角）
    sent_body: str = ""


def post_json_via_proxy(
    *,
    proxy_url: str,
    target_host: str,
    target_port: int = 443,
    path: str = "/v1/messages",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
    ca_cert: Path | str | None = None,
    timeout: float = 20.0,
) -> ClientResult:
    """经 proxy_url 向 target_host 发一个 POST，返回响应。"""
    body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")

    ctx = ssl.create_default_context()
    if ca_cert:
        ctx.load_verify_locations(cafile=str(ca_cert))
    # 审计场景下必须验证证书——否则测不出网关有没有正确终止 TLS
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    proxy_host, proxy_port = _split_url(proxy_url)
    # 连接对象指向代理；set_tunnel 填**目标**——http.client 的固定约定。
    # TLS 的 SNI/主机名校验会自动用 _tunnel_host，所以证书校验仍然针对目标域名。
    conn = http.client.HTTPSConnection(
        proxy_host, proxy_port, context=ctx, timeout=timeout
    )
    conn.set_tunnel(target_host, target_port)

    hdrs = {
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        "Accept": "application/json",
    }
    if headers:
        hdrs.update(headers)

    try:
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", errors="replace")
        return ClientResult(
            ok=200 <= resp.status < 300,
            status=resp.status,
            body=text,
            sent_body=body.decode("utf-8"),
        )
    except Exception as exc:                                # noqa: BLE001
        return ClientResult(
            ok=False, error=f"{type(exc).__name__}: {exc}",
            sent_body=body.decode("utf-8"),
        )
    finally:
        try:
            conn.close()
        except Exception:                                    # noqa: BLE001
            pass


def _split_url(url: str) -> tuple[str, int]:
    s = url.split("://", 1)[-1]
    if "/" in s:
        s = s.split("/", 1)[0]
    if ":" in s:
        h, p = s.rsplit(":", 1)
        return h, int(p)
    return s, 8080
