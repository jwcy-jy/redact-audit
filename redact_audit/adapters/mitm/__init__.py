"""MITM 适配器：真实 TLS 链路下的脱敏审计。

与 offline 适配器（Cosy）的根本差别：offline 只能看"函数返回了什么"，
而这里能看"**上游实际收到了什么字节**"。前者可以被实现细节骗过，
后者不能。
"""
from __future__ import annotations

from .ca import IssuedCert, LocalCA
from .client import ClientResult, post_json_via_proxy
from .gateway import (
    GatewayEvent,
    ReferenceGateway,
    read_http_request,
    read_http_response,
    read_response_head,
)
from .proxy import ConnectAttempt, ConnectProxy
from .upstream import CapturedRequest, CannedResponse, FakeUpstream, dump_captured

__all__ = [
    "IssuedCert", "LocalCA",
    "ClientResult", "post_json_via_proxy",
    "GatewayEvent", "ReferenceGateway",
    "read_http_request", "read_http_response", "read_response_head",
    "ConnectAttempt", "ConnectProxy",
    "CapturedRequest", "CannedResponse", "FakeUpstream", "dump_captured",
]
