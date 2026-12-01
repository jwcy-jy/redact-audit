"""本地 CA 与按域名签发的叶证书。

MITM 型脱敏网关的审计必须能解密 TLS，所以需要一套**测试专用**的证书。
这套证书只在本机测试进程内使用，通过环境变量注入给被测客户端
（`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`），
**不写入系统信任库**——那会把一次测试变成一台机器的长期风险。
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "redact-audit test only"),
    ])


@dataclass(frozen=True)
class IssuedCert:
    """一张签发好的证书，含私钥与落盘路径。"""

    host: str
    cert_path: Path
    key_path: Path
    not_before: _dt.datetime
    not_after: _dt.datetime


class LocalCA:
    """测试专用根 CA。生命周期由调用方控制，用完即弃。"""

    def __init__(self, workdir: Path, common_name: str = "redact-audit test CA"):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self._key = ec.generate_private_key(ec.SECP256R1())
        nb, na = _now() - _dt.timedelta(minutes=5), _now() + _dt.timedelta(days=2)
        self._cert = (
            x509.CertificateBuilder()
            .subject_name(_name(common_name))
            .issuer_name(_name(common_name))
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb)
            .not_valid_after(na)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(self._key, hashes.SHA256())
        )
        self.ca_cert_path = self.workdir / "ca.crt"
        self.ca_key_path = self.workdir / "ca.key"
        self.ca_cert_path.write_bytes(
            self._cert.public_bytes(serialization.Encoding.PEM)
        )
        self.ca_key_path.write_bytes(
            self._key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self._issued: dict[str, IssuedCert] = {}

    # ── 对外 ────────────────────────────────────────────────────
    def issue(self, host: str) -> IssuedCert:
        """为 host 签发（或复用）一张叶证书。"""
        if host in self._issued:
            return self._issued[host]

        key = ec.generate_private_key(ec.SECP256R1())
        nb, na = _now() - _dt.timedelta(minutes=5), _now() + _dt.timedelta(days=1)

        san: list[x509.GeneralName] = []
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            san.append(x509.DNSName(host))

        cert = (
            x509.CertificateBuilder()
            .subject_name(_name(host))
            .issuer_name(self._cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb)
            .not_valid_after(na)
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
            .sign(self._key, hashes.SHA256())
        )

        safe = host.replace(":", "_").replace("*", "_")
        cp = self.workdir / f"leaf-{safe}.crt"
        kp = self.workdir / f"leaf-{safe}.key"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        out = IssuedCert(host=host, cert_path=cp, key_path=kp, not_before=nb, not_after=na)
        self._issued[host] = out
        return out

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        """给被测客户端注入的信任环境变量。三个生态各一套。"""
        e = {
            # Node / undici / axios(node)
            "NODE_EXTRA_CA_CERTS": str(self.ca_cert_path),
            # Python requests / urllib3 / httpx
            "REQUESTS_CA_BUNDLE": str(self.ca_cert_path),
            "SSL_CERT_FILE": str(self.ca_cert_path),
            # Go
            "SSL_CERT_DIR": str(self.workdir),
        }
        if extra:
            e.update(extra)
        return e

    def cleanup(self) -> None:
        for p in self.workdir.glob("*"):
            try:
                p.unlink()
            except OSError:
                pass
