"""Shared builders for the pq transport tests: certificate chains, fake probe backends."""
from __future__ import annotations

import base64
import datetime
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from sentinel.pq.tlsprobe import HandshakeAttempt, TlsProbeResult

_NOT_BEFORE = datetime.datetime(2026, 1, 1)
_NOT_AFTER = datetime.datetime(2036, 1, 1)


def _new_key(spec: str):
    if spec == "rsa2048":
        return rsa.generate_private_key(65537, 2048)
    if spec == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if spec == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    raise ValueError(f"unknown key spec: {spec}")


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _build(subject: str, subject_key, issuer: str, signing_key, ca: bool) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(signing_key, hashes.SHA256())


def make_chain(leaf: str, inter: Optional[str] = None) -> List[bytes]:
    """DER certificates, leaf first.

    Key specs are ``rsa2048``, ``p256`` and ``p384``. Without
    ``inter`` the leaf is self-signed and the chain has one entry. With it, the
    leaf is signed by a CA holding a key of that spec.
    """
    leaf_key = _new_key(leaf)
    if inter is None:
        certs = [_build("leaf.test", leaf_key, "leaf.test", leaf_key, ca=False)]
    else:
        inter_key = _new_key(inter)
        certs = [
            _build("leaf.test", leaf_key, "inter.test", inter_key, ca=False),
            _build("inter.test", inter_key, "inter.test", inter_key, ca=True),
        ]
    return [c.public_bytes(serialization.Encoding.DER) for c in certs]


def load_pem_chain(name: str) -> List[bytes]:
    """DER certificates from a public-only PEM fixture in ``data/``, in file order."""
    text = (Path(__file__).parent / "data" / name).read_text(encoding="ascii")
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, flags=re.DOTALL
    )
    return [base64.b64decode("".join(block.split())) for block in blocks]


def _encode_oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    body = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append((arc & 0x7F) | 0x80)
            arc >>= 7
        body.extend(reversed(chunk))
    if len(body) > 127:
        raise ValueError("OID too long for a short-form length")
    return bytes([0x06, len(body)]) + bytes(body)


def patch_sig_oid(der: bytes, old: str, new: str) -> bytes:
    """Replace every DER encoding of OID ``old`` with ``new``.

    Both must encode to the same length, so no enclosing length changes. The
    result still parses, but its signature no longer verifies. It is used to
    make SHA-1 and ML-DSA signed certificates, which the installed OpenSSL
    will not sign.
    """
    old_der, new_der = _encode_oid(old), _encode_oid(new)
    if len(old_der) != len(new_der):
        raise ValueError("old and new OIDs must have the same encoded length")
    if old_der not in der:
        raise ValueError("old OID not present in the certificate")
    return der.replace(old_der, new_der)


def handshake_attempt(**overrides: Any) -> HandshakeAttempt:
    """A completed TLS 1.3 handshake that negotiated X25519MLKEM768."""
    base = HandshakeAttempt(
        ok=True,
        version="TLS1.3",
        group="X25519MLKEM768",
        group_codepoint=4588,
        cipher_suite="TLS_AES_128_GCM_SHA256",
        error="",
        failure_kind="",
    )
    return replace(base, **overrides)


def failed_attempt(
    kind: str = "tls", error: str = "remote error: tls: handshake failure"
) -> HandshakeAttempt:
    return HandshakeAttempt(
        ok=False,
        version=None,
        group=None,
        group_codepoint=None,
        cipher_suite=None,
        error=error,
        failure_kind=kind,
    )


def probe_result(**overrides: Any) -> TlsProbeResult:
    """A reachable, hybrid-capable TLS 1.3 server with a verified, empty chain."""
    base = TlsProbeResult(
        host="127.0.0.1",
        sni="",
        port=443,
        reachable=True,
        max_version="TLS1.3",
        hybrid_only=handshake_attempt(),
        mixed=handshake_attempt(),
        chain_der=[],
        chain_verified=True,
        verify_error="",
        backend="go-crypto-tls",
        backend_version="go1.26.4",
        error="",
    )
    return replace(base, **overrides)


class FakeBackend:
    """A TlsProbeBackend that returns canned results and records its calls."""

    name = "fake-backend"
    version = "0"

    def __init__(self, results: Dict[Tuple[str, int], Union[TlsProbeResult, Exception]]):
        self.results = results
        self.calls: List[Tuple[str, int, str, str]] = []

    def probe(
        self, ip: str, port: int, sni: str, verify_name: str, timeout: float
    ) -> TlsProbeResult:
        self.calls.append((ip, port, sni, verify_name))
        outcome = self.results[(ip, port)]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def write_helper_fixture(path: Path, chain: Optional[List[bytes]] = None) -> Path:
    """Write helper JSON with the helper's key set, carrying a real certificate chain."""
    if chain is None:
        chain = make_chain("p256")
    attempt = {
        "ok": True,
        "version": "TLS1.3",
        "group": "X25519MLKEM768",
        "group_codepoint": 4588,
        "cipher_suite": "TLS_AES_128_GCM_SHA256",
        "error": "",
        "failure_kind": "",
    }
    payload = {
        "schema": 1,
        "backend": "go-crypto-tls",
        "backend_version": "go1.26.4",
        "helper_version": "0.1.0",
        "host": "127.0.0.1",
        "sni": "",
        "port": 443,
        "reachable": True,
        "max_version": "TLS1.3",
        "hybrid_only": attempt,
        "mixed": dict(attempt),
        "chain_der_b64": [base64.b64encode(c).decode("ascii") for c in chain],
        "chain_verified": True,
        "verify_error": "",
        "error": "",
    }
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    return path
