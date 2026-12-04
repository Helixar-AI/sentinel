"""Cryptographic assets, fingerprints and the raw finding tuple of the pq module."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Tuple

from sentinel.pq.classify import Classification

# Members that make up an RFC 7638 thumbprint input, by key type.
_THUMBPRINT_MEMBERS = {
    "RSA": ("e", "kty", "n"),
    "EC": ("crv", "kty", "x", "y"),
    "OKP": ("crv", "kty", "x"),
    "AKP": ("alg", "kty", "pub"),
}


@dataclass(frozen=True)
class CryptoAsset:
    asset_type: str  # algorithm | certificate | protocol | related-crypto-material
    name: str
    classification: Optional[Classification]
    location: str
    # tls-handshake | certificate | advertised-alg | jwks | config | classification
    source: str
    fingerprint: Optional[str]
    details: Tuple[Tuple[str, str], ...]
    # (kind, bom_ref); kind is signatureAlgorithm, subjectPublicKey or algorithm.
    refs: Tuple[Tuple[str, str], ...] = ()

    def sort_key(self) -> Tuple[str, str, str, str, str, str]:
        c = self.classification
        return (
            self.asset_type,
            self.name,
            (c.parameter_set if c else None) or "",
            c.usage.value if c else "",
            self.location,
            self.fingerprint or "",
        )

    def bom_ref(self) -> str:
        digest = hashlib.sha256("\x1f".join(self.sort_key()).encode()).hexdigest()
        return "crypto-" + digest[:16]

    def to_dict(self) -> Dict[str, Any]:
        c = self.classification
        classification: Optional[Dict[str, Any]] = None
        if c is not None:
            classification = {
                "alg_class": c.alg_class.value,
                "algorithm": c.algorithm,
                "usage": c.usage.value,
                "parameter_set": c.parameter_set,
                "nist_level": c.nist_level,
                "security_bits": c.security_bits,
                "classical_component": c.classical_component,
                "quantum_vulnerable": c.quantum_vulnerable,
            }
        return {
            "asset_type": self.asset_type,
            "bom_ref": self.bom_ref(),
            "name": self.name,
            "classification": classification,
            "location": self.location,
            "source": self.source,
            "fingerprint": self.fingerprint,
            "details": {k: v for k, v in self.details},
            "refs": [{"kind": kind, "ref": ref} for kind, ref in self.refs],
        }


class PqFinding(NamedTuple):
    check_key: str  # pq_NNN
    detail: str
    location: str
    classifications: Tuple[Classification, ...]
    properties: Dict[str, str]


def algorithm_asset(c: Classification) -> CryptoAsset:
    """A global algorithm asset, keyed by (algorithm, parameter set, usage)."""
    return CryptoAsset(
        asset_type="algorithm",
        name=c.algorithm,
        classification=c,
        location="",
        source="classification",
        fingerprint=None,
        details=(),
    )


def algorithm_ref(c: Classification) -> str:
    return algorithm_asset(c).bom_ref()


def _key_size(c: Classification) -> str:
    m = re.fullmatch(r"(?:RSA|DSA|DH|P)-(\d+)", c.algorithm)
    if m:
        return m.group(1)
    return {"Ed25519": "256", "X25519": "256", "Ed448": "456"}.get(c.algorithm, "")


def public_key_asset(
    c: Classification, location: str, fingerprint: str, source: str
) -> CryptoAsset:
    return CryptoAsset(
        asset_type="related-crypto-material",
        name=c.algorithm,
        classification=c,
        location=location,
        source=source,
        fingerprint=fingerprint,
        details=(("type", "public-key"), ("size", _key_size(c))),
        refs=(("algorithm", algorithm_ref(c)),),
    )


def sha256_text(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()


def spki_fingerprint(spki_der: bytes) -> str:
    return "sha256:" + hashlib.sha256(spki_der).hexdigest()


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 thumbprint input of a JWK, hashed. AKP uses alg, kty and pub."""
    members: List[str] = list(_THUMBPRINT_MEMBERS.get(str(jwk.get("kty")), ("kty",)))
    subset = {m: jwk.get(m) for m in members if m in jwk}
    canonical = json.dumps(subset, sort_keys=True, separators=(",", ":"))
    return sha256_text(canonical)


__all__ = [
    "CryptoAsset",
    "PqFinding",
    "algorithm_asset",
    "algorithm_ref",
    "jwk_thumbprint",
    "public_key_asset",
    "sha256_text",
    "spki_fingerprint",
]
