"""Shared classification model and severity policy for the pq module.

A classification describes an algorithm, key or protocol version. It never
carries a severity: severity is decided later, from a SeverityPolicy or from
the rule catalogue, when a raw PqFinding is converted to a Finding.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple, Union

import yaml

from sentinel.core import Severity


class AlgClass(str, Enum):
    POST_QUANTUM = "post-quantum"
    HYBRID = "hybrid"
    CLASSICAL_INTERIM = "classical-interim"
    CLASSICAL_PRIORITY = "classical-priority"
    DEPRECATED = "deprecated"
    NOT_APPLICABLE = "not-applicable"
    UNKNOWN = "unknown"


class Usage(str, Enum):
    SIGNATURE = "signature"
    KEY_EXCHANGE = "key-exchange"
    PROTOCOL = "protocol"


@dataclass(frozen=True)
class Classification:
    alg_class: AlgClass
    algorithm: str
    usage: Usage
    parameter_set: Optional[str] = None
    nist_level: Optional[int] = None
    security_bits: Optional[int] = None
    classical_component: Optional[str] = None
    quantum_vulnerable: bool = False


JOSE_PQ_SOURCES = (
    "RFC 9964",
    "draft-ietf-jose-pq-composite-sigs-07",
    "RFC 10073",
    "HDP-04 registry",
)

# Classical strength in bits, from NIST SP 800-57 Part 1.
SECURITY_BITS: Dict[str, int] = {
    "RSA-2048": 112,
    "RSA-3072": 128,
    "RSA-4096": 128,
    "P-256": 128,
    "X25519": 128,
    "Ed25519": 128,
    "P-384": 192,
    "P-521": 256,
    "Ed448": 224,
}

# ML-DSA: parameter set -> (NIST level, FIPS 204 public key size in bytes).
_MLDSA: Dict[str, Tuple[int, int]] = {
    "ML-DSA-44": (2, 1312),
    "ML-DSA-65": (3, 1952),
    "ML-DSA-87": (5, 2592),
}
_MLKEM_LEVELS = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}
_SLH_LEVELS = {"128": 1, "192": 3, "256": 5}
_COMPOSITE_MIN_CLASSICAL_PK = 32

# TLS groups by IANA name.
_HYBRID_GROUPS = {
    "x25519mlkem768": ("X25519MLKEM768", "ML-KEM-768", "X25519"),
    "secp256r1mlkem768": ("SecP256r1MLKEM768", "ML-KEM-768", "P-256"),
    "secp384r1mlkem1024": ("SecP384r1MLKEM1024", "ML-KEM-1024", "P-384"),
}
_CLASSICAL_GROUPS = {
    "x25519": ("X25519", AlgClass.CLASSICAL_PRIORITY),
    "secp256r1": ("P-256", AlgClass.CLASSICAL_PRIORITY),
    "secp384r1": ("P-384", AlgClass.CLASSICAL_INTERIM),
    "secp521r1": ("P-521", AlgClass.CLASSICAL_INTERIM),
}

_CURVE_ALIASES = {
    "p-256": "P-256",
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "1.2.840.10045.3.1.7": "P-256",
    "p-384": "P-384",
    "secp384r1": "P-384",
    "1.3.132.0.34": "P-384",
    "p-521": "P-521",
    "secp521r1": "P-521",
    "1.3.132.0.35": "P-521",
}
_EC_CLASSES = {
    "P-256": AlgClass.CLASSICAL_PRIORITY,
    "P-384": AlgClass.CLASSICAL_INTERIM,
    "P-521": AlgClass.CLASSICAL_INTERIM,
}
_OKP_CLASSES = {
    "Ed25519": AlgClass.CLASSICAL_PRIORITY,
    "Ed448": AlgClass.CLASSICAL_PRIORITY,
    "X25519": AlgClass.CLASSICAL_PRIORITY,
}

_TLS_VERSIONS = {
    "TLS1.0": AlgClass.DEPRECATED,
    "TLS1.1": AlgClass.DEPRECATED,
    "TLS1.2": AlgClass.NOT_APPLICABLE,
    "TLS1.3": AlgClass.NOT_APPLICABLE,
}

# JOSE composite signature suffix -> classical component.
_COMPOSITE_SUFFIX = {"ES256": "P-256", "ES384": "P-384", "Ed25519": "Ed25519"}
_COMPOSITE_ALGS = {
    "ML-DSA-44-ES256": ("ML-DSA-44", "ES256"),
    "ML-DSA-65-ES256": ("ML-DSA-65", "ES256"),
    "ML-DSA-65-ES384": ("ML-DSA-65", "ES384"),
    "ML-DSA-87-ES384": ("ML-DSA-87", "ES384"),
    "ML-DSA-44-Ed25519": ("ML-DSA-44", "Ed25519"),
    "ML-DSA-65-Ed25519": ("ML-DSA-65", "Ed25519"),
}

_JOSE_CLASSICAL = {
    "ES256": ("EC", "P-256"),
    "ES384": ("EC", "P-384"),
    "ES512": ("EC", "P-521"),
    "Ed25519": ("OKP", "Ed25519"),
    "Ed448": ("OKP", "Ed448"),
}
_JOSE_RSA = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}

_OID_RSA = "1.2.840.113549.1.1.1"
_OID_EC = "1.2.840.10045.2.1"
_OID_FIXED = {
    "1.3.101.112": ("OKP", "Ed25519"),
    "1.3.101.113": ("OKP", "Ed448"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", "ML-DSA-87"),
}
# SLH-DSA, NIST signature arc 2.16.840.1.101.3.4.3.20 to .31.
_SLH_NAMES = [
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
]
_OID_SLH = {f"2.16.840.1.101.3.4.3.{20 + i}": name for i, name in enumerate(_SLH_NAMES)}
# RFC 10073 composites: oid -> (name, ML-DSA parameter set, classical component).
_OID_COMPOSITE = {
    "1.3.6.1.5.5.7.6.48": ("MLDSA65-Ed25519-SHA512", "ML-DSA-65", "Ed25519"),
    "1.3.6.1.5.5.7.6.49": ("MLDSA87-ECDSA-P384-SHA512", "ML-DSA-87", "P-384"),
}


def _unknown(name: str, usage: Usage = Usage.SIGNATURE) -> Classification:
    return Classification(AlgClass.UNKNOWN, str(name), usage)


def _rsa_bits(size: int) -> Optional[int]:
    if size < 2048:
        return None
    return 112 if size < 3072 else 128


def _ffc_class(size: int) -> AlgClass:
    if size < 2048:
        return AlgClass.DEPRECATED
    return AlgClass.CLASSICAL_PRIORITY if size < 3072 else AlgClass.CLASSICAL_INTERIM


def _norm_curve(value: Any) -> Optional[str]:
    return _CURVE_ALIASES.get(str(value).lower())


def classify_tls_group(name: str) -> Classification:
    key = str(name).lower()
    if key in _HYBRID_GROUPS:
        canonical, kem, classical = _HYBRID_GROUPS[key]
        return Classification(
            AlgClass.HYBRID,
            canonical,
            Usage.KEY_EXCHANGE,
            parameter_set=kem,
            nist_level=_MLKEM_LEVELS[kem],
            classical_component=classical,
        )
    if key in _CLASSICAL_GROUPS:
        canonical, cls = _CLASSICAL_GROUPS[key]
        return Classification(
            cls,
            canonical,
            Usage.KEY_EXCHANGE,
            security_bits=SECURITY_BITS.get(canonical),
            quantum_vulnerable=True,
        )
    return _unknown(name, Usage.KEY_EXCHANGE)


def classify_tls_version(v: str) -> Classification:
    cls = _TLS_VERSIONS.get(v)
    if cls is None:
        return _unknown(v, Usage.PROTOCOL)
    return Classification(cls, v, Usage.PROTOCOL)


def _mldsa(parameter_set: str, usage: Usage) -> Classification:
    level, _ = _MLDSA[parameter_set]
    return Classification(
        AlgClass.POST_QUANTUM, parameter_set, usage, parameter_set=parameter_set, nist_level=level
    )


def _composite(name: str, ml: str, classical: str, usage: Usage) -> Classification:
    level, _ = _MLDSA[ml]
    return Classification(
        AlgClass.HYBRID,
        name,
        usage,
        parameter_set=ml,
        nist_level=level,
        classical_component=classical,
    )


def classify_public_key(
    family: str, size_or_curve: Union[int, str], usage: Usage
) -> Classification:
    fam = str(family).upper()
    if fam in ("RSA", "DSA", "DH"):
        try:
            size = int(size_or_curve)
        except (TypeError, ValueError):
            return _unknown(f"{fam}", usage)
        name = f"{fam}-{size}"
        if fam == "RSA":
            cls = _ffc_class(size)
            bits = _rsa_bits(size)
        elif fam == "DSA":
            cls, bits = AlgClass.DEPRECATED, None
        else:
            cls, bits = _ffc_class(size), None
        return Classification(cls, name, usage, security_bits=bits, quantum_vulnerable=True)
    if fam == "EC":
        curve = _norm_curve(size_or_curve)
        if curve is None:
            return _unknown(f"EC-{size_or_curve}", usage)
        return Classification(
            _EC_CLASSES[curve],
            curve,
            usage,
            security_bits=SECURITY_BITS[curve],
            quantum_vulnerable=True,
        )
    if fam == "OKP":
        curve = str(size_or_curve)
        if curve not in _OKP_CLASSES:
            return _unknown(f"OKP-{curve}", usage)
        return Classification(
            _OKP_CLASSES[curve],
            curve,
            usage,
            security_bits=SECURITY_BITS[curve],
            quantum_vulnerable=True,
        )
    if fam == "ML-DSA":
        ps = str(size_or_curve)
        if ps.isdigit():
            ps = f"ML-DSA-{ps}"
        if ps not in _MLDSA:
            return _unknown(ps, usage)
        return _mldsa(ps, usage)
    if fam == "SLH-DSA":
        ps = str(size_or_curve)
        m = re.search(r"(128|192|256)", ps)
        return Classification(
            AlgClass.POST_QUANTUM,
            ps,
            usage,
            parameter_set=ps,
            nist_level=_SLH_LEVELS[m.group(1)] if m else None,
        )
    if fam == "ML-KEM":
        ps = str(size_or_curve)
        if ps.isdigit():
            ps = f"ML-KEM-{ps}"
        if ps not in _MLKEM_LEVELS:
            return _unknown(ps, usage)
        return Classification(
            AlgClass.POST_QUANTUM, ps, usage, parameter_set=ps, nist_level=_MLKEM_LEVELS[ps]
        )
    if fam in ("LMS", "XMSS"):
        return Classification(AlgClass.POST_QUANTUM, fam, usage, parameter_set=str(size_or_curve))
    return _unknown(str(family), usage)


def classify_spki_oid(
    oid: str, size: Optional[int] = None, curve: Optional[str] = None
) -> Classification:
    sig = Usage.SIGNATURE
    if oid == _OID_RSA:
        if size is None:
            return _rsa_unknown_size(sig)
        return classify_public_key("RSA", size, sig)
    if oid == _OID_EC:
        if curve is None:
            return _unknown("EC", sig)
        return classify_public_key("EC", curve, sig)
    if oid in _OID_FIXED:
        fam, param = _OID_FIXED[oid]
        return classify_public_key(fam, param, sig)
    if oid in _OID_SLH:
        return classify_public_key("SLH-DSA", _OID_SLH[oid], sig)
    if oid in _OID_COMPOSITE:
        name, ml, classical = _OID_COMPOSITE[oid]
        return _composite(name, ml, classical, sig)
    return _unknown(oid, sig)


def _rsa_unknown_size(usage: Usage) -> Classification:
    return Classification(
        AlgClass.CLASSICAL_PRIORITY, "RSA", usage, quantum_vulnerable=True
    )


def classify_jose_alg(alg: str, usage: Usage = Usage.SIGNATURE) -> Classification:
    alg = str(alg)
    if alg == "none":
        return Classification(AlgClass.DEPRECATED, "none", usage)
    if alg in _MLDSA:
        return _mldsa(alg, usage)
    if alg in _COMPOSITE_ALGS:
        ml, suffix = _COMPOSITE_ALGS[alg]
        return _composite(alg, ml, _COMPOSITE_SUFFIX[suffix], usage)
    if alg == "EdDSA":
        return Classification(AlgClass.CLASSICAL_PRIORITY, "EdDSA", usage, quantum_vulnerable=True)
    if alg in _JOSE_CLASSICAL:
        fam, param = _JOSE_CLASSICAL[alg]
        return classify_public_key(fam, param, usage)
    if alg in _JOSE_RSA:
        return _rsa_unknown_size(usage)
    return _unknown(alg, usage)


def _b64url_len(value: Any) -> Optional[int]:
    """Decoded length of a base64url string, or None when it is not valid."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        return None
    try:
        return len(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    except (binascii.Error, ValueError):
        return None


def _b64url_int(value: Any) -> Optional[int]:
    if _b64url_len(value) is None:
        return None
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return int.from_bytes(raw, "big")


def classify_jwk(jwk: Mapping[str, Any]) -> Classification:
    kty = jwk.get("kty")
    sig = Usage.SIGNATURE
    if kty == "RSA":
        n = _b64url_int(jwk.get("n"))
        if not n:
            return _rsa_unknown_size(sig)
        return classify_public_key("RSA", n.bit_length(), sig)
    if kty == "EC":
        return classify_public_key("EC", str(jwk.get("crv")), sig)
    if kty == "OKP":
        return classify_public_key("OKP", str(jwk.get("crv")), sig)
    if kty == "AKP":
        alg = jwk.get("alg")
        length = _b64url_len(jwk.get("pub"))
        if not isinstance(alg, str) or length is None:
            return _unknown("AKP", sig)
        if alg in _MLDSA:
            return _mldsa(alg, sig) if length == _MLDSA[alg][1] else _unknown(alg, sig)
        if alg in _COMPOSITE_ALGS:
            ml, _ = _COMPOSITE_ALGS[alg]
            if length >= _MLDSA[ml][1] + _COMPOSITE_MIN_CLASSICAL_PK:
                return classify_jose_alg(alg, sig)
            return _unknown(alg, sig)
        return _unknown("AKP", sig)
    return _unknown(str(kty), sig)


# RFC 10073 serialised public key sizes of the composites HDP names.
_HDP_COMPOSITE_PK_LEN = {"ML-DSA-65-Ed25519": 1984, "ML-DSA-87-ES384": 2689}


def classify_hdp_key(entry: Mapping[str, Any]) -> Classification:
    """Classify an HDP key document entry, which has no ``kty``.

    A composite is hybrid only when the decoded ``pub`` has the exact RFC 10073
    length for its algorithm. Any other length is unknown.
    """
    alg = entry.get("alg")
    if not isinstance(alg, str):
        return _unknown("unknown", Usage.SIGNATURE)
    expected = _HDP_COMPOSITE_PK_LEN.get(alg)
    if expected is not None and _b64url_len(entry.get("pub")) != expected:
        return _unknown(alg, Usage.SIGNATURE)
    return classify_jose_alg(alg, Usage.SIGNATURE)


def ir8547_dates(c: Classification) -> Optional[Dict[str, str]]:
    """NIST IR 8547 transition dates by classical strength, or None."""
    if not c.quantum_vulnerable or c.security_bits is None:
        return None
    if c.security_bits == 112:
        return {"deprecated_after": "2030", "disallowed_after": "2035"}
    if c.security_bits >= 128:
        return {"disallowed_after": "2035"}
    return None


_DEFAULT_POLICY: Dict[str, Optional[Severity]] = {
    AlgClass.POST_QUANTUM.value: None,
    AlgClass.HYBRID.value: None,
    AlgClass.NOT_APPLICABLE.value: None,
    AlgClass.UNKNOWN.value: None,
    AlgClass.CLASSICAL_INTERIM.value: Severity.LOW,
    AlgClass.CLASSICAL_PRIORITY.value: Severity.MEDIUM,
    AlgClass.DEPRECATED.value: Severity.HIGH,
    "none": Severity.CRITICAL,
}


class SeverityPolicy:
    """Maps a classification to a severity. None means the check passes."""

    def __init__(self, table: Optional[Mapping[str, Optional[Severity]]] = None) -> None:
        self._table: Dict[str, Optional[Severity]] = dict(_DEFAULT_POLICY)
        if table:
            self._table.update(table)

    @classmethod
    def default(cls) -> "SeverityPolicy":
        return cls()

    @classmethod
    def load(cls, path: Path) -> "SeverityPolicy":
        try:
            with open(path, "r") as fh:
                data = yaml.safe_load(fh)
        except yaml.YAMLError:
            raise ValueError("severity policy is not valid YAML") from None
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise ValueError("severity policy must be a mapping of class to severity")
        table: Dict[str, Optional[Severity]] = {}
        for key, value in data.items():
            if key not in _DEFAULT_POLICY:
                raise ValueError(f"unknown policy key: {key!r}")
            if not isinstance(value, str):
                raise ValueError(f"policy value for {key!r} must be a severity or 'pass'")
            table[key] = None if value.lower() == "pass" else Severity.from_string(value)
        return cls(table)

    def severity_for(self, c: Classification) -> Optional[Severity]:
        if c.algorithm == "none":
            return self._table["none"]
        return self._table[c.alg_class.value]
