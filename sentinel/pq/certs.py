"""Certificate chain classification: the SEN-PQ-004 candidate and CBOM assets."""
from __future__ import annotations

from typing import List, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from sentinel.pq.assets import (
    CryptoAsset,
    PqFinding,
    algorithm_asset,
    algorithm_ref,
    public_key_asset,
    spki_fingerprint,
)
from sentinel.pq.classify import (
    AlgClass,
    Classification,
    Usage,
    classify_spki_oid,
)
from sentinel.pq.sanitize import clean

# SHA-1 signature algorithms: sha1WithRSAEncryption, ecdsa-with-SHA1, dsa-with-SHA1.
_SHA1_SIGNATURES = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
}

# Common classical signature algorithms. The key size is not known from the OID alone, so
# these take the lowest classical class, so naming a signature never raises a severity.
# Used only when the issuer certificate is not available.
_CLASSICAL_SIGNATURES = {
    "1.2.840.113549.1.1.11": "RSA-SHA256",
    "1.2.840.113549.1.1.12": "RSA-SHA384",
    "1.2.840.113549.1.1.13": "RSA-SHA512",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.3.2": "ECDSA-SHA256",
    "1.2.840.10045.4.3.3": "ECDSA-SHA384",
    "1.2.840.10045.4.3.4": "ECDSA-SHA512",
}


class _Cert:
    """One chain entry: its key classification and, if loadable, its SPKI fingerprint."""

    def __init__(self, cert: Optional[x509.Certificate]) -> None:
        self.cert = cert
        self.fingerprint: Optional[str] = None
        if cert is None:
            self.key = Classification(AlgClass.UNKNOWN, "unparseable-certificate", Usage.SIGNATURE)
            return
        oid = cert.public_key_algorithm_oid.dotted_string
        size: Optional[int] = None
        curve: Optional[str] = None
        try:
            public_key = cert.public_key()
            if isinstance(public_key, rsa.RSAPublicKey):
                size = public_key.key_size
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                curve = public_key.curve.name
            self.fingerprint = spki_fingerprint(
                public_key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
        except (UnsupportedAlgorithm, ValueError):
            pass
        self.key = classify_spki_oid(oid, size=size, curve=curve)


def _load(der: bytes) -> Optional[x509.Certificate]:
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError:
        return None


def _classify_signature(entry: _Cert, issuer: Optional[_Cert]) -> Classification:
    if entry.cert is None:
        return Classification(AlgClass.UNKNOWN, "unparseable-certificate", Usage.SIGNATURE)
    oid = entry.cert.signature_algorithm_oid.dotted_string
    if oid in _SHA1_SIGNATURES:
        return Classification(
            AlgClass.DEPRECATED, _SHA1_SIGNATURES[oid], Usage.SIGNATURE, quantum_vulnerable=True
        )
    from_oid = classify_spki_oid(oid)
    if from_oid.alg_class is not AlgClass.UNKNOWN:
        return from_oid
    if issuer is not None and issuer.cert is not None:
        return issuer.key
    if oid in _CLASSICAL_SIGNATURES:
        return Classification(
            AlgClass.CLASSICAL_INTERIM,
            _CLASSICAL_SIGNATURES[oid],
            Usage.SIGNATURE,
            quantum_vulnerable=True,
        )
    return Classification(AlgClass.UNKNOWN, oid, Usage.SIGNATURE)


def evaluate_chain(
    chain_der: List[bytes], location: str, chain_verified: bool, verify_error: str
) -> Tuple[List[CryptoAsset], List[PqFinding]]:
    """Classify every certificate key and signature in a chain, leaf first."""
    if not chain_der:
        return [], []
    entries = [_Cert(_load(der)) for der in chain_der]
    assets: List[CryptoAsset] = []
    classifications: List[Classification] = []
    lines: List[str] = []

    for i, entry in enumerate(entries):
        issuer = entries[i + 1] if i + 1 < len(entries) else None
        sig = _classify_signature(entry, issuer)
        classifications.extend([entry.key, sig])
        lines.append(
            f"{i}: {clean(entry.key.algorithm)} ({entry.key.alg_class.value}), "
            f"signature {clean(sig.algorithm)} ({sig.alg_class.value})"
        )
        if entry.cert is None:
            continue
        assets.append(algorithm_asset(entry.key))
        assets.append(algorithm_asset(sig))
        refs = [("signatureAlgorithm", algorithm_ref(sig))]
        if entry.fingerprint is not None:
            key_asset = public_key_asset(entry.key, location, entry.fingerprint, "certificate")
            assets.append(key_asset)
            refs.append(("subjectPublicKey", key_asset.bom_ref()))
        assets.append(
            CryptoAsset(
                asset_type="certificate",
                name=f"certificate {i}",
                classification=None,
                location=location,
                source="certificate",
                fingerprint=entry.fingerprint,
                details=(("position", str(i)),),
                refs=tuple(refs),
            )
        )

    verdict = "yes" if chain_verified else f"no ({clean(verify_error)})"
    detail = (
        f"Certificate chain of {location}: " + "; ".join(lines) + f"; chain verified: {verdict}"
    )
    properties = {} if chain_verified else {"chain_verified": "false"}
    finding = PqFinding("pq_004", detail, location, tuple(classifications), properties)

    unique = {a.bom_ref(): a for a in assets}
    return sorted(unique.values(), key=lambda a: a.sort_key()), [finding]


__all__ = ["evaluate_chain"]
