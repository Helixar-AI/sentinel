"""Advertised JOSE algorithms and JWKS evaluation.

Both entry points return raw assets and PqFinding tuples. Severity is decided
later, when a PqFinding is converted to a Finding. Key material (n, x, y, pub)
is never copied into an asset or a finding detail: keys are identified by their
RFC 7638 thumbprint only.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple

from sentinel.pq.assets import (
    CryptoAsset,
    PqFinding,
    algorithm_asset,
    jwk_thumbprint,
    public_key_asset,
)
from sentinel.pq.classify import (
    AlgClass,
    Classification,
    Usage,
    classify_jose_alg,
    classify_jwk,
)
from sentinel.pq.sanitize import clean

MAX_ADVERTISED_FIELDS = 50
MAX_JWKS_KEYS = 200

_SIGNING_FIELD = re.compile(r"^[a-z_]+_signing_alg_values_supported$")
_ENCRYPTION_FIELD = re.compile(r"^[a-z_]+_encryption_alg_values_supported$")
_RSA_NAME = re.compile(r"RSA-(\d+)")
_PQ_CLASSES = (AlgClass.POST_QUANTUM, AlgClass.HYBRID)
_CLASSICAL_CLASSES = (
    AlgClass.CLASSICAL_INTERIM,
    AlgClass.CLASSICAL_PRIORITY,
    AlgClass.DEPRECATED,
)


def _clean_unknown(c: Classification) -> Classification:
    """Sanitise the name of an unrecognised algorithm or key type, which is server-supplied."""
    if c.alg_class is AlgClass.UNKNOWN:
        return replace(c, algorithm=clean(c.algorithm))
    return c


def _advertised_asset(c: Classification, location: str, field: str) -> CryptoAsset:
    return CryptoAsset(
        asset_type="algorithm",
        name=c.algorithm,
        classification=c,
        location=f"{location}#{field}",
        source="advertised-alg",
        fingerprint=None,
        details=(("field", field),),
    )


def evaluate_advertised(
    metadata: Dict[str, Any], location: str
) -> Tuple[List[CryptoAsset], List[PqFinding]]:
    """Classify the algorithm lists advertised in authorisation server metadata."""
    assets: List[CryptoAsset] = []
    findings: List[PqFinding] = []
    if not isinstance(metadata, dict):
        return assets, findings

    fields = sorted(
        k
        for k in metadata
        if isinstance(k, str) and (_SIGNING_FIELD.match(k) or _ENCRYPTION_FIELD.match(k))
    )[:MAX_ADVERTISED_FIELDS]

    for field in fields:
        values = metadata[field]
        if not isinstance(values, list):
            continue
        signing = bool(_SIGNING_FIELD.match(field))
        usage = Usage.SIGNATURE if signing else Usage.KEY_EXCHANGE
        seen = set()
        none_class: Optional[Classification] = None
        for alg in values:
            if not isinstance(alg, str) or alg in seen:
                continue
            seen.add(alg)
            c = _clean_unknown(classify_jose_alg(alg, usage))
            assets.append(_advertised_asset(c, location, field))
            if signing and alg == "none":
                none_class = c
        if none_class is not None:
            findings.append(
                PqFinding(
                    "pq_007",
                    f'{field} advertises "none"',
                    location,
                    (none_class,),
                    {},
                )
            )
    return assets, findings


def _is_signing_key(key: Dict[str, Any]) -> bool:
    return "use" not in key or key.get("use") == "sig"


def _rsa_bits(c: Classification) -> Optional[int]:
    m = _RSA_NAME.fullmatch(c.algorithm)
    return int(m.group(1)) if m else None


def evaluate_jwks(
    jwks: Dict[str, Any], location: str
) -> Tuple[List[CryptoAsset], List[PqFinding]]:
    """Classify every signing key of a JWKS and report readiness and weak keys."""
    assets: List[CryptoAsset] = []
    findings: List[PqFinding] = []
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        return assets, findings

    signing: List[Tuple[Classification, CryptoAsset]] = []
    skipped = 0
    for key in keys[:MAX_JWKS_KEYS]:
        if not isinstance(key, dict):
            skipped += 1
            continue
        if not _is_signing_key(key):
            continue
        c = _clean_unknown(classify_jwk(key))
        thumbprint = jwk_thumbprint(key)
        signing.append((c, public_key_asset(c, location, thumbprint, "jwks")))
        if c.alg_class is AlgClass.UNKNOWN:
            skipped += 1
        bits = _rsa_bits(c)
        if key.get("kty") == "RSA" and bits is not None and bits < 2048:
            findings.append(
                PqFinding(
                    "pq_007",
                    f"JWKS key {thumbprint} is {c.algorithm}",
                    location,
                    (c,),
                    {},
                )
            )

    if not signing:
        return assets, findings

    classes = [c for c, _ in signing]
    has_pq = any(c.alg_class in _PQ_CLASSES for c in classes)
    has_classical = any(c.alg_class in _CLASSICAL_CLASSES for c in classes)
    mixed = has_pq and has_classical

    algorithms: Dict[str, CryptoAsset] = {}
    for c, asset in signing:
        if mixed:
            asset = replace(asset, details=asset.details + (("mixedJwks", "true"),))
        assets.append(asset)
        algo = algorithm_asset(c)
        algorithms.setdefault(algo.bom_ref(), algo)
    assets.extend(algorithms.values())

    if not has_pq:
        counts = Counter(
            c.alg_class.value for c in classes if c.alg_class is not AlgClass.UNKNOWN
        )
        per_class = ", ".join(f"{name} {counts[name]}" for name in sorted(counts))
        detail = (
            f"JWKS has {len(classes)} signing keys and none is post-quantum or hybrid"
            f" ({per_class or 'no classified keys'}); "
            f"{skipped} skipped as malformed or unknown"
        )
        findings.append(PqFinding("pq_006", detail, location, tuple(classes), {}))

    return assets, findings


__all__ = [
    "MAX_ADVERTISED_FIELDS",
    "MAX_JWKS_KEYS",
    "evaluate_advertised",
    "evaluate_jwks",
]
