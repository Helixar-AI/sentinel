"""CycloneDX 1.6 cryptographic bill of materials (CBOM) renderer.

The output is hand-built from the CryptoAsset records that the pq scanners
attach to each ScanResult, and the vendored CycloneDX 1.6 JSON schema is the
contract. Where the schema and the mapping in the design disagree, the schema
wins. Differences:

* ``relatedCryptoMaterialProperties.size`` is an integer in the schema, so the
  asset's textual size is converted, and omitted when it is empty (tokens).
* Certificate subject, issuer and validity are emitted only when the asset
  carries them as details named after the schema fields (``subjectName``,
  ``issuerName``, ``notValidBefore``, ``notValidAfter``). Certificates found
  in configs do not carry them, so those fields are absent there.
* ``oid`` is a member of ``cryptoProperties``, not of ``algorithmProperties``.
* ``metadata.tools`` uses the object form (``{"components": [...]}``).

Key material is never rendered: a related-crypto-material component carries a
type, an algorithm reference and a size, and never a ``value``.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Tuple

from sentinel import __version__ as SENTINEL_VERSION
from sentinel.core import ScanResult
from sentinel.pq.assets import CryptoAsset
from sentinel.pq.classify import (
    _OID_COMPOSITE,
    _OID_FIXED,
    _OID_SLH,
    JOSE_PQ_SOURCES,
    AlgClass,
    Classification,
    Usage,
    classify_spki_oid,
    ir8547_dates,
)

_PQ_CLASSES = (AlgClass.POST_QUANTUM, AlgClass.HYBRID)
_CLASSICAL_CLASSES = (
    AlgClass.CLASSICAL_INTERIM,
    AlgClass.CLASSICAL_PRIORITY,
    AlgClass.DEPRECATED,
)
_CURVES = frozenset({"P-256", "P-384", "P-521", "X25519", "Ed25519", "Ed448"})
_MATERIAL_TYPES = frozenset({"private-key", "public-key", "token"})
_CERT_DETAILS = ("subjectName", "issuerName", "notValidBefore", "notValidAfter")
_JOSE_SOURCES = frozenset({"advertised-alg", "jwks"})

_PREFIX = "helixar:pq:"


def _signature_oids() -> Dict[str, str]:
    """Signature algorithm name to OID, from the classifier's fixed OID tables."""
    oids = list(_OID_FIXED) + list(_OID_SLH) + list(_OID_COMPOSITE)
    return {classify_spki_oid(oid).algorithm: oid for oid in oids}


_SIGNATURE_OIDS = _signature_oids()


def _utc(scan_time: datetime) -> datetime:
    if scan_time.tzinfo is None:
        return scan_time.replace(tzinfo=timezone.utc)
    return scan_time.astimezone(timezone.utc)


def _prop(name: str, value: str) -> Dict[str, str]:
    return {"name": name, "value": value}


def _sorted_props(props: Iterable[Dict[str, str]]) -> List[Dict[str, str]]:
    return sorted(props, key=lambda p: (p["name"], p["value"]))


_Merged = Tuple[CryptoAsset, Dict[str, str], Dict[str, str]]


def _merge(assets: Iterable[CryptoAsset]) -> List[_Merged]:
    """Group assets on equal bom-ref and union their details and refs, in a fixed order."""
    groups: Dict[str, List[CryptoAsset]] = {}
    for asset in assets:
        groups.setdefault(asset.bom_ref(), []).append(asset)
    merged = []
    for ref in sorted(groups):
        ordered = sorted(groups[ref], key=lambda a: (a.details, a.refs))
        details: Dict[str, str] = {}
        refs: Dict[str, str] = {}
        for a in ordered:
            for k, v in a.details:
                details.setdefault(k, v)
            for kind, target in a.refs:
                refs.setdefault(kind, target)
        merged.append((ordered[0], details, refs))
    return merged


def _algorithm_properties(c: Classification) -> Dict[str, Any]:
    props: Dict[str, Any] = {}
    if c.usage is Usage.SIGNATURE:
        props["primitive"] = "signature"
        props["cryptoFunctions"] = ["sign", "verify"]
    elif c.usage is Usage.KEY_EXCHANGE and c.alg_class in _PQ_CLASSES:
        props["primitive"] = "kem"
        props["cryptoFunctions"] = ["encapsulate", "decapsulate"]
    elif c.usage is Usage.KEY_EXCHANGE and c.alg_class is not AlgClass.UNKNOWN:
        props["primitive"] = "key-agree"
        props["cryptoFunctions"] = ["keygen"]
    else:
        props["primitive"] = "unknown"
    if c.parameter_set:
        props["parameterSetIdentifier"] = c.parameter_set
    if c.algorithm in _CURVES:
        props["curve"] = c.algorithm
    if c.nist_level is not None:
        props["nistQuantumSecurityLevel"] = c.nist_level
    elif c.alg_class in _CLASSICAL_CLASSES:
        props["nistQuantumSecurityLevel"] = 0
    return props


def _certificate_properties(details: Dict[str, str], refs: Dict[str, str]) -> Dict[str, Any]:
    props: Dict[str, Any] = {k: details[k] for k in _CERT_DETAILS if details.get(k)}
    props["certificateFormat"] = "X.509"
    if "signatureAlgorithm" in refs:
        props["signatureAlgorithmRef"] = refs["signatureAlgorithm"]
    if "subjectPublicKey" in refs:
        props["subjectPublicKeyRef"] = refs["subjectPublicKey"]
    return props


def _protocol_properties(asset: CryptoAsset, details: Dict[str, str]) -> Dict[str, Any]:
    version = details.get("version") or (
        asset.classification.algorithm if asset.classification else ""
    )
    props: Dict[str, Any] = {"type": "tls"}
    if version:
        props["version"] = version[3:] if version.startswith("TLS") else version
    if details.get("cipherSuite"):
        props["cipherSuites"] = [{"name": details["cipherSuite"]}]
    return props


def _material_properties(details: Dict[str, str], refs: Dict[str, str]) -> Dict[str, Any]:
    kind = details.get("type", "")
    props: Dict[str, Any] = {"type": kind if kind in _MATERIAL_TYPES else "unknown"}
    if "algorithm" in refs:
        props["algorithmRef"] = refs["algorithm"]
    size = details.get("size", "")
    if size.isdigit():
        props["size"] = int(size)
    return props


def _crypto_properties(
    asset: CryptoAsset, details: Dict[str, str], refs: Dict[str, str]
) -> Dict[str, Any]:
    out: Dict[str, Any] = {"assetType": asset.asset_type}
    if asset.asset_type == "algorithm" and asset.classification is not None:
        c = asset.classification
        out["algorithmProperties"] = _algorithm_properties(c)
        if c.usage is Usage.SIGNATURE and c.algorithm in _SIGNATURE_OIDS:
            out["oid"] = _SIGNATURE_OIDS[c.algorithm]
    elif asset.asset_type == "algorithm":
        out["algorithmProperties"] = {"primitive": "unknown"}
    elif asset.asset_type == "certificate":
        out["certificateProperties"] = _certificate_properties(details, refs)
    elif asset.asset_type == "protocol":
        out["protocolProperties"] = _protocol_properties(asset, details)
    else:
        out["relatedCryptoMaterialProperties"] = _material_properties(details, refs)
    return out


def _component_properties(asset: CryptoAsset, details: Dict[str, str]) -> List[Dict[str, str]]:
    props: List[Dict[str, str]] = [_prop(_PREFIX + "source", asset.source)]
    if asset.location:
        props.append(_prop(_PREFIX + "location", asset.location))
    if asset.fingerprint:
        props.append(_prop(_PREFIX + "fingerprint", asset.fingerprint))
    if details.get("chainVerified"):
        props.append(_prop(_PREFIX + "chainVerified", details["chainVerified"]))
    if details.get("mixedJwks"):
        props.append(_prop(_PREFIX + "mixedJwks", details["mixedJwks"]))
    c = asset.classification
    if c is None:
        return _sorted_props(props)
    props.append(_prop(_PREFIX + "class", c.alg_class.value))
    if c.classical_component:
        props.append(_prop(_PREFIX + "classicalComponent", c.classical_component))
    dates = ir8547_dates(c)
    if dates:
        for key, value in dates.items():
            camel = "".join(w.capitalize() if i else w for i, w in enumerate(key.split("_")))
            props.append(_prop(f"{_PREFIX}nistIr8547:{camel}", value))
    if asset.source in _JOSE_SOURCES and c.alg_class in _PQ_CLASSES:
        # For post-quantum and hybrid classes the canonical name is the JOSE alg,
        # and the only JWK key type that carries them is AKP.
        props.append(_prop(_PREFIX + "joseAlg", c.algorithm))
        if asset.source == "jwks":
            props.append(_prop(_PREFIX + "joseKty", "AKP"))
        props.append(_prop(_PREFIX + "joseSources", "; ".join(JOSE_PQ_SOURCES)))
    return _sorted_props(props)


def _components(results: List[ScanResult]) -> List[Dict[str, Any]]:
    assets = [a for r in results for a in r.assets]
    out = []
    for asset, details, refs in _merge(assets):
        out.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": asset.bom_ref(),
                "name": asset.name,
                "cryptoProperties": _crypto_properties(asset, details, refs),
                "properties": _component_properties(asset, details),
            }
        )
    return out


def _tools(results: List[ScanResult]) -> List[Dict[str, str]]:
    seen = {("sentinel", SENTINEL_VERSION)}
    for r in results:
        backend = r.metadata.get("backend")
        if isinstance(backend, dict) and backend.get("name"):
            seen.add((str(backend["name"]), str(backend.get("version", ""))))
    return [
        {"type": "application", "name": name, "version": version}
        for name, version in sorted(seen)
    ]


def _metadata_properties(results: List[ScanResult]) -> List[Dict[str, str]]:
    props: List[Dict[str, str]] = []
    incomplete: List[str] = []
    for r in results:
        scope = r.metadata.get("scope")
        if isinstance(scope, dict):
            for key in ("checked", "not_checked", "does_not_prove"):
                values = scope.get(key)
                if values:
                    props.append(_prop(f"helixar:scope:{r.target}:{key}", "\n".join(values)))
        incomplete.extend(str(x) for x in r.metadata.get("incomplete", []))
    if incomplete:
        props.append(_prop("helixar:incomplete", "\n".join(sorted(set(incomplete)))))
    return _sorted_props(props)


def render_cbom(results: List[ScanResult], scan_time: datetime) -> Dict[str, Any]:
    """Return a CycloneDX 1.6 BOM as a dict. The same input and scan_time give the same dict."""
    timestamp = _utc(scan_time).isoformat()
    components = _components(results)
    canonical = json.dumps(
        {
            "components": components,
            "targets": sorted(r.target for r in results),
            "scan_time": timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    metadata: Dict[str, Any] = {
        "timestamp": timestamp,
        "tools": {"components": _tools(results)},
    }
    properties = _metadata_properties(results)
    if properties:
        metadata["properties"] = properties
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, canonical)),
        "metadata": metadata,
        "components": components,
    }


def render_cbom_string(results: List[ScanResult], scan_time: datetime, indent: int = 2) -> str:
    return json.dumps(render_cbom(results, scan_time), indent=indent, sort_keys=True)


__all__ = ["render_cbom", "render_cbom_string"]
