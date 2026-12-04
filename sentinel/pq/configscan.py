"""Detectors for cryptographic material embedded in agent and MCP configuration.

Each detector looks at one string value. Findings and assets describe what was
found by type, algorithm and fingerprint only. A value, a key byte, a token
payload or a signature never reaches a finding, an asset or a detail string.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Set, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x25519

from sentinel.core import ScanResult
from sentinel.modules.config import load_config
from sentinel.pq.assets import (
    CryptoAsset,
    PqFinding,
    algorithm_asset,
    algorithm_ref,
    public_key_asset,
    sha256_text,
    spki_fingerprint,
)
from sentinel.pq.classify import (
    AlgClass,
    Classification,
    Usage,
    classify_hdp_key,
    classify_jose_alg,
    classify_jwk,
    classify_public_key,
    classify_spki_oid,
)

_SIG = Usage.SIGNATURE
_DER = serialization.Encoding.DER
_SPKI = serialization.PublicFormat.SubjectPublicKeyInfo

_PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)(?:-----END \1-----|\Z)", re.DOTALL)
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_DER_MIN_B64_LEN = 56
_SSH_PUB_RE = re.compile(
    r"\b(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)) AAAA[0-9A-Za-z+/]+=*"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
)
_SAFE_ALG_RE = re.compile(r"[A-Za-z0-9._+-]{1,32}")
_DASH_I_RE = re.compile(r"(?:^|\s)-i\s+(\S+)")
_IDENTITY_NAME_RE = re.compile(r"id_(rsa|ecdsa|ed25519|dsa)")
_IDENTITY_KEYS = {"identityfile", "identity_file"}
_RSA_OID = "1.2.840.113549.1.1.1"
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")
_HDP_TOKEN_MEMBERS = ("hdp", "header", "principal", "scope", "chain", "signature")
_HDP_VERSION_RE = re.compile(r"[0-9][0-9.]{0,7}")
# Algorithm names HDP uses in a key document: 0.1 is Ed25519, 0.2 is composite.
_HDP_KEY_ALGS = {"Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-ES384"}

_PRIVATE_LABEL_SUFFIX = "PRIVATE KEY"
_PUBLIC_LABELS = {"PUBLIC KEY", "RSA PUBLIC KEY"}

# Algorithm behind an SSH identity file name. Nothing is read from the file, so
# these are inferred from the name alone.
_IDENTITY_CLASSES: Dict[str, Classification] = {
    "rsa": classify_spki_oid(_RSA_OID),
    "ecdsa": Classification(AlgClass.CLASSICAL_PRIORITY, "ECDSA", _SIG, quantum_vulnerable=True),
    "ed25519": classify_public_key("OKP", "Ed25519", _SIG),
    "dsa": classify_public_key("DSA", 1024, _SIG),
}

Result = Tuple[List[CryptoAsset], List[PqFinding]]


def iter_strings(doc: Any, prefix: str = "") -> Iterator[Tuple[str, str]]:
    """Yield (json_path, value) for every string in a parsed document.

    Paths look like ``mcpServers.x.args[3]``.
    """
    if isinstance(doc, str):
        yield prefix, doc
    elif isinstance(doc, dict):
        for key, value in doc.items():
            yield from iter_strings(value, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(doc, list):
        for index, value in enumerate(doc):
            yield from iter_strings(value, f"{prefix}[{index}]")


def _unknown() -> Classification:
    return classify_public_key("unknown", "", _SIG)


def _classify_key(key: Any) -> Classification:
    """Classify a private or public key object loaded by cryptography."""
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return classify_public_key("RSA", key.key_size, _SIG)
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return classify_public_key("EC", key.curve.name, _SIG)
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return classify_public_key("OKP", "Ed25519", _SIG)
    if isinstance(key, (ed448.Ed448PrivateKey, ed448.Ed448PublicKey)):
        return classify_public_key("OKP", "Ed448", _SIG)
    if isinstance(key, (x25519.X25519PrivateKey, x25519.X25519PublicKey)):
        return classify_public_key("OKP", "X25519", Usage.KEY_EXCHANGE)
    if isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        return classify_public_key("DSA", key.key_size, _SIG)
    return _unknown()


def _public_of(key: Any) -> Any:
    return key.public_key() if hasattr(key, "public_key") else key


def _fingerprint(public_key: Any) -> Optional[str]:
    try:
        return spki_fingerprint(public_key.public_bytes(_DER, _SPKI))
    except Exception:
        return None


def _material_asset(
    c: Classification,
    location: str,
    fingerprint: Optional[str],
    kind: str,
    json_path: str,
    extra: Tuple[Tuple[str, str], ...] = (),
) -> CryptoAsset:
    base = public_key_asset(c, location, fingerprint or "", "config")
    size = dict(base.details)["size"]
    details = (("type", kind), ("size", size), ("json_path", json_path)) + extra
    return replace(base, fingerprint=fingerprint, details=details)


def _finding(
    check_key: str,
    detail: str,
    location: str,
    c: Classification,
    json_path: str,
    material: Optional[str] = None,
) -> PqFinding:
    props = {"json_path": json_path}
    if material:
        props["material"] = material
    return PqFinding(check_key, detail, location, (c,), props)


def _key_result(
    key: Any, label: str, private: bool, json_path: str, location: str
) -> Result:
    """Result for a parsed key, or an unknown one when key is None."""
    if key is None:
        c, fp = _unknown(), None
    else:
        c = _classify_key(key)
        fp = _fingerprint(_public_of(key))
    kind = "private-key" if private else "public-key"
    assets = [_material_asset(c, location, fp, kind, json_path), algorithm_asset(c)]
    detail = f"{label} at {json_path} (algorithm: {c.algorithm})"
    material = "private" if private else "public"
    return assets, [_finding("pq_008", detail, location, c, json_path, material)]


def _certificate_result(cert: Any, label: str, json_path: str, location: str) -> Result:
    try:
        public = cert.public_key()
        c = _classify_key(public)
        fp = _fingerprint(public)
    except Exception:
        c, fp = classify_spki_oid(cert.public_key_algorithm_oid.dotted_string), None
    sig = classify_spki_oid(cert.signature_algorithm_oid.dotted_string)
    key_asset = _material_asset(c, location, fp, "public-key", json_path)
    cert_asset = CryptoAsset(
        asset_type="certificate",
        name="X.509 certificate",
        classification=None,
        location=location,
        source="config",
        fingerprint=fp,
        details=(("json_path", json_path),),
        refs=(
            ("signatureAlgorithm", algorithm_ref(sig)),
            ("subjectPublicKey", key_asset.bom_ref()),
        ),
    )
    assets = [cert_asset, key_asset, algorithm_asset(c), algorithm_asset(sig)]
    detail = f"{label} at {json_path} (algorithm: {c.algorithm})"
    return assets, [_finding("pq_008", detail, location, c, json_path, "public")]


def _try(fn: Any, *args: Any) -> Any:
    """Call a cryptography loader; None on any failure. The error text is never kept."""
    try:
        return fn(*args)
    except Exception:
        return None


def _detect_pem(value: str, json_path: str, location: str) -> Result:
    assets: List[CryptoAsset] = []
    findings: List[PqFinding] = []
    for match in _PEM_RE.finditer(value):
        label = match.group(1)
        block = match.group(0).encode()
        if label.endswith(_PRIVATE_LABEL_SUFFIX):
            if label == "OPENSSH PRIVATE KEY":
                key = _try(serialization.load_ssh_private_key, block, None)
                name = "OpenSSH private key"
            else:
                key = _try(serialization.load_pem_private_key, block, None)
                name = "PEM private key"
            a, f = _key_result(key, name, True, json_path, location)
        elif label == "CERTIFICATE":
            cert = _try(x509.load_pem_x509_certificate, block)
            if cert is None:
                a, f = _key_result(None, "PEM certificate", False, json_path, location)
            else:
                a, f = _certificate_result(cert, "PEM certificate", json_path, location)
        elif label in _PUBLIC_LABELS:
            key = _try(serialization.load_pem_public_key, block)
            a, f = _key_result(key, "PEM public key", False, json_path, location)
        else:
            continue
        assets += a
        findings += f
    return assets, findings


def _detect_der(value: str, json_path: str, location: str) -> Result:
    text = value.strip()
    if len(text) < _DER_MIN_B64_LEN or not _B64_RE.fullmatch(text):
        return [], []
    raw = _try(base64.b64decode, text, None, True)
    if raw is None or raw[:1] != b"\x30":
        return [], []
    cert = _try(x509.load_der_x509_certificate, raw)
    if cert is not None:
        return _certificate_result(cert, "DER certificate", json_path, location)
    private = _try(serialization.load_der_private_key, raw, None)
    if private is not None:
        return _key_result(private, "DER private key", True, json_path, location)
    public = _try(serialization.load_der_public_key, raw)
    if public is not None:
        return _key_result(public, "DER public key", False, json_path, location)
    return [], []


def _detect_ssh_public(value: str, json_path: str, location: str) -> Result:
    assets: List[CryptoAsset] = []
    findings: List[PqFinding] = []
    for match in _SSH_PUB_RE.finditer(value):
        key_type = match.group(1)
        key = _try(serialization.load_ssh_public_key, match.group(0).encode())
        if key is not None:
            c, fp = _classify_key(key), _fingerprint(key)
        elif key_type == "ssh-dss":
            c, fp = classify_public_key("DSA", 1024, _SIG), None
        else:
            c, fp = _unknown(), None
        assets += [_material_asset(c, location, fp, "public-key", json_path), algorithm_asset(c)]
        detail = f"SSH public key ({key_type}) at {json_path} (algorithm: {c.algorithm})"
        findings.append(_finding("pq_009", detail, location, c, json_path))
    return assets, findings


def _identity_name(path_text: str) -> Optional[str]:
    base = re.split(r"[\\/]", path_text.strip().strip("'\""))[-1]
    match = _IDENTITY_NAME_RE.fullmatch(base)
    return match.group(1) if match else None


def _detect_ssh_identity(value: str, json_path: str, location: str) -> Result:
    last = re.sub(r"(\[\d+\])+$", "", json_path).rsplit(".", 1)[-1]
    in_list = json_path.endswith("]")
    names: List[str] = []
    if last.lower() in _IDENTITY_KEYS or in_list:
        names.append(value)
    names += _DASH_I_RE.findall(value)
    for candidate in names:
        family = _identity_name(candidate)
        if family is None:
            continue
        c = _IDENTITY_CLASSES[family]
        asset = _material_asset(
            c, location, None, "private-key", json_path, extra=(("inferred", "true"),)
        )
        detail = (
            f"SSH identity file reference at {json_path} "
            f"(algorithm inferred from file name: {c.algorithm})"
        )
        return [asset, algorithm_asset(c)], [_finding("pq_009", detail, location, c, json_path)]
    return [], []


def _jwt_alg(header_segment: str) -> Optional[str]:
    padded = header_segment + "=" * (-len(header_segment) % 4)
    try:
        header = json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str):
        return None
    alg = header["alg"]
    return alg if _SAFE_ALG_RE.fullmatch(alg) else "unknown"


def _detect_jwt(value: str, json_path: str, location: str) -> Result:
    assets: List[CryptoAsset] = []
    findings: List[PqFinding] = []
    for match in _JWT_RE.finditer(value):
        header_segment = match.group(0).split(".", 1)[0]
        alg = _jwt_alg(header_segment)
        if alg is None:
            continue
        c = classify_jose_alg(alg)
        token = replace(
            public_key_asset(c, location, sha256_text(header_segment), "config"),
            name=alg,
            details=(("type", "token"), ("size", ""), ("json_path", json_path)),
        )
        assets += [token, algorithm_asset(c)]
        if alg == "none":
            detail = f"JWT at {json_path} uses alg none"
            findings.append(_finding("pq_007", detail, location, c, json_path))
        elif c.quantum_vulnerable:
            detail = f"JWT at {json_path} signed with {alg}"
            findings.append(_finding("pq_010", detail, location, c, json_path))
    return assets, findings


def _safe_alg(value: Any) -> str:
    return value if isinstance(value, str) and _SAFE_ALG_RE.fullmatch(value) else "unknown"


def _detect_hdp_token(node: Mapping[str, Any], json_path: str, location: str) -> Result:
    """An HDP token. Only hdp, header and signature.alg are read."""
    if not all(member in node for member in _HDP_TOKEN_MEMBERS):
        return [], []
    signature = node["signature"]
    alg = _safe_alg(signature.get("alg") if isinstance(signature, Mapping) else None)
    raw_version = node["hdp"]
    version = "unknown"
    if isinstance(raw_version, str) and _HDP_VERSION_RE.fullmatch(raw_version):
        version = raw_version
    try:
        canonical = json.dumps(node["header"], sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return [], []
    c = classify_jose_alg(alg)
    token = replace(
        public_key_asset(c, location, sha256_text(canonical), "config"),
        name=alg,
        details=(
            ("type", "token"),
            ("size", ""),
            ("json_path", json_path),
            ("hdp_version", version),
        ),
    )
    findings: List[PqFinding] = []
    if c.quantum_vulnerable:
        detail = f"HDP token at {json_path} signed with {alg} (HDP version {version})"
        findings.append(_finding("pq_010", detail, location, c, json_path))
    return [token, algorithm_asset(c)], findings


def _detect_hdp_keys(node: Mapping[str, Any], json_path: str, location: str) -> Result:
    """An inline HDP key document: {"keys": [{"kid", "alg", "pub"}]}."""
    entries = node.get("keys")
    if not isinstance(entries, list):
        return [], []
    assets: List[CryptoAsset] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping) or entry.get("alg") not in _HDP_KEY_ALGS:
            continue
        # An entry with a kty is a JWK, not an HDP key.
        c = classify_jwk(entry) if "kty" in entry else classify_hdp_key(entry)
        pub = entry.get("pub")
        fp = sha256_text(pub) if isinstance(pub, str) else None
        asset = replace(
            public_key_asset(c, location, fp or "", "config"),
            fingerprint=fp,
            details=(
                ("type", "public-key"),
                ("size", ""),
                ("json_path", f"{json_path}.keys[{index}]"),
            ),
        )
        assets += [asset, algorithm_asset(c)]
    return assets, []


def detect_object(node: Mapping[str, Any], json_path: str, location: str) -> Result:
    """Detect an HDP token or an inline HDP key document in a parsed object."""
    assets: List[CryptoAsset] = []
    findings: List[PqFinding] = []
    for detector in (_detect_hdp_token, _detect_hdp_keys):
        found_assets, found_findings = detector(node, json_path, location)
        assets += found_assets
        findings += found_findings
    return assets, findings


ObjectDetector = Callable[[Mapping[str, Any], str, str], Result]
# Detectors that look at a parsed object rather than a string.
OBJECT_DETECTORS: List[ObjectDetector] = [detect_object]


def _b64url_object(value: str) -> Optional[Dict[str, Any]]:
    """The JSON object a base64url string decodes to, or None."""
    text = value.strip()
    if not _B64URL_RE.fullmatch(text):
        return None
    try:
        doc = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


_DETECTORS = (
    _detect_pem,
    _detect_der,
    _detect_ssh_public,
    _detect_ssh_identity,
    _detect_jwt,
)


def detect(value: str, json_path: str, location: str) -> Tuple[List[CryptoAsset], List[PqFinding]]:
    """Detect key, certificate, SSH and JWT material in one string value."""
    assets: List[CryptoAsset] = []
    findings: List[PqFinding] = []
    seen = set()
    for detector in _DETECTORS:
        found_assets, found_findings = detector(value, json_path, location)
        for asset in found_assets:
            ref = asset.bom_ref()
            if ref not in seen:
                seen.add(ref)
                assets.append(asset)
        findings += found_findings
    decoded = _b64url_object(value)
    if decoded is not None:
        for object_detector in OBJECT_DETECTORS:
            found_assets, found_findings = object_detector(decoded, json_path, location)
            for asset in found_assets:
                ref = asset.bom_ref()
                if ref not in seen:
                    seen.add(ref)
                    assets.append(asset)
            findings += found_findings
    # Private material first, so a later de-duplication by (rule, json_path)
    # keeps the more serious finding.
    findings.sort(key=lambda f: f.properties.get("material") != "private")
    return assets, findings


def iter_nodes(doc: Any, prefix: str = "") -> Iterator[Tuple[str, Any]]:
    """Yield (json_path, node) for every dict and list in a parsed document."""
    if isinstance(doc, dict):
        yield prefix, doc
        for key, value in doc.items():
            yield from iter_nodes(value, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(doc, list):
        yield prefix, doc
        for index, value in enumerate(doc):
            yield from iter_nodes(value, f"{prefix}[{index}]")


def known_config_paths(
    home: Path, cwd: Path, system: str, appdata: Optional[Path]
) -> List[Path]:
    """Where MCP and agent configs usually live, in a fixed order."""
    paths = [
        cwd / "mcp.json",
        cwd / ".mcp.json",
        cwd / ".cursor" / "mcp.json",
        cwd / ".vscode" / "mcp.json",
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
    ]
    if system == "Darwin":
        support = home / "Library" / "Application Support"
        paths += [
            support / "Claude" / "claude_desktop_config.json",
            support / "Code" / "User" / "mcp.json",
        ]
    elif system == "Windows":
        if appdata is not None:
            paths += [
                appdata / "Claude" / "claude_desktop_config.json",
                appdata / "Code" / "User" / "mcp.json",
            ]
    else:
        paths += [
            home / ".config" / "Claude" / "claude_desktop_config.json",
            home / ".config" / "Code" / "User" / "mcp.json",
        ]
    return paths


_ENV_FILE_KEYS = ("envFile", "env_file")
_ENV_LINE_RE = re.compile(r"(?:export\s+)?([^=\s#]+)\s*=(.*)")


def _parse_env(text: str) -> List[Tuple[str, str]]:
    """Parse KEY=VALUE lines. A quoted value may span lines, as a PEM block does."""
    pairs: List[Tuple[str, str]] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        index += 1
        match = _ENV_LINE_RE.fullmatch(line) if line and not line.startswith("#") else None
        if match is None:
            continue
        key, value = match.group(1), match.group(2).strip()
        if value[:1] in ("'", '"'):
            quote = value[0]
            body = value[1:]
            while quote not in body and index < len(lines):
                body += "\n" + lines[index]
                index += 1
            value = body.split(quote, 1)[0]
        else:
            value = re.split(r"\s#", value, maxsplit=1)[0].strip()
        pairs.append((key, value))
    return pairs


def _env_file_paths(doc: Any, config_dir: Path) -> List[Path]:
    paths: List[Path] = []
    for json_path, value in iter_strings(doc):
        name = re.sub(r"(\[\d+\])+$", "", json_path).rsplit(".", 1)[-1]
        if name in _ENV_FILE_KEYS and value.strip():
            candidate = config_dir / value.strip()
            if candidate not in paths:
                paths.append(candidate)
    return paths


class _Collected:
    """Assets and findings of one file, de-duplicated."""

    def __init__(self) -> None:
        self.assets: List[CryptoAsset] = []
        self.findings: List[PqFinding] = []
        self._refs: Set[str] = set()
        self._finding_keys: Set[Tuple[str, str, str]] = set()

    def add(self, assets: List[CryptoAsset], findings: List[PqFinding]) -> None:
        for asset in assets:
            ref = asset.bom_ref()
            if ref not in self._refs:
                self._refs.add(ref)
                self.assets.append(asset)
        # Findings arrive private material first, so the first one per
        # (rule, json_path) is the most serious.
        for finding in findings:
            key = (finding.location, finding.check_key, finding.properties.get("json_path", ""))
            if key not in self._finding_keys:
                self._finding_keys.add(key)
                self.findings.append(finding)


def scan_config_file(
    path: Path,
) -> Tuple[List[CryptoAsset], List[PqFinding], List[str]]:
    """Scan one config file and the .env files it names.

    Returns (assets, findings, skipped). A config finding's location is the
    config path; an env file finding's location is ``<envfile>:<KEY>``.
    """
    path = Path(path)
    doc = load_config(path)
    collected = _Collected()
    skipped: List[str] = []
    location = str(path)

    for json_path, value in iter_strings(doc):
        collected.add(*detect(value, json_path, location))
    for json_path, node in iter_nodes(doc):
        if isinstance(node, dict):
            for object_detector in OBJECT_DETECTORS:
                collected.add(*object_detector(node, json_path, location))

    for env_path in _env_file_paths(doc, path.parent):
        try:
            text = env_path.read_text()
        except FileNotFoundError:
            skipped.append(f"{env_path}: env file not found")
            continue
        except (OSError, UnicodeDecodeError):
            skipped.append(f"{env_path}: env file could not be read")
            continue
        for key, value in _parse_env(text):
            collected.add(*detect(value, key, f"{env_path}:{key}"))
    return collected.assets, collected.findings, skipped


def pq_covered_paths(result: ScanResult) -> Set[str]:
    """The json_path of every SEN-PQ-008 finding, for the CFG-002 skip list."""
    return {
        f.properties["json_path"]
        for f in result.findings
        if f.rule_id == "SEN-PQ-008" and "json_path" in f.properties
    }


__all__ = [
    "OBJECT_DETECTORS",
    "detect",
    "detect_object",
    "iter_nodes",
    "iter_strings",
    "known_config_paths",
    "pq_covered_paths",
    "scan_config_file",
]
