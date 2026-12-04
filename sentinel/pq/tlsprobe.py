"""TLS probe backend for the pq module and the transport rules SEN-PQ-001 to 003.

Handshakes are made by the Go helper ``sentinel-tlsprobe``, which Python runs as
a subprocess against a vetted IP address. This module locates the helper, parses
its JSON and turns the result into assets and raw findings.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple

from sentinel.pq.assets import CryptoAsset, PqFinding, algorithm_asset
from sentinel.pq.classify import (
    AlgClass,
    Classification,
    classify_tls_group,
    classify_tls_version,
)
from sentinel.pq.sanitize import clean

HELPER_NAME = "sentinel-tlsprobe"
HELPER_ENV = "SENTINEL_TLSPROBE"
_VERSION_RE = re.compile(r"^sentinel-tlsprobe (0\.1\.\d+)(?: (\S+))?\s*$")
_VERSION_TIMEOUT = 10.0


class BackendUnavailable(Exception):
    """The helper is not installed, is not trusted, or reports the wrong version."""


class ProbeFailed(Exception):
    """A per-host runtime failure: timeout, non-JSON output, wrong schema or bad base64."""


@dataclass
class HandshakeAttempt:
    ok: bool
    version: Optional[str]
    group: Optional[str]
    group_codepoint: Optional[int]
    cipher_suite: Optional[str]
    error: str
    failure_kind: str  # "", "tls" or "network"


@dataclass
class TlsProbeResult:
    host: str
    sni: str
    port: int
    reachable: bool
    max_version: Optional[str]
    hybrid_only: HandshakeAttempt
    mixed: HandshakeAttempt
    chain_der: List[bytes] = field(default_factory=list)
    chain_verified: bool = False
    verify_error: str = ""
    backend: str = ""
    backend_version: str = ""
    error: str = ""


class TlsProbeBackend(Protocol):
    name: str
    version: str

    def probe(
        self, ip: str, port: int, sni: str, verify_name: str, timeout: float
    ) -> TlsProbeResult: ...


def _inside(path: Path, directory: Path) -> bool:
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


def _go_install_dirs() -> List[Path]:
    """Where ``go install`` puts binaries: GOBIN, each GOPATH entry's bin, ~/go/bin."""
    dirs: List[Path] = [Path(os.path.expanduser("~")) / "go" / "bin"]
    gobin = os.environ.get("GOBIN")
    if gobin:
        dirs.append(Path(gobin))
    for entry in os.environ.get("GOPATH", "").split(os.pathsep):
        if entry:
            dirs.append(Path(entry) / "bin")
    return [d.resolve() for d in dirs]


class GoHelperBackend:
    """Runs the ``sentinel-tlsprobe`` helper with no shell."""

    name = "go-crypto-tls"

    def __init__(self, ca_file: Optional[str] = None) -> None:
        self.ca_file = ca_file
        self.version = ""
        self._path: Optional[str] = None

    def _locate(self) -> str:
        configured = os.environ.get(HELPER_ENV)
        if configured:
            if not os.path.isabs(configured):
                raise BackendUnavailable(f"${HELPER_ENV} must be an absolute path")
            found: Optional[str] = configured
        else:
            found = shutil.which(HELPER_NAME)
        if not found or not os.path.isfile(found) or not os.access(found, os.X_OK):
            raise BackendUnavailable(f"{HELPER_NAME} is not installed")
        resolved = Path(found).resolve()
        # An absolute path the operator set is trusted. A binary found through PATH is
        # refused inside the working tree, so a planted file in a scanned checkout is
        # never run, unless it sits in a go install directory.
        if (
            not configured
            and _inside(resolved, Path.cwd().resolve())
            and not any(_inside(resolved, d) for d in _go_install_dirs())
        ):
            raise BackendUnavailable(
                f"{HELPER_NAME} lies inside the current directory and is not run"
            )
        return str(resolved)

    def require_backend(self) -> None:
        """Locate the helper and check that it is a 0.1.x release."""
        if self._path is not None:
            return
        path = self._locate()
        try:
            proc = subprocess.run(
                [path, "--version"], capture_output=True, text=True, timeout=_VERSION_TIMEOUT
            )
        except (OSError, subprocess.TimeoutExpired):
            raise BackendUnavailable(f"{HELPER_NAME} could not be run") from None
        match = _VERSION_RE.match(proc.stdout.strip()) if proc.returncode == 0 else None
        if match is None:
            raise BackendUnavailable(f"{HELPER_NAME} is not a supported 0.1.x release")
        self.version = match.group(2) or ""
        self._path = path

    def probe(
        self, ip: str, port: int, sni: str, verify_name: str, timeout: float
    ) -> TlsProbeResult:
        self.require_backend()
        assert self._path is not None
        argv = [
            self._path,
            "--host", ip,
            "--port", str(port),
            "--verify-name", verify_name,
            "--timeout", f"{timeout:g}s",
        ]
        if sni:
            argv += ["--sni", sni]
        if self.ca_file:
            argv += ["--ca-file", self.ca_file]
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=3 * timeout + 5
            )
        except subprocess.TimeoutExpired:
            raise ProbeFailed("timeout") from None
        except OSError:
            raise ProbeFailed("helper could not be run") from None
        if proc.returncode != 0:
            raise ProbeFailed(f"helper exited with status {proc.returncode}")
        return parse_helper_output(proc.stdout)


def _attempt(raw: Dict[str, Any]) -> HandshakeAttempt:
    return HandshakeAttempt(
        ok=_bool(raw["ok"]),
        version=_str(raw["version"]) or None,
        group=_str(raw["group"]) or None,
        group_codepoint=_int(raw["group_codepoint"]) or None,
        cipher_suite=_str(raw["cipher_suite"]) or None,
        error=_str(raw["error"]),
        failure_kind=_str(raw["failure_kind"]),
    )


def _bool(v: Any) -> bool:
    if not isinstance(v, bool):
        raise TypeError("expected a boolean")
    return v


def _str(v: Any) -> str:
    if not isinstance(v, str):
        raise TypeError("expected a string")
    return v


def _int(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise TypeError("expected an integer")
    return v


def parse_helper_output(raw: str) -> TlsProbeResult:
    """Parse one helper JSON document. Any malformation raises ProbeFailed."""
    try:
        doc = json.loads(raw)
    except ValueError:
        raise ProbeFailed("helper output is not valid JSON") from None
    if not isinstance(doc, dict):
        raise ProbeFailed("helper output is not a JSON object")
    if doc.get("schema") != 1:
        raise ProbeFailed("unsupported helper output schema")
    try:
        chain_b64 = doc["chain_der_b64"]
        if not isinstance(chain_b64, list):
            raise TypeError("expected a list")
        chain = [base64.b64decode(_str(item), validate=True) for item in chain_b64]
        return TlsProbeResult(
            host=_str(doc["host"]),
            sni=_str(doc["sni"]),
            port=_int(doc["port"]),
            reachable=_bool(doc["reachable"]),
            max_version=_str(doc["max_version"]) or None,
            hybrid_only=_attempt(doc["hybrid_only"]),
            mixed=_attempt(doc["mixed"]),
            chain_der=chain,
            chain_verified=_bool(doc["chain_verified"]),
            verify_error=_str(doc["verify_error"]),
            backend=_str(doc["backend"]),
            backend_version=_str(doc["backend_version"]),
            error=_str(doc["error"]),
        )
    except binascii.Error:
        raise ProbeFailed("helper output has an invalid certificate encoding") from None
    except (KeyError, TypeError, ValueError):
        raise ProbeFailed("helper output has the wrong shape") from None


def _chain_flag(r: TlsProbeResult) -> Dict[str, str]:
    return {} if r.chain_verified else {"chain_verified": "false"}


def evaluate_tls(
    r: TlsProbeResult, location: str
) -> Tuple[List[CryptoAsset], List[PqFinding]]:
    """Apply SEN-PQ-001 to 003 to one probe result."""
    if not r.reachable:
        detail = f"TLS handshake to {location} failed: {clean(r.error)}"
        return [], [PqFinding("pq_err", detail, location, (), {})]

    flag = _chain_flag(r)
    findings: List[PqFinding] = []
    version = r.max_version or "unknown"

    if r.max_version != "TLS1.3":
        detail = (
            f"TLS 1.3 is not supported by {location}; "
            f"highest version accepted: {clean(version)}"
        )
        if r.max_version in ("TLS1.0", "TLS1.1"):
            detail += " (deprecated: below TLS 1.2)"
        findings.append(
            PqFinding(
                "pq_001", detail, location, (classify_tls_version(version),), dict(flag)
            )
        )

    negotiated: Optional[Classification] = None
    for attempt in (r.mixed, r.hybrid_only):
        if attempt.ok and attempt.group:
            negotiated = classify_tls_group(attempt.group)
            break

    details: List[Tuple[str, str]] = [("version", clean(version))]
    cipher = next(
        (a.cipher_suite for a in (r.mixed, r.hybrid_only) if a.ok and a.cipher_suite), None
    )
    if cipher:
        details.append(("cipherSuite", clean(cipher)))
    details.append(("chainVerified", "true" if r.chain_verified else "false"))

    if not r.hybrid_only.ok:
        if r.hybrid_only.failure_kind == "tls":
            detail = (
                f"No hybrid post-quantum key exchange is supported by {location}: "
                "a handshake offering only X25519MLKEM768, SecP256r1MLKEM768 and "
                "SecP384r1MLKEM1024 was refused"
            )
            classes = (negotiated,) if negotiated is not None else ()
            findings.append(PqFinding("pq_002", detail, location, classes, dict(flag)))
        else:
            detail = (
                f"Hybrid key-exchange probe of {location} could not complete: "
                f"{clean(r.hybrid_only.error)}"
            )
            findings.append(PqFinding("pq_err", detail, location, (), dict(flag)))
    elif r.mixed.ok:
        group = classify_tls_group(r.mixed.group or "")
        if group.alg_class is not AlgClass.HYBRID:
            detail = (
                f"{location} supports hybrid key exchange but negotiated the "
                f"classical group {clean(group.algorithm)} when hybrid and classical "
                "groups were both offered"
            )
            findings.append(PqFinding("pq_003", detail, location, (group,), dict(flag)))
    else:
        details.append(("mixedHandshakeError", clean(r.mixed.error)))

    protocol = CryptoAsset(
        asset_type="protocol",
        name="TLS",
        classification=classify_tls_version(version),
        location=location,
        source="tls-handshake",
        fingerprint=None,
        details=tuple(details),
    )
    assets = [protocol]
    if negotiated is not None:
        assets.append(algorithm_asset(negotiated))
    assets.sort(key=lambda a: a.sort_key())
    return assets, findings


__all__ = [
    "BackendUnavailable",
    "GoHelperBackend",
    "HandshakeAttempt",
    "ProbeFailed",
    "TlsProbeBackend",
    "TlsProbeResult",
    "evaluate_tls",
    "parse_helper_output",
]
