"""Post-quantum endpoint scanner.

``PqScanner.scan_endpoint`` checks the TLS posture of an MCP endpoint, follows
its authorisation discovery chain without credentials, and applies the same TLS
checks to every authorisation server and JWKS host the chain reached. Raw
findings are converted to ``Finding`` objects in one place, where severity is
decided.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import cryptography

import sentinel
from sentinel.core import Finding, ScanResult
from sentinel.pq.assets import CryptoAsset, PqFinding
from sentinel.pq.authchain import AuthChain, chain_findings, discover
from sentinel.pq.certs import evaluate_chain
from sentinel.pq.classify import SeverityPolicy
from sentinel.pq.configscan import scan_config_file
from sentinel.pq.convert import convert
from sentinel.pq.jose import (
    _ENCRYPTION_FIELD,
    _SIGNING_FIELD,
    MAX_ADVERTISED_FIELDS,
    MAX_JWKS_KEYS,
    evaluate_advertised,
    evaluate_jwks,
)
from sentinel.pq.safe_http import AddressPolicy, FetchError, SafeFetcher, check_address
from sentinel.pq.sanitize import clean, redact_url
from sentinel.pq.tlsprobe import (
    GoHelperBackend,
    ProbeFailed,
    TlsProbeBackend,
    TlsProbeResult,
    evaluate_tls,
)
from sentinel.rules.registry import RuleRegistry

_COMMON_NOT_CHECKED: Tuple[str, ...] = (
    "Source code",
    "Any request that needs credentials",
    "Downgrade, fuzzing or any other active testing",
    "Whether issued tokens actually use the advertised algorithms",
    "Certificate expiry, revocation or hostname policy beyond chain verification",
    (
        "Authorisation servers beyond the first five, and hosts refused because they "
        "resolve to link-local, reserved or metadata addresses, or to private addresses "
        "when the target itself is public"
    ),
    "JWKS keys marked for encryption (use: enc)",
    "Hosts other than the target, its authorisation servers and their JWKS hosts",
    "More than 200 JWKS keys or 50 advertised-algorithm fields per document",
    "HDP key documents (/.well-known/hdp-keys.json)",
    (
        "Whether a hostname resolves to the same address for discovery requests as it "
        "did when it was checked"
    ),
)

_COMMON_DOES_NOT_PROVE: Tuple[str, ...] = (
    (
        "Results show what this machine observed at scan time; other clients, network "
        "locations or server instances may differ, and a TLS-intercepting proxy would be "
        "observed instead of the server."
    ),
    (
        "Quantum-risk ratings follow NIST IR 8547 and NSA CNSA 2.0 guidance on migration "
        "timelines; they do not claim any algorithm is broken today. Deprecated ratings "
        "(for example SHA-1, RSA below 2048, alg none) are weaknesses independent of "
        "quantum computing."
    ),
)

_DISCOVERY = (
    "MCP authorisation discovery (RFC 9728, RFC 8414, OpenID Connect Discovery), "
    "without credentials"
)
_JOSE = "Advertised JOSE signing algorithms and JWKS keys"

ENDPOINT_SCOPE: Dict[str, Tuple[str, ...]] = {
    "checked": (
        "Highest TLS version each probed host accepts",
        (
            "Whether each host completes a TLS 1.3 handshake when Sentinel offers only the "
            "hybrid post-quantum groups X25519MLKEM768, SecP256r1MLKEM768 and "
            "SecP384r1MLKEM1024"
        ),
        (
            "Which group each host negotiates when Sentinel offers hybrid and classical "
            "groups together"
        ),
        (
            "Key and signature algorithms of the certificate chain each host sends, and "
            "whether that chain verifies against the trust store used"
        ),
        _DISCOVERY,
        _JOSE,
    ),
    "not_checked": _COMMON_NOT_CHECKED,
    "does_not_prove": _COMMON_DOES_NOT_PROVE,
}

HTTP_SCOPE: Dict[str, Tuple[str, ...]] = {
    "checked": (
        "Whether the target uses TLS (it does not)",
        (
            "TLS version, hybrid key exchange and certificate chain of each authorisation "
            "server and JWKS host reached over HTTPS"
        ),
        _DISCOVERY,
        _JOSE,
    ),
    "not_checked": _COMMON_NOT_CHECKED,
    "does_not_prove": _COMMON_DOES_NOT_PROVE,
}

CONFIG_SCOPE: Dict[str, Tuple[str, ...]] = {
    "checked": (
        (
            "PEM blocks, base64 DER blobs, OpenSSH private and public keys, SSH identity "
            "file names, JWT headers (including alg none), HDP token headers and inline "
            "HDP key documents in this config and the .env files it names via "
            "envFile/env_file"
        ),
    ),
    "not_checked": (
        "Files the config does not name",
        "Key material in other encodings (for example hex, PKCS#12, or split across values)",
        "Whether any detected credential is valid or in use",
        "The algorithm behind an SSH identity file is inferred from its name, not read",
    ),
    "does_not_prove": (
        (
            "Finding nothing means none of the encodings above were present, not that the "
            "config holds no secrets"
        ),
    ),
}

_NO_TLS = "endpoint does not use TLS"


def _scope_copy(scope: Dict[str, Tuple[str, ...]]) -> Dict[str, List[str]]:
    return {key: list(values) for key, values in scope.items()}


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _host_location(host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host
    return f"https://{clean(shown, 2048)}:{port}/"


def _resolve(host: str, port: int) -> List[str]:
    """Return every address ``host`` resolves to, or raise FetchError."""
    if _is_ip_literal(host):
        return [host]
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise FetchError("host did not resolve") from None
    addresses: List[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise FetchError("host did not resolve")
    return addresses


def _with_role(findings: List[PqFinding], roles: str) -> List[PqFinding]:
    return [f._replace(properties={**f.properties, "role": roles}) for f in findings]


def _count_advertised_fields(metadata: Dict[str, Any]) -> int:
    return sum(
        1
        for k in metadata
        if isinstance(k, str) and (_SIGNING_FIELD.match(k) or _ENCRYPTION_FIELD.match(k))
    )


class PqScanner:
    def __init__(
        self,
        rules: Optional[RuleRegistry] = None,
        backend: Optional[TlsProbeBackend] = None,
        policy: Optional[SeverityPolicy] = None,
        ca_bundle: Optional[str] = None,
    ) -> None:
        self.rules = rules if rules is not None else RuleRegistry()
        self.policy = policy if policy is not None else SeverityPolicy.default()
        self.ca_bundle = ca_bundle
        self._backend = backend

    def require_backend(self) -> TlsProbeBackend:
        """Build the probe backend if none was injected, and check that it can run.

        Raises BackendUnavailable when the helper is missing or unsupported.
        """
        if self._backend is None:
            ca_file = self.ca_bundle or os.environ.get("REQUESTS_CA_BUNDLE") or None
            self._backend = GoHelperBackend(ca_file=ca_file)
        check = getattr(self._backend, "require_backend", None)
        if callable(check):
            check()
        return self._backend

    # --- endpoint scan ------------------------------------------------------

    def scan_endpoint(self, endpoint: str, timeout: int = 10) -> ScanResult:
        backend = self.require_backend()
        run = _EndpointRun(self, backend, endpoint, timeout)
        return run.execute()

    # --- config scan --------------------------------------------------------

    def scan_config(self, path: Path) -> ScanResult:
        """Scan a config file, and the .env files it names, for cryptographic material."""
        path = Path(path)
        assets, pq_findings, skipped = scan_config_file(path)
        findings: List[Finding] = []
        for pf in pq_findings:
            kind = "file" if pf.location == str(path) else "envfile"
            converted = convert(pf, self.rules, self.policy, location_kind=kind)
            if converted is not None:
                findings.append(converted)
        findings.sort(key=lambda f: (f.rule_id, f.location, f.detail))

        unique = {a.bom_ref(): a for a in assets}
        metadata: Dict[str, Any] = {
            "backend": {"name": "pyca/cryptography", "version": cryptography.__version__},
            "sentinel_version": sentinel.__version__,
            "catalogue_version": self.rules.catalogue_version,
            "incomplete": [],
            "notifications": [],
            "truncated": [],
            "skipped": sorted(set(skipped)),
            "scope": _scope_copy(CONFIG_SCOPE),
        }
        return ScanResult(
            module="pq",
            target=str(path),
            findings=findings,
            assets=sorted(unique.values(), key=lambda a: a.sort_key()),
            metadata=metadata,
        )


class _EndpointRun:
    """The state of one endpoint scan."""

    def __init__(
        self, scanner: PqScanner, backend: TlsProbeBackend, endpoint: str, timeout: int
    ) -> None:
        self.scanner = scanner
        self.backend = backend
        self.endpoint = endpoint
        self.timeout = timeout
        self.location = redact_url(endpoint)
        self.assets: List[CryptoAsset] = []
        self.pq_findings: List[PqFinding] = []
        self.notifications: List[str] = []
        self.truncated: List[str] = []
        self.scope = ENDPOINT_SCOPE

    # -- helpers --

    def _probe(
        self, ip: str, port: int, host: str, location: str, roles: str = ""
    ) -> None:
        """Probe one host and evaluate its TLS handshakes and certificate chain."""
        sni = "" if _is_ip_literal(host) else host
        try:
            result: TlsProbeResult = self.backend.probe(ip, port, sni, host, self.timeout)
        except ProbeFailed as exc:
            detail = f"TLS probe of {location} failed: {clean(str(exc))}"
            findings = [PqFinding("pq_err", detail, location, (), {})]
            assets: List[CryptoAsset] = []
        else:
            assets, findings = evaluate_tls(result, location)
            if result.reachable:
                chain_assets, chain_found = evaluate_chain(
                    result.chain_der, location, result.chain_verified, result.verify_error
                )
                assets = assets + chain_assets
                findings = findings + chain_found
                if not result.chain_verified:
                    reason = clean(result.verify_error) or "no reason given"
                    self.notifications.append(
                        f"chain for {clean(host)} did not verify: {reason}"
                    )
        if roles:
            findings = _with_role(findings, roles)
        self.assets.extend(assets)
        self.pq_findings.extend(findings)

    def _jose(self, chain: AuthChain) -> None:
        seen = set()
        for server in chain.auth_servers:
            if server.metadata is not None and server.metadata_url:
                location = server.metadata_url
                if location not in seen:
                    seen.add(location)
                    count = _count_advertised_fields(server.metadata)
                    if count > MAX_ADVERTISED_FIELDS:
                        self.truncated.append(
                            f"{location}: {count} advertised-algorithm fields, "
                            f"first {MAX_ADVERTISED_FIELDS} read"
                        )
                    a, f = evaluate_advertised(server.metadata, location)
                    self.assets.extend(a)
                    self.pq_findings.extend(f)
            if server.jwks is not None and server.jwks_uri:
                location = server.jwks_uri
                if location not in seen:
                    seen.add(location)
                    keys = server.jwks.get("keys")
                    if isinstance(keys, list) and len(keys) > MAX_JWKS_KEYS:
                        self.truncated.append(
                            f"{location}: {len(keys)} JWKS keys, first {MAX_JWKS_KEYS} read"
                        )
                    a, f = evaluate_jwks(server.jwks, location)
                    self.assets.extend(a)
                    self.pq_findings.extend(f)

    def _degraded(self, reason: str) -> None:
        """The target cannot be checked: one error and one chain-stopped finding, both INFO."""
        detail = f"Target {self.location} could not be checked: {clean(reason)}"
        self.pq_findings.append(PqFinding("pq_err", detail, self.location, (), {}))
        stopped = AuthChain(stopped_at="unauthenticated-request", stop_reason=reason)
        self.pq_findings.extend(chain_findings(stopped, self.location))

    # -- the scan --

    def execute(self) -> ScanResult:
        parts = urlsplit(self.endpoint.strip())
        try:
            host, port = parts.hostname, parts.port
        except ValueError:
            host, port = None, None
        is_http = parts.scheme == "http"
        if is_http:
            self.scope = HTTP_SCOPE
        if parts.scheme not in ("http", "https") or not host:
            self._degraded("target is not an http or https URL")
            return self._result()
        port = port or (80 if is_http else 443)

        try:
            addresses = _resolve(host, port)
            target_policy = AddressPolicy.for_target(addresses)
            for address in addresses:
                check_address(address, target_policy)
        except FetchError as exc:
            self._degraded(exc.reason)
            return self._result()
        vetted_ip = addresses[0]

        if is_http:
            self.pq_findings.append(PqFinding("pq_001", _NO_TLS, self.location, (), {}))
            detail = (
                f"No hybrid post-quantum key exchange is supported by {self.location}: "
                f"{_NO_TLS}"
            )
            self.pq_findings.append(PqFinding("pq_002", detail, self.location, (), {}))
        else:
            self._probe(vetted_ip, port, host, self.location)

        fetcher = SafeFetcher(
            timeout=self.timeout, policy=target_policy, ca_bundle=self.scanner.ca_bundle
        )
        chain = discover(self.endpoint, fetcher)
        self.pq_findings.extend(chain_findings(chain, self.location))
        self.truncated.extend(chain.truncated)

        for sni_host, ip, host_port, roles in chain.tls_hosts:
            if not is_http and (sni_host, host_port) == (host, port):
                continue
            self._probe(ip, host_port, sni_host, _host_location(sni_host, host_port), roles)

        self._jose(chain)
        return self._result()

    def _result(self) -> ScanResult:
        rules, policy = self.scanner.rules, self.scanner.policy
        findings: List[Finding] = []
        incomplete: List[str] = []
        for pf in self.pq_findings:
            if pf.check_key == "pq_err":
                incomplete.append(f"{pf.location}: {pf.detail}")
            converted = convert(pf, rules, policy, location_kind="endpoint")
            if converted is not None:
                findings.append(converted)
        findings.sort(key=lambda f: (f.rule_id, f.location, f.detail))

        unique = {a.bom_ref(): a for a in self.assets}
        assets = sorted(unique.values(), key=lambda a: a.sort_key())

        metadata: Dict[str, Any] = {
            "backend": {"name": self.backend.name, "version": self.backend.version},
            "sentinel_version": sentinel.__version__,
            "catalogue_version": rules.catalogue_version,
            "incomplete": sorted(set(incomplete)),
            "notifications": sorted(set(self.notifications)),
            "truncated": sorted(set(self.truncated)),
            "scope": _scope_copy(self.scope),
        }
        return ScanResult(
            module="pq",
            target=self.location,
            findings=findings,
            assets=assets,
            metadata=metadata,
        )


__all__ = ["CONFIG_SCOPE", "ENDPOINT_SCOPE", "HTTP_SCOPE", "PqScanner"]
