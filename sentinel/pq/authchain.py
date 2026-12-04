"""MCP authorisation chain discovery, without credentials.

The chain is followed in order: the unauthenticated request to the endpoint,
the ``resource_metadata`` hint in a ``WWW-Authenticate`` challenge, RFC 9728
protected resource metadata, RFC 8414 or OpenID Connect authorisation server
metadata, and finally the JWKS document. A missing step is recorded as the
place the chain stopped, and discovery carries on with whatever else it can
reach. Every request goes through the guarded fetcher, so a hostile metadata
document cannot redirect discovery at an internal address.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit

import sentinel
from sentinel.pq.assets import PqFinding
from sentinel.pq.safe_http import FetchError, FetchResponse, SafeFetcher
from sentinel.pq.sanitize import clean, redact_url

STAGE_LABELS: Dict[str, str] = {
    "unauthenticated-request": "the unauthenticated request",
    "www-authenticate": "the WWW-Authenticate header",
    "protected-resource-metadata": "protected resource metadata (RFC 9728)",
    "authorization-server-metadata": (
        "authorisation server metadata (RFC 8414 / OpenID Connect Discovery)"
    ),
    "jwks": "the JWKS document",
}

MAX_AUTH_SERVERS = 5

ROLE_RESOURCE = "resource metadata host"
ROLE_AUTH_SERVER = "authorisation server"
ROLE_JWKS = "jwks host"

_STAGE_ORDER = list(STAGE_LABELS)
_PARAM = re.compile(
    r'\s*([^\s,="]+)(?:\s*=\s*("(?:[^"\\]|\\.)*"|[^\s,]*))?\s*,?'
)


@dataclass
class AuthServer:
    issuer: str
    metadata_url: Optional[str] = None
    metadata: Optional[dict] = None
    jwks_uri: Optional[str] = None
    jwks: Optional[dict] = None
    error: str = ""


@dataclass
class AuthChain:
    resource_metadata_url: Optional[str] = None
    resource_metadata: Optional[dict] = None
    auth_servers: List[AuthServer] = field(default_factory=list)
    stopped_at: Optional[str] = None
    stop_reason: str = ""
    # (sni_host, vetted_ip, port, roles); only hosts the fetcher reached.
    tls_hosts: List[Tuple[str, str, int, str]] = field(default_factory=list)
    truncated: List[str] = field(default_factory=list)


# --- helpers ----------------------------------------------------------------


def _bearer_resource_metadata(header: str) -> Optional[str]:
    """Return ``resource_metadata`` from the first Bearer challenge that has one."""
    scheme = ""
    pos = 0
    while pos < len(header):
        m = _PARAM.match(header, pos)
        if m is None or m.end() == pos:
            break
        pos = m.end()
        name, value = m.group(1), m.group(2)
        if value is None:
            scheme = name.lower()
            continue
        if scheme == "bearer" and name.lower() == "resource_metadata":
            if value.startswith('"'):
                value = re.sub(r"\\(.)", r"\1", value[1:-1])
            return value or None
    return None


def _origin(url: str) -> Tuple[str, str]:
    """Return ``(https origin, path)`` of a URL, with one trailing slash removed.

    RFC 8414 and OpenID Connect Discovery drop a trailing slash before the
    well-known segment is inserted or appended, so a root path becomes empty.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host if parts.port is None else f"{host}:{parts.port}"
    path = parts.path[:-1] if parts.path.endswith("/") else parts.path
    return f"https://{netloc}", path


def _host_key(url: str) -> Optional[Tuple[str, int]]:
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if not host:
        return None
    return host, port or (443 if parts.scheme == "https" else 80)


class _Roles:
    """Roles each host played, keyed by (host, port)."""

    def __init__(self) -> None:
        self._roles: Dict[Tuple[str, int], Set[str]] = {}

    def add(self, url: str, role: str) -> None:
        key = _host_key(url)
        if key is not None and urlsplit(url).scheme == "https":
            self._roles.setdefault(key, set()).add(role)

    def tls_hosts(self, fetcher: SafeFetcher) -> List[Tuple[str, str, int, str]]:
        reached = {(sni, port): ip for sni, ip, port in fetcher.visited}
        hosts = [
            (host, reached[(host, port)], port, "+".join(sorted(roles)))
            for (host, port), roles in self._roles.items()
            if (host, port) in reached
        ]
        return sorted(hosts)


def _fail(chain: AuthChain, stage: str, reason: str) -> AuthChain:
    chain.stopped_at = stage
    chain.stop_reason = clean(reason)
    return chain


# --- discovery --------------------------------------------------------------


def _initial_response(endpoint: str, fetcher: SafeFetcher) -> FetchResponse:
    resp = fetcher.get(endpoint, allow_http=True, read_body=False)
    if resp.status == 401:
        return resp
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "sentinel-pq", "version": sentinel.__version__},
        },
    }
    return fetcher.post_json(endpoint, payload, allow_http=True, read_body=False)


def _fetch_resource_metadata(
    endpoint: str, resp: FetchResponse, fetcher: SafeFetcher, roles: _Roles, chain: AuthChain
) -> bool:
    hint = _bearer_resource_metadata(resp.headers.get("www-authenticate", ""))
    if hint:
        candidates = [urljoin(endpoint, hint)]
    else:
        origin, path = _origin(endpoint)
        base = f"{origin}/.well-known/oauth-protected-resource"
        candidates = [base + path] if path else [base]
        if path:
            candidates.append(base)
    first_error = ""
    for url in candidates:
        try:
            data = fetcher.get_json_object(url)
        except FetchError as exc:
            first_error = first_error or exc.reason
            continue
        roles.add(url, ROLE_RESOURCE)
        chain.resource_metadata_url = redact_url(url)
        chain.resource_metadata = data
        return True
    _fail(chain, "protected-resource-metadata", first_error)
    return False


def _authorization_servers(chain: AuthChain) -> Optional[List[str]]:
    listed = (chain.resource_metadata or {}).get("authorization_servers")
    if listed is None:
        _fail(chain, "protected-resource-metadata", "no authorization_servers listed")
        return None
    if not isinstance(listed, list) or not all(isinstance(i, str) for i in listed):
        reason = "authorization_servers is not a list of strings"
        _fail(chain, "protected-resource-metadata", reason)
        return None
    issuers = sorted(set(listed))
    if len(issuers) > MAX_AUTH_SERVERS:
        chain.truncated.append(
            f"authorization_servers: {len(issuers)} listed, first {MAX_AUTH_SERVERS} followed"
        )
        issuers = issuers[:MAX_AUTH_SERVERS]
    if not issuers:
        _fail(chain, "protected-resource-metadata", "no authorization_servers listed")
        return None
    return issuers


def _metadata_urls(issuer: str) -> List[str]:
    try:
        origin, path = _origin(issuer)
        parts = urlsplit(issuer)
    except ValueError:
        return []
    if not parts.hostname:
        return []
    if parts.scheme != "https":
        # Let the fetcher refuse it, so the reason is the same as for any other hop.
        origin = f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}"
    return [
        f"{origin}/.well-known/oauth-authorization-server{path}",
        f"{origin}/.well-known/openid-configuration{path}",
        f"{origin}{path}/.well-known/openid-configuration",
    ]


def _follow_server(issuer: str, fetcher: SafeFetcher, roles: _Roles) -> AuthServer:
    server = AuthServer(issuer=redact_url(issuer))
    first_error = ""
    urls = _metadata_urls(issuer)
    if not urls:
        server.error = "issuer is not a URL"
        return server
    for url in urls:
        try:
            data = fetcher.get_json_object(url)
        except FetchError as exc:
            first_error = first_error or exc.reason
            continue
        roles.add(url, ROLE_AUTH_SERVER)
        server.metadata_url = redact_url(url)
        server.metadata = data
        if data.get("issuer") != issuer:
            server.error = "issuer in the metadata does not match the listed issuer"
        break
    else:
        server.error = first_error
        return server

    jwks_uri = data.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri:
        server.error = "no jwks_uri in the metadata"
        return server
    server.jwks_uri = redact_url(jwks_uri)
    try:
        jwks = fetcher.get_json_object(jwks_uri)
    except FetchError as exc:
        server.error = exc.reason
        return server
    roles.add(jwks_uri, ROLE_JWKS)
    if not isinstance(jwks.get("keys"), list):
        server.error = "JWKS has no keys list"
        return server
    server.jwks = jwks
    return server


def _failed_stage(server: AuthServer) -> str:
    return "authorization-server-metadata" if server.metadata is None else "jwks"


def discover(endpoint: str, fetcher: SafeFetcher) -> AuthChain:
    chain = AuthChain()
    roles = _Roles()
    try:
        _discover(endpoint, fetcher, roles, chain)
    finally:
        chain.tls_hosts = roles.tls_hosts(fetcher)
    return chain


def _discover(endpoint: str, fetcher: SafeFetcher, roles: _Roles, chain: AuthChain) -> None:
    try:
        resp = _initial_response(endpoint, fetcher)
    except FetchError as exc:
        _fail(chain, "unauthenticated-request", exc.reason)
        return
    if not _fetch_resource_metadata(endpoint, resp, fetcher, roles, chain):
        return
    issuers = _authorization_servers(chain)
    if issuers is None:
        return
    chain.auth_servers = [_follow_server(issuer, fetcher, roles) for issuer in issuers]
    if any(s.jwks is not None for s in chain.auth_servers):
        return
    worst = max(chain.auth_servers, key=lambda s: _STAGE_ORDER.index(_failed_stage(s)))
    _fail(chain, _failed_stage(worst), worst.error)


# --- findings ---------------------------------------------------------------


def _detail(stage: str, reason: str) -> str:
    return f"Authorisation chain stopped at {STAGE_LABELS[stage]}: {clean(reason)}"


def chain_findings(chain: AuthChain, location: str) -> List[PqFinding]:
    findings: List[PqFinding] = []
    if chain.stopped_at:
        findings.append(
            PqFinding(
                "pq_005",
                _detail(chain.stopped_at, chain.stop_reason),
                location,
                (),
                {"stage": chain.stopped_at},
            )
        )
        return findings
    for server in chain.auth_servers:
        if server.jwks is not None:
            continue
        stage = _failed_stage(server)
        findings.append(
            PqFinding(
                "pq_005",
                f"{_detail(stage, server.error)} (authorisation server {clean(server.issuer)})",
                location,
                (),
                {"stage": stage},
            )
        )
    return findings


__all__ = [
    "AuthChain",
    "AuthServer",
    "STAGE_LABELS",
    "chain_findings",
    "discover",
]
