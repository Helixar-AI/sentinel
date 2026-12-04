"""Tests for PqScanner.scan_endpoint: multi-host probing, scope, degradation, metadata."""
import base64
import datetime
import json

import pytest
import requests
import responses

import sentinel
from sentinel.core import Severity
from sentinel.pq import PqScanner
from sentinel.pq.tlsprobe import BackendUnavailable, ProbeFailed
from sentinel.report.sarif import render_json_string
from tests.unit.pq.helpers import (
    FakeBackend,
    failed_attempt,
    make_chain,
    probe_result,
)

TARGET_IP = "93.184.216.34"
AS_IP = "93.184.216.40"
JWKS_IP = "93.184.216.41"

ENDPOINT = "https://mcp.example/mcp"
PRM_URL = "https://mcp.example/.well-known/oauth-protected-resource/mcp"
AS_URL = "https://auth.example"
AS_META_URL = AS_URL + "/.well-known/oauth-authorization-server"
JWKS_URL = "https://keys.example/jwks"
SCAN_TIME = datetime.datetime(2026, 12, 4, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _rsa(bits: int) -> dict:
    return {"kty": "RSA", "e": "AQAB", "n": _b64(b"\xff" * (bits // 8))}


RSA2048_JWKS = {"keys": [_rsa(2048)]}
TLS12 = dict(
    max_version="TLS1.2", hybrid_only=failed_attempt(), mixed=failed_attempt()
)


def serve_chain(
    endpoint=ENDPOINT,
    prm_url=PRM_URL,
    as_url=AS_URL,
    jwks_url=JWKS_URL,
    jwks=None,
    as_extra=None,
):
    challenge = {"WWW-Authenticate": f'Bearer resource_metadata="{prm_url}"'}
    responses.add(responses.GET, endpoint, status=401, headers=challenge)
    responses.add(
        responses.GET, prm_url, json={"resource": endpoint, "authorization_servers": [as_url]}
    )
    meta = {"issuer": as_url, "jwks_uri": jwks_url}
    meta.update(as_extra or {})
    responses.add(responses.GET, as_url + "/.well-known/oauth-authorization-server", json=meta)
    responses.add(responses.GET, jwks_url, json=RSA2048_JWKS if jwks is None else jwks)


def hosts(overrides=None):
    """A FakeBackend with a clean result for the target, AS and JWKS hosts."""
    results = {
        (TARGET_IP, 443): probe_result(),
        (AS_IP, 443): probe_result(),
        (JWKS_IP, 443): probe_result(),
    }
    results.update(overrides or {})
    return FakeBackend(results)


@pytest.fixture
def three_hosts(resolve_to):
    resolve_to({"auth.example": AS_IP, "keys.example": JWKS_IP})


def scan(backend, endpoint=ENDPOINT):
    return PqScanner(backend=backend).scan_endpoint(endpoint)


def by_rule(result, rule_id):
    return [f for f in result.findings if f.rule_id == rule_id]


# --- discovery and addressing -------------------------------------------------


@responses.activate
def test_localhost_hostname_target_allows_loopback_discovery(resolve_to):
    resolve_to({"localhost": "127.0.0.1"})
    endpoint = "https://localhost:8443/mcp"
    prm = "https://localhost:8443/.well-known/oauth-protected-resource/mcp"
    serve_chain(
        endpoint=endpoint,
        prm_url=prm,
        as_url="https://localhost:9443",
        jwks_url="https://localhost:9443/jwks",
    )
    backend = FakeBackend(
        {("127.0.0.1", 8443): probe_result(), ("127.0.0.1", 9443): probe_result()}
    )
    result = scan(backend, endpoint)
    requested = [c.request.url for c in responses.calls]
    assert "https://localhost:9443/jwks" in requested
    assert by_rule(result, "SEN-PQ-006")
    assert not by_rule(result, "SEN-PQ-ERR") and not by_rule(result, "SEN-PQ-005")
    assert backend.calls == [
        ("127.0.0.1", 8443, "localhost", "localhost"),
        ("127.0.0.1", 9443, "localhost", "localhost"),
    ]


@responses.activate
def test_same_host_two_roles_probed_once(resolve_to):
    resolve_to({"auth.example": AS_IP})
    serve_chain(jwks_url="https://auth.example/jwks")
    backend = hosts({(AS_IP, 443): probe_result(**TLS12)})
    result = scan(backend)
    assert [c[0] for c in backend.calls] == [TARGET_IP, AS_IP]
    f001 = by_rule(result, "SEN-PQ-001")
    assert [f.location for f in f001] == ["https://auth.example:443/"]
    assert f001[0].properties["role"] == "authorisation server+jwks host"


@responses.activate
def test_same_ip_different_sni_probed_separately(resolve_to):
    resolve_to({"auth.example": AS_IP, "keys.example": AS_IP})
    serve_chain()
    backend = hosts()
    scan(backend)
    assert backend.calls == [
        (TARGET_IP, 443, "mcp.example", "mcp.example"),
        (AS_IP, 443, "auth.example", "auth.example"),
        (AS_IP, 443, "keys.example", "keys.example"),
    ]


@responses.activate
def test_auth_server_host_probed_with_role(three_hosts):
    serve_chain()
    backend = hosts({(AS_IP, 443): probe_result(**TLS12)})
    result = scan(backend)
    f001 = by_rule(result, "SEN-PQ-001")
    assert [(f.location, f.properties["role"]) for f in f001] == [
        ("https://auth.example:443/", "authorisation server")
    ]
    assert f001[0].severity is Severity.HIGH


@responses.activate
def test_jwks_host_probed_with_jwks_role(three_hosts):
    serve_chain()
    backend = hosts({(JWKS_IP, 443): probe_result(**TLS12)})
    result = scan(backend)
    f001 = by_rule(result, "SEN-PQ-001")
    assert [(f.location, f.properties["role"]) for f in f001] == [
        ("https://keys.example:443/", "jwks host")
    ]


@responses.activate
def test_target_findings_have_no_role(three_hosts):
    serve_chain()
    backend = hosts({(TARGET_IP, 443): probe_result(**TLS12)})
    result = scan(backend)
    f001 = by_rule(result, "SEN-PQ-001")
    assert [f.location for f in f001] == [ENDPOINT]
    assert "role" not in f001[0].properties


@responses.activate
def test_verify_name_is_the_original_url_host(resolve_to):
    resolve_to({"auth.example": AS_IP, "keys.example": JWKS_IP})
    serve_chain()
    backend = hosts()
    scan(backend)
    assert {(c[2], c[3]) for c in backend.calls} == {
        ("mcp.example", "mcp.example"),
        ("auth.example", "auth.example"),
        ("keys.example", "keys.example"),
    }


@responses.activate
def test_ip_literal_target_has_empty_sni_and_ip_verify_name():
    endpoint = "https://93.184.216.50/mcp"
    responses.add(responses.GET, endpoint, status=404)
    responses.add(responses.POST, endpoint, status=404)
    backend = FakeBackend({("93.184.216.50", 443): probe_result()})
    scan(backend, endpoint)
    assert backend.calls == [("93.184.216.50", 443, "", "93.184.216.50")]


@responses.activate
def test_private_jwks_host_not_probed(resolve_to):
    resolve_to({"auth.example": AS_IP, "keys.internal": "10.0.0.5"})
    serve_chain(jwks_url="https://keys.internal/jwks")
    backend = hosts()
    result = scan(backend)
    assert all(c[0] != "10.0.0.5" for c in backend.calls)
    assert "https://keys.internal/jwks" not in [c.request.url for c in responses.calls]
    f005 = by_rule(result, "SEN-PQ-005")
    assert f005 and "the JWKS document" in f005[0].detail
    assert all(f.severity is Severity.INFO for f in f005)


@responses.activate
def test_metadata_address_auth_server_not_probed(resolve_to):
    serve_chain(as_url="https://169.254.169.254")
    backend = hosts()
    result = scan(backend)
    assert [c[0] for c in backend.calls] == [TARGET_IP]
    assert not [c for c in responses.calls if "169.254.169.254" in c.request.url]
    f005 = by_rule(result, "SEN-PQ-005")
    assert f005 and "authorisation server metadata" in f005[0].detail


# --- degradation ---------------------------------------------------------------


@responses.activate
def test_probe_failed_still_runs_auth_chain(three_hosts):
    serve_chain()
    backend = hosts({(TARGET_IP, 443): ProbeFailed("timeout")})
    result = scan(backend)
    err = by_rule(result, "SEN-PQ-ERR")
    assert [f.location for f in err] == [ENDPOINT]
    assert "timeout" in err[0].detail
    f006 = by_rule(result, "SEN-PQ-006")
    assert [f.severity for f in f006] == [Severity.MEDIUM]
    assert result.metadata["incomplete"]
    assert any(ENDPOINT in line and "timeout" in line for line in result.metadata["incomplete"])


@responses.activate
def test_unreachable_endpoint_all_info():
    responses.add(responses.GET, ENDPOINT, body=requests.ConnectionError("boom"))
    unreachable = probe_result(reachable=False, error="dial tcp: connection refused")
    result = scan(FakeBackend({(TARGET_IP, 443): unreachable}))
    assert result.findings
    assert {f.severity for f in result.findings} == {Severity.INFO}
    assert {f.rule_id for f in result.findings} == {"SEN-PQ-ERR", "SEN-PQ-005"}
    assert len(result.metadata["incomplete"]) == 1
    assert result.metadata["notifications"] == []


def test_refused_target_address_all_info_and_never_probed():
    endpoint = "https://169.254.169.254/mcp"
    backend = FakeBackend({})
    result = scan(backend, endpoint)
    assert backend.calls == []
    assert {f.rule_id for f in result.findings} == {"SEN-PQ-ERR", "SEN-PQ-005"}
    assert {f.severity for f in result.findings} == {Severity.INFO}
    assert result.metadata["incomplete"]


@responses.activate
def test_http_target_emits_001_002_and_runs_discovery(three_hosts):
    endpoint = "http://mcp.example/mcp"
    serve_chain(endpoint=endpoint)
    backend = hosts()
    result = scan(backend, endpoint)
    f001, f002 = by_rule(result, "SEN-PQ-001"), by_rule(result, "SEN-PQ-002")
    assert [f.severity for f in f001 + f002] == [Severity.HIGH, Severity.HIGH]
    assert "endpoint does not use TLS" in f001[0].detail
    # The http target itself is never probed; the https resource metadata host is.
    assert sorted(c[2] for c in backend.calls) == ["auth.example", "keys.example", "mcp.example"]
    assert all(c[1] == 443 for c in backend.calls)
    assert by_rule(result, "SEN-PQ-006")
    assert result.metadata["scope"]["checked"][0] == "Whether the target uses TLS (it does not)"


# --- chain verification ----------------------------------------------------------


@responses.activate
def test_unverified_chain_adds_notification_not_incomplete(three_hosts):
    serve_chain()
    chain = make_chain("p256")
    unverified = probe_result(
        chain_der=chain,
        chain_verified=False,
        verify_error="x509: certificate signed by unknown authority",
    )
    backend = hosts({(AS_IP, 443): unverified})
    result = scan(backend)
    assert result.metadata["notifications"] == [
        "chain for auth.example did not verify: "
        "x509: certificate signed by unknown authority"
    ]
    assert result.metadata["incomplete"] == []
    f004 = by_rule(result, "SEN-PQ-004")
    assert [f.properties["chain_verified"] for f in f004] == ["false"]
    assert not by_rule(result, "SEN-PQ-ERR")


@responses.activate
def test_verified_chain_adds_no_notification(three_hosts):
    serve_chain()
    result = scan(hosts({(AS_IP, 443): probe_result(chain_der=make_chain("p256"))}))
    assert result.metadata["notifications"] == []
    assert by_rule(result, "SEN-PQ-004")


# --- truncation ----------------------------------------------------------------------


@responses.activate
def test_truncation_recorded_in_metadata(three_hosts):
    names = [chr(97 + i // 26) + chr(97 + i % 26) for i in range(51)]
    fields = {f"{n}_signing_alg_values_supported": ["ES256"] for n in names}
    keys = {"keys": [_rsa(2048) for _ in range(201)]}
    serve_chain(jwks=keys, as_extra=fields)
    result = scan(hosts())
    truncated = result.metadata["truncated"]
    assert len(truncated) == 2
    assert any("51 advertised-algorithm fields" in t for t in truncated)
    assert any("201 JWKS keys" in t for t in truncated)


@responses.activate
def test_no_truncation_when_within_limits(three_hosts):
    serve_chain()
    assert scan(hosts()).metadata["truncated"] == []


@responses.activate
def test_more_than_five_servers_recorded_in_truncated(three_hosts):
    issuers = [f"https://s{i}.example" for i in range(7)]
    challenge = {"WWW-Authenticate": f'Bearer resource_metadata="{PRM_URL}"'}
    responses.add(responses.GET, ENDPOINT, status=401, headers=challenge)
    responses.add(responses.GET, PRM_URL, json={"authorization_servers": issuers})
    for issuer in issuers:
        responses.add(
            responses.GET,
            issuer + "/.well-known/oauth-authorization-server",
            json={"issuer": issuer, "jwks_uri": issuer + "/jwks"},
        )
        responses.add(responses.GET, issuer + "/jwks", json={"keys": []})
    backend = FakeBackend({(TARGET_IP, 443): probe_result()})
    result = scan(backend)
    assert len(result.metadata["truncated"]) == 1
    assert "authorization_servers" in result.metadata["truncated"][0]


# --- metadata, scope and output ---------------------------------------------------------


CHECKED_COMMON_TAIL = [
    "MCP authorisation discovery (RFC 9728, RFC 8414, OpenID Connect Discovery), "
    "without credentials",
    "Advertised JOSE signing algorithms and JWKS keys",
]
NOT_CHECKED = [
    "Source code",
    "Any request that needs credentials",
    "Downgrade, fuzzing or any other active testing",
    "Whether issued tokens actually use the advertised algorithms",
    "Certificate expiry, revocation or hostname policy beyond chain verification",
    "Authorisation servers beyond the first five, and hosts refused because they resolve "
    "to link-local, reserved or metadata addresses, or to private addresses when the "
    "target itself is public",
    "JWKS keys marked for encryption (use: enc)",
    "Hosts other than the target, its authorisation servers and their JWKS hosts",
    "More than 200 JWKS keys or 50 advertised-algorithm fields per document",
    "HDP key documents (/.well-known/hdp-keys.json)",
    "Whether a hostname resolves to the same address for discovery requests as it did "
    "when it was checked",
]
DOES_NOT_PROVE = [
    "Results show what this machine observed at scan time; other clients, network "
    "locations or server instances may differ, and a TLS-intercepting proxy would be "
    "observed instead of the server.",
    "Quantum-risk ratings follow NIST IR 8547 and NSA CNSA 2.0 guidance on migration "
    "timelines; they do not claim any algorithm is broken today. Deprecated ratings "
    "(for example SHA-1, RSA below 2048, alg none) are weaknesses independent of "
    "quantum computing.",
]
HTTPS_CHECKED = [
    "Highest TLS version each probed host accepts",
    "Whether each host completes a TLS 1.3 handshake when Sentinel offers only the "
    "hybrid post-quantum groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024",
    "Which group each host negotiates when Sentinel offers hybrid and classical groups "
    "together",
    "Key and signature algorithms of the certificate chain each host sends, and whether "
    "that chain verifies against the trust store used",
] + CHECKED_COMMON_TAIL
HTTP_CHECKED = [
    "Whether the target uses TLS (it does not)",
    "TLS version, hybrid key exchange and certificate chain of each authorisation server "
    "and JWKS host reached over HTTPS",
] + CHECKED_COMMON_TAIL


@responses.activate
def test_metadata_scope_backend(three_hosts):
    serve_chain()
    result = scan(hosts())
    md = result.metadata
    assert result.module == "pq" and result.target == ENDPOINT
    assert md["backend"] == {"name": "fake-backend", "version": "0"}
    assert md["sentinel_version"] == sentinel.__version__
    assert md["catalogue_version"] == "2026.12.0"
    assert md["scope"] == {
        "checked": HTTPS_CHECKED,
        "not_checked": NOT_CHECKED,
        "does_not_prove": DOES_NOT_PROVE,
    }
    assert set(md) == {
        "backend",
        "sentinel_version",
        "catalogue_version",
        "incomplete",
        "notifications",
        "truncated",
        "scope",
    }


@responses.activate
def test_http_target_uses_http_scope(three_hosts):
    endpoint = "http://mcp.example/mcp"
    responses.add(responses.GET, endpoint, status=404)
    responses.add(responses.POST, endpoint, status=404)
    result = scan(hosts(), endpoint)
    assert result.metadata["scope"] == {
        "checked": HTTP_CHECKED,
        "not_checked": NOT_CHECKED,
        "does_not_prove": DOES_NOT_PROVE,
    }


@responses.activate
def test_endpoint_findings_have_location_kind_endpoint(three_hosts):
    serve_chain()
    result = scan(hosts({(AS_IP, 443): probe_result(**TLS12)}))
    assert len(result.findings) >= 3
    assert {f.properties["location_kind"] for f in result.findings} == {"endpoint"}


@responses.activate
def test_findings_and_assets_sorted_and_assets_unique(three_hosts):
    serve_chain()
    chain = make_chain("p256")
    result = scan(
        hosts(
            {
                (TARGET_IP, 443): probe_result(chain_der=chain),
                (AS_IP, 443): probe_result(chain_der=chain),
            }
        )
    )
    keys = [(f.rule_id, f.location, f.detail) for f in result.findings]
    assert keys == sorted(keys)
    assert [a.sort_key() for a in result.assets] == sorted(a.sort_key() for a in result.assets)
    refs = [a.bom_ref() for a in result.assets]
    assert len(refs) == len(set(refs))


@responses.activate
def test_deterministic_json(three_hosts):
    serve_chain()
    chain = make_chain("p256")

    def once() -> str:
        backend = hosts({(AS_IP, 443): probe_result(**TLS12, chain_der=chain)})
        return render_json_string([scan(backend)], scan_time=SCAN_TIME)

    first, second = once(), once()
    assert first == second
    doc = json.loads(first)
    assert doc["results"][0]["findings"]


@responses.activate
def test_target_with_userinfo_redacted_in_target():
    endpoint = "https://user:SECRET@mcp.example/mcp?key=SECRET2"
    backend = FakeBackend({(TARGET_IP, 443): probe_result(**TLS12)})
    result = scan(backend, endpoint)
    assert result.target == "https://mcp.example/mcp"
    rendered = render_json_string([result], scan_time=SCAN_TIME)
    assert "SECRET" not in rendered
    assert not responses.calls
    assert backend.calls == [(TARGET_IP, 443, "mcp.example", "mcp.example")]


# --- backend ---------------------------------------------------------------------------


def test_require_backend_missing_helper_raises(monkeypatch):
    monkeypatch.delenv("SENTINEL_TLSPROBE", raising=False)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(BackendUnavailable):
        PqScanner().require_backend()


def test_require_backend_returns_injected_backend():
    backend = FakeBackend({})
    assert PqScanner(backend=backend).require_backend() is backend
