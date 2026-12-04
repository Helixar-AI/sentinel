"""Tests for MCP authorisation chain discovery."""
import json

import requests
import responses

import sentinel
from sentinel.core import Severity
from sentinel.pq.authchain import STAGE_LABELS, chain_findings, discover
from sentinel.pq.classify import SeverityPolicy
from sentinel.pq.convert import convert
from sentinel.pq.safe_http import AddressPolicy, SafeFetcher
from sentinel.rules import RuleRegistry

ENDPOINT = "https://mcp.example/mcp"
PRM_PATH = "https://mcp.example/.well-known/oauth-protected-resource/mcp"
PRM_ROOT = "https://mcp.example/.well-known/oauth-protected-resource"
AS_URL = "https://auth.example"
AS_META = "https://auth.example/.well-known/oauth-authorization-server"
OIDC_META = "https://auth.example/.well-known/openid-configuration"
JWKS_URL = "https://keys.example/jwks"
PUBLIC_IP = "93.184.216.34"
_RULES = RuleRegistry()


def fetcher() -> SafeFetcher:
    return SafeFetcher(timeout=5.0, policy=AddressPolicy())


def _challenge(url: str = PRM_PATH) -> dict:
    return {"WWW-Authenticate": f'Bearer realm="mcp", resource_metadata="{url}"'}


def _serve_chain(issuer: str = AS_URL, jwks_uri: str = JWKS_URL, prm_url: str = PRM_PATH):
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge(prm_url))
    responses.add(
        responses.GET, prm_url, json={"resource": ENDPOINT, "authorization_servers": [issuer]}
    )
    responses.add(responses.GET, AS_META, json={"issuer": issuer, "jwks_uri": jwks_uri})
    responses.add(responses.GET, jwks_uri, json={"keys": []})


def _findings(chain):
    pqf = chain_findings(chain, ENDPOINT)
    out = (convert(pf, _RULES, SeverityPolicy.default()) for pf in pqf)
    return [f for f in out if f is not None]


def _requested():
    return [c.request.url for c in responses.calls]


def test_stage_labels():
    assert STAGE_LABELS == {
        "unauthenticated-request": "the unauthenticated request",
        "www-authenticate": "the WWW-Authenticate header",
        "protected-resource-metadata": "protected resource metadata (RFC 9728)",
        "authorization-server-metadata": (
            "authorisation server metadata (RFC 8414 / OpenID Connect Discovery)"
        ),
        "jwks": "the JWKS document",
    }


@responses.activate
def test_full_chain_via_header(resolve_to):
    resolve_to({"keys.example": "93.184.216.35"})
    _serve_chain()
    chain = discover(ENDPOINT, fetcher())
    assert chain.resource_metadata_url == PRM_PATH
    assert chain.resource_metadata["authorization_servers"] == [AS_URL]
    assert [s.issuer for s in chain.auth_servers] == [AS_URL]
    server = chain.auth_servers[0]
    assert server.metadata_url == AS_META
    assert server.jwks_uri == JWKS_URL
    assert server.jwks == {"keys": []}
    assert server.error == ""
    assert chain.stopped_at is None and chain.stop_reason == ""
    assert chain.truncated == []
    assert chain.tls_hosts == [
        ("auth.example", PUBLIC_IP, 443, "authorisation server"),
        ("keys.example", "93.184.216.35", 443, "jwks host"),
        ("mcp.example", PUBLIC_IP, 443, "resource metadata host"),
    ]
    assert _findings(chain) == []


@responses.activate
def test_well_known_fallback():
    responses.add(responses.GET, ENDPOINT, status=401, headers={"WWW-Authenticate": "Bearer"})
    responses.add(responses.GET, PRM_PATH, status=404)
    responses.add(responses.GET, PRM_ROOT, json={"authorization_servers": [AS_URL]})
    responses.add(responses.GET, AS_META, json={"issuer": AS_URL, "jwks_uri": JWKS_URL})
    responses.add(responses.GET, JWKS_URL, json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    assert chain.resource_metadata_url == PRM_ROOT
    assert chain.stopped_at is None
    assert _requested()[1:3] == [PRM_PATH, PRM_ROOT]


@responses.activate
def test_quoted_header_with_several_challenges():
    header = 'Basic realm="x", Bearer error="invalid_token", resource_metadata="%s"' % PRM_PATH
    responses.add(responses.GET, ENDPOINT, status=401, headers={"WWW-Authenticate": header})
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [AS_URL]})
    responses.add(responses.GET, AS_META, json={"issuer": AS_URL, "jwks_uri": JWKS_URL})
    responses.add(responses.GET, JWKS_URL, json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    assert chain.resource_metadata_url == PRM_PATH and chain.stopped_at is None


@responses.activate
def test_resource_metadata_in_other_scheme_is_ignored():
    header = 'Basic resource_metadata="https://evil.example/x"'
    responses.add(responses.GET, ENDPOINT, status=401, headers={"WWW-Authenticate": header})
    responses.add(responses.GET, PRM_PATH, status=404)
    responses.add(responses.GET, PRM_ROOT, status=404)
    chain = discover(ENDPOINT, fetcher())
    assert "https://evil.example/x" not in _requested()
    assert chain.stopped_at == "protected-resource-metadata"


@responses.activate
def test_post_initialize_after_405():
    responses.add(responses.GET, ENDPOINT, status=405)
    responses.add(responses.POST, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [AS_URL]})
    responses.add(responses.GET, AS_META, json={"issuer": AS_URL, "jwks_uri": JWKS_URL})
    responses.add(responses.GET, JWKS_URL, json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    assert chain.resource_metadata_url == PRM_PATH and chain.stopped_at is None
    post = [c.request for c in responses.calls if c.request.method == "POST"]
    assert len(post) == 1
    body = json.loads(post[0].body)
    assert body["method"] == "initialize"
    assert body["params"]["protocolVersion"] == "2025-11-25"
    assert body["params"]["clientInfo"] == {"name": "sentinel-pq", "version": sentinel.__version__}
    assert post[0].headers["Accept"] == "application/json, text/event-stream"


@responses.activate
def test_non_oauth_stops_at_prm():
    responses.add(responses.GET, ENDPOINT, status=200)
    responses.add(responses.POST, ENDPOINT, status=200)
    responses.add(responses.GET, PRM_PATH, status=404)
    responses.add(responses.GET, PRM_ROOT, status=404)
    chain = discover(ENDPOINT, fetcher())
    assert chain.stopped_at == "protected-resource-metadata"
    findings = _findings(chain)
    assert [f.rule_id for f in findings] == ["SEN-PQ-005"]
    assert {f.severity for f in findings} == {Severity.INFO}
    assert STAGE_LABELS["protected-resource-metadata"] in findings[0].detail
    assert findings[0].detail.startswith("Authorisation chain stopped at ")


@responses.activate
def test_authorization_servers_string_stops_cleanly():
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": AS_URL})
    chain = discover(ENDPOINT, fetcher())
    assert chain.stopped_at == "protected-resource-metadata"
    assert chain.auth_servers == []
    assert [f.severity for f in _findings(chain)] == [Severity.INFO]


@responses.activate
def test_html_login_page_stops_cleanly():
    responses.add(
        responses.GET, ENDPOINT, status=401, headers=_challenge()
    )
    responses.add(
        responses.GET, PRM_PATH, body="<html>SECRETPAGE login</html>", content_type="text/html"
    )
    chain = discover(ENDPOINT, fetcher())
    assert chain.stopped_at == "protected-resource-metadata"
    assert "SECRETPAGE" not in chain.stop_reason
    assert all("SECRETPAGE" not in f.detail for f in _findings(chain))


@responses.activate
def test_openid_fallback():
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [AS_URL]})
    responses.add(responses.GET, AS_META, status=404)
    responses.add(responses.GET, OIDC_META, json={"issuer": AS_URL, "jwks_uri": JWKS_URL})
    responses.add(responses.GET, JWKS_URL, json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    assert chain.auth_servers[0].metadata_url == OIDC_META
    assert chain.stopped_at is None


@responses.activate
def test_issuer_with_path_tries_all_three_forms():
    issuer = "https://auth.example/tenant1"
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [issuer]})
    responses.add(responses.GET, AS_META + "/tenant1", status=404)
    responses.add(responses.GET, OIDC_META + "/tenant1", status=404)
    responses.add(
        responses.GET,
        issuer + "/.well-known/openid-configuration",
        json={"issuer": issuer, "jwks_uri": JWKS_URL},
    )
    responses.add(responses.GET, JWKS_URL, json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    assert chain.auth_servers[0].metadata_url == issuer + "/.well-known/openid-configuration"
    assert chain.stopped_at is None


@responses.activate
def test_issuer_mismatch_noted_and_metadata_kept():
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [AS_URL]})
    responses.add(
        responses.GET,
        AS_META,
        json={"issuer": "https://other.example", "jwks_uri": JWKS_URL},
    )
    responses.add(responses.GET, JWKS_URL, json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    server = chain.auth_servers[0]
    assert "issuer" in server.error
    assert server.metadata is not None and server.jwks == {"keys": []}
    assert chain.stopped_at is None


@responses.activate
def test_unreachable_stops_at_unauthenticated_request():
    responses.add(responses.GET, ENDPOINT, body=requests.ConnectionError("boom SECRET"))
    chain = discover(ENDPOINT, fetcher())
    assert chain.stopped_at == "unauthenticated-request"
    assert chain.auth_servers == [] and chain.tls_hosts == []
    findings = _findings(chain)
    assert [f.severity for f in findings] == [Severity.INFO]
    assert "SECRET" not in findings[0].detail
    assert STAGE_LABELS["unauthenticated-request"] in findings[0].detail


@responses.activate
def test_jwks_uri_private_host_refused_and_not_in_tls_hosts(resolve_to):
    resolve_to({"keys.internal": "10.0.0.5"})
    _serve_chain(jwks_uri="https://keys.internal/jwks")
    chain = discover(ENDPOINT, fetcher())
    assert chain.stopped_at == "jwks"
    assert chain.auth_servers[0].jwks is None
    assert "keys.internal" not in [h[0] for h in chain.tls_hosts]
    assert "https://keys.internal/jwks" not in _requested()
    assert STAGE_LABELS["jwks"] in _findings(chain)[0].detail


@responses.activate
def test_more_than_five_servers_truncated():
    issuers = [f"https://s{i}.example" for i in range(7)]
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": issuers[::-1]})
    for issuer in issuers:
        responses.add(
            responses.GET,
            issuer + "/.well-known/oauth-authorization-server",
            json={"issuer": issuer, "jwks_uri": issuer + "/jwks"},
        )
        responses.add(responses.GET, issuer + "/jwks", json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    assert [s.issuer for s in chain.auth_servers] == issuers[:5]
    assert len(chain.truncated) == 1
    assert not any("s5.example" in u or "s6.example" in u for u in _requested())


@responses.activate
def test_failed_server_reported_when_another_succeeds():
    good, bad = "https://a.example", "https://b.example"
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [good, bad]})
    responses.add(
        responses.GET,
        good + "/.well-known/oauth-authorization-server",
        json={"issuer": good, "jwks_uri": good + "/jwks"},
    )
    responses.add(responses.GET, good + "/jwks", json={"keys": []})
    for path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
        responses.add(responses.GET, bad + path, status=404)
    chain = discover(ENDPOINT, fetcher())
    assert chain.stopped_at is None
    findings = _findings(chain)
    assert [f.rule_id for f in findings] == ["SEN-PQ-005"]
    assert "b.example" in findings[0].detail
    assert STAGE_LABELS["authorization-server-metadata"] in findings[0].detail


@responses.activate
def test_ansi_in_metadata_sanitised():
    good, bad = "https://a.example", "ftp://b.example/\x1b[31mred\x1b[0m\x07"
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [good, bad]})
    responses.add(
        responses.GET,
        good + "/.well-known/oauth-authorization-server",
        json={"issuer": good, "jwks_uri": good + "/jwks"},
    )
    responses.add(responses.GET, good + "/jwks", json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    texts = [f.detail for f in _findings(chain)]
    texts += [chain.stop_reason] + [s.error for s in chain.auth_servers]
    texts += [s.issuer for s in chain.auth_servers]
    texts += [s.jwks_uri or "" for s in chain.auth_servers]
    assert len(texts) > 4 and any("red" in t for t in texts)
    assert all("\x1b" not in t and "\x07" not in t and "[31m" not in t for t in texts)


@responses.activate
def test_issuer_trailing_slash_is_stripped_before_well_known():
    issuer = "https://auth.example/realms/myrealm/"
    base = "https://auth.example"
    inserted = [
        base + "/.well-known/oauth-authorization-server/realms/myrealm",
        base + "/.well-known/openid-configuration/realms/myrealm",
    ]
    suffix = base + "/realms/myrealm/.well-known/openid-configuration"
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [issuer]})
    for url in inserted:
        responses.add(responses.GET, url, status=404)
    responses.add(responses.GET, suffix, json={"issuer": issuer, "jwks_uri": JWKS_URL})
    responses.add(responses.GET, JWKS_URL, json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    assert _requested()[2:5] == inserted + [suffix]
    assert chain.auth_servers[0].metadata_url == suffix
    assert chain.auth_servers[0].error == ""
    assert chain.stopped_at is None


@responses.activate
def test_resource_path_trailing_slash_is_stripped():
    endpoint = "https://mcp.example/mcp/"
    responses.add(responses.GET, endpoint, status=200)
    responses.add(responses.POST, endpoint, status=200)
    responses.add(responses.GET, PRM_PATH, status=404)
    responses.add(responses.GET, PRM_ROOT, status=404)
    chain = discover(endpoint, fetcher())
    assert chain.stopped_at == "protected-resource-metadata"
    assert [u for u in _requested() if "well-known" in u] == [PRM_PATH, PRM_ROOT]


@responses.activate
def test_issuer_userinfo_and_query_not_printed():
    bad = "https://user:SECRET@auth.example/t?key=SECRET2"
    good = "https://good.example"
    responses.add(responses.GET, ENDPOINT, status=401, headers=_challenge())
    responses.add(responses.GET, PRM_PATH, json={"authorization_servers": [bad, good]})
    responses.add(
        responses.GET,
        good + "/.well-known/oauth-authorization-server",
        json={"issuer": good, "jwks_uri": good + "/jwks"},
    )
    responses.add(responses.GET, good + "/jwks", json={"keys": []})
    chain = discover(ENDPOINT, fetcher())
    findings = _findings(chain)
    assert len(findings) == 1 and "auth.example/t" in findings[0].detail
    dump = repr(findings) + repr(chain.auth_servers)
    assert "SECRET" not in dump
    assert chain.auth_servers[0].issuer == good and chain.auth_servers[0].error == ""
