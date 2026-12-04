"""Acceptance matrix for the pq module.

Every case invokes ``sentinel scan`` through the entry point against the real
fixture server and the real Go helper. Entries (a) to (i) follow the
acceptance list for the module.
"""
from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.integration.pq.conftest import (
    SKIP_REASON,
    binaries_available,
    free_port,
    validate_cbom,
    validate_sarif,
)

pytestmark = [
    pytest.mark.pq_integration,
    pytest.mark.skipif(not binaries_available(), reason=SKIP_REASON),
]

PINNED_ADDR = "127.0.0.1:18443"


def _severities(run, rule_id):
    return sorted({f["severity"] for f in run.by_rule(rule_id)})


def _sarif_levels(run):
    return {r["level"] for r in run.sarif["runs"][0]["results"]}


def _assert_ran_cleanly(run):
    assert run.returncode in (0, 1), "the scan exited with a usage or configuration error"
    assert "Traceback" not in run.stderr


def test_a_default_server_has_hybrid_key_exchange(pq_server, run_scan):
    server = pq_server(tls="default")
    run = run_scan("a", "--target", server.url)
    _assert_ran_cleanly(run)
    assert run.by_rule("SEN-PQ-002") == []
    assert run.by_rule("SEN-PQ-001") == []


def test_b_x25519_only_fails_hybrid_check(pq_server, run_scan):
    server = pq_server(tls="x25519")
    run = run_scan("b", "--target", server.url)
    _assert_ran_cleanly(run)
    assert _severities(run, "SEN-PQ-002") == ["HIGH"]
    assert run.returncode == 1


def test_c_tls12_only_fails_tls13_check(pq_server, run_scan):
    server = pq_server(tls="tls12")
    run = run_scan("c", "--target", server.url)
    _assert_ran_cleanly(run)
    assert _severities(run, "SEN-PQ-001") == ["HIGH"]


def test_c2_tls10_only_is_described_as_deprecated(pq_server, run_scan):
    server = pq_server(tls="tls10")
    run = run_scan("c2", "--target", server.url)
    _assert_ran_cleanly(run)
    findings = run.by_rule("SEN-PQ-001")
    assert findings, "no SEN-PQ-001 finding for a TLS 1.0 server"
    assert any("deprecated" in f["detail"].lower() for f in findings)


def test_d_rsa2048_jwks_is_medium(pq_server, run_scan):
    server = pq_server(auth="rsa2048")
    run = run_scan("d", "--target", server.url)
    _assert_ran_cleanly(run)
    assert _severities(run, "SEN-PQ-006") == ["MEDIUM"]


def test_e_p384_jwks_is_low_and_sarif_stays_at_warning(pq_server, run_scan):
    server = pq_server(auth="p384", addr=PINNED_ADDR)
    run = run_scan("e", "--target", server.url)
    _assert_ran_cleanly(run)
    assert _severities(run, "SEN-PQ-006") == ["LOW"]
    assert _sarif_levels(run) <= {"warning", "note", "none"}
    assert "warning" in _sarif_levels(run)
    assert "error" not in _sarif_levels(run)


def test_f_mldsa65_jwks_passes(pq_server, run_scan):
    server = pq_server(auth="mldsa65")
    run = run_scan("f", "--target", server.url)
    _assert_ran_cleanly(run)
    assert run.by_rule("SEN-PQ-006") == []
    assert run.by_rule("SEN-PQ-007") == []


def test_f2_separate_jwks_host_is_probed_and_labelled(pq_server, run_scan):
    server = pq_server(auth="rsa2048", jwks_separate=True)
    assert server.jwks_port is not None
    run = run_scan("f2", "--target", server.url)
    _assert_ran_cleanly(run)
    labelled = [f["properties"].get("role", "") for f in run.findings]
    labelled += [json.dumps(a) for a in run.document["results"][0]["assets"]]
    assert any("jwks host" in text for text in labelled)
    jwks_location = f"127.0.0.1:{server.jwks_port}"
    assert any(jwks_location in f["location"] for f in run.findings), (
        "no finding is located on the separate JWKS listener"
    )


def _pem_config(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    scalar = key.private_numbers().private_value
    forms = {f"pem-line-{i}": line for i, line in enumerate(pem.splitlines()[1:-1]) if line}
    forms["der-b64"] = base64.b64encode(der).decode()
    forms["der-hex"] = der.hex()
    forms["scalar-dec"] = str(scalar)
    forms["scalar-hex"] = format(scalar, "x")
    forms["scalar-hex-padded"] = format(scalar, "064x")
    path = tmp_path / "mcp.json"
    path.write_text(
        json.dumps({"mcpServers": {"demo": {"command": "demo", "env": {"TLS_KEY": pem}}}})
    )
    return path, forms


def test_g_embedded_private_key_is_critical_and_never_printed(tmp_path, run_scan):
    path, forms = _pem_config(tmp_path)
    runs = {
        fmt: run_scan("g", "--config", str(path), fmt=fmt, modules="pq,config")
        for fmt in ("json", "html", "terminal")
    }
    assert _severities(runs["json"], "SEN-PQ-008") == ["CRITICAL"]
    for fmt, run in runs.items():
        assert "Traceback" not in run.stderr
        channels = {
            f"{fmt} stdout": run.stdout,
            f"{fmt} stderr": run.stderr,
            f"{fmt} sarif": run.sarif_text,
            f"{fmt} cbom": run.cbom_text,
        }
        leaks = [
            f"{label}: {form}"
            for label, text in channels.items()
            for form, secret in forms.items()
            if secret in text
        ]
        assert leaks == [], "secret material reached an output channel"


def test_h1_closed_port_degrades_to_info(run_scan):
    run = run_scan("h1", "--target", f"https://127.0.0.1:{free_port()}/mcp")
    assert run.returncode == 0
    assert "Traceback" not in run.stderr
    assert run.findings, "a closed port produced no findings"
    assert {f["severity"] for f in run.findings} == {"INFO"}
    assert {f["rule_id"] for f in run.findings} <= {"SEN-PQ-ERR", "SEN-PQ-005"}
    assert run.by_rule("SEN-PQ-ERR")
    assert run.by_rule("SEN-PQ-005")


def test_h2_non_oauth_endpoint_degrades_without_crash(pq_server, run_scan):
    server = pq_server(auth="off")
    run = run_scan("h2", "--target", server.url)
    assert run.returncode == 0
    assert "Traceback" not in run.stderr
    assert _severities(run, "SEN-PQ-005") == ["INFO"]
    assert run.by_rule("SEN-PQ-006") == []
    assert run.by_rule("SEN-PQ-007") == []
    for finding in run.findings:
        if finding["rule_id"] == "SEN-PQ-004":
            assert finding["severity"] == "MEDIUM"
        else:
            assert finding["severity"] == "INFO"


@pytest.mark.parametrize(
    "tls,auth,jwks_separate",
    [
        ("default", "off", False),
        ("x25519", "rsa2048", False),
        ("tls12", "p384", False),
        ("tls10", "off", False),
        ("default", "mldsa65", False),
        ("default", "rsa2048", True),
    ],
)
def test_i_outputs_validate_against_their_schemas(
    pq_server, run_scan, tls, auth, jwks_separate
):
    server = pq_server(tls=tls, auth=auth, jwks_separate=jwks_separate)
    run = run_scan(f"i-{tls}-{auth}-{int(jwks_separate)}", "--target", server.url)
    _assert_ran_cleanly(run)
    assert run.sarif is not None and run.cbom is not None
    assert validate_sarif(run.sarif) == []
    assert validate_cbom(run.cbom) == []
    assert run.cbom["components"], "the CBOM has no components for a live endpoint"
