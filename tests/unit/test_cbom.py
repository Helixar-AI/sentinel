"""Tests for the CycloneDX 1.6 CBOM renderer.

Keys, certificates and tokens are generated at run time. Assertions about
leaked material name the encoding that leaked and never print the value.
"""
import base64
import datetime
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from sentinel import __version__
from sentinel.core import ScanResult
from sentinel.pq.assets import (
    CryptoAsset,
    algorithm_asset,
    algorithm_ref,
    public_key_asset,
    spki_fingerprint,
)
from sentinel.pq.classify import (
    JOSE_PQ_SOURCES,
    Usage,
    classify_public_key,
    classify_tls_group,
    classify_tls_version,
)
from sentinel.pq.configscan import detect
from sentinel.pq.jose import evaluate_advertised, evaluate_jwks
from sentinel.report.cbom import render_cbom, render_cbom_string

SCHEMAS = Path(__file__).resolve().parent.parent / "fixtures" / "schemas"
SCAN_TIME = datetime.datetime(2026, 12, 4, 9, 30, tzinfo=datetime.timezone.utc)
ENDPOINT = "https://mcp.example/"
ENC = serialization.Encoding


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _validator() -> Draft7Validator:
    names = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
    docs = [json.loads((SCHEMAS / n).read_text()) for n in names]
    registry = Registry().with_resources(
        [(d["$id"], Resource.from_contents(d, default_specification=DRAFT7)) for d in docs]
    )
    return Draft7Validator(
        docs[0], registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER
    )


def _protocol_asset(chain_verified: str = "") -> CryptoAsset:
    details = (("version", "TLS1.3"), ("cipherSuite", "TLS_AES_128_GCM_SHA256"))
    if chain_verified:
        details += (("chainVerified", chain_verified),)
    return CryptoAsset(
        asset_type="protocol",
        name="TLS",
        classification=classify_tls_version("TLS1.3"),
        location=ENDPOINT,
        source="tls-handshake",
        fingerprint=None,
        details=details,
    )


def _cert_pem(key) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture")])
    now = datetime.datetime(2026, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(ENC.PEM).decode()


def _private_pem(key) -> str:
    return key.private_bytes(
        ENC.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _jwt(alg: str) -> str:
    header = _b64u(json.dumps({"alg": alg}).encode())
    return f"{header}.{_b64u(b'{}')}.{_b64u(os.urandom(32))}"


@pytest.fixture(scope="module")
def p256():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def endpoint_result(p256):
    group = classify_tls_group("x25519mlkem768")
    classical = classify_tls_group("x25519")
    jwks = {
        "keys": [
            {"kty": "RSA", "e": "AQAB", "n": _b64u(b"\xff" * 256)},
            {"kty": "AKP", "alg": "ML-DSA-65", "pub": _b64u(b"\x33" * 1952)},
        ]
    }
    jwks_assets, _ = evaluate_jwks(jwks, "https://mcp.example/jwks")
    adv_assets, _ = evaluate_advertised(
        {"id_token_signing_alg_values_supported": ["RS256", "ML-DSA-65", "none"]},
        "https://mcp.example/.well-known/oauth-authorization-server",
    )
    cert_assets, _ = detect(_cert_pem(p256), "$.tls", ENDPOINT)
    assets = (
        [_protocol_asset("false"), algorithm_asset(group), algorithm_asset(classical)]
        + cert_assets
        + jwks_assets
        + adv_assets
    )
    return ScanResult(
        module="pq",
        target=ENDPOINT,
        assets=assets,
        metadata={
            "backend": {"name": "sentinel-tlsprobe", "version": "1"},
            "sentinel_version": __version__,
            "incomplete": ["https://auth.example/: handshake timed out"],
            "scope": {
                "checked": ["Highest TLS version each probed host accepts"],
                "not_checked": ["Source code", "Any request that needs credentials"],
                "does_not_prove": ["Results show what this machine observed at scan time"],
            },
            "truncated": [],
        },
    )


@pytest.fixture(scope="module")
def config_result(p256):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assets = []
    for value, path in (
        (_private_pem(p256), "$.mcpServers.a.env.KEY"),
        (_private_pem(key), "$.mcpServers.b.env.KEY"),
        (_cert_pem(p256), "$.mcpServers.a.env.CERT"),
        (_jwt("RS256"), "$.mcpServers.a.env.TOKEN"),
    ):
        found, _ = detect(value, path, "mcp.json")
        assets += found
    return ScanResult(
        module="pq",
        target="mcp.json",
        assets=assets,
        metadata={
            "backend": {"name": "pyca/cryptography", "version": "46.0.0"},
            "scope": {
                "checked": ["Known agent and MCP config locations"],
                "not_checked": ["Source code"],
                "does_not_prove": ["Results show what this machine observed at scan time"],
            },
        },
    )


@pytest.fixture(scope="module")
def results(endpoint_result, config_result):
    return [endpoint_result, config_result]


@pytest.fixture(scope="module")
def doc(results):
    return render_cbom(results, SCAN_TIME)


def _components(document):
    return {c["bom-ref"]: c for c in document["components"]}


def _props(component):
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def _by_name(document, name, asset_type=None):
    out = [
        c
        for c in document["components"]
        if c["name"] == name
        and (asset_type is None or c["cryptoProperties"]["assetType"] == asset_type)
    ]
    assert out, f"no component named {name}"
    return out


def test_cbom_validates_cyclonedx_1_6(doc):
    types = {c["cryptoProperties"]["assetType"] for c in doc["components"]}
    assert types == {"algorithm", "certificate", "protocol", "related-crypto-material"}
    errors = sorted(_validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, [f"{list(e.path)}: {e.message[:120]}" for e in errors]


def test_bom_refs_unique_and_refs_resolve(doc):
    refs = [c["bom-ref"] for c in doc["components"]]
    assert len(refs) == len(set(refs))
    assert refs == sorted(refs)
    known = set(refs)
    checked = 0
    for c in doc["components"]:
        cp = c["cryptoProperties"]
        for section, key in (
            ("certificateProperties", "signatureAlgorithmRef"),
            ("certificateProperties", "subjectPublicKeyRef"),
            ("relatedCryptoMaterialProperties", "algorithmRef"),
        ):
            if key in cp.get(section, {}):
                assert cp[section][key] in known
                checked += 1
    assert checked >= 6


def test_certificate_refs_always_emitted(doc):
    certs = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert certs
    for c in certs:
        props = c["cryptoProperties"]["certificateProperties"]
        assert props["certificateFormat"] == "X.509"
        assert props["signatureAlgorithmRef"]
        assert props["subjectPublicKeyRef"]
        assert not {"subjectName", "issuerName", "notValidBefore", "notValidAfter"} & set(props)


def test_cbom_deterministic(results):
    a = render_cbom_string(results, SCAN_TIME)
    b = render_cbom_string(list(reversed(results)), SCAN_TIME)
    assert a == b
    assert a == json.dumps(json.loads(a), indent=2, sort_keys=True)


def test_serial_changes_with_scan_time(results):
    later = SCAN_TIME + datetime.timedelta(seconds=1)
    first = render_cbom(results, SCAN_TIME)
    assert first["serialNumber"].startswith("urn:uuid:")
    assert first["serialNumber"] == render_cbom(results, SCAN_TIME)["serialNumber"]
    assert first["serialNumber"] != render_cbom(results, later)["serialNumber"]
    assert first["metadata"]["timestamp"] == SCAN_TIME.isoformat()


def test_top_level_and_tools(doc):
    assert (doc["bomFormat"], doc["specVersion"], doc["version"]) == ("CycloneDX", "1.6", 1)
    tools = doc["metadata"]["tools"]["components"]
    assert [(t["type"], t["name"], t["version"]) for t in tools] == [
        ("application", "pyca/cryptography", "46.0.0"),
        ("application", "sentinel", __version__),
        ("application", "sentinel-tlsprobe", "1"),
    ]


def test_scope_and_incomplete_properties(doc):
    props = _props(doc["metadata"])
    assert props["helixar:scope:mcp.json:not_checked"] == "Source code"
    assert props["helixar:scope:https://mcp.example/:not_checked"] == (
        "Source code\nAny request that needs credentials"
    )
    assert props["helixar:scope:https://mcp.example/:checked"].startswith("Highest TLS")
    assert "does_not_prove" in "".join(props)
    assert props["helixar:incomplete"] == "https://auth.example/: handshake timed out"


def test_hybrid_classical_component(doc):
    (hybrid,) = _by_name(doc, "X25519MLKEM768", "algorithm")
    algo = hybrid["cryptoProperties"]["algorithmProperties"]
    assert algo["primitive"] == "kem"
    assert algo["parameterSetIdentifier"] == "ML-KEM-768"
    assert algo["nistQuantumSecurityLevel"] == 3
    assert algo["cryptoFunctions"] == ["encapsulate", "decapsulate"]
    props = _props(hybrid)
    assert props["helixar:pq:classicalComponent"] == "X25519"
    assert props["helixar:pq:class"] == "hybrid"
    (classical,) = _by_name(doc, "X25519", "algorithm")
    algo = classical["cryptoProperties"]["algorithmProperties"]
    assert algo["primitive"] == "key-agree"
    assert algo["cryptoFunctions"] == ["keygen"]
    assert algo["nistQuantumSecurityLevel"] == 0
    assert algo["curve"] == "X25519"


def test_signature_algorithm_properties(doc):
    crypto = _by_name(doc, "ML-DSA-65", "algorithm")[0]["cryptoProperties"]
    algo = crypto["algorithmProperties"]
    assert algo["primitive"] == "signature"
    assert algo["cryptoFunctions"] == ["sign", "verify"]
    assert algo["nistQuantumSecurityLevel"] == 3
    assert crypto["oid"] == "2.16.840.1.101.3.4.3.18"
    assert "oid" not in _by_name(doc, "P-256", "algorithm")[0]["cryptoProperties"]


def test_ir8547_by_strength():
    def render(c):
        r = ScanResult(module="pq", target="t", assets=[algorithm_asset(c)])
        (comp,) = render_cbom([r], SCAN_TIME)["components"]
        return _props(comp)

    rsa2048 = render(classify_public_key("RSA", 2048, Usage.SIGNATURE))
    assert rsa2048["helixar:pq:nistIr8547:deprecatedAfter"] == "2030"
    assert rsa2048["helixar:pq:nistIr8547:disallowedAfter"] == "2035"
    p256 = render(classify_public_key("EC", "P-256", Usage.SIGNATURE))
    assert "helixar:pq:nistIr8547:deprecatedAfter" not in p256
    assert p256["helixar:pq:nistIr8547:disallowedAfter"] == "2035"
    mldsa = render(classify_public_key("ML-DSA", "ML-DSA-65", Usage.SIGNATURE))
    assert not [k for k in mldsa if "Ir8547" in k]


def test_protocol_component(doc):
    (tls,) = _by_name(doc, "TLS", "protocol")
    assert tls["cryptoProperties"]["protocolProperties"] == {
        "type": "tls",
        "version": "1.3",
        "cipherSuites": [{"name": "TLS_AES_128_GCM_SHA256"}],
    }
    props = _props(tls)
    assert props["helixar:pq:chainVerified"] == "false"
    assert props["helixar:pq:location"] == ENDPOINT
    assert props["helixar:pq:source"] == "tls-handshake"


def test_related_material_properties(doc):
    private = [
        c
        for c in doc["components"]
        if c["cryptoProperties"].get("relatedCryptoMaterialProperties", {}).get("type")
        == "private-key"
    ]
    assert {c["name"] for c in private} == {"P-256", "RSA-2048"}
    rsa_key = next(c for c in private if c["name"] == "RSA-2048")
    material = rsa_key["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert material["size"] == 2048
    assert material["algorithmRef"] == algorithm_ref(
        classify_public_key("RSA", 2048, Usage.SIGNATURE)
    )
    assert _props(rsa_key)["helixar:pq:fingerprint"].startswith("sha256:")
    token = _by_name(doc, "RS256", "related-crypto-material")[0]
    assert token["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] == "token"
    assert "size" not in token["cryptoProperties"]["relatedCryptoMaterialProperties"]


def test_mixed_jwks_property_and_jose_sources(doc):
    jwks_loc = "https://mcp.example/jwks"
    keys = [
        c
        for c in doc["components"]
        if _props(c).get("helixar:pq:location") == jwks_loc
        and c["cryptoProperties"]["assetType"] == "related-crypto-material"
    ]
    assert len(keys) == 2
    assert {_props(c)["helixar:pq:mixedJwks"] for c in keys} == {"true"}
    pq = next(c for c in keys if c["name"] == "ML-DSA-65")
    props = _props(pq)
    assert props["helixar:pq:joseAlg"] == "ML-DSA-65"
    assert props["helixar:pq:joseKty"] == "AKP"
    assert props["helixar:pq:joseSources"] == "; ".join(JOSE_PQ_SOURCES)
    classical = next(c for c in keys if c["name"] == "RSA-2048")
    assert "helixar:pq:joseAlg" not in _props(classical)


def test_equal_bom_refs_merge():
    asset = public_key_asset(
        classify_public_key("EC", "P-256", Usage.SIGNATURE),
        "mcp.json",
        spki_fingerprint(b"spki"),
        "config",
    )
    one = ScanResult(module="pq", target="a", assets=[asset, asset])
    two = ScanResult(module="pq", target="b", assets=[asset, algorithm_asset(asset.classification)])
    refs = [c["bom-ref"] for c in render_cbom([one, two], SCAN_TIME)["components"]]
    assert len(refs) == 2 and len(set(refs)) == 2


def test_no_value_field_anywhere(p256):
    pem = _private_pem(p256)
    body = "".join(pem.strip().splitlines()[1:-1])
    der = p256.private_bytes(
        ENC.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    assets, _ = detect(pem, "$.k", "mcp.json")
    rendered = render_cbom([ScanResult(module="pq", target="mcp.json", assets=assets)], SCAN_TIME)

    def walk(node, under):
        if isinstance(node, dict):
            for key, value in node.items():
                if under:
                    assert key != "value"
                walk(value, under or key == "relatedCryptoMaterialProperties")
        elif isinstance(node, list):
            for item in node:
                walk(item, under)

    walk(rendered, False)
    text = json.dumps(rendered)
    leaked = [
        label
        for label, secret in (
            ("pem-body", body[:40]),
            ("der-b64", base64.b64encode(der).decode()[:40]),
            ("der-b64u", _b64u(der)[:40]),
            ("der-hex", der.hex()[:40]),
        )
        if secret in text
    ]
    assert leaked == []
    assert any(
        c["cryptoProperties"]["assetType"] == "related-crypto-material"
        for c in rendered["components"]
    )


def test_format_checker_is_active():
    schema = {"type": "string", "format": "uri"}
    validator = Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
    assert list(validator.iter_errors("not a uri"))
    assert not list(validator.iter_errors("http://example.org/a"))
    bad = deepcopy(render_cbom([], SCAN_TIME))
    bad["metadata"]["timestamp"] = "yesterday"
    assert list(_validator().iter_errors(bad))


def test_empty_results_validate():
    document = render_cbom([], SCAN_TIME)
    assert document["components"] == []
    assert not list(_validator().iter_errors(document))
