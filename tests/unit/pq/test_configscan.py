"""Tests for the config crypto-material detectors.

Every key, certificate and token is generated at run time. Assertions about
leaked material compare against a list of labels, so a failing assertion names
which encoding leaked without printing the value.
"""
import base64
import datetime
import hashlib
import json
import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from sentinel.core import Severity
from sentinel.modules.config import load_config
from sentinel.pq.assets import sha256_text
from sentinel.pq.classify import AlgClass, SeverityPolicy
from sentinel.pq.configscan import detect, iter_strings
from sentinel.pq.convert import convert
from sentinel.rules import RuleRegistry

LOC = "mcp.json"
ENC = serialization.Encoding
PRIV = serialization.PrivateFormat
PUB = serialization.PublicFormat


@pytest.fixture(scope="module")
def rules():
    return RuleRegistry()


@pytest.fixture(scope="module")
def policy():
    return SeverityPolicy.default()


@pytest.fixture(scope="module")
def p256():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def ed_key():
    return ed25519.Ed25519PrivateKey.generate()


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _pkcs8_pem(key) -> str:
    return key.private_bytes(ENC.PEM, PRIV.PKCS8, serialization.NoEncryption()).decode()


def _pkcs8_der(key) -> bytes:
    return key.private_bytes(ENC.DER, PRIV.PKCS8, serialization.NoEncryption())


def _spki_der(key) -> bytes:
    return key.public_key().public_bytes(ENC.DER, PUB.SubjectPublicKeyInfo)


def _cert(key, hash_alg=hashes.SHA256()):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture")])
    now = datetime.datetime(2026, 1, 1)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hash_alg)
    )


def _jwt(header: dict, payload: dict):
    h = _b64u(json.dumps(header).encode())
    p = _b64u(json.dumps(payload).encode())
    s = _b64u(os.urandom(32))
    return f"{h}.{p}.{s}", h, p, s


def _leaks(text: str, secrets: dict) -> list:
    return sorted(label for label, value in secrets.items() if value and value in text)


def _severity(pf, rules, policy):
    finding = convert(pf, rules, policy)
    return finding.severity if finding else None


def _keys(findings):
    return [f.check_key for f in findings]


# --- iter_strings ---------------------------------------------------------


def test_args_list_values_scanned(p256):
    pem = _pkcs8_pem(p256)
    doc = {
        "mcpServers": {"x": {"command": "run", "args": ["a", "b", "c", pem], "n": 3}},
        "list": [{"k": "v"}],
    }
    pairs = list(iter_strings(doc))
    assert ("mcpServers.x.args[3]", pem) in pairs
    assert ("mcpServers.x.command", "run") in pairs
    assert ("list[0].k", "v") in pairs
    assert all(isinstance(v, str) for _, v in pairs)

    found = []
    for path, value in iter_strings(doc):
        found.extend(detect(value, path, LOC)[1])
    assert _keys(found) == ["pq_008"]
    assert found[0].properties["json_path"] == "mcpServers.x.args[3]"


# --- PEM and DER key material ---------------------------------------------


def test_pem_private_key_008_redacted(p256, rules, policy):
    pem = _pkcs8_pem(p256)
    der = _pkcs8_der(p256)
    scalar = p256.private_numbers().private_value
    doc = {"mcpServers": {"a": {"env": {"KEY": pem}}}}

    assets, findings = [], []
    for path, value in iter_strings(doc):
        a, f = detect(value, path, LOC)
        assets += a
        findings += f

    assert _keys(findings) == ["pq_008"]
    assert findings[0].properties["json_path"] == "mcpServers.a.env.KEY"
    assert _severity(findings[0], rules, policy) == Severity.CRITICAL
    fingerprints = [a.fingerprint for a in assets if a.fingerprint]
    assert fingerprints and all(fp.startswith("sha256:") for fp in fingerprints)

    secrets = {"der-b64": _b64(der), "der-hex": der.hex(), "scalar-dec": str(scalar),
               "scalar-hex": format(scalar, "x"), "scalar-hex-padded": format(scalar, "064x")}
    for i, line in enumerate(pem.strip().splitlines()[1:-1]):
        secrets[f"pem-body-line-{i}"] = line
    leaked = _leaks(repr((assets, findings)), secrets)
    assert leaked == []


def test_pem_private_key_fingerprint_is_public_spki(p256):
    assets, findings = detect(_pkcs8_pem(p256), "k", LOC)
    expected = "sha256:" + hashlib.sha256(_spki_der(p256)).hexdigest()
    assert {a.fingerprint for a in assets if a.fingerprint} == {expected}
    assert findings[0].classifications[0].algorithm == "P-256"
    assert any(dict(a.details).get("type") == "private-key" for a in assets)


@pytest.mark.parametrize("label", ["RSA PRIVATE KEY", "EC PRIVATE KEY"])
def test_pem_private_key_label_variants(label, rsa_key, p256):
    key = rsa_key if label.startswith("RSA") else p256
    pem = key.private_bytes(ENC.PEM, PRIV.TraditionalOpenSSL, serialization.NoEncryption())
    assert pem.decode().startswith(f"-----BEGIN {label}-----")
    _, findings = detect(pem.decode(), "k", LOC)
    assert _keys(findings) == ["pq_008"]


def test_unparseable_private_key_is_unknown_without_fingerprint(rules, policy):
    pem = "-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUA==\n-----END PRIVATE KEY-----"
    assets, findings = detect(pem, "k", LOC)
    assert _keys(findings) == ["pq_008"]
    assert _severity(findings[0], rules, policy) == Severity.CRITICAL
    assert findings[0].classifications[0].alg_class == AlgClass.UNKNOWN
    assert findings[0].classifications[0].algorithm == "unknown"
    assert [a for a in assets if a.fingerprint] == []
    assert "QUJDREVGR0hJSktMTU5PUA" not in repr((assets, findings))


def test_pem_certificate_only_is_info_not_critical(p256, rules, policy):
    pem = _cert(p256).public_bytes(ENC.PEM).decode()
    assets, findings = detect(pem, "k", LOC)
    assert _keys(findings) == ["pq_008"]
    assert findings[0].properties["material"] == "public"
    assert _severity(findings[0], rules, policy) == Severity.INFO
    types = {a.asset_type for a in assets}
    assert {"certificate", "related-crypto-material", "algorithm"} <= types
    assert all(dict(a.details).get("type") != "private-key" for a in assets)


def test_pem_public_key_is_info(ed_key, rules, policy):
    pem = ed_key.public_key().public_bytes(ENC.PEM, PUB.SubjectPublicKeyInfo).decode()
    assets, findings = detect(pem, "k", LOC)
    assert findings[0].properties["material"] == "public"
    assert _severity(findings[0], rules, policy) == Severity.INFO
    assert findings[0].classifications[0].algorithm == "Ed25519"
    assert any(a.asset_type == "related-crypto-material" for a in assets)


def test_private_material_listed_before_public_in_one_value(p256, ed_key):
    value = _cert(p256).public_bytes(ENC.PEM).decode() + "\n" + _pkcs8_pem(ed_key)
    _, findings = detect(value, "k", LOC)
    assert [f.properties["material"] for f in findings] == ["private", "public"]


def test_der_certificate_detected(p256, rules, policy):
    value = _b64(_cert(p256).public_bytes(ENC.DER))
    assets, findings = detect(value, "k", LOC)
    assert _keys(findings) == ["pq_008"]
    assert findings[0].properties["material"] == "public"
    assert _severity(findings[0], rules, policy) == Severity.INFO
    assert any(a.asset_type == "certificate" for a in assets)
    assert value not in repr((assets, findings))


@pytest.mark.parametrize(
    "key_name, prefix",
    [("rsa_key", "MII"), ("p256", "MFkw"), ("ed_key", "MCow")],
)
def test_der_spki_detected(key_name, prefix, request, rules, policy):
    key = request.getfixturevalue(key_name)
    value = _b64(_spki_der(key))
    assert value.startswith(prefix)
    assets, findings = detect(value, "k", LOC)
    assert _keys(findings) == ["pq_008"]
    assert _severity(findings[0], rules, policy) == Severity.INFO
    assert any(a.asset_type == "related-crypto-material" for a in assets)


def test_der_pkcs8_is_critical_and_redacted(ed_key, rules, policy):
    der = _pkcs8_der(ed_key)
    value = _b64(der)
    assets, findings = detect(value, "k", LOC)
    assert _keys(findings) == ["pq_008"]
    assert _severity(findings[0], rules, policy) == Severity.CRITICAL
    secrets = {"b64": value, "hex": der.hex(),
               "scalar": ed_key.private_bytes_raw().hex()}
    leaked = _leaks(repr((assets, findings)), secrets)
    assert leaked == []


def test_non_key_strings_ignored():
    for value in ["hello", "A" * 80, _b64(b"\x01" * 60), _b64(b"\x30" + b"\x01" * 60), "x" * 10]:
        assert detect(value, "k", LOC) == ([], [])


def test_openssh_private_key_008(ed_key, rules, policy):
    pem = ed_key.private_bytes(
        ENC.PEM, PRIV.OpenSSH, serialization.NoEncryption()
    ).decode()
    assert pem.startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
    assets, findings = detect(pem, "k", LOC)
    assert _keys(findings) == ["pq_008"]
    assert findings[0].properties["material"] == "private"
    assert _severity(findings[0], rules, policy) == Severity.CRITICAL
    assert findings[0].classifications[0].algorithm == "Ed25519"
    body = [ln for ln in pem.splitlines() if not ln.startswith("-----")]
    leaked = _leaks(repr((assets, findings)), {f"line-{i}": ln for i, ln in enumerate(body)})
    assert leaked == []


# --- SSH public keys and identity references --------------------------------


def test_ssh_pubkey_and_identity_009_low(ed_key, rsa_key, rules, policy):
    line = ed_key.public_key().public_bytes(ENC.OpenSSH, PUB.OpenSSH).decode()
    assets, findings = detect(f"{line} user@host", "keys[0]", LOC)
    assert _keys(findings) == ["pq_009"]
    assert _severity(findings[0], rules, policy) == Severity.LOW
    assert findings[0].classifications[0].algorithm == "Ed25519"
    material = [a for a in assets if a.asset_type == "related-crypto-material"]
    assert [a.classification.algorithm for a in material] == ["Ed25519"]
    assert all(a.source == "config" for a in assets if a.asset_type != "algorithm")
    blob = line.split()[1]
    assert blob not in repr((assets, findings))

    rsa_line = rsa_key.public_key().public_bytes(ENC.OpenSSH, PUB.OpenSSH).decode()
    _, rsa_findings = detect(rsa_line, "k", LOC)
    assert rsa_findings[0].classifications[0].algorithm == "RSA-2048"

    for value, path, algorithm in [
        ("ssh -i ~/.ssh/id_ed25519 host", "mcpServers.s.command", "Ed25519"),
        ("~/.ssh/id_rsa", "mcpServers.s.IdentityFile", "RSA"),
        ("/home/u/.ssh/id_ecdsa", "hosts.h.identity_file", "ECDSA"),
        ("~/.ssh/id_rsa", "mcpServers.s.args[1]", "RSA"),
    ]:
        assets, findings = detect(value, path, LOC)
        assert _keys(findings) == ["pq_009"], value
        assert findings[0].properties["json_path"] == path
        assert findings[0].classifications[0].algorithm == algorithm
        assert _severity(findings[0], rules, policy) == Severity.LOW
        identity = [a for a in assets if a.asset_type == "related-crypto-material"]
        assert dict(identity[0].details)["inferred"] == "true"
        assert identity[0].fingerprint is None


@pytest.mark.parametrize(
    "value, path",
    [
        ("~/.ssh/known_hosts", "mcpServers.s.IdentityFile"),
        ("~/.ssh/id_rsa.pub", "mcpServers.s.IdentityFile"),
        ("ssh -i ~/keys/deploy host", "mcpServers.s.command"),
        ("~/.ssh/id_rsa", "mcpServers.s.note"),
    ],
)
def test_ssh_identity_negative_cases(value, path):
    assert detect(value, path, LOC) == ([], [])


# --- JWTs -------------------------------------------------------------------


def test_jwt_header_only_010_info(rules, policy):
    token, header, payload, signature = _jwt(
        {"alg": "RS256", "typ": "JWT"}, {"sub": "payload-marker-value"}
    )
    assets, findings = detect(f"Bearer {token}", "env.TOKEN", LOC)
    assert _keys(findings) == ["pq_010"]
    assert _severity(findings[0], rules, policy) == Severity.INFO
    assert findings[0].properties["json_path"] == "env.TOKEN"
    token_assets = [a for a in assets if dict(a.details).get("type") == "token"]
    assert [a.fingerprint for a in token_assets] == [sha256_text(header)]
    secrets = {"payload": payload, "signature": signature, "token": token,
               "payload-json": "payload-marker-value"}
    leaked = _leaks(repr((assets, findings)), secrets)
    assert leaked == []


def test_jwt_none_007_critical(rules, policy):
    token, _, payload, signature = _jwt({"alg": "none", "typ": "JWT"}, {"sub": "x"})
    token = token.rsplit(".", 1)[0] + "."
    assets, findings = detect(token, "env.TOKEN", LOC)
    assert _keys(findings) == ["pq_007"]
    assert _severity(findings[0], rules, policy) == Severity.CRITICAL
    assert findings[0].properties["json_path"] == "env.TOKEN"


def test_jwt_post_quantum_alg_is_asset_only():
    token, _, _, _ = _jwt({"alg": "ML-DSA-65", "typ": "JWT"}, {"sub": "x"})
    assets, findings = detect(token, "env.TOKEN", LOC)
    assert findings == []
    assert any(dict(a.details).get("type") == "token" for a in assets)


def test_non_jwt_lookalike_ignored():
    not_json = _b64u(b"not json at all")
    value = f"eyJ{not_json}.abc.def"
    assert detect(value, "k", LOC) == ([], [])


# --- load_config error behaviour --------------------------------------------


def test_yaml_parse_error_does_not_echo_source(tmp_path, p256):
    pem = _pkcs8_pem(p256)
    body = "\n".join("  " + ln for ln in pem.strip().splitlines())
    path = tmp_path / "broken.yaml"
    path.write_text(f"servers: [unclosed\nkey: |\n{body}\n")
    with pytest.raises(ValueError) as excinfo:
        load_config(path)
    message = str(excinfo.value)
    assert message.startswith(f"{path}: parse error at line ")
    assert excinfo.value.__suppress_context__ is True
    secrets = {"begin": "BEGIN", "key": "PRIVATE KEY"}
    for i, line in enumerate(pem.strip().splitlines()[1:-1]):
        secrets[f"body-{i}"] = line
    leaked = _leaks(message + repr(excinfo.value), secrets)
    assert leaked == []
