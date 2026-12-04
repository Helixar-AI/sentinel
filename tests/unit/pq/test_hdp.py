"""Tests for HDP token and key-document detection.

Every document is built at run time from random bytes of the right length, so
nothing secret is committed. Leak assertions compare against labelled values, so
a failing assertion names which value leaked without printing it.
"""
import base64
import json
import os

from sentinel.pq.assets import sha256_text
from sentinel.pq.classify import AlgClass, classify_hdp_key, classify_jwk
from sentinel.pq.configscan import OBJECT_DETECTORS, detect, detect_object

LOC = "mcp.json"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _token(version: str, alg: str):
    """An HDP token object, plus the secret-looking values that must never be output."""
    principal = _b64url(os.urandom(18))
    signature = _b64url(os.urandom(48))
    scope = _b64url(os.urandom(12))
    hop = _b64url(os.urandom(12))
    header = {"token_id": _b64url(os.urandom(9)), "issued_at": 1764806400}
    obj = {
        "hdp": version,
        "header": header,
        "principal": {"id": principal},
        "scope": {"intent": scope},
        "chain": [{"agent": hop}],
        "signature": {"alg": alg, "value": signature},
    }
    leaks = {"principal": principal, "signature": signature, "scope": scope, "chain": hop}
    return obj, header, leaks


def _encode(obj) -> str:
    return _b64url(json.dumps(obj).encode())


def _assert_no_leaks(result, encoded, leaks):
    text = repr(result)
    labelled = dict(leaks)
    labelled["token"] = encoded
    leaked = [label for label, value in labelled.items() if value in text]
    assert leaked == []


def _key(alg: str, length: int):
    return {"kid": "k1", "alg": alg, "pub": _b64url(os.urandom(length))}


def test_hdp_01_token_is_010_info_redacted():
    obj, header, leaks = _token("0.1", "Ed25519")
    encoded = _encode(obj)
    result = detect(encoded, "headers.HDP-Token", LOC)
    assets, findings = result
    assert [f.check_key for f in findings] == ["pq_010"]
    assert findings[0].properties["json_path"] == "headers.HDP-Token"
    token = [a for a in assets if dict(a.details).get("type") == "token"]
    assert len(token) == 1
    assert dict(token[0].details)["hdp_version"] == "0.1"
    assert token[0].classification.alg_class is AlgClass.CLASSICAL_PRIORITY
    canonical = json.dumps(header, sort_keys=True, separators=(",", ":"))
    assert token[0].fingerprint == sha256_text(canonical)
    _assert_no_leaks(result, encoded, leaks)


def test_parsed_object_hdp_token_detected():
    obj, header, leaks = _token("0.1", "Ed25519")
    assert detect_object in OBJECT_DETECTORS
    result = detect_object(obj, "mcpServers.a.hdp", LOC)
    assets, findings = result
    assert [f.check_key for f in findings] == ["pq_010"]
    assert findings[0].properties["json_path"] == "mcpServers.a.hdp"
    assert any(dict(a.details).get("type") == "token" for a in assets)
    _assert_no_leaks(result, _encode(obj), leaks)


def test_hdp_02_composite_token_asset_only():
    for alg, classical in (("ML-DSA-65-Ed25519", "Ed25519"), ("ML-DSA-87-ES384", "P-384")):
        obj, _, leaks = _token("0.2", alg)
        encoded = _encode(obj)
        result = detect(encoded, "headers.HDP-Token", LOC)
        assets, findings = result
        assert findings == []
        token = [a for a in assets if dict(a.details).get("type") == "token"]
        assert len(token) == 1
        assert token[0].classification.alg_class is AlgClass.HYBRID
        assert token[0].classification.classical_component == classical
        assert dict(token[0].details)["hdp_version"] == "0.2"
        _assert_no_leaks(result, encoded, leaks)


def test_hdp_unrecognised_alg_is_unknown_asset():
    obj, _, _ = _token("0.2", "XYZ-1")
    assets, findings = detect_object(obj, "a", LOC)
    assert findings == []
    token = [a for a in assets if dict(a.details).get("type") == "token"]
    assert token[0].classification.alg_class is AlgClass.UNKNOWN


def test_object_missing_a_required_member_is_not_a_token():
    obj, _, _ = _token("0.1", "Ed25519")
    del obj["chain"]
    assert detect_object(obj, "a", LOC) == ([], [])
    assert detect(_encode(obj), "a", LOC) == ([], [])


def test_hdp_key_document_lengths():
    good65, short = _key("ML-DSA-65-Ed25519", 1984), _key("ML-DSA-65-Ed25519", 1000)
    good87 = _key("ML-DSA-87-ES384", 2689)
    assert classify_hdp_key(good65).alg_class is AlgClass.HYBRID
    assert classify_hdp_key(good87).alg_class is AlgClass.HYBRID
    assert classify_hdp_key(short).alg_class is AlgClass.UNKNOWN
    doc = {"keys": [good65, short, good87]}
    assets, findings = detect_object(doc, "mcpServers.a.hdp_keys", LOC)
    assert findings == []
    keys = [a for a in assets if dict(a.details).get("type") == "public-key"]
    by_fp = {a.fingerprint: a for a in keys}
    assert set(by_fp) == {sha256_text(k["pub"]) for k in doc["keys"]}
    assert by_fp[sha256_text(good65["pub"])].classification.alg_class is AlgClass.HYBRID
    assert by_fp[sha256_text(good87["pub"])].classification.alg_class is AlgClass.HYBRID
    assert by_fp[sha256_text(short["pub"])].classification.alg_class is AlgClass.UNKNOWN
    assert by_fp[sha256_text(good65["pub"])].classification.classical_component == "Ed25519"
    leaked = [k["pub"] for k in doc["keys"] if k["pub"] in repr((assets, findings))]
    assert leaked == []


def test_hdp_entry_with_kty_goes_to_classify_jwk():
    # 2000 bytes passes the JWK minimum for this composite but is not the
    # exact RFC 10073 length, so the two classifiers disagree on it.
    entry = {
        "kty": "AKP",
        "kid": "k1",
        "alg": "ML-DSA-65-Ed25519",
        "pub": _b64url(os.urandom(2000)),
    }
    assert classify_jwk(entry).alg_class is AlgClass.HYBRID
    bare = {k: v for k, v in entry.items() if k != "kty"}
    assert classify_hdp_key(bare).alg_class is AlgClass.UNKNOWN
    assets, _ = detect_object({"keys": [entry]}, "a.keys", LOC)
    keys = [a for a in assets if dict(a.details).get("type") == "public-key"]
    assert [a.classification.alg_class for a in keys] == [AlgClass.HYBRID]


def test_keys_list_without_hdp_algs_is_ignored():
    jwks = {"keys": [{"kid": "k", "alg": "RS256", "pub": _b64url(os.urandom(32))}]}
    assert detect_object(jwks, "a", LOC) == ([], [])


def test_yaml_header_with_date_does_not_crash(tmp_path):
    import datetime

    from sentinel.pq.configscan import detect_object
    node = {
        "hdp": "0.1",
        "header": {"iat": datetime.date(2026, 1, 1), 1: "mixed key types"},
        "principal": {"id": "p"},
        "scope": {"intent": "s"},
        "chain": [],
        "signature": {"alg": "ML-DSA-65-Ed25519"},
    }
    assets, findings = detect_object(node, "x", str(tmp_path / "c.yaml"))
    assert isinstance(assets, list) and isinstance(findings, list)
