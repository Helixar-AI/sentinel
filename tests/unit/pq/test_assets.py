"""Tests for crypto assets, fingerprints and the finding tuple."""
import base64
import hashlib
import json

import pytest

from sentinel.pq.assets import (
    CryptoAsset,
    PqFinding,
    algorithm_asset,
    algorithm_ref,
    jwk_thumbprint,
    public_key_asset,
    sha256_text,
    spki_fingerprint,
)
from sentinel.pq.classify import Usage, classify_public_key, classify_tls_group

RFC7638_JWK = {
    "kty": "RSA",
    "e": "AQAB",
    "n": (
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_"
        "BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_"
        "FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI"
        "4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
    ),
    "alg": "RS256",
    "kid": "2011-04-29",
}
RFC7638_THUMBPRINT_B64 = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def test_jwk_thumbprint_rfc7638_vector():
    expected_hex = base64.urlsafe_b64decode(RFC7638_THUMBPRINT_B64 + "=").hex()
    assert jwk_thumbprint(RFC7638_JWK) == "sha256:" + expected_hex


def test_jwk_thumbprint_ignores_non_required_members():
    other = dict(RFC7638_JWK, kid="other", use="sig")
    assert jwk_thumbprint(other) == jwk_thumbprint(RFC7638_JWK)


def test_jwk_thumbprint_akp_members():
    a = {"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA", "kid": "x"}
    b = {"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA", "kid": "y"}
    c = {"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAB"}
    assert jwk_thumbprint(a) == jwk_thumbprint(b)
    assert jwk_thumbprint(a) != jwk_thumbprint(c)


def test_fingerprint_helpers_prefix_and_digest():
    assert spki_fingerprint(b"abc") == "sha256:" + hashlib.sha256(b"abc").hexdigest()
    assert sha256_text("abc") == "sha256:" + hashlib.sha256(b"abc").hexdigest()


def _asset(**kw) -> CryptoAsset:
    base = dict(
        asset_type="related-crypto-material",
        name="RSA-2048",
        classification=classify_public_key("RSA", 2048, Usage.SIGNATURE),
        location="https://a.example/",
        source="certificate",
        fingerprint="sha256:aa",
        details=(("type", "public-key"),),
    )
    base.update(kw)
    return CryptoAsset(**base)


def test_sort_key_uses_classification_fields():
    assert _asset().sort_key() == (
        "related-crypto-material",
        "RSA-2048",
        "",
        "signature",
        "https://a.example/",
        "sha256:aa",
    )


def test_sort_key_without_classification():
    cert = _asset(asset_type="certificate", classification=None, fingerprint=None)
    assert cert.sort_key() == ("certificate", "RSA-2048", "", "", "https://a.example/", "")


def test_bom_ref_stable_and_unique():
    a, b = _asset(), _asset(fingerprint="sha256:bb")
    assert a.bom_ref() == _asset().bom_ref()
    assert a.bom_ref() != b.bom_ref()
    assert a.bom_ref().startswith("crypto-")
    assert len(a.bom_ref()) == len("crypto-") + 16


def test_bom_ref_ignores_non_key_fields():
    assert _asset(details=()).bom_ref() == _asset().bom_ref()


def test_algorithm_asset_is_global_and_keyed_by_algorithm():
    c = classify_tls_group("X25519MLKEM768")
    a = algorithm_asset(c)
    assert a.asset_type == "algorithm"
    assert a.location == ""
    assert a.source == "classification"
    assert a.classification == c
    assert algorithm_ref(c) == a.bom_ref()
    assert algorithm_asset(c).bom_ref() == a.bom_ref()
    assert algorithm_asset(classify_tls_group("x25519")).bom_ref() != a.bom_ref()


def test_public_key_asset_refs_algorithm():
    c = classify_public_key("RSA", 3072, Usage.SIGNATURE)
    a = public_key_asset(c, "https://a.example/", "sha256:cc", "certificate")
    assert a.asset_type == "related-crypto-material"
    assert a.source == "certificate"
    assert a.fingerprint == "sha256:cc"
    assert dict(a.details)["type"] == "public-key"
    assert dict(a.details)["size"] == "3072"
    assert a.refs == (("algorithm", algorithm_ref(c)),)


def test_to_dict_is_json_ready_and_deterministic():
    c = classify_public_key("EC", "P-384", Usage.SIGNATURE)
    a = public_key_asset(c, "https://a.example/", "sha256:cc", "certificate")
    d = a.to_dict()
    assert d == a.to_dict()
    text = json.dumps(d, sort_keys=True)
    assert d["bom_ref"] == a.bom_ref()
    assert d["classification"]["alg_class"] == "classical-interim"
    assert "sha256:cc" in text


def test_to_dict_certificate_has_null_classification():
    cert = _asset(asset_type="certificate", classification=None)
    assert cert.to_dict()["classification"] is None


def test_asset_is_frozen():
    with pytest.raises(Exception):
        _asset().name = "x"


def test_pq_finding_fields():
    pf = PqFinding("pq_001", "detail", "https://a.example/", (), {"k": "v"})
    assert pf.check_key == "pq_001"
    assert pf.properties == {"k": "v"}
    assert pf.classifications == ()
