"""Tests for advertised algorithm and JWKS evaluation."""
import base64
from typing import List

from sentinel.core import Finding, Severity
from sentinel.pq.classify import SeverityPolicy
from sentinel.pq.convert import convert
from sentinel.pq.jose import evaluate_advertised, evaluate_jwks
from sentinel.rules import RuleRegistry

LOC = "https://auth.example/jwks"
_RULES = RuleRegistry()


def _to_findings(pq_findings, policy=None) -> List[Finding]:
    policy = policy or SeverityPolicy.default()
    out = (convert(pf, _RULES, policy) for pf in pq_findings)
    return [f for f in out if f is not None]


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _rsa(bits: int, **extra) -> dict:
    return dict({"kty": "RSA", "e": "AQAB", "n": _b64(b"\xff" * (bits // 8))}, **extra)


def _ec(crv: str = "P-256", **extra) -> dict:
    return dict(
        {"kty": "EC", "crv": crv, "x": _b64(b"\x11" * 32), "y": _b64(b"\x22" * 32)}, **extra
    )


def _akp(alg: str, size: int, **extra) -> dict:
    return dict({"kty": "AKP", "alg": alg, "pub": _b64(b"\x33" * size)}, **extra)


def _mldsa65(**extra) -> dict:
    return _akp("ML-DSA-65", 1952, **extra)


def _jwks(*keys) -> dict:
    return {"keys": list(keys)}


def _by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


def test_rsa2048_006_medium():
    _, pf = evaluate_jwks(_jwks(_rsa(2048)), LOC)
    f = _to_findings(pf)
    assert [(x.rule_id, x.severity) for x in f] == [("SEN-PQ-006", Severity.MEDIUM)]


def test_p384_006_low():
    _, pf = evaluate_jwks(_jwks(_ec("P-384")), LOC)
    f = _to_findings(pf)
    assert [(x.rule_id, x.severity) for x in f] == [("SEN-PQ-006", Severity.LOW)]


def test_mldsa65_no_006():
    assets, pf = evaluate_jwks(_jwks(_mldsa65()), LOC)
    assert pf == []
    assert _to_findings(pf) == []
    assert any(a.classification and a.classification.algorithm == "ML-DSA-65" for a in assets)


def test_akp_bad_length_still_006():
    _, pf = evaluate_jwks(_jwks(_akp("ML-DSA-65", 10)), LOC)
    f = _by_rule(_to_findings(pf), "SEN-PQ-006")
    assert len(f) == 1
    # Unknown keys carry no grade, so the rule default applies.
    assert f[0].severity == Severity.MEDIUM
    assert "1 skipped" in f[0].detail


def test_unknown_kty_does_not_suppress_006():
    _, pf = evaluate_jwks(_jwks(_rsa(2048), {"kty": "XYZ", "k": "AAAA"}), LOC)
    f = _by_rule(_to_findings(pf), "SEN-PQ-006")
    assert len(f) == 1
    assert f[0].severity == Severity.MEDIUM
    assert "1 skipped" in f[0].detail


def test_mixed_rsa2048_p384_medium():
    _, pf = evaluate_jwks(_jwks(_rsa(2048), _ec("P-384")), LOC)
    f = _by_rule(_to_findings(pf), "SEN-PQ-006")
    assert len(f) == 1
    assert f[0].severity == Severity.MEDIUM
    assert "classical-interim 1" in f[0].detail
    assert "classical-priority 1" in f[0].detail


def test_mldsa_plus_rsa_no_006_and_mixed_flag():
    assets, pf = evaluate_jwks(_jwks(_mldsa65(), _rsa(2048)), LOC)
    assert _by_rule(_to_findings(pf), "SEN-PQ-006") == []
    keys = [a for a in assets if a.asset_type == "related-crypto-material"]
    assert len(keys) == 2
    assert all(("mixedJwks", "true") in a.details for a in keys)


def test_pq_only_and_classical_only_have_no_mixed_flag():
    for jwks in (_jwks(_mldsa65()), _jwks(_rsa(2048), _ec())):
        assets, _ = evaluate_jwks(jwks, LOC)
        assert all(("mixedJwks", "true") not in a.details for a in assets)


def test_rsa1024_007_high():
    _, pf = evaluate_jwks(_jwks(_rsa(1024)), LOC)
    f = _to_findings(pf)
    assert {(x.rule_id, x.severity) for x in f} == {
        ("SEN-PQ-007", Severity.HIGH),
        ("SEN-PQ-006", Severity.HIGH),
    }
    detail = _by_rule(f, "SEN-PQ-007")[0].detail
    assert detail.startswith("JWKS key sha256:")
    assert detail.endswith(" is RSA-1024")


def test_enc_use_keys_are_not_signing_keys():
    assets, pf = evaluate_jwks(_jwks(_rsa(1024, use="enc"), _mldsa65(use="sig")), LOC)
    assert pf == []
    assert len([a for a in assets if a.asset_type == "related-crypto-material"]) == 1


def test_none_two_fields_two_007_critical():
    meta = {
        "id_token_signing_alg_values_supported": ["RS256", "none"],
        "userinfo_signing_alg_values_supported": ["none", "ES256"],
        "request_object_signing_alg_values_supported": ["ES256"],
    }
    _, pf = evaluate_advertised(meta, "https://auth.example/")
    f = _to_findings(pf)
    assert [x.severity for x in f] == [Severity.CRITICAL, Severity.CRITICAL]
    assert sorted(x.detail for x in f) == [
        'id_token_signing_alg_values_supported advertises "none"',
        'userinfo_signing_alg_values_supported advertises "none"',
    ]


def test_dpop_and_token_endpoint_captured():
    meta = {
        "dpop_signing_alg_values_supported": ["ES256", "ML-DSA-65"],
        "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES384"],
    }
    assets, pf = evaluate_advertised(meta, "https://auth.example/")
    assert pf == []
    seen = {(dict(a.details)["field"], a.name) for a in assets}
    assert seen == {
        ("dpop_signing_alg_values_supported", "P-256"),
        ("dpop_signing_alg_values_supported", "ML-DSA-65"),
        ("token_endpoint_auth_signing_alg_values_supported", "RSA"),
        ("token_endpoint_auth_signing_alg_values_supported", "P-384"),
    }
    assert all(a.source == "advertised-alg" for a in assets)
    assert all(a.classification.usage.value == "signature" for a in assets)


def test_enc_key_ignored():
    meta = {
        "id_token_encryption_alg_values_supported": ["RSA-OAEP", "none"],
        "id_token_encryption_enc_values_supported": ["A128GCM"],
        "authorization_encryption_enc_values_supported": ["A256GCM"],
    }
    assets, pf = evaluate_advertised(meta, "https://auth.example/")
    assert pf == []
    assert {a.name for a in assets} == {"RSA-OAEP", "none"}
    assert all(a.classification.usage.value == "key-exchange" for a in assets)
    assert "A128GCM" not in {a.name for a in assets}


def test_advertised_field_cap_and_shape_guards():
    meta = {
        f"{chr(97 + i // 26)}{chr(97 + i % 26)}_signing_alg_values_supported": ["ES256"]
        for i in range(60)
    }
    meta["zzbad_signing_alg_values_supported"] = "none"
    assets, _ = evaluate_advertised(meta, "https://auth.example/")
    assert len(assets) == 50
    assert evaluate_advertised([], "x") == ([], [])
    assert evaluate_jwks({"keys": "nope"}, LOC) == ([], [])


def test_no_key_material_in_repr():
    secrets = ["SECRETN_AAAA", "SECRETX_BBBB", "SECRETY_CCCC", "SECRETPUB_DDDD"]
    jwks = _jwks(
        {"kty": "RSA", "e": "AQAB", "n": secrets[0]},
        {"kty": "EC", "crv": "P-256", "x": secrets[1], "y": secrets[2]},
        {"kty": "AKP", "alg": "ML-DSA-65", "pub": secrets[3]},
    )
    assets, pf = evaluate_jwks(jwks, LOC)
    dump = repr(assets) + repr(pf) + repr(_to_findings(pf))
    for s in secrets:
        assert s not in dump


def test_unknown_alg_and_kty_names_are_sanitised():
    long_name = "X" * 500
    meta = {"id_token_signing_alg_values_supported": ["\x1b[31mRED\x07alg", long_name]}
    adv_assets, _ = evaluate_advertised(meta, "https://auth.example/")
    jwks = _jwks({"kty": "\x1b[31mevil\x07kty"}, {"kty": long_name})
    key_assets, pf = evaluate_jwks(jwks, LOC)

    all_assets = adv_assets + key_assets
    names = {a.name for a in all_assets}
    assert names >= {"REDalg", "evilkty", "X" * 200}
    texts = list(names) + [a.classification.algorithm for a in all_assets]
    texts += [f.detail for f in pf]
    for text in texts:
        assert "\x1b" not in text and "\x07" not in text
        assert len(text) <= 300
