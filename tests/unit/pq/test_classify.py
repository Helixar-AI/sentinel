"""Tests for the shared classification model and severity policy."""
import base64

import pytest

from sentinel.core import Severity
from sentinel.pq.classify import (
    SECURITY_BITS,
    AlgClass,
    SeverityPolicy,
    Usage,
    classify_jose_alg,
    classify_jwk,
    classify_public_key,
    classify_spki_oid,
    classify_tls_group,
    classify_tls_version,
    ir8547_dates,
)

PQ = AlgClass.POST_QUANTUM
HY = AlgClass.HYBRID
INT = AlgClass.CLASSICAL_INTERIM
PRI = AlgClass.CLASSICAL_PRIORITY
DEP = AlgClass.DEPRECATED
NA = AlgClass.NOT_APPLICABLE
UNK = AlgClass.UNKNOWN

SIG = Usage.SIGNATURE


def _b64(n: int) -> str:
    return base64.urlsafe_b64encode(b"\x01" * n).rstrip(b"=").decode()


def _rsa_jwk(bits: int) -> dict:
    n = (1 << (bits - 1)) | 1
    raw = n.to_bytes((bits + 7) // 8, "big")
    return {"kty": "RSA", "n": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), "e": "AQAB"}


# (label, classification factory, expected class, expected default severity or None)
CASES = [
    ("group X25519MLKEM768", lambda: classify_tls_group("X25519MLKEM768"), HY, None),
    ("group SecP256r1MLKEM768", lambda: classify_tls_group("SecP256r1MLKEM768"), HY, None),
    ("group SecP384r1MLKEM1024", lambda: classify_tls_group("SecP384r1MLKEM1024"), HY, None),
    ("group x25519", lambda: classify_tls_group("x25519"), PRI, Severity.MEDIUM),
    ("group secp384r1", lambda: classify_tls_group("secp384r1"), INT, Severity.LOW),
    ("TLS1.0", lambda: classify_tls_version("TLS1.0"), DEP, Severity.HIGH),
    ("TLS1.1", lambda: classify_tls_version("TLS1.1"), DEP, Severity.HIGH),
    ("TLS1.2", lambda: classify_tls_version("TLS1.2"), NA, None),
    ("TLS1.3", lambda: classify_tls_version("TLS1.3"), NA, None),
    ("RSA 1024", lambda: classify_public_key("RSA", 1024, SIG), DEP, Severity.HIGH),
    ("RSA 2048", lambda: classify_public_key("RSA", 2048, SIG), PRI, Severity.MEDIUM),
    ("RSA 3071", lambda: classify_public_key("RSA", 3071, SIG), PRI, Severity.MEDIUM),
    ("RSA 3072", lambda: classify_public_key("RSA", 3072, SIG), INT, Severity.LOW),
    ("RSA 4096", lambda: classify_public_key("RSA", 4096, SIG), INT, Severity.LOW),
    ("EC P-256", lambda: classify_public_key("EC", "P-256", SIG), PRI, Severity.MEDIUM),
    ("EC P-384", lambda: classify_public_key("EC", "P-384", SIG), INT, Severity.LOW),
    ("EC P-521", lambda: classify_public_key("EC", "P-521", SIG), INT, Severity.LOW),
    ("OKP Ed25519", lambda: classify_public_key("OKP", "Ed25519", SIG), PRI, Severity.MEDIUM),
    ("DSA 2048", lambda: classify_public_key("DSA", 2048, SIG), DEP, Severity.HIGH),
    ("ML-DSA-44", lambda: classify_public_key("ML-DSA", "ML-DSA-44", SIG), PQ, None),
    ("ML-DSA-65", lambda: classify_public_key("ML-DSA", "ML-DSA-65", SIG), PQ, None),
    ("ML-DSA-87", lambda: classify_public_key("ML-DSA", "ML-DSA-87", SIG), PQ, None),
    ("jose none", lambda: classify_jose_alg("none"), DEP, Severity.CRITICAL),
    ("jose ES256", lambda: classify_jose_alg("ES256"), PRI, Severity.MEDIUM),
    ("jose ES384", lambda: classify_jose_alg("ES384"), INT, Severity.LOW),
    ("jose EdDSA", lambda: classify_jose_alg("EdDSA"), PRI, Severity.MEDIUM),
    ("jose Ed25519", lambda: classify_jose_alg("Ed25519"), PRI, Severity.MEDIUM),
    ("jose Ed448", lambda: classify_jose_alg("Ed448"), PRI, Severity.MEDIUM),
    ("jose RS256", lambda: classify_jose_alg("RS256"), PRI, Severity.MEDIUM),
    ("jose ML-DSA-65", lambda: classify_jose_alg("ML-DSA-65"), PQ, None),
    ("jose ML-DSA-65-ES256", lambda: classify_jose_alg("ML-DSA-65-ES256"), HY, None),
    ("jose ML-DSA-44-Ed25519", lambda: classify_jose_alg("ML-DSA-44-Ed25519"), HY, None),
    ("jose ML-DSA-65-Ed25519", lambda: classify_jose_alg("ML-DSA-65-Ed25519"), HY, None),
    ("jose ML-DSA-87-ES384", lambda: classify_jose_alg("ML-DSA-87-ES384"), HY, None),
    ("jose unrecognised", lambda: classify_jose_alg("XYZ-1"), UNK, None),
    ("oid ML-DSA-65", lambda: classify_spki_oid("2.16.840.1.101.3.4.3.18"), PQ, None),
    ("oid composite .48", lambda: classify_spki_oid("1.3.6.1.5.5.7.6.48"), HY, None),
    ("oid composite .49", lambda: classify_spki_oid("1.3.6.1.5.5.7.6.49"), HY, None),
    ("oid unmapped", lambda: classify_spki_oid("1.2.3.4"), UNK, None),
    ("jwk RSA 2048", lambda: classify_jwk(_rsa_jwk(2048)), PRI, Severity.MEDIUM),
    ("jwk RSA 1024", lambda: classify_jwk(_rsa_jwk(1024)), DEP, Severity.HIGH),
    ("jwk EC P-384", lambda: classify_jwk({"kty": "EC", "crv": "P-384"}), INT, Severity.LOW),
    ("jwk OKP Ed25519", lambda: classify_jwk({"kty": "OKP", "crv": "Ed25519"}), PRI,
     Severity.MEDIUM),
    ("jwk unknown kty", lambda: classify_jwk({"kty": "oct"}), UNK, None),
]


@pytest.mark.parametrize("label,make,expected_class,expected_sev", CASES,
                         ids=[c[0] for c in CASES])
def test_classification_table(label, make, expected_class, expected_sev):
    c = make()
    assert c.alg_class == expected_class
    assert SeverityPolicy.default().severity_for(c) == expected_sev


def test_hybrid_group_classical_components():
    assert classify_tls_group("X25519MLKEM768").classical_component == "X25519"
    assert classify_tls_group("SecP256r1MLKEM768").classical_component == "P-256"
    assert classify_tls_group("SecP384r1MLKEM1024").classical_component == "P-384"


def test_group_usage_is_key_exchange():
    assert classify_tls_group("x25519").usage == Usage.KEY_EXCHANGE
    assert classify_tls_group("X25519MLKEM768").usage == Usage.KEY_EXCHANGE
    assert classify_tls_version("TLS1.3").usage == Usage.PROTOCOL


def test_mldsa_levels():
    levels = {
        p: classify_public_key("ML-DSA", p, SIG).nist_level
        for p in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
    }
    assert levels == {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}


def test_rsa_unknown_size_from_jose_alg():
    c = classify_jose_alg("RS256")
    assert c.algorithm == "RSA"
    assert c.alg_class == PRI


def test_none_alg_takes_precedence_over_class_row():
    c = classify_jose_alg("none")
    assert c.algorithm == "none"
    assert SeverityPolicy.default().severity_for(c) == Severity.CRITICAL


def test_composite_classical_component_is_suffix():
    assert classify_jose_alg("ML-DSA-65-Ed25519").classical_component == "Ed25519"
    assert classify_jose_alg("ML-DSA-65-ES256").classical_component == "P-256"
    assert classify_jose_alg("ML-DSA-87-ES384").classical_component == "P-384"


def test_composite_spki_oid_classical_components():
    assert classify_spki_oid("1.3.6.1.5.5.7.6.48").classical_component == "Ed25519"
    assert classify_spki_oid("1.3.6.1.5.5.7.6.49").classical_component == "P-384"


def test_spki_oid_mldsa65():
    c = classify_spki_oid("2.16.840.1.101.3.4.3.18")
    assert c.alg_class == PQ
    assert c.nist_level == 3
    assert c.algorithm == "ML-DSA-65"


def test_spki_oid_rsa_and_ec():
    assert classify_spki_oid("1.2.840.113549.1.1.1", size=2048).algorithm == "RSA-2048"
    assert classify_spki_oid("1.2.840.10045.2.1", curve="P-384").alg_class == INT
    assert classify_spki_oid("1.3.101.112").algorithm == "Ed25519"


def test_policy_override(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("classical-interim: medium\n")
    policy = SeverityPolicy.load(p)
    assert policy.severity_for(classify_public_key("EC", "P-384", SIG)) == Severity.MEDIUM
    assert policy.severity_for(classify_public_key("RSA", 1024, SIG)) == Severity.HIGH
    assert policy.severity_for(classify_public_key("EC", "P-256", SIG)) == Severity.MEDIUM


def test_policy_pass_value(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("classical-priority: pass\nnone: high\n")
    policy = SeverityPolicy.load(p)
    assert policy.severity_for(classify_public_key("EC", "P-256", SIG)) is None
    assert policy.severity_for(classify_jose_alg("none")) == Severity.HIGH


def test_policy_rejects_unknown_class(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("not-a-class: high\n")
    with pytest.raises(ValueError):
        SeverityPolicy.load(p)


def test_policy_rejects_unknown_value(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("classical-interim: urgent\n")
    with pytest.raises(ValueError):
        SeverityPolicy.load(p)


def test_security_bits_table():
    assert classify_public_key("RSA", 2048, SIG).security_bits == 112
    assert classify_public_key("EC", "P-256", SIG).security_bits == 128
    assert classify_public_key("EC", "P-384", SIG).security_bits == 192
    assert SECURITY_BITS["RSA-2048"] == 112
    assert SECURITY_BITS["P-256"] == 128
    assert SECURITY_BITS["P-384"] == 192


def test_ir8547_dates_by_strength():
    assert ir8547_dates(classify_public_key("RSA", 2048, SIG)) == {
        "deprecated_after": "2030",
        "disallowed_after": "2035",
    }
    assert ir8547_dates(classify_public_key("EC", "P-384", SIG)) == {"disallowed_after": "2035"}
    assert ir8547_dates(classify_public_key("ML-DSA", "ML-DSA-65", SIG)) is None


def test_akp_jwk_pure_mldsa_exact_size():
    ok = classify_jwk({"kty": "AKP", "alg": "ML-DSA-65", "pub": _b64(1952)})
    assert ok.alg_class == PQ
    assert ok.nist_level == 3
    short = classify_jwk({"kty": "AKP", "alg": "ML-DSA-65", "pub": _b64(10)})
    assert short.alg_class == UNK


def test_akp_composite_short_pub_unknown():
    c = classify_jwk({"kty": "AKP", "alg": "ML-DSA-65-ES256", "pub": _b64(10)})
    assert c.alg_class == UNK


def test_akp_composite_lower_bound():
    at_bound = classify_jwk({"kty": "AKP", "alg": "ML-DSA-87-ES384", "pub": _b64(2624)})
    assert at_bound.alg_class == HY
    below = classify_jwk({"kty": "AKP", "alg": "ML-DSA-87-ES384", "pub": _b64(1000)})
    assert below.alg_class == UNK


def test_akp_without_usable_alg_or_pub_unknown():
    assert classify_jwk({"kty": "AKP", "pub": _b64(1952)}).alg_class == UNK
    assert classify_jwk({"kty": "AKP", "alg": "ML-DSA-65"}).alg_class == UNK
    bad = {"kty": "AKP", "alg": "ML-DSA-65", "pub": "!!not base64!!"}
    assert classify_jwk(bad).alg_class == UNK
