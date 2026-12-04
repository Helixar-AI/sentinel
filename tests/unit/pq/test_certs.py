"""Tests for certificate chain classification (SEN-PQ-004 candidates and CBOM assets)."""
from unittest import mock
from unittest.mock import PropertyMock

from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier

from sentinel.core import Severity
from sentinel.pq.assets import algorithm_asset
from sentinel.pq.certs import evaluate_chain
from sentinel.pq.classify import AlgClass, SeverityPolicy, classify_tls_group
from sentinel.pq.convert import convert
from sentinel.rules import RuleRegistry
from tests.unit.pq.helpers import load_pem_chain, make_chain, patch_sig_oid

LOCATION = "127.0.0.1:443"
SHA256_RSA = "1.2.840.113549.1.1.11"
SHA1_RSA = "1.2.840.113549.1.1.5"
RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
UNKNOWN_OID = "1.2.840.113549.1.1.99"
MLDSA65_OID = "2.16.840.1.101.3.4.3.18"


def _evaluate(chain, verified=True, reason=""):
    return evaluate_chain(chain, LOCATION, verified, reason)


def _classes(finding):
    return [(c.algorithm, c.alg_class) for c in finding.classifications]


def test_p256_leaf_004_candidate():
    assets, findings = _evaluate(make_chain("p256", "p256"), True)
    assert [f.check_key for f in findings] == ["pq_004"]
    f = findings[0]
    assert f.location == LOCATION
    assert ("P-256", AlgClass.CLASSICAL_PRIORITY) in _classes(f)
    assert "0: " in f.detail and "1: " in f.detail
    assert "P-256 (classical-priority)" in f.detail
    assert "chain verified: yes" in f.detail
    assert f.properties == {}
    assert sum(1 for a in assets if a.asset_type == "certificate") == 2


def test_rsa1024_leaf_classified_deprecated():
    _, findings = _evaluate(load_pem_chain("chain_rsa1024_leaf_p384_issuer.pem"))
    assert ("RSA-1024", AlgClass.DEPRECATED) in _classes(findings[0])
    assert "RSA-1024 (deprecated)" in findings[0].detail


def test_sha1_signature_deprecated():
    rsa_chain = make_chain("rsa2048", "rsa2048")
    patched = [patch_sig_oid(c, SHA256_RSA, SHA1_RSA) for c in rsa_chain]
    _, findings = _evaluate(patched)
    assert ("sha1WithRSAEncryption", AlgClass.DEPRECATED) in _classes(findings[0])


def test_sha1_signature_deprecated_without_issuer():
    patched = [patch_sig_oid(make_chain("rsa2048")[0], SHA256_RSA, SHA1_RSA)]
    _, findings = _evaluate(patched)
    assert ("sha1WithRSAEncryption", AlgClass.DEPRECATED) in _classes(findings[0])


def test_unmapped_signature_without_issuer_is_unknown():
    leaf = patch_sig_oid(make_chain("p256")[0], "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.9")
    _, findings = _evaluate([leaf])
    assert ("P-256", AlgClass.CLASSICAL_PRIORITY) in _classes(findings[0])
    assert "signature 1.2.840.10045.4.3.9 (unknown)" in findings[0].detail


def test_unknown_oid_cert_does_not_crash():
    base = make_chain("rsa2048", "rsa2048")
    key_patched = [patch_sig_oid(c, RSA_ENCRYPTION, UNKNOWN_OID) for c in base]
    sig_patched = [patch_sig_oid(c, SHA256_RSA, UNKNOWN_OID) for c in base]
    for chain in (key_patched, sig_patched):
        assets, findings = _evaluate(chain)
        assert [f.check_key for f in findings] == ["pq_004"]
        assert any(c.alg_class is AlgClass.UNKNOWN for c in findings[0].classifications)
        assert any(a.asset_type == "certificate" for a in assets)


def test_garbage_certificate_does_not_crash():
    assets, findings = _evaluate([b"not a certificate"])
    assert {c.alg_class for c in findings[0].classifications} == {AlgClass.UNKNOWN}
    assert assets == []


def test_certificate_refs_resolve_to_emitted_assets():
    assets, _ = _evaluate(make_chain("p256", "rsa2048"))
    emitted = {a.bom_ref() for a in assets}
    certs = [a for a in assets if a.asset_type == "certificate"]
    assert len(certs) == 2
    for cert in certs:
        kinds = dict(cert.refs)
        assert set(kinds) == {"signatureAlgorithm", "subjectPublicKey"}
        assert kinds["signatureAlgorithm"] in emitted
        assert kinds["subjectPublicKey"] in emitted
    keys = [a for a in assets if a.asset_type == "related-crypto-material"]
    assert len(keys) == 2
    assert all(k.fingerprint.startswith("sha256:") for k in keys)


def test_p256_sig_and_p256_keyagree_distinct_bom_refs():
    assets, _ = _evaluate(make_chain("p256", "p256"))
    sig_p256 = next(
        a for a in assets if a.asset_type == "algorithm" and a.name == "P-256"
    )
    group = algorithm_asset(classify_tls_group("secp256r1"))
    assert sig_p256.bom_ref() != group.bom_ref()


def test_mldsa_signed_cert_does_not_raise():
    chain = make_chain("p256", "p256")
    with mock.patch.object(
        x509.Certificate,
        "signature_algorithm_oid",
        new_callable=PropertyMock,
        return_value=ObjectIdentifier(MLDSA65_OID),
    ):
        assets, findings = _evaluate(chain)
    assert any(
        c.algorithm == "ML-DSA-65" and c.alg_class is AlgClass.POST_QUANTUM
        for c in findings[0].classifications
    )
    assert any(a.asset_type == "certificate" for a in assets)


def test_unverified_chain_marked_and_reason_in_detail():
    _, findings = _evaluate(make_chain("p256", "p256"), False, "unknown authority\x1b[0m")
    f = findings[0]
    assert f.properties == {"chain_verified": "false"}
    assert "chain verified: no (unknown authority)" in f.detail
    assert "\x1b" not in f.detail


def test_empty_chain_emits_nothing():
    assert _evaluate([]) == ([], [])


def test_leaf_only_p256_names_the_signature_algorithm():
    assets, findings = _evaluate(make_chain("p256"))
    detail = findings[0].detail
    assert "signature ECDSA-SHA256 (classical-interim)" in detail
    assert "1.2.840.10045.4.3.2" not in detail
    sig = [c for c in findings[0].classifications if c.algorithm == "ECDSA-SHA256"]
    assert len(sig) == 1
    assert sig[0].quantum_vulnerable and sig[0].security_bits is None
    emitted = {a.bom_ref() for a in assets}
    cert = next(a for a in assets if a.asset_type == "certificate")
    assert dict(cert.refs)["signatureAlgorithm"] in emitted


def test_leaf_only_rsa2048_names_the_signature_algorithm():
    _, findings = _evaluate(make_chain("rsa2048"))
    assert "signature RSA-SHA256 (classical-interim)" in findings[0].detail
    assert "1.2.840.113549.1.1.11" not in findings[0].detail


def test_signature_with_issuer_still_uses_the_issuer_key():
    _, findings = _evaluate(make_chain("p256", "p384"))
    leaf_line = findings[0].detail.split("; ")[0]
    assert "signature P-384 (classical-interim)" in leaf_line
    assert "ECDSA-SHA256" not in leaf_line


def test_leaf_only_p384_keeps_004_at_low():
    _, findings = _evaluate(make_chain("p384"))
    finding = convert(findings[0], RuleRegistry(), SeverityPolicy.default())
    assert finding is not None
    assert finding.severity is Severity.LOW
