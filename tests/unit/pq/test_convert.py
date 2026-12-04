"""Tests for PqFinding to Finding conversion and the severity policy."""
import pytest

from sentinel.core import Finding, Severity
from sentinel.pq.assets import PqFinding
from sentinel.pq.classify import (
    SeverityPolicy,
    Usage,
    classify_jose_alg,
    classify_public_key,
    classify_tls_group,
)
from sentinel.pq.convert import convert
from sentinel.rules import RuleRegistry

SIG = Usage.SIGNATURE


@pytest.fixture(scope="module")
def rules():
    return RuleRegistry()


@pytest.fixture
def policy():
    return SeverityPolicy.default()


def _pf(key, *classes, props=None, location="https://a.example/"):
    return PqFinding(key, "detail", location, tuple(classes), dict(props or {}))


def test_convert_drops_policy_pass(rules, policy):
    hybrid = classify_tls_group("X25519MLKEM768")
    pq = classify_public_key("ML-DSA", "ML-DSA-65", SIG)
    assert convert(_pf("pq_004", hybrid, pq), rules, policy) is None
    assert convert(_pf("pq_007", pq), rules, policy) is None
    assert convert(_pf("pq_004"), rules, policy) is None


def test_policy_drives_004_006_007_only(rules, policy):
    assert {r.check_key for r in rules.by_module("pq") if r.severity_source == "policy"} == {
        "pq_004",
        "pq_006",
        "pq_007",
    }
    deprecated = classify_public_key("RSA", 1024, SIG)
    # Policy rules follow the classification.
    assert convert(_pf("pq_004", deprecated), rules, policy).severity == Severity.HIGH
    assert convert(_pf("pq_007", deprecated), rules, policy).severity == Severity.HIGH
    # Fixed rules keep the catalogue default whatever the classification says.
    for key in ("pq_001", "pq_002", "pq_003", "pq_005", "pq_009", "pq_010", "pq_err"):
        f = convert(_pf(key, deprecated), rules, policy)
        assert f.severity == rules.by_check_key(key).severity, key
    assert convert(_pf("pq_008", deprecated), rules, policy).severity == Severity.CRITICAL


def test_policy_severity_is_the_worst_classification(rules, policy):
    p384 = classify_public_key("EC", "P-384", SIG)
    p256 = classify_public_key("EC", "P-256", SIG)
    pq = classify_public_key("ML-DSA", "ML-DSA-65", SIG)
    assert convert(_pf("pq_006", p384, p256, pq), rules, policy).severity == Severity.MEDIUM


def test_pq_006_falls_back_to_rule_default_when_all_pass(rules, policy):
    pq = classify_public_key("ML-DSA", "ML-DSA-65", SIG)
    unknown = classify_jose_alg("XYZ-1")
    f = convert(_pf("pq_006", pq, unknown), rules, policy)
    assert f is not None
    assert f.severity == rules.by_check_key("pq_006").severity
    assert convert(_pf("pq_006"), rules, policy).severity == Severity.MEDIUM


def test_custom_policy_changes_policy_rules_only(rules, tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("classical-interim: high\n")
    policy = SeverityPolicy.load(p)
    p384 = classify_public_key("EC", "P-384", SIG)
    assert convert(_pf("pq_004", p384), rules, policy).severity == Severity.HIGH
    assert convert(_pf("pq_003", p384), rules, policy).severity == Severity.LOW


def test_convert_008_public_material_info(rules, policy):
    private = convert(_pf("pq_008", props={"material": "private"}), rules, policy)
    public = convert(_pf("pq_008", props={"material": "public"}), rules, policy)
    assert private.severity == Severity.CRITICAL
    assert public.severity == Severity.INFO
    assert public.rule_id == "SEN-PQ-008"


def test_material_public_only_affects_008(rules, policy):
    f = convert(_pf("pq_009", props={"material": "public"}), rules, policy)
    assert f.severity == Severity.LOW


def test_converted_finding_fields(rules, policy):
    c = classify_public_key("RSA", 2048, SIG)
    f = convert(_pf("pq_004", c, props={"role": "target"}), rules, policy, "endpoint")
    rule = rules.by_check_key("pq_004")
    assert isinstance(f, Finding)
    assert f.rule_id == "SEN-PQ-004"
    assert f.title == rule.title
    assert f.detail == "detail"
    assert f.location == "https://a.example/"
    assert f.remediation == rule.remediation
    assert f.rule_version == rule.version
    assert f.reference == f"https://checklist.helixar.ai#{rule.reference}"
    assert f.properties == {
        "role": "target",
        "catalogue_version": rules.catalogue_version,
        "class": "classical-priority",
        "location_kind": "endpoint",
    }


def test_class_property_is_the_worst_class(rules, policy):
    dep = classify_public_key("RSA", 1024, SIG)
    interim = classify_public_key("EC", "P-384", SIG)
    pq = classify_public_key("ML-DSA", "ML-DSA-65", SIG)
    assert convert(_pf("pq_004", pq, interim, dep), rules, policy).properties["class"] == (
        "deprecated"
    )
    assert convert(_pf("pq_003", pq, interim), rules, policy).properties["class"] == (
        "classical-interim"
    )


def test_location_kind_and_class_omitted_when_not_applicable(rules, policy):
    f = convert(_pf("pq_005"), rules, policy)
    assert "location_kind" not in f.properties
    assert "class" not in f.properties
    assert f.properties["catalogue_version"] == rules.catalogue_version


def test_convert_does_not_mutate_input_properties(rules, policy):
    props = {"role": "target"}
    convert(_pf("pq_005", props=props), rules, policy, "endpoint")
    assert props == {"role": "target"}


def test_unknown_check_key_is_an_error(rules, policy):
    with pytest.raises(ValueError):
        convert(_pf("pq_999"), rules, policy)
