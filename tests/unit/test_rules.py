"""Tests for RuleRegistry."""
from sentinel.core import Severity
from sentinel.rules import RuleRegistry


class TestRuleRegistry:
    def setup_method(self):
        self.registry = RuleRegistry()

    def test_registry_loads_rules(self):
        assert len(self.registry) > 0

    def test_registry_total_rule_count(self):
        assert len(self.registry) == 37

    def test_by_id_found(self):
        rule = self.registry.by_id("CFG-001")
        assert rule is not None
        assert rule.id == "CFG-001"

    def test_by_id_not_found(self):
        rule = self.registry.by_id("DOES-NOT-EXIST")
        assert rule is None

    def test_by_check_key_found(self):
        rule = self.registry.by_check_key("no_auth")
        assert rule is not None
        assert rule.check_key == "no_auth"

    def test_by_check_key_not_found(self):
        rule = self.registry.by_check_key("nonexistent_key")
        assert rule is None

    def test_by_module_config(self):
        config_rules = self.registry.by_module("config")
        assert len(config_rules) == 10
        assert all(r.module == "config" for r in config_rules)

    def test_by_module_probe(self):
        probe_rules = self.registry.by_module("probe")
        assert len(probe_rules) == 8
        assert all(r.module == "probe" for r in probe_rules)

    def test_by_module_container(self):
        container_rules = self.registry.by_module("container")
        assert len(container_rules) == 8
        assert all(r.module == "container" for r in container_rules)

    def test_rule_has_required_fields(self):
        for rule in self.registry.all_rules:
            assert rule.id, f"Rule missing id: {rule}"
            assert rule.module, f"Rule missing module: {rule}"
            assert isinstance(rule.severity, Severity), f"Rule {rule.id} has bad severity"
            assert rule.check_key, f"Rule {rule.id} missing check_key"
            assert rule.title, f"Rule {rule.id} missing title"

    def test_all_check_keys_unique(self):
        check_keys = [r.check_key for r in self.registry.all_rules]
        assert len(check_keys) == len(set(check_keys)), "Duplicate check_keys found"


_PQ_RULES = {
    "SEN-PQ-001": ("pq_001", Severity.HIGH, "fixed"),
    "SEN-PQ-002": ("pq_002", Severity.HIGH, "fixed"),
    "SEN-PQ-003": ("pq_003", Severity.LOW, "fixed"),
    "SEN-PQ-004": ("pq_004", Severity.MEDIUM, "policy"),
    "SEN-PQ-005": ("pq_005", Severity.INFO, "fixed"),
    "SEN-PQ-006": ("pq_006", Severity.MEDIUM, "policy"),
    "SEN-PQ-007": ("pq_007", Severity.CRITICAL, "policy"),
    "SEN-PQ-008": ("pq_008", Severity.CRITICAL, "fixed"),
    "SEN-PQ-009": ("pq_009", Severity.LOW, "fixed"),
    "SEN-PQ-010": ("pq_010", Severity.INFO, "fixed"),
    "SEN-PQ-ERR": ("pq_err", Severity.INFO, "fixed"),
}


class TestPqCatalogue:
    def setup_method(self):
        self.registry = RuleRegistry()

    def test_pq_rules_loaded(self):
        ids = {r.id for r in self.registry.by_module("pq")}
        assert ids == set(_PQ_RULES)
        assert self.registry.catalogue_version == "2026.12.0"

    def test_pq_rule_defaults(self):
        for rule_id, (check_key, severity, source) in _PQ_RULES.items():
            rule = self.registry.by_id(rule_id)
            assert rule is not None, rule_id
            assert rule.check_key == check_key, rule_id
            assert rule.severity == severity, rule_id
            assert rule.severity_source == source, rule_id
            assert rule.version == "1", rule_id
