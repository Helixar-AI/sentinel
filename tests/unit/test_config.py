"""25 tests for ConfigScanner."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from sentinel.cli import cli
from sentinel.core import ScanResult, Severity
from sentinel.modules.config import ConfigScanner, load_config
from tests.fixtures.configs import INSECURE_CONFIG, SECURE_CONFIG


def write_json(data: dict) -> Path:
    """Write dict as a JSON file and return its Path."""
    f = tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False)
    json.dump(data, f)
    f.flush()
    return Path(f.name)


class TestConfigScannerSetup:
    def test_scanner_initializes(self):
        scanner = ConfigScanner()
        assert scanner is not None
        assert scanner.rules is not None

    def test_scan_nonexistent_file_raises(self):
        scanner = ConfigScanner()
        with pytest.raises(FileNotFoundError):
            scanner.scan(Path("/tmp/does-not-exist-sentinel.json"))

    def test_scan_returns_scan_result(self):
        scanner = ConfigScanner()
        path = write_json(SECURE_CONFIG)
        result = scanner.scan(path)
        assert isinstance(result, ScanResult)
        assert result.module == "config"

    def test_scan_empty_config_has_findings(self):
        scanner = ConfigScanner()
        path = write_json({})
        result = scanner.scan(path)
        # Empty config should trigger several rules
        assert result.has_findings

    def test_findings_have_rule_id(self):
        scanner = ConfigScanner()
        path = write_json(INSECURE_CONFIG)
        result = scanner.scan(path)
        for finding in result.findings:
            assert finding.rule_id.startswith("CFG-")

    def test_findings_have_severity(self):
        scanner = ConfigScanner()
        path = write_json(INSECURE_CONFIG)
        result = scanner.scan(path)
        for finding in result.findings:
            assert isinstance(finding.severity, Severity)


class TestNoAuth:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_no_auth_detected(self):
        path = write_json({})
        result = self.scanner.scan(path)
        assert "CFG-001" in self.ids(result)

    def test_auth_present_clears_cfg001(self):
        path = write_json({"auth": {"scheme": "bearer"}})
        result = self.scanner.scan(path)
        assert "CFG-001" not in self.ids(result)

    def test_authentication_key_accepted(self):
        path = write_json({"authentication": {"scheme": "api_key"}})
        result = self.scanner.scan(path)
        assert "CFG-001" not in self.ids(result)


class TestPlaintextSecrets:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_plaintext_api_key_detected(self):
        path = write_json({"api_key": "sk-realvalue123"})
        result = self.scanner.scan(path)
        assert "CFG-002" in self.ids(result)

    def test_env_var_reference_not_flagged(self):
        path = write_json({"api_key": "${MY_API_KEY}"})
        result = self.scanner.scan(path)
        assert "CFG-002" not in self.ids(result)

    def test_no_secrets_no_cfg002(self):
        path = write_json({"host": "localhost", "port": 8080})
        result = self.scanner.scan(path)
        assert "CFG-002" not in self.ids(result)


class TestWildcardPermissions:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_string_wildcard_detected(self):
        path = write_json({"permissions": "*"})
        result = self.scanner.scan(path)
        assert "CFG-003" in self.ids(result)

    def test_list_wildcard_detected(self):
        path = write_json({"permissions": ["read", "*"]})
        result = self.scanner.scan(path)
        assert "CFG-003" in self.ids(result)

    def test_specific_permissions_no_cfg003(self):
        path = write_json({"permissions": ["read_resource", "call_tool"]})
        result = self.scanner.scan(path)
        assert "CFG-003" not in self.ids(result)


class TestRateLimiting:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_no_rate_limit_detected(self):
        path = write_json({})
        result = self.scanner.scan(path)
        assert "CFG-004" in self.ids(result)

    def test_rate_limit_present_no_cfg004(self):
        path = write_json({"rate_limit": {"requests_per_minute": 60}})
        result = self.scanner.scan(path)
        assert "CFG-004" not in self.ids(result)


class TestDebugMode:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_debug_true_detected(self):
        path = write_json({"debug": True})
        result = self.scanner.scan(path)
        assert "CFG-005" in self.ids(result)

    def test_debug_false_no_cfg005(self):
        path = write_json({"debug": False})
        result = self.scanner.scan(path)
        assert "CFG-005" not in self.ids(result)

    def test_no_debug_key_no_cfg005(self):
        path = write_json({})
        result = self.scanner.scan(path)
        assert "CFG-005" not in self.ids(result)


class TestTLS:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_no_tls_detected(self):
        path = write_json({})
        result = self.scanner.scan(path)
        assert "CFG-006" in self.ids(result)

    def test_tls_configured_no_cfg006(self):
        path = write_json({"tls": {"cert": "/path/to/cert.pem"}})
        result = self.scanner.scan(path)
        assert "CFG-006" not in self.ids(result)


class TestCORS:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_wildcard_cors_detected(self):
        path = write_json({"cors": {"allowed_origins": "*"}})
        result = self.scanner.scan(path)
        assert "CFG-007" in self.ids(result)

    def test_restricted_cors_no_cfg007(self):
        path = write_json({"cors": {"allowed_origins": ["https://app.example.com"]}})
        result = self.scanner.scan(path)
        assert "CFG-007" not in self.ids(result)


class TestTimeout:
    def setup_method(self):
        self.scanner = ConfigScanner()

    def ids(self, result: ScanResult) -> list:
        return [f.rule_id for f in result.findings]

    def test_no_timeout_detected(self):
        path = write_json({})
        result = self.scanner.scan(path)
        assert "CFG-010" in self.ids(result)

    def test_timeout_present_no_cfg010(self):
        path = write_json({"timeout_seconds": 30})
        result = self.scanner.scan(path)
        assert "CFG-010" not in self.ids(result)


class TestLoadConfig:
    def test_json_suffix_parsed_as_json(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text('{"a": {"b": 1}}')
        assert load_config(path) == {"a": {"b": 1}}

    @pytest.mark.parametrize("suffix", [".yaml", ".yml"])
    def test_yaml_suffix_parsed_as_yaml(self, tmp_path, suffix):
        path = tmp_path / f"c{suffix}"
        path.write_text("a:\n  b: 1\n")
        assert load_config(path) == {"a": {"b": 1}}

    def test_other_suffix_tries_json_then_yaml(self, tmp_path):
        as_json = tmp_path / "c.conf"
        as_json.write_text('{"a": 1}')
        as_yaml = tmp_path / "d.conf"
        as_yaml.write_text("a: 1\n")
        assert load_config(as_json) == {"a": 1}
        assert load_config(as_yaml) == {"a": 1}

    def test_empty_and_non_mapping_documents_give_empty_dict(self, tmp_path):
        empty = tmp_path / "e.yaml"
        empty.write_text("")
        listed = tmp_path / "l.json"
        listed.write_text("[1, 2]")
        assert load_config(empty) == {}
        assert load_config(listed) == {}

    def test_json_parse_error_names_line_only(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text('{\n  "marker-source-text": \n')
        with pytest.raises(ValueError) as excinfo:
            load_config(path)
        assert str(excinfo.value) == f"{path}: parse error at line 3"
        assert excinfo.value.__suppress_context__ is True

    def test_yaml_parse_error_names_line_only(self, tmp_path):
        path = tmp_path / "bad.yaml"
        path.write_text("ok: 1\nmarker-source-text: [unclosed\n")
        with pytest.raises(ValueError) as excinfo:
            load_config(path)
        assert str(excinfo.value).startswith(f"{path}: parse error at line ")
        assert "marker-source-text" not in str(excinfo.value)

    def test_other_suffix_parse_error(self, tmp_path):
        path = tmp_path / "bad.conf"
        path.write_text("a: [unclosed\n")
        with pytest.raises(ValueError, match="parse error at line"):
            load_config(path)

    def test_scanner_scan_uses_load_config_error(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{")
        with pytest.raises(ValueError, match="parse error at line"):
            ConfigScanner().scan(path)


class TestConfigParseErrorCli:
    def test_config_command_exits_2_with_message(self, tmp_path):
        path = tmp_path / "bad.yaml"
        path.write_text("marker-source-text: [unclosed\n")
        result = CliRunner().invoke(cli, ["config", str(path)])
        assert result.exit_code == 2
        assert f"{path}: parse error at line" in result.output
        assert "marker-source-text" not in result.output

    def test_scan_command_exits_2_with_message(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{")
        result = CliRunner().invoke(cli, ["scan", "--config", str(path)])
        assert result.exit_code == 2
        assert f"{path}: parse error at line" in result.output


class TestPlaintextSecretSkipPaths:
    def _scan(self, tmp_path, doc, **kwargs):
        path = tmp_path / "c.json"
        path.write_text(json.dumps(doc))
        result = ConfigScanner().scan(path, **kwargs)
        return [f for f in result.findings if f.rule_id == "CFG-002"]

    def test_cfg002_skip_paths_reports_next_secret(self, tmp_path):
        doc = {"a": {"private_key": "-----BEGIN X-----"}, "b": {"api_key": "x1"}}
        first = self._scan(tmp_path, doc)
        assert len(first) == 1 and first[0].properties["json_path"] == "a.private_key"
        skipped = self._scan(tmp_path, doc, skip_paths={"a.private_key"})
        assert len(skipped) == 1
        assert skipped[0].properties["json_path"] == "b.api_key"
        assert "b.api_key" in skipped[0].detail

    def test_cfg002_skip_paths_covering_every_secret_gives_no_finding(self, tmp_path):
        doc = {"a": {"private_key": "k"}}
        assert self._scan(tmp_path, doc, skip_paths={"a.private_key"}) == []

    def test_cfg002_records_json_path(self, tmp_path):
        found = self._scan(tmp_path, {"server": {"env": {"API_TOKEN": "abc123"}}})
        assert len(found) == 1
        assert found[0].properties == {"json_path": "server.env.API_TOKEN"}
