"""Tests for HTML, SARIF, JSON and terminal renderers."""
from __future__ import annotations

import json
import sys
import types
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import jsonschema
import responses
from requests.exceptions import ConnectionError as RequestsConnectionError

from sentinel.core import Finding, ScanResult, Severity
from sentinel.modules.config import ConfigScanner
from sentinel.modules.container import ContainerScanner
from sentinel.modules.probe import ProbeScanner
from sentinel.report import html as html_report
from sentinel.report import sarif as sarif_report
from sentinel.report import terminal as terminal_report
from sentinel.rules import RuleRegistry

_SARIF_SCHEMA = (
    Path(__file__).resolve().parents[1] / "fixtures" / "schemas" / "sarif-schema-2.1.0.json"
)
_SCAN_TIME = datetime(2026, 12, 4, 1, 2, 3, tzinfo=timezone.utc)


class _StubAsset:
    """Stands in for a cryptographic asset; the renderers only call to_dict()."""

    def to_dict(self):
        return {"bom_ref": "asset-1", "name": "stub"}


def _make_result(module: str = "config", target: str = "test.json") -> ScanResult:
    return ScanResult(module=module, target=target)


def _make_finding(
    rule_id: str = "CFG-001",
    severity: Severity = Severity.HIGH,
    title: str = "Test finding",
    detail: str = "Detail text.",
    location: str = "test.json",
    remediation: str = "Fix it.",
    reference: str = "https://checklist.helixar.ai#auth-001",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=title,
        detail=detail,
        location=location,
        remediation=remediation,
        reference=reference,
    )


# ── Terminal renderer ──────────────────────────────────────────────────────

class TestTerminalRenderer:
    def test_plain_output_is_string(self):
        r = _make_result()
        output = terminal_report.render_to_string([r])
        assert isinstance(output, str)
        assert len(output) > 0

    def test_empty_results_shows_no_findings(self):
        r = _make_result()
        output = terminal_report.render_to_string([r])
        assert "No findings" in output

    def test_findings_appear_in_output(self):
        r = _make_result()
        r.add_finding(_make_finding())
        output = terminal_report.render_to_string([r])
        assert "CFG-001" in output
        assert "Test finding" in output

    def test_helixar_footer_present(self):
        output = terminal_report.render_to_string([_make_result()])
        assert "helixar" in output.lower()

    def test_multiple_results_rendered(self):
        r1 = _make_result("config", "a.json")
        r2 = _make_result("probe", "https://example.com")
        r1.add_finding(_make_finding("CFG-001", Severity.CRITICAL))
        r2.add_finding(_make_finding("PRB-003", Severity.HIGH))
        output = terminal_report.render_to_string([r1, r2])
        assert "CFG-001" in output
        assert "PRB-003" in output
        assert "config" in output
        assert "probe" in output

    def test_severity_counts_in_summary(self):
        r = _make_result()
        r.add_finding(_make_finding("CFG-001", Severity.CRITICAL))
        r.add_finding(_make_finding("CFG-004", Severity.HIGH))
        output = terminal_report.render_to_string([r])
        assert "CRITICAL" in output
        assert "HIGH" in output


# ── HTML renderer ──────────────────────────────────────────────────────────

class TestHTMLRenderer:
    def test_returns_string(self):
        output = html_report.render([_make_result()])
        assert isinstance(output, str)

    def test_valid_html_structure(self):
        output = html_report.render([_make_result()])
        assert "<!DOCTYPE html>" in output
        assert "<html" in output
        assert "</html>" in output

    def test_finding_appears_in_report(self):
        r = _make_result()
        r.add_finding(_make_finding(title="Critical Auth Issue"))
        output = html_report.render([r])
        assert "Critical Auth Issue" in output
        assert "CFG-001" in output

    def test_empty_results_shows_clean(self):
        output = html_report.render([_make_result()])
        assert "No findings" in output

    def test_helixar_footer_in_html(self):
        output = html_report.render([_make_result()])
        assert "helixar.ai" in output

    def test_severity_badge_in_html(self):
        r = _make_result()
        r.add_finding(_make_finding("CFG-001", Severity.CRITICAL))
        output = html_report.render([r])
        assert "CRITICAL" in output


# ── SARIF renderer ─────────────────────────────────────────────────────────

class TestSARIFRenderer:
    def test_sarif_returns_dict(self):
        sarif = sarif_report.render_sarif([_make_result()])
        assert isinstance(sarif, dict)

    def test_sarif_has_version(self):
        sarif = sarif_report.render_sarif([_make_result()])
        assert sarif["version"] == "2.1.0"

    def test_sarif_has_runs(self):
        sarif = sarif_report.render_sarif([_make_result()])
        assert "runs" in sarif
        assert len(sarif["runs"]) == 1

    def test_sarif_finding_maps_correctly(self):
        r = _make_result()
        r.add_finding(_make_finding("CFG-001", Severity.CRITICAL))
        sarif = sarif_report.render_sarif([r])
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["ruleId"] == "CFG-001"
        assert results[0]["level"] == "error"

    def test_sarif_empty_results(self):
        sarif = sarif_report.render_sarif([_make_result()])
        assert sarif["runs"][0]["results"] == []

    def test_json_renderer_returns_dict(self):
        data = sarif_report.render_json([_make_result()])
        assert isinstance(data, dict)
        assert "results" in data
        assert "sentinel_version" in data

    def test_json_renderer_findings(self):
        r = _make_result()
        r.add_finding(_make_finding("CFG-004", Severity.HIGH))
        data = sarif_report.render_json([r])
        findings = data["results"][0]["findings"]
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "CFG-004"

    def test_sarif_help_uri_format(self):
        r = _make_result()
        r.add_finding(_make_finding(reference="https://checklist.helixar.ai#auth-001"))
        sarif = sarif_report.render_sarif([r])
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert rules[0]["helpUri"] == "https://checklist.helixar.ai#auth-001"

    def test_json_renderer_empty(self):
        data = sarif_report.render_json([])
        assert data["results"] == []


# ── Rule versions, properties and determinism ──────────────────────────────

class TestSarifExtensions:
    def test_sarif_carries_rule_version_and_properties(self):
        r = _make_result()
        f = _make_finding()
        f.rule_version = "3"
        f.properties = {"fingerprint": "sha256:abc", "group": "x25519"}
        r.add_finding(f)
        res = sarif_report.render_sarif([r])["runs"][0]["results"][0]
        assert res["properties"] == {
            "ruleVersion": "3",
            "fingerprint": "sha256:abc",
            "group": "x25519",
        }
        assert list(res["partialFingerprints"]) == ["sentinelFindingHash/v1"]
        assert len(res["partialFingerprints"]["sentinelFindingHash/v1"]) == 64

    def test_partial_fingerprint_depends_on_fingerprint_property(self):
        def digest(fingerprint: str) -> str:
            r = _make_result()
            f = _make_finding()
            f.properties = {"fingerprint": fingerprint}
            r.add_finding(f)
            res = sarif_report.render_sarif([r])["runs"][0]["results"][0]
            return res["partialFingerprints"]["sentinelFindingHash/v1"]

        assert digest("sha256:a") != digest("sha256:b")
        assert digest("sha256:a") == digest("sha256:a")

    def test_sarif_and_json_deterministic_with_scan_time(self):
        r = _make_result()
        r.add_finding(_make_finding())
        r.assets.append(_StubAsset())
        r.metadata = {"scope": {"b": 1, "a": 2}}
        results = [r]
        assert sarif_report.render_sarif_string(
            results, scan_time=_SCAN_TIME
        ) == sarif_report.render_sarif_string(results, scan_time=_SCAN_TIME)
        assert sarif_report.render_json_string(
            results, scan_time=_SCAN_TIME
        ) == sarif_report.render_json_string(results, scan_time=_SCAN_TIME)
        assert html_report.render(results, scan_time=_SCAN_TIME) == html_report.render(
            results, scan_time=_SCAN_TIME
        )

    def test_scan_time_is_used_in_every_format(self):
        r = _make_result()
        sarif = sarif_report.render_sarif([r], scan_time=_SCAN_TIME)
        assert sarif["runs"][0]["invocations"][0]["startTimeUtc"] == _SCAN_TIME.isoformat()
        data = sarif_report.render_json([r], scan_time=_SCAN_TIME)
        assert data["generated_at"] == _SCAN_TIME.isoformat()
        assert "2026-12-04 01:02 UTC" in html_report.render([r], scan_time=_SCAN_TIME)

    def test_json_output_keys_are_sorted(self):
        r = _make_result()
        r.add_finding(_make_finding())
        for text in (
            sarif_report.render_json_string([r], scan_time=_SCAN_TIME),
            sarif_report.render_sarif_string([r], scan_time=_SCAN_TIME),
        ):
            assert text == json.dumps(json.loads(text), indent=2, sort_keys=True)

    def test_json_carries_rule_version_properties_metadata_assets(self):
        r = _make_result()
        f = _make_finding()
        f.rule_version = "2"
        f.properties = {"k": "v"}
        r.add_finding(f)
        r.assets.append(_StubAsset())
        r.metadata = {"incomplete": ["host: boom"]}
        entry = sarif_report.render_json([r], scan_time=_SCAN_TIME)["results"][0]
        assert entry["findings"][0]["rule_version"] == "2"
        assert entry["findings"][0]["properties"] == {"k": "v"}
        assert entry["metadata"] == {"incomplete": ["host: boom"]}
        assert entry["assets"] == [{"bom_ref": "asset-1", "name": "stub"}]

    def test_run_properties_lists_each_result(self):
        a = _make_result("pq", "https://b.example")
        a.metadata = {"scope": "b"}
        b = _make_result("pq", "https://a.example")
        b.metadata = {"scope": "a"}
        run = sarif_report.render_sarif([a, b], scan_time=_SCAN_TIME)["runs"][0]
        assert run["properties"]["results"] == [
            {"module": "pq", "target": "https://a.example", "metadata": {"scope": "a"}},
            {"module": "pq", "target": "https://b.example", "metadata": {"scope": "b"}},
        ]

    def test_incomplete_marks_execution_unsuccessful(self):
        ok = _make_result("config", "a.json")
        bad = _make_result("pq", "https://x.example")
        bad.metadata = {"incomplete": ["https://x.example: handshake timed out", "second"]}
        inv = sarif_report.render_sarif([ok, bad])["runs"][0]["invocations"][0]
        assert inv["executionSuccessful"] is False
        texts = [n["message"]["text"] for n in inv["toolExecutionNotifications"]]
        assert texts == ["https://x.example: handshake timed out", "second"]

    def test_complete_run_is_successful_without_notifications(self):
        inv = sarif_report.render_sarif([_make_result()])["runs"][0]["invocations"][0]
        assert inv["executionSuccessful"] is True
        assert "toolExecutionNotifications" not in inv

    def test_notifications_are_warnings_and_do_not_fail_the_run(self):
        r = _make_result("pq", "https://x.example")
        r.metadata = {"notifications": ["chain for x.example did not verify: expired"]}
        inv = sarif_report.render_sarif([r])["runs"][0]["invocations"][0]
        assert inv["executionSuccessful"] is True
        assert inv["toolExecutionNotifications"] == [
            {
                "level": "warning",
                "message": {"text": "chain for x.example did not verify: expired"},
            }
        ]

    def test_sarif_rule_entry_from_registry_not_first_finding(self):
        registry = RuleRegistry()
        rule = registry.by_id("CFG-001")
        r = _make_result()
        r.add_finding(
            _make_finding("CFG-001", Severity.LOW, title="Locally altered", detail="Per-finding.")
        )
        driver = sarif_report.render_sarif([r], rules=registry)["runs"][0]["tool"]["driver"]
        entry = driver["rules"][0]
        assert entry["id"] == "CFG-001"
        assert entry["shortDescription"]["text"] == rule.title
        assert entry["fullDescription"]["text"] == rule.rationale
        assert entry["defaultConfiguration"]["level"] == "error"
        assert entry["properties"]["security-severity"] == "9.5"

    def test_security_severity_mapping(self):
        r = _make_result()
        for rule_id in ("SEN-PQ-001", "SEN-PQ-003", "SEN-PQ-004", "SEN-PQ-005", "SEN-PQ-008"):
            r.add_finding(_make_finding(rule_id, Severity.INFO))
        driver = sarif_report.render_sarif([r])["runs"][0]["tool"]["driver"]
        scores = {e["id"]: e["properties"]["security-severity"] for e in driver["rules"]}
        assert scores == {
            "SEN-PQ-001": "7.5",
            "SEN-PQ-003": "2.0",
            "SEN-PQ-004": "5.0",
            "SEN-PQ-005": "0.0",
            "SEN-PQ-008": "9.5",
        }

    def test_unregistered_rule_id_falls_back_to_finding(self):
        r = _make_result("probe", "http://x")
        r.add_finding(
            _make_finding("PRB-ERR", Severity.INFO, title="Endpoint unreachable", reference="")
        )
        entry = sarif_report.render_sarif([r])["runs"][0]["tool"]["driver"]["rules"][0]
        assert entry["id"] == "PRB-ERR"
        assert entry["shortDescription"]["text"] == "Endpoint unreachable"
        assert entry["defaultConfiguration"]["level"] == "none"
        assert entry["helpUri"] == "https://checklist.helixar.ai#prb-err"

    def test_remediation_in_rule_help(self):
        registry = RuleRegistry()
        rule = registry.by_id("CFG-001")
        r = _make_result()
        r.add_finding(_make_finding("CFG-001", remediation="Per-finding remediation."))
        run = sarif_report.render_sarif([r], rules=registry)["runs"][0]
        assert run["tool"]["driver"]["rules"][0]["help"]["text"] == rule.remediation
        assert "fixes" not in run["results"][0]


# ── Existing modules ───────────────────────────────────────────────────────

def _config_result(tmp_path: Path) -> ScanResult:
    path = tmp_path / "server.json"
    path.write_text(json.dumps({"api_key": "hunter2hunter2", "debug": True}))
    return ConfigScanner().scan(path)


def _probe_unreachable() -> ScanResult:
    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.GET,
            "http://mcp.example.test/",
            body=RequestsConnectionError("refused"),
        )
        return ProbeScanner().scan("http://mcp.example.test/")


def _probe_reachable() -> ScanResult:
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(
            responses.GET,
            "http://mcp.example.test/",
            status=200,
            headers={"Server": "nginx/1.25.3"},
        )
        rsps.add(responses.GET, "http://mcp.example.test/tools/list", status=200)
        rsps.add(
            responses.GET,
            "http://mcp.example.test/nonexistent-sentinel-probe-12345",
            status=500,
            body="Traceback (most recent call last)",
        )
        return ProbeScanner().scan("http://mcp.example.test/")


def _container_missing() -> ScanResult:
    def _raise(_target):
        raise RuntimeError("not found")

    client = types.SimpleNamespace(
        containers=types.SimpleNamespace(get=_raise),
        images=types.SimpleNamespace(get=_raise),
    )
    fake_docker = types.ModuleType("docker")
    fake_docker.from_env = lambda: client  # type: ignore[attr-defined]
    with mock.patch.dict(sys.modules, {"docker": fake_docker}):
        return ContainerScanner().scan("no-such-target")


class TestExistingModules:
    def test_existing_modules_sarif_validates_2_1_0(self, tmp_path):
        results = [
            _config_result(tmp_path),
            _probe_reachable(),
            _probe_unreachable(),
            _container_missing(),
        ]
        assert all(r.findings for r in results)
        sarif = sarif_report.render_sarif(results, scan_time=_SCAN_TIME)
        schema = json.loads(_SARIF_SCHEMA.read_text())
        jsonschema.Draft202012Validator(schema).validate(sarif)

    def test_existing_modules_set_rule_version(self, tmp_path):
        config = _config_result(tmp_path)
        probe = _probe_unreachable()
        container = _container_missing()
        registry = RuleRegistry()
        assert config.findings
        for f in config.findings:
            assert f.rule_version == registry.by_id(f.rule_id).version
        assert [f.rule_id for f in probe.findings] == ["PRB-ERR"]
        assert probe.findings[0].rule_version == "1"
        assert [f.rule_id for f in container.findings] == ["CTR-ERR"]
        assert container.findings[0].rule_version == "1"


class TestCliWriteOutput:
    def test_write_output_threads_scan_time(self, tmp_path):
        from sentinel.cli import _write_output

        out = tmp_path / "report.json"
        _write_output([_make_result()], "json", str(out), _SCAN_TIME)
        assert json.loads(out.read_text())["generated_at"] == _SCAN_TIME.isoformat()
        out_sarif = tmp_path / "report.sarif"
        _write_output([_make_result()], "sarif", str(out_sarif), _SCAN_TIME)
        sarif = json.loads(out_sarif.read_text())
        assert sarif["runs"][0]["invocations"][0]["startTimeUtc"] == _SCAN_TIME.isoformat()
