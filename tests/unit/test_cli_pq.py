"""CLI wiring for the pq module: options, dispatch, SARIF locations and the scope summary."""
import json
import re
from pathlib import Path

import pytest
import responses
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jsonschema import Draft7Validator

from sentinel.cli import cli
from sentinel.core import Finding, ScanResult, Severity
from sentinel.modules.config import ConfigScanner
from sentinel.pq import PqScanner
from sentinel.report import html as html_report
from sentinel.report import sarif as sarif_report
from sentinel.report import terminal as terminal_report
from tests.fixtures.configs import INSECURE_CONFIG
from tests.unit.pq.helpers import FakeBackend, failed_attempt, probe_result

SCHEMAS = Path(__file__).resolve().parent.parent / "fixtures" / "schemas"
TARGET = "https://mcp.example/"
HINT = "go install github.com/Helixar-AI/sentinel/tools/tlsprobe/cmd/sentinel-tlsprobe@v0.1.0"

SCOPE = {
    "checked": ["Highest TLS version each probed host accepts"],
    "not_checked": ["Source code", "Any request that needs credentials"],
    "does_not_prove": ["Results show what this machine observed at scan time"],
}


def _finding(rule_id, severity, location, kind, **properties):
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=f"title {rule_id}",
        detail=f"detail {rule_id}",
        location=location,
        rule_version="1",
        properties={"location_kind": kind, **properties},
    )


def _canned_endpoint(scope=None):
    return ScanResult(
        module="pq",
        target=TARGET,
        findings=[
            _finding("SEN-PQ-002", Severity.HIGH, "https://mcp.example:443/", "endpoint"),
            _finding("SEN-PQ-005", Severity.INFO, "https://mcp.example:443/", "endpoint"),
        ],
        metadata={
            "backend": {"name": "fake-backend", "version": "0"},
            "sentinel_version": "0",
            "incomplete": [],
            "notifications": [],
            "truncated": [],
            "scope": SCOPE if scope is None else scope,
        },
    )


def _canned_config(json_path="a.private_key"):
    return ScanResult(
        module="pq",
        target="mcp.json",
        findings=[
            _finding(
                "SEN-PQ-008", Severity.CRITICAL, "mcp.json", "file", json_path=json_path
            )
        ],
        metadata={
            "backend": {"name": "pyca/cryptography", "version": "0"},
            "incomplete": [],
            "scope": SCOPE,
        },
    )


@pytest.fixture
def stub_pq(monkeypatch):
    """Replace PqScanner with a stub that returns canned results."""
    calls = {"config": [], "endpoint": [], "require_backend": 0, "init": []}

    class StubPq:
        def __init__(self, *args, **kwargs):
            calls["init"].append(kwargs)

        def require_backend(self):
            calls["require_backend"] += 1

        def scan_endpoint(self, endpoint, timeout=10):
            calls["endpoint"].append(endpoint)
            return _canned_endpoint()

        def scan_config(self, path):
            calls["config"].append(Path(path))
            return _canned_config()

    monkeypatch.setattr("sentinel.pq.PqScanner", StubPq)
    return calls


def _invoke(*args):
    return CliRunner().invoke(cli, ["scan", *args])


def _write(tmp_path, name, doc):
    path = tmp_path / name
    path.write_text(json.dumps(doc))
    return path


def _rule_ids(path):
    doc = json.loads(Path(path).read_text())
    return sorted(f["rule_id"] for r in doc["results"] for f in r["findings"])


def test_target_alias_writes_sarif_and_cbom_and_scope(stub_pq, tmp_path):
    sarif, cbom = tmp_path / "out.sarif", tmp_path / "out.cdx.json"
    args = ["--modules", "pq", "--target", TARGET, "--sarif", str(sarif), "--cbom", str(cbom)]
    high = _invoke(*args)
    assert high.exit_code == 1
    assert "Scope" in high.output
    assert _invoke(*args, "--fail-on", "critical").exit_code == 0
    assert stub_pq["endpoint"] == [TARGET, TARGET]
    assert stub_pq["require_backend"] >= 1
    assert json.loads(sarif.read_text())["version"] == "2.1.0"
    assert json.loads(cbom.read_text())["bomFormat"] == "CycloneDX"


def test_default_modules_unchanged(tmp_path):
    path = _write(tmp_path, "c.json", INSECURE_CONFIG)
    expected = sorted(f.rule_id for f in ConfigScanner().scan(path).findings)
    out = tmp_path / "scan.json"
    result = _invoke("--config", str(path), "--format", "json", "--output", str(out))
    assert result.exit_code in (0, 1)
    assert _rule_ids(out) == expected


def test_cbom_without_pq_usage_error(tmp_path):
    path = _write(tmp_path, "c.json", INSECURE_CONFIG)
    result = _invoke("--config", str(path), "--cbom", str(tmp_path / "x.json"))
    assert result.exit_code == 2
    assert "requires the pq module" in result.output
    assert not (tmp_path / "x.json").exists()


def test_unknown_module_usage_error(tmp_path):
    path = _write(tmp_path, "c.json", INSECURE_CONFIG)
    result = _invoke("--config", str(path), "--modules", "config,bogus")
    assert result.exit_code == 2
    assert "bogus" in result.output


def test_discover_without_pq_usage_error():
    result = _invoke("--discover")
    assert result.exit_code == 2
    assert "requires the pq module" in result.output


def test_missing_helper_exit_2_with_hint(monkeypatch, tmp_path):
    monkeypatch.delenv("SENTINEL_TLSPROBE", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))
    result = _invoke("--modules", "pq", "--target", TARGET)
    assert result.exit_code == 2
    assert HINT in result.output


def test_bad_policy_file_exit_2(tmp_path):
    config = _write(tmp_path, "c.json", {"a": "b"})
    policy = tmp_path / "policy.yaml"
    policy.write_text("- not\n- a mapping\n")
    result = _invoke("--modules", "pq", "--config", str(config), "--pq-policy", str(policy))
    assert result.exit_code == 2
    assert "must be a mapping" in result.output


def test_config_and_pq_cfg002_skips_pq_path(stub_pq, tmp_path):
    doc = {"a": {"private_key": "k-one"}, "b": {"api_key": "x1"}}
    path = _write(tmp_path, "c.json", doc)

    def cfg002(*modules):
        out = tmp_path / f"{'-'.join(modules)}.json"
        result = _invoke(
            "--modules", ",".join(modules), "--config", str(path),
            "--fail-on", "critical", "--format", "json", "--output", str(out),
        )
        assert result.exit_code in (0, 1)
        found = [
            f
            for r in json.loads(out.read_text())["results"]
            for f in r["findings"]
            if f["rule_id"] == "CFG-002"
        ]
        assert len(found) == 1
        return found[0]["properties"]["json_path"]

    assert cfg002("config") == "a.private_key"
    assert cfg002("pq", "config") == "b.api_key"
    assert stub_pq["config"] == [path]


def _sarif_for(results):
    return sarif_report.render_sarif(results)


def _uris(doc):
    return [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in doc["runs"][0]["results"]
    ]


def test_sarif_endpoint_location_is_valid_uri_with_logical_location():
    cases = [
        ("https://mcp.example/mcp", "https://mcp.example:443/", "mcp.example:443"),
        (
            "https://auth.example/.well-known/openid-configuration",
            "https://auth.example:443/",
            "auth.example:443",
        ),
        (
            "https://[2001:db8::1]:8443/jwks",
            "https://[2001:db8::1]:8443/",
            "[2001:db8::1]:8443",
        ),
        ("http://plain.example/mcp", "http://plain.example:80/", "plain.example:80"),
    ]
    result = ScanResult(
        module="pq",
        target=TARGET,
        findings=[_finding("SEN-PQ-002", Severity.HIGH, loc, "endpoint") for loc, _, _ in cases],
    )
    validator = Draft7Validator(
        json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text()),
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )
    for anchor, expected in ((None, "README.md"), ("docs/x.md", "docs/x.md")):
        doc = sarif_report.render_sarif([result], sarif_anchor=anchor)
        assert _uris(doc) == [expected] * len(cases)
        assert not any(re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", uri) for uri in _uris(doc))
        for (_, endpoint, name), sarif_result in zip(cases, doc["runs"][0]["results"]):
            location = sarif_result["locations"][0]
            assert location["logicalLocations"] == [{"name": name, "kind": "resource"}]
            assert sarif_result["properties"]["endpoint"] == endpoint
            assert sarif_result["message"]["text"] == f"{endpoint}: detail SEN-PQ-002"
        assert list(validator.iter_errors(doc)) == []
    # The finding's own location is untouched, and distinct endpoints stay distinct alerts.
    assert result.findings[0].location == "https://mcp.example/mcp"
    fingerprints = {
        r["partialFingerprints"]["sentinelFindingHash/v1"] for r in doc["runs"][0]["results"]
    }
    assert len(fingerprints) == len(cases)


def test_sarif_endpoint_message_not_prefixed_when_it_names_the_host():
    finding = _finding("SEN-PQ-002", Severity.HIGH, "https://mcp.example/mcp", "endpoint")
    finding.detail = "mcp.example does not offer hybrid key exchange"
    doc = sarif_report.render_sarif([ScanResult(module="pq", target=TARGET, findings=[finding])])
    assert doc["runs"][0]["results"][0]["message"]["text"] == finding.detail


def test_sarif_anchor_threaded_to_format_sarif_and_side_output(stub_pq, tmp_path):
    side = tmp_path / "side.sarif"
    out = tmp_path / "out.sarif"
    result = _invoke(
        "--modules", "pq", "--target", TARGET, "--format", "sarif", "--output", str(out),
        "--sarif", str(side), "--sarif-anchor", "docs/x.md", "--fail-on", "critical",
    )
    assert result.exit_code == 0
    for path in (out, side):
        assert set(_uris(json.loads(path.read_text()))) == {"docs/x.md"}
    default = tmp_path / "default.sarif"
    assert _invoke(
        "--modules", "pq", "--target", TARGET, "--sarif", str(default), "--fail-on", "critical"
    ).exit_code == 0
    assert set(_uris(json.loads(default.read_text()))) == {"README.md"}


def test_rich_and_plain_both_print_scope(capsys, monkeypatch):
    # A terminal-like console: Rich highlights bracket characters in its output
    # unless highlighting is off, which would split the literal text.
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.delenv("NO_COLOR", raising=False)
    result = _canned_endpoint(
        scope={
            "checked": ["Checked item [red]not markup[/red]"],
            "not_checked": ["Not checked item"],
            "does_not_prove": ["Does not prove item"],
        }
    )
    result.metadata["incomplete"] = ["https://auth.example:443/: handshake timed out"]
    plain = terminal_report.render_to_string([result])
    terminal_report._render_rich([result])
    rich_out = capsys.readouterr().out
    page = html_report.render([result])
    for text in (plain, rich_out, page):
        assert "Scope" in text
        assert "Checked item" in text
        assert "Not checked item" in text
        assert "Does not prove item" in text
        assert "fake-backend" in text
        assert "Incomplete" in text
    assert "[red]not markup[/red]" in plain
    assert "[red]not markup[/red]" in rich_out


def test_existing_module_locations_unchanged(tmp_path):
    locations = [
        ("config", str(tmp_path / "c.json")),
        ("probe", "http://example.test/mcp"),
        ("probe", "example.test:443"),
        ("container", "nginx:1.25"),
    ]
    results = [
        ScanResult(
            module=module,
            target=location,
            findings=[Finding("X-1", Severity.LOW, "t", "d", location)],
        )
        for module, location in locations
    ]
    doc = _sarif_for(results)
    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in doc["runs"][0]["results"]
    ]
    assert uris == [location for _, location in locations]
    assert all("logicalLocations" not in r["locations"][0] for r in doc["runs"][0]["results"])


PEM = (
    ec.generate_private_key(ec.SECP256R1())
    .private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    .decode()
)


@responses.activate
def test_pq_sarif_validates_2_1_0_with_format_checker(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "prod.env").write_text(f'SIGNING_KEY="{PEM}"\n')
    config = _write(
        tmp_path,
        "mcp.json",
        {"mcpServers": {"a": {"envFile": "prod.env", "env": {"K": PEM}}}},
    )
    responses.add(responses.GET, "https://93.184.216.34/mcp", status=200)
    backend = FakeBackend(
        {
            ("93.184.216.34", 443): probe_result(
                max_version="TLS1.2", hybrid_only=failed_attempt(), mixed=failed_attempt()
            )
        }
    )
    scanner = PqScanner(backend=backend)
    results = [
        scanner.scan_endpoint("https://93.184.216.34/mcp"),
        scanner.scan_config(Path("mcp.json")),
    ]
    assert config.exists()
    kinds = {f.properties["location_kind"] for r in results for f in r.findings}
    assert kinds == {"endpoint", "file", "envfile"}
    doc = _sarif_for(results)
    validator = Draft7Validator(
        json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text()),
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )
    assert list(validator.iter_errors(doc)) == []
    endpoint_locations = {
        (
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["logicalLocations"][0]["name"],
            r["properties"]["endpoint"],
        )
        for r in doc["runs"][0]["results"]
        if r["properties"]["location_kind"] == "endpoint"
    }
    assert endpoint_locations == {
        ("README.md", "93.184.216.34:443", "https://93.184.216.34:443/")
    }
    by_kind = {}
    for r in doc["runs"][0]["results"]:
        by_kind[r["properties"]["location_kind"]] = r
    file_result, env_result = by_kind["file"], by_kind["envfile"]
    assert file_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "mcp.json"
    env_location = env_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert env_location == "prod.env"
    assert env_result["properties"]["env_key"] == "SIGNING_KEY"
    assert "BEGIN" not in json.dumps(doc)


def test_explicit_config_parse_error_exit_2_without_source(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("marker-source-text: [unclosed\n")
    result = _invoke("--modules", "pq", "--config", str(path))
    assert result.exit_code == 2
    assert "parse error at line" in result.output
    assert "marker-source-text" not in result.output


def test_discovered_config_parse_error_skipped(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("APPDATA", raising=False)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    (work / "mcp.json").write_text(json.dumps({"mcpServers": {}}))
    (work / ".mcp.json").write_text("{")
    out = tmp_path / "out.json"
    result = _invoke("--modules", "pq", "--discover", "--format", "json", "--output", str(out))
    assert result.exit_code == 0
    assert "parse error at line" in result.output
    doc = json.loads(out.read_text())
    assert [Path(r["target"]).name for r in doc["results"]] == ["mcp.json"]
