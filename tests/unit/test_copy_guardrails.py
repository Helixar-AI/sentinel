"""Copy guardrails: banned phrases must not appear in source, rules or rendered output.

Code comments and docstrings are in scope. The one allowlisted string is the
fixed negation used in the scope statement.
"""
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Tuple

from sentinel.core import Finding, ScanResult
from sentinel.pq.scanner import CONFIG_SCOPE, ENDPOINT_SCOPE, HTTP_SCOPE
from sentinel.report import html as html_report
from sentinel.report import sarif as sarif_report
from sentinel.report import terminal as terminal_report
from sentinel.rules import RuleRegistry

ROOT = Path(__file__).resolve().parents[2]

BANNED = (
    r"quantum[- ]?proof",
    r"quantum[- ]safe",
    r"cnsa 2\.0 compliant",
    r"first post-quantum agent delegation",
    r"helixar 360 (implements|supports|is) hdp-04",
    r"lattice[^.]{0,60}\b(broken|break)\b",
    r"post[- ]ai encryption",
    r"immutable",
    r"fail(s|ed|ing)?[- ]open",
    r"\b(is|are|has been|have been) broken\b",
)
_BANNED = [re.compile(pattern, re.IGNORECASE) for pattern in BANNED]
ALLOWED = "do not claim any algorithm is broken today"


def _hits(text: str) -> List[str]:
    """Banned patterns found in ``text`` once the allowlisted negation is removed."""
    remaining = re.sub(re.escape(ALLOWED), "", text, flags=re.IGNORECASE)
    return [pattern.pattern for pattern in _BANNED if pattern.search(remaining)]


def _source_files() -> Iterator[Path]:
    def visible(path: Path, base: Path) -> bool:
        return not any(part.startswith(".") for part in path.relative_to(base).parts)

    for path in sorted((ROOT / "sentinel").rglob("*.py")):
        yield path
    yield ROOT / "sentinel" / "rules" / "rules.yaml"
    tlsprobe = ROOT / "tools" / "tlsprobe"
    for path in sorted(tlsprobe.rglob("*.go")):
        if visible(path, tlsprobe):
            yield path
    yield tlsprobe / "README.md"
    for suffix in ("html", "j2", "jinja", "jinja2"):
        for path in sorted((ROOT / "sentinel").rglob(f"*.{suffix}")):
            yield path


def _canned_results() -> List[ScanResult]:
    """One result per scope statement, carrying every pq rule's catalogue copy."""
    registry = RuleRegistry()
    findings = [
        Finding(
            rule_id=rule.id,
            severity=rule.severity,
            title=rule.title,
            detail=rule.rationale,
            location="https://mcp.example:443/",
            remediation=rule.remediation,
            reference=rule.reference,
            rule_version=rule.version,
        )
        for rule in registry.by_module("pq")
    ]
    results = []
    for target, scope in (
        ("https://mcp.example/", ENDPOINT_SCOPE),
        ("http://mcp.example/", HTTP_SCOPE),
        ("mcp.json", CONFIG_SCOPE),
    ):
        results.append(
            ScanResult(
                module="pq",
                target=target,
                findings=list(findings),
                metadata={
                    "backend": {"name": "go-crypto-tls", "version": "0.1.0"},
                    "incomplete": [],
                    "notifications": [],
                    "scope": {key: list(values) for key, values in scope.items()},
                },
            )
        )
    return results


def _rendered_outputs() -> List[Tuple[str, str]]:
    results = _canned_results()
    when = datetime(2026, 12, 4, 9, 30, tzinfo=timezone.utc)
    return [
        ("terminal", terminal_report.render_to_string(results)),
        ("html", html_report.render(results, scan_time=when)),
        ("json", sarif_report.render_json_string(results, scan_time=when)),
    ]


def test_source_and_rules_contain_no_banned_copy():
    scanned = 0
    offenders = []
    for path in _source_files():
        scanned += 1
        for pattern in _hits(path.read_text(encoding="utf-8")):
            offenders.append(f"{path.relative_to(ROOT)}: {pattern}")
    assert scanned > 20, "the guardrail found too few files to be meaningful"
    assert offenders == []


def test_rendered_output_contains_no_banned_copy():
    offenders = []
    outputs = _rendered_outputs()
    for name, text in outputs:
        assert text.strip(), f"{name} output is empty"
        offenders.extend(f"{name}: {pattern}" for pattern in _hits(text))
    assert offenders == []


def test_rendered_output_carries_the_allowlisted_negation():
    """The allowlist is used by real copy, so removing it would be noticed."""
    joined = " ".join(text for _, text in _rendered_outputs()).lower()
    assert ALLOWED in re.sub(r"\s+", " ", joined)


def test_patterns_catch_the_phrases_they_target():
    samples = [
        "quantum-proof",
        "Quantum Safe",
        "CNSA 2.0 compliant",
        "the first post-quantum agent delegation protocol",
        "Helixar 360 implements HDP-04",
        "lattice schemes are broken",
        "post-AI encryption",
        "an immutable ledger",
        "the check fails open",
        "RSA is broken",
    ]
    assert [s for s in samples if not _hits(s)] == []
    assert _hits(f"they {ALLOWED}.") == []
