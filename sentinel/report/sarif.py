"""SARIF 2.1 and plain JSON output renderers."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

from sentinel import __version__ as SENTINEL_VERSION
from sentinel.core import Finding, ScanResult
from sentinel.pq.sanitize import redact_url
from sentinel.rules import RuleRegistry

_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "none",
}

# GitHub Code Scanning reads this property as a numeric score in a string.
_SECURITY_SEVERITY = {
    "CRITICAL": "9.5",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "2.0",
    "INFO": "0.0",
}

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_CHECKLIST_URL = "https://checklist.helixar.ai#"


def _resolve_time(scan_time: Optional[datetime]) -> datetime:
    return scan_time if scan_time is not None else datetime.now(timezone.utc)


def _rule_entry(finding: Finding, registry: RuleRegistry) -> Dict[str, Any]:
    """Build a SARIF rule descriptor, from the catalogue when the id is registered."""
    rule = registry.by_id(finding.rule_id)
    if rule is not None:
        severity = rule.severity.value
        title = rule.title
        full_description = rule.rationale
        remediation = rule.remediation
        help_uri = f"{_CHECKLIST_URL}{rule.reference}" if rule.reference else ""
    else:
        severity = finding.severity.value
        title = finding.title
        full_description = finding.detail
        remediation = finding.remediation
        help_uri = finding.reference
    entry: Dict[str, Any] = {
        "id": finding.rule_id,
        "name": _to_camel(title),
        "shortDescription": {"text": title},
        "fullDescription": {"text": full_description or title},
        "helpUri": help_uri or f"{_CHECKLIST_URL}{finding.rule_id.lower()}",
        "defaultConfiguration": {"level": _SARIF_LEVEL.get(severity, "warning")},
        "properties": {
            "tags": ["security", "mcp"],
            "severity": severity,
            "security-severity": _SECURITY_SEVERITY.get(severity, "0.0"),
        },
    }
    if remediation:
        entry["help"] = {"text": remediation}
    return entry


def _partial_fingerprint(finding: Finding) -> str:
    material = "|".join(
        [finding.rule_id, finding.location, finding.properties.get("fingerprint", "")]
    )
    return hashlib.sha256(material.encode()).hexdigest()


def _file_uri(path_text: str) -> str:
    """A path relative to the current directory when inside it, percent-encoded."""
    path = Path(path_text)
    if path.is_absolute():
        try:
            path = path.relative_to(Path.cwd())
        except ValueError:
            pass
    return quote(path.as_posix(), safe="/:")


def _split_env_location(f: Finding) -> Tuple[str, str]:
    """Split ``<file>:<KEY>`` into its file and key."""
    key = f.properties.get("json_path", "")
    if key and f.location.endswith(f":{key}"):
        return f.location[: -len(key) - 1], key
    file_part, _, key = f.location.rpartition(":")
    return file_part, key


_DEFAULT_PORTS = {"https": 443, "http": 80}


def _endpoint_uri(location: str) -> Tuple[str, str]:
    """Normalise an endpoint URL to ``(scheme://host:port/, host:port)``.

    The URL keeps its own scheme; the default port is filled in, and the path,
    query and fragment are dropped. IPv6 hosts are bracketed.
    """
    parts = urlsplit(redact_url(location))
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = parts.port or _DEFAULT_PORTS.get(parts.scheme, 443)
    return f"{parts.scheme}://{host}:{port}/", f"{host}:{port}"


DEFAULT_SARIF_ANCHOR = "README.md"


def _location_for(
    f: Finding, anchor: str = DEFAULT_SARIF_ANCHOR
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """Return the SARIF location and any extra result properties for a finding.

    Only findings carrying ``location_kind`` get the file, env file or endpoint
    treatment; every other finding keeps its location text as the uri.

    GitHub Code Scanning accepts only file locations, so an endpoint finding is
    anchored to a repository file. The endpoint itself is carried by the logical
    location and by ``properties.endpoint``.
    """
    kind = f.properties.get("location_kind")
    extra: Dict[str, str] = {}
    logical: List[Dict[str, str]] = []
    if kind == "file":
        uri = _file_uri(f.location)
    elif kind == "envfile":
        file_part, key = _split_env_location(f)
        uri = _file_uri(file_part)
        extra["env_key"] = key
    elif kind == "endpoint":
        endpoint, name = _endpoint_uri(f.location)
        uri = _file_uri(anchor)
        logical = [{"name": name, "kind": "resource"}]
        extra["endpoint"] = endpoint
    else:
        uri = f.location
    location: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
    if logical:
        location["logicalLocations"] = logical
    return location, extra


def _message_text(f: Finding, extra: Dict[str, str]) -> str:
    """The finding detail, prefixed with the endpoint when it does not name the host."""
    endpoint = extra.get("endpoint")
    if endpoint is None:
        return f.detail
    host = urlsplit(endpoint).hostname or ""
    if host and host in f.detail:
        return f.detail
    return f"{endpoint}: {f.detail}"


def render_sarif(
    results: List[ScanResult],
    scan_time: Optional[datetime] = None,
    rules: Optional[RuleRegistry] = None,
    sarif_anchor: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a SARIF 2.1 document as a Python dict.

    ``sarif_anchor`` is the repository file that endpoint findings are anchored
    to; it defaults to README.md.
    """
    anchor = sarif_anchor or DEFAULT_SARIF_ANCHOR
    registry = rules or RuleRegistry()
    rule_entries: Dict[str, dict] = {}
    run_results: List[dict] = []
    notifications: List[dict] = []
    incomplete = False

    for result in results:
        for f in result.findings:
            if f.rule_id not in rule_entries:
                rule_entries[f.rule_id] = _rule_entry(f, registry)
            location, extra = _location_for(f, anchor)
            run_results.append({
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity.value, "warning"),
                "message": {"text": _message_text(f, extra)},
                "locations": [location],
                "properties": {"ruleVersion": f.rule_version, **f.properties, **extra},
                "partialFingerprints": {"sentinelFindingHash/v1": _partial_fingerprint(f)},
            })
        for text in result.metadata.get("notifications", []):
            notifications.append({"level": "warning", "message": {"text": text}})
        for text in result.metadata.get("incomplete", []):
            incomplete = True
            notifications.append({"level": "error", "message": {"text": text}})

    invocation: Dict[str, Any] = {
        "executionSuccessful": not incomplete,
        "startTimeUtc": _resolve_time(scan_time).isoformat(),
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    run_properties = {
        "results": [
            {"module": r.module, "target": r.target, "metadata": r.metadata}
            for r in sorted(results, key=lambda r: (r.module, r.target))
        ]
    }

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sentinel",
                        "version": SENTINEL_VERSION,
                        "informationUri": "https://github.com/Helixar-AI/sentinel",
                        "rules": sorted(rule_entries.values(), key=lambda e: e["id"]),
                    }
                },
                "results": run_results,
                "invocations": [invocation],
                "properties": run_properties,
            }
        ],
    }


def render_sarif_string(
    results: List[ScanResult],
    indent: int = 2,
    scan_time: Optional[datetime] = None,
    rules: Optional[RuleRegistry] = None,
    sarif_anchor: Optional[str] = None,
) -> str:
    """Return a SARIF document as a JSON string."""
    return json.dumps(
        render_sarif(results, scan_time=scan_time, rules=rules, sarif_anchor=sarif_anchor),
        indent=indent,
        sort_keys=True,
    )


def render_json(
    results: List[ScanResult], scan_time: Optional[datetime] = None
) -> Dict[str, Any]:
    """Return a plain JSON-serialisable dict of results."""
    output: Dict[str, Any] = {
        "sentinel_version": SENTINEL_VERSION,
        "generated_at": _resolve_time(scan_time).isoformat(),
        "results": [],
    }
    for result in results:
        output["results"].append({
            "module": result.module,
            "target": result.target,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "rule_version": f.rule_version,
                    "severity": f.severity.value,
                    "title": f.title,
                    "detail": f.detail,
                    "location": f.location,
                    "remediation": f.remediation,
                    "reference": f.reference,
                    "properties": f.properties,
                }
                for f in result.findings
            ],
            "metadata": result.metadata,
            "assets": [a.to_dict() for a in result.assets],
        })
    return output


def render_json_string(
    results: List[ScanResult], indent: int = 2, scan_time: Optional[datetime] = None
) -> str:
    """Return plain JSON as a string."""
    return json.dumps(render_json(results, scan_time=scan_time), indent=indent, sort_keys=True)


def _to_camel(title: str) -> str:
    """Convert 'Some title here' to 'SomeTitleHere'."""
    return "".join(word.capitalize() for word in title.split())
