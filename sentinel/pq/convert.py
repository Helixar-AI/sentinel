"""Conversion of a raw PqFinding into a Finding, where severity is decided once."""
from __future__ import annotations

from typing import Dict, List, Optional

from sentinel.core import Finding, Severity
from sentinel.pq.assets import PqFinding
from sentinel.pq.classify import AlgClass, SeverityPolicy
from sentinel.rules.registry import RuleRegistry

# Least to most concerning; used to pick the worst class of a finding.
_CLASS_ORDER = [
    AlgClass.NOT_APPLICABLE,
    AlgClass.POST_QUANTUM,
    AlgClass.HYBRID,
    AlgClass.UNKNOWN,
    AlgClass.CLASSICAL_INTERIM,
    AlgClass.CLASSICAL_PRIORITY,
    AlgClass.DEPRECATED,
]


def convert(
    pf: PqFinding,
    rules: RuleRegistry,
    policy: SeverityPolicy,
    location_kind: str = "",
) -> Optional[Finding]:
    rule = rules.by_check_key(pf.check_key)
    if rule is None:
        raise ValueError(f"unknown pq check key: {pf.check_key!r}")

    severity: Optional[Severity]
    if rule.severity_source == "policy":
        graded: List[Severity] = [
            s
            for s in (policy.severity_for(c) for c in pf.classifications)
            if s is not None
        ]
        if graded:
            severity = max(graded)
        elif rule.check_key == "pq_006":
            severity = rule.severity
        else:
            return None
    elif rule.check_key == "pq_008" and pf.properties.get("material") == "public":
        severity = Severity.INFO
    else:
        severity = rule.severity

    properties: Dict[str, str] = dict(pf.properties)
    properties["catalogue_version"] = rules.catalogue_version
    if pf.classifications:
        worst = max((c.alg_class for c in pf.classifications), key=_CLASS_ORDER.index)
        properties["class"] = worst.value
    if location_kind:
        properties["location_kind"] = location_kind

    return Finding(
        rule_id=rule.id,
        severity=severity,
        title=rule.title,
        detail=pf.detail,
        location=pf.location,
        remediation=rule.remediation,
        reference=f"https://checklist.helixar.ai#{rule.reference}",
        properties=properties,
        rule_version=rule.version,
    )
