"""Turns a ScanResult into text or JSON."""

import json
from collections import Counter

from auditor.engine import ScanResult
from auditor.models import Severity


def to_console(result: ScanResult) -> str:
    lines = []
    for f in result.findings:
        lines.append(f"[{f.severity.name}] {f.rule_id} {f.resource}")
        lines.append(f"    {f.description}")
        lines.append(f"    Fix: {f.remediation}  ({f.cis_ref})")
    for e in result.errors:
        lines.append(f"[ERROR] {e.rule_id} could not run: {e.message}")

    counts = Counter(f.severity for f in result.findings)
    summary = ", ".join(f"{s.name}: {counts[s]}" for s in sorted(Severity, reverse=True))
    lines.append("")
    lines.append(f"{len(result.findings)} finding(s) - {summary}")
    return "\n".join(lines)


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "findings": [f.to_dict() for f in result.findings],
            "errors": [{"rule_id": e.rule_id, "message": e.message} for e in result.errors],
        },
        indent=2,
    )
