"""Runs every rule and collects the results."""

from dataclasses import dataclass, field

import boto3

from auditor.models import Finding, RuleError
from auditor.rules import all_rules
from auditor.rules.base import Rule


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[RuleError] = field(default_factory=list)


def run_scan(session: boto3.Session, rules: list[Rule] | None = None) -> ScanResult:
    result = ScanResult()
    for rule in rules if rules is not None else all_rules():
        try:
            result.findings.extend(rule.evaluate(session))
        except Exception as err:  # one failing rule must not stop the whole scan
            result.errors.append(RuleError(rule.id, f"{type(err).__name__}: {err}"))
    result.findings.sort(key=lambda f: (-f.severity, f.rule_id, f.resource))
    return result
