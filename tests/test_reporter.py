from auditor.engine import ScanResult
from auditor.models import Finding, RuleError, Severity
from auditor.reporter import to_html


def _finding(severity=Severity.CRITICAL, resource="s3://bucket") -> Finding:
    return Finding(
        rule_id="S3-001",
        title="t",
        severity=severity,
        cis_ref="CIS 1.1",
        resource=resource,
        region="global",
        description="bad",
        remediation="fix",
    )


def test_html_contains_counts_and_findings():
    result = ScanResult(findings=[_finding(), _finding(Severity.HIGH, "vol-1")])

    page = to_html(result)

    assert "2 finding(s)" in page
    assert "s3://bucket" in page and "vol-1" in page
    assert "CRITICAL" in page and "HIGH" in page


def test_html_escapes_untrusted_resource_names():
    result = ScanResult(findings=[_finding(resource="<script>alert(1)</script>")])

    page = to_html(result)

    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_html_lists_rules_that_could_not_run():
    result = ScanResult(errors=[RuleError("RDS-001", "AccessDenied")])

    assert "RDS-001" in to_html(result)
    assert "AccessDenied" in to_html(result)
