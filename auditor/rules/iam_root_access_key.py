"""The root user must not have access keys."""

from auditor.models import Finding, Severity
from auditor.rules.base import Rule


class RootAccessKeyExists(Rule):
    id = "IAM-001"
    title = "Root user has an access key"
    severity = Severity.CRITICAL
    cis_ref = "CIS AWS Foundations 1.4"
    remediation = "Delete the root user's access keys and use IAM users or roles instead."

    def evaluate(self, session) -> list[Finding]:
        summary = session.client("iam").get_account_summary()["SummaryMap"]
        if summary.get("AccountAccessKeysPresent", 0) > 0:
            return [
                self.finding(
                    resource="root user",
                    description="The root user has an access key. If it leaks, the whole "
                    "account can be taken over and nothing restricts what it can do.",
                )
            ]
        return []
