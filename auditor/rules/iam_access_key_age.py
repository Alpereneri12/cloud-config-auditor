"""Active IAM access keys must be rotated at least every 90 days."""

from datetime import datetime, timezone

from auditor.models import Finding, Severity
from auditor.rules.base import Rule


class AccessKeyTooOld(Rule):
    id = "IAM-002"
    title = "IAM access key has not been rotated"
    # MEDIUM: an old key alone does not enable an attack. It only matters if the key
    # leaked, and then it stays usable for as long as it is never replaced.
    severity = Severity.MEDIUM
    cis_ref = "CIS AWS Foundations 1.14"
    remediation = "Create a new access key, switch applications to it, then delete the old one."
    max_age_days = 90

    def evaluate(self, session) -> list[Finding]:
        iam = session.client("iam")
        now = datetime.now(timezone.utc)
        findings = []
        for page in iam.get_paginator("list_users").paginate():
            for user in page["Users"]:
                name = user["UserName"]
                for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                    if key["Status"] != "Active":
                        continue
                    age_days = (now - key["CreateDate"]).days
                    if age_days > self.max_age_days:
                        findings.append(
                            self.finding(
                                resource=f"{name} / {key['AccessKeyId']}",
                                description=f"The access key is {age_days} days old "
                                f"(limit: {self.max_age_days}). A key that is never replaced "
                                "stays valid even if it leaked long ago.",
                            )
                        )
        return findings
