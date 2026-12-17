"""The account must have at least one CloudTrail trail that is actually logging."""

from auditor.models import Finding, Severity
from auditor.rules.base import Rule


class CloudTrailNotLogging(Rule):
    id = "CT-001"
    title = "CloudTrail is not recording activity"
    severity = Severity.HIGH
    cis_ref = "CIS AWS Foundations 3.1"
    remediation = "Enable a multi-region CloudTrail trail so activity logs are kept."

    def evaluate(self, session) -> list[Finding]:
        trails = session.client("cloudtrail").describe_trails()["trailList"]
        if any(self._is_logging(session, trail) for trail in trails):
            return []
        return [
            self.finding(
                resource="account",
                description="No CloudTrail trail is actively logging, so after an attack "
                "there would be no record of what the attacker did.",
            )
        ]

    @staticmethod
    def _is_logging(session, trail: dict) -> bool:
        # A trail's status must be read in the region that owns it.
        client = session.client("cloudtrail", region_name=trail["HomeRegion"])
        return client.get_trail_status(Name=trail["TrailARN"])["IsLogging"]
