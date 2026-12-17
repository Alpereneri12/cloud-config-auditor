"""RDS databases must not be publicly accessible."""

from auditor.models import Finding, Severity
from auditor.rules.base import Rule


class RdsPubliclyAccessible(Rule):
    id = "RDS-001"
    title = "RDS database is publicly accessible"
    severity = Severity.CRITICAL
    cis_ref = "CIS AWS Foundations 2.3.3"
    remediation = "Make the database private (disable 'Publicly accessible') and reach it from inside the VPC."

    def evaluate(self, session) -> list[Finding]:
        findings = []
        regions = [r["RegionName"] for r in session.client("ec2").describe_regions()["Regions"]]
        for region in regions:
            rds = session.client("rds", region_name=region)
            for db in rds.describe_db_instances()["DBInstances"]:
                if db.get("PubliclyAccessible"):
                    findings.append(
                        self.finding(
                            resource=db["DBInstanceIdentifier"],
                            description="The database can be reached from the internet, "
                            "so anyone can try to connect to it and attack it.",
                            region=region,
                        )
                    )
        return findings
