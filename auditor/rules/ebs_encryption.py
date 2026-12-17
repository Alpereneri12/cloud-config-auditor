"""EBS volumes must be encrypted at rest."""

from auditor.models import Finding, Severity
from auditor.rules.base import Rule


class UnencryptedEbsVolume(Rule):
    id = "EBS-001"
    title = "EBS volume is not encrypted"
    severity = Severity.HIGH
    cis_ref = "CIS AWS Foundations 2.2.1"
    remediation = (
        "Encrypt the volume (copy it from an encrypted snapshot) "
        "and enable EBS encryption by default."
    )

    def evaluate(self, session) -> list[Finding]:
        findings = []
        regions = [r["RegionName"] for r in session.client("ec2").describe_regions()["Regions"]]
        for region in regions:
            ec2 = session.client("ec2", region_name=region)
            for volume in ec2.describe_volumes()["Volumes"]:
                if not volume["Encrypted"]:
                    findings.append(
                        self.finding(
                            resource=volume["VolumeId"],
                            description="The volume is not encrypted, so its data can be read "
                            "if the disk or a snapshot of it is stolen.",
                            region=region,
                        )
                    )
        return findings
