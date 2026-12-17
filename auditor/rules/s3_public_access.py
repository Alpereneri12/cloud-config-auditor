"""S3 buckets must have all four Block Public Access settings turned on."""

from botocore.exceptions import ClientError

from auditor.models import Finding, Severity
from auditor.rules.base import Rule

REQUIRED_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


class S3BlockPublicAccess(Rule):
    id = "S3-001"
    title = "S3 bucket does not block public access"
    severity = Severity.CRITICAL
    cis_ref = "CIS AWS Foundations 2.1.4"
    remediation = "Enable all four 'Block public access' settings on the bucket."

    def evaluate(self, session) -> list[Finding]:
        s3 = session.client("s3")
        findings = []
        for bucket in s3.list_buckets()["Buckets"]:
            name = bucket["Name"]
            missing = self._missing_flags(s3, name)
            if missing:
                findings.append(
                    self.finding(
                        resource=f"s3://{name}",
                        description="Block Public Access is not fully enabled. Off: "
                        + ", ".join(missing),
                    )
                )
        return findings

    @staticmethod
    def _missing_flags(s3, bucket: str) -> list[str]:
        try:
            config = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except ClientError as err:
            # No configuration at all means every flag is off.
            if err.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                return list(REQUIRED_FLAGS)
            raise
        return [flag for flag in REQUIRED_FLAGS if not config.get(flag, False)]
