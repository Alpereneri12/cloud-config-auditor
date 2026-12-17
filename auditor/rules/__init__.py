"""Rule registry. To add a rule: write the class, then list it here."""

from auditor.rules.base import Rule
from auditor.rules.cloudtrail_enabled import CloudTrailNotLogging
from auditor.rules.ebs_encryption import UnencryptedEbsVolume
from auditor.rules.ec2_open_ports import RdpOpenToWorld, SshOpenToWorld
from auditor.rules.iam_access_key_age import AccessKeyTooOld
from auditor.rules.iam_root_access_key import RootAccessKeyExists
from auditor.rules.rds_public_access import RdsPubliclyAccessible
from auditor.rules.s3_public_access import S3BlockPublicAccess


def all_rules() -> list[Rule]:
    return [
        S3BlockPublicAccess(),
        SshOpenToWorld(),
        RdpOpenToWorld(),
        UnencryptedEbsVolume(),
        RootAccessKeyExists(),
        CloudTrailNotLogging(),
        RdsPubliclyAccessible(),
        AccessKeyTooOld(),
    ]
