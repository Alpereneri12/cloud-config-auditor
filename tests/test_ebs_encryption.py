import boto3
from moto import mock_aws

from auditor.engine import run_scan
from auditor.models import Severity
from auditor.rules.ebs_encryption import UnencryptedEbsVolume

REGION = "us-east-1"


def _volume(encrypted: bool) -> str:
    ec2 = boto3.client("ec2", region_name=REGION)
    return ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=1, Encrypted=encrypted)["VolumeId"]


@mock_aws
def test_unencrypted_volume_is_high_finding():
    volume_id = _volume(encrypted=False)

    result = run_scan(boto3.Session(region_name=REGION), [UnencryptedEbsVolume()])

    found = [f for f in result.findings if f.resource == volume_id]
    assert len(found) == 1
    assert found[0].severity == Severity.HIGH


@mock_aws
def test_encrypted_volume_has_no_finding():
    volume_id = _volume(encrypted=True)

    result = run_scan(boto3.Session(region_name=REGION), [UnencryptedEbsVolume()])

    assert not [f for f in result.findings if f.resource == volume_id]
