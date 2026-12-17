import boto3
from moto import mock_aws

from auditor.engine import run_scan
from auditor.models import Severity
from auditor.rules.s3_public_access import S3BlockPublicAccess


@mock_aws
def test_bucket_without_block_is_critical_finding():
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="open-bucket")

    result = run_scan(boto3.Session(region_name="us-east-1"), [S3BlockPublicAccess()])

    assert len(result.findings) == 1
    assert result.findings[0].resource == "s3://open-bucket"
    assert result.findings[0].severity == Severity.CRITICAL


@mock_aws
def test_fully_blocked_bucket_has_no_finding():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="safe-bucket")
    s3.put_public_access_block(
        Bucket="safe-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    result = run_scan(boto3.Session(region_name="us-east-1"), [S3BlockPublicAccess()])

    assert result.findings == []


@mock_aws
def test_partially_blocked_bucket_lists_missing_flags():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="half-bucket")
    s3.put_public_access_block(
        Bucket="half-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )

    result = run_scan(boto3.Session(region_name="us-east-1"), [S3BlockPublicAccess()])

    assert len(result.findings) == 1
    assert "BlockPublicPolicy" in result.findings[0].description
    assert "BlockPublicAcls" not in result.findings[0].description
