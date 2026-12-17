import boto3
from moto import mock_aws

from auditor.models import Severity
from auditor.rules.iam_access_key_age import AccessKeyTooOld


def _user_with_key(iam, name: str) -> str:
    iam.create_user(UserName=name)
    return iam.create_access_key(UserName=name)["AccessKey"]["AccessKeyId"]


@mock_aws
def test_key_older_than_limit_is_medium_finding():
    iam = boto3.client("iam", region_name="us-east-1")
    _user_with_key(iam, "alice")
    rule = AccessKeyTooOld()
    rule.max_age_days = -1  # any key counts as "too old", so we need no fake clock

    findings = rule.evaluate(boto3.Session(region_name="us-east-1"))

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].resource.startswith("alice / ")


@mock_aws
def test_new_key_is_ok_with_default_limit():
    iam = boto3.client("iam", region_name="us-east-1")
    _user_with_key(iam, "bob")

    assert AccessKeyTooOld().evaluate(boto3.Session(region_name="us-east-1")) == []


@mock_aws
def test_inactive_old_key_is_ignored():
    iam = boto3.client("iam", region_name="us-east-1")
    key_id = _user_with_key(iam, "carol")
    iam.update_access_key(UserName="carol", AccessKeyId=key_id, Status="Inactive")
    rule = AccessKeyTooOld()
    rule.max_age_days = -1

    assert rule.evaluate(boto3.Session(region_name="us-east-1")) == []
