import boto3
from moto import mock_aws

from auditor.engine import run_scan
from auditor.models import Severity
from auditor.rules.rds_public_access import RdsPubliclyAccessible

REGION = "us-east-1"


def _db(name: str, public: bool) -> None:
    boto3.client("rds", region_name=REGION).create_db_instance(
        DBInstanceIdentifier=name,
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="not-a-real-password",
        AllocatedStorage=20,
        PubliclyAccessible=public,
    )


@mock_aws
def test_public_database_is_critical_finding():
    _db("open-db", public=True)

    result = run_scan(boto3.Session(region_name=REGION), [RdsPubliclyAccessible()])

    found = [f for f in result.findings if f.resource == "open-db"]
    assert len(found) == 1
    assert found[0].severity == Severity.CRITICAL


@mock_aws
def test_private_database_has_no_finding():
    _db("private-db", public=False)

    result = run_scan(boto3.Session(region_name=REGION), [RdsPubliclyAccessible()])

    assert not [f for f in result.findings if f.resource == "private-db"]
