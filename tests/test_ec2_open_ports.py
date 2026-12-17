import boto3
from moto import mock_aws

from auditor.engine import run_scan
from auditor.rules.ec2_open_ports import RdpOpenToWorld, SshOpenToWorld

REGION = "us-east-1"


def _group(ec2, name, permissions):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=permissions)
    return gid


def _tcp(port, cidr):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}


@mock_aws
def test_ssh_open_to_world_is_found():
    ec2 = boto3.client("ec2", region_name=REGION)
    gid = _group(ec2, "open-ssh", [_tcp(22, "0.0.0.0/0")])

    result = run_scan(boto3.Session(region_name=REGION), [SshOpenToWorld()])

    assert [f.resource for f in result.findings if gid in f.resource]
    assert all(f.rule_id == "EC2-001" for f in result.findings)


@mock_aws
def test_ssh_restricted_to_private_range_is_ok():
    ec2 = boto3.client("ec2", region_name=REGION)
    gid = _group(ec2, "closed-ssh", [_tcp(22, "10.0.0.0/8")])

    result = run_scan(boto3.Session(region_name=REGION), [SshOpenToWorld()])

    assert not [f for f in result.findings if gid in f.resource]


@mock_aws
def test_port_range_covering_ssh_is_found():
    ec2 = boto3.client("ec2", region_name=REGION)
    perm = {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    gid = _group(ec2, "wide-open", [perm])

    result = run_scan(boto3.Session(region_name=REGION), [SshOpenToWorld()])

    assert [f for f in result.findings if gid in f.resource]


@mock_aws
def test_rdp_rule_ignores_ssh_exposure():
    ec2 = boto3.client("ec2", region_name=REGION)
    gid = _group(ec2, "ssh-only", [_tcp(22, "0.0.0.0/0")])

    result = run_scan(boto3.Session(region_name=REGION), [RdpOpenToWorld()])

    assert not [f for f in result.findings if gid in f.resource]
