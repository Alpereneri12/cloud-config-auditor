"""Security groups must not expose admin ports (SSH, RDP) to the whole internet."""

from auditor.models import Finding, Severity
from auditor.rules.base import Rule

WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"


def _opens_port_to_world(permission: dict, port: int) -> bool:
    """True if this ingress rule lets the whole internet reach `port`."""
    open_to_world = any(r.get("CidrIp") == WORLD_V4 for r in permission.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == WORLD_V6 for r in permission.get("Ipv6Ranges", [])
    )
    if not open_to_world:
        return False
    if permission.get("IpProtocol") == "-1":  # all protocols, all ports
        return True
    # FromPort/ToPort are only present for tcp/udp/icmp rules.
    return permission.get("FromPort", 0) <= port <= permission.get("ToPort", -1)


class OpenPortToWorld(Rule):
    """Shared logic. Subclasses only set the port and the metadata."""

    port: int

    def evaluate(self, session) -> list[Finding]:
        findings = []
        regions = [
            r["RegionName"]
            for r in session.client("ec2").describe_regions()["Regions"]
        ]
        for region in regions:
            ec2 = session.client("ec2", region_name=region)
            for group in ec2.describe_security_groups()["SecurityGroups"]:
                if any(_opens_port_to_world(p, self.port) for p in group["IpPermissions"]):
                    findings.append(
                        self.finding(
                            resource=f"{group['GroupId']} ({group['GroupName']})",
                            description=f"Port {self.port} is open to the internet (0.0.0.0/0 or ::/0).",
                            region=region,
                        )
                    )
        return findings


class SshOpenToWorld(OpenPortToWorld):
    id = "EC2-001"
    title = "Security group allows SSH from anywhere"
    severity = Severity.CRITICAL
    cis_ref = "CIS AWS Foundations 5.2"
    remediation = "Restrict port 22 to known IP ranges or use Session Manager."
    port = 22


class RdpOpenToWorld(OpenPortToWorld):
    id = "EC2-002"
    title = "Security group allows RDP from anywhere"
    severity = Severity.CRITICAL
    cis_ref = "CIS AWS Foundations 5.2"
    remediation = "Restrict port 3389 to known IP ranges or use a VPN."
    port = 3389
