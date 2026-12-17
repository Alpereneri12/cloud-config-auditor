"""Base class every audit rule inherits from."""

from abc import ABC, abstractmethod

import boto3

from auditor.models import Finding, Severity


class Rule(ABC):
    """A single check. Subclasses only fill the metadata and implement evaluate()."""

    id: str
    title: str
    severity: Severity
    cis_ref: str
    remediation: str

    @abstractmethod
    def evaluate(self, session: boto3.Session) -> list[Finding]:
        """Read the account through `session` and return one Finding per bad resource."""

    def finding(self, resource: str, description: str, region: str = "global") -> Finding:
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=self.severity,
            cis_ref=self.cis_ref,
            resource=resource,
            region=region,
            description=description,
            remediation=self.remediation,
        )
