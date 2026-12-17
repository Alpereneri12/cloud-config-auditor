"""Data models shared by rules, the engine and the reporters."""

from dataclasses import asdict, dataclass
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    """One misconfiguration found on one resource."""

    rule_id: str
    title: str
    severity: Severity
    cis_ref: str
    resource: str
    region: str
    description: str
    remediation: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name
        return data


@dataclass(frozen=True)
class RuleError:
    """A rule that could not run (e.g. missing permission). Never hidden from the report."""

    rule_id: str
    message: str
