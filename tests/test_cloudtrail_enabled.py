from auditor.models import Severity
from auditor.rules.cloudtrail_enabled import CloudTrailNotLogging


class _FakeCloudTrail:
    def __init__(self, trails: dict[str, bool]):
        """`trails` maps trail ARN -> is_logging."""
        self._trails = trails

    def describe_trails(self):
        return {"trailList": [{"TrailARN": arn, "HomeRegion": "us-east-1"} for arn in self._trails]}

    def get_trail_status(self, Name):
        return {"IsLogging": self._trails[Name]}


class _FakeSession:
    def __init__(self, trails: dict[str, bool]):
        self._client = _FakeCloudTrail(trails)

    def client(self, name, region_name=None):
        assert name == "cloudtrail"
        return self._client


def test_no_trail_is_high_finding():
    findings = CloudTrailNotLogging().evaluate(_FakeSession({}))

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


def test_trail_that_is_stopped_is_a_finding():
    assert len(CloudTrailNotLogging().evaluate(_FakeSession({"arn:trail1": False}))) == 1


def test_one_logging_trail_is_enough():
    session = _FakeSession({"arn:trail1": False, "arn:trail2": True})

    assert CloudTrailNotLogging().evaluate(session) == []
