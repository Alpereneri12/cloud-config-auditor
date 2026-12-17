from auditor.models import Severity
from auditor.rules.iam_root_access_key import RootAccessKeyExists


class _FakeIam:
    def __init__(self, keys_present: int):
        self._keys_present = keys_present

    def get_account_summary(self):
        return {"SummaryMap": {"AccountAccessKeysPresent": self._keys_present}}


class _FakeSession:
    def __init__(self, keys_present: int):
        self._iam = _FakeIam(keys_present)

    def client(self, name):
        assert name == "iam"
        return self._iam


def test_root_with_access_key_is_critical_finding():
    findings = RootAccessKeyExists().evaluate(_FakeSession(keys_present=1))

    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].resource == "root user"


def test_root_without_access_key_has_no_finding():
    assert RootAccessKeyExists().evaluate(_FakeSession(keys_present=0)) == []
