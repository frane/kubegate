"""Account discovery tests against a fake Firestore — no network, no real account."""
import asyncio

import pytest

from kubegate.cloud import CloudError, Credentials, KubeCloud, structure


class _Resp:
    def __init__(self, status, payload):
        self.status, self._payload = status, payload

    async def json(self):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _Session:
    """Answers runQuery from `stored` (email -> installation ids); records the lookups."""

    def __init__(self, stored=None, query_error=None, account_email="Jane.Doe@Example.com"):
        self.stored, self.query_error, self.account_email = stored or {}, query_error, account_email
        self.queried: list[tuple[str, str]] = []

    def get(self, url, **kw):  # users/<uid>
        return _Resp(200, {"fields": {}})

    def post(self, url, json=None, **kw):
        if "accounts:lookup" in url:
            return _Resp(200, {"users": [{"email": self.account_email}]})
        if self.query_error is not None:
            return _Resp(*self.query_error)
        flt = json["structuredQuery"]["where"]["fieldFilter"]
        field, email = flt["field"]["fieldPath"], flt["value"]["stringValue"]
        self.queried.append((field, email))
        rows = [{"document": {"name": f"projects/p/databases/(default)/documents/installations/{iid}",
                              "fields": {"info": {"mapValue": {"fields": {"name": {"stringValue": iid}}}}}}}
                for iid in self.stored.get(email, []) if field == "clientOwner.email"]
        return _Resp(200, rows or [{"readTime": "2026-01-01T00:00:00Z"}])


def _cloud(session) -> KubeCloud:
    cloud = KubeCloud("easy", session)
    cloud.auth.creds = Credentials("id", "refresh", "uid", expires_at=4e9)
    return cloud


def test_no_installation_is_an_empty_list():
    assert asyncio.run(_cloud(_Session()).discover("jane.doe@example.com")) == []


def test_finds_installation_stored_under_lowercase_email():
    session = _Session(stored={"jane.doe@example.com": ["inst1"]})
    gates = asyncio.run(_cloud(session).discover("Jane.Doe@Example.com"))
    assert [g.installation_id for g in gates] == ["inst1"]
    assert gates[0].owner_email == "jane.doe@example.com"  # as stored, not as typed


def test_finds_installation_under_the_account_email_when_typed_differs():
    session = _Session(stored={"Jane.Doe@Example.com": ["inst1"]})
    gates = asyncio.run(_cloud(session).discover(" jane.doe@example.com "))
    assert [g.installation_id for g in gates] == ["inst1"]


def test_same_installation_is_listed_once():
    session = _Session(stored={"jane.doe@example.com": ["inst1"], "Jane.Doe@Example.com": ["inst1"]})
    assert len(asyncio.run(_cloud(session).discover("Jane.Doe@Example.com"))) == 1


@pytest.mark.parametrize("answer", [
    (403, {"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Missing or insufficient permissions."}}),
    (200, [{"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Missing or insufficient permissions."}}]),
    (500, []),
])
def test_refused_query_is_an_error_not_an_empty_account(answer):
    with pytest.raises(CloudError):
        asyncio.run(_cloud(_Session(query_error=answer)).discover("jane.doe@example.com"))


def test_structure_hides_content():
    doc = {"info": {"name": "Home"}, "cig": {"ownerKube": {"passkey": "1:2:3", "address": "KUBEXX 0011223344"}},
           "guests": {"someone@example.com": {"enabled": True}}, "counters": [1, 2, 3], "empty": []}
    shape = structure(doc)
    assert shape == {
        "cig": {"ownerKube": {"address": "KUBEXX <17>", "passkey": "str[5]"}},
        "counters": ["int", "x3"], "empty": [],
        "guests": {"<key>": {"enabled": "bool"}},
        "info": {"name": "str[4]"},
    }
    assert "Home" not in str(shape) and "example.com" not in str(shape) and "0011223344" not in str(shape)


def test_structure_keeps_hardware_descriptors_only():
    doc = {"cig": {"ownerKube": {"address": "KUBEXX 0011223344", "fwVersion": "1.6.1", "name": "Home gate"},
                   "central": {"model": "CT10224", "type": 7}},
           "owner": {"type": "someone@example.com"}}
    shape = structure(doc)
    assert shape["cig"]["ownerKube"] == {"address": "KUBEXX <17>", "fwVersion": "1.6.1", "name": "str[9]"}
    assert shape["cig"]["central"] == {"model": "CT10224", "type": 7}
    assert shape["owner"] == {"type": "str[19]"}  # never an e-mail, whatever the key
    assert "0011223344" not in str(shape)


def test_account_report_has_counts_and_shapes_but_no_identity():
    session = _Session(stored={"jane.doe@example.com": ["inst1"]})
    report = asyncio.run(_cloud(session).account_report("Jane.Doe@Example.com"))
    assert report["vendor"] == "easy"
    by_query = {e["query"]: e for e in report["lookups"]}
    hit = by_query["installations where clientOwner.email EQUAL j***@e***.com"]
    assert hit["found"] == 1 and hit["structure"] == {"info": {"name": "str[5]"}}
    assert any(q.startswith("shaccesses where uids ARRAY_CONTAINS <uid>") for q in by_query)
    assert any(q.startswith("families where emails ARRAY_CONTAINS") for q in by_query)
    text = str(report).lower()
    assert "jane" not in text and "example.com" not in text and "inst1" not in text


def test_account_report_records_refused_queries_instead_of_raising():
    refused = (403, {"error": {"status": "PERMISSION_DENIED", "message": "Missing or insufficient permissions."}})
    report = asyncio.run(_cloud(_Session(query_error=refused)).account_report("jane.doe@example.com"))
    assert report["lookups"] and all(e["error"].startswith("PERMISSION_DENIED") for e in report["lookups"])
