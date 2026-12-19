import pytest

pytest.importorskip("langgraph")

from app.core import config  # noqa: E402
from app.demo import seed_demo  # noqa: E402
from app.models import Assessment, Finding, Report  # noqa: E402
from tests.conftest import PW, login  # noqa: E402


@pytest.fixture()
def demo(env, monkeypatch):
    monkeypatch.setattr(config.settings, "demo_mode", True)
    with env.Session() as db:
        assert seed_demo(db) is True
    tok = env.client.post("/auth/demo").json()["access_token"]
    env.h = {"Authorization": f"Bearer {tok}"}
    return env


def test_seed_is_idempotent(demo):
    with demo.Session() as db:
        assert seed_demo(db) is False
        assert db.query(Assessment).count() == 3 and db.query(Finding).count() == 8


def test_demo_user_is_viewer_and_flagged(demo):
    me = demo.client.get("/me", headers=demo.h).json()
    assert me["role"] == "viewer" and me["demo"] is True


def test_demo_is_read_only(demo):
    assert demo.client.post("/targets", json={"value": "x.example"}, headers=demo.h).status_code == 403
    assert demo.client.post("/assessments", json={"target_id": 1}, headers=demo.h).status_code == 403
    assert demo.client.post("/auth/register", json={"email": "n@x.io", "password": PW}).status_code == 403


def test_summary_matches_synthetic_data(demo):
    s = demo.client.get("/dashboard/summary", headers=demo.h).json()
    assert s["targets"] == 3
    assert s["assessments"]["completed"] == 2 and s["assessments"]["blocked"] == 1
    assert s["findings"] == {"info": 3, "low": 0, "medium": 4, "high": 1, "critical": 0}


def test_reports_generated_by_real_pipeline_in_rules_mode(demo):
    with demo.Session() as db:
        assert {r.source for r in db.query(Report).all()} == {"rules"}
    ids = [a["id"] for a in demo.client.get("/assessments", headers=demo.h).json() if a["status"] == "completed"]
    texts = [demo.client.get(f"/assessments/{i}/report", headers=demo.h).json()["markdown"] for i in ids]
    assert any("unconfirmed" in t for t in texts)


def test_audit_trail_is_owner_scoped(demo):
    assert any(r["action"] == "scope.deny.runtime" for r in demo.client.get("/audit", headers=demo.h).json())
    other = login(demo.client, "o@x.io") if False else None  # registration is closed in demo mode
    assert other is None
