from tests.conftest import login


def test_me_and_empty_summary_for_new_user(env):
    h = login(env.client, "a@x.io")
    assert env.client.get("/me", headers=h).json()["demo"] is False
    s = env.client.get("/dashboard/summary", headers=h).json()
    assert s["targets"] == 0 and s["findings"]["high"] == 0 and s["recent"] == []


def test_audit_only_shows_own_entries(env):
    a, b = login(env.client, "a@x.io"), login(env.client, "b@x.io")
    env.client.post("/targets", json={"value": "juice-shop"}, headers=a)
    assert any(r["action"] == "target.create" for r in env.client.get("/audit", headers=a).json())
    assert not any(r["action"] == "target.create" for r in env.client.get("/audit", headers=b).json())


def test_audit_limit_is_bounded(env):
    h = login(env.client, "a@x.io")
    assert env.client.get("/audit?limit=9999", headers=h).status_code == 422


def test_dashboard_requires_auth(env):
    for p in ("/me", "/dashboard/summary", "/audit"):
        assert env.client.get(p).status_code == 401
