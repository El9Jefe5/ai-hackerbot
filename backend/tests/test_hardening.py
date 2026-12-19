from app.core import config
from app.models import User
from tests.conftest import PW, login


def test_security_headers_on_api(env):
    r = env.client.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_swagger_docs_are_not_blocked_by_csp(env):
    assert "content-security-policy" not in env.client.get("/docs").headers


def test_login_is_rate_limited(env):
    body = {"email": "x@x.io", "password": "wrong-password-1"}
    codes = [env.client.post("/auth/login", json=body).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    assert "retry-after" in env.client.post("/auth/login", json=body).headers


def test_rate_limit_can_be_disabled(env, monkeypatch):
    monkeypatch.setattr(config.settings, "rate_limit_enabled", False)
    body = {"email": "x@x.io", "password": "wrong-password-1"}
    assert all(env.client.post("/auth/login", json=body).status_code == 401 for _ in range(12))


def test_viewer_role_is_read_only(env):
    h = login(env.client, "v@x.io")
    with env.Session() as db:
        db.query(User).filter_by(email="v@x.io").one().role = "viewer"
        db.commit()
    assert env.client.get("/targets", headers=h).status_code == 200
    assert env.client.post("/targets", json={"value": "juice-shop"}, headers=h).status_code == 403
    assert env.client.post("/assessments", json={"target_id": 1}, headers=h).status_code == 403


def test_registration_disabled_in_demo_mode(env, monkeypatch):
    monkeypatch.setattr(config.settings, "demo_mode", True)
    r = env.client.post("/auth/register", json={"email": "n@x.io", "password": PW})
    assert r.status_code == 403


def test_demo_endpoint_hidden_unless_demo_mode(env):
    assert env.client.post("/auth/demo").status_code == 404
