"""Authentication, lockout, registration, and profile tests."""

from __future__ import annotations

from app.models import User
from tests.conftest import login_client


def test_register_and_login_flow(client, read_logs):
    resp = client.post(
        "/register",
        data={
            "full_name": "Test Operator",
            "username": "operator_01",
            "email": "operator01@lab.local",
            "password": "StrongPassword#1",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302

    auth_logs = read_logs("authentication")
    assert any(e["event_type"] == "USER_REGISTERED" and e["username"] == "operator_01" for e in auth_logs)

    login_resp = login_client(client, "operator_01", "StrongPassword#1")
    assert login_resp.status_code == 302
    assert "/activities" in login_resp.headers["Location"]

    auth_logs = read_logs("authentication")
    assert any(e["event_type"] == "LOGIN_SUCCESS" and e["username"] == "operator_01" for e in auth_logs)

    # Ensure password never appears in any authentication log line
    for entry in auth_logs:
        assert "StrongPassword#1" not in str(entry)


def test_failed_login_and_account_lockout(app, client, normal_user, read_logs):
    for attempt in range(3):
        resp = login_client(client, "analyst1", "WrongPass#999")
        assert resp.status_code == 401

    auth_logs = read_logs("authentication")
    failed = [e for e in auth_logs if e["event_type"] == "LOGIN_FAILED" and e["username"] == "analyst1"]
    locked = [e for e in auth_logs if e["event_type"] == "ACCOUNT_LOCKED" and e["username"] == "analyst1"]
    assert len(failed) >= 3
    assert len(locked) == 1

    sec_logs = read_logs("security")
    assert any(e["event_type"] == "SUSPICIOUS_ACTIVITY" and e["username"] == "analyst1" for e in sec_logs)

    # Even valid password must fail while locked
    resp_locked = login_client(client, "analyst1", "AnalystPass#2026")
    assert resp_locked.status_code == 401

    with app.app_context():
        user = app.extensions["sqlalchemy"].session.get(User, normal_user)
        assert user.is_locked()


def test_logout_and_profile_update(client, normal_user, read_logs):
    login_client(client, "analyst1", "AnalystPass#2026")

    prof_resp = client.post(
        "/profile",
        data={
            "full_name": "SOC Analyst Updated",
            "email": "analyst1.updated@lab.local",
            "current_password": "",
            "new_password": "",
        },
        follow_redirects=True,
    )
    assert prof_resp.status_code == 200
    assert b"Profile updated successfully" in prof_resp.data

    app_logs = read_logs("application")
    assert any(e["event_type"] == "USER_UPDATED" and e["username"] == "analyst1" for e in app_logs)

    logout_resp = client.post("/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    auth_logs = read_logs("authentication")
    assert any(e["event_type"] == "LOGOUT" and e["username"] == "analyst1" for e in auth_logs)
