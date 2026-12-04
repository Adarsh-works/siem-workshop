"""Authentication, password validation, lockout, and profile tests."""

from __future__ import annotations

from models.user import User
from tests.conftest import login_client


def test_register_password_validation_and_login(client, read_logs):
    weak = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Test Staff",
            "username": "staff_01",
            "email": "staff01@company.local",
            "password": "weakpassword",
        },
    )
    assert weak.status_code == 400

    ok = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Test Staff",
            "username": "staff_01",
            "email": "staff01@company.local",
            "password": "StrongPassword1",
        },
    )
    assert ok.status_code == 201

    auth_logs = read_logs("authentication")
    assert any(e["event_type"] == "USER_REGISTERED" and e["username"] == "staff_01" for e in auth_logs)

    login_resp = login_client(client, "staff_01", "StrongPassword1")
    assert login_resp.status_code == 200
    assert login_resp.json()["user"]["username"] == "staff_01"

    auth_logs = read_logs("authentication")
    assert any(e["event_type"] == "LOGIN_SUCCESS" and e["username"] == "staff_01" for e in auth_logs)
    for entry in auth_logs:
        assert "StrongPassword1" not in str(entry)


def test_invalid_login_and_account_lockout(app, client, staff_user, read_logs):
    for _ in range(3):
        resp = login_client(client, "j.miller", "WrongPass#999")
        assert resp.status_code == 401

    auth_logs = read_logs("authentication")
    assert len([e for e in auth_logs if e["event_type"] == "LOGIN_FAILED"]) >= 3
    assert any(e["event_type"] == "ACCOUNT_LOCKED" and e["username"] == "j.miller" for e in auth_logs)

    with app.state.session_factory() as db:
        u = db.get(User, staff_user)
        assert u.is_locked()


def test_logout_and_profile_update(client, staff_user, read_logs):
    login_client(client, "j.miller", "StaffPass#2026")
    prof = client.put(
        "/api/v1/auth/profile",
        json={"full_name": "Jordan Miller Updated", "email": "j.miller@company.local"},
    )
    assert prof.status_code == 200
    assert prof.json()["user"]["full_name"] == "Jordan Miller Updated"

    out = client.post("/api/v1/auth/logout")
    assert out.status_code == 200
    assert any(e["event_type"] == "LOGOUT" and e["username"] == "j.miller" for e in read_logs("authentication"))
