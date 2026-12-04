"""User management CRUD and role authorization tests."""

from __future__ import annotations

from models.user import User
from tests.conftest import login_client


def test_non_admin_blocked_from_user_management(client, staff_user, read_logs):
    login_client(client, "j.miller", "StaffPass#2026")
    resp = client.get("/api/v1/users")
    assert resp.status_code == 403
    assert any(e["event_type"] == "ACCESS_DENIED" and e["username"] == "j.miller" for e in read_logs("security"))


def test_admin_user_crud_and_search(app, client, admin_user, read_logs):
    login_client(client, "portaladmin", "AdminPass#2026")

    c_resp = client.post(
        "/api/v1/users",
        json={
            "username": "k.chen",
            "email": "k.chen@company.local",
            "full_name": "Kim Chen",
            "role": "manager",
            "password": "ManagerPass#2026",
            "is_active": True,
        },
    )
    assert c_resp.status_code == 201
    uid = c_resp.json()["id"]

    search = client.get("/api/v1/users?q=k.chen&role=manager")
    assert search.status_code == 200
    assert search.json()["total"] == 1

    edit = client.put(
        f"/api/v1/users/{uid}",
        json={"email": "k.chen@company.local", "full_name": "Kim Chen Sr", "role": "staff", "is_active": True},
    )
    assert edit.status_code == 200
    assert edit.json()["full_name"] == "Kim Chen Sr"

    delete = client.delete(f"/api/v1/users/{uid}")
    assert delete.status_code == 200

    types = {e["event_type"] for e in read_logs("application")}
    assert {"USER_CREATED", "USER_UPDATED", "USER_DELETED"}.issubset(types)
