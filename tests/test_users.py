"""User management CRUD and role-based access control tests."""

from __future__ import annotations

from app.models import User
from tests.conftest import login_client


def test_non_admin_cannot_access_user_management(client, normal_user, read_logs):
    login_client(client, "analyst1", "AnalystPass#2026")
    resp = client.get("/users")
    assert resp.status_code == 403

    sec_logs = read_logs("security")
    web_logs = read_logs("web")
    assert any(e["event_type"] == "ACCESS_DENIED" and e["username"] == "analyst1" for e in sec_logs)
    assert any(e["event_type"] == "HTTP_403" and e["status_code"] == 403 for e in web_logs)


def test_admin_user_crud_and_logging(app, client, admin_user, read_logs):
    login_client(client, "secadmin", "AdminPass#2026")

    # Create
    create_resp = client.post(
        "/users/create",
        data={
            "username": "junior_soc",
            "email": "junior@lab.local",
            "full_name": "Junior Analyst",
            "role": "user",
            "password": "JuniorPass#2026",
            "is_active": "1",
        },
        follow_redirects=False,
    )
    assert create_resp.status_code == 302

    with app.app_context():
        created = User.query.filter_by(username="junior_soc").first()
        assert created is not None
        uid = created.id

    # View + Search
    list_resp = client.get("/users?q=junior_soc&role=user")
    assert list_resp.status_code == 200
    assert b"junior_soc" in list_resp.data

    detail_resp = client.get(f"/users/{uid}")
    assert detail_resp.status_code == 200

    # Update
    edit_resp = client.post(
        f"/users/{uid}/edit",
        data={
            "email": "junior.new@lab.local",
            "full_name": "Junior Analyst II",
            "role": "admin",
            "is_active": "1",
        },
        follow_redirects=False,
    )
    assert edit_resp.status_code == 302

    # Delete
    del_resp = client.post(f"/users/{uid}/delete", follow_redirects=False)
    assert del_resp.status_code == 302

    app_logs = read_logs("application")
    event_types = {e["event_type"] for e in app_logs}
    assert {"USER_CREATED", "USER_UPDATED", "USER_DELETED"}.issubset(event_types)
    created_log = next(e for e in app_logs if e["event_type"] == "USER_CREATED")
    assert created_log["details"]["actor"] == "secadmin"
    assert created_log["details"]["target_user"] == "junior_soc"
