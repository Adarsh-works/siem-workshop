"""Role-based access control (RBAC) verification tests for Admin vs non-admin users."""

from __future__ import annotations

import base64
import io

from models.file_asset import FileAsset
from models.record import CompanyRecord
from models.user import User
from tests.conftest import login_client


def _basic(username: str, password: str) -> dict[str, str]:
    tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {tok}"}


def test_user_management_is_admin_only(app, client, admin_user, staff_user, read_logs):
    with app.state.session_factory() as db:
        mgr = User(
            username="ops.mgr",
            email="mgr@company.local",
            full_name="Ops Manager",
            role="manager",
            is_active=True,
        )
        mgr.set_password("ManagerPass#2026")
        db.add(mgr)
        db.commit()

    for uname, pw in [("j.miller", "StaffPass#2026"), ("ops.mgr", "ManagerPass#2026")]:
        login_client(client, uname, pw)
        assert client.get("/api/v1/users").status_code == 403
        assert client.post("/api/v1/users", json={"username": "x"}).status_code == 403
        assert client.get(f"/api/v1/users/{admin_user}").status_code == 403
        assert client.put(f"/api/v1/users/{admin_user}", json={"role": "admin"}).status_code == 403
        assert client.patch(f"/api/v1/users/{admin_user}", json={"role": "admin"}).status_code == 403
        assert client.delete(f"/api/v1/users/{admin_user}").status_code == 403
        client.post("/api/v1/auth/logout")

    login_client(client, "portaladmin", "AdminPass#2026")
    assert client.get("/api/v1/users").status_code == 200

    sec_logs = read_logs("security")
    assert len([e for e in sec_logs if e["event_type"] == "ACCESS_DENIED"]) >= 10


def test_admin_can_manage_all_records_while_non_admin_is_scoped_to_own(app, client, admin_user, staff_user):
    with app.state.session_factory() as db:
        other = User(
            username="p.nair",
            email="p.nair@company.local",
            full_name="Priya Nair",
            role="staff",
            is_active=True,
        )
        other.set_password("StaffPass#2026")
        db.add(other)
        db.flush()

        other_rec = CompanyRecord(
            reference_code="REC-PRIYA-01",
            title="Priya Private Record",
            category="hr",
            status="pending",
            notes="Owned by Priya",
            owner_id=other.id,
        )
        db.add(other_rec)
        db.commit()
        rec_id = other_rec.id

    login_client(client, "j.miller", "StaffPass#2026")
    assert client.get("/api/v1/records").json()["total"] == 0
    assert client.get(f"/api/v1/records/{rec_id}").status_code == 403
    assert client.patch(f"/api/v1/records/{rec_id}", json={"status": "approved"}).status_code == 403
    assert client.delete(f"/api/v1/records/{rec_id}").status_code == 403
    client.post("/api/v1/auth/logout")

    login_client(client, "portaladmin", "AdminPass#2026")
    assert client.get("/api/v1/records").json()["total"] == 1
    assert client.get(f"/api/v1/records/{rec_id}").status_code == 200
    assert client.patch(f"/api/v1/records/{rec_id}", json={"status": "approved"}).status_code == 200
    assert client.delete(f"/api/v1/records/{rec_id}").status_code == 200


def test_admin_can_access_all_files_while_non_admin_is_scoped_to_own(app, client, admin_user, staff_user):
    login_client(client, "j.miller", "StaffPass#2026")
    up = client.post(
        "/api/v1/files/upload",
        files={"file": ("staff_doc.txt", io.BytesIO(b"secret doc"), "text/plain")},
        data={"category": "general"},
    )
    fid = up.json()["id"]
    client.post("/api/v1/auth/logout")

    with app.state.session_factory() as db:
        other = User(
            username="a.rivera",
            email="a.rivera@company.local",
            full_name="Alex Rivera",
            role="staff",
            is_active=True,
        )
        other.set_password("StaffPass#2026")
        db.add(other)
        db.commit()

    login_client(client, "a.rivera", "StaffPass#2026")
    assert client.get("/api/v1/files").json()["total"] == 0
    assert client.get(f"/api/v1/files/{fid}/download").status_code == 403
    assert client.delete(f"/api/v1/files/{fid}").status_code == 403
    client.post("/api/v1/auth/logout")

    login_client(client, "portaladmin", "AdminPass#2026")
    assert client.get("/api/v1/files").json()["total"] == 1
    assert client.get(f"/api/v1/files/{fid}/download").status_code == 200
    assert client.delete(f"/api/v1/files/{fid}").status_code == 200
