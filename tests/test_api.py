"""REST API v1 tests covering GET, POST, PUT, PATCH, DELETE and api.jsonl logging."""

from __future__ import annotations

import base64


def _basic_header(username: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def test_rest_api_full_http_verbs_and_logging(client, admin_user, staff_user, read_logs):
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["database"] == "connected"

    assert client.get("/docs").status_code == 200
    assert client.get("/api/v1/employees").status_code == 401

    admin_hdr = _basic_header("portaladmin", "AdminPass#2026")
    staff_hdr = _basic_header("j.miller", "StaffPass#2026")

    assert client.get("/api/v1/users", headers=staff_hdr).status_code == 403

    u_post = client.post(
        "/api/v1/users",
        json={
            "username": "api_staff",
            "email": "apistaff@company.local",
            "full_name": "API Staff",
            "password": "ApiPassword#1",
            "role": "staff",
        },
        headers=admin_hdr,
    )
    assert u_post.status_code == 201
    uid = u_post.json()["id"]

    assert client.get(f"/api/v1/users/{uid}", headers=admin_hdr).status_code == 200
    u_patch = client.patch(
        f"/api/v1/users/{uid}",
        json={"full_name": "API Staff Patched"},
        headers=admin_hdr,
    )
    assert u_patch.status_code == 200
    assert u_patch.json()["full_name"] == "API Staff Patched"
    assert client.delete(f"/api/v1/users/{uid}", headers=admin_hdr).status_code == 200

    e_post = client.post(
        "/api/v1/employees",
        json={
            "employee_code": "EMP-9001",
            "full_name": "Sam Patel",
            "email": "s.patel@company.local",
            "department": "IT",
            "job_title": "NetOps",
            "employment_status": "active",
        },
        headers=staff_hdr,
    )
    assert e_post.status_code == 201
    eid = e_post.json()["id"]

    e_put = client.put(
        f"/api/v1/employees/{eid}",
        json={
            "employee_code": "EMP-9001",
            "full_name": "Sam Patel",
            "email": "s.patel@company.local",
            "department": "Engineering",
            "job_title": "Senior NetOps",
            "employment_status": "active",
        },
        headers=staff_hdr,
    )
    assert e_put.status_code == 200

    e_patch = client.patch(
        f"/api/v1/employees/{eid}",
        json={"employment_status": "on_leave"},
        headers=staff_hdr,
    )
    assert e_patch.status_code == 200
    assert e_patch.json()["employment_status"] == "on_leave"
    assert client.delete(f"/api/v1/employees/{eid}", headers=staff_hdr).status_code == 200

    r_post = client.post(
        "/api/v1/records",
        json={
            "reference_code": "REC-API-01",
            "title": "Compliance Review",
            "category": "compliance",
            "status": "pending",
            "notes": "Annual review item.",
        },
        headers=staff_hdr,
    )
    assert r_post.status_code == 201
    rid = r_post.json()["id"]
    assert client.patch(f"/api/v1/records/{rid}", json={"status": "approved"}, headers=staff_hdr).status_code == 200
    assert client.delete(f"/api/v1/records/{rid}", headers=staff_hdr).status_code == 200

    api_logs = read_logs("api")
    methods = {e["http_method"] for e in api_logs}
    assert {"GET", "POST", "PUT", "PATCH", "DELETE"}.issubset(methods)
    for entry in api_logs:
        assert "Basic " not in str(entry)
        assert "StaffPass#2026" not in str(entry)
