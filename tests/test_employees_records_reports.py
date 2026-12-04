"""Employee directory, company records CRUD, and Search & Reports tests."""

from __future__ import annotations

import json

from tests.conftest import login_client


def test_employee_crud_and_search(client, staff_user, read_logs):
    login_client(client, "j.miller", "StaffPass#2026")

    resp = client.post(
        "/api/v1/employees",
        json={
            "employee_code": "EMP-2001",
            "full_name": "Taylor Brooks",
            "email": "t.brooks@company.local",
            "department": "Engineering",
            "job_title": "Backend Engineer",
            "employment_status": "active",
            "hire_date": "2026-01-15",
        },
    )
    assert resp.status_code == 201
    eid = resp.json()["id"]

    search = client.get("/api/v1/employees?q=Brooks&department=Engineering")
    assert search.status_code == 200
    assert search.json()["items"][0]["employee_code"] == "EMP-2001"

    upd = client.patch(
        f"/api/v1/employees/{eid}",
        json={"department": "Operations", "job_title": "Staff Engineer"},
    )
    assert upd.status_code == 200
    assert upd.json()["department"] == "Operations"

    dele = client.delete(f"/api/v1/employees/{eid}")
    assert dele.status_code == 200

    types = {e["event_type"] for e in read_logs("application")}
    assert {"EMPLOYEE_CREATED", "EMPLOYEE_UPDATED", "EMPLOYEE_DELETED"}.issubset(types)


def test_records_reports_date_category_filter_and_export(client, staff_user, read_logs):
    login_client(client, "j.miller", "StaffPass#2026")

    r1 = client.post(
        "/api/v1/records",
        json={
            "reference_code": "REC-2026-101",
            "title": "Laptop Refresh",
            "category": "it_asset",
            "status": "approved",
            "record_date": "2026-06-15",
            "amount": 2400.50,
            "notes": "Ordered two engineering laptops.",
        },
    )
    assert r1.status_code == 201
    rid = r1.json()["id"]

    r2 = client.post(
        "/api/v1/records",
        json={
            "reference_code": "REC-2026-102",
            "title": "Office Supplies",
            "category": "procurement",
            "status": "pending",
            "record_date": "2026-01-10",
            "amount": 150.00,
            "notes": "Q1 supplies.",
        },
    )
    assert r2.status_code == 201

    rep = client.get("/api/v1/reports?category=it_asset&start_date=2026-06-01&end_date=2026-06-30")
    assert rep.status_code == 200
    assert rep.json()["total"] == 1
    assert rep.json()["items"][0]["reference_code"] == "REC-2026-101"

    csv_exp = client.get("/api/v1/reports/export?format=csv&category=it_asset")
    assert csv_exp.status_code == 200
    assert "REC-2026-101" in csv_exp.text

    json_exp = client.get("/api/v1/reports/export?format=json&category=it_asset")
    assert json_exp.status_code == 200
    parsed = json.loads(json_exp.text)
    assert len(parsed) == 1
    assert parsed[0]["reference_code"] == "REC-2026-101"

    assert client.delete(f"/api/v1/records/{rid}").status_code == 200

    types = {e["event_type"] for e in read_logs("application")}
    assert {"RECORD_CREATED", "REPORT_EXPORTED", "RECORD_DELETED"}.issubset(types)
