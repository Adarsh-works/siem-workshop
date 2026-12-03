"""Activity Management CRUD, search, export, and ownership enforcement tests."""

from __future__ import annotations

import json

from app.models import ActivityRecord, User
from tests.conftest import login_client


def test_activity_crud_search_and_export(app, client, normal_user, read_logs):
    login_client(client, "analyst1", "AnalystPass#2026")

    resp = client.post(
        "/activities/create",
        data={
            "title": "Firewall Alert Review",
            "category": "incident",
            "status": "open",
            "severity": "HIGH",
            "description": "Reviewed outbound block events on port 4444.",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303

    with app.state.session_factory() as db:
        rec = db.query(ActivityRecord).filter(ActivityRecord.title == "Firewall Alert Review").first()
        assert rec is not None
        rec_id = rec.id

    search_resp = client.get("/activities?q=Firewall&severity=HIGH")
    assert search_resp.status_code == 200
    assert "Firewall Alert Review" in search_resp.text

    upd_resp = client.post(
        f"/activities/{rec_id}/edit",
        data={
            "title": "Firewall Alert Resolved",
            "category": "incident",
            "status": "resolved",
            "severity": "MEDIUM",
            "description": "False positive confirmed.",
        },
        follow_redirects=False,
    )
    assert upd_resp.status_code == 303

    csv_resp = client.get("/activities/export?format=csv")
    assert csv_resp.status_code == 200
    assert "Firewall Alert Resolved" in csv_resp.text

    json_resp = client.get("/activities/export?format=json")
    assert json_resp.status_code == 200
    exported = json.loads(json_resp.text)
    assert len(exported) == 1
    assert exported[0]["title"] == "Firewall Alert Resolved"

    del_resp = client.post(f"/activities/{rec_id}/delete", follow_redirects=False)
    assert del_resp.status_code == 303

    app_logs = read_logs("application")
    types = {e["event_type"] for e in app_logs}
    assert {"RECORD_CREATED", "RECORD_UPDATED", "RECORD_EXPORTED", "RECORD_DELETED"}.issubset(types)


def test_user_cannot_modify_other_users_record(app, client, normal_user, admin_user, read_logs):
    with app.state.session_factory() as db:
        admin = db.get(User, admin_user)
        rec = ActivityRecord(
            title="Admin Confidential Task",
            category="audit",
            status="open",
            severity="LOW",
            description="Admin only",
            owner_id=admin.id,
        )
        db.add(rec)
        db.commit()
        rec_id = rec.id

    login_client(client, "analyst1", "AnalystPass#2026")
    resp = client.post(f"/activities/{rec_id}/delete", follow_redirects=False)
    assert resp.status_code == 403

    sec_logs = read_logs("security")
    assert any(e["event_type"] == "ACCESS_DENIED" for e in sec_logs)
