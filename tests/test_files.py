"""File upload, listing, download, validation, and deletion tests."""

from __future__ import annotations

import io
from pathlib import Path

from models.file_asset import FileAsset
from tests.conftest import login_client


def test_file_lifecycle_and_logging(app, client, staff_user, read_logs):
    login_client(client, "j.miller", "StaffPass#2026")

    up = client.post(
        "/api/v1/files/upload",
        files={"file": ("invoice_q4.csv", io.BytesIO(b"company invoice data\n"), "text/csv")},
        data={"category": "invoice", "description": "Q4 vendor invoice"},
    )
    assert up.status_code == 201
    fid = up.json()["id"]

    with app.state.session_factory() as db:
        rec = db.get(FileAsset, fid)
        assert rec is not None
        disk = Path(app.state.settings.UPLOAD_FOLDER) / rec.stored_filename
        assert disk.exists()

    dl = client.get(f"/api/v1/files/{fid}/download")
    assert dl.status_code == 200
    assert "company invoice data" in dl.text

    dele = client.delete(f"/api/v1/files/{fid}")
    assert dele.status_code == 200
    assert not disk.exists()

    types = {e["event_type"] for e in read_logs("file_operations")}
    assert {"FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_DELETE"}.issubset(types)


def test_disallowed_file_and_traversal_logged(client, staff_user, read_logs):
    login_client(client, "j.miller", "StaffPass#2026")
    resp = client.post(
        "/api/v1/files/upload",
        files={"file": ("../../payload.exe", io.BytesIO(b"MZ"), "application/octet-stream")},
        data={"category": "general"},
    )
    assert resp.status_code == 400
    assert "File type not allowed" in resp.json()["error"]
    sec_types = {e["event_type"] for e in read_logs("security")}
    assert {"SUSPICIOUS_ACTIVITY", "INVALID_INPUT"}.issubset(sec_types)
