"""Secure file upload, download, validation, and deletion tests."""

from __future__ import annotations

import io
from pathlib import Path

from app.models import UploadedFile
from tests.conftest import login_client


def test_file_upload_download_delete_lifecycle(app, client, normal_user, read_logs):
    login_client(client, "analyst1", "AnalystPass#2026")

    # Upload allowed file
    up_resp = client.post(
        "/files/upload",
        data={
            "file": (io.BytesIO(b"2026-12-03 sample log line\n"), "sample_audit.log"),
            "description": "Workshop sample log",
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert up_resp.status_code == 200
    assert b"sample_audit.log" in up_resp.data

    with app.app_context():
        rec = UploadedFile.query.filter_by(original_filename="sample_audit.log").first()
        assert rec is not None
        file_id = rec.id
        disk_path = Path(app.config["UPLOAD_FOLDER"]) / rec.stored_filename
        assert disk_path.exists()

    # Download
    dl_resp = client.get(f"/files/{file_id}/download")
    assert dl_resp.status_code == 200
    assert b"sample log line" in dl_resp.data

    # Delete
    del_resp = client.post(f"/files/{file_id}/delete", follow_redirects=False)
    assert del_resp.status_code == 302
    assert not disk_path.exists()

    file_logs = read_logs("file_operations")
    types = {e["event_type"] for e in file_logs}
    assert {"FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_DELETE"}.issubset(types)


def test_disallowed_extension_and_traversal_logged(client, normal_user, read_logs):
    login_client(client, "analyst1", "AnalystPass#2026")

    bad_resp = client.post(
        "/files/upload",
        data={
            "file": (io.BytesIO(b"MZ_BINARY"), "../../evil.exe"),
            "description": "Blocked file",
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert bad_resp.status_code == 200
    assert b"File type not allowed" in bad_resp.data

    sec_logs = read_logs("security")
    file_logs = read_logs("file_operations")
    assert any(e["event_type"] == "SUSPICIOUS_ACTIVITY" for e in sec_logs)
    assert any(e["event_type"] == "INVALID_INPUT" for e in sec_logs)
    assert any(e["event_type"] == "FILE_UPLOAD" and e["details"]["outcome"] == "rejected" for e in file_logs)
