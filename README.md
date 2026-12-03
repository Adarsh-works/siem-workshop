# SIEM Lab Portal — Cybersecurity Telemetry & Log Generation Application

**SIEM Lab Portal** is a full-stack Python **FastAPI** web application engineered for cybersecurity SIEM workshops. Every authentication flow, database query, HTTP request, file operation, CRUD action, and security anomaly produces structured **JSON Lines (`.jsonl`)** telemetry ready for ingestion into **Splunk Enterprise**.

---

## Key Capabilities

- **Authentication & User Management**: Registration, login, logout, profile & session management, Werkzeug password hashing, failed-login tracking, and configurable account lockout.
- **Role-Based Access Control (RBAC)**: Separate `admin` and `user` roles with `@admin_required` protection and real `ACCESS_DENIED` / `HTTP_403` logging.
- **Operational Modules**:
  - **Admin SOC Dashboard**: Real database & JSONL KPIs, Chart.js category/severity/timeline charts, recent security & user event tables, and live generator controls.
  - **User Management**: Full CRUD with search, role/status filtering, and actor/target audit logs.
  - **Activity Management**: Full CRUD, search, filtering, and CSV/JSON export.
  - **File Vault**: Safe uploads (extension allowlist, size limit, `secure_filename`, SHA-256 checksums, path traversal checks), downloads, and deletion logging.
  - **Security Monitoring Page**: Dedicated SOC view of real failed auth, lockouts, access denials, suspicious input patterns, HTTP 4xx/5xx errors, and DB errors.
- **Structured JSONL Logging (`app/logging/`)**:
  - Six separated streams: `application.jsonl`, `authentication.jsonl`, `security.jsonl`, `database.jsonl`, `web.jsonl`, `file_operations.jsonl`.
  - Strict UTC timestamps, request correlation (`request_id`), automatic secret redaction, fault-tolerant file handlers, and optional Splunk HEC forwarding.
- **Python Log Generation Engine (`app/generators/` + `generate_logs.py`)**:
  - Controlled synthetic event generation for `auth`, `web`, `http_errors`, `db`, `file`, `security`, `app`, and `all` via Web UI or CLI.

---

## Quick Local Setup

### 1. Clone & Create Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure Environment

```bash
cp .env.example .env
```

By default, `.env.example` uses a local SQLite database (`instance/siem_lab.db`) so you can run immediately on a laptop. To use PostgreSQL locally or on Ubuntu, set `DATABASE_URL` in `.env`:

```dotenv
DATABASE_URL=postgresql+psycopg2://siem_user:your_password@localhost:5432/siem_lab
```

### 3. Create Admin Account & Seed Workshop Data

```bash
python scripts/create_admin.py --username admin --email admin@siem-lab.local
python scripts/seed_data.py
```

### 4. Run the Application

```bash
python run.py
```

Open `http://127.0.0.1:5000` in your browser and sign in with your admin account (interactive OpenAPI docs are also available at `http://127.0.0.1:5000/docs`).

---

## Using the CLI Log Generator

Generate controlled normal, suspicious, or mixed traffic into `logs/*.jsonl`:

```bash
python generate_logs.py --type auth --rate 10 --duration 60
python generate_logs.py --type web --rate 20 --duration 120
python generate_logs.py --type security --rate 5 --duration 60 --mode suspicious
python generate_logs.py --type all --rate 15 --count 300 --mode mixed --suspicious-ratio 0.3
```

---

## Running Automated Tests

```bash
pytest -v
```

---

## Splunk & Deployment Documentation

- [Splunk Universal Forwarder & SPL Guide](docs/SPLUNK_INTEGRATION.md)
- [Splunk HEC Setup](deployment/splunk/hec-setup.md)
- [Sample SPL Searches](deployment/splunk/spl-searches.spl)
- [Infrastructure Log Collection (Nginx, PostgreSQL, vsftpd)](docs/INFRASTRUCTURE_LOGS.md)
- [Ubuntu Server Deployment Guide](docs/UBUNTU_DEPLOYMENT.md)
