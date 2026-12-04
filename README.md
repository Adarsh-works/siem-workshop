# Company Management Portal — SIEM Workshop POC (FastAPI + React)

**Company Management Portal** is a Python **FastAPI** + **React (Bootstrap 5)** corporate web application built for an internal cybersecurity SIEM workshop. Users manage company accounts, employees, operational records, documents, reports, and REST APIs—generating realistic structured logs across 6 distinct categories for collection by **Splunk Universal Forwarder** and analysis in **Splunk Enterprise** (Windows 11 VM).

> **Design Principle**: This application is a normal business portal—not a SOC dashboard or log analytics UI. Real infrastructure logs come from Nginx, PostgreSQL, and vsftpd; synthetic test traffic is isolated in standalone CLI scripts under `generators/`.

---

## Project Structure

```text
siem-workshop/
├── app/            # FastAPI factory, config, SQLAlchemy 2.0 DB, 6-stream JSONL logger, security & hooks
├── models/         # SQLAlchemy models (User, Employee, CompanyRecord, FileAsset)
├── routes/         # FastAPI REST API routers (/api/v1/*)
├── services/       # Business logic for auth, users, employees, records, files, reports
├── frontend/       # React + Vite + Bootstrap 5 corporate SPA
├── logs/           # Structured *.jsonl streams (and logs/synthetic/ for test scripts)
├── generators/     # Standalone CLI synthetic log generators
├── deployment/     # Nginx, PostgreSQL, vsftpd, systemd, and Splunk configs
├── scripts/        # Admin bootstrap & sample company data scripts
├── tests/          # Unit and integration test suite (pytest)
├── requirements.txt
├── .env.example
├── .gitignore
└── run.py
```

---

## 1. Local Development Setup (macOS)

### Backend & Python Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

> **macOS Port Note**: macOS AirPlay Receiver often binds to port `5000`. If port `5000` is busy, set `PORT=5050` (or `8000`) in `.env`.

### Build the React Frontend
```bash
cd frontend
npm install
npm run build
cd ..
```

### Bootstrap Admin & Sample Data, Then Start FastAPI
```bash
python scripts/create_admin.py --username admin --email admin@company.local
python scripts/seed_data.py
python run.py
```

- Open `http://127.0.0.1:5000` (or your configured `PORT`) for the React UI.
- Open `http://127.0.0.1:5000/docs` for interactive FastAPI OpenAPI documentation.
- *(Optional Vite HMR dev mode)*: run `python run.py` in one terminal and `cd frontend && npm run dev` in a second terminal (`http://127.0.0.1:5173`).

---

## 2. Structured Application Log Streams

All application logs are written as single-line UTC JSON Lines inside `LOG_DIR` (`logs/`):

| File | Category | Contents |
| --- | --- | --- |
| `logs/application.jsonl` | `application` | Page views, user/employee/record CRUD, report exports, `404`/`500` errors |
| `logs/authentication.jsonl` | `authentication` | Login success/failure, lockouts, logouts, registrations, password changes |
| `logs/database.jsonl` | `database` | SQLAlchemy connections, query executions, slow queries, query/connection errors |
| `logs/file_operations.jsonl` | `file_operations` | File uploads, downloads, deletions, rejected file validations |
| `logs/api.jsonl` | `api` | REST API `GET/POST/PUT/PATCH/DELETE` requests, status codes, durations |
| `logs/security.jsonl` | `security` | Access denied (`401`/`403`/CSRF), invalid input, rate limits (`429`), suspicious probes |

Passwords, authorization headers, tokens, and session cookies are redacted and never written to logs.

---

## 3. REST API Endpoints (`/api/v1`)

Supports `GET`, `POST`, `PUT`, `PATCH`, and `DELETE` using either browser session cookies (`X-CSRF-Token`) or HTTP Basic Auth (`Authorization: Basic ...`):

- `GET /api/v1/health`
- `GET /api/v1/auth/me`, `POST /api/v1/auth/login`, `POST /api/v1/auth/register`, `POST /api/v1/auth/logout`, `PUT /api/v1/auth/profile`
- `GET, POST /api/v1/users` | `GET, PUT, PATCH, DELETE /api/v1/users/{id}` (`admin` only)
- `GET, POST /api/v1/employees` | `GET, PUT, PATCH, DELETE /api/v1/employees/{id}`
- `GET, POST /api/v1/records` | `GET, PUT, PATCH, DELETE /api/v1/records/{id}` (owner-scoped for non-admins)
- `GET /api/v1/files`, `POST /api/v1/files/upload`, `GET /api/v1/files/{id}/download`, `DELETE /api/v1/files/{id}` (owner-scoped for non-admins)
- `GET /api/v1/reports`, `GET /api/v1/reports/export`

Example:
```bash
curl -u admin:<password> http://127.0.0.1:5000/api/v1/employees
```

---

## 4. Ubuntu Server Deployment (Hyper-V VM)

1. Install PostgreSQL, Nginx, `vsftpd`, Python 3, and Node.js (to build `frontend/dist`).
2. Configure PostgreSQL with [postgresql-logging.conf](deployment/postgresql/postgresql-logging.conf) and set `DATABASE_URL` + `PROXY_FIX_ENABLED=true` in `/opt/company-portal/.env`.
3. Build the React app (`cd frontend && npm ci && npm run build`).
4. Install [company-portal.service](deployment/systemd/company-portal.service) (Gunicorn + `UvicornWorker`) and [company-portal.conf](deployment/nginx/company-portal.conf) (Nginx serves `frontend/dist` and proxies `/api/` to `127.0.0.1:8000`).
5. Install [vsftpd.conf](deployment/vsftpd/vsftpd.conf) for authorized test-user FTP logging to `/var/log/vsftpd.log`.
6. Deploy [inputs.conf](deployment/splunk/inputs.conf), [props.conf](deployment/splunk/props.conf), [indexes.conf](deployment/splunk/indexes.conf), and [spl-searches.spl](deployment/splunk/spl-searches.spl) for Splunk Universal Forwarder -> Windows 11 Splunk Enterprise.

---

## 5. Synthetic Python Log Generators (`generators/`)

```bash
python generators/auth_generator.py --rate 10 --duration 60
python generators/web_generator.py --rate 50 --duration 120
python generators/system_generator.py --rate 10 --duration 60
```

---

## 6. Running Automated Tests

```bash
pytest -v
```
