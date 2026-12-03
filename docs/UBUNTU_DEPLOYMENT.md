# Ubuntu Server Deployment Guide (Hyper-V VM)

Follow these steps to deploy **SIEM Lab Portal** on Ubuntu Server 22.04 / 24.04 LTS behind Nginx and Gunicorn with PostgreSQL.

## 1. System Packages

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip postgresql postgresql-contrib nginx git
```

## 2. Create Service User & Directory

```bash
sudo useradd --system --create-home --shell /bin/bash siemlab
sudo mkdir -p /opt/siem-lab-portal /var/log/siem-lab-portal
sudo chown -R siemlab:siemlab /opt/siem-lab-portal /var/log/siem-lab-portal
```

Deploy the repository into `/opt/siem-lab-portal` and install Python dependencies:

```bash
sudo -u siemlab python3 -m venv /opt/siem-lab-portal/.venv
sudo -u siemlab /opt/siem-lab-portal/.venv/bin/pip install -r /opt/siem-lab-portal/requirements.txt
```

## 3. PostgreSQL Database & Logging Setup

```bash
sudo -u postgres psql -c "CREATE USER siem_user WITH PASSWORD 'replace_with_strong_db_password';"
sudo -u postgres psql -c "CREATE DATABASE siem_lab OWNER siem_user;"
sudo cp /opt/siem-lab-portal/deployment/postgresql/logging-postgresql.conf /etc/postgresql/*/main/conf.d/99-siem-logging.conf
sudo systemctl restart postgresql
```

## 4. Environment Configuration (`.env`)

```bash
sudo -u siemlab cp /opt/siem-lab-portal/.env.example /opt/siem-lab-portal/.env
sudo -u siemlab chmod 600 /opt/siem-lab-portal/.env
```

Edit `/opt/siem-lab-portal/.env`:
- `FLASK_ENV=production`
- `SECRET_KEY=<generate with: python3 -c "import secrets; print(secrets.token_hex(32))">`
- `DATABASE_URL=postgresql+psycopg2://siem_user:<PASSWORD>@localhost:5432/siem_lab`
- `PROXY_FIX_ENABLED=true`
- `SESSION_COOKIE_SECURE=true` (when TLS/HTTPS is configured on Nginx)

## 5. Initialize Admin & Optional Seed Data

```bash
cd /opt/siem-lab-portal
sudo -u siemlab .venv/bin/python scripts/create_admin.py --username admin --email admin@siem-lab.local
sudo -u siemlab .venv/bin/python scripts/seed_data.py
```

## 6. Gunicorn Systemd Service

```bash
sudo cp /opt/siem-lab-portal/deployment/systemd/siem-lab-portal.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now siem-lab-portal
sudo systemctl status siem-lab-portal
```

## 7. Nginx Reverse Proxy

```bash
sudo cp /opt/siem-lab-portal/deployment/nginx/siem-lab-portal.conf /etc/nginx/sites-available/siem-lab-portal
sudo ln -s /etc/nginx/sites-available/siem-lab-portal /etc/nginx/sites-enabled/siem-lab-portal
sudo nginx -t
sudo systemctl reload nginx
```

Verify health endpoint: `curl -i http://localhost/api/health`.
