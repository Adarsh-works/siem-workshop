# Infrastructure Log Collection Guide

The FastAPI application strictly logs **only** activity it directly observes. External infrastructure services on the Ubuntu VM generate their own native logs, which Splunk Universal Forwarder should collect independently into `index=siem_infra`.

## Recommended Monitoring Paths

| Service | Log Path | Sourcetype | Sample Config |
| --- | --- | --- | --- |
| Nginx Access / Reverse Proxy | `/var/log/nginx/siem_lab_access.log` | `nginx:plus:kv` | [siem-lab-portal.conf](../deployment/nginx/siem-lab-portal.conf) |
| Nginx Error | `/var/log/nginx/siem_lab_error.log` | `nginx:plus:error` | [siem-lab-portal.conf](../deployment/nginx/siem-lab-portal.conf) |
| Flask / Gunicorn Worker Logs | `/var/log/siem-lab-portal/gunicorn-*.log` | `siem_lab:gunicorn` | [siem-lab-portal.service](../deployment/systemd/siem-lab-portal.service) |
| PostgreSQL Server Logs | `/var/log/postgresql/postgresql-*.log` | `postgresql:log` | [logging-postgresql.conf](../deployment/postgresql/logging-postgresql.conf) |
| vsftpd (FTP Lab Service) | `/var/log/vsftpd.log`, `/var/log/xferlog` | `vsftpd`, `xferlog` | [vsftpd-splunk-inputs.conf](../deployment/vsftpd/vsftpd-splunk-inputs.conf) |

## Service-Specific Notes

1. **Nginx Reverse Proxy**: `deployment/nginx/siem-lab-portal.conf` defines `siem_proxy_combined` including `$upstream_response_time` and `req_id="$upstream_http_x_request_id"`, allowing Splunk correlation between Nginx proxy logs and FastAPI's `request_id` field.
2. **PostgreSQL**: Enable `deployment/postgresql/logging-postgresql.conf` in `/etc/postgresql/<ver>/main/conf.d/` so PostgreSQL logs authentication attempts (`log_connections = on`), disconnections, DDL statements, and queries slower than `100ms`.
3. **vsftpd**: If FTP exercises are part of your workshop, enable `xferlog_enable=YES` and `log_ftp_protocol=YES` in `/etc/vsftpd.conf` and monitor `/var/log/vsftpd.log` via Splunk Universal Forwarder.
4. **Permissions**: Add the `splunk` forwarder user to `adm` / `postgres` / `siemlab` read groups (`usermod -aG adm,siemlab splunk`) so it can tail `/var/log/nginx/`, `/var/log/postgresql/`, and `/opt/siem-lab-portal/logs/`.
