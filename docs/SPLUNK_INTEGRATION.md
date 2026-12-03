# Splunk Enterprise Integration Guide

This guide covers forwarding logs from **SIEM Lab Portal** (running locally or on an Ubuntu Server VM) to **Splunk Enterprise** (installed on your Windows 11 VM).

## 1. JSON Lines Schema

All application logs are written as single-line UTC JSON objects (`.jsonl`) inside `LOG_DIR` (default `logs/`):

| File | Sourcetype | Purpose |
| --- | --- | --- |
| `logs/application.jsonl` | `siem_lab:application` | Page views, user/record CRUD, generator lifecycle, app errors |
| `logs/authentication.jsonl` | `siem_lab:authentication` | Logins, failed logins, lockouts, logouts, registrations |
| `logs/security.jsonl` | `siem_lab:security` | Access denied, invalid input, rate limits, suspicious probes |
| `logs/database.jsonl` | `siem_lab:database` | DB connections, query executions, slow queries, DB failures |
| `logs/web.jsonl` | `siem_lab:web` | HTTP GET/POST, 403/404/429/500 responses, request durations |
| `logs/file_operations.jsonl` | `siem_lab:file_operations` | File upload, download, and deletion outcomes |

## 2. Option A — Splunk Universal Forwarder (Recommended)

### On Windows 11 Splunk Enterprise Indexer
1. Configure receiving port `9997`: **Settings -> Forwarding and receiving -> Configure receiving -> Add New -> 9997**.
2. Allow inbound TCP `9997` in Windows Defender Firewall from the Ubuntu VM subnet.
3. Deploy `deployment/splunk/indexes.conf` and `deployment/splunk/props.conf` into `%SPLUNK_HOME%\etc\apps\siem_lab_portal\local\` and restart Splunk.

### On Ubuntu Server VM (Universal Forwarder)
1. Install Splunk Universal Forwarder and configure forwarding (`outputs.conf`):
   ```ini
   [tcpout]
   defaultGroup = win11_splunk

   [tcpout:win11_splunk]
   server = <SPLUNK_WINDOWS11_IP>:9997
   ```
2. Copy `deployment/splunk/inputs.conf` to `/opt/splunkforwarder/etc/apps/siem_lab_portal/local/inputs.conf`.
3. Ensure the `splunk` OS user has read access to `/opt/siem-lab-portal/logs` (via group membership e.g. `usermod -aG siemlab splunk` and `chmod 750 /opt/siem-lab-portal/logs`).
4. Restart the forwarder: `sudo /opt/splunkforwarder/bin/splunk restart`.

## 3. Option B — Splunk HTTP Event Collector (HEC)

See [deployment/splunk/hec-setup.md](../deployment/splunk/hec-setup.md) for environment-variable configuration (`SPLUNK_HEC_ENABLED`, `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN`, `SPLUNK_HEC_INDEX`).

## 4. Sample SPL Searches

See [deployment/splunk/spl-searches.spl](../deployment/splunk/spl-searches.spl) for ready-to-run queries across all 6 sourcetypes.
