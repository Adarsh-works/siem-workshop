# Splunk HTTP Event Collector (HEC) Integration Guide

SIEM Lab Portal can forward structured events directly to Splunk Enterprise over HTTPS using the HTTP Event Collector (HEC), in addition to writing local `.jsonl` files.

## 1. Enable HEC on Splunk Enterprise (Windows 11 VM)

1. Open Splunk Web -> **Settings** -> **Data Inputs** -> **HTTP Event Collector**.
2. Click **Global Settings**:
   - Set **All Tokens** to **Enabled**.
   - Confirm HTTP Port Number (default: `8088`) and Enable SSL if configured.
3. Click **New Token**:
   - Name: `siem-lab-portal`
   - Source type: `siem_lab:json` (or Automatic)
   - Index: `siem_lab`
4. Copy the generated token value (never commit it to Git).

## 2. Configure Environment Variables

In your `.env` file on the laptop or Ubuntu VM:

```dotenv
SPLUNK_HEC_ENABLED=true
SPLUNK_HEC_URL=https://<SPLUNK_VM_IP>:8088/services/collector/event
SPLUNK_HEC_TOKEN=<YOUR_HEC_TOKEN>
SPLUNK_HEC_INDEX=siem_lab
SPLUNK_HEC_VERIFY_SSL=true
SPLUNK_HEC_TIMEOUT=2
```

> **Note:** For lab self-signed certificates on Windows 11 Splunk, prefer importing the Splunk CA certificate or set `SPLUNK_HEC_VERIFY_SSL=false` **only** inside an isolated lab network.

## 3. Fault Tolerance

`SplunkHECForwarder` uses a short timeout (`SPLUNK_HEC_TIMEOUT`) and catches all network/TLS exceptions so unreachable Splunk instances never crash or block the Flask application.
