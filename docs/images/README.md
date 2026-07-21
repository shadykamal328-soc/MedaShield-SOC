# MedaShield SOC Image Directory

This directory contains visual assets and screenshots for the **MedaShield SOC** platform documentation.

## Required Screenshots

To display full UI walkthroughs in the main `README.md`, place the following image files in this directory:

| Filename | Expected Content | Resolution / Format |
|---|---|---|
| `dashboard.png` | **Main Real-Time Overview Dashboard** (Threat metrics, live attack map, active alert counters, traffic velocity gauge). | `1920x1080` (PNG) |
| `architecture.png` | **System Architecture Diagram** (Data flow from Suricata/Splunk → NIDS ML Engine → FastAPI Backend → Next.js UI & Firebase). | SVG or `1920x1080` PNG |
| `alerts.png` | **Live Threat Alerts & Incident Table** (Virtualized alerts feed, severity badges, quick action triggers, export controls). | `1920x1080` (PNG) |
| `analytics.png` | **ML Analytics & Attack Fingerprints** (Confusion matrix, feature importance, XGBoost probability distributions). | `1920x1080` (PNG) |
| `splunk.png` | **Splunk HEC Integration & Forwarding View** (Splunk log ingestion dashboard, correlation queries, SIEM sync). | `1920x1080` (PNG) |

> [!NOTE]
> Ensure all sensitive IP addresses, internal credentials, or healthcare data are anonymized before taking screenshots.
