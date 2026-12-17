# <div align="center">🛡️ MedaShield SOC</div>

<div align="center">

**AI-Powered Healthcare Security Operations Center Platform**

*Real-time network monitoring, machine learning intrusion detection (NIDS), Splunk SIEM integration, and automated incident response for hospital networks.*

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104%2B-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://reactjs.org/)
[![Next.js](https://img.shields.io/badge/Next.js-16.2-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![Docker](https://img.shields.io/badge/Docker-Enabled-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/shadykamal328-soc/MedaShield-SOC?style=for-the-badge&color=gold)](https://github.com/shadykamal328-soc/MedaShield-SOC/stargazers)
[![GitHub Issues](https://img.shields.io/github/issues/shadykamal328-soc/MedaShield-SOC?style=for-the-badge&color=red)](https://github.com/shadykamal328-soc/MedaShield-SOC/issues)

</div>

<div align="center">

**[▶ Live demo](https://sentraq-simulation.shadykamal328.workers.dev/dashboard)** · **[📘 Project report (166 pages)](docs/documentation.pdf)** · **[🎞 Presentation](https://canva.link/b12873hnini6egl)**

</div>

---

## 🔎 At a glance

| | |
|---|---|
| **Lab** | Simulated hospital network on VMware: OPNsense firewall, VyOS core router, segmented doctor / care / server / management zones |
| **Telemetry** | TCP syslog, Suricata IDS and Splunk Universal Forwarder into one Splunk index |
| **Detection** | 19 hospital correlation rules (HOSP-001 to HOSP-019) written in SPL, from SSH brute force to log tampering |
| **AI triage** | Splunk webhook to a FastAPI service; a Random Forest NIDS model scores each alert. High confidence is auto-blocked, the rest goes to an analyst |
| **Human review** | Android analyst app with Firebase push alerts: approve or reject the block, browse incidents and telemetry |
| **Response** | Splunk-mediated containment on OPNsense, plus color-coded PDF incident reports |
| **Clinical side** | MQTT patient-vitals feed and a doctor application, isolated from the admin zone |

<p align="center"><img src="docs/images/architecture-flow.jpg" alt="MedaShield SOC data flow" width="640"></p>

---

"AI-powered Security Operations Center (SOC) platform for protecting hospital networks using real-time monitoring, machine learning, and automated incident detection."

---

## 🛡️ Features

- 🛡️ **Real-time SOC Dashboard:** Live interactive monitoring interface displaying real-time network traffic velocity, active threat levels, and geographic IP attack maps.
- 🤖 **AI-powered Network Intrusion Detection (NIDS):** Trained and compared Random Forest, XGBoost and Logistic Regression; the selected Random Forest model (95% accuracy, 0.97 ROC-AUC) classifies DDoS, SQL Injection, Port Scans, and Brute Force attacks.
- 📊 **Splunk Integration:** Native HTTP Event Collector (HEC) forwarder streaming SOC incidents directly to enterprise SIEM platforms.
- 🔥 **Suricata IDS Rule Engine:** Live ingestion and correlation of Suricata threat alerts and signature matches.
- ⚡ **FastAPI REST API:** High-performance asynchronous backend providing RESTful endpoints for analytics, alerts, and system health metrics.
- 🌐 **React / Next.js Dashboard:** Modern Next.js 16 single-page web app built with Zustand state management, Leaflet interactive maps, and Recharts.
- 📡 **Live WebSocket Streaming:** Bi-directional low-latency WebSocket connection delivering instant threat telemetry to connected analysts.
- 🔔 **Firebase Notifications:** Automated real-time push alerts sent to SOC analyst devices upon critical threat detection.
- 📄 **Automated Incident Reports:** On-demand PDF and JSON executive incident report generator complete with forensic timestamps and telemetry.
- 🐳 **Docker Deployment:** Fully containerized setup via Docker Compose connecting Frontend, Backend, Redis cache, and Nginx.

---

## 🏗️ Architecture

The MedaShield SOC platform uses a decoupled, event-driven architecture designed for low-latency detection and real-time visualization:

```
+------------------+         +-------------------+         +-----------------------+
|  Suricata IDS /  | ------> |   FastAPI         | ------> |  ML NIDS Engine       |
|  Network Traffic |         |   Backend Server  |         |  (Random Forest)      |
+------------------+         +-------------------+         +-----------------------+
                                       |                               |
                                       v                               v
                             +-------------------+         +-----------------------+
                             |  Splunk HEC SIEM  |         |  Automated PDF/JSON   |
                             |  Forwarder        |         |  Incident Reports     |
                             +-------------------+         +-----------------------+
                                       |
                                       v
                             +-------------------+         +-----------------------+
                             |  Firebase Push    | ------> |  React / Next.js      |
                             |  Notifications    |         |  Analyst Dashboard    |
                             +-------------------+         +-----------------------+
```

### Component Interactivity Workflow:
1. **Network Capture & IDS:** Live packet captures and Suricata IDS alerts are passed into the system ingestion pipeline.
2. **FastAPI Backend:** Ingests raw telemetry, formats log structures, and dispatches data to the inference pipeline.
3. **ML Engine:** Evaluates incoming traffic feature vectors against the trained Random Forest NIDS classifier to identify malicious patterns.
4. **Splunk SIEM:** Formatted security event JSONs are forwarded via HTTP Event Collector (HEC) to Splunk for enterprise retention.
5. **Suricata Correlation:** Signature alerts are matched against ML output to enrich threat severity ratings.
6. **Report Generation:** Critical incidents automatically trigger PDF/JSON executive summary generation for SOC compliance.
7. **Analyst Dashboard:** The Next.js frontend receives real-time updates over authenticated WebSockets, updating maps, tables, and metric cards instantly.

---

## 💻 Technology Stack

| Layer | Technologies Used |
|---|---|
| **Backend** | Python 3.10+, FastAPI, Uvicorn, Gunicorn/Waitress, PySNMP, Redis |
| **Frontend** | React 18, Next.js 16 (App Router), TypeScript, Zustand, Recharts, Leaflet, Lucide Icons |
| **Machine Learning** | Scikit-Learn (Random Forest), XGBoost (compared), Pandas, NumPy, Joblib, Jupyter Notebooks |
| **Security & SIEM** | Splunk HEC, Suricata IDS, AbuseIPDB API, VirusTotal API, Firebase Admin SDK |
| **Infrastructure** | Docker, Docker Compose, Nginx, Redis 8 Alpine |
| **Data & Storage** | JSON State Persistence, Redis Cache |

---

## 📁 Project Structure

```
mediasheild-soc/
├── backend/                  # FastAPI REST API & Async WebSocket Server
│   ├── api.py                # Primary FastAPI application endpoints
│   ├── dashboard.py          # Dashboard state & telemetry routes
│   ├── system_launcher.py   # Multi-service supervisor script
│   ├── firebase_realtime_bridge.py # Firebase notification bridge
│   ├── requirements.txt      # Backend Python dependencies
│   └── persistence/          # JSON state store directory
├── frontend/                 # Next.js 16 / React 18 Web Application
│   ├── app/                  # App router pages (dashboard, alerts, login)
│   ├── components/           # UI components, charts, maps, shells
│   ├── store/                # Zustand global state stores
│   ├── lib/                  # API client & auth helpers
│   └── package.json          # Node.js dependencies
├── ml-model/                 # NIDS Machine Learning Pipeline
│   ├── api/                  # FastAPI inference microservice
│   ├── pipeline/             # Random Forest model predictor & attack engine
│   ├── model/                # Model evaluation plots & artifacts
│   └── notebooks/            # EDA and model training notebooks
├── infra/                    # Containerization & Deployment Setup
│   ├── Dockerfile.backend    # Backend container definition
│   ├── Dockerfile.frontend   # Frontend container definition
│   ├── docker-compose.yml    # Full-stack Docker orchestration
│   └── nginx/                # Reverse proxy Nginx configurations
├── docs/                     # Documentation & Project Audits
│   ├── images/               # Screenshot asset folder
│   ├── PROJECT_REVIEW.md     # Senior engineering technical review
│   └── social-preview.md     # OpenGraph GitHub social preview spec
└── .gitignore                # Git exclusion patterns
```

---

## 🚀 Installation

### 1. Prerequisites
- **Python:** 3.10 or higher
- **Node.js:** v18 or higher (npm v9+)
- **Docker & Docker Compose** *(Optional for containerized run)*

---

### 2. Manual Setup (Local Development)

#### A. Backend & ML Setup
```bash
# Navigate to backend directory
cd backend

# Create and activate virtual environment
python -m venv venv
# On Windows:
.\venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start the FastAPI server
uvicorn api:app --reload --host 0.0.0.0 --port 8000
```

#### B. Frontend Setup
```bash
# Open a new terminal and navigate to frontend directory
cd frontend

# Install Node dependencies
npm install

# Start the Next.js development server
npm run dev
```
*Access the web dashboard at `http://localhost:3000`.*

---

### 3. Docker Compose Setup (Recommended)

To launch the complete stack (Frontend, Backend, Redis, and Nginx) in containers:

```bash
# From the project root directory
docker-compose -f infra/docker-compose.yml up --build
```
*Access the proxied application at `http://localhost:8080`.*

---

## 🔑 Environment Variables

Create a `.env` file in the project root based on `.env.example`. Docker Compose loads it for the frontend and backend. For the manual setup, copy the same file to `frontend/.env.local` as well. The dashboard refuses to start without `AUTH_SECRET`, and a user whose password variable is empty cannot sign in.

| Variable Name | Description | Default / Example |
|---|---|---|
| `API_HOST` | FastAPI server binding address | `0.0.0.0` |
| `API_PORT` | FastAPI server port | `8000` |
| `FASTAPI_BASE_URL` | Base URL used by Next.js proxy | `http://127.0.0.1:8000` |
| `AUTH_SECRET` | Required. Signs dashboard sessions and WebSocket tokens | output of `openssl rand -hex 32` |
| `MEDASHIELD_ADMIN_PASSWORD` | Password for the `admin_sentra` dashboard user | *(choose one)* |
| `MEDASHIELD_ANALYST_PASSWORD` | Password for the `analyst_sentra` dashboard user | *(choose one)* |
| `MEDASHIELD_VIEWER_PASSWORD` | Password for the `viewer_sentra` dashboard user | *(choose one)* |
| `SPLUNK_HEC_URL` | Splunk HTTP Event Collector endpoint | `https://splunk.hospital.local:8088/services/collector` |
| `SPLUNK_TOKEN` | Splunk HEC Authentication Token | `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` |
| `FIREBASE_CREDENTIALS_FILE` | Path to Firebase admin credentials JSON | `path/to/serviceAccountKey.json` |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key for threat intelligence | `your_abuseipdb_key` |
| `VIRUSTOTAL_API_KEY` | VirusTotal API key for IP scoring | `your_virustotal_key` |
| `REDIS_HOST` | Redis cache hostname | `localhost` |
| `REDIS_PORT` | Redis cache port | `6379` |

> [!CAUTION]
> Never commit actual API keys or secret tokens to Git repositories.

---

## 📷 Screenshots

### SOC dashboard
| Overview | Threat analytics |
|---|---|
| ![SOC dashboard overview](docs/images/dashboard-overview.jpg) | ![Threat analytics](docs/images/dashboard-threat-analytics.jpg) |

| Live world attack map | Automated incident reports |
|---|---|
| ![World attack map](frontend/artifacts/world-map/world-attack-map-desktop.png) | ![Incident reports](docs/images/incident-reports.jpg) |

### Splunk detection
| Scheduled alerts in Splunk | Brute force leading to compromise (SPL) |
|---|---|
| ![Splunk alerts](docs/images/splunk-alerts.jpg) | ![Brute force SPL](docs/images/splunk-bruteforce-spl.jpg) |

```spl
index="main" sourcetype="syslog" ("authentication failure" OR "incorrect password" OR "Failed password" OR "Accepted password")
| eval action = if(match(_raw, "(?i)authentication failure|incorrect password|Failed password"), "failure", if(match(_raw, "(?i)Accepted password"), "success", "unknown"))
| rex field=_raw "for (?:invalid user )?(?<ext_user_ssh>\S+) from"
| rex field=_raw "(?i)user=(?<ext_user_pam>\S+)"
| eval target_user = coalesce(user, ext_user_ssh, ext_user_pam, "unknown")
| rex field=_raw "(?i)from (?<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
| rex field=_raw "(?i)to (?<dst_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
| fillnull value="Local/Console" src_ip
| eval dst_ip = coalesce(dst_ip, host)
| bin _time span=15m
| stats count(eval(action="failure")) as Failed_Logins, count(eval(action="success")) as Successful_Logins values(host) as Target_System by target_user, src_ip, dst_ip, _time
| where Failed_Logins >= 5
| eval Alert_Type = if(Successful_Logins > 0, "Critical: Brute Force COMPROMISED", "Warning: Brute Force Attempt")
| table _time, Alert_Type, target_user, src_ip, dst_ip, Target_System, Failed_Logins, Successful_Logins
| sort - _time
```

### Hospital detection rules (HOSP-001 to HOSP-019)

| Rule | What it detects | Stage |
|---|---|---|
| HOSP-001 | SSH brute force against infrastructure or Linux hosts | A · Authentication |
| HOSP-002 | Brute force followed by a successful login | A · Authentication |
| HOSP-003 | Privileged login to critical assets | A · Authentication |
| HOSP-004 | Login to critical assets from outside the management subnet | A · Authentication |
| HOSP-005 | Local account creation, deletion or modification | B · Linux admin |
| HOSP-006 | Sudo privilege escalation and sensitive admin commands | A · Linux admin |
| HOSP-007 | Cron or systemd persistence | B · Linux admin |
| HOSP-008 | Suspicious package installation or removal | B · Linux admin |
| HOSP-009 | OPNsense deny burst or scan behaviour | C · Control plane |
| HOSP-010 | Unexpected access into doctor or care zones | D · East-west |
| HOSP-011 | Doctor or care host reaching the management subnet | D · East-west |
| HOSP-012 | Doctor or care host reaching server and monitoring networks | D · East-west |
| HOSP-013 | OPNsense or VyOS configuration change | C · Control plane |
| HOSP-014 | Critical host stopped sending logs | C · Monitoring health |
| HOSP-015 | Packet capture tools on unauthorised hosts | B · Linux admin |
| HOSP-016 | Rogue DHCP, duplicate IP, gateway impersonation or ARP confusion | C · Monitoring health |
| HOSP-017 | Syslog service restart or log path tampering | B · Linux admin |
| HOSP-018 | Monitoring blindness indicators | C · Monitoring health |
| HOSP-019 | Time change or evidence destruction commands | B · Linux admin |

Validation status for each rule is documented in chapter 6 of the [project report](docs/documentation.pdf).

### Lab network and AI decision flow
| Lab topology | Alert decision states |
|---|---|
| ![Lab topology](docs/images/lab-topology.jpg) | ![AI decision states](docs/images/ai-decision-states.jpg) |

### Analyst and doctor apps
| Mobile: threat intel | Mobile: incident repository | Doctor app: live patient monitor |
|---|---|---|
| <img src="docs/images/mobile-threat-intel.jpg" width="220"> | <img src="docs/images/mobile-incidents.jpg" width="220"> | ![Doctor app](docs/images/doctor-app-patient-monitor.jpg) |

### Model training
| Class balance | Feature correlation |
|---|---|
| ![Class distribution](ml-model/model/01_class_distribution.png) | ![Feature correlation heatmap](ml-model/model/03_correlation_heatmap.png) |

---|---|
| ![SOC dashboard](docs/images/dashboard_new_screenshot.png) | ![World attack map](frontend/artifacts/world-map/world-attack-map-desktop.png) |

| Training Data: Class Balance | Feature Correlation |
|---|---|
| ![Class distribution](ml-model/model/01_class_distribution.png) | ![Feature correlation heatmap](ml-model/model/03_correlation_heatmap.png) |

---

## 🗺️ Roadmap

- [ ] **TheHive & MISP Integration:** Automated case management and Threat Intelligence Platform (TIP) synchronization.
- [ ] **SOAR Automated Playbooks:** Automated IP blocking via firewall APIs upon high-confidence ML detection.
- [ ] **Wazuh & Elastic Stack Support:** Native forwarders for ELK and Wazuh SIEM agents.
- [ ] **YARA & Sigma Rule Engine:** Live matching of network traffic against Sigma detection rules.
- [ ] **MITRE ATT&CK Mapping:** Automatic tagging of detected threats with MITRE ATT&CK tactics and techniques.
- [ ] **Multi-Hospital Tenant Architecture:** Multi-tenant support for enterprise healthcare networks.

---

## 🔒 Security Notice

This repository adheres to strict cybersecurity best practices:
- **No Secrets Committed:** All API keys, passwords, and private tokens are loaded exclusively via environment variables (`.env`).
- **No Private Datasets:** Raw PCAP files, CSV training datasets, and confidential logs are excluded via `.gitignore`.
- **Clean Working Tree:** Runtime state, backups and debug dumps are excluded via `.gitignore`.
- **Dashboard Credentials:** User passwords and the session-signing secret are read from the environment; none are stored in the code.

---

## 🤝 Contributing

Contributions are welcome! Please follow these steps:
1. Fork the repository.
2. Create a feature branch (`git checkout -b feature/AmazingFeature`).
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`).
4. Push to the branch (`git push origin feature/AmazingFeature`).
5. Open a Pull Request.

---

## 👥 Authors

Graduation project, Faculty of Computers and Information, Kafr El-Sheikh University (2026), graded **Excellent**.

- **Shady Kamal** — *Security Engineer: SIEM, IDS, network segmentation and system integration* — [@shadykamal328-soc](https://github.com/shadykamal328-soc)
- **Team:** Mahmoud Mohamed Abdullatif, Mohamed Ahmed Atef, Mostafa Masoud, Majid Mustafa Abdullah, Ammar Walid, Linda Ali, Omnia Eshiba, Moustafa Helmy
- **Supervisor:** Dr. Atrab Ahmed

---

## 📜 License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.
