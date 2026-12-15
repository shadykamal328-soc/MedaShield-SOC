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

---

"AI-powered Security Operations Center (SOC) platform for protecting hospital networks using real-time monitoring, machine learning, and automated incident detection."

---

## 🛡️ Features

- 🛡️ **Real-time SOC Dashboard:** Live interactive monitoring interface displaying real-time network traffic velocity, active threat levels, and geographic IP attack maps.
- 🤖 **AI-powered Network Intrusion Detection (NIDS):** Trained and compared Random Forest, XGBoost and Logistic Regression; the selected Random Forest model (92% accuracy) classifies DDoS, SQL Injection, Port Scans, and Brute Force attacks.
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

| SOC Dashboard | Live World Attack Map |
|---|---|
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
