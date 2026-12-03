# ZERO — Security Operations & Incident Response Platform

<p align="center">
  <strong>A Wazuh-integrated SOC monitoring and incident response platform.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python" />
  <img src="https://img.shields.io/badge/Flask-Web%20Framework-black?logo=flask" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql" />
  <img src="https://img.shields.io/badge/Docker-Containerized-2496ED?logo=docker" />
  <img src="https://img.shields.io/badge/Security-Wazuh-005571?logo=security" />
</p>

---

## Overview

**ZERO** is a centralized Security Operations Center (SOC) monitoring and incident response platform designed to integrate with Wazuh.

It collects security alerts from Wazuh, processes and classifies security events, stores alert information in PostgreSQL, and presents actionable security intelligence through a centralized web dashboard.

ZERO brings security monitoring, endpoint visibility, threat classification, platform health monitoring, and incident case management together in one interface.

The platform aims to simplify the security analyst's workflow by providing visibility into detected threats and structured incident response workflows.

> From raw security alerts to structured incident response — one centralized platform.

## Key Features

| Feature | Description |
|---|---|
| SOC Dashboard | Centralized security overview with alert statistics and visual analytics. |
| Wazuh Integration | Receives security events through webhook integration and communicates with the Wazuh API. |
| Alert Management | Search, filter, and investigate security alerts. |
| Threat Classification | Categorizes alerts into Brute Force, Privilege Escalation, File Integrity, and Ransomware. |
| Severity Analysis | Classifies alerts based on Wazuh rule levels. |
| Endpoint Monitoring | Displays monitored Wazuh agents and their status. |
| Incident Management | Tracks security incidents through structured case lifecycles. |
| Response Playbooks | Provides step-by-step incident investigation and response workflows. |
| Platform Health | Monitors application services, database connectivity, and alert synchronization. |
| Authentication | Session-based authentication and role-based access control. |
| Audit Logging | Records important user and administrative activities. |
| Docker Deployment | Runs the application as multiple containerized services. |

## Architecture

ZERO uses a multi-service architecture consisting of a Flask application, webhook receiver, alert synchronization process, and PostgreSQL database.

```mermaid
flowchart TB
    W["Wazuh Manager"]
    I["Wazuh Indexer"]
    
    subgraph ZERO["ZERO Platform"]
        WH["Webhook Receiver<br/>Port 5000"]
        P["Alert Poller"]
        DB[("PostgreSQL 16")]
        UI["Flask Application<br/>Port 5001"]
    end

    W -->|"Security Alerts"| WH
    WH -->|"Parsed Alerts"| P
    P -->|"Store Alerts"| DB
    DB <-->|"Database Queries"| UI
    UI <-->|"Agent and Alert API"| W
    UI <-->|"Vulnerability Findings"| I
    UI --> DASH["SOC Dashboard"]
```

### Service Components

| Service | Component | Port | Responsibility |
|---|---|---:|---|
| Database | PostgreSQL 16 | 5432 | Stores alerts, user information, incident cases, and audit records. |
| Webhook | `webhook.py` | 5000 | Receives and processes incoming Wazuh alerts. |
| Poller | `main.py` | Internal | Synchronizes parsed alerts into PostgreSQL. |
| Application | `app.py` | 5001 | Provides the web dashboard, APIs, authentication, and incident management. |

## Technology Stack

**Backend**
- Python
- Flask
- FastAPI / Uvicorn dependencies
- SQLAlchemy
- Psycopg2
- Requests

**Database**
- PostgreSQL 16

**Security Integration**
- Wazuh Manager API
- Wazuh Indexer
- Wazuh Alert Integration
- MITRE ATT&CK

**Frontend**
- HTML5
- CSS3
- JavaScript
- Jinja2 Templates

**Deployment**
- Docker
- Docker Compose

## Project Structure

```text
ZERO/
│
├── src/                    # Application source modules
├── migrations/             # Database migrations
│
├── static/                 # Frontend static resources
├── templates/              # HTML templates
│
├── app.py                  # Main Flask application
├── webhook.py              # Wazuh webhook receiver
├── main.py                 # Alert synchronization process
├── models.py               # Data models
├── wazuh_executor.py       # Wazuh response execution module
├── sender.py               # Notification sender
│
├── app_vuln.py             # Vulnerability-related application
├── init.sql                # Database initialization
├── Dockerfile              # Docker image configuration
├── docker-compose.yml      # Multi-container configuration
├── requirements.txt        # Python dependencies
├── .env.example            # Environment configuration template
├── .gitignore
│
└── README.md
```

## Installation and Setup

### Prerequisites

Make sure the following tools are installed:

- Python 3.10 or later
- Docker
- Docker Compose
- Git
- A running Wazuh Manager
- Wazuh API credentials

### 1. Clone the Repository

```bash
git clone https://github.com/naveen-kumar-2k5/ZERO.git

cd ZERO
```

### 2. Configure Environment Variables

Create your environment configuration:

```bash
cp .env.example .env
```

Configure the required values in `.env`:

```env
SECRET_KEY=your-secret-key

PG_DB=zerorespong_db
PG_USER=zero
PG_PASSWORD=your-database-password
PG_HOST=db
PG_PORT=5432

WAZUH_HOST=https://YOUR_WAZUH_IP:55000
WAZUH_USER=your-wazuh-user
WAZUH_PASS=your-wazuh-password

WAZUH_INDEXER_HOST=https://YOUR_WAZUH_IP:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASS=your-indexer-password

APP_ENV=development
MASTER_KEY=your-32-hex-character-key
```

**Important:** Ensure that the environment variables are correctly wired into the Docker Compose services. The current Compose configuration contains inline environment values, so update those values or configure Compose interpolation before deployment.

Never commit your actual `.env` file.

### 3. Build the Docker Containers

```bash
docker compose build
```

### 4. Start ZERO

```bash
docker compose up -d
```

### 5. Verify Running Containers

```bash
docker compose ps
```

View application logs:

```bash
docker compose logs -f
```

View an individual service:

```bash
docker compose logs -f app
docker compose logs -f webhook
docker compose logs -f poller
docker compose logs -f db
```

### 6. Access the Application

| Component | URL |
|---|---|
| ZERO Dashboard | http://localhost:5001 |
| Webhook Receiver | http://localhost:5000 |
| PostgreSQL | localhost:5432 |

## Wazuh Integration

ZERO receives security events from Wazuh through its webhook receiver.

Configure the Wazuh Manager to forward alerts to ZERO.

Example integration configuration:

```xml
<integration>
    <name>custom-zero</name>
    <hook_url>http://ZERO_HOST:5000/webhook</hook_url>
    <alert_format>json</alert_format>
</integration>
```

Replace `ZERO_HOST` with the reachable IP address or hostname of the ZERO server.

Restart the Wazuh Manager after configuring the integration:

```bash
sudo systemctl restart wazuh-manager
```

Ensure that the Wazuh Manager can communicate with the webhook service over the configured network.

ZERO also uses the Wazuh Manager API for agent and alert information and the Wazuh Indexer for vulnerability-related information.

## Threat Classification

ZERO classifies incoming security alerts into four primary threat categories.

| Category | Key | Description |
|---|---|---|
| Brute Force | `bf` | Repeated authentication failures and credential attacks. |
| Privilege Escalation | `pe` | Attempts to obtain elevated privileges. |
| File Integrity | `fim` | Unauthorized file changes and suspicious system modifications. |
| Ransomware | `ra` | Ransomware-related activity and suspicious file encryption behavior. |

### Alert Severity Mapping

Severity is derived from Wazuh rule levels.

| Wazuh Level | Severity |
|---|---|
| 16 and above | Critical |
| 14–15 | High |
| 12–13 | Medium |
| 0–11 | Low |

## Incident Management

ZERO provides a structured incident case lifecycle to organize security investigations.

```mermaid
flowchart TD
    A["Open"] --> B["Investigating"]
    B --> C["Containing"]
    C --> D["Contained"]
    D --> E["Resolved"]
    B --> F["False Positive"]
```

The incident management workflow supports:

- Incident tracking.
- Investigation progress.
- Containment status.
- Response playbook execution.
- Case resolution.
- False-positive classification.

## Application Pages

| Route | Description |
|---|---|
| `/login` | User authentication. |
| `/dashboard` | Centralized SOC dashboard. |
| `/alerts` | Security alert investigation and filtering. |
| `/systems` | Monitored endpoint information. |
| `/health` | Platform service health. |
| `/incidents` | Incident case management. |
| `/incidents/<id>` | Individual incident details and response playbook. |

## API Overview

The platform provides REST API endpoints for authentication, monitoring, alerts, and dashboard operations.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/auth/login` | Authenticate a user. |
| POST | `/api/v1/auth/logout` | End the current session. |
| POST | `/api/v1/me/reset-password` | Reset the authenticated user's password. |
| GET | `/api/v1/alerts/feed` | Retrieve and filter security alerts. |
| GET | `/api/v1/dashboard` | Retrieve dashboard statistics. |
| GET | `/api/v1/systems` | Retrieve monitored systems. |
| GET | `/api/v1/health` | Check platform health. |
| GET | `/healthz` | Application liveness check. |
| POST | `/webhook` | Receive Wazuh alerts. |
| GET | `/api/v1/alerts` | Retrieve parsed webhook alerts. |

Authenticated session access is required for the protected application APIs. Login and liveness endpoints are exceptions.

## Manual Development Setup

For development without Docker:

### 1. Create a Virtual Environment

```bash
python -m venv venv
```

Activate it:

**Linux:**

```bash
source venv/bin/activate
```

**Windows:**

```powershell
venv\Scripts\activate
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure PostgreSQL

Create the database and user using your PostgreSQL administrator account.

```sql
CREATE USER zero WITH PASSWORD 'your-password';

CREATE DATABASE zerorespong_db OWNER zero;
```

Initialize the database:

```bash
psql -U zero -d zerorespong_db -f init.sql
```

Configure the environment variables for your local database and Wazuh instance.

### 4. Start the Services

Run each component in a separate terminal:

```bash
python webhook.py
```

```bash
python main.py
```

```bash
python app.py
```

## Docker Management

Stop all services:

```bash
docker compose down
```

Stop services and remove containers:

```bash
docker compose down
```

Rebuild after making code changes:

```bash
docker compose up -d --build
```

Follow logs:

```bash
docker compose logs -f
```

Restart a specific service:

```bash
docker compose restart app
```

**Note:** `docker compose down -v` also deletes the database volume and its persisted data. Use it only when you intentionally want to reset the database.

## Security Considerations

ZERO is intended for security monitoring and incident response environments.

Before deploying outside a controlled lab:

- Change all default credentials.
- Rotate credentials that have been exposed in Git history.
- Generate a strong Flask `SECRET_KEY`.
- Store passwords and API credentials in environment variables or a secrets manager.
- Restrict access to PostgreSQL.
- Use HTTPS for production communication.
- Configure proper TLS certificate verification for Wazuh connections.
- Apply least-privilege permissions to Wazuh API accounts.
- Restrict webhook access to trusted sources.
- Use secure password hashing and session settings.
- Review automated response permissions before enabling response actions.

## Contributing

Contributions, suggestions, and bug reports are welcome.

1. Fork the repository.
2. Create a feature branch.

```bash
git checkout -b feature/your-feature
```

3. Commit your changes.

```bash
git commit -m "Add your feature"
```

4. Push your branch.

```bash
git push origin feature/your-feature
```

5. Open a Pull Request.

## License

No license has currently been specified. All rights are reserved by the repository owner unless a license is added.

## Author

**Naveen Kumar**

GitHub: [@naveen-kumar-2k5](https://github.com/naveen-kumar-2k5)

Project: [ZERO](https://github.com/naveen-kumar-2k5/ZERO)

---

<p align="center">
  <strong>ZERO — Centralized Security Monitoring. Structured Incident Response.</strong>
</p>