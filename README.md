# ZERO — SOC Monitoring & Incident Response Platform

<p align="center">
  <strong>Centralized Security Monitoring. Intelligent Incident Management. Structured Response.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-blue?logo=python" />
  <img src="https://img.shields.io/badge/Flask-Backend-black?logo=flask" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql" />
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker" />
  <img src="https://img.shields.io/badge/Wazuh-Integrated-005571" />
</p>

---

## 1. Introduction

**ZERO** is a Wazuh-integrated Security Operations Center (SOC) monitoring and incident response platform.

It provides a centralized environment for monitoring security events, investigating suspicious activities, managing incidents, monitoring endpoints, tracking vulnerabilities, and coordinating incident response operations.

The platform connects Wazuh security monitoring capabilities with a Flask-based web application and PostgreSQL database.

ZERO transforms incoming security alerts into structured incident records, allowing security analysts to investigate threats, follow response playbooks, maintain investigation evidence, and generate incident reports.

### Core Objectives

- Centralize security alerts from monitored endpoints.
- Provide visibility into monitored systems and security events.
- Classify detected threats into meaningful categories.
- Organize security investigations through incident cases.
- Guide analysts through structured response playbooks.
- Support controlled endpoint automation.
- Track vulnerabilities identified by Wazuh.
- Maintain incident evidence, reports, and audit records.

---

## 2. Features

### Security Operations Dashboard

- Centralized security monitoring interface.
- Security alert statistics and severity breakdown.
- Alert trends and threat category analysis.
- Monitored endpoint visibility.
- Recent security events.

### Alert Management

- Receives Wazuh alerts through a dedicated webhook.
- Extracts source IP addresses and affected users.
- Extracts MITRE ATT&CK technique information.
- Classifies threats using rule IDs, threat descriptions, and MITRE mappings.
- Stores parsed alerts in PostgreSQL.
- Supports severity filtering, category filtering, searching, and date-range filtering.

### Threat Classification

ZERO currently uses four primary threat categories:

| Category | Description |
|---|---|
| Brute Force | Repeated authentication failures and credential attacks. |
| Privilege Escalation | Attempts to obtain elevated privileges. |
| File Integrity | Suspicious or unauthorized file modifications. |
| Ransomware | Ransomware-related security activity. |

### Endpoint Monitoring

- Retrieves Wazuh agent inventory.
- Displays endpoint operating systems and IP addresses.
- Tracks endpoint connectivity and status.
- Shows alert activity associated with monitored agents.
- Synchronizes agent inventory into the application database.

### Incident Management

- Create and manage security incident cases.
- Associate incidents with affected endpoints and threat categories.
- Assign incidents to analysts.
- Track investigation progress.
- Maintain case timelines and event history.
- Attach investigation evidence.
- Follow incident-specific response playbooks.
- Track incident resolution and false-positive cases.

### Incident Response Playbooks

Built-in playbooks cover:

- Brute Force Response
- Privilege Escalation Response
- File Integrity Investigation
- Ransomware Analysis and Response

Playbooks provide investigation and response instructions for Windows and Linux environments where defined.

### Vulnerability Monitoring

- Integrates with the Wazuh Indexer.
- Retrieves vulnerability detection findings.
- Supports CVE-based investigation.
- Displays CVSS information.
- Filters findings by severity and monitored agent.
- Provides vulnerability summary statistics.

### Automation and Agent Management

- Synchronizes agents from Wazuh.
- Maintains an application-side agent inventory.
- Supports protected-agent configuration.
- Generates and rotates agent communication secrets.
- Supports authenticated remote command communication through signed messages.
- Provides Wazuh Active Response integration helpers.

Remote command execution requires the corresponding endpoint receiver and agent configuration.

### Reports and Audit

- Incident report preview and generation.
- Persistent report records.
- Case event history.
- Evidence tracking.
- Administrative audit logs.
- Organization and reporting settings.

---

## 3. System Architecture

ZERO follows a modular, multi-service architecture.

```mermaid
flowchart TB
    W["Wazuh Manager"]

    subgraph Z["ZERO Platform"]
        WH["Webhook Receiver<br/>Port 5000"]
        POL["Alert Poller"]
        DB[("PostgreSQL 16")]
        APP["Flask Application<br/>Port 5001"]
        SYNC["Background Agent Sync"]
        ESC["Escalation Scheduler"]
        IDX["Wazuh Indexer Integration"]
    end

    W -->|"POST /webhook"| WH
    WH -->|"GET /api/v1/alerts"| POL
    POL -->|"Store and deduplicate"| DB
    DB <-->|"Database operations"| APP
    W <-->|"Wazuh REST API"| APP
    W -->|"Agent inventory"| SYNC
    SYNC --> DB
    APP --> IDX
    APP --> ESC
    APP --> UI["SOC Web Interface"]
```

### Application Components

| Component | Entry point | Responsibility |
|---|---|---|
| Webhook Receiver | `webhook.py` | Receives and parses incoming Wazuh alerts. |
| Alert Poller | `main.py` | Retrieves parsed webhook alerts and stores them in PostgreSQL. |
| Flask Application | `app.py` | Initializes Flask, registers route blueprints, and starts background tasks. |
| Database Layer | `src/db.py` | Provides PostgreSQL connections. |
| Wazuh Integration | `src/wazuh.py` | Handles Wazuh API authentication and requests. |
| Agent Synchronization | `src/agents_sync.py` | Synchronizes Wazuh agents into the local database. |
| Vulnerability Integration | `app_vuln.py` | Retrieves vulnerability information from Wazuh Indexer. |
| Incident Playbooks | `src/playbooks.py` | Defines incident response instructions and workflow steps. |
| Automation Dispatcher | `wazuh_executor.py` | Provides guarded Wazuh Active Response execution. |
| Agent Communication | `sender.py` | Implements signed HMAC-based remote command communication. |

### Docker Services

| Service | Port | Description |
|---|---:|---|
| `db` | 5432 | PostgreSQL database. |
| `webhook` | 5000 | Wazuh webhook receiver. |
| `app` | 5001 | Main Flask application. |
| `poller` | Internal | Background alert synchronization process. |

---

## 4. Technology Stack

| Layer | Technologies |
|---|---|
| Backend | Python, Flask |
| API Integration | REST API, Requests |
| Database | PostgreSQL 16 |
| Database Connectivity | Psycopg2 |
| Security Monitoring | Wazuh Manager |
| Vulnerability Detection | Wazuh Indexer / OpenSearch API |
| Frontend | HTML5, CSS3, JavaScript, Jinja2 |
| Authentication | Flask Sessions, PBKDF2-SHA256 |
| Secret Protection | AES-256-GCM |
| Agent Communication | HMAC-SHA256 |
| Reporting | ReportLab |
| Deployment | Docker, Docker Compose |

---

## 5. Project Structure

```text
ZERO/
│
├── app.py
├── app_vuln.py
├── webhook.py
├── main.py
│
├── models.py
├── sender.py
├── wazuh_executor.py
│
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── db.py
│   ├── helpers.py
│   ├── security.py
│   ├── secrets_store.py
│   ├── wazuh.py
│   ├── playbooks.py
│   ├── agents_sync.py
│   │
│   └── routes/
│       ├── __init__.py
│       ├── auth.py
│       ├── pages.py
│       ├── alerts.py
│       ├── systems.py
│       ├── incidents.py
│       ├── playbooks_routes.py
│       ├── automation.py
│       ├── reports.py
│       ├── audit.py
│       ├── analysis.py
│       ├── metrics.py
│       ├── settings.py
│       └── deadline.py
│
├── migrations/
│
├── templates/
│   ├── login.html
│   ├── dashboard.html
│   ├── alerts.html
│   ├── systems.html
│   ├── health.html
│   ├── incidents.html
│   ├── case_detail.html
│   ├── vulnerabilities.html
│   ├── playbooks.html
│   ├── report.html
│   ├── audit.html
│   └── analysis.html
│
├── static/
│
├── init.sql
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── .gitignore
│
└── README.md
```

The tree represents the documented application layout; individual template and static subdirectories may contain additional files.

---

## 6. Installation

### Prerequisites

- Docker Engine
- Docker Compose V2
- Git
- A running Wazuh Manager
- Wazuh API access
- Wazuh Indexer access for vulnerability monitoring

For manual development:

- Python 3.12
- PostgreSQL 16

### Step 1: Clone the Repository

```bash
git clone https://github.com/naveen-kumar-2k5/ZERO.git

cd ZERO
```

### Step 2: Configure Environment Variables

Create the environment file:

```bash
cp .env.example .env
```

Generate a Flask secret:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(64))"
```

Generate a master encryption key:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Configure `.env`:

```env
SECRET_KEY=your-generated-flask-secret

PG_DB=zerorespong_db
PG_USER=zero
PG_PASSWORD=your-strong-database-password
PG_HOST=localhost
PG_PORT=5432

WEBHOOK_URL=http://127.0.0.1:5000
UI_URL=http://127.0.0.1:5001
POLLER_STALE_SEC=300

WAZUH_HOST=https://YOUR_WAZUH_HOST:55000
WAZUH_USER=your-wazuh-user
WAZUH_PASS=your-wazuh-password

WAZUH_INDEXER_HOST=https://YOUR_WAZUH_HOST:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASS=your-indexer-password
WAZUH_INDEXER_VERIFY=true
WAZUH_INDEXER_TIMEOUT=8
WAZUH_VULN_INDEX=wazuh-states-vulnerabilities-*

APP_ENV=development

MASTER_KEY=64_CHARACTER_HEX_ENCRYPTION_KEY

PUBLIC_URL=http://YOUR_ZERO_HOST:5001
```

The master key must contain exactly 64 hexadecimal characters.

For production, configure certificate verification using trusted certificates.

### Step 3: Build the Application

```bash
docker compose build
```

### Step 4: Start the Platform

```bash
docker compose up -d
```

### Step 5: Verify Containers

```bash
docker compose ps
```

### Step 6: View Logs

```bash
docker compose logs -f
```

Individual services:

```bash
docker compose logs -f app
docker compose logs -f webhook
docker compose logs -f poller
docker compose logs -f db
```

### Step 7: Access ZERO

| Component | Address |
|---|---|
| SOC Dashboard | http://localhost:5001 |
| Webhook Receiver | http://localhost:5000 |

---

## 7. Wazuh Integration

ZERO integrates with Wazuh using two primary mechanisms:

1. Wazuh webhook integration for security event ingestion.
2. Wazuh REST API for agent inventory and security information.

### Configure Wazuh Webhook

Edit the Wazuh Manager configuration file:

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Add the integration configuration:

```xml
<integration>
    <name>custom-zero</name>
    <hook_url>http://ZERO_HOST:5000/webhook</hook_url>
    <alert_format>json</alert_format>
</integration>
```

Replace `ZERO_HOST` with the reachable address of the ZERO server.

The custom integration executable must also be installed and configured according to the Wazuh integration requirements.

Restart Wazuh Manager:

```bash
sudo systemctl restart wazuh-manager
```

### Webhook Processing

The webhook receiver extracts:

- Event timestamp
- Wazuh rule ID
- Rule severity
- Rule description
- MITRE ATT&CK technique
- Agent name
- Agent IP
- Source IP
- Target username
- Threat category information

The parsed events are exposed through:

```http
GET /api/v1/alerts
```

The poller retrieves these records and inserts them into PostgreSQL.

---

## 8. Threat Severity Classification

ZERO maps Wazuh rule levels into four severity groups.

| Wazuh Rule Level | ZERO Severity |
|---|---|
| 16 and above | Critical |
| 14–15 | High |
| 12–13 | Medium |
| 0–11 | Low |

Threat classification uses threat descriptions, MITRE ATT&CK identifiers, and selected Wazuh rule IDs.

### Threat Categories

| Identifier | Category |
|---|---|
| `bf` | Brute Force |
| `pe` | Privilege Escalation |
| `fim` | File Integrity |
| `ra` | Ransomware |

---

## 9. Incident Management Workflow

ZERO provides an incident case management system that organizes related security events into investigation cases.

### Case Lifecycle

```mermaid
flowchart TD
    A["Open"] --> B["Investigating"]
    B --> C["Containing"]
    C --> D["Contained"]
    D --> E["Resolved"]
    B --> F["False Positive"]
```

### Incident Operations

- Create incident cases.
- Associate threat categories and affected agents.
- Assign analysts.
- Update investigation status.
- Execute or document response steps.
- Record case events.
- Upload investigation evidence.
- Generate reports.

### Response Playbooks

Each threat category has a dedicated response guide.

| Playbook | Focus |
|---|---|
| Brute Force | Identify attacking sources and investigate authentication activity. |
| Privilege Escalation | Investigate suspicious privilege changes and elevated activity. |
| File Integrity | Investigate unauthorized file modifications. |
| Ransomware | Investigate affected systems and perform containment. |

Playbook steps include investigation instructions and, where defined, Windows and Linux response commands.

Some steps are informational or analyst-driven; automated execution should not be assumed for every step.

---

## 10. Vulnerability Monitoring

ZERO includes a separate vulnerability monitoring blueprint.

It connects to the Wazuh Indexer using configured credentials and retrieves vulnerability detection records.

### Supported Information

- CVE identifier
- Vulnerability severity
- CVSS base score
- Vulnerability description
- Detection timestamp
- Publication timestamp
- Affected agent
- Package name
- Package version
- Package architecture

### Vulnerability Filters

- Severity
- Agent
- Free-text search
- Result limit

### Vulnerability Endpoints

```http
GET /vulnerabilities

GET /api/v1/vulnerabilities

GET /api/v1/vulnerabilities/agents
```

Query parameters for the vulnerability API include:

```text
severity
agent
q
limit
summary
```

The vulnerability monitor requires Wazuh Indexer credentials and an available vulnerability detection index.

---

## 11. API Reference

The application uses Flask blueprints to organize its routes.

### Authentication

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/login` | Display login page. |
| POST | `/api/v1/auth/login` | Authenticate user. |
| GET | `/logout` | End browser session. |
| POST | `/api/v1/auth/logout` | End API session. |

### Dashboard and Alerts

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/dashboard` | Dashboard information. |
| GET | `/api/v1/alerts/feed` | Filtered security alert feed. |
| GET | `/api/v1/analysis` | Threat analysis aggregates. |
| GET | `/api/v1/metrics` | Platform metrics. |

### Systems and Health

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/systems` | Wazuh agent inventory and activity. |
| GET | `/api/v1/health` | Component health information. |
| GET | `/healthz` | Application health probe. |

### Incident Management

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/incidents` | List incident cases. |
| GET | `/api/v1/incidents/<id>` | Retrieve incident details. |
| GET | `/api/v1/incidents/<id>/deadline` | Retrieve incident reporting deadlines. |

Additional incident creation, updates, playbook execution, event, and evidence operations are implemented in the incidents route module.

### Playbooks

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/playbooks` | List available playbooks. |
| GET | `/api/v1/playbooks/<key>` | Retrieve a playbook. |

### Automation

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/automation/agents` | List registered automation agents. |
| POST | `/api/v1/automation/agents/sync` | Synchronize Wazuh agents. |
| POST | `/api/v1/automation/agents/<name>/rotate-secret` | Rotate agent secret. |
| GET | `/api/v1/automation/agents/<name>/install-script` | Generate endpoint installation instructions. |

### Reports and Audit

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/reports` | List generated reports. |
| GET | `/api/v1/reports/preview/<case_id>` | Preview an incident report. |
| GET | `/api/v1/audit` | Retrieve audit records. |

### Vulnerabilities

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/vulnerabilities` | Retrieve vulnerability findings. |
| GET | `/api/v1/vulnerabilities/agents` | Retrieve agents with vulnerability findings. |

**Authentication:** Protected application routes require an authenticated session. Administrative operations have additional role checks. The webhook and vulnerability blueprint have separate access considerations.

---

## 12. Database Design

ZERO uses PostgreSQL for persistent application data.

The database bootstrap currently defines the following primary tables:

| Table | Responsibility |
|---|---|
| `alerts` | Stores parsed security alerts. |
| `cases` | Stores incident cases. |
| `case_events` | Maintains incident timelines. |
| `case_evidence` | Tracks investigation evidence metadata. |
| `reports` | Stores generated report snapshots. |
| `audit_log` | Stores application audit events. |
| `settings` | Stores organization and reporting settings. |
| `users` | Stores user accounts and password hashes. |

The automation modules also use an `agents` table. Its creation and migration must be verified against the current migration files before a fresh deployment.

### Alert Deduplication

The poller calculates a deduplication hash from selected alert attributes and inserts records using PostgreSQL conflict handling.

This prevents repeated ingestion of identical deduplication keys.

---

## 13. Authentication and Security

ZERO implements several security mechanisms.

### User Authentication

- Session-based authentication.
- PBKDF2-SHA256 password hashing.
- Salted password hashes.
- Legacy password hash migration.
- Active and disabled account states.
- Admin-only route protection.

### Agent Secret Protection

- AES-256-GCM encryption for stored agent secrets.
- Per-agent generated HMAC secrets.
- HMAC-SHA256 signed communication envelopes.
- Timestamp and nonce metadata.
- Signed response verification.

### Wazuh Active Response

The Wazuh response helper supports:

- Wazuh API authentication.
- Cached access tokens.
- Allowlisted response action types.
- Source IP validation.
- Protected IP and network checks.
- Execution result reporting.

Response actions should be explicitly authorized and tested in an isolated environment.

---

## 14. Manual Development Setup

For development without Docker:

### Create Virtual Environment

```bash
python3 -m venv venv

source venv/bin/activate
```

Windows:

```powershell
venv\Scripts\activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
pip install python-dotenv
```

`python-dotenv` is currently imported by the application but is not listed in the committed requirements file. It should be added to `requirements.txt` for reproducible installations.

### Configure PostgreSQL

Create the database:

```sql
CREATE USER zero WITH PASSWORD 'your-password';

CREATE DATABASE zerorespong_db OWNER zero;
```

Initialize the database:

```bash
psql -U zero -d zerorespong_db -f init.sql
```

Ensure all required application migrations have been applied, including the automation-agent schema.

### Start the Webhook

```bash
python webhook.py
```

### Start the Poller

```bash
python main.py
```

### Start the Main Application

```bash
python app.py
```

Run each process in a separate terminal.

---

## 15. Docker Management

Start the complete application:

```bash
docker compose up -d
```

Rebuild after code changes:

```bash
docker compose up -d --build
```

Check running containers:

```bash
docker compose ps
```

View logs:

```bash
docker compose logs -f
```

Restart the Flask application:

```bash
docker compose restart app
```

Stop the platform:

```bash
docker compose down
```

Remove containers and persistent database volumes:

```bash
docker compose down -v
```

**Warning:** The final command permanently removes the PostgreSQL volume and stored database data. Back up the database before using it.

---

## 16. Known Limitations and Deployment Notes

The following points are important when deploying the current implementation:

- The webhook stores its recent alert buffer in memory, so it is not a durable message queue.
- Alert synchronization runs periodically rather than as a guaranteed real-time stream.
- The Flask entry point currently starts the agent synchronization thread twice.
- Some response playbook actions are informational or analyst-driven rather than automatically executed.
- Remote endpoint command execution requires a compatible endpoint receiver.
- The application and webhook should be deployed behind suitable network restrictions.
- TLS certificate verification must be enabled and correctly configured for production.
- Database schema migrations must be applied consistently.
- The development Flask server must not be exposed as a production server.
- Default credentials must be changed before deployment.

---

## 17. Future Development

Potential areas for further development include:

- Durable webhook message processing.
- Improved event correlation.
- Advanced threat intelligence integration.
- Automated incident prioritization.
- More comprehensive response orchestration.
- Endpoint isolation and recovery workflows.
- Enhanced security analytics.
- Production-grade authentication and session management.
- Automated testing and deployment pipelines.

---

## 18. Contributing

Contributions and improvements are welcome.

1. Fork the repository.
2. Create a feature branch.

```bash
git checkout -b feature/your-feature
```

3. Implement and test your changes.
4. Commit your changes.

```bash
git commit -m "Add your feature"
```

5. Push the branch.

```bash
git push origin feature/your-feature
```

6. Submit a Pull Request.

---

## 19. License

No license has currently been specified in the repository. Usage and redistribution rights should be defined by adding a LICENSE file.

---

## Author

**Naveen Kumar**

GitHub: https://github.com/naveen-kumar-2k5

Repository: https://github.com/naveen-kumar-2k5/ZERO

---

<p align="center">
  <strong>ZERO</strong>
  <br/>
  <em>From Security Detection to Incident Resolution.</em>
</p>