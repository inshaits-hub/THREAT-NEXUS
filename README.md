# THREAT-NEXUS

A log-analysis and threat-detection platform that ingests server logs, detects suspicious behaviour using rule-based heuristics, scores and prioritises threats, and stores analysis results in SQLite. Results are accessible through a REST API, command-line interface, and browser dashboard.

**Group 03 · Software Construction and Development**

[![CI/CD](https://github.com/inshaits-hub/THREAT-NEXUS/actions/workflows/pipeline.yml/badge.svg)](https://github.com/inshaits-hub/THREAT-NEXUS/actions/workflows/pipeline.yml)

---

## Table of Contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Project Structure](#project-structure)
4. [Getting Started](#getting-started)
5. [Configuration](#configuration)
6. [Authentication and Access Control](#authentication-and-access-control)
7. [Backup and Restore](#backup-and-restore)
8. [REST API](#rest-api)
9. [Command-Line Interface](#command-line-interface)
10. [Dashboard](#dashboard)
11. [Detection Rules and Scoring](#detection-rules-and-scoring)
12. [Deception](#deception)
13. [Testing](#testing)
14. [CI/CD Pipeline](#cicd-pipeline)
15. [Team Workflow](#team-workflow)
16. [Coding Standards](#coding-standards)
17. [Known Limitations](#known-limitations)
18. [Team](#team)

---

## Features

- **Log parsing:** Parses Linux authentication logs, web access logs, and syslog/firewall entries into normalized events.
- **Rule-based threat detection:** Identifies SSH brute-force attempts, SQL injection, XSS, directory traversal, request-rate anomalies, off-hours administrative activity, and path/port scans.
- **Explainable risk scoring:** Calculates risk scores from 0 to 100 and provides the factors contributing to each score.
- **Alert management:** Normalizes alert severity, merges duplicate alerts, and produces dashboard-ready alert data.
- **Security Copilot:** Uses rules and templates to explain threats and suggest remediation steps for human review. It does not execute commands.
- **Authentication and authorization:** Supports analyst and administrator roles, protected routes, secure sessions, and CSRF protection.
- **Real-time alerts:** Uses Socket.IO to deliver threat alerts to connected dashboards through the `threat_alert` event.
- **HTTP honeypot:** Provides decoy routes that record suspicious interactions.
- **SSH decoy:** An optional SSH listener that records incoming interactions.
- **Reports:** Generates downloadable HTML and JSON reports.
- **Multiple interfaces:** Provides a REST API, CLI, and browser-based dashboard using shared analysis modules.
- **Containerized deployment:** Supports Docker Compose with Gunicorn and Nginx.
- **Database backups:** Supports scheduled SQLite backups, backup verification, and restoration.

---

## Architecture

THREAT-NEXUS follows a modular, layered architecture that separates presentation, application orchestration, threat analysis, persistence, and deception.

| Layer | Components | Responsibility |
|---|---|---|
| Presentation | `frontend/`, `src/main.py` | Dashboard, user interaction, and command-line interface |
| API and orchestration | `src/app.py` | Flask application, API routes, authentication integration, Socket.IO, and request handling |
| Analysis | `log_parser.py`, `auth_analyzer.py`, `threat_detector.py`, `alert_manager.py`, `scoring.py`, `copilot.py`, `report_generator.py` | Parsing, threat detection, scoring, alert processing, explanations, and reports |
| Data access | `src/database.py` | SQLite connections, schema initialization, migrations, queries, and persistence |
| Storage | SQLite | Stores logs, threats, summaries, and application data |
| Deception | `src/honeypot.py`, `src/ssh_decoy.py` | HTTP decoy endpoints and optional SSH decoy listener |

The API and CLI share the same core analysis modules, helping maintain consistent analysis behaviour across interfaces.

### Log Upload and Analysis Flow

1. The dashboard submits a log file to `POST /api/v1/upload`.
2. The API validates the uploaded file, including filename, extension, size, and content.
3. The file is decoded and passed to the log parser.
4. Parsed events are analyzed by the threat detection engine.
5. The alert manager normalizes severity, merges duplicate alerts, and prepares alert payloads.
6. The report generator calculates summary statistics.
7. Logs, threats, and summary data are persisted in a database transaction.
8. Threat alerts are emitted to connected dashboards through Socket.IO.
9. The API returns a JSON response containing the analysis results and summary information.

### Deployment Architecture

In Docker Compose deployment, Gunicorn hosts the Flask backend, while Nginx serves the frontend and proxies API and Socket.IO traffic.

The deployment is configured to use a single application worker with multiple threads to support the current in-memory Socket.IO configuration. Nginx handles WebSocket upgrades for Socket.IO connections.

---

## Project Structure

```text
THREAT-NEXUS/
├── .github/
│   └── workflows/
│       └── pipeline.yml
├── backend/
│   ├── src/
│   │   ├── app.py
│   │   ├── main.py
│   │   ├── log_parser.py
│   │   ├── auth_analyzer.py
│   │   ├── threat_detector.py
│   │   ├── alert_manager.py
│   │   ├── scoring.py
│   │   ├── copilot.py
│   │   ├── report_generator.py
│   │   ├── database.py
│   │   ├── honeypot.py
│   │   └── ssh_decoy.py
│   │
│   ├── tests/
│   ├── requirements.txt
│   └── .env.example
│
├── frontend/
├── deploy/
├── samples/
│   └── demo.log
├── docker-compose.yml
└── README.md
```

This tree represents the main components. Refer to the repository for the complete file structure.

---

## Getting Started

### Requirements

- Python 3.11 or newer
- Git
- Docker and Docker Compose (for containerized deployment)

### Local Installation

Clone the repository:

```bash
git clone https://github.com/inshaits-hub/THREAT-NEXUS.git
cd THREAT-NEXUS/backend
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

**Windows:**

```powershell
.venv\Scripts\activate
```

**Linux/macOS:**

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create your environment file:

**Windows:**

```powershell
Copy-Item .env.example .env
```

**Linux/macOS:**

```bash
cp .env.example .env
```

Edit `.env` and configure the required settings, especially the secret key.

### Start the Backend

From the `backend/` directory:

```bash
python src/app.py
```

The local API is available at:

```text
http://127.0.0.1:5000
```

### Start the Frontend

The frontend should be served over HTTP rather than opened directly through `file://`.

From the repository's `frontend/` directory:

```bash
python -m http.server 8080
```

Open:

```text
http://127.0.0.1:8080
```

Configure the frontend API base URL through the `api-base-url` meta tag in the HTML if necessary.

### Docker Compose

From the repository root:

```bash
docker compose up --build
```

Nginx serves the frontend and proxies backend API and Socket.IO requests.

### Demo Log

The project includes `samples/demo.log` for testing.

Upload it through the dashboard or submit it directly to the API:

```bash
curl -F "file=@samples/demo.log" http://127.0.0.1:5000/api/v1/upload
```

The documented expected sample result is 36 parsed events and 7 detected threats, including 1 critical threat. Actual results should be confirmed against the current detection rules.

---

## Configuration

Application configuration is managed through environment variables. Refer to `backend/.env.example` for available variables and defaults.

| Variable | Description |
|---|---|
| `DB_PATH` | Path to the SQLite database |
| `REPORTS_DIR` | Directory used for report output |
| `MAX_UPLOAD_MB` | Maximum permitted upload size in MB |
| `ANALYSIS_THRESHOLD` | Failed-login threshold for brute-force detection |
| `RISK_DECAY_LAMBDA` | Risk-score decay rate |
| `HONEYPOT_IPS` | IP addresses associated with honeypot risk adjustments |
| `CORS_ALLOWED_ORIGINS` | Allowed origins for credentialed API requests |
| `SOCKETIO_ALLOWED_ORIGINS` | Allowed origins for Socket.IO connections, if supported by the current configuration |
| `RATELIMIT_STORAGE_URI` | Rate-limit storage backend |
| `LOGIN_RATE_LIMIT` | Login rate limit per client IP |
| `LOGIN_ACCOUNT_RATE_LIMIT` | Login rate limit per account identifier |
| `SSH_DECOY_ENABLED` | Enables or disables the SSH decoy listener |
| `SECRET_KEY` | Secret key used for cryptographic session protection |

Do not use placeholder or publicly known secret keys in production.

---

## Authentication and Access Control

THREAT-NEXUS uses authentication and role-based access control to protect application functionality.

### Roles

| Role | Permissions |
|---|---|
| Analyst | Read dashboard data, logs, threats, Copilot explanations, and reports |
| Admin | Analyst permissions and authorized log uploads |

### Account Provisioning

Administrator and analyst accounts are provisioned through the backend CLI.

Create the first administrator:

```bash
cd backend
python -m src.provision_user --role admin
```

Create an analyst account:

```bash
python -m src.provision_user --role analyst
```

The provisioning process prompts for credentials securely. Passwords should not be supplied as command-line arguments or committed to the repository.

### Session Security

The application uses server-side sessions and security controls, including:

- HttpOnly session cookies
- SameSite cookie configuration
- Session expiration
- Secure cookies in production
- CSRF protection for authenticated state-changing requests
- Role-based authorization
- Restricted credentialed CORS
- Rate-limited login attempts
- No-store cache headers for sensitive API responses

Production deployments must use HTTPS and a properly generated secret key.

---

## Backup and Restore

The Docker Compose deployment includes a backup service that periodically creates verified SQLite database backups.

### Backup Configuration

| Variable | Description |
|---|---|
| `BACKUP_INTERVAL_HOURS` | Backup interval |
| `BACKUP_KEEP` | Number of recent backups to retain |

Backups use SQLite's online backup functionality and are integrity-checked before retention.

### Backup Commands

Check the backup service logs:

```bash
docker compose logs backup
```

Create a backup immediately:

```bash
docker compose exec backup python scripts/backup_db.py once
```

Verify a backup:

```bash
docker compose exec backup python scripts/backup_db.py verify /backups/<file>.db
```

### Restore

Stop the services that may write to the database:

```bash
docker compose stop api backup
```

Restore a selected backup:

```bash
docker compose run --rm backup python scripts/backup_db.py restore /backups/<file>.db
```

Restart the services:

```bash
docker compose start api backup
```

The restore procedure verifies the backup, preserves the replaced database, and handles stale SQLite WAL/SHM files according to the restore implementation.

### Restore Drill

Regular restore drills should be conducted using a scratch database rather than production data.

```bash
docker compose run --rm -e DB_PATH=/tmp/drill.db backup python scripts/backup_db.py restore /backups/<file>.db
```

Keep an additional backup copy on separate storage. Backups stored only on the same machine as the original database may be lost if that machine fails.

---

## REST API

All API endpoints are prefixed with:

```text
/api/v1
```

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Service health check |
| GET | `/auth/csrf` | Initialize or retrieve CSRF token |
| POST | `/auth/login` | Authenticate a user |
| GET | `/auth/session` | Retrieve current session status |
| POST | `/auth/logout` | End the authenticated session |
| GET | `/summary` | Retrieve dashboard summary |
| GET | `/stats` | Retrieve additional statistics |
| POST | `/upload` | Upload and analyze a log file; admin access required |
| GET | `/threats` | Retrieve threats, with supported filters |
| GET | `/events` | Retrieve parsed log events |
| GET | `/copilot/<threat_id>` | Get a threat explanation and remediation suggestions |
| GET | `/export/report` | Export an HTML or JSON report |

Authenticated API clients must retain their session cookie and include the CSRF token in state-changing requests.

Credentialed CORS requests are restricted to configured origins. CORS is not a replacement for authentication or CSRF protection.

### Example Requests

Upload a log file:

```bash
curl -F "file=@samples/demo.log" http://127.0.0.1:5000/api/v1/upload
```

Retrieve critical threats:

```bash
curl "http://127.0.0.1:5000/api/v1/threats?severity=CRITICAL&limit=10"
```

---

## Command-Line Interface

The CLI can analyze logs without running the Flask server.

Display available options:

```bash
cd backend
python src/main.py --help
```

The CLI reuses the project's parsing, detection, scoring, and reporting components.

---

## Dashboard

The browser dashboard provides the following pages:

| Page | Description |
|---|---|
| Overview | Dashboard counters and summary information |
| Threats | Threat listings, severity and risk information |
| Threat Detail | Detailed threat information and explanations |
| Log Events | Parsed event information |
| Upload | Upload log files for analysis |

The dashboard supports mock modes for frontend testing without a backend:

| Mode | URL Parameter | Description |
|---|---|---|
| Sample data | `?mock=1` | Displays mock dashboard data |
| Empty state | `?mock=empty` | Displays an empty state |
| Error state | `?mock=error` | Displays an error state |

The Live indicator on the Threats page reflects the Socket.IO connection state. Alerts can appear without requiring a manual page refresh when the connection is working.

---

## Detection Rules and Scoring

### Detection Rules

| Detection | Description |
|---|---|
| SSH Brute Force | Repeated failed logins from the same IP within a detection window |
| SQL Injection | Requests containing SQL injection indicators |
| Cross-Site Scripting (XSS) | Requests containing XSS indicators |
| Directory Traversal | Attempts to access restricted paths |
| Request-Rate Anomaly | Excessive requests within a defined period |
| Off-Hours Admin Activity | Administrative activity detected during unusual hours |
| Path Scan | Requests involving excessive unique paths |
| Port Scan | Activity involving excessive unique ports |

Detection thresholds are configurable where supported by the implementation.

### Risk Scoring

The platform calculates threat risk scores on a scale from 0 to 100.

Scoring considers factors such as:

- Threat severity
- Frequency of suspicious activity
- Honeypot interactions
- Time-based score decay

Scores are capped at 100. Risk factors are included where supported to help explain prioritization.

The scoring behaviour and decay parameters are defined in the project's scoring modules and configuration.

---

## Deception

### HTTP Honeypot

The HTTP honeypot provides decoy routes intended to attract suspicious requests. Interactions with these routes are recorded and may contribute to threat detection and risk scoring.

### SSH Decoy

The SSH decoy is an optional listener that records connection and interaction activity.

It is disabled by default and can be enabled through configuration:

```env
SSH_DECOY_ENABLED=1
```

Only enable the decoy in an environment where you understand the network exposure and have configured appropriate safeguards. Do not expose decoy listeners unintentionally.

---

## Testing

The backend tests are maintained under `backend/tests/`.

Run the full test suite from the backend directory:

```bash
cd backend
python -m pytest -v
```

Run a specific test file:

```bash
python -m pytest tests/test_parser.py
```

Run tests with coverage:

```bash
python -m pytest --cov=src --cov-report=term-missing
```

The test suite covers parsing, detection, scoring, API routes, authentication, database functionality, reporting, CLI behaviour, honeypot functionality, SSH decoy handling, and integration-related behaviour.

Test counts and coverage can change as the project evolves. Run the commands above for the latest verified results.

---

## CI/CD Pipeline

The project uses GitHub Actions through:

```text
.github/workflows/pipeline.yml
```

The pipeline is configured to run on supported pushes, pull requests, and manual triggers according to the workflow configuration.

Pipeline activities include:

- Installing project dependencies
- Syntax checks
- Automated testing
- Packaging the project
- Simulated staging validation
- Simulated production smoke testing

The deployment stages are simulated. They do not deploy the application to a real production server.

The pipeline should be checked through the GitHub Actions interface for the latest execution status.

---

## Team Workflow

### Branch Strategy

| Branch | Purpose |
|---|---|
| `main` | Stable branch used for releases and demonstrations |
| `development` | Integration branch for completed work |
| `insha_dev` | Individual development branch |
| `fariha_dev` | Individual development branch |
| `izza_dev` | Individual development branch |
| `barira_dev` | Individual development branch |
| `feature/*` | Feature-specific branches |
| `fix/*` | Bug-fix branches |

### Making Changes

```bash
git checkout development
git pull origin development
git checkout -b fix/my-change
```

After implementing a change, run the tests:

```bash
cd backend
python -m pytest
```

Commit and push changes on the feature branch when the work is ready, then open a pull request into `development`.

### Commit Messages

Use clear, concise commit messages with a type prefix.

Examples:

```text
feat: add new threat detection rule
fix: correct risk scoring calculation
docs: update installation instructions
test: add parser regression tests
ci: improve pipeline validation
```

### Pull Request Review

Before merging, verify:

- Changes are focused and properly documented.
- Code follows project coding standards.
- Tests cover new behaviour and relevant edge cases.
- Security-sensitive changes have been reviewed.
- CI checks pass.
- No secrets or generated files have been included.
- Documentation is updated where necessary.

---

## Coding Standards

- Follow PEP 8 conventions.
- Use descriptive variable, function, and class names.
- Add type hints to function signatures.
- Document modules and public functions appropriately.
- Use parameterized SQL queries for database values.
- Keep secrets and environment-specific settings out of version control.
- Validate external input.
- Escape untrusted data when displaying it in the frontend.
- Maintain separation between API orchestration, analysis, persistence, and presentation.
- Write tests for new functionality and regression fixes.

---

## Known Limitations

| Limitation | Description |
|---|---|
| Scoring consistency | Some modules may use different risk scoring parameters. |
| Detection accuracy | Rule-based detection may generate false positives or miss threats that require deeper analysis. |
| Deployment | Staging and production deployment steps in CI are simulations. |
| Hosted environment | Hosting configurations may affect Socket.IO connectivity and runtime behaviour. |
| Risk scoring | Risk values may vary depending on configuration, time decay, and detection context. |
| Threat intelligence | Detection relies primarily on implemented rules rather than a comprehensive external threat intelligence feed. |

These limitations should be reassessed as the implementation evolves.

---

## Team

**Group 03**

- Insha — `inshaits-hub`
- Barira Sohail Khan — `barira-sohail`
- Izza Maryam — `izzamaryam74-ctrl`
- Fareeha Naveed — `FareehaNaveed`

---

## Documentation

Additional backend documentation is available in `backend/README.md`, where applicable.

This project was developed as part of the Software Construction and Development course, with emphasis on modular architecture, defensive security, testing, code quality, collaboration, and CI/CD practices.