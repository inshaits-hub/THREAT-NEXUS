# THREAT-NEXUS

A log-analysis and threat-detection platform. THREAT-NEXUS ingests raw server logs, detects suspicious behaviour with rule-based heuristics, scores and prioritises the results, stores them in SQLite, and presents them through a REST API, a command-line interface and a browser dashboard.

Group 03 · Software Construction and Development

[![CI/CD](https://github.com/inshaits-hub/THREAT-NEXUS/actions/workflows/pipeline.yml/badge.svg)](https://github.com/inshaits-hub/THREAT-NEXUS/actions/workflows/pipeline.yml)

Live dashboard: <https://inshaits-hub.github.io/THREAT-NEXUS/>

---

## Table of Contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Project Structure](#project-structure)
4. [Getting Started](#getting-started)
5. [Configuration](#configuration)
6. [REST API](#rest-api)
7. [Command-Line Interface](#command-line-interface)
8. [Dashboard](#dashboard)
9. [Detection Rules and Scoring](#detection-rules-and-scoring)
10. [Deception (Honeypot and SSH Decoy)](#deception-honeypot-and-ssh-decoy)
11. [Testing](#testing)
12. [CI/CD Pipeline](#cicd-pipeline)
13. [Team Workflow](#team-workflow)
14. [Coding Standards](#coding-standards)
15. [Known Limitations](#known-limitations)
16. [Team](#team)

---

## Features

- **Log parsing** of Linux auth logs, web access logs and syslog/firewall lines into normalised events. Unrecognised lines are skipped safely.
- **Rule-based detection**: SSH brute force, SQL injection, XSS, directory traversal, request-rate anomalies, off-hours administrative activity, and path/port scans.
- **Explainable risk scoring** from 0 to 100, with time decay and a list of the factors behind each score.
- **Alert management**: severity normalisation (LOW, MEDIUM, HIGH, CRITICAL), duplicate merging and dashboard-ready payloads.
- **Security Copilot**: a rule and template engine that explains a threat and proposes remediation steps for human review. It never executes commands. It is a backend capability (`GET /api/v1/copilot/<threat_id>`); the dashboard has no Copilot page.
- **Real-time alerts** pushed to the dashboard through Socket.IO (`threat_alert` event).
- **Deception**: HTTP decoy routes and an optional SSH decoy listener that record attacker interaction as threat events.
- **Reports**: downloadable HTML and JSON reports.
- **Three interfaces** over the same analysis code: REST API, CLI and browser dashboard.
- **Docker Compose deployment** with gunicorn and Nginx.

## Architecture

The backend follows a layered design. Each layer has one responsibility and only talks to the layer next to it.

| Layer | Modules | Responsibility |
| --- | --- | --- |
| Presentation | `frontend/` (HTML, CSS, JavaScript) and `src/main.py` (CLI) | Show results and collect uploads and commands. |
| API and orchestration | `src/app.py` | Flask application factory, REST endpoints, Socket.IO events, error handlers. Contains no detection logic. |
| Analysis (pure Python) | `log_parser.py`, `auth_analyzer.py`, `threat_detector.py`, `alert_manager.py`, `scoring.py`, `copilot.py`, `report_generator.py` | Parse, detect, score, prioritise, explain and report. No network or database work, so they are easy to test. |
| Data access | `src/database.py` | Connections, schema, migrations and parameterized queries. |
| Storage | SQLite file (`DB_PATH`) | Persistent storage of logs, threats and summaries. |
| Deception | `honeypot.py`, `ssh_decoy.py` | Decoy HTTP routes and an optional SSH decoy listener. |

The CLI reuses the same analysis modules as the API, so both entry points give the same results and the CLI needs no running server.

### Upload flow

1. The dashboard sends the file to `POST /api/v1/upload`.
2. The route validates the request (missing file, empty name, extension other than `.log`/`.txt`, size above `MAX_UPLOAD_MB`, empty file).
3. The file is decoded as UTF-8 (invalid bytes replaced) and parsed into events.
4. `threat_detector.detect_threats()` applies the detection rules.
5. `alert_manager.process_alerts()` normalises severity, merges duplicates and builds alert payloads.
6. `report_generator.build_summary()` builds the summary counters.
7. Logs, threats and the summary are saved in **one database transaction**; any failure rolls it back.
8. Each alert is pushed to connected dashboards as a `threat_alert` Socket.IO event.
9. The API returns JSON with `status`, `filename`, `parsed_events`, `threats_detected`, `severity_counts`, `high_risk_accounts` and `riskiest_ip`.

### Deployment

With Docker Compose, Flask runs behind gunicorn (one worker with several threads, because Socket.IO keeps connections in memory). Nginx serves the static dashboard and forwards `/api/` and Socket.IO traffic to the API, so the browser sees one origin and needs no CORS setup.

### Data model

Three tables, created by `init_db()` (`_migrate()` adds columns that older databases lack). Tables are not linked by foreign keys.

| Table | Fields |
| --- | --- |
| `logs` | `id`, `timestamp`, `ip`, `user`, `action`, `log_type` (auth/web/syslog), `raw_line` |
| `threats` | `id`, `type` (NOT NULL), `ip`, `severity`, `details`, `path`, `timestamp`, `risk_score` (default 0), `attempts` (default 1), `risk_factors` (JSON list) |
| `summary` | `id`, `total_events`, `total_threats`, `critical_threats`, `unique_ips`, `created_at` |

Indexes: `idx_logs_ip`, `idx_logs_timestamp`, `idx_threats_ip`, `idx_threats_severity`. SQLite runs in WAL mode with a 30-second busy timeout, and only the newest 50,000 threats are kept.

## Project Structure

```
THREAT-NEXUS/
├── .github/workflows/pipeline.yml   # CI/CD pipeline
├── backend/
│   ├── src/                         # app, CLI, analysis modules, database, deception
│   ├── tests/                       # 293 pytest tests in 16 files
│   ├── samples/demo.log             # demo log (auth + nginx + syslog)
│   ├── scripts/build_demo_db.py     # pre-load a demo database
│   ├── Dockerfile                   # gunicorn image, non-root, HEALTHCHECK
│   ├── docker-compose.yml           # API-only compose (api + one-shot cli)
│   ├── requirements.txt
│   ├── .flake8                      # flake8 settings (100 characters)
│   ├── .env.example
│   └── README.md                    # backend details: modules, rules, schema
├── frontend/                        # Static dashboard (HTML, CSS, JS)
├── deploy/nginx.conf                # serves frontend/ and proxies /api/
├── docker-compose.yml               # full stack: api + web (Nginx)
├── .env.example                     # WEB_PORT, SECRET_KEY for the full stack
├── index.html                       # landing page and API contract
└── README.md
```

> The tree is a summary of the main parts. Check the repository for the exact file list.

## Getting Started

### Requirements

- Python 3.11 or newer (CI runs on 3.11; tests also pass on 3.12 and 3.13)
- Git
- Docker and Docker Compose (only for the container deployment)

### Run locally

<<<<<<< Updated upstream
```bash
git clone https://github.com/inshaits-hub/THREAT-NEXUS.git
cd THREAT-NEXUS/backend

python -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate

pip install -r requirements.txt
<<<<<<< Updated upstream
cp .env.example .env        # then edit the values (at least SECRET_KEY)
=======
cp .env.example .env
=======
## Table of Contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Project Structure](#project-structure)
4. [Getting Started](#getting-started)
5. [Configuration](#configuration)
6. [REST API](#rest-api)
7. [Command-Line Interface](#command-line-interface)
8. [Dashboard](#dashboard)
9. [Detection Rules and Scoring](#detection-rules-and-scoring)
10. [Deception (Honeypot and SSH Decoy)](#deception-honeypot-and-ssh-decoy)
11. [Testing](#testing)
12. [CI/CD Pipeline](#cicd-pipeline)
13. [Team Workflow](#team-workflow)
14. [Coding Standards](#coding-standards)
15. [Known Limitations](#known-limitations)
16. [Team](#team)

---

## Features

- **Log parsing** of Linux auth logs, web access logs and syslog/firewall lines into normalised events. Unrecognised lines are skipped safely.
- **Rule-based detection**: SSH brute force, SQL injection, XSS, directory traversal, request-rate anomalies, off-hours administrative activity, and path/port scans.
- **Explainable risk scoring** from 0 to 100, with time decay and a list of the factors behind each score.
- **Alert management**: severity normalisation (LOW, MEDIUM, HIGH, CRITICAL), duplicate merging and dashboard-ready payloads.
- **Security Copilot**: a rule and template engine that explains a threat and proposes remediation steps for human review. It never executes commands.
- **Account security**: SQLite-backed analyst/admin roles, HttpOnly server-side sessions, CSRF protection and interactive account provisioning.
- **Real-time alerts** pushed to the dashboard through Socket.IO (`threat_alert` event).
- **Deception**: HTTP decoy routes and an optional SSH decoy listener that record attacker interaction as threat events.
- **Reports**: downloadable HTML and JSON reports.
- **Three interfaces** over the same analysis code: REST API, CLI and browser dashboard.
- **Docker Compose deployment** with gunicorn and Nginx.

## Architecture

The backend follows a layered design. Each layer has one responsibility and only talks to the layer next to it.

| Layer | Modules | Responsibility |
| --- | --- | --- |
| Presentation | `frontend/` (HTML, CSS, JavaScript) and `src/main.py` (CLI) | Show results and collect uploads and commands. |
| API and orchestration | `src/app.py` | Flask application factory, REST endpoints, Socket.IO events, error handlers. Contains no detection logic. |
| Analysis (pure Python) | `log_parser.py`, `auth_analyzer.py`, `threat_detector.py`, `alert_manager.py`, `scoring.py`, `copilot.py`, `report_generator.py` | Parse, detect, score, prioritise, explain and report. No network or database work, so they are easy to test. |
| Data access | `src/database.py` | Connections, schema, migrations and parameterized queries. |
| Storage | SQLite file (`DB_PATH`) | Persistent storage of logs, threats and summaries. |
| Deception | `honeypot.py`, `ssh_decoy.py` | Decoy HTTP routes and an optional SSH decoy listener. |

The CLI reuses the same analysis modules as the API, so both entry points give the same results and the CLI needs no running server.

### Upload flow

1. The dashboard sends the file to `POST /api/v1/upload`.
2. The route validates the request (missing file, empty name, extension other than `.log`/`.txt`, size above `MAX_UPLOAD_MB`, empty file).
3. The file is decoded as UTF-8 (invalid bytes replaced) and parsed into events.
4. `threat_detector.detect_threats()` applies the detection rules.
5. `alert_manager.process_alerts()` normalises severity, merges duplicates and builds alert payloads.
6. `report_generator.build_summary()` builds the summary counters.
7. Logs, threats and the summary are saved in **one database transaction**; any failure rolls it back.
8. Each alert is pushed to connected dashboards as a `threat_alert` Socket.IO event.
9. The API returns JSON with `status`, `filename`, `parsed_events`, `threats_detected`, `severity_counts`, `high_risk_accounts` and `riskiest_ip`.

### Deployment

With Docker Compose, Flask runs behind gunicorn (one worker with several threads, because Socket.IO keeps connections in memory). Nginx serves the static dashboard and forwards `/api/` and Socket.IO traffic to the API, so the browser sees one origin and needs no CORS setup.

### Data model

Three tables, created by `init_db()` (`_migrate()` adds columns that older databases lack). Tables are not linked by foreign keys.

| Table | Fields |
| --- | --- |
| `logs` | `id`, `timestamp`, `ip`, `user`, `action`, `log_type` (auth/web/syslog), `raw_line` |
| `threats` | `id`, `type` (NOT NULL), `ip`, `severity`, `details`, `path`, `timestamp`, `risk_score` (default 0), `attempts` (default 1), `risk_factors` (JSON list) |
| `summary` | `id`, `total_events`, `total_threats`, `critical_threats`, `unique_ips`, `created_at` |

Indexes: `idx_logs_ip`, `idx_logs_timestamp`, `idx_threats_ip`, `idx_threats_severity`. SQLite runs in WAL mode with a 30-second busy timeout, and only the newest 50,000 threats are kept.

## Project Structure
>>>>>>> Stashed changes
>>>>>>> Stashed changes

python src/app.py           # API on http://127.0.0.1:5000
```

Add `./run_web.sh --demo` (macOS/Linux) or `python scripts/build_demo_db.py --fresh` before starting the API to pre-load the demo data.

Serve the `frontend/` folder over HTTP in a second terminal (the dashboard does not work from `file://`):

```bash
cd frontend
python -m http.server 8123
# open http://127.0.0.1:8123
```

On `localhost` or `127.0.0.1` the dashboard targets the API at `http://127.0.0.1:5000` automatically, and the status badge shows **Live backend**. To use another API address, set the `api-base-url` meta tag in the page `<head>`:

```html
<meta name="api-base-url" content="https://api.example.com/api/v1">
```

### Run with Docker Compose

Two compose files exist:

| Command | Where | Result |
| --- | --- | --- |
| `docker compose up --build` | repository root | Full stack: dashboard on <http://localhost:8080> (set `WEB_PORT` in `.env` to change it) and API behind Nginx. |
| `docker compose up --build` | `backend/` | API only on <http://localhost:5000>. |
| `docker compose run --rm cli` | `backend/` | One-shot CLI run. |
| `docker compose down -v` | either | Stop and discard the database and reports. |

### Try it with the demo log

Upload `backend/samples/demo.log` on the Upload page, or send it to the API:

```bash
cd backend
curl -F "file=@samples/demo.log" http://127.0.0.1:5000/api/v1/upload
```

Expected result: 36 events parsed, 7 threats found, 1 of them critical (riskiest IP `203.0.113.45`).

## Configuration

Settings come from environment variables. `.env.example` documents the defaults; real secrets are never committed (`.env` is git-ignored).

| Variable | Purpose | Default |
| --- | --- | --- |
| `DB_PATH` | SQLite database file | `instance/logs.db` |
| `REPORTS_DIR` | Report output folder | `reports` |
| `MAX_UPLOAD_MB` | Maximum upload size | `16` |
| `ANALYSIS_THRESHOLD` | Brute-force threshold: an alert is raised when failed logins exceed it | `5` |
| `RISK_DECAY_LAMBDA` | Risk score decay rate per hour | empty: `threat_detector.py` uses a 24-hour half-life (about 0.029), `scoring.py` uses 0.05 (see [Known Limitations](#known-limitations)) |
| `HONEYPOT_IPS` | Honeypot IP addresses that add a risk bonus (+20 in `threat_detector.py`) | empty |
| `SOCKETIO_ALLOWED_ORIGINS` | Allowed Socket.IO origins | `*` |
| `SSH_DECOY_ENABLED` | Enable the SSH decoy listener | `0` (off) |
| `FLASK_ENV` | `development` enables debug mode; use `production` for any shared deployment | `development` |
| `SECRET_KEY` | Flask secret key | placeholder. With `FLASK_ENV=production` the app refuses to start if the key is missing, empty or a placeholder |

## REST API

All endpoints are under `/api/v1`.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Service health check. |
| GET | `/summary` | Dashboard counters: total events, total threats, critical threats, unique IPs. |
| GET | `/stats` | Additional dashboard statistics. |
| POST | `/upload` | Upload a `.log` or `.txt` file; parse, analyse and store it. |
| GET | `/threats` | List stored threats, filterable by `ip`, `severity` and `limit`. |
| GET | `/copilot/<threat_id>` | Explanation and remediation suggestions for one stored threat. |
| GET | `/export/report` | Download an HTML or JSON report (`?format=html` or `json`). |
| GET | `/events` | Parsed log events. |

Errors are returned as JSON for status codes 400, 404, 405, 413 and 500.

Example:

```bash
curl -F "file=@samples/demo.log" http://127.0.0.1:5000/api/v1/upload
curl "http://127.0.0.1:5000/api/v1/threats?severity=CRITICAL&limit=10"
```

## Command-Line Interface

Analyse a log file without starting the server:

```bash
cd backend
python src/main.py --log samples/demo.log --export html
python src/main.py --log a.log b.log --export both --threshold 3
python src/main.py --help
```

The CLI uses the same analysis modules as the API. See `backend/README.md` for every flag.

## Dashboard

Pages: Overview (`index.html`), Threats (`threats.html`), Threat detail (`threat-detail.html`), Log events (`log-events.html`) and Upload (`upload.html`).

Pages can be checked without a backend by adding a mock option to the URL: `?mock=1` (sample data), `?mock=empty` (empty state) and `?mock=error` (error banner with Retry).

The **Live** badge on the Threats page shows that the Socket.IO connection is working, and new alerts then appear without a refresh. Live alerts work with the local and Docker Compose set-ups; on the hosted demo server the badge shows *Disconnected* (see [Known Limitations](#known-limitations)).

<<<<<<< Updated upstream
## Detection Rules and Scoring
=======
<<<<<<< Updated upstream
=======
python -m src.provision_user --role admin  # prompts securely; no default account
python src/app.py           # API on http://127.0.0.1:5000
```
>>>>>>> Stashed changes
>>>>>>> Stashed changes

| Rule | Condition |
| --- | --- |
| SSH brute force | More than 5 failed logins from one IP within 60 seconds |
| Web exploits | SQL injection, XSS and directory traversal patterns |
| Request-rate anomaly | More than 60 requests per minute |
| Off-hours admin activity | Administrative activity between 00:00 and 05:59 |
| Scans | More than 20 distinct paths or more than 10 distinct ports within 60 seconds |

<<<<<<< Updated upstream
=======
<<<<<<< Updated upstream
- Start the API with `py src\app.py` (uses `socketio.run`).
- In Docker the API runs gunicorn with **one** worker and many threads;
  do not raise `WEB_CONCURRENCY` above 1 or live alerts will be lost.
- nginx proxies `/socket.io/` with WebSocket upgrade headers.
- Mock mode (`?mock=1`) never opens a socket.
barira add the details 
=======
```bash
cd ../frontend
python -m http.server 8080
```

By default the dashboard talks to the API through the `api-base-url` meta tag in its HTML pages. For a local backend, point it at `http://127.0.0.1:5000/api/v1`.

### Run with Docker Compose

```bash
docker compose up --build
```

Nginx serves the dashboard and proxies `/api/` and Socket.IO to the API. Redis is internal to the Compose network for shared production rate limiting. Set a random 64-hex-character `SECRET_KEY` in `.env` and configure HTTPS at the public reverse proxy before exposing the service.

### Try it with the demo log

Upload `samples/demo.log` on the Upload page (or `POST` it to `/api/v1/upload`). Expected result: 36 events parsed, 7 threats found, 1 of them critical.

## Configuration

Settings come from environment variables. `.env.example` documents the defaults; real secrets are never committed (`.env` is git-ignored).

| Variable | Purpose | Default |
| --- | --- | --- |
| `DB_PATH` | SQLite database file | `instance/logs.db` |
| `REPORTS_DIR` | Report output folder | `reports` |
| `MAX_UPLOAD_MB` | Maximum upload size | `16` |
| `ANALYSIS_THRESHOLD` | Brute-force threshold: an alert is raised when failed logins exceed it | `5` |
| `RISK_DECAY_LAMBDA` | Risk score decay rate per hour | empty (see [Known Limitations](#known-limitations)) |
| `HONEYPOT_IPS` | Honeypot IP addresses that add a risk bonus | empty |
| `CORS_ALLOWED_ORIGINS` | Explicit origins allowed for credentialed API and Socket.IO requests | local development origins; Compose uses localhost:8080 |
| `RATELIMIT_STORAGE_URI` | Rate-limit store (`memory://` only for dev/test; Redis required in production) | `memory://` locally; Compose Redis |
| `LOGIN_RATE_LIMIT` | Login attempts per client IP | `10 per minute` |
| `LOGIN_ACCOUNT_RATE_LIMIT` | Login attempts per hashed account identifier | `10 per minute` |
| `SSH_DECOY_ENABLED` | Enable the SSH decoy listener | `0` (off) |
| `SECRET_KEY` | Session HMAC key; production requires at least 32 bytes and rejects placeholders | development-only value locally; generate a random key for deployment |

### Accounts, roles and browser sessions

The first admin account is created explicitly from `backend/` with
`python -m src.provision_user --role admin`. The command prompts for a username
and password (minimum 12 characters); credentials are not accepted as command
line arguments or printed. Only the first admin can be bootstrapped this way.
Analyst accounts can be provisioned by an operator with
`python -m src.provision_user --role analyst`.

Analysts may read dashboard, event, threat, Copilot and report data. Admins
have those permissions and may upload logs. Health, CSRF-token initialization,
session status, login and existing honeypot decoys remain public.
Authenticated API writes require the session-bound `X-CSRF-Token`.
Browser sessions are SQLite-backed, HttpOnly, SameSite=Lax, idle-expire after
30 minutes and expire absolutely
after 8 hours. Production cookies are Secure; serve production over HTTPS.
API responses are not stored by shared caches. Redis-backed limits are
mandatory in production; development/test memory storage is process-local.

The API health response intentionally omits filesystem paths. The current
Nginx image serves plain HTTP for local use; put it behind a correctly
configured TLS terminator for deployment. HSTS is sent only when Flask sees a
direct HTTPS request; configure HSTS at the trusted TLS edge when TLS is
terminated upstream.

## Backup and Restore

With `docker compose up`, the `backup` service saves a verified copy of the database to `./backups` (host folder) every `BACKUP_INTERVAL_HOURS` (default 24) and keeps the newest `BACKUP_KEEP` (default 7). Backups use SQLite's online backup API, so they are safe while the API is writing, and each one is integrity-checked before it is kept.

```bash
docker compose logs backup                                   # "[backup] wrote ..." = working
docker compose exec backup python scripts/backup_db.py once  # take a backup right now
docker compose exec backup python scripts/backup_db.py verify /backups/<file>.db
```

**Restore** (stop the API first so nothing is writing):

```bash
docker compose stop api backup
docker compose run --rm backup python scripts/backup_db.py restore /backups/<file>.db
docker compose start api backup
```

Restore refuses a corrupt backup, keeps the replaced database as `logs.db.pre-restore-<time>`, and removes stale `-wal`/`-shm` files.

**Restore drill (do this monthly, touches no live data):** restore into a scratch file and check it:

```bash
docker compose run --rm -e DB_PATH=/tmp/drill.db backup python scripts/backup_db.py restore /backups/<file>.db
```

`./backups` is on the same machine as the database. Also copy it somewhere else (another disk, cloud storage) so a lost machine does not lose the backups too.

## Backup and Restore

With `docker compose up`, the `backup` service saves a verified copy of the database to `./backups` (host folder) every `BACKUP_INTERVAL_HOURS` (default 24) and keeps the newest `BACKUP_KEEP` (default 7). Backups use SQLite's online backup API, so they are safe while the API is writing, and each one is integrity-checked before it is kept.

```bash
docker compose logs backup                                   # "[backup] wrote ..." = working
docker compose exec backup python scripts/backup_db.py once  # take a backup right now
docker compose exec backup python scripts/backup_db.py verify /backups/<file>.db
```

**Restore** (stop the API first so nothing is writing):

```bash
docker compose stop api backup
docker compose run --rm backup python scripts/backup_db.py restore /backups/<file>.db
docker compose start api backup
```

Restore refuses a corrupt backup, keeps the replaced database as `logs.db.pre-restore-<time>`, and removes stale `-wal`/`-shm` files.

**Restore drill (do this monthly, touches no live data):** restore into a scratch file and check it:

```bash
docker compose run --rm -e DB_PATH=/tmp/drill.db backup python scripts/backup_db.py restore /backups/<file>.db
```

`./backups` is on the same machine as the database. Also copy it somewhere else (another disk, cloud storage) so a lost machine does not lose the backups too.

## REST API

All endpoints are under `/api/v1`.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Public readiness check; does not reveal filesystem paths. |
| GET | `/auth/csrf` | Start or refresh the CSRF token for the current browser session. |
| POST | `/auth/login` | Public login; requires `X-CSRF-Token`; uses generic invalid-credentials errors. |
| GET | `/auth/session` | Current session status and non-secret account details. |
| POST | `/auth/logout` | Authenticated analyst/admin; requires `X-CSRF-Token`. |
| GET | `/summary`, `/stats`, `/threats`, `/events` | Analyst/admin read access. |
| GET | `/copilot/<threat_id>`, `/export/report` | Analyst/admin read access. |
| POST | `/upload` | Admin only; requires `X-CSRF-Token`. |

The dashboard signs in through `login.html`. API clients must obtain a CSRF
token, submit credentials to `/auth/login` while retaining the returned
cookie, and send `X-CSRF-Token` on state-changing requests. Credentialed CORS
is restricted to `CORS_ALLOWED_ORIGINS`; it is not an authentication or CSRF
substitute. Sensitive API responses use `Cache-Control: no-store`.

## Command-Line Interface

Analyse a log file without starting the server:

```bash
cd backend
python src/main.py --help
```

The CLI uses the same analysis modules as the API.

## Dashboard

Pages: Overview (`index.html`), Threats (`threats.html`), Threat detail (`threat-detail.html`), Log events (`log-events.html`) and Upload (`upload.html`).

Pages can be checked without a backend by adding a mock option to the URL: `?mock=1` (sample data), `?mock=empty` (empty state) and `?mock=error` (error banner with Retry).

The **Live** badge on the Threats page shows that the Socket.IO connection is working. New alerts appear without a refresh.

## Detection Rules and Scoring

| Rule | Condition |
| --- | --- |
| SSH brute force | More than 5 failed logins from one IP within 60 seconds |
| Web exploits | SQL injection, XSS and directory traversal patterns |
| Request-rate anomaly | More than 60 requests per minute |
| Off-hours admin activity | Administrative activity between 00:00 and 05:59 |
| Scans | More than 20 distinct paths or more than 10 distinct ports within 60 seconds |

>>>>>>> Stashed changes
`alert_manager.py` merges duplicate alerts for the same IP and rule inside a 120-second window.

**Explainable alert score** (`scoring.py`): `min(100, frequency + severity + honeypot bonus)` with time decay.

- Frequency: 5 points per attempt, capped at 40.
- Severity: 10, 25, 45 and 60 points for LOW, MEDIUM, HIGH and CRITICAL.
- Honeypot hit: +80.
- Default decay: 0.05 per hour.

<<<<<<< Updated upstream
`threat_detector.py` also computes per-IP risk scores with its own constants (honeypot bonus +20, 24-hour half-life). See [Known Limitations](#known-limitations).
=======
`threat_detector.py` also computes per-IP risk scores with its own constants (see [Known Limitations](#known-limitations)).
>>>>>>> Stashed changes

## Deception (Honeypot and SSH Decoy)

- `honeypot.py` provides HTTP decoy routes that never overlap real routes and record attacker interaction as threat events.
- `ssh_decoy.py` is an optional SSH decoy listener, **off by default**. Enable it with `SSH_DECOY_ENABLED=1`.
- The Security Copilot only returns text for human review, and attacker IPs are validated with the `ipaddress` module before use.

## Testing

<<<<<<< Updated upstream
THREAT-NEXUS has **293 automated pytest tests in 16 files**, and all pass (run on Windows, Python 3.13.5, 30 November 2026). Coverage of the backend source is **93%** (1,550 statements, 116 missed). The suite runs in about 10 to 14 seconds on Windows and about 3 seconds on Linux.
=======
The backend suite currently collects **343 tests**; the latest run completed
with **342 passed, 1 skipped and 93% source coverage** on Windows/Python 3.14.
>>>>>>> Stashed changes

```bash
cd backend
pip install -r requirements.txt
python -m pytest -v                        # all tests
python -m pytest tests/test_parser.py      # one file
<<<<<<< Updated upstream
pip install pytest-cov
python -m pytest --cov=src                 # coverage
```

> Always run the tests from `backend/`. Running pytest from the repository root can collect stray test files outside `backend/tests/` that fail to load.

| Level | Tools | Files |
| --- | --- | --- |
| Unit | pytest | `test_parser.py`, `test_log_parser_basics.py`, `test_threats.py`, `test_alert_manager.py`, `test_scoring.py`, `test_risk_scoring.py`, `test_copilot.py`, `test_reports.py` |
| Route (API) | pytest + Flask test client | `test_api.py`, `test_honeypot_flask.py`, `test_secret_key.py` |
=======
python -m pytest --cov=src                 # coverage
```

> Always run the tests from `backend/`. Running pytest from the repository root also collects stray test files outside `backend/tests/` that fail to load.

| Level | Tools | Files |
| --- | --- | --- |
| Unit | pytest | `test_parser.py`, `test_threats.py`, `test_scoring.py`, `test_risk_scoring.py`, `test_copilot.py`, `test_reports.py` |
| Route (API) | pytest + Flask test client | `test_api.py`, `test_honeypot_flask.py` |
| Authentication/security | pytest + Flask test client | `test_auth_security.py`, `test_provision_user.py`, `test_secret_key.py` |
>>>>>>> Stashed changes
| Integration | pytest, Flask-SocketIO test client | `test_socketio.py`, `test_streaming.py`, `test_cli.py`, `test_ssh_decoy.py` |
| Regression | pytest | `test_import_regression.py` |
| Manual UI | Browser, `?mock=` modes | Dashboard pages |

<<<<<<< Updated upstream
Shared fixtures live in `conftest.py`. The lowest-covered module is `app.py` (81%).
=======
Shared fixtures live in `conftest.py`.
>>>>>>> Stashed changes

**Definition of Done:** `python -m pytest` passes in `backend/`; new behaviour has a test; a bug fix has a test that fails before the fix and passes after it; coverage of the changed module does not drop; CI is green; another member has reviewed the pull request.

## CI/CD Pipeline

One workflow, `.github/workflows/pipeline.yml` ("Threat-Nexus CI/CD Pipeline"), runs on every push and pull request to `development` or `main`, and can be started by hand.

| Job | What it does | Runs when |
| --- | --- | --- |
<<<<<<< Updated upstream
| Build and Unit Tests | Installs Python 3.11 and requirements, compiles all Python files as a syntax check, lints `backend/src` with flake8, runs `python -m pytest -v` from `backend/` | Every run |
=======
| Build and Unit Tests | Installs Python 3.11 and requirements, compiles all Python files as a syntax check, runs `python -m pytest -v` from `backend/` | Every run |
>>>>>>> Stashed changes
| Package Artifact | `docker compose build`, zips the project as `threat-nexus-build.zip` and uploads it as an artifact | After tests pass |
| Deploy to Staging and Integration Tests | Unpacks the artifact (simulated deployment) and runs the tests again | After packaging |
| Production Deploy and Smoke Test | Simulated production deployment and smoke test | Only on `main` |

**Note:** both deployments are simulated with `echo` and file copies. No server is updated by the pipeline.

## Team Workflow

### Branches

| Branch | Purpose |
| --- | --- |
<<<<<<< Updated upstream
| `main` | Stable code, shown in the demo. Changes only through pull requests (ruleset *Main Branch Protection*: 1 approval, code-owner review, resolved conversations, required CI checks). |
=======
| `main` | Stable code, shown in the demo. Changes only through pull requests (ruleset *Main Branch Protection*). |
>>>>>>> Stashed changes
| `development` | Integration branch where finished work is combined and tested before reaching `main`. |
| `insha_dev`, `fariha_dev`, `izza_dev`, `barira_dev` | One personal branch per member. |
| `fix/*`, `feature/*` | Short-lived topic branches for one bug fix or one task. |

### Making a change

```bash
git checkout development
git pull origin development
git checkout -b fix/my-change

# work, then run the tests
cd backend && python -m pytest && cd ..

git add <files>
git commit -m "fix: short description of what and why"
git push -u origin fix/my-change
```

Open a pull request into `development`. A teammate other than the author reviews it with the checklist below. Merge only with an approval, a green CI run and no conflicts.

### Commit messages

Start with a type and a colon (`feat`, `fix`, `docs`, `test`, `ci`, `chore`), write the subject in the imperative mood under about 70 characters, describe what changed and why, make one logical change per commit, and never commit `.env`, virtual environments or generated files.

Example: `fix: move copilot import inside _build_alert to break circular import`

### Pull request review checklist

- **Scope:** one focused change, clear title and description, linked to an issue (`Closes #...`), no unrelated files or secrets.
- **Code style:** PEP 8, type hints and docstrings on new functions.
- **Correctness:** matches the description; edge cases (empty, blank, `None`, hostile input) handled.
- **Tests:** new behaviour has a test; a bug fix has a test that failed before the fix; `python -m pytest` passes in `backend/`.
- **Security:** `?` placeholders in SQL, no hard-coded secrets, user-controlled text escaped when displayed.
- **CI and merge:** CI is green, no conflicts.
- **Documentation:** README or docs updated when behaviour or setup changes.

## Coding Standards

<<<<<<< Updated upstream
- PEP 8 style (`snake_case`, `UPPER_CASE` constants, `CapWords` classes), checked with flake8 (`backend/.flake8`, 100 characters; also run in CI).
=======
- PEP 8 style (`snake_case`, `UPPER_CASE` constants, `CapWords` classes), checked with flake8.
>>>>>>> Stashed changes
- Type hints on function signatures; every module starts with `from __future__ import annotations`.
- A module docstring in every module and docstrings on public functions.
- Parameterized SQL only: values reach SQLite through `?` placeholders, never string concatenation.
- No secrets in Git: settings come from environment variables.
- Defensive input handling: parsers return `None` for lines they cannot read and callers skip them.
- Separation of concerns: analysis modules do no database or network work, and only `database.py` touches SQL.

## Known Limitations

<<<<<<< Updated upstream
| # | Limitation | Status / planned action |
| --- | --- | --- |
| 1 | **Two scoring implementations.** `scoring.py` uses a honeypot bonus of 80 and decay of 0.05/hour; `threat_detector.py` uses a bonus of 20 and a 24-hour half-life (about 0.029/hour). | Open. Make `scoring.py` the single source of truth. |
| 2 | **Docstring and type-hint coverage.** 56 of 121 functions (46%) have a docstring, and 106 of 121 (88%) have a return type hint. `db_path` and `conn` in `database.py` are untyped. | Open. Start with `insert_threats()` and the route handlers in `app.py`. |
| 3 | **No dedicated `test_database.py`**, and `app.py` has the lowest coverage (81%, 38 statements missed). | Open. Add direct database tests and tests for error handlers and Socket.IO events. |
| 4 | **Stray test files** outside `backend/tests/` never run in CI. | Open. Move them into `backend/tests/` or delete them. |
| 5 | **Both deployments in the pipeline are simulated.** | Accepted. Add real integration tests and deployment as future work. |
| 6 | **Hosted deployment differs from a local run**: different risk scores for the same file, and live alerts show *Disconnected* on the hosted server (Socket.IO does not connect through the hosting). | Open. Compare deployed environment variables and code version with the repository. Live alerts work locally and with Docker Compose. |
| 7 | **Regression tests can pass from the module cache** because both imports run in one process. | Open. Run each import in a subprocess. |
| 8 | **CI warns about Node.js 20 deprecation** for the pinned actions. | Open. Update the actions when Node.js 24 versions are released. |

Fixed since the first release: default `SECRET_KEY` (the app now refuses to start in production without a real key), missing flake8 configuration and CI lint step, empty required-checks list on `main`, and missing protection rules on the staging and production environments.
=======
| # | Limitation | Planned action |
| --- | --- | --- |
| 1 | **Two scoring implementations.** `scoring.py` uses a honeypot bonus of 80 and decay of 0.05/hour; `threat_detector.py` uses a bonus of 20 and a 24-hour half-life (about 0.029/hour). | Choose one source of truth. |
| 2 | **Development secret key.** Local development uses a known placeholder on loopback only. | Production rejects missing/placeholders and requires a 32-byte key; generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| 3 | **No lint configuration.** There is no `.flake8`, and CI does not run flake8. | Add `.flake8` with one agreed line length and a CI lint step. |
| 4 | **Docstring coverage is 46%** (106 of 121 functions have return type hints). | Add docstrings, starting with `insert_threats()` and the route handlers in `app.py`. |
| 5 | **No dedicated `test_database.py`**, and `app.py` has the lowest coverage (81%). | Add direct database tests and tests for error handlers and Socket.IO events. |
| 6 | **Two stray test files** sit outside `backend/tests/`. | Move or delete them. |
| 7 | **Ruleset has no required status checks**, so a green pipeline is a team agreement, not a technical block. | Add the CI jobs as required checks on `main`. |
| 8 | **No protection rules on the staging and production environments.** | Add required reviewers to production. |
| 9 | **Both deployments in the pipeline are simulated.** | Add real integration tests and deployment. |
| 10 | **Hosted deployment differs from a local run**: different risk scores for the same file, and live alerts show *Disconnected* on the hosted server (Socket.IO does not connect through the hosting). | Compare deployed environment variables and code version with the repository; live alerts work with the local and Docker Compose set-ups. |
| 11 | **Regression tests can pass from the module cache** because both imports run in one process. | Run each import in a subprocess. |
| 12 | **CI warns about Node.js 20 deprecation** for the pinned actions. | Update the actions when Node.js 24 versions are released. |
>>>>>>> Stashed changes

## Team

Group 03: Insha (`inshaits-hub`), Barira Sohail Khan (`barira-sohail`), Izza Maryam (`izzamaryam74-ctrl`) and Fareeha Naveed (`FareehaNaveed`).

## Documentation

<<<<<<< Updated upstream
Full project documentation (architecture, construction principles, Git workflow, testing, code review, CI, bug lab and review checklist) is delivered with the course submission. Backend details (every module, flag, rule and schema) are in [`backend/README.md`](backend/README.md).
=======
Full project documentation (architecture, construction principles, Git workflow, testing, code review, CI, bug lab and review checklist) is delivered with the course submission.
>>>>>>> Stashed changes
>>>>>>> Stashed changes
