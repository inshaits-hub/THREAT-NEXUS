# THREAT-NEXUS — Backend

Backend for the THREAT-NEXUS project. It ingests raw log files, normalizes
them with regular expressions, runs a heuristic threat engine over the events,
prioritizes the resulting alerts, stores everything in SQLite and serves both a
REST API and a standalone CLI that writes executive HTML/JSON reports.

The **core analysis modules are pure Python** (no Flask, no DB imports), so the
same pipeline runs from `main.py`, `app.py` or pytest without modification.

## Contents

1. [Setup](#1-setup)
2. [Project structure](#2-project-structure)
3. [CLI](#3-cli-no-server-required)
4. [REST API](#4-rest-api)
   - [4b. Launchers, container and demo data](#4b-launchers-container-and-demo-data)
   - [4c. Live streaming, explainable scoring and deception](#4c-live-streaming-explainable-scoring--deception)
5. [Threat rules](#5-threat-rules-core-module-3)
   - [5b. Dynamic risk scoring](#5b-dynamic-risk-scoring-0100)
6. [Database](#6-database-sqlite)
7. [Supported log formats](#7-supported-log-formats-core-module-1)
8. [Tests](#8-tests)
9. [Configuration](#9-configuration-env)
10. [Notes for team members](#10-notes-for-team-members)

"Core Module N" is the numbering used in the project brief; each module is a
file in `src/`.

---

## 1. Setup

```bash
cd backend
python -m venv .venv
# Windows:  .venv\Scripts\activate      macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # optional - every setting has a built-in default
```

<<<<<<< Updated upstream
Dependencies (`requirements.txt`): `Flask` (API), `flask-socketio` and
`simple-websocket` (live alerts) and `pytest` (tests). `gunicorn` is added by
`requirements-docker.txt` for the container only. Everything else is stdlib.
The Socket.IO client example in section 4c also needs the `python-socketio`
client package.

Python 3.11 or newer. CI runs on 3.11; the tests also pass on 3.12 and 3.13.
=======
<<<<<<< Updated upstream
Dependencies: `Flask` (API) and `pytest` (tests). Everything else is stdlib.
=======
Dependencies (`requirements.txt`): Flask (API), Flask-SocketIO and
simple-websocket (live alerts), Redis (production rate-limit storage), and
pytest (tests). `gunicorn` is added by `requirements-docker.txt` for the
container only. The optional Socket.IO client package is needed only for
external clients.

Python 3.11 or newer. CI runs on 3.11; the tests also pass on 3.12 and 3.13.
>>>>>>> Stashed changes
>>>>>>> Stashed changes

## 2. Project structure

```
backend/
├── .env                    # local config, gitignored (copy from .env.example)
├── .env.example            # tracked template with every setting documented
├── .flake8                 # flake8 settings (100 characters)
├── requirements.txt
├── requirements-docker.txt # + gunicorn, container only
├── pytest.ini              # testpaths = tests
├── Dockerfile              # backend image (gunicorn, non-root, HEALTHCHECK)
├── .dockerignore
├── docker-compose.yml      # api service + one-shot cli service, named volumes
├── run_cli.sh              # launcher: CLI mode
├── run_web.sh              # launcher: REST API mode (--demo seeds the DB)
├── reports/                # generated HTML/JSON executive reports
├── samples/demo.log        # mixed auth.log + nginx + syslog capture
├── scripts/
│   └── build_demo_db.py    # pre-load a database for demos/QA
<<<<<<< Updated upstream
├── tests/                  # 293 tests in 16 files
=======
<<<<<<< Updated upstream
├── tests/
│   ├── conftest.py         # shared fixtures (sample logs, Flask test client)
│   ├── test_parser.py      # regex parsing unit tests
│   ├── test_threats.py     # threat rules, auth analytics, alert handling
│   ├── test_reports.py     # HTML/JSON report tests
│   ├── test_api.py         # REST API integration tests
│   ├── test_cli.py         # end-to-end CLI tests
│   ├── test_scoring.py     # Core 6: explainable score + time decay
│   ├── test_copilot.py     # Core 7: copilot stages + command-safety checks
│   ├── test_honeypot_flask.py # decoys: hits, isolation, hardening, retention
│   ├── test_streaming.py   # Socket.IO threat_alert events
│   └── test_ssh_decoy.py    # opt-in SSH trap listener
=======
├── tests/                  # backend test suite
>>>>>>> Stashed changes
│   ├── conftest.py              # shared fixtures (sample logs, Flask test client)
│   ├── test_parser.py           # regex parsing unit tests
│   ├── test_log_parser_basics.py # small parser edge-case tests
│   ├── LOG_PARSER_TESTS.md      # short parser test guide
│   ├── test_alert_manager.py    # alert prioritization and payload tests
│   ├── ALERT_MANAGER_TESTS.md   # alert-manager test plan and run instructions
│   ├── test_threats.py          # threat rules, auth analytics, alert handling
│   ├── test_reports.py          # HTML/JSON report tests
│   ├── test_api.py              # REST API integration tests
│   ├── test_cli.py              # end-to-end CLI tests
│   ├── test_scoring.py          # Core 6: explainable score + time decay
│   ├── test_risk_scoring.py     # dynamic 0-100 risk scoring (bounds, decay, factors)
│   ├── test_copilot.py          # Core 7: copilot stages + command-safety checks
│   ├── test_honeypot_flask.py   # decoys: hits, isolation, hardening, retention
│   ├── test_streaming.py        # Socket.IO threat_alert events
│   ├── test_socketio.py         # one live alert per stored threat after an upload
│   ├── test_ssh_decoy.py        # opt-in SSH trap listener
<<<<<<< Updated upstream
│   ├── test_secret_key.py       # production refuses a missing/placeholder SECRET_KEY
│   └── test_import_regression.py # alert_manager/copilot circular import stays fixed
=======
│   ├── test_auth_security.py    # sessions, CSRF, roles, CORS, headers and Socket.IO auth
│   ├── test_provision_user.py   # explicit interactive account provisioning
│   ├── test_secret_key.py       # production refuses a missing/placeholder SECRET_KEY
│   └── test_import_regression.py # alert_manager/copilot circular import stays fixed
>>>>>>> Stashed changes
>>>>>>> Stashed changes
└── src/
    ├── app.py              # Flask REST API controller
    ├── auth.py             # SQLite-backed sessions, CSRF and role authorization
    ├── provision_user.py   # interactive admin/analyst account provisioning
    ├── main.py             # standalone CLI entry point
    ├── database.py         # SQLite connection, schema, queries (+ .env loader)
    ├── log_parser.py       # Core 1: regex log ingestion
    ├── auth_analyzer.py    # Core 2: authentication security analytics
    ├── threat_detector.py  # Core 3: heuristic threat engine + IP risk scoring
    ├── alert_manager.py    # Core 4: alert prioritization & badging
    ├── report_generator.py # Core 5: HTML/JSON executive reporting
    ├── scoring.py          # Core 6: explainable 0-100 score + time decay
    ├── copilot.py          # Core 7: security copilot (explain + playbooks)
    ├── honeypot.py         # decoy routes -> CRITICAL HONEYPOT_HIT threats
    └── ssh_decoy.py        # opt-in SSH trap listener (SSH_DECOY_ENABLED)
```

## 3. CLI (no server required)

```bash
./run_cli.sh                                    # wrapper: demo.log, both reports
python src/main.py --log samples/demo.log --export html
python src/main.py --log a.log b.log --export both --threshold 3
python src/main.py --log capture.log --export json --output reports --no-save -q
```

| Flag | Meaning |
|------|---------|
| `--log/-l` | one or more log files (auth.log, nginx/apache access, syslog) |
| `--export` | `html`, `json`, `both` (default) or `none` |
| `--output/-o` | report folder (default `reports/`) |
| `--threshold` | brute-force trigger: alert when failures **exceed** N in 60s (default 5) |
| `--decay-lambda` | risk decay per hour (see 5b) |
| `--honeypot-ips` | comma-separated honeypot destination IPs (see 5b) |
| `--db` | SQLite path (default `DB_PATH` from `.env`) |
| `--no-save` | analyze without writing to the database |
| `--top` | number of alerts printed (default 10) |
| `--quiet/-q` | print only report paths (never colorized, so scripts can capture it) |
| `--color` / `--no-color` | force or suppress ANSI colors (see below) |

**Colors.** Severity badges follow the alert palette — CRITICAL red, HIGH
orange, MEDIUM yellow, LOW blue — and risk scores shift yellow → orange → red
as they climb. Colors turn off automatically when stdout is not a terminal, so
`./run_cli.sh ... > report.txt` stays clean, and `--quiet` output is never
colorized. `NO_COLOR=1` disables them globally; `FORCE_COLOR=1` enables them in
pipes (the compose `cli` service sets this).

Typical output:

```
============================================================================
  THREAT-NEXUS - EXECUTIVE SUMMARY
============================================================================
  Parsed events       : 36
  Threats detected    : 7  (CRITICAL 1 | HIGH 4 | MEDIUM 2 | LOW 0)
  Riskiest IP         : 203.0.113.45 (92/100)
  High-risk accounts  : root
----------------------------------------------------------------------------
  TOP ALERTS (showing 7 of 7)
  [CRITICAL] Successful Brute-Force Login - 203.0.113.45 (risk 92)
  [HIGH    ] SSH Brute-Force Attack - 203.0.113.45 (risk 92)
  ...
============================================================================
  Report(s) written:
    reports/report_20260928_145113.html
```

## 4. REST API

```bash
./run_web.sh --demo           # seed samples/demo.log, then serve on :5000
python src/app.py             # http://localhost:5000  (HOST/PORT come from .env)
```

> **Deployment note:** `.env.example` ships `FLASK_ENV=development`, which
> enables debug mode (reloader + interactive Werkzeug debugger). That is
> intended for local use on `127.0.0.1`. If you change `HOST` so other machines
> can reach the API, also set `FLASK_ENV=production` — never expose the
<<<<<<< Updated upstream
> debugger. With `FLASK_ENV=production` the app refuses to start unless
> `SECRET_KEY` is set to a real value (not empty, not a placeholder). The
> Docker image sets `FLASK_ENV=production` and serves through gunicorn instead
> of the Flask development server.
=======
<<<<<<< Updated upstream
> debugger. The Docker image sets it to `production` and serves through
> gunicorn instead of the Flask development server.
=======
> debugger. With `FLASK_ENV=production` the app refuses to start unless
> `SECRET_KEY` is set to a non-placeholder value of at least 32 bytes. The
> Docker image sets `FLASK_ENV=production` and serves through gunicorn instead
> of the Flask development server.
>>>>>>> Stashed changes
>>>>>>> Stashed changes

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/summary` | `{total_events, total_threats, critical_threats, unique_ips}` |
<<<<<<< Updated upstream
| POST | `/api/v1/upload` | multipart `file` (`.log`/`.txt`) → parse → detect → store |
<<<<<<< Updated upstream
| GET | `/api/v1/threats?ip=&severity=` | stored alerts (`severity=CRITICAL\|HIGH\|MED\|MEDIUM\|LOW`), each with `badge`, `title`, `risk_score`, `risk_factors`, `attempts` |
=======
| GET | `/api/v1/threats?ip=&severity=` | stored alerts (`severity=CRITICAL\|HIGH\|MED\|MEDIUM\|LOW`), each with `badge`, `title`, `risk_score`, `attempts` |
=======
| POST | `/api/v1/upload` | Admin only; multipart `file` (`.log`/`.txt`) → parse → detect → store; requires CSRF |
| GET | `/api/v1/threats?ip=&severity=` | stored alerts (`severity=CRITICAL\|HIGH\|MED\|MEDIUM\|LOW`), each with `badge`, `title`, `risk_score`, `risk_factors`, `attempts` |
>>>>>>> Stashed changes
>>>>>>> Stashed changes
| GET | `/api/v1/export/report?format=` | `html` or `json`, served as a download from `reports/` |
| GET | `/api/v1/events?limit=&ip=` | recent parsed events (live table) |
| GET | `/api/v1/copilot/<threat_id>` | explain + review-only UFW playbook for one threat |
| GET | `/api/v1/stats` | severity distribution, top risk IPs, upload history |
| GET | `/api/v1/health` | service/DB status |
| GET | `/api/v1/auth/csrf` | create/refresh a CSRF token and browser session |
| POST | `/api/v1/auth/login` | public login; requires CSRF and establishes the session cookie |
| GET | `/api/v1/auth/session` | current authentication status |
| POST | `/api/v1/auth/logout` | authenticated analyst/admin; requires CSRF |

<<<<<<< Updated upstream
```bash
curl http://localhost:5000/api/v1/summary
curl -F "file=@samples/demo.log" http://localhost:5000/api/v1/upload
curl "http://localhost:5000/api/v1/threats?ip=203.0.113.45"
curl "http://localhost:5000/api/v1/threats?severity=CRITICAL"
curl "http://localhost:5000/api/v1/export/report?format=html" -o report.html
```

CORS is open (`Access-Control-Allow-Origin: *`) so a separate frontend can call
the API directly. Uploads are capped by `MAX_UPLOAD_MB` (default 16 MB) and
<<<<<<< Updated upstream
validated for the `.log`/`.txt` extension. Errors are returned as JSON for
400, 404, 405, 413 and 500.
=======
validated for the `.log`/`.txt` extension.
=======
All analysis and report endpoints require an analyst or admin session;
uploads are admin-only. Obtain a CSRF token from `/api/v1/auth/csrf`, send it
as `X-CSRF-Token` when logging in, and retain the returned HttpOnly cookie.
Include the current CSRF token on logout and upload requests. The browser
dashboard handles this flow through `login.html`. CORS credentials are
permitted only for explicitly configured `CORS_ALLOWED_ORIGINS`; wildcard
origins are rejected. Uploads remain capped by `MAX_UPLOAD_MB` (default 16 MB)
and accept only `.log`/`.txt` extensions.
>>>>>>> Stashed changes
>>>>>>> Stashed changes

## 4b. Launchers, container and demo data

**Launchers** (both pick up `.venv` automatically, fall back to `python3`):

```bash
./run_cli.sh                              # CLI on the bundled capture
./run_cli.sh -l /var/log/auth.log --export json
./run_web.sh                              # REST API on http://127.0.0.1:5000
./run_web.sh --demo                       # seed the database, then serve
HOST=0.0.0.0 PORT=8080 ./run_web.sh       # reachable from the LAN
```

**Container:**

```bash
docker build -t threat-nexus-backend .
docker run --rm -p 5000:5000 threat-nexus-backend
docker run --rm threat-nexus-backend python src/main.py --log samples/demo.log --export both

docker compose up --build                 # api on :5000 with named volumes
docker compose run --rm cli               # one-shot CLI, colored output
docker compose down -v                    # discard the database and reports
```

The image runs as the unprivileged `appuser`, serves through gunicorn (one
worker with several threads, tunable with `WEB_CONCURRENCY`/`THREADS`; keep a
single worker, because Socket.IO keeps its connections in memory), has a
`HEALTHCHECK` against `/api/v1/health`, and keeps the SQLite database and
reports in named volumes (`db-data`, `reports-data`) so state survives
`docker compose down`. Concurrent access is safe because
`database.get_connection()` enables WAL mode and a 30s busy timeout.

This compose file starts the API only. The full stack (Nginx + dashboard on
port 8080) is started from the repository root.

**Pre-loaded demo database** — the live demo should not depend on an upload
succeeding, so the database can be pre-analyzed:

```bash
python scripts/build_demo_db.py --fresh            # -> instance/logs.db
python scripts/build_demo_db.py -l a.log b.log --db /tmp/qa.db --threshold 3
```

It runs the same pipeline as the CLI and the API, so the dashboard shows the
same numbers a real upload produces: 36 events, 7 alerts, riskiest IP
`203.0.113.45` (92/100). `--fresh` deletes the target first, so re-running
never appends duplicate rows.

## 4c. Live streaming, explainable scoring & deception

**Socket.IO (`threat_alert`)** — every new alert (upload, decoy hit, SSH
<<<<<<< Updated upstream
trap) is streamed instantly:

```python
import socketio                          # pip install "python-socketio[client]"
client = socketio.SimpleClient()
client.connect("http://127.0.0.1:5000")
event, payload = client.receive()   # ('threat_alert', {...})
```
=======
trap) is streamed to connected, authenticated sessions. The browser dashboard
uses the same session cookie; unauthenticated connections are rejected.
External clients must retain a valid session cookie and connect from an
allowlisted origin.
>>>>>>> Stashed changes

Each payload carries the threat plus `score`, `decayed_score`,
`score_factors` and a `copilot` summary (explanation + UFW commands).

**Scoring (Core Module 6, `scoring.py`)** —
`score = min(100, frequency + severity + honeypot_bonus)` and
`decayed_score = score × e^(−λ·hours)` with `RISK_DECAY_LAMBDA`
(`scoring.py` default 0.05 ≈ 14 h half-life, honeypot bonus +80).
`/api/v1/threats` returns `score`, `decayed_score` and the full
`score_factors` breakdown so every number is explainable.

> **Known limitation:** the per-IP `risk_score` in `threat_detector.py`
> (section 5b) uses its own constants (honeypot bonus +20, 24-hour half-life).
> Both implementations are in use until one source of truth is chosen.

**Security Copilot (Core Module 7)** — `GET /api/v1/copilot/<threat_id>`
returns `{analysis, explanation, playbook}`. Commands like
`sudo ufw deny from <IP>` are **recommendations only**: IPs are validated
with `ipaddress`, commands are returned as strings for review, and the
module never executes anything (a unit test asserts no execution
primitives exist in its source).

**Honeypot decoys** — deliberately isolated from the real API: the decoy
path set and the real route set are **disjoint**, enforced by tests
(`test_decoy_rules_disjoint_from_real_rules`), and a request to a real
route never raises an alert. Every decoy hit records a CRITICAL
`HONEYPOT_HIT` with **IP, path and timestamp** (risk 100, +80 deception
bonus) into the same SQLite database, so hits stream and appear in
`/api/v1/threats` (field `path`) like any other alert:

| Decoy path | Masquerades as |
|------------|----------------|
| `/api/v1/admin/backup` | Admin backup API |
| `/wp-login.php` | WordPress login form |
| `/wp-admin/` (+ without slash) | WordPress admin dashboard |
| `/xmlrpc.php` | WordPress XML-RPC |
| `/.env` | Leaked environment file |
| `/.git/config` | Leaked git config |
| `/phpmyadmin/` (+ without slash) | phpMyAdmin login |
| `/admin/config.json` | Admin config file |
| `/cgi-bin/test-cgi` | Legacy CGI script |
| `/server-status` | Apache server-status |

Requester fields are sanitized/bounded and threat rows are pruned to the
newest 50 000. The older standalone FastAPI honeypot was removed; the decoys
above are the only honeypot implementation.

**SSH decoy trap** — opt-in: `SSH_DECOY_ENABLED=1` starts a TCP listener
(default port 2222) that records the source address as a `HONEYPOT_HIT`
and closes the connection. It never speaks SSH and never executes
anything; bind failures log a warning instead of crashing the API.

## 5. Threat rules (Core Module 3)

| Rule | Trigger | Severity |
|------|---------|----------|
| `SSH_BRUTE_FORCE` | >5 failed SSH logins from one IP inside 60s | HIGH (CRITICAL at volume) |
| `SSH_BRUTE_FORCE_SUCCESS` | successful login within 60s after a burst | CRITICAL |
| `SQL_INJECTION` | `UNION SELECT`, `' OR '1'='1`, `information_schema`, `sleep()`, ... | HIGH |
| `XSS_ATTEMPT` | `<script`, `javascript:`, `onerror=`, `document.cookie`, ... | MEDIUM |
| `DIRECTORY_TRAVERSAL` | `../`, `..\`, `/etc/passwd`, `win.ini`, ... | HIGH |
| `TRAFFIC_SPIKE` | >60 requests/min from one IP | MEDIUM/HIGH |
| `OFF_HOUR_ADMIN` | 00:00–05:59 admin paths (`/admin`, `/wp-admin`, `/phpmyadmin`, ...) or sensitive-account logins | MEDIUM |
| `WEB_DIRECTORY_SCAN` | >20 distinct URL paths in 60s | MEDIUM/HIGH |
| `PORT_SCAN` | >10 distinct destination ports in firewall records within 60s | HIGH |

**IP reputation:** every IP gets a 0–100 score = cumulative rule weights
(brute force 35, brute-force success 45, SQLi 30, traversal 25, port scan 30,
XSS 15, spike 15, scan 20, off-hour 10; a rule type counts once per IP) plus a
frequency bonus for failed logins (≤+25) and exploit attempts (≤+15), clamped
to 100.

**Badges** (`alert_manager.py`): `CRITICAL → red`, `HIGH → orange`,
`MEDIUM → yellow`, `LOW → blue`. Redundant alerts for the same IP + rule inside
overlapping 120s windows are merged into one alert with an `occurrences` count,
the highest severity/risk seen, and a structured `payload` for the frontend.

## 5b. Dynamic risk scoring (0–100)

Each IP's `risk_score` is an integer from 0 to 100 (`threat_detector.py`):

```
base  = min(100, frequency_points + severity_points + honeypot_bonus)
score = round(base * exp(-lambda * hours_since_last_event))
```

* **Frequency points** — failed logins (≤ +25) and exploit requests (≤ +15).
* **Severity points** — the rule weights listed above (a rule type counts once per IP).
* **Honeypot bonus** — **+20**, once per source IP, when any of its firewall
  events targets a configured honeypot *destination* IP (`DST=` in the raw
  line). An IP merely appearing in `HONEYPOT_IPS` as a source gets nothing.
* The score is capped at 100 **before** decay; decay can only lower it.
* **Time decay** — `lambda` is per hour. When `RISK_DECAY_LAMBDA` is empty the
  default is `ln(2)/24` ≈ 0.0289 (a 24-hour half-life). `lambda = 0` disables
  decay; negative, NaN or infinite values are rejected (`ValueError` in the
  API, exit code 2 in the CLI).
* **Reference time** — hours are measured from the IP's last event to the
  **newest real timestamp in the analyzed dataset**, *not* the wall clock, so
  old or demo logs do not decay to zero. Events with no usable timestamp
  (e.g. header-less lines) are not decayed.
* An IP whose score decays to 0 is kept with `risk_score: 0` and its factors.

**Explainability** — every threat/alert carries `risk_factors`, a list of
`{factor, points, detail}` entries (`rule:<TYPE>`, `failed_logins`,
`exploit_requests`, `honeypot`, `capped_at_100` and `time_decay`), also returned
by `GET /api/v1/threats`.

**Configuration** — `RISK_DECAY_LAMBDA` / `--decay-lambda` and `HONEYPOT_IPS`
(comma separated) / `--honeypot-ips`; see [Configuration](#9-configuration-env).

## 6. Database (SQLite)

Auto-initialized by `init_db()`; path from `DB_PATH` (default
`backend/instance/logs.db`).

```sql
logs     (id, timestamp, ip, user, action, log_type, raw_line)
threats  (id, type, ip, severity, details, path, timestamp, risk_score, attempts, risk_factors)
summary  (id, total_events, total_threats, critical_threats, unique_ips, created_at)
```

`GET /api/v1/summary` computes live aggregates from `logs`/`threats`;
`summary` keeps a per-upload snapshot for history. The tables are not linked
by foreign keys. Indexes: `idx_logs_ip`, `idx_logs_timestamp`,
`idx_threats_ip`, `idx_threats_severity`.

`path` is the requested path for web threats and decoy hits. `risk_factors` is
a JSON list of the factors behind the score. `attempts` is how many log events
fed the rule (6 failed logins for a brute-force burst, 1 for a single exploit
request) and is summed when `alert_manager` merges duplicate alerts. Databases
created before these columns existed are upgraded automatically by
`init_db()` via `ALTER TABLE`.

## 7. Supported log formats (Core Module 1)

1. **Linux `auth.log`** — `Accepted password`, `Failed password`,
   `Invalid user`, PAM `authentication failure`, `session opened` (syslog
   framed or bare `sshd[...]` lines).
2. **Nginx / Apache** — Combined Log Format, including raw-space request
   targets and missing referrer/agent fields.
3. **Syslog** — `timestamp host process[pid]: message`, incl. `UFW BLOCK`/
   `iptables` records where `SRC=`/`DPT=` become the event's IP and
   destination port.

`parse_log_line()` returns `None` for anything unrecognized; `auth.log`'s
two-line attempt reports (`Invalid user` + `Failed password for invalid user`)
are collapsed into a single failure before counting.

## 8. Tests

<<<<<<< Updated upstream
**293 tests in 16 files, all passing; coverage 93%** (1,550 statements, 116
missed; Windows, Python 3.13.5, 30 November 2026). The suite takes about 3
seconds on Linux and 10 to 14 seconds on Windows.

=======
<<<<<<< Updated upstream
=======
The test suite includes unit, API, authentication, deployment-security and
integration tests. Use the commands below to generate the current test count
and coverage for your checkout.

>>>>>>> Stashed changes
>>>>>>> Stashed changes
```bash
cd backend
python -m pytest            # full backend suite
python -m pytest tests/test_alert_manager.py -v
python -m pytest tests/test_log_parser_basics.py -v
python -m pytest tests/test_threats.py -k brute -v
pip install pytest-cov
python -m pytest --cov=src  # coverage
```

Run the tests from `backend/` (`pytest.ini` sets `testpaths = tests`).

The short parser edge-case guide is in
[`tests/LOG_PARSER_TESTS.md`](tests/LOG_PARSER_TESTS.md).
The alert prioritization, deduplication and payload cases are documented in
[`tests/ALERT_MANAGER_TESTS.md`](tests/ALERT_MANAGER_TESTS.md).

Coverage: regex parsing (all three formats + malformed input), brute-force
threshold/window boundaries, SQLi/XSS/traversal payloads, spike/off-hour/scan
rules, risk-score bounds, auth ratios/high-risk accounts/session windows,
alert deduplication + badge colors + attempt counts, report rendering (incl.
HTML escaping), every REST endpoint (upload, filters, exports, validation
errors), schema migration, CLI color on/off/quiet behavior and the CLI
end-to-end — plus scoring factors/time-decay exactness, copilot playbook
safety (validated IPs, no execution primitives), every decoy route
(isolation both directions, bounded attacker fields, retention),
Socket.IO `threat_alert` emission, the SSH trap (off by default,
records hits, survives handler crashes), the production `SECRET_KEY` check,
and the alert_manager/copilot import regression.

The lowest-covered module is `app.py` (81%).

## 9. Configuration (`.env`)

`cp .env.example .env`, then edit. `.env` is gitignored because it can hold a
<<<<<<< Updated upstream
real `SECRET_KEY`; `.env.example` is the tracked template. Every setting has a
built-in default except `SECRET_KEY`, which must be a real value when
`FLASK_ENV=production`.
=======
<<<<<<< Updated upstream
real `SECRET_KEY`; `.env.example` is the tracked template. Every value below is
also the built-in default, so the app runs with no `.env` at all.
=======
real `SECRET_KEY`; `.env.example` is the tracked template. Production requires
a random `SECRET_KEY` of at least 32 bytes and Redis-backed rate limiting.
The memory rate-limit store is for local development and tests only.
>>>>>>> Stashed changes
>>>>>>> Stashed changes

```
DB_PATH=instance/logs.db     # SQLite location (relative to backend/)
REPORTS_DIR=reports          # generated reports
MAX_UPLOAD_MB=16             # POST /api/v1/upload cap
ANALYSIS_THRESHOLD=5         # brute-force rule threshold
RISK_DECAY_LAMBDA=           # risk decay per hour (empty = built-in default, 0 = off)
HONEYPOT_IPS=                # honeypot destination IPs; sources hitting them get +20 risk
HOST=127.0.0.1  PORT=5000    # API bind address
FLASK_ENV=development        # development = reloader + Werkzeug debugger
<<<<<<< Updated upstream
SECRET_KEY=change-me         # Flask secret; production refuses a missing/placeholder key
=======
<<<<<<< Updated upstream
SECRET_KEY=...               # Flask secret
RISK_DECAY_LAMBDA=0.05       # scoring time-decay rate per hour
>>>>>>> Stashed changes
SOCKETIO_ALLOWED_ORIGINS=*   # Socket.IO CORS origin(s)
=======
SECRET_KEY=change-me         # Flask secret; production refuses a missing/placeholder key
CORS_ALLOWED_ORIGINS=http://localhost:3000,http://127.0.0.1:3000,http://localhost:5000,http://127.0.0.1:5000
RATELIMIT_STORAGE_URI=memory://  # production: redis://redis:6379/0
LOGIN_RATE_LIMIT=10 per minute
LOGIN_ACCOUNT_RATE_LIMIT=10 per minute
>>>>>>> Stashed changes
SSH_DECOY_ENABLED=0          # 1 = start the SSH decoy listener
SSH_DECOY_PORT=2222          # decoy listen port
SSH_DECOY_HOST=0.0.0.0       # decoy bind address
```

<<<<<<< Updated upstream
=======
<<<<<<< Updated upstream
=======
Accounts are never seeded with default credentials. From `backend/`, create
the initial admin with `python -m src.provision_user --role admin`; the
interactive command prompts for credentials without echoing the password.
Additional analyst accounts use the same command with `--role analyst`.
Browser sessions are server-side, HttpOnly and SameSite=Lax, idle-expiring
after 30 minutes and absolutely expiring after 8 hours. Production cookies
are Secure, so production traffic must use HTTPS. The default Nginx
configuration is plain HTTP for local use; configure TLS and HSTS at the
trusted public edge.

>>>>>>> Stashed changes
**`RISK_DECAY_LAMBDA` default:** when empty, `threat_detector.py` uses a
24-hour half-life (`ln(2)/24` ≈ 0.029 per hour) and `scoring.py` uses 0.05 per
hour. Setting one value makes both use it. See the known limitation in
section 4c.

<<<<<<< Updated upstream
=======
>>>>>>> Stashed changes
>>>>>>> Stashed changes
## 10. Notes for team members

* Backend only — no frontend/design files belong here.
* Core modules are import-safe: `from src import threat_detector` works from
  anywhere, and every module also runs as a plain script (`python src/main.py`).
* Alert objects from `/api/v1/threats` already carry `badge`, `title`,
  `severity` and `attempts`, so the UI can render chips and an attempt counter
  without extra mapping.
* Style: `flake8 src` must print nothing (settings in `.flake8`, also run in CI).
