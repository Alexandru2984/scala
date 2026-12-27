# Scala LogRisk Pipeline

A compact log intelligence pipeline and web application that consumes Nginx access logs, aggregates traffic patterns, and calculates risk scores for suspicious behavior. Built with Scala 3, http4s, and Cats Effect.

## Features

- **Dashboard:** Responsive, mobile-friendly UI with light/dark theme.
- **Overview & Trends:** Summary tiles plus a time-series trend of traffic and high-risk events across reports.
- **Log Input Modes:** Read from configured filesystem paths, or analyze pasted samples.
- **Incremental Parsing:** Only new log lines are read on each run (byte-offset tracking), so memory stays bounded and risk thresholds apply per window instead of over the whole file.
- **Log Parsing:** Standard Nginx combined log format.
- **Aggregation Pipeline:** Top endpoints, status-code breakdown, suspicious user agents.
- **Risk Scoring & Detections:** High 404 counts, burst traffic, sensitive-path probing, endpoint scanning, authentication brute-force, SQL injection, XSS, path traversal, Log4Shell/JNDI, command injection, and anomalous HTTP methods.
- **Reports:** Compact report storage using SQLite, with export and delete.
- **Alerting:** Optional webhook alert on critical/high events.
- **Background Job:** Runs analysis automatically every N minutes.
- **Authentication:** Dashboard protected by HTTP Basic Auth with brute-force rate limiting.
- **Privacy:** Client IPs are hashed/anonymized by default using a salt. Raw logs are not stored.

## Stack

- **Backend:** Scala 3, http4s, Cats Effect, Circe, Doobie (SQLite).
- **Frontend:** Vanilla HTML/CSS/JS with a self-hosted Chart.js (no external CDNs — works under a strict `default-src 'self'` CSP).

## How to Build

Requirements: Java 21+, sbt.

```bash
sbt assembly
```
The output jar will be in `target/scala-3.3.3/scala-logrisk-pipeline-assembly-0.1.0.jar`.

## How to Run

```bash
java -jar target/scala-3.3.3/scala-logrisk-pipeline-assembly-0.1.0.jar
```

Copy `.env.example` to `.env` and fill in the values before starting.

## Testing

```bash
sbt test
```

## Environment Variables

See `.env.example` for the full list. Important variables:
- `APP_PORT` — local port to bind (default: 8080).
- `AUTH_USERNAME` / `AUTH_PASSWORD_HASH` — dashboard credentials (bcrypt hash).
- `LOG_INPUT_PATHS` — comma-separated Nginx log paths to analyze.
- `ANONYMIZE_IPS` / `IP_HASH_SECRET` — IP anonymization salt.
- `ALERT_WEBHOOK_URL` — optional http(s) webhook for alerts.
- `RISK_404_THRESHOLD`, `RISK_BURST_THRESHOLD`, `RISK_AUTHFAIL_THRESHOLD`, `RISK_SCANNER_THRESHOLD` — detection thresholds.

## API Endpoints

Public:
- `GET /health` — health check.
- `GET /api/version` — build/version info.

Protected (HTTP Basic Auth):
- `GET /` — dashboard.
- `GET /api/reports` — list recent reports.
- `GET /api/reports/{id}` — get a specific report.
- `GET /api/reports/{id}/export` — download a report as JSON.
- `DELETE /api/reports/{id}` — delete a report.
- `GET /api/summary` — aggregate stats, severity counts, and trend series.
- `POST /api/analyze` — trigger analysis of the configured log paths.
- `POST /api/analyze/sample` — analyze a pasted sample (size-limited).

## Security and Privacy

- Credentials are verified **before** any protected handler runs, so unauthenticated requests never trigger analysis or database writes.
- Failed logins are rate-limited per client.
- It does not store raw log lines, only aggregated metrics and specific risk-event evidence.
- Client IPs are one-way hashed by default.
- The background job only reads files explicitly configured in `LOG_INPUT_PATHS`.
- The report database is kept compact by automatically cleaning up old entries.

## Production runtime identity

The production service runs as the non-login system user `svc-scala`. Install `deploy/97-scala-logrisk-canary-identity.conf` under `/etc/systemd/system/scala-logrisk-canary.service.d/97-runtime-identity.conf` when provisioning the service. Grant read access to its own configuration and read/write access to its data directory. The explicit adm group is required to read the Nginx telemetry input. Keep the existing application backup identity and ensure its required access to state files is preserved.
