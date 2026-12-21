# Architecture

```
 feeds (19 sources) ──► collectors ──► normalise + validate ──► dedup/merge ──► score ──┐
   (retry, rate limit,   raw response     defang/refang, reject      type+value key,     │
    backoff, offline)    kept 14 days     private ranges, allowlist  per-source history  ▼
                                                                         PostgreSQL / SQLite
                                                                         Redis (cache, optional)
                                                                                │
        ┌──────────────┬───────────────┬──────────────┬─────────────────────────┤
     REST API       alerts          integrations    exports/reports        /metrics
   (Starlette)   email/Slack/Teams   MISP, Splunk,    xlsx, CSV, JSON,     Prometheus
        │          webhook (HMAC)     Elastic, QRadar,  STIX 2.1, patch      Grafana
   React dashboard                    TheHive, webhook  priority report
```

**Processes.** `serve` runs the API and dashboard; `worker` runs the scheduler (collectors, alert evaluation,
integration pushes, scheduled exports, retention, backups). In Compose and Helm the API scales out and exactly one worker runs.
A single-node install can run everything in one process with `serve`.

**Storage.** One schema for PostgreSQL and SQLite (`docs/SCHEMA.md`). Redis is only a cache; without it an
in-memory cache is used.

**Scoring** (`tip/scoring.py`): strongest source weight, scaled by that source's reliability (analyst false-positive
feedback lowers it by up to 40%), plus 12 per additional confirming source, plus 10 when linked to a CISA KEV CVE,
minus an age penalty (not applied to file hashes). False positives score 0. Severity bands: 90 critical, 70 high, 50 medium.

**Security.** Passwords hashed with scrypt; session cookie is HttpOnly and SameSite=Strict with a CSRF header; API tokens are
stored hashed; feed API keys and channel/integration secrets are encrypted at rest (Fernet, key from `TIP_SECRET_KEY`);
XML parsed with defusedxml; spreadsheet cells never become formulas; CSP restricts the dashboard to its own origin;
every change and export is written to the audit log.

**Roles.** viewer (read) < analyst (blocklist, false positive, export, alerts view) < senior analyst (allowlist, channels,
saved team views, integrations) < admin (users, keys, sources, retention, audit).
