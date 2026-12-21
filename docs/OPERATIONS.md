# Operations

## Install
See README. Required: Python 3.11+, `pip install -r requirements.txt` (`psycopg[binary]` is only used with PostgreSQL).
Set `TIP_DATABASE_URL=postgresql://user:pass@host:5432/tip` to use PostgreSQL; leave empty for SQLite in `data/`.

## Environment

| Variable | Purpose |
|---|---|
| `TIP_SECRET_KEY` | Encrypts stored keys and secrets. Keep a copy outside the backups. If unset, a key file is created in `data/` |
| `TIP_DATABASE_URL`, `TIP_REDIS_URL` | PostgreSQL and Redis |
| `TIP_ADMIN_USER`, `TIP_ADMIN_PASSWORD` | First-run administrator |
| `TIP_BASE_URL`, `TIP_SECURE_COOKIES` | Public URL; set cookies to secure behind HTTPS |
| `TIP_OFFLINE` | Air-gapped mode |
| `TIP_METRICS_TOKEN` | Bearer token for `/metrics` (an API token also works) |
| `TIP_SSO_HEADER` | Trust a user-name header from a reverse proxy (only from peers you list) |
| `OTX_API_KEY`, `ABUSECH_AUTH_KEY`, `NVD_API_KEY` | Feed keys |

## Kubernetes
```
kubectl create secret generic tip-secrets \
  --from-literal=TIP_SECRET_KEY=... --from-literal=TIP_DATABASE_URL=postgresql://... \
  --from-literal=TIP_ADMIN_PASSWORD=...
helm install tip deploy/helm/tip --set image.repository=REGISTRY/tip --set ingress.host=tip.example.internal
```
The chart runs N API pods and one worker, an optional Redis, an ingress, a nightly backup CronJob and a ServiceMonitor (optional).
It was not rendered or installed in the build environment; run `helm lint` and `helm template` first.

## Air-gapped
Set `TIP_OFFLINE=1`. On a connected machine download each feed to `data/import/<source>/` (file names are not significant),
copy the folder across, and the next scheduled run (or "Run now") ingests it. Fonts and scripts are bundled; the dashboard makes no external requests.

## Backups and disaster recovery
- Daily backup (keeps the latest 14): SQLite online backup or `pg_dump`, written to `data/backups/`. Run now: Administration > Retention and feeds, or `python -m tip backup`. The Helm chart also has a nightly CronJob (02:17).
- Copy `data/backups/` off the machine. Back up `TIP_SECRET_KEY` separately; without it saved API keys and channel secrets cannot be decrypted (re-enter them).
- Restore: stop api and worker. SQLite: `gunzip -k tip-<stamp>.db.gz` and replace `data/tip.db` with it. PostgreSQL (backups are plain SQL): create an empty database, then `gunzip -c tip-<stamp>.sql.gz | psql "$TIP_DATABASE_URL"`. Start again; collectors backfill the gap. The `pg_dump` in the image must be at least as new as the server: the image installs the Debian client, so for PostgreSQL 16 use a newer base or run the dump from your database host's own cron instead.
- Rebuild from nothing: deploy, restore the dump, or accept an empty start; indicators repopulate from the feeds in a few hours.

## Retention
Indicators not seen for 90 days move to the archive (hidden from search, kept for history; blocklisted ones are never archived); archived records are purged after 365 days
into `data/archive/*.jsonl.gz`. Raw responses are kept 14 days. All periods are editable under Administration > Retention and feeds.

## Monitoring
`/metrics` (Prometheus) exposes collector health, freshness, failures, success ratio, run time, indicator counts, KEV and critical CVE counts, database size and free disk.
`deploy/alerts.yml` has the alert rules; `deploy/grafana/dashboards/tip-collectors.json` is the dashboard. Logs are JSON lines on stdout.
Liveness `/healthz`, readiness `/readyz`.

## Runbook
- **A source shows "failing"**: Administration > Sources shows the last error and a Run now button (senior analyst and above). Typical causes: missing or expired key, blocked outbound access, feed moved.
- **No data at all**: check outbound HTTPS from the worker, or use offline mode.
- **Too many false positives**: mark them false positive (this lowers that source's reliability) or add to the allowlist.
- **Forgot admin password**: `python -m tip create-admin admin` (prompts for a password, or uses `TIP_ADMIN_PASSWORD`).
