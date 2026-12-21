# Threat Intelligence Platform (TIP) for the SOC

Collects public threat feeds, normalises and scores them, and gives analysts one place to search
indicators, prioritise vulnerabilities, read advisories and export blocklists and reports.
Built from the "TIP complete plan for SOC" (v1.0). `docs/TRACEABILITY.md` maps every plan item to the code that delivers it.

## Run it

**Quick start (one machine, SQLite, no Docker)**

```
pip install -r requirements.txt
cd frontend && npm install && ESBUILD=./node_modules/.bin/esbuild ./build.sh && cd ..   # skip if tip/static already exists
PYTHONPATH=. python3 -m tip serve          # http://127.0.0.1:8000, collectors run inside
```

First start creates an `admin` user. The password is `TIP_ADMIN_PASSWORD` if set, otherwise a random one
written to `data/initial_admin_password.txt`. Change it after signing in, then delete that file.

**Docker Compose (PostgreSQL + Redis)**

```
cp .env.example .env     # fill in POSTGRES_PASSWORD and TIP_SECRET_KEY
docker compose up -d --build
docker compose --profile monitoring up -d   # optional Prometheus + Grafana
```

**Kubernetes**: `deploy/helm/tip` (see `docs/OPERATIONS.md`).

## Free keys to add (Administration > API keys, or environment)

| Key | Needed for | Where to get it |
|---|---|---|
| `ABUSECH_AUTH_KEY` | MalwareBazaar (abuse.ch now requires a key) | auth.abuse.ch |
| `OTX_API_KEY` | AlienVault OTX pulses | otx.alienvault.com |
| `NVD_API_KEY` (optional) | Faster NVD sync (50 instead of 5 requests per 30 s) | nvd.nist.gov/developers |

Without a key the source shows "needs key" in Administration and the rest keep working.

## Things to know

- **Feodo Tracker** has been reported as frozen since March 2026. The collector treats an empty list as valid
  and flags the source as stale after 30 days rather than failing.
- **CERT-In and ISAC feeds** have no public machine-readable feed. Add URLs under Administration > Sources, or drop
  files into `data/import/local/` (RSS, plain list, or STIX 2.1 JSON).
- **Air-gapped use**: set `TIP_OFFLINE=1`. Collectors read files from `data/import/<source>/` and never open a connection.
- **PostgreSQL** is the production target. Single-node installs can stay on SQLite.
- The map on the IOC Explorer is a bubble plot by country (no land outlines) using a local DB-IP Lite file; enable the GeoIP source to download it.

## Layout

```
tip/            backend (API, collectors, scoring, exports, alerts, integrations, maintenance)
tip/collectors/ one module per source
frontend/       React dashboard source (built into tip/static)
tests/          pytest suite and fixtures
scripts/        seed_demo.py (sample data), gen_docs.py (regenerates docs/API.md and SCHEMA.md)
deploy/         Helm chart, Prometheus rules, Grafana dashboard, Caddyfile
docs/           architecture, collectors, operations, API, schema, Excel layout, traceability
```

## Command line

`python -m tip serve | worker | collect [source...] | create-admin USER | backup | retention | import NAME FILE | sources`




$env:PYTHONPATH="."; .\.venv\Scripts\python.exe -m tip serve --host 10.236.146.194 --port 8004