# Plan traceability

Maps each section of "TIP complete plan for SOC" (v1.0) to the code that delivers it. Status after an independent line-by-line audit
of the code, followed by fixes. "Differs" means the plan's wording was met in a different way; "Partial" means some of it is not built.

| Plan | Delivered by | Status |
|---|---|---|
| 1 Objectives: collect, normalise, dedupe, enrich IPs/domains/URLs/hashes | `tip/ingest.py`, `normalize.py`, `enrich.py` | Done |
| 1 Critical CVE view (KEV, NVD 9.0+, EPSS) | `frontend/src/Vulns.jsx`, `tip/query.py` | Done |
| 1 Blocklists and SIEM/SOAR feeds | `/feeds/*` in `tip/api.py`, `tip/integrations.py` | Done |
| 1 Daily/weekly digests | Scheduled exports (`maintenance.run_schedules`) notify with a link | Partial: no summary text of what is new |
| 2 Architecture: collectors, normaliser, PostgreSQL + Redis, API, dashboard, export service | `docs/ARCHITECTURE.md` | Done |
| 2 Enrichment: GeoIP, ASN | `enrich.py`, `collectors/geoip.py` (local DB-IP Lite files, IPv4) | Partial: needs the GeoIP source enabled or CSV files copied in |
| 2 Enrichment: score, EPSS, KEV | `scoring.py`, `collectors/epss.py`, `cisa_kev.py` | Done |
| 3 All 19 sources | `tip/collectors/` (20 modules incl. GeoIP); see `docs/COLLECTORS.md` | Done, not run against live feeds in the build environment |
| 3 CERT-In / ISAC feeds | `collectors/local_feeds.py` | Partial: no public CERT-In feed exists, so URLs and file drops are admin-configured |
| 3 Retry, rate limit, error handling per source | `tip/http.py`, `runner.run_source` | Done |
| 3 Raw response and normalised record kept | `base.store_raw`, `raw_fetches` | Done (raw body kept 14 days, then hash and metadata) |
| 3 Dedup key and multi-source history, confidence | `db.py` unique key, `ioc_sources`, `scoring.py` | Done |
| 4A Unified search, filters, 24h/7d views | `query.py`, `Iocs.jsx` | Done; first/last-seen date ranges are in the API, the UI has preset windows |
| 4A Bulk blocklist / false positive / export | `api.bulk`, `Iocs.jsx` | Partial: export uses the active filters, not the ticked rows |
| 4A Relationship view | `api.ioc_detail` | Done |
| 4B CVE view, EPSS sort, advisories, patch report | `Vulns.jsx`, `exports.write_patch_report` | Done |
| 4C Excel with all columns and source attribution | `exports.py`, `docs/EXCEL.md` | Done |
| 4C xlsx, CSV, JSON, STIX 2.1; filters apply | `exports.py` | Done |
| 4C Scheduled export | `maintenance.run_schedules`, `Exports.jsx` | Partial: the UI schedules the preset exports only |
| 4D Six dashboard areas | `frontend/src/*.jsx`, `docs/WIREFRAMES.md` | Done; IOC map is a country bubble plot, no land outlines |
| 4D Dark mode, shortcuts | `main.jsx` | Done |
| 4D Saved views | `api.views_*`, `Iocs.jsx` | Partial: indicators page only; team sharing is in the API, not the UI |
| 4D Alerts: email, Slack, Teams, webhook | `alerts.py` | Done |
| 4D SIEM: MISP, Elastic, Splunk, QRadar, TheHive | `integrations.py` | Done, not tested against real servers |
| 5 Scheduling | `runner.Scheduler` (own scheduler instead of Celery/Airflow) | Differs |
| 5 Monitoring, Prometheus, Grafana | `metrics.py`, `deploy/` | Done, not run live |
| 5 Retention 90 days hot, archive | `maintenance.retention` | Done |
| 5 RBAC, audit log, optional SSO | `auth.py`, `Context.audit` | Done; SSO is reverse-proxy header based |
| 5 Docker Compose | `docker-compose.yml`, `Dockerfile` | Done, not built here |
| 5 Kubernetes / Helm | `deploy/helm/tip` | Written, not rendered or linted here |
| 5 Air-gapped | `TIP_OFFLINE`, `data/import/` | Done |
| 5 Backup and DR | `maintenance.backup`, `docs/OPERATIONS.md` | Done; the encryption key must be backed up separately |
| 6 Stack: FastAPI, SQLAlchemy, Next.js, Tailwind, AG Grid | Starlette, raw SQL, React 19 + esbuild, hand-written CSS, custom table | Differs (the originals could not be installed) |
| 6 PostgreSQL, Redis, openpyxl, JWT, structured logging | `db.py`, `cache.py`, `exports.py`, `auth.py`, `util.JsonFormatter` | Done; PostgreSQL SQL checked on a real server, the Python driver path was not run |
| 7 Phases 1-3 | all of the above | Done except the Partial rows |
| 7 Phase 4: tuning, docs, runbooks, backup | `docs/`, indexes, keyset paging | Partial: no benchmark run |
| 8 Security | `secrets_box.py`, `http.py`, `normalize.py`, CSP in `api.py` | Done |
| 9 Success metrics | `metrics.py`, `X-Export-Ms` | Partial: freshness and failures are measured; publication-to-availability latency, 99% uptime and the 30-second export target are not measured |
| 10 DB schema, API list | `docs/SCHEMA.md`, `docs/API.md` (generated) | Done |
| 10 Collector pseudo-code, wireframes, sample Excel, repo layout | `docs/COLLECTORS.md`, `docs/WIREFRAMES.md`, `docs/EXCEL.md`, `README.md` | Done |
