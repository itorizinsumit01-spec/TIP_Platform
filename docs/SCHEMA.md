# Database schema

Generated from `tip/db.py`. The same DDL runs on PostgreSQL 14+ and SQLite.

## iocs

```sql
CREATE TABLE IF NOT EXISTS iocs (
        id {pk}, type TEXT NOT NULL, value TEXT NOT NULL, host TEXT,
        created TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        confidence INTEGER NOT NULL DEFAULT 0, severity TEXT NOT NULL DEFAULT 'low',
        tags TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
        country TEXT, asn TEXT, as_org TEXT,
        source_count INTEGER NOT NULL DEFAULT 0,
        is_fp INTEGER NOT NULL DEFAULT 0, fp_reason TEXT,
        blocklisted INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0,
        alerted INTEGER NOT NULL DEFAULT 0,
        UNIQUE(type, value))
```

```sql
CREATE INDEX IF NOT EXISTS ix_iocs_created ON iocs(created)
```

```sql
CREATE INDEX IF NOT EXISTS ix_iocs_last_seen ON iocs(last_seen)
```

```sql
CREATE INDEX IF NOT EXISTS ix_iocs_conf ON iocs(confidence)
```

```sql
CREATE INDEX IF NOT EXISTS ix_iocs_host ON iocs(host)
```

```sql
CREATE INDEX IF NOT EXISTS ix_iocs_alerted ON iocs(alerted)
```

## ioc_sources

```sql
CREATE TABLE IF NOT EXISTS ioc_sources (
        ioc_id INTEGER NOT NULL, source TEXT NOT NULL,
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        times_seen INTEGER NOT NULL DEFAULT 1, weight INTEGER NOT NULL DEFAULT 50,
        reference TEXT, context TEXT, group_key TEXT, raw_id INTEGER,
        PRIMARY KEY (ioc_id, source))
```

```sql
CREATE INDEX IF NOT EXISTS ix_ioc_sources_source ON ioc_sources(source)
```

```sql
CREATE INDEX IF NOT EXISTS ix_ioc_sources_group ON ioc_sources(group_key)
```

## ioc_cves

```sql
CREATE TABLE IF NOT EXISTS ioc_cves (
        ioc_id INTEGER NOT NULL, cve_id TEXT NOT NULL, source TEXT NOT NULL,
        PRIMARY KEY (ioc_id, cve_id, source))
```

```sql
CREATE INDEX IF NOT EXISTS ix_ioc_cves_cve ON ioc_cves(cve_id)
```

## raw_fetches

```sql
CREATE TABLE IF NOT EXISTS raw_fetches (
        id {pk}, source TEXT NOT NULL, fetched_at TEXT NOT NULL, url TEXT NOT NULL,
        sha256 TEXT NOT NULL, size INTEGER NOT NULL, body TEXT)
```

```sql
CREATE INDEX IF NOT EXISTS ix_raw_source ON raw_fetches(source, fetched_at)
```

## cves

```sql
CREATE TABLE IF NOT EXISTS cves (
        cve_id TEXT PRIMARY KEY, published TEXT, modified TEXT, first_seen TEXT NOT NULL,
        cvss DOUBLE PRECISION, cvss_version TEXT, severity TEXT, description TEXT,
        vendor TEXT, product TEXT, refs TEXT,
        kev INTEGER NOT NULL DEFAULT 0, kev_added TEXT, kev_due TEXT, kev_action TEXT,
        kev_ransomware INTEGER NOT NULL DEFAULT 0,
        epss DOUBLE PRECISION, epss_percentile DOUBLE PRECISION, epss_date TEXT,
        alerted INTEGER NOT NULL DEFAULT 0)
```

```sql
CREATE INDEX IF NOT EXISTS ix_cves_kev ON cves(kev, kev_added)
```

```sql
CREATE INDEX IF NOT EXISTS ix_cves_cvss ON cves(cvss, published)
```

```sql
CREATE INDEX IF NOT EXISTS ix_cves_epss ON cves(epss)
```

## advisories

```sql
CREATE TABLE IF NOT EXISTS advisories (
        id {pk}, source TEXT NOT NULL, guid TEXT NOT NULL, title TEXT NOT NULL,
        url TEXT, summary TEXT, published TEXT NOT NULL, fetched TEXT NOT NULL,
        cve_ids TEXT NOT NULL DEFAULT '', UNIQUE(source, guid))
```

```sql
CREATE INDEX IF NOT EXISTS ix_adv_pub ON advisories(published)
```

## source_state

```sql
CREATE TABLE IF NOT EXISTS source_state (
        name TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
        interval_minutes INTEGER NOT NULL, next_run TEXT, running_since TEXT,
        last_run TEXT, last_success TEXT, last_error TEXT,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        last_count INTEGER NOT NULL DEFAULT 0, last_new INTEGER NOT NULL DEFAULT 0,
        data_updated_at TEXT, cursor TEXT)
```

## collector_runs

```sql
CREATE TABLE IF NOT EXISTS collector_runs (
        id {pk}, source TEXT NOT NULL, started TEXT NOT NULL, ok INTEGER NOT NULL,
        fetched INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0, error TEXT)
```

```sql
CREATE INDEX IF NOT EXISTS ix_runs_source ON collector_runs(source, started)
```

## users

```sql
CREATE TABLE IF NOT EXISTS users (
        id {pk}, username TEXT NOT NULL UNIQUE, password_hash TEXT, role TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL,
        token_version INTEGER NOT NULL DEFAULT 0, sso_subject TEXT)
```

## api_tokens

```sql
CREATE TABLE IF NOT EXISTS api_tokens (
        id {pk}, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
        created TEXT NOT NULL, created_by TEXT, last_used TEXT)
```

## settings

```sql
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT, secret INTEGER NOT NULL DEFAULT 0)
```

## audit_log

```sql
CREATE TABLE IF NOT EXISTS audit_log (
        id {pk}, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT, detail TEXT, ip TEXT)
```

```sql
CREATE INDEX IF NOT EXISTS ix_audit_at ON audit_log(at)
```

## saved_views

```sql
CREATE TABLE IF NOT EXISTS saved_views (
        id {pk}, owner TEXT NOT NULL, name TEXT NOT NULL, page TEXT NOT NULL,
        filters TEXT NOT NULL, shared INTEGER NOT NULL DEFAULT 0)
```

## allowlist

```sql
CREATE TABLE IF NOT EXISTS allowlist (
        id {pk}, pattern TEXT NOT NULL UNIQUE, note TEXT, created_by TEXT, created TEXT NOT NULL)
```

## channels

```sql
CREATE TABLE IF NOT EXISTS channels (
        id {pk}, name TEXT NOT NULL, kind TEXT NOT NULL, config TEXT NOT NULL,
        events TEXT NOT NULL, min_confidence INTEGER NOT NULL DEFAULT 80,
        enabled INTEGER NOT NULL DEFAULT 1)
```

## integrations

```sql
CREATE TABLE IF NOT EXISTS integrations (
        id {pk}, name TEXT NOT NULL, kind TEXT NOT NULL, config TEXT NOT NULL,
        min_confidence INTEGER NOT NULL DEFAULT 70, enabled INTEGER NOT NULL DEFAULT 1,
        last_cursor TEXT, last_run TEXT, last_status TEXT)
```

## delivery_log

```sql
CREATE TABLE IF NOT EXISTS delivery_log (
        id {pk}, at TEXT NOT NULL, target TEXT NOT NULL, event TEXT NOT NULL,
        items INTEGER NOT NULL DEFAULT 0, ok INTEGER NOT NULL, error TEXT)
```

## schedules

```sql
CREATE TABLE IF NOT EXISTS schedules (
        id {pk}, name TEXT NOT NULL, kind TEXT NOT NULL, format TEXT NOT NULL,
        filters TEXT NOT NULL, frequency TEXT NOT NULL, hour INTEGER NOT NULL DEFAULT 6,
        channel_id INTEGER, next_run TEXT NOT NULL, last_run TEXT, created_by TEXT,
        enabled INTEGER NOT NULL DEFAULT 1)
```

## export_files

```sql
CREATE TABLE IF NOT EXISTS export_files (
        id {pk}, filename TEXT NOT NULL, format TEXT NOT NULL, kind TEXT NOT NULL,
        items INTEGER NOT NULL, created TEXT NOT NULL, created_by TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0, stored INTEGER NOT NULL DEFAULT 0)
```

