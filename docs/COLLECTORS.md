# Collectors

Every collector is one module in `tip/collectors/` built on `base.py`: HTTP with retries and exponential backoff,
`429`/`Retry-After` cool-down, per-source interval, the raw response stored (14 days) next to the normalised records,
and a health state (healthy / attention / failing / disabled) visible in Administration > Sources and `/metrics`.

| Source | Kind | Interval | Needs |
|---|---|---|---|
| Feodo Tracker | IP (botnet C2) | 15 min | – (upstream reported frozen since Mar 2026; **off by default**) |
| Blocklist.de | IP | 30 min | – (bulk scanner list; **off by default**) |
| Emerging Threats | IP | 60 min | – |
| CINS Army | IP | 60 min | – (bulk scanner list; **off by default**) |
| GreenSnow | IP | 30 min | – (bulk scanner list; **off by default**) |
| OpenPhish | URL | 15 min | – |
| Phishing.Database | domain | 30 min | – |
| AlienVault OTX | IP, domain, URL, hash | 60 min | `OTX_API_KEY` |
| MalwareBazaar | hash | 60 min | `ABUSECH_AUTH_KEY` |
| URLhaus | URL (malware distribution, online only) | 60 min | `ABUSECH_AUTH_KEY` |
| ThreatFox | IP, domain, URL, hash (with malware family) | 60 min | `ABUSECH_AUTH_KEY` |
| CISA KEV | CVE | 6 h | – |
| NIST NVD (CVSS 9.0+) | CVE | 60 min | `NVD_API_KEY` optional |
| FIRST EPSS | CVE scores | 6 h | – |
| CISA Advisories | advisory | 6 h | – |
| Microsoft MSRC | advisory | 6 h | – |
| SANS ISC | advisory | 6 h | – |
| The Hacker News | advisory | 12 h | – |
| BleepingComputer | advisory | 12 h | – |
| Krebs on Security | advisory | 12 h | – |
| CERT-In / ISAC / local | advisory, indicators | 60 min | URLs you add, or files in `data/import/local/` |
| GeoIP / ASN (DB-IP Lite) | enrichment | checked weekly (published monthly) | disabled by default |

Intervals are defaults; each can be changed through the API (`PATCH /api/sources/{name}`). Feed URLs are in each module.

## Adding a source

Subclass the collector in `base.py`. A plain list feed subclasses `TextListCollector` and sets `url`, `ioc_type`, `tags`; anything else implements `run(state)`: fetch with `self.fetch(url)`, build `Indicator` objects, call `self.store(items)`, and keep a cursor in `state` between runs. The loop is: fetch, parse, validate (done by `store`), merge, score. Then register it in `tip/collectors/__init__.py`,
add a fixture and a test in `tests/test_collectors.py`.

## Verification status

Collectors are tested against recorded fixtures through the real parsing, validation and storage code.
They were **not** run against the live feeds from the build environment (outbound access to those hosts was blocked),
so check the first real run under Administration > Sources and use "Run now" per source.
