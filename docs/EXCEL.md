# Excel export layout

Exports respect whatever filters are active in IOC Explorer (type, source, severity, score, age, country, tag, CVE, new in 24 h / 7 d, blocklisted).
Formats: xlsx, CSV, JSON, STIX 2.1. Text cells are always stored as text, so feed content can never run as a spreadsheet formula (CSV cells starting with `= + - @` are prefixed).

## IOC workbook (`tip-iocs-<timestamp>.xlsx`)

Sheet **IOCs**, header row frozen with filters, one row per indicator ("one row per source" layout is also available, which repeats the indicator once per reporting feed):

| Column | Content |
|---|---|
| IOC Value | The indicator (IP, domain, URL or hash) |
| Type | IP, Domain, URL, Hash |
| Sources | Every feed that reported it (source attribution) |
| First Seen / Last Seen | UTC timestamps across all sources |
| Confidence / Score | 0-100 |
| Severity | Critical, High, Medium, Low |
| Tags / Description | Malware family, threat type, feed tags |
| Related CVE | CVEs linked through feed data |
| Country, ASN | From the local GeoIP files, when loaded |
| Export Timestamp | When the file was produced |

The per-source layout adds Source, Source First Seen, Source Last Seen and Source Reference.
Sheet **Export Info**: report title, who exported, count, layout, the filters used, and how the score is derived.

## Patch priority report (`tip-patch-priority-<timestamp>.xlsx`)

Sheets: **Summary** (counts per tier, the method, sources), **Patch Priority (all)** (every CVE, sorted by tier), **CISA KEV**, and **NVD Critical 30d** (the window is the report's day count). Tiers:

- **P1 - patch now**: in CISA KEV and also used by ransomware, or EPSS 0.5 or higher, or the KEV due date is within 7 days (or already passed).
- **P2 - patch soon**: in CISA KEV, or EPSS 0.1 or higher.
- **P3 - scheduled**: every other CVSS 9.0+ vulnerability.

Columns: Priority, CVE, Vendor, Product, CVSS, EPSS, EPSS Percentile, In CISA KEV, KEV Added, KEV Due, Ransomware Use, Published,
Required Action / Description, Linked Advisories, Linked IOCs, Sources.

Tier thresholds are in `tip/query.py` (`priority_tier`).
