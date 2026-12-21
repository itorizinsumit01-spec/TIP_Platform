# Dashboard wireframes

Left navigation with six areas (shortcut: `g` then the letter), search with `/`, theme with `t`, help with `?`.
The ribbon under the title bar is the last 24 hours of ingest, one bar per hour.

## Overview  (`g o`)
```
┌ nav ┬──────────────────────────────────────────────────────────────┐
│ Ov  │ Overview                          [24 h ingest ribbon ▁▃▅▇▅▃▂] │
│ IOC ├───────────┬───────────┬───────────┬───────────┬──────────────┤
│ Vul │ IPs  new  │ Domains   │ URLs      │ Hashes    │ Critical CVEs│
│ Adv │ 24 h      │ 24 h      │ 24 h      │ 24 h      │ added today  │
│ Exp ├───────────┴───────────┴───────────┼───────────┴──────────────┤
│ Adm │ Top sources (last 24 h)           │ Collector health         │
│     │ source ........ count bar        │ ● healthy ◐ attention ✕  │
│     │                                   │   failing  (per source)  │
└─────┴───────────────────────────────────┴──────────────────────────┘
```

## IOC Explorer  (`g i`)
```
┌ search / ┐ type ▾ source ▾ score ≥ ▾ window: 24h 7d 30d all  country ▾ tag ▾  [Save view] [Export]
├──────────────────────────────────────────────┬─────────────────────┤
│ ☐ value            type src  score sev last  │  Country bubble map │
│ ☐ 185.220.101.4    IP   3    92  ▲ crit  2h  │  (IPs, by country)  │
│ ☐ evil.example     dom  1    61  ● med   5h  │                     │
│ j/k move  x select  Enter open  b blocklist  │                     │
└──────────────────────────────────────────────┴─────────────────────┘
Selecting rows shows: [Add to blocklist] [Mark false positive]
Detail drawer: sources with first/last seen and reference, related hashes/domains/CVEs, history, actions.
```

## Vulnerability Center  (`g v`)
```
Tabs: Must patch (KEV) | Critical 7 days | Critical 30 days | All     sort: priority / EPSS / CVSS
┌ heat map: CVSS band (rows) × EPSS band (columns), cell = count, KEV marked ┐
├ table: priority CVE vendor/product CVSS EPSS KEV due ransomware advisories ┤
└ [Generate patch priority report]                                           ┘
```

## Advisories  (`g a`)
```
Source filter chips (CISA, MSRC, SANS ISC, The Hacker News, BleepingComputer, Krebs, local)
Chronological list: title, source, date, CVEs mentioned
```

## Exports and reports  (`g e`)
```
Pre-built export cards (each with Schedule), plus [Custom export]; formats xlsx csv json stix
Custom export: filters + layout (one row per indicator / per source) + format
Scheduled exports: preset, frequency, hour, notify channel     History: file, who, when, rows, duration, [Download]
```

## Administration  (`g x`)
```
Tabs: Sources | API keys | Alerts | Integrations | False positives | Users and tokens | Retention and feeds | Audit log
Sources: name, status (healthy/attention/failing/needs key), last run, next run, interval, [Run now] [Disable]
```
