# API reference

Generated from `tip/api.py` by `scripts/gen_docs.py`; do not edit by hand.

**Authentication.** Browser session cookie (writes also need the header `X-Requested-With: tip`),
or `Authorization: Bearer <token>` with a token created under Administration > Users and tokens.

**Roles.** viewer < analyst < senior analyst < admin. The minimum role is shown per endpoint.

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/admin/backups` | admin | backups |
| POST | `/api/admin/backups` | admin | backup now |
| POST | `/api/admin/retention` | admin | run retention |
| GET | `/api/advisories` | viewer | advisories |
| GET | `/api/allowlist` | viewer | allowlist list |
| POST | `/api/allowlist` | senior | allowlist add |
| DELETE | `/api/allowlist/{id:int}` | senior | allowlist delete |
| GET | `/api/audit` | admin | audit log |
| POST | `/api/auth/login` | public | login |
| POST | `/api/auth/logout` | public | logout |
| GET | `/api/auth/me` | viewer | me |
| POST | `/api/auth/password` | viewer | change password |
| GET | `/api/channels` | senior | channels |
| POST | `/api/channels` | senior | channel add |
| DELETE | `/api/channels/{id:int}` | senior | channel delete |
| PATCH | `/api/channels/{id:int}` | senior | channel update |
| POST | `/api/channels/{id:int}/test` | senior | channel test |
| GET | `/api/cves` | viewer | cves |
| GET | `/api/cves/heatmap` | viewer | heatmap |
| GET | `/api/cves/{cve}` | viewer | cve detail |
| GET | `/api/delivery` | senior | delivery |
| GET | `/api/exports` | viewer | export history |
| POST | `/api/exports` | analyst | make export |
| GET | `/api/exports/{id:int}/download` | analyst | export download |
| GET | `/api/integrations` | senior | integrations list |
| POST | `/api/integrations` | senior | integration add |
| DELETE | `/api/integrations/{id:int}` | senior | integration delete |
| POST | `/api/integrations/{id:int}/push` | senior | integration push |
| GET | `/api/iocs` | viewer | iocs |
| POST | `/api/iocs` | analyst | add manual |
| POST | `/api/iocs/bulk` | analyst | bulk |
| GET | `/api/iocs/facets` | viewer | facets |
| GET | `/api/iocs/map` | viewer | ioc map |
| GET | `/api/iocs/{id:int}` | viewer | ioc detail |
| GET | `/api/overview` | viewer | overview |
| GET | `/api/schedules` | viewer | schedules |
| POST | `/api/schedules` | senior | schedule add |
| DELETE | `/api/schedules/{id:int}` | senior | schedule delete |
| GET | `/api/settings` | admin | settings get |
| PUT | `/api/settings` | admin | settings put |
| GET | `/api/sources` | viewer | sources |
| PATCH | `/api/sources/{name}` | admin | source update |
| POST | `/api/sources/{name}/run` | senior | source run |
| GET | `/api/tokens` | admin | tokens |
| POST | `/api/tokens` | admin | token add |
| DELETE | `/api/tokens/{id:int}` | admin | token delete |
| GET | `/api/users` | admin | users |
| POST | `/api/users` | admin | user add |
| DELETE | `/api/users/{id:int}` | admin | user delete |
| PATCH | `/api/users/{id:int}` | admin | user update |
| GET | `/api/views` | viewer | views list |
| POST | `/api/views` | viewer | view add |
| DELETE | `/api/views/{id:int}` | viewer | view delete |
| GET | `/feeds/blocklist.txt` | viewer | feed blocklist |
| GET | `/feeds/cves.json` | viewer | feed cves |
| GET | `/feeds/iocs.{fmt}` | viewer | feed iocs |
| GET | `/healthz` | public | healthz |
| GET | `/metrics` | public | metrics endpoint |
| GET | `/readyz` | public | readyz |

59 endpoints.
