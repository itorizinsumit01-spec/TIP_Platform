"""Regenerate docs/API.md and docs/SCHEMA.md from the code.
Run from the project root:  PYTHONPATH=. python3 scripts/gen_docs.py"""
import re
from pathlib import Path
from tip import api, db

docs = Path(__file__).resolve().parent.parent / "docs"
rows = ["# API reference", "",
        "Generated from `tip/api.py` by `scripts/gen_docs.py`; do not edit by hand.", "",
        "**Authentication.** Browser session cookie (writes also need the header `X-Requested-With: tip`),",
        "or `Authorization: Bearer <token>` with a token created under Administration > Users and tokens.", "",
        "**Roles.** viewer < analyst < senior analyst < admin. The minimum role is shown per endpoint.", "",
        "| Method | Path | Minimum role | Purpose |", "|---|---|---|---|"]
for path, methods, role, doc in sorted(api.ROUTE_DOCS, key=lambda r: (r[0], r[1])):
    rows.append(f"| {', '.join(m for m in methods if m != 'HEAD')} | `{path}` | {role} | {doc} |")
rows += ["", f"{len(api.ROUTE_DOCS)} endpoints."]
(docs / "API.md").write_text("\n".join(rows) + "\n")

out = ["# Database schema", "",
       "Generated from `tip/db.py`. The same DDL runs on PostgreSQL 14+ and SQLite.", ""]
for stmt in db.SCHEMA:
    m = re.match(r"\s*CREATE TABLE IF NOT EXISTS (\w+)", stmt)
    if m:
        out += [f"## {m.group(1)}", "", "```sql", stmt.strip(), "```", ""]
    else:
        out += ["```sql", stmt.strip(), "```", ""]
(docs / "SCHEMA.md").write_text("\n".join(out) + "\n")
print("wrote", len(api.ROUTE_DOCS), "endpoints,", sum("CREATE TABLE" in s for s in db.SCHEMA), "tables")
