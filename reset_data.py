"""Wipe collected data, keep API keys, users and settings. Run: python reset_data.py [--yes]"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

print("TIP reset script started", flush=True)

from tip import maintenance
from tip.context import Context

WIPE = ["ioc_sources", "ioc_cves", "iocs", "raw_fetches", "cves", "advisories", "collector_runs",
        "delivery_log", "export_files"]


def main():
    ctx = Context()
    db = ctx.db
    keys = [r["key"] for r in db.query("SELECT key FROM settings WHERE secret=1")]
    print("Data folder:", ctx.config.data_dir)
    print("API keys that will be kept:", ", ".join(keys) or "none stored in the dashboard")
    print("Rows now:", {t: db.scalar(f"SELECT COUNT(*) FROM {t}") for t in ("iocs", "cves", "advisories")}, flush=True)
    if "--yes" not in sys.argv:
        if input("Type RESET and press Enter to delete all collected data: ").strip() != "RESET":
            print("Cancelled, nothing changed.")
            return
    print("Backup written:", maintenance.backup(ctx), flush=True)
    with db.tx():
        for table in WIPE:
            db.execute(f"DELETE FROM {table}")
        db.execute("UPDATE source_state SET running_since=NULL, last_run=NULL, last_success=NULL, last_error=NULL, "
                   "consecutive_failures=0, last_count=0, last_new=0, data_updated_at=NULL, cursor=NULL, next_run=?",
                   (maintenance.iso(),))
    for folder in ("exports", "archive"):
        for f in (ctx.config.data_dir / folder).glob("*"):
            f.unlink(missing_ok=True)
    for f in (ctx.config.data_dir / "import").rglob("*.done"):
        f.unlink(missing_ok=True)
    ctx.audit("system", "data_reset", "", "collected data wiped; settings and keys kept")
    print("Done. Start the server again: python -m tip serve")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("RESET FAILED:", type(exc).__name__, exc)
        sys.exit(1)
