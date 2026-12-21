"""Command line: serve, worker, collect, create-admin, backup, retention, import, check."""
import argparse
import getpass
import os
import sys

from .util import setup_logging


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tip", description="Threat Intelligence Platform for the SOC")
    sub = parser.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve", help="API + dashboard (+ collectors unless --no-collectors)")
    serve.add_argument("--host", default=os.getenv("TIP_HOST", "10.236.146.19"))
    serve.add_argument("--port", type=int, default=int(os.getenv("TIP_PORT", "8004")))
    serve.add_argument("--no-collectors", action="store_true")
    sub.add_parser("worker", help="collectors and maintenance only (no web server)")
    collect = sub.add_parser("collect", help="run sources now, once")
    collect.add_argument("names", nargs="*", help="source names (default: all enabled)")
    admin = sub.add_parser("create-admin", help="create or reset an administrator")
    admin.add_argument("username")
    sub.add_parser("backup", help="write a database snapshot")
    sub.add_parser("retention", help="apply the retention policy now")
    imp = sub.add_parser("import", help="load a file of indicators (one per line) as a local source")
    imp.add_argument("name")
    imp.add_argument("path")
    sub.add_parser("sources", help="list sources and their health")
    args = parser.parse_args(argv)

    setup_logging(os.getenv("TIP_LOG_LEVEL", "INFO"))
    from .context import Context
    ctx = Context()

    if args.cmd == "serve":
        import uvicorn
        from .api import create_app
        uvicorn.run(create_app(ctx, start_scheduler=not args.no_collectors), host=args.host, port=args.port,
                    log_config=None, proxy_headers=bool(os.getenv("TIP_TRUST_PROXY")),
                    forwarded_allow_ips=os.getenv("TIP_TRUST_PROXY") or None)
    elif args.cmd == "worker":
        import time
        from . import runner
        scheduler = runner.Scheduler(ctx)
        scheduler.start()
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            scheduler.shutdown()
    elif args.cmd == "collect":
        from . import runner
        from .collectors import REGISTRY
        runner.seed_sources(ctx)
        for name in args.names or [n for n in REGISTRY if getattr(REGISTRY[n], "enabled_by_default", True)]:
            outcome = runner.run_source(ctx, name)
            res = outcome and outcome["result"]
            print(f"{name:20} ok={outcome and outcome['ok']} "
                  f"{('fetched=%d new=%d' % (res.fetched, res.created)) if res else outcome and outcome['error']}")
    elif args.cmd == "create-admin":
        from . import auth
        password = os.getenv("TIP_ADMIN_PASSWORD") or getpass.getpass("Password (min 12 chars): ")
        auth.check_password_policy(password)
        if ctx.db.one("SELECT 1 AS x FROM users WHERE username=?", (args.username,)):
            ctx.db.execute("UPDATE users SET password_hash=?, role='admin', active=1, token_version=token_version+1 "
                           "WHERE username=?", (auth.hash_password(password), args.username))
        else:
            auth.create_user(ctx, args.username, password, "admin")
        print("ok")
    elif args.cmd == "backup":
        from . import maintenance
        print(maintenance.backup(ctx))
    elif args.cmd == "retention":
        from . import maintenance
        print(maintenance.retention(ctx))
    elif args.cmd == "import":
        from .collectors.base import indicators_from_text
        from .ingest import ingest
        text = open(args.path, encoding="utf-8", errors="replace").read()
        print(ingest(ctx, f"local:{args.name}", 80, indicators_from_text(text, tags=[f"local:{args.name}"])))
    elif args.cmd == "sources":
        from . import runner
        from .api import collector_health
        runner.seed_sources(ctx)
        for s in collector_health(ctx):
            print(f"{s['health']:7} {s['label']:34} {s['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
