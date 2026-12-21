from tip.context import Context

DROP = ["blocklist_de", "cins_army", "greensnow"]   # sources you turned off

ctx = Context()
marks = ",".join("?" * len(DROP))
where = (f"archived=0 AND blocklisted=0 AND id IN (SELECT ioc_id FROM ioc_sources GROUP BY ioc_id "
         f"HAVING SUM(CASE WHEN source IN ({marks}) THEN 0 ELSE 1 END)=0)")

print("will archive:", ctx.db.scalar(f"SELECT COUNT(*) FROM iocs WHERE {where}", DROP))
if input("type yes to continue: ").strip().lower() == "yes":
    n = ctx.db.execute(f"UPDATE iocs SET archived=1 WHERE {where}", DROP)
    print("archived:", n)
