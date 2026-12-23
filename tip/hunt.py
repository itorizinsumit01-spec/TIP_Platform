"""Threat-hunt queries with the platform's indicators already inside, ready to paste into a SIEM.

Three queries per SIEM: IP addresses, domains + URLs, file hashes. Each only searches the tables or events that hold that
kind of field. Sentinel and CrowdStrike are built in; any other SIEM can be added as a template with placeholders.
"""
import json
import re
from datetime import datetime, timezone

from . import query
from .util import ago

KINDS = ("ip", "domain", "url", "hash")
MAX_PER_TYPE = 1000
PLACEHOLDERS = ("IPS", "DOMAINS", "URLS", "HOSTS", "HASHES")


# ------------------------------------------------------------------ choosing the indicators
def strip_scheme(url):
    return re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", str(url).strip()).rstrip("/")


def host_of_url(url):
    return strip_scheme(url).split("/")[0].split("?")[0].split(":")[0].lower()


def collect(db, since, until, per_type=250, min_score=80, min_sources=2):
    """The best `per_type` indicators overall across all types that a source first reported inside the range."""
    filters = {"types": list(KINDS), "identified_from": since or "", "identified_to": until or "", "active": True,
               "active_days": 0, "active_max": per_type, "min_confidence": min_score, "min_sources": min_sources}
    _, rows = query.list_iocs(db, filters, sort="confidence", order="desc", limit=per_type)
    out = {kind: [] for kind in KINDS}
    for r in rows:
        if r["type"] in out:
            out[r["type"]].append(r["value"])
    return normalise(out)


def normalise(iocs):
    out = {
        "ip": sorted(set(iocs.get("ip", []))),
        "domain": sorted({d.lower().rstrip(".") for d in iocs.get("domain", [])}),
        "url": sorted({strip_scheme(u) for u in iocs.get("url", []) if strip_scheme(u)}),
        "hash": sorted({h.lower() for h in iocs.get("hash", [])})}
    out["hosts"] = sorted(set(out["domain"]) | {host_of_url(u) for u in out["url"] if host_of_url(u)})
    return out


def lit(values):
    return "[" + ", ".join(json.dumps(v) for v in values) + "]"


def header(comment, label, counts, lookback):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (f"{comment} {label}\n{comment} Generated {now} | {counts} | search the last {lookback} days\n"
            f"{comment} A hit is a lead, not a verdict: check the indicator's source and score in the platform first.\n")


# ------------------------------------------------------------------ Microsoft Sentinel (KQL)
def _branch(table, where, entity, matched, field, detail):
    return (f'( {table}\n  | where TimeGenerated > ago(lookback)\n  | where {where}\n'
            f'  | project TimeGenerated, SourceTable = "{table}", Entity = tostring({entity}), MatchedIOC = tostring({matched}),\n'
            f'            Field = "{field}", Detail = tostring({detail}) )')


def _scan(table, var):
    """For tables whose columns vary by connector: look for the indicator anywhere in the row."""
    return (f'( {table}\n  | where TimeGenerated > ago(lookback)\n  | extend Row = tostring(pack_all())\n'
            f'  | where Row has_any ({var})\n'
            f'  | project TimeGenerated, SourceTable = "{table}", Entity = "", MatchedIOC = "(see Detail)", Field = "any column",\n'
            f'            Detail = substring(Row, 0, 400) )')


def _union(branches):
    return "union isfuzzy=true\n" + ",\n".join(branches) + "\n| sort by TimeGenerated desc"


def sentinel_ip(v="ioc_ips"):
    ci = lambda col: f'column_ifexists("{col}", "")'
    b = [
        _branch("SigninLogs", f"IPAddress in ({v})", "UserPrincipalName", "IPAddress", "IPAddress",
                'strcat(AppDisplayName, " | result ", ResultType, " | ", Location)'),
        _branch("AADServicePrincipalSignInLogs", f"IPAddress in ({v})", "ServicePrincipalName", "IPAddress", "IPAddress",
                'strcat(ResourceDisplayName, " | result ", ResultType)'),
        _branch("AADManagedIdentitySignInLogs", f"IPAddress in ({v})", ci("ServicePrincipalName"), "IPAddress", "IPAddress",
                'strcat("result ", ResultType)'),
        _branch("AADUserRiskEvents", f"IpAddress in ({v})", "UserPrincipalName", "IpAddress", "IpAddress",
                'strcat(RiskEventType, " | ", RiskLevel, " | ", RiskState)'),
        _branch("AuditLogs", f"tostring(InitiatedBy) has_any ({v})", "InitiatedBy.user.userPrincipalName", '"(see Detail)"',
                "InitiatedBy", 'strcat(OperationName, " | ", Result, " | ", tostring(InitiatedBy))'),
        _branch("OfficeActivity", f"ClientIP has_any ({v})", "UserId", "ClientIP", "ClientIP", 'strcat(OfficeWorkload, " | ", Operation)'),
        _branch("SecurityEvent", f'IpAddress in ({v}) or {ci("SourceAddress")} in ({v}) or {ci("DestAddress")} in ({v})', "Computer",
                f'coalesce(iff(IpAddress in ({v}), IpAddress, ""), iff({ci("SourceAddress")} in ({v}), {ci("SourceAddress")}, ""), {ci("DestAddress")})',
                "IpAddress / SourceAddress / DestAddress", 'strcat("EventID ", EventID, " | ", Activity, " | ", Account)'),
        _branch("Syslog", f"HostIP in ({v}) or SyslogMessage has_any ({v})", "HostName",
                f'iff(HostIP in ({v}), HostIP, "(in message)")', "HostIP / SyslogMessage",
                'strcat(ProcessName, " | ", substring(SyslogMessage, 0, 300))'),
        _branch("CommonSecurityLog", f"SourceIP in ({v}) or DestinationIP in ({v})", 'strcat(DeviceVendor, " ", DeviceProduct)',
                f"iff(SourceIP in ({v}), SourceIP, DestinationIP)", "SourceIP / DestinationIP",
                'strcat(Activity, " | ", DeviceAction, " | dport ", tostring(DestinationPort))'),
        _branch("AGWAccessLogs", f"ClientIp in ({v})", "Host", "ClientIp", "ClientIp",
                'strcat(HttpMethod, " ", Host, RequestUri, " -> ", tostring(HttpStatus))'),
        _branch("AGWFirewallLogs", f"ClientIp in ({v})", "Hostname", "ClientIp", "ClientIp",
                'strcat(Action, " | ", Message, " | ", RequestUri)'),
        _branch("Heartbeat", f"ComputerIP in ({v})", "Computer", "ComputerIP", "ComputerIP", 'strcat(OSType, " | ", Category)'),
        _branch("BehaviorAnalytics", f'{ci("SourceIPAddress")} in ({v}) or {ci("DestinationIPAddress")} in ({v})',
                ci("UserPrincipalName"), f'iff({ci("SourceIPAddress")} in ({v}), {ci("SourceIPAddress")}, {ci("DestinationIPAddress")})',
                "SourceIPAddress / DestinationIPAddress", 'strcat(ActivityType, " | ", ActionType)'),
        _branch("Anomalies", f"SourceIpAddress in ({v}) or DestinationIpAddress in ({v})", "coalesce(UserName, SourceDevice, DestinationDevice)",
                f"iff(SourceIpAddress in ({v}), SourceIpAddress, DestinationIpAddress)", "SourceIpAddress / DestinationIpAddress",
                'strcat(RuleName, " | score ", tostring(Score))'),
        _branch("AlertEvidence", f"RemoteIP in ({v}) or LocalIP in ({v})", "DeviceName", f"iff(RemoteIP in ({v}), RemoteIP, LocalIP)",
                "RemoteIP / LocalIP", 'strcat(Title, " | ", EntityType)'),
        _branch("AzureDiagnostics", f'{ci("clientIP_s")} in ({v}) or {ci("clientIp_s")} in ({v}) or {ci("CallerIPAddress")} in ({v})',
                "Resource", f'coalesce(iff({ci("clientIP_s")} in ({v}), {ci("clientIP_s")}, ""), iff({ci("clientIp_s")} in ({v}), {ci("clientIp_s")}, ""), {ci("CallerIPAddress")})',
                "clientIP_s / CallerIPAddress", 'strcat(ResourceType, " | ", Category, " | ", OperationName)'),
        _branch("SecurityAlert", f"tostring(Entities) has_any ({v})", "CompromisedEntity", '"(see Detail)"', "Entities",
                'strcat(AlertName, " | ", AlertSeverity)'),
    ]
    b += [_scan(t, v) for t in ("BehaviorEntities", "SentinelBehaviorEntities", "CrowdStrikeAlerts", "CrowdStrikeDetections",
                                "CrowdStrikeHosts", "ProofPointData_CL", "ProofpointCheckpoint_CL")]
    return _union(b)


def sentinel_web(v="ioc_web"):
    ci = lambda col: f'column_ifexists("{col}", "")'
    b = [
        _branch("CommonSecurityLog", f"DestinationHostName has_any ({v}) or RequestURL has_any ({v})", 'strcat(DeviceVendor, " ", DeviceProduct)',
                f"iff(DestinationHostName has_any ({v}), DestinationHostName, RequestURL)", "DestinationHostName / RequestURL",
                'strcat(Activity, " | ", DeviceAction, " | src ", SourceIP)'),
        _branch("AlertEvidence", f"RemoteUrl has_any ({v})", "DeviceName", "RemoteUrl", "RemoteUrl", 'strcat(Title, " | ", EntityType)'),
        _branch("AGWAccessLogs", f"Host has_any ({v}) or RequestUri has_any ({v}) or OriginalRequestUriWithArgs has_any ({v})", "ClientIp",
                f"iff(Host has_any ({v}), Host, RequestUri)", "Host / RequestUri", 'strcat(HttpMethod, " ", Host, RequestUri, " -> ", tostring(HttpStatus))'),
        _branch("AGWFirewallLogs", f"RequestUri has_any ({v}) or DetailedData has_any ({v})", "ClientIp",
                f"iff(RequestUri has_any ({v}), RequestUri, DetailedData)", "RequestUri / DetailedData", 'strcat(Action, " | ", Message)'),
        _branch("OfficeActivity", f"OfficeObjectId has_any ({v}) or SiteUrl has_any ({v})", "UserId",
                f"iff(OfficeObjectId has_any ({v}), OfficeObjectId, SiteUrl)", "OfficeObjectId / SiteUrl",
                'strcat(OfficeWorkload, " | ", Operation, " | ", ClientIP)'),
        _branch("SecurityEvent", f'{ci("CommandLine")} has_any ({v})', "Computer", ci("CommandLine"), "CommandLine",
                'strcat("EventID ", EventID, " | ", Account)'),
        _branch("Syslog", f"SyslogMessage has_any ({v})", "HostName", '"(in message)"', "SyslogMessage",
                'strcat(ProcessName, " | ", substring(SyslogMessage, 0, 300))'),
        _branch("AzureDiagnostics", f'{ci("requestUri_s")} has_any ({v}) or {ci("host_s")} has_any ({v})', "Resource",
                f'iff({ci("requestUri_s")} has_any ({v}), {ci("requestUri_s")}, {ci("host_s")})', "requestUri_s / host_s",
                'strcat(ResourceType, " | ", Category)'),
        _branch("SecurityAlert", f"tostring(Entities) has_any ({v})", "CompromisedEntity", '"(see Detail)"', "Entities",
                'strcat(AlertName, " | ", AlertSeverity)'),
    ]
    b += [_scan(t, v) for t in ("BehaviorEntities", "SentinelBehaviorEntities", "CrowdStrikeAlerts", "CrowdStrikeDetections",
                                "ProofPointData_CL", "ProofpointCheckpoint_CL")]
    return _union(b)


def sentinel_hash(v="ioc_hashes"):
    b = [
        _branch("AlertEvidence", f"tolower(SHA256) in ({v}) or tolower(SHA1) in ({v})", "DeviceName",
                f"iff(tolower(SHA256) in ({v}), SHA256, SHA1)", "SHA256 / SHA1", 'strcat(FileName, " | ", FolderPath, " | ", Title)'),
        _branch("CommonSecurityLog", f"tolower(FileHash) in ({v})", 'strcat(DeviceVendor, " ", DeviceProduct)', "tolower(FileHash)",
                "FileHash", 'strcat(Activity, " | ", FileName)'),
        _branch("SecurityAlert", f"tostring(Entities) has_any ({v})", "CompromisedEntity", '"(see Detail)"', "Entities",
                'strcat(AlertName, " | ", AlertSeverity)'),
        _branch("Syslog", f"SyslogMessage has_any ({v})", "HostName", '"(in message)"', "SyslogMessage",
                'strcat(ProcessName, " | ", substring(SyslogMessage, 0, 300))'),
    ]
    b += [_scan(t, v) for t in ("BehaviorEntities", "SentinelBehaviorEntities", "CrowdStrikeAlerts", "CrowdStrikeDetections",
                                "ProofPointData_CL", "ProofpointCheckpoint_CL")]
    return _union(b)


def sentinel(iocs, lookback):
    counts = {"ip": len(iocs["ip"]), "web": len(iocs["hosts"]) + len(iocs["url"]), "hash": len(iocs["hash"])}
    web = sorted(set(iocs["hosts"]) | set(iocs["url"]))
    out = {}
    for key, name, values, body in (("ip", "ioc_ips", iocs["ip"], sentinel_ip), ("web", "ioc_web", web, sentinel_web),
                                    ("hash", "ioc_hashes", iocs["hash"], sentinel_hash)):
        if not values:
            out[key] = {"count": 0, "text": ""}
            continue
        label = {"ip": "IP addresses", "web": "Domains and URLs", "hash": "File hashes"}[key]
        text = (header("//", f"Microsoft Sentinel hunt: {label}", f"{len(values)} indicators", lookback)
                + f"let lookback = {lookback}d;\nlet {name} = dynamic({lit(values)});\n{body(name)}\n")
        out[key] = {"count": len(values), "text": text}
    return out


# ------------------------------------------------------------------ CrowdStrike Falcon (CQL / LogScale)
def crowdstrike(iocs, lookback):
    out = {}
    spec = {
        "ip": ("IP addresses", iocs["ip"], lambda v: (
            "#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/\n"
            f'| in(field="RemoteAddressIP4", values={v})\n'
            "| table([@timestamp, aid, ComputerName, #event_simpleName, LocalAddressIP4, RemoteAddressIP4, RemotePort, ContextProcessId])\n"
            "| sort(@timestamp, order=desc)")),
        "web": ("Domains and URLs (URLs are searched by their host name, EDR DNS events do not carry full URLs)", iocs["hosts"], lambda v: (
            "#event_simpleName=DnsRequest\n"
            f'| in(field="DomainName", values={v})\n'
            "| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId])\n"
            "| sort(@timestamp, order=desc)")),
        "hash": ("File hashes", iocs["hash"], lambda v: (
            "case {\n" + "".join(
                f'  in(field="{field}", values={lit(group)});\n'
                for field, group in (("SHA256HashData", [h for h in iocs["hash"] if len(h) == 64]),
                                     ("SHA1HashData", [h for h in iocs["hash"] if len(h) == 40]),
                                     ("MD5HashData", [h for h in iocs["hash"] if len(h) == 32])) if group) + "}\n"
            "| table([@timestamp, aid, ComputerName, #event_simpleName, FileName, ImageFileName, CommandLine, SHA256HashData, MD5HashData])\n"
            "| sort(@timestamp, order=desc)")),
    }
    for key, (label, values, body) in spec.items():
        if not values:
            out[key] = {"count": 0, "text": ""}
            continue
        text = (header("//", f"CrowdStrike Falcon hunt (Next-Gen SIEM / LogScale): {label}", f"{len(values)} indicators", lookback)
                + f"// Set the time picker to the last {lookback} days.\n" + body(lit(values)) + "\n")
        out[key] = {"count": len(values), "text": text}
    return out


# ------------------------------------------------------------------ your own SIEM: a template with placeholders
def fill(template, iocs, lookback):
    """Replace {{IPS}} {{DOMAINS}} {{URLS}} {{HOSTS}} {{HASHES}} with the indicators. Suffixes choose the layout:
    plain = "a", "b"   _RAW = a,b   _PIPE = a|b   _LINES = one per line   _OR:field = field="a" OR field="b"."""
    values = {"IPS": iocs["ip"], "DOMAINS": iocs["domain"], "URLS": iocs["url"], "HOSTS": iocs["hosts"], "HASHES": iocs["hash"]}

    def sub(m):
        name, style, field = m.group(1), (m.group(2) or "").upper(), m.group(3)
        items = values[name]
        if style == "_RAW":
            return ",".join(items)
        if style == "_PIPE":
            return "|".join(re.escape(i) for i in items)
        if style == "_LINES":
            return "\n".join(items)
        if style == "_OR":
            return " OR ".join(f'{field}={json.dumps(i)}' for i in items)
        return ", ".join(json.dumps(i) for i in items)
    out = re.sub(r"\{\{(" + "|".join(PLACEHOLDERS) + r")(_RAW|_PIPE|_LINES|_OR)?(?::([A-Za-z0-9_.\-]+))?\}\}", sub, template or "")
    return out.replace("{{LOOKBACK_DAYS}}", str(lookback))


def custom(template, iocs, lookback):
    out = {}
    used = {"ip": ("IPS",), "web": ("DOMAINS", "URLS", "HOSTS"), "hash": ("HASHES",)}
    for key, names in used.items():
        text = (template or {}).get(key, "").strip()
        count = sum(len({"IPS": iocs["ip"], "DOMAINS": iocs["domain"], "URLS": iocs["url"], "HOSTS": iocs["hosts"],
                         "HASHES": iocs["hash"]}[n]) for n in names if "{{" + n in text)
        out[key] = {"count": count, "text": fill(text, iocs, lookback) + "\n" if text and count else ""}
        out[key]["configured"] = bool(text)
    return out


def build(db, since, until, per_type, min_score, lookback, templates, min_sources=2):
    iocs = collect(db, since, until, per_type, min_score, min_sources)
    siems = [
        {"id": "sentinel", "name": "Microsoft Sentinel", "language": "KQL", "queries": sentinel(iocs, lookback), "builtin": True},
        {"id": "crowdstrike", "name": "CrowdStrike Falcon", "language": "CQL (LogScale / Next-Gen SIEM)",
         "queries": crowdstrike(iocs, lookback), "builtin": True}]
    for i, t in enumerate(templates or []):
        siems.append({"id": f"custom{i}", "name": t.get("name", f"Custom {i + 1}"), "language": "your template",
                      "queries": custom(t, iocs, lookback), "builtin": False})
    return {"counts": {"ip": len(iocs["ip"]), "domain": len(iocs["domain"]), "url": len(iocs["url"]), "hash": len(iocs["hash"])},
            "since": since, "until": until, "per_type": per_type, "lookback": lookback, "siems": siems}
