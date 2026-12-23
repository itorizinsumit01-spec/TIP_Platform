import React, { useState } from "react";
import { api } from "./api";
import { useRange } from "./range";
import { Button, Empty, ErrorNote, Field, Modal, Section, Tabs, copyText, num, useAsync, useToast } from "./ui";

const KEYS = [["ip", "1. IP addresses", "IPs"], ["web", "2. Domains and URLs", "domains and URLs"], ["hash", "3. File hashes", "hashes"]];
const SENTINEL_NOTE = {
  searched: "IP: SigninLogs, AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, AADUserRiskEvents, AuditLogs, OfficeActivity, SecurityEvent, Syslog, CommonSecurityLog, AGWAccessLogs, AGWFirewallLogs, AzureDiagnostics, Heartbeat, BehaviorAnalytics, Anomalies, AlertEvidence, SecurityAlert. Domains and URLs: CommonSecurityLog, AlertEvidence, AGWAccessLogs, AGWFirewallLogs, OfficeActivity, SecurityEvent (command lines), Syslog, AzureDiagnostics, SecurityAlert. Hashes: AlertEvidence, CommonSecurityLog, SecurityAlert, Syslog. The Behavior tables, CrowdStrike tables and the two Proofpoint tables are searched row by row, because their columns depend on the connector.",
  skipped: "AADRiskyUsers, AlertInfo, BehaviorInfo, SentinelBehaviorInfo, IdentityAccountInfo, IdentityInfo, SecurityIncident, SecurityCaseEvent, ThreatIntelEntities, ThreatIntelIndicators, ThreatIntelObjects, Operation, Usage, UserPeerAnalytics and Watchlist hold no IP, domain, URL or hash to match. To see incidents around a hit, search SecurityIncident for the alert it came from.",
};
const NOTES = {
  sentinel: "Paste each query into its own Logs tab. A table your workspace does not have is skipped, it is not an error.",
  crowdstrike: "Run in Next-Gen SIEM / Advanced event search (LogScale) and set the time picker to your look-back period. URLs are searched by host name, because endpoint DNS events do not carry full URLs.",
};
const HELP = "Placeholders: {{IPS}} {{DOMAINS}} {{URLS}} {{HOSTS}} {{HASHES}} give \"a\", \"b\". Add _RAW for a,b, _PIPE for a|b, _LINES for one per line, or _OR:field for field=\"a\" OR field=\"b\" (for example {{IPS_OR:src_ip}}). {{LOOKBACK_DAYS}} gives the look-back number.";

function Template({ open, onClose, value, onSave, onDelete, busy }) {
  const [t, setT] = useState(value);
  React.useEffect(() => setT(value), [value]);
  const set = (k) => (e) => setT({ ...t, [k]: e.target.value });
  return (
    <Modal open={open} onClose={onClose} title={value?.name ? `Edit ${value.name}` : "Add your own SIEM"}
      actions={<>{value?.name && <Button onClick={onDelete}>Delete</Button>}<Button onClick={onClose}>Cancel</Button><Button kind="primary" busy={busy} onClick={() => onSave(t)} disabled={!t?.name?.trim()}>Save</Button></>}>
      <p className="muted">Write each query the way your SIEM expects it and put a placeholder where the indicators go. {HELP}</p>
      <Field label="SIEM name"><input value={t?.name || ""} onChange={set("name")} maxLength={40} placeholder="Seceon" /></Field>
      <Field label="IP query"><textarea rows={4} className="mono" value={t?.ip || ""} onChange={set("ip")} placeholder='destination_ip IN ({{IPS}}) OR source_ip IN ({{IPS}})' /></Field>
      <Field label="Domain and URL query"><textarea rows={4} className="mono" value={t?.web || ""} onChange={set("web")} placeholder="url_host IN ({{HOSTS}})" /></Field>
      <Field label="Hash query"><textarea rows={4} className="mono" value={t?.hash || ""} onChange={set("hash")} placeholder="file_hash IN ({{HASHES}})" /></Field>
    </Modal>
  );
}

export default function Hunt({ me }) {
  const toast = useToast();
  const { bounds } = useRange();
  const [max, setMax] = useState(250);
  const [minScore, setMinScore] = useState(80);
  const [minSources, setMinSources] = useState(2);
  const [lookback, setLookback] = useState(30);
  const [siem, setSiem] = useState("sentinel");
  const [edit, setEdit] = useState(null);
  const [busy, setBusy] = useState(false);
  const isAdmin = me.role === "admin";
  const { data, error, reload } = useAsync(() => api("/api/hunt", { params: { from: bounds.from || "2000-01-01T00:00:00Z", to: bounds.to, max, min_score: minScore || undefined, min_sources: minSources, lookback } }),
    [bounds.from, bounds.to, max, minScore, minSources, lookback]);
  const current = data?.siems.find((s) => s.id === siem) || data?.siems[0];

  const saveTemplates = async (list) => {
    setBusy(true);
    try { await api("/api/hunt/templates", { method: "PUT", body: { templates: list } }); setEdit(null); reload(); toast("SIEM templates saved"); }
    catch (e) { toast(e.message, "bad"); }
    setBusy(false);
  };
  const templates = data?.templates || [];
  const save = (t) => saveTemplates(edit.index === undefined ? [...templates, t] : templates.map((x, i) => (i === edit.index ? t : x)));
  const tabs = (data?.siems || []).map((s) => [s.id, s.name]);

  return (
    <div className="page">
      <div className="pagehead"><h1>Threat hunt queries</h1></div>
      <p className="lede">Queries for your SIEM with the indicators already inside, for <strong>{bounds.label}</strong>. Copy one, paste it into the SIEM and run it. Change the range at the top of the page.</p>
      <div className="toolbar">
        <Field label="Total indicators"><select value={max} onChange={(e) => setMax(+e.target.value)}>{[50, 100, 250, 500, 1000].map((n) => <option key={n} value={n}>{n}</option>)}</select></Field>
        <Field label="Minimum score"><select value={minScore} onChange={(e) => setMinScore(+e.target.value)}>{[[80, "80+ (Top)"], [70, "70+ (High)"], [60, "60+"], [40, "40+"], [0, "Any"]].map(([n, l]) => <option key={n} value={n}>{l}</option>)}</select></Field>
        <Field label="Minimum sources"><select value={minSources} onChange={(e) => setMinSources(+e.target.value)}>{[[1, "Any (1+)"], [2, "2+ (>1 source)"], [3, "3+ (>2 sources)"], [4, "4+"]].map(([n, l]) => <option key={n} value={n}>{l}</option>)}</select></Field>
        <Field label="Search logs back"><select value={lookback} onChange={(e) => setLookback(+e.target.value)}>{[7, 14, 30, 60, 90].map((n) => <option key={n} value={n}>{n} days</option>)}</select></Field>
      </div>
      <ErrorNote error={error} />
      {data && (
        <>
          <p className="muted">Using the best-scoring indicators first: {num(data.counts.ip)} IPs, {num(data.counts.domain)} domains, {num(data.counts.url)} URLs, {num(data.counts.hash)} hashes.</p>
          <Tabs tabs={tabs} value={current.id} onChange={setSiem} />
          {isAdmin && <p><Button onClick={() => setEdit({ value: { name: "", ip: "", web: "", hash: "" } })}>Add your own SIEM</Button>
            {!current.builtin && <> <Button onClick={() => setEdit({ index: +current.id.replace("custom", ""), value: templates[+current.id.replace("custom", "")] })}>Edit {current.name}</Button></>}</p>}
          <p className="muted">{current.language}. {NOTES[current.id] || "Your own template, filled in with the indicators."}</p>
          {KEYS.map(([k, title, noun]) => {
            const q = current.queries[k];
            return (
              <Section key={k} title={title} aside={<><span className="muted">{num(q.count)} {noun}</span> <Button kind="primary" disabled={!q.text} onClick={() => copyText(q.text, toast)}>Copy query</Button></>}>
                {q.text ? <pre className="querybox" tabIndex={0}>{q.text}</pre>
                  : <Empty title={q.configured === false ? "No template for this query yet" : `No ${noun} in this range`}>{q.configured === false ? "Add one with Edit, using the placeholders shown there." : "Pick a wider time range, or run the sources from Administration."}</Empty>}
              </Section>
            );
          })}
          {current.id === "sentinel" && (
            <Section title="Which Sentinel tables are searched">
              <p className="muted">{SENTINEL_NOTE.searched}</p><p className="muted">{SENTINEL_NOTE.skipped}</p>
            </Section>)}
        </>
      )}
      {!data && !error && <p className="muted">Building queries…</p>}
      {edit && <Template open value={edit.value} busy={busy} onClose={() => setEdit(null)} onSave={save}
        onDelete={() => saveTemplates(templates.filter((_, i) => i !== edit.index))} />}
    </div>
  );
}
