import React, { useState } from "react";
import { api, download } from "./api";
import { Button, Empty, ErrorNote, Field, Modal, Section, Time, num, useAsync, useToast } from "./ui";
import { ExportModal } from "./Iocs";
import { useRange } from "./range";

const PRESETS = [
  { name: "Report for the selected time range", desc: "Everything the sources identified in the range chosen at the top: a summary per source, indicators with their sources, advisories and CVEs.", kind: "range-report", format: "xlsx", filters: {} },
  { name: "Fresh IP blocklist", desc: "IPs seen in the last 24 hours with confidence 70 or higher.", kind: "iocs", format: "xlsx", filters: { types: ["ip"], seen_hours: 24, min_confidence: 70 } },
  { name: "Phishing domains and URLs", desc: "Domains and URLs first ingested in the last 24 hours.", kind: "iocs", format: "xlsx", filters: { types: ["domain", "url"], new_hours: 24 } },
  { name: "Malware hashes", desc: "Hashes ingested in the last 7 days, with signature tags.", kind: "iocs", format: "xlsx", filters: { types: ["hash"], new_hours: 168 } },
  { name: "Feodo and Blocklist.de IPs, last 24 h", desc: "IPs reported by those two feeds in the last 24 hours.", kind: "iocs", format: "xlsx", filters: { types: ["ip"], sources: ["feodo", "blocklist_de"], seen_hours: 24 } },
  { name: "Patch priority report", desc: "KEV and critical NVD CVEs ranked P1 to P3 with EPSS and advisories.", kind: "patch-report", format: "xlsx", filters: {} },
  { name: "All vulnerabilities (KEV & critical)", desc: "All tracked KEV and critical CVEs with priority, CVSS, EPSS and advisories.", kind: "cves", format: "xlsx", filters: { view: "both" } },
  { name: "All advisories", desc: "Security advisories with matched industry sectors and linked CVEs.", kind: "advisories", format: "xlsx", filters: {} },
  { name: "Weekly Cyber Threat Advisory (PDF)", desc: "16:9 presentation-style weekly Cyber Threat Advisory report with Executive Summary, Advisories, Exploits, and IOCs.", kind: "advisory-report", format: "pdf", filters: { include_exploits: true } },
  { name: "STIX 2.1 bundle, high confidence", desc: "Confidence 70 or higher, for MISP, OpenCTI and similar tools.", kind: "iocs", format: "stix", filters: { min_confidence: 70 } },
];

export default function Exports({ me }) {
  const toast = useToast();
  const { bounds } = useRange();
  const [busy, setBusy] = useState("");
  const [custom, setCustom] = useState(false);
  const [sched, setSched] = useState(null);
  const history = useAsync(() => api("/api/exports"), [busy, custom]);
  const schedules = useAsync(() => api("/api/schedules"), [sched]);
  const channels = useAsync(() => (["senior", "admin"].includes(me.role) ? api("/api/channels") : Promise.resolve({ items: [] })), []);
  const canAct = ["analyst", "senior", "admin"].includes(me.role);
  const canManage = ["senior", "admin"].includes(me.role);
  const run = async (p) => {
    setBusy(p.name);
    try { const r = await download("/api/exports", { kind: p.kind, format: p.format, filters: p.filters, ...(p.kind === "range-report" ? { from: bounds.from, to: bounds.to } : {}) }); toast(`${r.name}: ${num(+r.count)} items in ${(r.ms / 1000).toFixed(1)} s`); }
    catch (e) { toast(e.message, "bad"); }
    setBusy("");
  };
  const reDownload = async (id) => { try { const res = await api(`/api/exports/${id}/download`, { raw: true }); const b = await res.blob(); const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = (/filename="?([^";]+)/.exec(res.headers.get("content-disposition") || "") || [])[1] || "export"; a.click(); } catch (e) { toast(e.message, "bad"); } };
  return (
    <div className="page">
      <div className="pagehead"><h1>Exports and reports</h1>{canAct && <Button kind="primary" onClick={() => setCustom(true)}>Custom export</Button>}</div>
      {!canAct && <div className="notice">Your role can read reports but not create exports. Ask an administrator for the Analyst role.</div>}
      <Section title="Ready-made exports" aside={<span className="muted">One click, source names included</span>}>
        <div className="presets">
          {PRESETS.map((p) => (
            <div key={p.name} className="preset"><div><strong>{p.name}</strong><p>{p.desc}{p.kind === "range-report" ? ` Range now: ${bounds.label}.` : ""}</p></div>
              <div className="row-actions"><Button kind="primary" disabled={!canAct} busy={busy === p.name} onClick={() => run(p)}>Download .{p.format === "stix" ? "json" : p.format}</Button>
                {canManage && p.kind !== "range-report" && <Button onClick={() => setSched(p)}>Schedule</Button>}</div></div>))}
        </div>
      </Section>
      <Section title="Scheduled exports" aside={<span className="muted">Saved to the server; downloads stay for 14 days</span>}>
        <ErrorNote error={schedules.error} />
        {schedules.data?.items.length ? (
          <table className="plain"><thead><tr><th>Name</th><th>What</th><th>When</th><th>Next run</th><th>Last run</th><th /></tr></thead>
            <tbody>{schedules.data.items.map((s) => (
              <tr key={s.id}><td>{s.name}</td><td>{s.kind} · {s.format}</td><td>{s.frequency}{s.frequency !== "hourly" ? ` at ${String(s.hour).padStart(2, "0")}:00 UTC` : ""}</td><td><Time iso={s.next_run} /></td><td>{s.last_run ? <Time iso={s.last_run} /> : "not yet"}</td>
                <td>{canManage && <Button kind="ghost" onClick={async () => { await api(`/api/schedules/${s.id}`, { method: "DELETE" }); schedules.reload(); }}>Delete</Button>}</td></tr>))}</tbody></table>
        ) : <p className="muted">No scheduled exports. {canManage ? "Use Schedule on any export above." : "A senior analyst can create schedules."}</p>}
      </Section>
      <Section title="Recent exports">
        {history.data?.items.length ? (
          <table className="plain"><thead><tr><th>When</th><th>What</th><th className="r">Items</th><th>By</th><th /></tr></thead>
            <tbody>{history.data.items.slice(0, 15).map((h) => (
              <tr key={h.id}><td><Time iso={h.created} /></td><td>{h.kind} · {h.format}</td><td className="r">{num(h.items)}</td><td>{h.created_by}</td>
                <td>{canAct && <button className="linklike" onClick={() => reDownload(h.id)}>Download again</button>}</td></tr>))}</tbody></table>
        ) : <Empty title="No exports yet">Run one of the exports above to see it here.</Empty>}
      </Section>
      <ExportModal open={custom} onClose={() => setCustom(false)} filters={{ identified_from: bounds.from, identified_to: bounds.to }} />
      <ScheduleModal preset={sched} channels={channels.data?.items || []} onClose={() => setSched(null)} />
    </div>
  );
}

function ScheduleModal({ preset, channels, onClose }) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [frequency, setFrequency] = useState("daily");
  const [hour, setHour] = useState(6);
  const [channel, setChannel] = useState("");
  React.useEffect(() => { if (preset) setName(preset.name); }, [preset]);
  const save = async () => {
    try { await api("/api/schedules", { method: "POST", body: { name, kind: preset.kind, format: preset.format, filters: preset.filters, frequency, hour, channel_id: channel ? +channel : null } }); toast("Schedule created"); onClose(); }
    catch (e) { toast(e.message, "bad"); }
  };
  return (
    <Modal open={!!preset} onClose={onClose} title="Schedule this export" actions={<><Button kind="ghost" onClick={onClose}>Cancel</Button><Button kind="primary" onClick={save}>Create schedule</Button></>}>
      <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
      <Field label="Repeats"><select value={frequency} onChange={(e) => setFrequency(e.target.value)}><option value="hourly">Every hour</option><option value="daily">Every day</option><option value="weekly">Every week</option></select></Field>
      {frequency !== "hourly" && <Field label="Hour (UTC)"><input type="number" min="0" max="23" value={hour} onChange={(e) => setHour(+e.target.value)} /></Field>}
      <Field label="Notify when ready" hint="Pick an alert channel to be told when the file is ready."><select value={channel} onChange={(e) => setChannel(e.target.value)}><option value="">Do not notify</option>{channels.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></Field>
    </Modal>
  );
}
