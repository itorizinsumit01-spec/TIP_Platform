import React, { useState } from "react";
import { api } from "./api";
import { Button, Empty, ErrorNote, Field, Health, Section, Tabs, Tag, Time, ago, copyText, num, useAsync, useToast } from "./ui";

const isAdmin = (me) => me.role === "admin";
const isSenior = (me) => ["senior", "admin"].includes(me.role);

function Sources({ me }) {
  const toast = useToast();
  const { data, error, reload } = useAsync(() => api("/api/sources"), []);
  React.useEffect(() => { const t = setInterval(reload, 15000); return () => clearInterval(t); }, []); // eslint-disable-line
  const patch = async (name, body) => { try { await api(`/api/sources/${name}`, { method: "PATCH", body }); reload(); } catch (e) { toast(e.message, "bad"); } };
  const run = async (name) => { try { await api(`/api/sources/${name}/run`, { method: "POST" }); toast("Collection started"); setTimeout(reload, 2500); } catch (e) { toast(e.message, "bad"); } };
  return (
    <Section title="Sources" aside={<span className="muted">Refreshes every 15 s</span>}>
      <ErrorNote error={error} />
      <div className="tablewrap"><table className="grid">
        <thead><tr><th>Source</th><th>Kind</th><th>Status</th><th>Last success</th><th className="r">Items</th><th className="r">New</th><th>Every</th><th>Next run</th><th /></tr></thead>
        <tbody>{(data?.items || []).map((s) => (
          <tr key={s.name}><td><strong>{s.label}</strong>{s.requires_key && <small className="block">{s.key_set ? `${s.requires_key} is set` : `Needs ${s.requires_key}`}</small>}</td>
            <td>{s.category}</td>
            <td><Health state={s.health} /><small className="block">{s.running ? "Running now…" : s.reason}</small></td>
            <td>{ago(s.last_success)}</td><td className="r">{num(s.last_count)}</td><td className="r">{num(s.last_new)}</td>
            <td>{isAdmin(me) ? <select aria-label={`Interval for ${s.label}`} value={s.interval_minutes} onChange={(e) => patch(s.name, { interval_minutes: +e.target.value })}>
              {[...new Set([15, 30, 60, 360, 720, 1440, 10080, s.interval_minutes])].sort((a, b) => a - b).map((m) => <option key={m} value={m}>{m < 60 ? `${m} min` : m < 1440 ? `${m / 60} h` : `${m / 1440} d`}</option>)}</select> : `${s.interval_minutes} min`}</td>
            <td>{s.enabled ? <Time iso={s.next_run} /> : "—"}</td>
            <td className="nowrap">{isSenior(me) && <Button disabled={!s.enabled || s.running} onClick={() => run(s.name)}>Run now</Button>}
              {isAdmin(me) && <Button kind="ghost" onClick={() => patch(s.name, { enabled: !s.enabled })}>{s.enabled ? "Disable" : "Enable"}</Button>}</td></tr>))}</tbody>
      </table></div>
    </Section>
  );
}

function Keys() {
  const toast = useToast();
  const { data, reload } = useAsync(() => api("/api/settings"), []);
  const [vals, setVals] = useState({});
  if (!data) return null;
  const info = {
    XAI_API_KEY: ["xAI Grok API key", "From console.x.ai. High-priority source & AI report curation."],
    GEMINI_API_KEY: ["Google Gemini API key", "From aistudio.google.com. Used by AI report builder to detect industry & curate advisories/CVEs."],
    OPENAI_API_KEY: ["OpenAI API key", "From platform.openai.com. Alternative AI model for report industry detection & curation."],
    OTX_API_KEY: ["AlienVault OTX key", "Free at otx.alienvault.com. Needed for pulses and indicators."],
    ABUSECH_AUTH_KEY: ["abuse.ch Auth-Key", "Free at auth.abuse.ch. Needed for MalwareBazaar hashes (abuse.ch now rejects keyless downloads)."],
    NVD_API_KEY: ["NVD API key", "Optional. Raises the NVD limit from 5 to 50 requests per 30 s."],
  };
  const save = async (k, v) => { try { await api("/api/settings", { method: "PUT", body: { keys: { [k]: v } } }); toast(v ? "Key saved" : "Key removed"); setVals({ ...vals, [k]: "" }); reload(); } catch (e) { toast(e.message, "bad"); } };
  return (
    <Section title="API keys" aside={<span className="muted">Stored encrypted. Never shown again after saving.</span>}>
      {Object.entries(info).map(([k, [label, hint]]) => (
        <div key={k} className="keyrow"><Field label={label} hint={hint}>
          <input type="password" autoComplete="off" placeholder={data.keys?.[k]?.set ? `Set via ${data.keys[k].from}. Paste to replace.` : "Not set"} value={vals[k] || ""} onChange={(e) => setVals({ ...vals, [k]: e.target.value })} /></Field>
          <Button kind="primary" disabled={!vals[k]} onClick={() => save(k, vals[k])}>Save</Button>
          {data.keys?.[k]?.from === "dashboard" && <Button kind="ghost" onClick={() => save(k, "")}>Remove</Button>}</div>))}
    </Section>
  );
}

function Alerts() {
  const toast = useToast();
  const ch = useAsync(() => api("/api/channels"), []);
  const log = useAsync(() => api("/api/delivery"), []);
  const [f, setF] = useState({ name: "", kind: "slack", url: "", host: "", port: 587, from: "", to: "", username: "", password: "", secret: "", events: ["ioc", "kev"], min_confidence: 80 });
  const add = async () => {
    const config = f.kind === "email" ? { host: f.host, port: f.port, from: f.from, to: f.to, username: f.username, password: f.password } : { url: f.url, ...(f.kind === "webhook" && f.secret ? { secret: f.secret } : {}) };
    try { await api("/api/channels", { method: "POST", body: { name: f.name, kind: f.kind, config, events: f.events, min_confidence: f.min_confidence } }); toast("Channel added"); ch.reload(); setF({ ...f, name: "", url: "", secret: "", password: "" }); } catch (e) { toast(e.message, "bad"); }
  };
  const test = async (id) => { const r = await api(`/api/channels/${id}/test`, { method: "POST" }); toast(r.ok ? "Test alert sent" : `Test failed: ${r.error}`, r.ok ? "ok" : "bad"); log.reload(); };
  const toggleEvent = (e) => setF({ ...f, events: f.events.includes(e) ? f.events.filter((x) => x !== e) : [...f.events, e] });
  return (
    <>
      <Section title="Alert channels" aside={<span className="muted">New high-confidence indicators and new CISA KEV entries</span>}>
        {ch.data?.items.length ? <table className="plain"><thead><tr><th>Name</th><th>Type</th><th>Alerts on</th><th className="r">Min score</th><th>State</th><th /></tr></thead>
          <tbody>{ch.data.items.map((c) => (<tr key={c.id}><td>{c.name}</td><td>{c.kind}</td><td>{c.events.map((e) => (e === "ioc" ? "Indicators" : "KEV")).join(", ")}</td><td className="r">{c.min_confidence}</td>
            <td>{c.enabled ? "On" : "Paused"}</td>
            <td className="nowrap"><Button onClick={() => test(c.id)}>Send test</Button><Button kind="ghost" onClick={async () => { await api(`/api/channels/${c.id}`, { method: "PATCH", body: { enabled: !c.enabled } }); ch.reload(); }}>{c.enabled ? "Pause" : "Resume"}</Button>
              <Button kind="ghost" onClick={async () => { if (confirm(`Delete channel ${c.name}?`)) { await api(`/api/channels/${c.id}`, { method: "DELETE" }); ch.reload(); } }}>Delete</Button></td></tr>))}</tbody></table>
          : <p className="muted">No channels. Alerts stay off until you add one. Existing data is not alerted when you add the first channel.</p>}
        <h3>Add a channel</h3>
        <div className="formgrid">
          <Field label="Name"><input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Type"><select value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}><option value="slack">Slack webhook</option><option value="teams">Microsoft Teams webhook</option><option value="webhook">Generic webhook</option><option value="email">Email (SMTP)</option></select></Field>
          {f.kind === "email" ? <>
            <Field label="SMTP host"><input value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })} /></Field>
            <Field label="Port"><input type="number" value={f.port} onChange={(e) => setF({ ...f, port: +e.target.value })} /></Field>
            <Field label="From"><input value={f.from} onChange={(e) => setF({ ...f, from: e.target.value })} /></Field>
            <Field label="To"><input value={f.to} onChange={(e) => setF({ ...f, to: e.target.value })} /></Field>
            <Field label="Username"><input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Field>
            <Field label="Password"><input type="password" autoComplete="off" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field></> : <>
            <Field label="Webhook URL"><input value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="https://" /></Field>
            {f.kind === "webhook" && <Field label="Signing secret" hint="Sent as an HMAC-SHA256 signature in X-TIP-Signature."><input type="password" autoComplete="off" value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} /></Field>}</>}
          <Field label={`Minimum indicator score: ${f.min_confidence}`}><input type="range" min="0" max="100" step="5" value={f.min_confidence} onChange={(e) => setF({ ...f, min_confidence: +e.target.value })} /></Field>
          <div className="checks"><label><input type="checkbox" checked={f.events.includes("ioc")} onChange={() => toggleEvent("ioc")} /> New indicators</label><label><input type="checkbox" checked={f.events.includes("kev")} onChange={() => toggleEvent("kev")} /> New KEV entries</label></div>
        </div>
        <Button kind="primary" disabled={!f.name} onClick={add}>Add channel</Button>
      </Section>
      <Section title="Delivery log">
        {log.data?.items.length ? <table className="plain"><thead><tr><th>When</th><th>Target</th><th>Event</th><th className="r">Items</th><th>Result</th></tr></thead>
          <tbody>{log.data.items.slice(0, 20).map((d) => <tr key={d.id}><td><Time iso={d.at} /></td><td>{d.target}</td><td>{d.event}</td><td className="r">{d.items}</td><td>{d.ok ? "Delivered" : `Failed: ${d.error}`}</td></tr>)}</tbody></table> : <p className="muted">Nothing sent yet.</p>}
      </Section>
    </>
  );
}

function Integrations({ me }) {
  const toast = useToast();
  const { data, reload } = useAsync(() => api("/api/integrations"), []);
  const [f, setF] = useState({ name: "", kind: "misp", url: "", secret: "", extra: "", min_confidence: 70 });
  const [token, setToken] = useState(null);
  const keyName = { misp: "api_key", splunk: "token", elastic: "api_key", qradar: "token", thehive: "api_key", webhook: "" }[f.kind];
  const extraName = { splunk: "index", elastic: "index", qradar: "reference_set" }[f.kind];
  const add = async () => {
    const config = { url: f.url, ...(keyName ? { [keyName]: f.secret } : {}), ...(extraName && f.extra ? { [extraName]: f.extra } : {}) };
    try { await api("/api/integrations", { method: "POST", body: { name: f.name, kind: f.kind, config, min_confidence: f.min_confidence } }); toast("Integration added"); reload(); } catch (e) { toast(e.message, "bad"); }
  };
  const mk = async () => { const r = await api("/api/tokens", { method: "POST", body: { name: `SIEM pull ${new Date().toISOString().slice(0, 10)}`, role: "viewer" } }); setToken(r.token); };
  const origin = location.origin;
  return (
    <>
      <Section title="Push to your tools" aside={<span className="muted">New indicators are sent every minute</span>}>
        {data?.items.length ? <table className="plain"><thead><tr><th>Name</th><th>Type</th><th className="r">Min score</th><th>Last run</th><th>Status</th><th /></tr></thead>
          <tbody>{data.items.map((i) => <tr key={i.id}><td>{i.name}</td><td>{i.kind}</td><td className="r">{i.min_confidence}</td><td>{i.last_run ? <Time iso={i.last_run} rel /> : "not yet"}</td><td>{i.last_status || "waiting"}</td>
            <td className="nowrap"><Button onClick={async () => { const r = await api(`/api/integrations/${i.id}/push`, { method: "POST" }); toast(`${num(r.pushed)} sent. ${r.status}`); reload(); }}>Push now</Button>
              <Button kind="ghost" onClick={async () => { if (confirm(`Delete ${i.name}?`)) { await api(`/api/integrations/${i.id}`, { method: "DELETE" }); reload(); } }}>Delete</Button></td></tr>)}</tbody></table> : <p className="muted">No integrations yet.</p>}
        <h3>Add an integration</h3>
        <div className="formgrid">
          <Field label="Name"><input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Tool"><select value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
            <option value="misp">MISP</option><option value="splunk">Splunk (HTTP Event Collector)</option><option value="elastic">Elastic</option><option value="qradar">IBM QRadar (reference set)</option><option value="thehive">TheHive</option><option value="webhook">Generic JSON webhook</option></select></Field>
          <Field label="Base URL"><input value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="https://" /></Field>
          {keyName && <Field label={keyName === "token" ? "Token" : "API key"}><input type="password" autoComplete="off" value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} /></Field>}
          {extraName && <Field label={extraName === "index" ? "Index" : "Reference set name"}><input value={f.extra} onChange={(e) => setF({ ...f, extra: e.target.value })} /></Field>}
          <Field label={`Minimum score: ${f.min_confidence}`}><input type="range" min="0" max="100" step="5" value={f.min_confidence} onChange={(e) => setF({ ...f, min_confidence: +e.target.value })} /></Field>
        </div>
        <Button kind="primary" disabled={!f.name || !f.url} onClick={add}>Add integration</Button>
      </Section>
      <Section title="Let your tools pull" aside={<span className="muted">Firewalls, proxies, SIEMs, MISP feeds</span>}>
        <p>Create a read-only token, then point your tool at one of these addresses. Send the token as a Bearer header; tools that cannot set headers may add <code>?token=</code> (it can appear in access logs, so use it on trusted networks only).</p>
        <ul className="plainlist mono">
          <li>{origin}/feeds/blocklist.txt?type=ip&amp;min_confidence=70&amp;max_age_days=30</li>
          <li>{origin}/feeds/blocklist.txt?type=domain&amp;curated=1</li>
          <li>{origin}/feeds/iocs.json · iocs.csv · iocs.stix</li>
          <li>{origin}/feeds/cves.json?view=kev</li></ul>
        {isAdmin(me) ? <Button onClick={mk}>Create read-only token</Button> : <p className="muted">Ask an administrator to create a read-only token for your tool.</p>}
        {token && <div className="notice ok"><p>Copy this token now. It is not shown again.</p><code className="mono">{token}</code> <Button onClick={() => copyText(token, toast)}>Copy</Button></div>}
      </Section>
    </>
  );
}

function FalsePositives({ me }) {
  const toast = useToast();
  const al = useAsync(() => api("/api/allowlist"), []);
  const fps = useAsync(() => api("/api/iocs", { params: { fp: "only", limit: 25 } }), []);
  const [p, setP] = useState(""); const [note, setNote] = useState("");
  const add = async () => { try { const r = await api("/api/allowlist", { method: "POST", body: { pattern: p, note } }); toast(`Added. ${num(r.flagged)} existing indicators flagged`); setP(""); setNote(""); al.reload(); fps.reload(); } catch (e) { toast(e.message, "bad"); } };
  return (
    <>
      <Section title="Allowlist" aside={<span className="muted">Matching indicators are scored 0 and never exported or alerted</span>}>
        {isSenior(me) && <div className="inline"><Field label="Pattern" hint="An IP, a domain, *.example.com, or a network such as 10.0.0.0/8"><input value={p} onChange={(e) => setP(e.target.value)} /></Field>
          <Field label="Note"><input value={note} onChange={(e) => setNote(e.target.value)} /></Field><Button kind="primary" disabled={!p} onClick={add}>Add to allowlist</Button></div>}
        {al.data?.items.length ? <table className="plain"><thead><tr><th>Pattern</th><th>Note</th><th>Added by</th><th>When</th><th /></tr></thead>
          <tbody>{al.data.items.map((a) => <tr key={a.id}><td className="mono">{a.pattern}</td><td>{a.note}</td><td>{a.created_by}</td><td><Time iso={a.created} /></td><td>{isSenior(me) && <Button kind="ghost" onClick={async () => { await api(`/api/allowlist/${a.id}`, { method: "DELETE" }); al.reload(); }}>Remove</Button>}</td></tr>)}</tbody></table> : <p className="muted">The allowlist is empty.</p>}
      </Section>
      <Section title="Marked false positives" aside={<span className="muted">Sources that produce many of these are weighted down automatically</span>}>
        {fps.data?.items.length ? <table className="plain"><thead><tr><th>Indicator</th><th>Sources</th><th>Reason</th></tr></thead>
          <tbody>{fps.data.items.map((i) => <tr key={i.id}><td className="mono">{i.value}</td><td>{i.sources.map((s) => s.label).join(", ")}</td><td>{i.fp_reason}</td></tr>)}</tbody></table> : <p className="muted">None. Mark an indicator in the explorer to teach the platform what to ignore.</p>}
        <a href="#/iocs?fp=only">Open all in the explorer</a>
      </Section>
    </>
  );
}

function Users() {
  const toast = useToast();
  const { data, reload } = useAsync(() => api("/api/users"), []);
  const tk = useAsync(() => api("/api/tokens"), []);
  const [f, setF] = useState({ username: "", password: "", role: "analyst" });
  const [newToken, setNewToken] = useState(null); const [tf, setTf] = useState({ name: "", role: "viewer" });
  const upd = async (id, body) => { try { await api(`/api/users/${id}`, { method: "PATCH", body }); reload(); } catch (e) { toast(e.message, "bad"); } };
  return (
    <>
      <Section title="Users" aside={<span className="muted">Viewer reads · Analyst exports and curates · Senior manages alerts, schedules, allowlist · Admin configures everything</span>}>
        <table className="plain"><thead><tr><th>User</th><th>Role</th><th>State</th><th /></tr></thead>
          <tbody>{(data?.items || []).map((u) => <tr key={u.id}><td>{u.username}{u.sso_subject ? " (SSO)" : ""}</td>
            <td><select aria-label={`Role for ${u.username}`} value={u.role} onChange={(e) => upd(u.id, { role: e.target.value })}>{data.roles.map((r) => <option key={r}>{r}</option>)}</select></td>
            <td>{u.active ? "Active" : "Disabled"}</td>
            <td className="nowrap"><Button kind="ghost" onClick={() => upd(u.id, { active: !u.active })}>{u.active ? "Disable" : "Enable"}</Button>
              <Button kind="ghost" onClick={() => { const pw = prompt(`New password for ${u.username} (12+ characters)`); if (pw) upd(u.id, { password: pw }); }}>Reset password</Button>
              <Button kind="ghost" onClick={async () => { if (confirm(`Delete ${u.username}?`)) { try { await api(`/api/users/${u.id}`, { method: "DELETE" }); reload(); } catch (e) { toast(e.message, "bad"); } } }}>Delete</Button></td></tr>)}</tbody></table>
        <h3>Add a user</h3>
        <div className="inline"><Field label="Username"><input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Field>
          <Field label="Password" hint="12 characters or more"><input type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field>
          <Field label="Role"><select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{(data?.roles || []).map((r) => <option key={r}>{r}</option>)}</select></Field>
          <Button kind="primary" disabled={!f.username || !f.password} onClick={async () => { try { await api("/api/users", { method: "POST", body: f }); setF({ ...f, username: "", password: "" }); reload(); toast("User added"); } catch (e) { toast(e.message, "bad"); } }}>Add user</Button></div>
      </Section>
      <Section title="API tokens" aside={<span className="muted">For SIEMs, scripts and Prometheus</span>}>
        <table className="plain"><thead><tr><th>Name</th><th>Role</th><th>Created</th><th>Last used</th><th /></tr></thead>
          <tbody>{(tk.data?.items || []).map((t) => <tr key={t.id}><td>{t.name}</td><td>{t.role}</td><td><Time iso={t.created} /></td><td>{t.last_used ? <Time iso={t.last_used} rel /> : "never"}</td>
            <td><Button kind="ghost" onClick={async () => { await api(`/api/tokens/${t.id}`, { method: "DELETE" }); tk.reload(); }}>Revoke</Button></td></tr>)}</tbody></table>
        <div className="inline"><Field label="Token name"><input value={tf.name} onChange={(e) => setTf({ ...tf, name: e.target.value })} /></Field>
          <Field label="Role"><select value={tf.role} onChange={(e) => setTf({ ...tf, role: e.target.value })}>{(data?.roles || []).map((r) => <option key={r}>{r}</option>)}</select></Field>
          <Button kind="primary" disabled={!tf.name} onClick={async () => { const r = await api("/api/tokens", { method: "POST", body: tf }); setNewToken(r.token); setTf({ ...tf, name: "" }); tk.reload(); }}>Create token</Button></div>
        {newToken && <div className="notice ok"><p>Copy this token now. It is not shown again.</p><code className="mono">{newToken}</code> <Button onClick={() => copyText(newToken, toast)}>Copy</Button></div>}
      </Section>
    </>
  );
}

function Retention() {
  const toast = useToast();
  const { data, reload } = useAsync(() => api("/api/settings"), []);
  const bk = useAsync(() => api("/api/admin/backups"), []);
  const [v, setV] = useState({});
  const [feeds, setFeeds] = useState(null);
  React.useEffect(() => { if (data && feeds === null) setFeeds(data.local_feeds); }, [data]); // eslint-disable-line
  if (!data) return null;
  const labels = { active_days: ["Active indicators: seen within (days)", "The explorer's \"Active only\" view and its exports."], active_max: ["Active indicators: show at most", "Shared evenly between IPs, domains, URLs and hashes, best-scoring first. 0 means no cap."], retention_days: ["Keep indicators active for (days)", "Older indicators move to the archive."], purge_days: ["Delete archived indicators after (days)", "They are written to a compressed file first."], raw_retention_days: ["Keep raw feed copies for (days)", "The audit trail of what each source sent."], blocklist_min_confidence: ["Blocklist minimum score", "Used by /feeds/blocklist.txt."], blocklist_max_age_days: ["Blocklist maximum age (days)", "Indicators not seen since are left out."], backup_keep: ["Daily backups to keep", ""] };
  const save = async () => { try { await api("/api/settings", { method: "PUT", body: { retention: v } }); toast("Saved"); setV({}); reload(); } catch (e) { toast(e.message, "bad"); } };
  const saveFeeds = async () => { try { await api("/api/settings", { method: "PUT", body: { local_feeds: feeds } }); toast("Local feeds saved. They are collected within the hour."); reload(); } catch (e) { toast(e.message, "bad"); } };
  return (
    <>
      <Section title="Retention and blocklist rules">
        <div className="formgrid">{Object.entries(labels).map(([k, [l, h]]) => <Field key={k} label={l} hint={h}><input type="number" min={k === "active_max" ? 0 : 1} max="3650" value={v[k] ?? data.retention[k]} onChange={(e) => setV({ ...v, [k]: +e.target.value })} /></Field>)}</div>
        <Button kind="primary" disabled={!Object.keys(v).length} onClick={save}>Save settings</Button>
        <Button onClick={async () => { const r = await api("/api/admin/retention", { method: "POST" }); toast(`${num(r.archived)} archived, ${num(r.purged)} removed`); }}>Apply retention now</Button>
      </Section>
      <Section title="CERT-In, ISAC and other local feeds" aside={<span className="muted">RSS/Atom advisories, plain lists or STIX 2.x bundles</span>}>
        <p>CERT-In and sector ISACs publish through portals, mail or their own APIs, so you add the feeds you are entitled to. You can also drop files into <code>data/import/local/</code>; name a file <code>CERT-In__anything.txt</code> to label its source.</p>
        {(feeds || []).map((f, i) => (
          <div key={i} className="inline"><Field label="Name"><input value={f.name} onChange={(e) => setFeeds(feeds.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))} /></Field>
            <Field label="Type"><select value={f.kind} onChange={(e) => setFeeds(feeds.map((x, j) => (j === i ? { ...x, kind: e.target.value } : x)))}><option value="rss">Advisories (RSS/Atom)</option><option value="list">Indicator list</option><option value="stix">STIX 2.x bundle</option></select></Field>
            <Field label="URL"><input value={f.url} onChange={(e) => setFeeds(feeds.map((x, j) => (j === i ? { ...x, url: e.target.value } : x)))} /></Field>
            <Button kind="ghost" onClick={() => setFeeds(feeds.filter((_, j) => j !== i))}>Remove</Button></div>))}
        <Button onClick={() => setFeeds([...(feeds || []), { name: "", kind: "rss", url: "https://" }])}>Add feed</Button>
        <Button kind="primary" onClick={saveFeeds}>Save feeds</Button>
      </Section>
      <Section title="Backups" aside={<span className="muted">Daily, kept on the server</span>}>
        <Button onClick={async () => { const r = await api("/api/admin/backups", { method: "POST" }); toast(`Backup ${r.name} written`); bk.reload(); }}>Back up now</Button>
        {bk.data?.items.length ? <table className="plain"><thead><tr><th>File</th><th className="r">Size</th><th>Created</th></tr></thead><tbody>{bk.data.items.map((b) => <tr key={b.name}><td className="mono">{b.name}</td><td className="r">{(b.size / 1048576).toFixed(1)} MB</td><td><Time iso={b.created} /></td></tr>)}</tbody></table> : <p className="muted">No backups yet.</p>}
        <p className="muted small">Store the secret key (<code>data/secret.key</code>) separately from backups. Without it, saved API keys cannot be decrypted after a restore.</p>
      </Section>
      <Section title="GeoIP and ASN data">
        <p>Local database files: {data.geoip.files.length ? data.geoip.files.join(", ") : "none yet"}. Enable the “GeoIP / ASN database” source under Sources to download the free DB-IP Lite files monthly, or copy your own CSV files into <code>data/geoip/</code>. Lookups run locally; no indicator leaves your network.</p>
      </Section>
    </>
  );
}

function Audit() {
  const [offset, setOffset] = useState(0); const [actor, setActor] = useState(""); const [action, setAction] = useState("");
  const { data, error } = useAsync(() => api("/api/audit", { params: { actor, action, limit: 50, offset } }), [actor, action, offset]);
  return (
    <Section title="Audit log" aside={<span className="muted">Exports, false positives, logins and configuration changes</span>}>
      <div className="toolbar"><input placeholder="Filter by user" aria-label="Filter by user" value={actor} onChange={(e) => { setActor(e.target.value); setOffset(0); }} />
        <input placeholder="Filter by action, e.g. export" aria-label="Filter by action" value={action} onChange={(e) => { setAction(e.target.value); setOffset(0); }} /></div>
      <ErrorNote error={error} />
      <div className="tablewrap"><table className="plain"><thead><tr><th>When</th><th>User</th><th>Action</th><th>Target</th><th>Detail</th><th>From</th></tr></thead>
        <tbody>{(data?.items || []).map((a) => <tr key={a.id}><td><Time iso={a.at} /></td><td>{a.actor}</td><td>{a.action}</td><td>{a.target}</td><td className="wrap">{a.detail}</td><td>{a.ip}</td></tr>)}</tbody></table></div>
      {data && <div className="pager"><Button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Newer</Button><span>{num(data.total)} entries</span><Button disabled={offset + 50 >= data.total} onClick={() => setOffset(offset + 50)}>Older</Button></div>}
    </Section>
  );
}

function ApiHealth() {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const { data, error, reload } = useAsync(() => api("/api/admin/api-health", { params: { q: q || undefined, status: status || undefined } }), [q, status]);
  const fmtUp = (s) => {
    if (s == null) return "—";
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
  };
  return (
    <>
      <Section title="API health" aside={<Button onClick={reload}>Refresh</Button>}>
        <ErrorNote error={error} />
        {data && (
          <div className="health-grid">
            <div className="stat"><span className="muted small">API Status</span><strong><Health state={data.status === "ok" ? "green" : "yellow"} label={false} /> {data.status.toUpperCase()}</strong><small className="muted">Uptime: {fmtUp(data.uptime_seconds)}</small></div>
            <div className="stat"><span className="muted small">Database</span><strong><Health state={data.db.ok ? "green" : "red"} label={false} /> {data.db.ok ? "Connected" : "Error"}</strong><small className="muted">{num(data.db.iocs)} IOCs · {num(data.db.cves)} CVEs · {num(data.db.advisories)} Adv</small></div>
            <div className="stat"><span className="muted small">Cache ({data.cache.backend})</span><strong><Health state={data.cache.ok ? "green" : "red"} label={false} /> {data.cache.ok ? "Healthy" : "Error"}</strong><small className="muted">Sources: {data.sources.healthy} ok · {data.sources.attention} attention</small></div>
            <div className="stat"><span className="muted small">AI Report Models</span><strong>{Object.entries(data.ai_models).filter(([, v]) => v).map(([k]) => k.toUpperCase()).join(", ") || "Local fallback"}</strong><small className="muted">Configure keys in API keys tab</small></div>
          </div>
        )}
      </Section>
      <Section title="API request logs" aside={<span className="muted">Last {data?.logs?.length || 0} requests (in-memory)</span>}>
        <div className="toolbar">
          <input placeholder="Filter by path or method" aria-label="Filter API logs" value={q} onChange={(e) => setQ(e.target.value)} />
          <select aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            <option value="4xx5xx">Errors (4xx / 5xx)</option>
            <option value="200">200 OK</option>
            <option value="401">401 Unauthorized</option>
          </select>
        </div>
        <div className="tablewrap"><table className="plain"><thead><tr><th>When</th><th>Method</th><th>Path</th><th>Status</th><th className="r">Latency</th><th>Client IP</th></tr></thead>
          <tbody>{(data?.logs || []).map((l, i) => (
            <tr key={`${l.at}-${i}`}><td><Time iso={l.at} /></td><td className="mono">{l.method}</td><td className="mono wrap">{l.path}</td>
              <td><Health state={l.status >= 500 ? "red" : l.status >= 400 ? "yellow" : "green"} label={false} /> <Tag>{l.status}</Tag></td>
              <td className="r mono">{l.ms} ms</td><td className="mono">{l.ip}</td></tr>
          ))}</tbody></table></div>
      </Section>
      <Section title="Collector run logs" aside={<span className="muted">Last 30 ingestion runs</span>}>
        <div className="tablewrap"><table className="plain"><thead><tr><th>Source</th><th>Started</th><th>Status</th><th className="r">Fetched</th><th className="r">Created</th><th>Error</th></tr></thead>
          <tbody>{(data?.runs || []).map((r) => (
            <tr key={r.id}><td>{r.label}</td><td><Time iso={r.started_at} /></td>
              <td><Health state={r.status === "ok" ? "green" : "red"} label={false} /> {r.status}</td>
              <td className="r">{num(r.fetched)}</td><td className="r">{num(r.created)}</td><td className="wrap muted">{r.error || "—"}</td></tr>
          ))}</tbody></table></div>
      </Section>
    </>
  );
}

export default function Admin({ me }) {
  const all = [["sources", "Sources", "viewer"], ["api_health", "API health & logs", "senior"], ["keys", "API keys", "admin"], ["alerts", "Alerts", "senior"], ["integrations", "Integrations", "senior"], ["fp", "False positives", "analyst"], ["users", "Users and tokens", "admin"], ["retention", "Retention and feeds", "admin"], ["audit", "Audit log", "admin"]];
  const rank = { viewer: 1, analyst: 2, senior: 3, admin: 4 };
  const tabs = all.filter(([, , r]) => rank[me.role] >= rank[r]).map(([id, label]) => [id, label]);
  const [tab, setTab] = useState(() => new URLSearchParams(location.hash.split("?")[1] || "").get("tab") || "sources");
  const View = { sources: Sources, api_health: ApiHealth, keys: Keys, alerts: Alerts, integrations: Integrations, fp: FalsePositives, users: Users, retention: Retention, audit: Audit }[tab] || Sources;
  return (<div className="page"><h1>Administration</h1><Tabs tabs={tabs} value={tab} onChange={setTab} /><View me={me} /></div>);
}
