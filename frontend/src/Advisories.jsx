import React, { useState } from "react";
import { api, download } from "./api";
import { useRange } from "./range";
import { Button, Empty, ErrorNote, Field, MultiSelect, Pager, Section, Tag, Time, num, useAsync, useToast } from "./ui";

const INDUSTRY_LABELS = {
  finance: "Finance & Banking",
  healthcare: "Healthcare",
  energy_ics: "Energy & ICS/OT",
  government: "Government & Defense",
  tech_cloud: "Tech & Cloud",
  telecom: "Telecom",
  retail_mfg: "Retail & Manufacturing",
  education: "Education",
  transport_aviation: "Transportation & Aviation",
  media_gaming: "Media & Gaming",
  crypto_web3: "Crypto & Web3",
  legal_services: "Legal & Consulting",
};

export default function Advisories({ me }) {
  const toast = useToast();
  const [q, setQ] = useState("");
  const [sources, setSources] = useState(() => (new URLSearchParams(location.hash.split("?")[1] || "").get("sources") || "").split(",").filter(Boolean));
  const [industry, setIndustry] = useState([]);
  const { bounds } = useRange();
  const [cve, setCve] = useState("");
  const [offset, setOffset] = useState(0);
  const [exportIndustry, setExportIndustry] = useState([]);
  const [aiPrompt, setAiPrompt] = useState("");
  const [useAi, setUseAi] = useState(true);
  const [includeExploits, setIncludeExploits] = useState(true);
  const [fmt, setFmt] = useState("xlsx");
  const [busy, setBusy] = useState(false);
  const [reportBusy, setReportBusy] = useState(false);
  const canAct = ["analyst", "senior", "admin"].includes(me?.role);
  const { data, error } = useAsync(() => api("/api/advisories", { params: { q, sources, industry, from: bounds.from, to: bounds.to, cve: cve || undefined, limit: 40, offset } }), [q, sources, industry, bounds.from, bounds.to, cve, offset]);
  const industries = data?.industries || [];
  const runExport = async () => {
    setBusy(true);
    try {
      const r = await download("/api/exports", { kind: "advisories", format: fmt, from: bounds.from, to: bounds.to, filters: { q, sources, industry: exportIndustry.length ? exportIndustry : undefined, cve: cve || undefined } });
      toast(`Exported ${num(+r.count)} advisories (${r.name})`);
    } catch (e) { toast(e.message, "bad"); }
    setBusy(false);
  };
  const runAdvisoryReport = async () => {
    setReportBusy(true);
    try {
      const r = await download("/api/exports", { kind: "advisory-report", format: "pdf", from: bounds.from, to: bounds.to, filters: { industry: exportIndustry.length ? exportIndustry : undefined, include_exploits: includeExploits, ai_prompt: aiPrompt.trim() || undefined, use_ai: useAi } });
      toast(`Cyber Threat Advisory PDF saved as ${r.name}`);
    } catch (e) { toast(e.message, "bad"); }
    setReportBusy(false);
  };
  return (
    <div className="page">
      <h1>Advisories feed</h1>
      <p className="muted">Published in {bounds.label}. Change the range at the top of the page.</p>
      <div className="toolbar">
        <input className="search" type="search" placeholder="Search titles and summaries" aria-label="Search advisories" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
        <MultiSelect label="Sources" value={sources} onChange={(v) => { setSources(v); setOffset(0); }} options={(data?.sources || []).map((s) => ({ value: s.source, label: s.label, count: s.count }))} />
        <input className="narrow" placeholder="CVE-2024-3400" aria-label="Filter by CVE" value={cve} onChange={(e) => { setCve(e.target.value.toUpperCase()); setOffset(0); }} />
      </div>
      <Section title="By industry" aside={industry.length ? <button className="linklike" onClick={() => { setIndustry([]); setExportIndustry([]); setOffset(0); }}>Show all industries</button> : null}>
        <div className="chips" role="group" aria-label="Industry sector">
          <button aria-pressed={!industry.length} className={`chip ${!industry.length ? "on" : ""}`} onClick={() => { setIndustry([]); setExportIndustry([]); setOffset(0); }}>All</button>
          {industries.map((ind) => {
            const on = industry.includes(ind.id);
            return (
              <button key={ind.id} aria-pressed={on} className={`chip ${on ? "on" : ""}`}
                onClick={() => { const next = on ? industry.filter((x) => x !== ind.id) : [...industry, ind.id]; setIndustry(next); setExportIndustry(next); setOffset(0); }}>
                {ind.label} ({num(ind.count)})
              </button>
            );
          })}
        </div>
      </Section>
      {canAct && (
        <Section title="Export advisories" aside={<span className="muted">Select one or more industries, then export</span>}>
          <div className="toolbar">
            <MultiSelect label="Industries" value={exportIndustry} onChange={setExportIndustry} options={industries.map((ind) => ({ value: ind.id, label: ind.label, count: ind.count }))} />
            <Field label="Format">
              <select value={fmt} onChange={(e) => setFmt(e.target.value)}>
                <option value="xlsx">Excel (.xlsx)</option>
                <option value="csv">CSV (.csv)</option>
                <option value="json">JSON (.json)</option>
              </select>
            </Field>
            <Button kind="primary" busy={busy} onClick={runExport}>Export</Button>
          </div>
          <div className="toolbar" style={{ marginTop: 10 }}>
            <input className="search" placeholder="AI focus (optional): e.g. Hospital using Citrix, or Fintech bank" aria-label="AI report focus" value={aiPrompt} onChange={(e) => setAiPrompt(e.target.value)} />
            <label className="check"><input type="checkbox" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} /> AI industry detection &amp; curation</label>
          </div>
          <div className="toolbar" style={{ marginTop: 10 }}>
            <label className="check"><input type="checkbox" checked={includeExploits} onChange={(e) => setIncludeExploits(e.target.checked)} /> Include related exploits &amp; vulnerabilities</label>
            <Button kind="primary" busy={reportBusy} onClick={runAdvisoryReport}>Download Cyber Threat Advisory (PDF)</Button>
          </div>
        </Section>
      )}
      <ErrorNote error={error} />
      <ol className="timeline">
        {(data?.items || []).map((a) => (
          <li key={a.id}>
            <div className="when"><Time iso={a.published} /><small>{a.label}</small></div>
            <div><a className="title" href={a.url || undefined} target="_blank" rel="noopener noreferrer">{a.title}</a>
              {a.summary && <p>{a.summary}</p>}
              {(a.cves.length > 0 || (a.industries && a.industries.length > 0)) && (
                <div className="tags">
                  {(a.industries || []).map((id) => <Tag key={id}>{INDUSTRY_LABELS[id] || id}</Tag>)}
                  {a.cves.slice(0, 8).map((c) => <a key={c} className="tag" href={`#/vulns?q=${c}`}>{c}</a>)}
                  {a.cves.length > 8 && <Tag>+{a.cves.length - 8}</Tag>}
                </div>
              )}
            </div>
          </li>))}
      </ol>
      {data && data.items.length === 0 && <Empty title="No advisories">Nothing matches in this time range. Pick a wider range, or check that the advisory collectors have run.</Empty>}
      {data && <Pager total={data.total} limit={40} offset={offset} onChange={setOffset} />}
    </div>
  );
}
