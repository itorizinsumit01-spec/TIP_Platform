import React, { useEffect, useState } from "react";
import { api, download } from "./api";
import { useRange } from "./range";
import { Button, Empty, ErrorNote, Field, MultiSelect, Pager, Section, Tabs, Tag, Time, fmtDate, num, useAsync, useToast } from "./ui";

const TABS = [["kev", "CISA KEV: must patch"], ["c7", "Critical, last 7 days"], ["c30", "Critical, last 30 days"], ["both", "All tracked"]];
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

function Heatmap({ onPick, picked }) {
  const { data } = useAsync(() => api("/api/cves/heatmap"), []);
  if (!data) return null;
  const max = Math.max(1, ...data.cells.map((c) => c.count));
  const cell = (r, c) => data.cells.find((x) => x.row === r && x.col === c);
  return (
    <div className="heat">
      <table aria-label="Heat map of tracked CVEs by exploit probability and CVSS score">
        <thead><tr><th scope="col"><span className="sr">EPSS</span></th>{data.cols.map((c) => <th scope="col" key={c}>{c}</th>)}</tr></thead>
        <tbody>
          {data.rows.map((r, ri) => (
            <tr key={r}><th scope="row">{r === "EPSS not yet available" ? r : `EPSS ${r}`}</th>
              {data.cols.map((c, ci) => {
                const v = cell(ri, ci);
                const on = picked && v && picked.key === `${ri}:${ci}`;
                return <td key={c}>{v ? (
                  <button className={on ? "on" : ""} style={{ "--k": Math.max(0.12, v.count / max) }} onClick={() => onPick(on ? null : { key: `${ri}:${ci}`, ids: v.ids, label: `${r} × ${c}` })}
                    title={`${v.count} CVEs, ${v.kev} in KEV`}>{num(v.count)}{v.kev ? <small> {v.kev} KEV</small> : null}</button>) : <span className="none">0</span>}</td>;
              })}</tr>))}
        </tbody>
      </table>
      <p className="muted small">Top-left is most urgent: likely to be exploited and highly severe. Select a cell to list those CVEs.</p>
    </div>
  );
}

export default function Vulns({ me }) {
  const toast = useToast();
  const { bounds } = useRange();
  const initialQ = new URLSearchParams(location.hash.split("?")[1] || "").get("q") || "";
  const [tab, setTab] = useState("kev");
  const [q, setQ] = useState(initialQ);
  const [sort, setSort] = useState("priority");
  const [minEpss, setMinEpss] = useState(0);
  const [industry, setIndustry] = useState([]);
  const [exportIndustry, setExportIndustry] = useState([]);
  const [offset, setOffset] = useState(0);
  const [picked, setPicked] = useState(null);
  const [openId, setOpenId] = useState(null);
  const [busy, setBusy] = useState(false);
  const [fmt, setFmt] = useState("xlsx");
  useEffect(() => { setOffset(0); }, [tab, q, sort, minEpss, industry, picked]);
  const view = tab === "kev" ? "kev" : tab === "both" ? "both" : "critical";
  const days = tab === "c7" ? 7 : tab === "c30" ? 30 : 0;
  const list = useAsync(() => api("/api/cves", { params: { view, days, q, sort, min_epss: minEpss || undefined, industry, ids: picked?.ids, from: bounds.from, to: bounds.to, limit: 50, offset } }), [view, days, q, sort, minEpss, industry, picked, offset, bounds.from, bounds.to]);
  const c = list.data?.counts;
  const industries = list.data?.industries || [];
  const canAct = ["analyst", "senior", "admin"].includes(me.role);
  const report = async () => {
    setBusy(true);
    try { const r = await download("/api/exports", { kind: "patch-report", format: "xlsx", days: 30 }); toast(`Patch priority report saved as ${r.name} (${num(+r.count)} CVEs)`); }
    catch (e) { toast(e.message, "bad"); }
    setBusy(false);
  };
  const runExport = async () => {
    setBusy(true);
    try {
      const r = await download("/api/exports", { kind: "cves", format: fmt, days, from: bounds.from, to: bounds.to, filters: { view, days, q, min_epss: minEpss || undefined, industry: exportIndustry.length ? exportIndustry : undefined, ids: picked?.ids } });
      toast(`Exported ${num(+r.count)} CVEs (${r.name})`);
    } catch (e) { toast(e.message, "bad"); }
    setBusy(false);
  };
  return (
    <div className="page">
      <div className="pagehead">
        <h1>Vulnerability center</h1>
        {canAct ? <Button kind="primary" busy={busy} onClick={report}>Generate patch priority report</Button> : <span className="muted">Exports need the Analyst role</span>}
      </div>
      <p className="muted">CVEs published or added to CISA KEV in {bounds.label}. Choose All time at the top of the page for the full list.</p>
      <Heatmap picked={picked} onPick={setPicked} />
      {picked && <div className="notice">Showing {picked.label}. <button className="linklike" onClick={() => setPicked(null)}>Show all</button></div>}
      <Tabs value={tab} onChange={setTab} tabs={TABS.map(([id, label]) => [id, label, !c ? undefined : id === "kev" ? c.kev : id === "c7" ? c.critical_7d : id === "c30" ? c.critical_30d : undefined])} />
      <div className="toolbar">
        <input className="search" type="search" placeholder="Search CVE, vendor or product" aria-label="Search vulnerabilities" value={q} onChange={(e) => setQ(e.target.value)} />
        <select aria-label="Sort" value={sort} onChange={(e) => setSort(e.target.value)}>
          <option value="priority">Sort: patch priority</option><option value="epss">Sort: EPSS</option><option value="cvss">Sort: CVSS</option><option value="kev_added">Sort: added to KEV</option><option value="published">Sort: published</option></select>
        <select aria-label="Minimum EPSS" value={minEpss} onChange={(e) => setMinEpss(+e.target.value)}>
          <option value="0">Any EPSS</option><option value="0.01">EPSS 1% or more</option><option value="0.1">EPSS 10% or more</option><option value="0.5">EPSS 50% or more</option></select>
      </div>
      <Section title="By industry" aside={industry.length ? <button className="linklike" onClick={() => { setIndustry([]); setExportIndustry([]); }}>Show all industries</button> : null}>
        <div className="chips" role="group" aria-label="Industry sector">
          <button aria-pressed={!industry.length} className={`chip ${!industry.length ? "on" : ""}`} onClick={() => { setIndustry([]); setExportIndustry([]); }}>All</button>
          {industries.map((ind) => {
            const on = industry.includes(ind.id);
            return (
              <button key={ind.id} aria-pressed={on} className={`chip ${on ? "on" : ""}`}
                onClick={() => { const next = on ? industry.filter((x) => x !== ind.id) : [...industry, ind.id]; setIndustry(next); setExportIndustry(next); }}>
                {ind.label} ({num(ind.count)})
              </button>
            );
          })}
        </div>
      </Section>
      {canAct && (
        <Section title="Export vulnerabilities" aside={<span className="muted">Select one or more industries, then export</span>}>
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
        </Section>
      )}
      <ErrorNote error={list.error} />
      <div className="tablewrap">
        <table className="grid" aria-label="Vulnerabilities">
          <thead><tr><th>Priority</th><th>CVE</th><th>Product</th><th className="r">CVSS</th><th className="r">EPSS</th><th>Exploited</th><th>Published</th><th>Advisories</th><th className="r">IOCs</th></tr></thead>
          <tbody>
            {(list.data?.items || []).map((v) => (
              <React.Fragment key={v.cve_id}>
                <tr className={`pri-${v.priority}`} onClick={() => setOpenId(openId === v.cve_id ? null : v.cve_id)} aria-expanded={openId === v.cve_id}>
                  <td><span className={`pri ${v.priority}`}>{v.priority}</span></td>
                  <td><span className="mono">{v.cve_id}</span></td>
                  <td>{[v.vendor, v.product].filter(Boolean).join(" ") || "—"}</td>
                  <td className="r">{v.cvss ?? "—"}</td>
                  <td className="r">{v.epss != null ? `${(v.epss * 100).toFixed(v.epss < 0.01 ? 2 : 1)}%` : "—"}</td>
                  <td>{v.kev ? <>Yes{v.kev_ransomware ? <Tag>Ransomware</Tag> : null}</> : "Not in KEV"}</td>
                  <td>{v.published ? <Time iso={v.published} /> : v.kev_added ? `KEV ${fmtDate(v.kev_added)}` : "—"}</td>
                  <td>{v.advisories.length || "—"}</td>
                  <td className="r">{v.ioc_count ? <a href={`#/iocs?cve=${v.cve_id}`} onClick={(e) => e.stopPropagation()}>{v.ioc_count}</a> : "—"}</td>
                </tr>
                {openId === v.cve_id && (
                  <tr className="expand"><td colSpan="9">
                    <p>{v.description || "No description recorded."}</p>
                    {v.industries?.length > 0 && <div className="tags">{v.industries.map((id) => <Tag key={id}>{INDUSTRY_LABELS[id] || id}</Tag>)}</div>}
                    {!!v.kev && <p><strong>Required action:</strong> {v.kev_action} <strong>Due:</strong> {fmtDate(v.kev_due)}</p>}
                    {v.advisories.length > 0 && <><strong>Linked advisories</strong><ul className="plainlist">{v.advisories.map((a, i) => <li key={i}><a href={a.url} target="_blank" rel="noopener noreferrer">{a.title}</a> <span className="muted">{a.source}, <Time iso={a.published} rel /></span></li>)}</ul></>}
                    {v.refs.length > 0 && <><strong>References</strong><ul className="plainlist">{v.refs.slice(0, 5).map((r) => <li key={r}><a href={r} target="_blank" rel="noopener noreferrer">{r}</a></li>)}</ul></>}
                    <a href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`} target="_blank" rel="noopener noreferrer">Open in NVD</a>
                  </td></tr>)}
              </React.Fragment>))}
          </tbody>
        </table>
        {list.data && list.data.items.length === 0 && <Empty title="No vulnerabilities in this view">Collectors for CISA KEV, NVD and EPSS fill this page. Check their status on the overview, and add an NVD key in Administration for faster updates.</Empty>}
      </div>
      {list.data && <Pager total={list.data.total} limit={50} offset={offset} onChange={setOffset} />}
    </div>
  );
}
