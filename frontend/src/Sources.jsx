import React, { useState } from "react";
import { api, download } from "./api";
import { useRange } from "./range";
import { Button, Empty, ErrorNote, Section, TYPE_PLURAL, num, useAsync, useToast } from "./ui";

export default function Sources({ me }) {
  const toast = useToast();
  const { bounds } = useRange();
  const [busy, setBusy] = useState(false);
  const { data, error } = useAsync(() => api("/api/range/summary", { params: { from: bounds.from, to: bounds.to } }), [bounds.from, bounds.to]);
  const canAct = ["analyst", "senior", "admin"].includes(me.role);
  const report = async () => {
    setBusy(true);
    try { const r = await download("/api/exports", { kind: "range-report", format: "xlsx", from: bounds.from, to: bounds.to }); toast(`${r.name} saved (${num(+r.count)} rows)`); }
    catch (e) { toast(e.message, "bad"); }
    setBusy(false);
  };
  const types = ["ip", "domain", "url", "hash"];
  const cell = (n, href) => (n ? <a href={href}>{num(n)}</a> : <span className="muted">0</span>);
  return (
    <div className="page">
      <div className="pagehead">
        <h1>What each source found</h1>
        {canAct ? <Button kind="primary" busy={busy} onClick={report}>Download Excel report</Button> : <span className="muted">Exports need the Analyst role</span>}
      </div>
      <p className="lede">Indicators and advisories first reported by each source <strong>in {bounds.label}</strong>. Change the range at the top of the page. Counts open the matching list.</p>
      <ErrorNote error={error} />
      {data && (
        <>
          <dl className="types">
            {types.map((t) => <div key={t}><dt>{TYPE_PLURAL[t]}</dt><dd><a href={`#/iocs?types=${t}`}>{num(data.unique[t])}</a></dd><small>unique in range</small></div>)}
            <div><dt>Advisories</dt><dd><a href="#/advisories">{num(data.advisories)}</a></dd><small>published in range</small></div>
            <div><dt>CVEs</dt><dd><a href="#/vulns">{num(data.cves.kev + data.cves.critical)}</a></dd><small>{num(data.cves.kev)} added to KEV, {num(data.cves.critical)} critical</small></div>
          </dl>
          <Section title="By source" aside={<span className="muted">an indicator reported by several sources counts once for each</span>}>
            {data.items.length === 0 ? <Empty title="Nothing in this range">No source reported anything between these dates. Pick a wider range, or run the sources from Administration.</Empty> : (
              <div className="scroll">
                <table className="plain">
                  <thead><tr><th>Source</th>{types.map((t) => <th key={t} className="r">{TYPE_PLURAL[t]}</th>)}<th className="r">Indicators</th><th className="r">Advisories</th></tr></thead>
                  <tbody>{data.items.map((s) => (
                    <tr key={s.source}><td>{s.label}</td>
                      {types.map((t) => <td key={t} className="r">{cell(s[t], `#/iocs?sources=${s.source}&types=${t}`)}</td>)}
                      <td className="r"><strong>{cell(s.iocs, `#/iocs?sources=${s.source}`)}</strong></td>
                      <td className="r">{cell(s.advisories, `#/advisories?sources=${s.source}`)}</td></tr>))}</tbody>
                </table>
              </div>)}
          </Section>
        </>
      )}
      {!data && !error && <p className="muted">Loading…</p>}
    </div>
  );
}
