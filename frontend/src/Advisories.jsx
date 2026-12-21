import React, { useState } from "react";
import { api } from "./api";
import { useRange } from "./range";
import { Empty, ErrorNote, MultiSelect, Pager, Tag, Time, num, useAsync } from "./ui";

export default function Advisories() {
  const [q, setQ] = useState("");
  const [sources, setSources] = useState(() => (new URLSearchParams(location.hash.split("?")[1] || "").get("sources") || "").split(",").filter(Boolean));
  const { bounds } = useRange();
  const [cve, setCve] = useState("");
  const [offset, setOffset] = useState(0);
  const { data, error } = useAsync(() => api("/api/advisories", { params: { q, sources, from: bounds.from, to: bounds.to, cve: cve || undefined, limit: 40, offset } }), [q, sources, bounds.from, bounds.to, cve, offset]);
  return (
    <div className="page">
      <h1>Advisories feed</h1>
      <p className="muted">Published in {bounds.label}. Change the range at the top of the page.</p>
      <div className="toolbar">
        <input className="search" type="search" placeholder="Search titles and summaries" aria-label="Search advisories" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
        <MultiSelect label="Sources" value={sources} onChange={(v) => { setSources(v); setOffset(0); }} options={(data?.sources || []).map((s) => ({ value: s.source, label: s.label, count: s.count }))} />
        <input className="narrow" placeholder="CVE-2024-3400" aria-label="Filter by CVE" value={cve} onChange={(e) => { setCve(e.target.value.toUpperCase()); setOffset(0); }} />
      </div>
      <ErrorNote error={error} />
      <ol className="timeline">
        {(data?.items || []).map((a) => (
          <li key={a.id}>
            <div className="when"><Time iso={a.published} /><small>{a.label}</small></div>
            <div><a className="title" href={a.url || undefined} target="_blank" rel="noopener noreferrer">{a.title}</a>
              {a.summary && <p>{a.summary}</p>}
              {a.cves.length > 0 && <div className="tags">{a.cves.slice(0, 8).map((c) => <a key={c} className="tag" href={`#/vulns?q=${c}`}>{c}</a>)}{a.cves.length > 8 && <Tag>+{a.cves.length - 8}</Tag>}</div>}</div>
          </li>))}
      </ol>
      {data && data.items.length === 0 && <Empty title="No advisories">Nothing matches in this time range. Pick a wider range, or check that the advisory collectors have run.</Empty>}
      {data && <Pager total={data.total} limit={40} offset={offset} onChange={setOffset} />}
    </div>
  );
}
