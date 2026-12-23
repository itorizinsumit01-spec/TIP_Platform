import React, { useEffect, useMemo, useRef, useState } from "react";
import { api, download } from "./api";
import { useRange } from "./range";
import { CENTROIDS } from "./countries";
import { WORLD_COUNTRIES } from "./world_paths";
import {
  Button, Drawer, Empty, ErrorNote, Field, Modal, Mono, MultiSelect, Pager, Score, Section, Sev, Tag, Time, TYPE_NAME,
  copyText, fmtTime, num, useAsync, useToast,
} from "./ui";

const BLANK = { q: "", types: [], sources: [], window: "", min_confidence: 0, severity: [], tags: [], country: "", asn: "", cve: "", fp: "exclude", blocklisted: false, active: true, multi_source_ip: true };
export function toParams(f, bounds = {}) {
  const [kind, hours] = (f.window || ":").split(":");
  return {
    q: f.q, types: f.types, sources: f.sources, severity: f.severity, tags: f.tags, country: f.country, asn: f.asn, cve: f.cve,
    min_confidence: f.min_confidence || undefined, fp: f.fp, blocklisted: f.blocklisted || undefined, active: f.active ? "true" : undefined,
    multi_source_ip: f.multi_source_ip ? "true" : undefined,
    active_days: f.active ? 0 : undefined,                       // the time range at the top decides how far back to look
    identified_from: bounds.from, identified_to: bounds.to,
    new_hours: kind === "new" ? hours : undefined, seen_hours: kind === "seen" ? hours : undefined,
  };
}

function fromHash() {
  const q = new URLSearchParams((location.hash.split("?")[1]) || "");
  const f = { ...BLANK };
  for (const [k, v] of q) {
    if (["types", "sources", "severity", "tags"].includes(k)) f[k] = v.split(",");
    else if (k === "new_hours") f.window = `new:${v}`;
    else if (k === "seen_hours") f.window = `seen:${v}`;
    else if (k === "active") f.active = v === "true";
    else if (k === "multi_source_ip") f.multi_source_ip = v === "true";
    else if (k in f) f[k] = v;
  }
  f.active = q.get("active") !== "false";   // the active view is the default everywhere
  f.multi_source_ip = q.get("multi_source_ip") !== "false";
  return f;
}

function WorldMap({ data, selectedCountry, canBack, onBack, onPick, items, loadingItems, onOpen }) {
  const W = 720, H = 340, top = 80, bottom = -58;
  const proj = ([lat, lon]) => [((lon + 180) / 360) * W, ((top - lat) / (top - bottom)) * H];
  const max = Math.max(1, ...data.countries.map((c) => c.n));
  const byCode = Object.fromEntries(data.countries.map((c) => [c.country, c]));
  const placed = data.countries.filter((c) => CENTROIDS[c.country]);
  const selectedName = selectedCountry ? (WORLD_COUNTRIES.find((c) => c.id === selectedCountry)?.name || selectedCountry) : "";
  return (
    <div className="map">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`World map of ${num(placed.length)} countries hosting matching IP indicators`}>
        <defs>
          <radialGradient id="oceanGrad" cx="50%" cy="45%" r="65%">
            <stop offset="0%" stopColor="rgba(14, 30, 52, 0.55)" />
            <stop offset="100%" stopColor="rgba(3, 6, 12, 0.92)" />
          </radialGradient>
        </defs>
        <rect width={W} height={H} className="ocean" />
        {[-150, -120, -90, -60, -30, 0, 30, 60, 90, 120, 150].map((lon) => <line key={lon} x1={((lon + 180) / 360) * W} x2={((lon + 180) / 360) * W} y1="0" y2={H} className="grat" />)}
        {[-45, -30, -15, 0, 15, 30, 45, 60, 75].map((lat) => <line key={lat} y1={proj([lat, 0])[1]} y2={proj([lat, 0])[1]} x1="0" x2={W} className={lat === 0 ? "grat eq" : "grat"} />)}
        {WORLD_COUNTRIES.map((co, i) => {
          const hit = co.id ? byCode[co.id] : null;
          const isSel = co.id && co.id === selectedCountry;
          const cls = `country${hit ? (hit.top >= 70 ? " active hot" : " active") : ""}${isSel ? " selected" : ""}`;
          return (
            <path key={co.id || i} d={co.d} className={cls}
              style={hit ? { "--k": Math.min(1, 0.25 + Math.sqrt(hit.n / max) * 0.75) } : undefined}
              onClick={co.id ? () => onPick(co.id) : undefined}>
              <title>{hit ? `${co.name} (${co.id}): ${num(hit.n)} indicators (highest score ${hit.top})` : `${co.name}${co.id ? ` (${co.id})` : ""}`}</title>
            </path>
          );
        })}
        {placed.map((c) => {
          const [x, y] = proj(CENTROIDS[c.country]);
          const r = 3.5 + Math.sqrt(c.n / max) * 18;
          return (
            <g key={c.country} tabIndex="0" role="button" aria-label={`${c.country}: ${c.n} indicators`} className="pt"
               onClick={() => onPick(c.country)} onKeyDown={(e) => e.key === "Enter" && onPick(c.country)}>
              {c.top >= 70 && <circle cx={x} cy={y} r={r + 4} className="pulse" />}
              <circle cx={x} cy={y} r={r} className={c.top >= 70 ? "hot" : ""} />
              <title>{c.country}: {num(c.n)} indicators (highest score {c.top})</title>
              {r > 10 && <text x={x} y={y + 3} textAnchor="middle">{c.country}</text>}
            </g>
          );
        })}
      </svg>
      <div className="map-side">
        {selectedCountry ? (
          <>
            <div className="map-side-head">
              <button className="btn small" onClick={onBack} title="Back to previous location" aria-label="Back to previous location">←</button>
              <strong>{selectedName} ({selectedCountry})</strong>
            </div>
            {loadingItems ? <p className="muted small">Loading IOCs…</p> : items.length ? (
              <ul className="map-iocs">
                {items.slice(0, 12).map((r) => (
                  <li key={r.id}>
                    <button className="linklike mono" onClick={() => onOpen(r.id)}>{r.value}</button>
                    <Score value={r.confidence} />
                  </li>
                ))}
              </ul>
            ) : <p className="muted small">No matching IOCs in {selectedCountry}.</p>}
          </>
        ) : (
          <>
            {canBack && (
              <div className="map-side-head">
                <button className="btn small" onClick={onBack} title="Back to previous location" aria-label="Back to previous location">←</button>
                <span className="muted small">Previous</span>
              </div>
            )}
            <ol className="countries">
              {data.countries.slice(0, 12).map((c) => <li key={c.country}><button className="linklike" onClick={() => onPick(c.country)}>{c.country}</button><em>{num(c.n)}</em></li>)}
              {data.unlocated > 0 && <li className="muted">Location unknown <em>{num(data.unlocated)}</em></li>}
            </ol>
          </>
        )}
      </div>
      <p className="muted small">Real country borders (Natural Earth 110m). Click any country or bubble to view its IOCs. Add a GeoIP database in Administration to enrich IPs.</p>
    </div>
  );
}

function Detail({ id, onClose, onChanged, role }) {
  const toast = useToast();
  const { data: d, error, reload } = useAsync(() => (id ? api(`/api/iocs/${id}`) : Promise.resolve(null)), [id]);
  const act = async (action, reason) => {
    try { await api("/api/iocs/bulk", { method: "POST", body: { action, ids: [id], reason } }); toast(action === "fp" ? "Marked as false positive" : action === "unfp" ? "Restored" : action === "blocklist" ? "Added to blocklist" : "Removed from blocklist"); reload(); onChanged(); }
    catch (e) { toast(e.message, "bad"); }
  };
  const canAct = ["analyst", "senior", "admin"].includes(role);
  return (
    <Drawer open={!!id} onClose={onClose} title={d ? `${TYPE_NAME[d.type]} indicator` : "Indicator"} wide>
      <ErrorNote error={error} />
      {d && (
        <div className="detail">
          <div className="valuebar"><Mono>{d.value}</Mono><Button onClick={() => copyText(d.value, toast)}>Copy</Button></div>
          <div className="facts">
            <div><span>Severity</span><Sev level={d.severity} /></div>
            <div><span>Confidence</span><Score value={d.confidence} /></div>
            <div><span>First seen</span><Time iso={d.first_seen} /></div>
            <div><span>Last seen</span><Time iso={d.last_seen} /></div>
            {d.country && <div><span>Location</span>{d.country}{d.asn ? ` · ${d.asn}` : ""}{d.as_org ? ` ${d.as_org}` : ""}</div>}
            <div><span>Status</span>{d.is_fp ? <Tag>False positive{d.fp_reason ? `: ${d.fp_reason}` : ""}</Tag> : d.blocklisted ? <Tag>On blocklist</Tag> : "Open"}</div>
          </div>
          {canAct && (
            <div className="row-actions">
              {d.is_fp ? <Button onClick={() => act("unfp")}>Restore indicator</Button> : <>
                <Button kind="primary" onClick={() => act(d.blocklisted ? "unblocklist" : "blocklist")}>{d.blocklisted ? "Remove from blocklist" : "Add to blocklist"}</Button>
                <Button onClick={() => act("fp", prompt("Why is this a false positive? (optional)") || "")}>Mark false positive</Button></>}
            </div>
          )}
          <h3>Reported by {d.sources.length} source{d.sources.length === 1 ? "" : "s"}</h3>
          <table className="plain">
            <thead><tr><th>Source</th><th>First seen</th><th>Last seen</th><th className="r">Sightings</th><th>Reference</th></tr></thead>
            <tbody>{d.sources.map((s) => (
              <tr key={s.source}><td>{s.label}</td><td><Time iso={s.first_seen} /></td><td><Time iso={s.last_seen} /></td><td className="r">{num(s.times_seen)}</td>
                <td>{s.reference?.startsWith("http") ? <a href={s.reference} target="_blank" rel="noopener noreferrer">Open</a> : "—"}</td></tr>))}</tbody>
          </table>
          {d.description && <><h3>Context</h3><p>{d.description}</p></>}
          {d.tags.length > 0 && <div className="tags">{d.tags.map((t) => <Tag key={t}>{t}</Tag>)}</div>}
          {d.cve_details.length > 0 && <>
            <h3>Related vulnerabilities</h3>
            <ul className="plainlist">{d.cve_details.map((c) => (
              <li key={c.cve_id}><a className="mono" href={`#/vulns?q=${c.cve_id}`}>{c.cve_id}</a> {c.priority} — {[c.vendor, c.product].filter(Boolean).join(" ")}
                {c.kev ? " · actively exploited" : ""}{c.cvss ? ` · CVSS ${c.cvss}` : ""}</li>))}</ul></>}
          <h3>Related indicators</h3>
          {d.related.length === 0 ? <p className="muted">No linked indicators from the same report, sample or host.</p> :
            <ul className="plainlist">{d.related.map((r) => (
              <li key={r.id}><TypeLabel t={r.type} /> <button className="linklike mono" onClick={() => { location.hash = `#/iocs?q=${encodeURIComponent(r.value)}`; }}>{r.value}</button>
                <span className="muted"> — {r.relation}, score {r.confidence}</span></li>))}</ul>}
        </div>
      )}
    </Drawer>
  );
}
const TypeLabel = ({ t }) => <span className={`type t-${t}`}>{TYPE_NAME[t]}</span>;

export default function Iocs({ me }) {
  const toast = useToast();
  const [f, setF] = useState(fromHash);
  const [draft, setDraft] = useState(f.q);
  const [sort, setSort] = useState({ key: "last_seen", order: "desc" });
  const [offset, setOffset] = useState(0);
  const [limit] = useState(50);
  const [sel, setSel] = useState(new Set());
  const [open, setOpen] = useState(null);
  const [active, setActive] = useState(-1);
  const [mapOn, setMapOn] = useState(false);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [mapHistory, setMapHistory] = useState([]);
  const [exp, setExp] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [version, setVersion] = useState(0);
  const search = useRef();
  const { bounds } = useRange();
  const params = useMemo(() => toParams(f, bounds), [f, bounds]);
  const mapParams = useMemo(() => ({ ...params, country: undefined }), [params]);
  const facets = useAsync(() => api("/api/iocs/facets"), []);
  const list = useAsync(() => api("/api/iocs", { params: { ...params, sort: sort.key, order: sort.order, limit, offset } }), [JSON.stringify(params), sort.key, sort.order, offset, version]);
  const map = useAsync(() => (mapOn ? api("/api/iocs/map", { params: mapParams }) : Promise.resolve(null)), [mapOn, JSON.stringify(mapParams), version]);
  const ingested = useAsync(() => api("/api/iocs/ingested", { params: { from: bounds.from, to: bounds.to } }), [bounds.from, bounds.to, version]);
  const views = useAsync(() => api("/api/views"), [version]);
  const set = (patch) => { setF((x) => ({ ...x, ...patch })); setOffset(0); setSel(new Set()); setActive(-1); };
  const pickMapCountry = (c) => {
    if (c === f.country) return;
    setMapHistory((h) => [...h, { country: f.country, types: f.types }]);
    set({ country: c, types: ["ip"] });
  };
  const backMapCountry = () => {
    if (!mapHistory.length) { set({ country: "", types: [] }); return; }
    const prev = mapHistory[mapHistory.length - 1];
    setMapHistory((h) => h.slice(0, -1));
    set({ country: prev.country, types: prev.types });
  };
  useEffect(() => { const t = setTimeout(() => draft !== f.q && set({ q: draft }), 350); return () => clearTimeout(t); }, [draft]); // eslint-disable-line
  useEffect(() => { const h = () => { const n = fromHash(); setF(n); setDraft(n.q); setOffset(0); }; window.addEventListener("hashchange", h); return () => window.removeEventListener("hashchange", h); }, []);
  const items = list.data?.items || [];
  const canAct = ["analyst", "senior", "admin"].includes(me.role);

  useEffect(() => {
    const onKey = (e) => {
      if (e.target.closest("input, textarea, select, [role=dialog]") || e.metaKey || e.ctrlKey) return;
      if (Date.now() - (window.__tipG || 0) < 1500) return;   // second key of a "g" then letter chord
      if (e.key === "j") setActive((a) => Math.min(items.length - 1, a + 1));
      else if (e.key === "k") setActive((a) => Math.max(0, a - 1));
      else if (e.key === "Enter" && items[active]) setOpen(items[active].id);
      else if (e.key === "x" && items[active]) setSel((s) => { const n = new Set(s); n.has(items[active].id) ? n.delete(items[active].id) : n.add(items[active].id); return n; });
      else if (e.key === "b" && canAct && sel.size) bulk("blocklist");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });
  useEffect(() => { const s = () => search.current?.focus(); window.addEventListener("tip:search", s); return () => window.removeEventListener("tip:search", s); }, []);

  const bulk = async (action, all) => {
    try {
      const body = all ? { action, filters: params } : { action, ids: [...sel] };
      const r = await api("/api/iocs/bulk", { method: "POST", body });
      toast(`${num(r.updated)} indicator${r.updated === 1 ? "" : "s"} updated`);
      setSel(new Set()); setVersion((v) => v + 1);
    } catch (e) { toast(e.message, "bad"); }
  };
  const saveView = async () => {
    const name = prompt("Name this view");
    if (name) { await api("/api/views", { method: "POST", body: { name, page: "iocs", filters: f } }); toast("View saved"); setVersion((v) => v + 1); }
  };
  const head = (key, label, cls = "") => (
    <th className={cls} aria-sort={sort.key === key ? (sort.order === "asc" ? "ascending" : "descending") : "none"}>
      <button className="sortbtn" onClick={() => setSort({ key, order: sort.key === key && sort.order === "desc" ? "asc" : "desc" })}>
        {label}{sort.key === key ? (sort.order === "asc" ? " ↑" : " ↓") : ""}</button></th>
  );
  const allSelected = items.length > 0 && items.every((i) => sel.has(i.id));
  const filterCount = ["types", "sources", "severity", "tags"].reduce((n, k) => n + f[k].length, 0) + ["window", "country", "asn", "cve", "q"].filter((k) => f[k]).length + (f.min_confidence ? 1 : 0) + (f.blocklisted ? 1 : 0) + (f.fp !== "exclude" ? 1 : 0);

  return (
    <div className="page">
      <h1 className="sr">Indicator explorer</h1>
      <div className="toolbar">
        <input ref={search} className="search" type="search" placeholder="Search an IP, domain, URL or hash" aria-label="Search indicators" value={draft} onChange={(e) => setDraft(e.target.value)} />
        <div className="chips" role="group" aria-label="Indicator type">
          {Object.entries(TYPE_NAME).map(([t, n]) => <button key={t} aria-pressed={f.types.includes(t)} className={`chip ${f.types.includes(t) ? "on" : ""}`}
            onClick={() => set({ types: f.types.includes(t) ? f.types.filter((x) => x !== t) : [...f.types, t] })}>{n}</button>)}
        </div>
        <MultiSelect label="Sources" value={f.sources} onChange={(v) => set({ sources: v })} options={(facets.data?.sources || []).map((s) => ({ value: s.source, label: s.label, count: s.count }))} />
        <button aria-pressed={f.active} className={`chip ${f.active ? "on" : ""}`} title="Keep only the best-scoring indicators of each type, up to the limit set in Administration" onClick={() => set({ active: !f.active })}>Top-scoring only</button>
        <Button onClick={() => setFiltersOpen(!filtersOpen)} aria-expanded={filtersOpen}>More filters{filterCount ? ` (${filterCount})` : ""}</Button>
        {filterCount > 0 && <Button kind="ghost" onClick={() => { setF({ ...BLANK }); setDraft(""); setOffset(0); }}>Clear all</Button>}
      </div>
      {filtersOpen && (
        <div className="filters">
          <Field label={`Minimum confidence: ${f.min_confidence}`}><input type="range" min="0" max="100" step="5" value={f.min_confidence} onChange={(e) => set({ min_confidence: +e.target.value })} /></Field>
          <Field label="Severity"><MultiSelect label="Any" value={f.severity} onChange={(v) => set({ severity: v })} options={["critical", "high", "medium", "low"].map((s) => ({ value: s, label: s }))} /></Field>
          <Field label="Tags"><MultiSelect label="Any" value={f.tags} onChange={(v) => set({ tags: v })} options={(facets.data?.tags || []).map((t) => ({ value: t, label: t }))} /></Field>
          <Field label="Country (2-letter code)"><input maxLength="2" value={f.country} onChange={(e) => set({ country: e.target.value.toUpperCase() })} /></Field>
          <Field label="ASN or network name"><input value={f.asn} onChange={(e) => set({ asn: e.target.value })} placeholder="AS14061 or DigitalOcean" /></Field>
          <Field label="Related CVE"><input value={f.cve} onChange={(e) => set({ cve: e.target.value.toUpperCase() })} placeholder="CVE-2024-3400" /></Field>
          <Field label="False positives"><select value={f.fp} onChange={(e) => set({ fp: e.target.value })}><option value="exclude">Hide</option><option value="include">Show with others</option><option value="only">Only false positives</option></select></Field>
          <label className="check"><input type="checkbox" checked={f.blocklisted} onChange={(e) => set({ blocklisted: e.target.checked })} /> Only on the internal blocklist</label>
          <label className="check"><input type="checkbox" checked={f.multi_source_ip} onChange={(e) => set({ multi_source_ip: e.target.checked })} /> Only indicators in &gt;1 source</label>
        </div>
      )}
      <div className="bar2">
        <div className="muted" aria-live="polite">{list.data ? `${num(list.data.total)} indicators${f.active ? ` · top-scoring only, identified in ${bounds.label}` : ` · all identified in ${bounds.label}`}` : "Loading…"}{sel.size ? ` · ${num(sel.size)} selected` : ""}</div>
        <div className="actions">
          {views.data?.items?.filter((v) => v.page === "iocs").length > 0 && (
            <select aria-label="Saved views" value="" onChange={(e) => { const v = views.data.items.find((x) => String(x.id) === e.target.value); if (v) { setF({ ...BLANK, ...v.filters }); setDraft(v.filters.q || ""); setOffset(0); } }}>
              <option value="">Saved views</option>{views.data.items.filter((v) => v.page === "iocs").map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}</select>)}
          <Button onClick={saveView}>Save view</Button>
          <Button aria-pressed={mapOn} onClick={() => setMapOn(!mapOn)} kind={mapOn ? "on" : ""}>{mapOn ? "Hide map" : "Show map"}</Button>
          {canAct && <Button kind="primary" onClick={() => setExp(true)}>Export</Button>}
        </div>
      </div>
      {sel.size > 0 && canAct && (
        <div className="bulkbar" role="region" aria-label="Bulk actions">
          <strong>{num(sel.size)} selected</strong>
          <Button onClick={() => bulk("blocklist")}>Add to blocklist</Button>
          <Button onClick={() => bulk("fp")}>Mark false positive</Button>
          <Button kind="ghost" onClick={() => setSel(new Set())}>Clear selection</Button>
          {list.data && list.data.total > items.length && <Button kind="ghost" onClick={() => confirm(`Add all ${num(list.data.total)} matching indicators to the blocklist?`) && bulk("blocklist", true)}>Blocklist all {num(list.data.total)} matches</Button>}
        </div>
      )}
      {mapOn && (map.data ? (map.data.countries.length ? <WorldMap data={map.data} selectedCountry={f.country} canBack={mapHistory.length > 0} onBack={backMapCountry} onPick={pickMapCountry} items={items} loadingItems={!list.data && !list.error} onOpen={setOpen} /> :
        <Empty title="No located IPs">No IP indicators have a country yet. Turn on the GeoIP source in Administration, or place DB-IP CSV files in the geoip folder.</Empty>) : <p className="muted">Loading map…</p>)}
      {ingested.data && (
        <Section title="New IOCs ingested" aside={<button className="linklike" onClick={() => setIngestOpen(!ingestOpen)}>{ingestOpen ? "Hide log" : "Show ingestion log"}</button>}>
          <div className="toolbar">
            <button className="chip" onClick={() => set({ window: "new:1", active: false })}>Last 1h: <strong>{num(ingested.data.summary.h1)}</strong></button>
            <button className="chip" onClick={() => set({ window: "new:24", active: false })}>Last 24h: <strong>{num(ingested.data.summary.h24)}</strong></button>
            <button className="chip" onClick={() => set({ window: "new:168", active: false })}>Last 7d: <strong>{num(ingested.data.summary.d7)}</strong></button>
            {ingested.data.summary.range !== undefined && <span className="muted small">Selected range ({bounds.label}): <strong>{num(ingested.data.summary.range)}</strong> new IOCs</span>}
          </div>
          {ingestOpen && (
            ingested.data.runs.length ? (
              <table className="plain" style={{ marginTop: 10 }}>
                <thead><tr><th>When (UTC)</th><th>Source</th><th className="r">New IOCs</th><th className="r">Fetched</th><th>Duration</th></tr></thead>
                <tbody>
                  {ingested.data.runs.map((r, i) => (
                    <tr key={`${r.source}-${r.started}-${i}`}>
                      <td><Time iso={r.started} /></td>
                      <td><button className="linklike" onClick={() => set({ sources: [r.source] })}>{r.label}</button></td>
                      <td className="r"><strong>+{num(r.created)}</strong></td>
                      <td className="r">{num(r.fetched)}</td>
                      <td className="muted">{(r.duration_ms / 1000).toFixed(1)} s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <p className="muted small" style={{ marginTop: 8 }}>No new IOCs recorded in recent collector runs yet.</p>
          )}
        </Section>
      )}
      <ErrorNote error={list.error} />
      <div className="tablewrap">
        <table className="grid" aria-label="Indicators">
          <thead><tr>
            <th className="sel"><input type="checkbox" aria-label="Select all on this page" checked={allSelected} onChange={() => setSel(allSelected ? new Set() : new Set(items.map((i) => i.id)))} disabled={!canAct} /></th>
            {head("value", "Indicator")}{head("type", "Type")}{head("confidence", "Score")}<th>Sources</th>{head("first_seen", "First seen")}{head("last_seen", "Last seen")}<th>Context</th>
          </tr></thead>
          <tbody>
            {items.map((i, idx) => (
              <tr key={i.id} className={`sevrow sev-${i.severity} ${idx === active ? "active" : ""} ${i.is_fp ? "fp" : ""}`} onClick={() => { setActive(idx); setOpen(i.id); }}>
                <td className="sel" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${i.value}`} disabled={!canAct} checked={sel.has(i.id)} onChange={() => setSel((s) => { const n = new Set(s); n.has(i.id) ? n.delete(i.id) : n.add(i.id); return n; })} /></td>
                <td className="valuecell"><Mono title={i.value}>{i.value}</Mono>{!!i.blocklisted && <Tag>Blocklist</Tag>}{!!i.is_fp && <Tag>False positive</Tag>}</td>
                <td><TypeLabel t={i.type} /></td>
                <td><Score value={i.confidence} /></td>
                <td className="srcs">{i.sources.map((s) => s.label).join(", ")}</td>
                <td><Time iso={i.first_seen} /></td><td><Time iso={i.last_seen} /></td>
                <td className="ctx">{i.tags.slice(0, 3).join(", ")}{i.cves.length ? ` · ${i.cves[0]}${i.cves.length > 1 ? ` +${i.cves.length - 1}` : ""}` : ""}{i.country ? ` · ${i.country}` : ""}</td>
              </tr>))}
          </tbody>
        </table>
        {list.data && items.length === 0 && <Empty title="No indicators match">Clear a filter or widen the time window. If this is a new install, collectors need a few minutes for their first run — check Collector health on the overview.</Empty>}
      </div>
      {list.data && <Pager total={list.data.total} limit={limit} offset={offset} onChange={setOffset} />}
      <Detail id={open} role={me.role} onClose={() => setOpen(null)} onChanged={() => setVersion((v) => v + 1)} />
      <ExportModal open={exp} onClose={() => setExp(false)} filters={params} total={list.data?.total} />
    </div>
  );
}

export function ExportModal({ open, onClose, filters, total }) {
  const toast = useToast();
  const [format, setFormat] = useState("xlsx");
  const [layout, setLayout] = useState("columns");
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try { const r = await download("/api/exports", { kind: "iocs", format, layout, filters }); toast(`Exported ${num(+r.count)} indicator${+r.count === 1 ? "" : "s"} to ${r.name} in ${(r.ms / 1000).toFixed(1)} s`); onClose(); }
    catch (e) { toast(e.message, "bad"); }
    setBusy(false);
  };
  return (
    <Modal open={open} onClose={onClose} title="Export indicators" actions={<><Button kind="ghost" onClick={onClose}>Cancel</Button><Button kind="primary" busy={busy} onClick={go}>Export{total !== undefined ? ` ${num(total)} indicator${total === 1 ? "" : "s"}` : ""}</Button></>}>
      <p>The export uses the filters you have set. Every row keeps the names of the sources that reported it.</p>
      <Field label="Format"><select value={format} onChange={(e) => setFormat(e.target.value)}>
        <option value="xlsx">Excel (.xlsx)</option><option value="csv">CSV</option><option value="json">JSON</option><option value="stix">STIX 2.1</option></select></Field>
      {(format === "xlsx" || format === "csv") && <Field label="Sources layout" hint="One row per source repeats the indicator once for each feed that reported it, with that feed's own first and last seen.">
        <select value={layout} onChange={(e) => setLayout(e.target.value)}><option value="columns">One row per indicator, sources comma-separated</option><option value="rows">One row per source</option></select></Field>}
    </Modal>
  );
}
