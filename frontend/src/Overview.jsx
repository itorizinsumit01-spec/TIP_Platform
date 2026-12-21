import React from "react";
import { api } from "./api";
import { useRange } from "./range";
import { Section, Health, Sev, Time, Tag, TYPE_PLURAL, num, useAsync, ErrorNote, ago } from "./ui";

function Ribbon({ data, unit = "hour", label }) {
  const max = Math.max(1, ...data.map((d) => d.count));
  const total = data.reduce((s, d) => s + d.count, 0);
  const name = (d) => (unit === "hour" ? `${d.hour.slice(0, 10)} ${d.hour.slice(11, 13)}:00Z` : d.hour);
  return (
    <figure className="ribbon" aria-label={`Indicators identified per ${unit} ${label}, ${num(total)} in total`}>
      <div className="bars" role="img">
        {data.map((d) => (
          <div key={d.hour} className="bar" title={`${name(d)} — ${num(d.count)} new`}>
            <b style={{ height: `${Math.max(d.count ? 4 : 1, (d.count / max) * 100)}%` }} />
          </div>
        ))}
      </div>
      <figcaption><span>{data.length ? name(data[0]) : ""}</span><span>{num(total)} indicators identified</span><span>{unit === "hour" ? "now" : name(data[data.length - 1] || { hour: "" })}</span></figcaption>
    </figure>
  );
}

function TopSources({ items, label }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  if (!items.length) return <p className="muted">No indicators yet. Collectors will fill this in after their first run.</p>;
  return (
    <ol className="rank" aria-label={label}>
      {items.map((s) => (
        <li key={s.source}><a href={`#/iocs?sources=${s.source}`}>{s.label}</a>
          <span className="meter"><b style={{ width: `${(s.count / max) * 100}%` }} /></span><em>{num(s.count)}</em></li>
      ))}
    </ol>
  );
}

export default function Overview() {
  const [tick, setTick] = React.useState(0);
  React.useEffect(() => { const t = setInterval(() => setTick((x) => x + 1), 60000); return () => clearInterval(t); }, []);
  const { bounds } = useRange();
  const { data: d, error } = useAsync(() => api("/api/overview", { params: { from: bounds.from || "2000-01-01T00:00:00Z", to: bounds.to } }), [tick, bounds.from, bounds.to]);
  if (error && !d) return <ErrorNote error={error} />;
  if (!d) return <p className="muted">Loading overview…</p>;
  const bad = d.collectors.filter((c) => c.health === "red").length;
  const warn = d.collectors.filter((c) => c.health === "yellow").length;
  const ok = d.collectors.filter((c) => c.health === "green").length;
  return (
    <div className="page">
      <h1 className="sr">SOC overview</h1>
      <Section className="hero" title={`Indicators identified in ${bounds.label}`} aside={<span className="muted">Updated {ago(d.generated)}</span>}>
        <div className="hero-grid">
          <dl className="types">
            {Object.entries(d.in_range || d.new_24h).map(([t, n]) => (
              <div key={t}><dt>{TYPE_PLURAL[t]}</dt><dd><a href={`#/iocs?types=${t}`}>{num(n)}</a></dd><small>{num(d.totals[t])} held in total</small></div>
            ))}
          </dl>
          <Ribbon data={d.timeline} unit={d.range.granularity} label={`in ${bounds.label}`} />
        </div>
      </Section>

      <div className="cols">
        <Section title="Critical vulnerabilities in the range" aside={<a href="#/vulns">Open Vulnerability center</a>}>
          <p className="lede"><strong>{num(d.critical_cves_today.count)}</strong> identified in {bounds.label} (CISA KEV additions or CVSS 9.0+).
            <span className="muted"> {num(d.critical_cves_today.kev_total)} CVEs in KEV overall.</span></p>
          {d.critical_cves_today.items.length === 0 ? <p className="muted">Nothing new in this range.</p> : (
            <table className="plain">
              <thead><tr><th>CVE</th><th>Product</th><th className="r">CVSS</th><th className="r">EPSS</th><th>Status</th></tr></thead>
              <tbody>{d.critical_cves_today.items.map((c) => (
                <tr key={c.cve_id}><td><a className="mono" href={`#/vulns?q=${c.cve_id}`}>{c.cve_id}</a></td>
                  <td>{[c.vendor, c.product].filter(Boolean).join(" ") || "—"}</td>
                  <td className="r">{c.cvss ?? "—"}</td><td className="r">{c.epss != null ? `${(c.epss * 100).toFixed(1)}%` : "—"}</td>
                  <td>{c.kev ? <Tag>Exploited{c.kev_ransomware ? ", ransomware" : ""}</Tag> : <Tag>Critical</Tag>}</td></tr>
              ))}</tbody>
            </table>
          )}
        </Section>

        <Section title="Top sources" aside={<span className="muted">identified in {bounds.label}</span>}>
          <TopSources items={d.top_sources} label="Top contributing sources in the last 24 hours" />
          <h3>All time</h3>
          <TopSources items={d.top_sources_all} label="Top contributing sources overall" />
        </Section>
      </div>

      <Section title="Collector health" aside={<span className="muted">{ok} healthy · {warn} need attention · {bad} failing</span>}>
        <div className="health-grid">
          {d.collectors.map((c) => (
            <div key={c.name} className={`hcell h-${c.health}`} title={c.reason}>
              <Health state={c.health} label={false} />
              <div><strong>{c.label}</strong>
                <small>{c.health === "green" ? `Last success ${ago(c.last_success)}` : c.reason}</small></div>
            </div>
          ))}
        </div>
      </Section>

      <div className="cols">
        <Section title="Severity of held indicators">
          <ul className="sevlist">{["critical", "high", "medium", "low"].map((s) => (
            <li key={s}><Sev level={s} /><a href={`#/iocs?severity=${s}`}>{num(d.severity[s] || 0)}</a></li>))}</ul>
        </Section>
        <Section title={`Advisories in the range (${num(d.advisory_count)})`} aside={<a href="#/advisories">All advisories</a>}>
          <ul className="feed">{d.advisories.map((a, i) => (
            <li key={i}><a href={a.url} target="_blank" rel="noopener noreferrer">{a.title}</a><small>{a.label} · <Time iso={a.published} rel /></small></li>))}
            {!d.advisories.length && <li className="muted">No advisories in this range.</li>}</ul>
        </Section>
      </div>
    </div>
  );
}
