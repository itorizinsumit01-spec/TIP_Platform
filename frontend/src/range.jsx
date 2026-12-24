import React, { createContext, useContext, useEffect, useMemo, useState } from "react";
import { saveStore, useStore } from "./api";
import { fmtTime } from "./ui";

export const PRESETS = [["24h", "Last 24 hours", 24], ["7d", "Last 7 days", 168], ["14d", "Last 14 days", 336], ["30d", "Last 30 days", 720],
  ["90d", "Last 90 days", 2160], ["all", "All time", 0], ["custom", "Custom range", 0]];
const stamp = (d) => d.toISOString().slice(0, 19) + "Z";

export function boundsOf(r) {
  if (r.preset === "all") return { from: undefined, to: undefined, label: "all time" };
  if (r.preset === "custom") {
    const from = r.from ? `${r.from}T00:00:00Z` : undefined;
    const to = r.to ? `${r.to}T23:59:59Z` : undefined;
    return { from, to, label: `${r.from || "the start"} to ${r.to || "now"}` };
  }
  const p = PRESETS.find((x) => x[0] === r.preset) || PRESETS[1];
  return { from: stamp(new Date(Date.now() - p[2] * 3600000)), to: undefined, label: `the ${p[1].toLowerCase()}`.replace("the last", "the last") };
}

const RangeCtx = createContext({ range: { preset: "7d" }, bounds: {}, setRange() {} });
export const useRange = () => useContext(RangeCtx);

export function RangeProvider({ children }) {
  const [range, setRange] = useState(() => useStore("tip.range", { preset: "7d" }));
  const [tick, setTick] = useState(0);
  useEffect(() => { saveStore("tip.range", range); }, [range]);
  // a relative range ("last 7 days") slides forward; recompute it every 10 minutes
  useEffect(() => { const t = setInterval(() => setTick((x) => x + 1), 600000); return () => clearInterval(t); }, []);
  const bounds = useMemo(() => boundsOf(range), [range, tick]);
  return <RangeCtx.Provider value={{ range, bounds, setRange }}>{children}</RangeCtx.Provider>;
}

export function RangeBar() {
  const { range, setRange, bounds } = useRange();
  const today = new Date().toISOString().slice(0, 10);
  return (
    <div className="rangebar" role="group" aria-label="Time range for every page">
      <label htmlFor="range-preset">Time range</label>
      <select id="range-preset" value={range.preset} onChange={(e) => setRange(e.target.value === "custom" ? { preset: "custom", from: range.from || today, to: range.to || today } : { preset: e.target.value })}>
        {PRESETS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
      {range.preset === "custom" && (
        <>
          <input type="date" aria-label="From date (IST)" value={range.from || ""} max={range.to || today} onChange={(e) => setRange({ ...range, from: e.target.value })} />
          <span aria-hidden="true">to</span>
          <input type="date" aria-label="To date (IST)" value={range.to || ""} min={range.from || ""} max={today} onChange={(e) => setRange({ ...range, to: e.target.value })} />
        </>
      )}
      <small className="muted" title="Indicators, advisories and CVEs identified inside this range">{bounds.from ? `since ${fmtTime(bounds.from)}` : "everything"}</small>
    </div>
  );
}
