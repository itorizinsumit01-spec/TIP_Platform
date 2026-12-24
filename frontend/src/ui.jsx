import React, { useEffect, useRef, useState, createContext, useContext } from "react";

export const ToastCtx = createContext(() => {});
export const useToast = () => useContext(ToastCtx);

export function fmtTime(iso) {
  if (!iso) return "never";
  const d = new Date(iso);
  return d.toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "Asia/Kolkata", hour12: false }) + " IST";
}
export function fmtDate(iso) {
  return iso ? new Date(iso).toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "Asia/Kolkata" }) : "";
}
export function ago(iso) {
  if (!iso) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
export const num = (n) => (n ?? 0).toLocaleString("en-GB");
export const TYPE_NAME = { ip: "IP", domain: "Domain", url: "URL", hash: "Hash" };
export const TYPE_PLURAL = { ip: "IPs", domain: "Domains", url: "URLs", hash: "Hashes" };

export function Time({ iso, rel }) {
  return <time dateTime={iso} title={iso ? `${fmtTime(iso)} (${iso})` : ""}>{rel ? ago(iso) : fmtTime(iso)}</time>;
}

const SEV_GLYPH = { critical: "◆", high: "▲", medium: "●", low: "○" };
export function Sev({ level }) {
  return <span className={`sev sev-${level}`}><i aria-hidden="true">{SEV_GLYPH[level]}</i>{level}</span>;
}
export function Score({ value }) {
  const level = value >= 90 ? "critical" : value >= 70 ? "high" : value >= 50 ? "medium" : "low";
  return <span className={`score sev-${level}`} title={`Confidence ${value} of 100`}><b style={{ width: `${value}%` }} />{value}</span>;
}
const HEALTH_TEXT = { green: "Healthy", yellow: "Attention", red: "Failing", grey: "Disabled" };
const HEALTH_GLYPH = { green: "●", yellow: "▲", red: "■", grey: "○" };
export function Health({ state, label = true }) {
  return <span className={`health h-${state}`} title={HEALTH_TEXT[state]}><i aria-hidden="true">{HEALTH_GLYPH[state]}</i>{label && HEALTH_TEXT[state]}</span>;
}
export function Tag({ children, onClick }) {
  return onClick ? <button className="tag" onClick={onClick}>{children}</button> : <span className="tag">{children}</span>;
}
export function Mono({ children, ...rest }) { return <span className="mono" {...rest}>{children}</span>; }

export function Section({ title, aside, children, className = "" }) {
  return (
    <section className={`section ${className}`}>
      {(title || aside) && <header className="section-head"><h2>{title}</h2><div className="aside">{aside}</div></header>}
      {children}
    </section>
  );
}

export function Empty({ title, children }) {
  return <div className="empty"><strong>{title}</strong><p>{children}</p></div>;
}

export function Button({ kind = "", busy, children, ...rest }) {
  return <button className={`btn ${kind}`} disabled={busy || rest.disabled} {...rest}>{busy ? "Working…" : children}</button>;
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(([id, label, count]) => (
        <button key={id} role="tab" aria-selected={value === id} className={value === id ? "on" : ""} onClick={() => onChange(id)}>
          {label}{count !== undefined && <span className="count">{num(count)}</span>}
        </button>
      ))}
    </div>
  );
}

export function Drawer({ open, onClose, title, children, wide }) {
  const ref = useRef();
  useEffect(() => { if (open) ref.current?.focus(); }, [open]);
  if (!open) return null;
  return (
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside className={`drawer ${wide ? "wide" : ""}`} role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} ref={ref}
             onKeyDown={(e) => e.key === "Escape" && onClose()}>
        <header><h2>{title}</h2><button className="btn ghost" onClick={onClose} aria-label="Close">Close</button></header>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  );
}

export function Modal({ open, onClose, title, children, actions }) {
  const ref = useRef();
  useEffect(() => { if (open) ref.current?.focus(); }, [open]);
  if (!open) return null;
  return (
    <div className="scrim center" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} ref={ref} onKeyDown={(e) => e.key === "Escape" && onClose()}>
        <h2>{title}</h2>
        <div>{children}</div>
        <footer>{actions}</footer>
      </div>
    </div>
  );
}

export function Field({ label, hint, children }) {
  return <label className="field"><span>{label}</span>{children}{hint && <small>{hint}</small>}</label>;
}

export function MultiSelect({ label, options, value, onChange }) {
  const [open, setOpen] = useState(false);
  const box = useRef();
  useEffect(() => {
    const close = (e) => box.current && !box.current.contains(e.target) && setOpen(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);
  const toggle = (v) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v]);
  return (
    <div className="multi" ref={box}>
      <button className={`btn ${value.length ? "on" : ""}`} aria-expanded={open} onClick={() => setOpen(!open)}>
        {label}{value.length ? `: ${value.length}` : ""}
      </button>
      {open && (
        <div className="menu" onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
          {options.map((o) => (
            <label key={o.value}><input type="checkbox" checked={value.includes(o.value)} onChange={() => toggle(o.value)} />
              <span>{o.label}</span>{o.count !== undefined && <em>{num(o.count)}</em>}</label>
          ))}
          {value.length > 0 && <button className="btn ghost small" onClick={() => onChange([])}>Clear</button>}
        </div>
      )}
    </div>
  );
}

export function Pager({ total, limit, offset, onChange }) {
  const page = Math.floor(offset / limit) + 1, pages = Math.max(1, Math.ceil(total / limit));
  return (
    <div className="pager">
      <span>{total ? `${num(offset + 1)}–${num(Math.min(offset + limit, total))} of ${num(total)}` : "0 results"}</span>
      <button className="btn small" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Previous</button>
      <span>Page {page} of {num(pages)}</span>
      <button className="btn small" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</button>
    </div>
  );
}

export function useAsync(fn, deps) {
  const [state, set] = useState({ loading: true });
  const reload = useRef();
  useEffect(() => {
    let live = true;
    const run = () => fn().then((data) => live && set({ data }), (error) => live && set({ error }));
    set((s) => ({ ...s, loading: true }));
    run();
    reload.current = run;
    return () => { live = false; };
  }, deps); // eslint-disable-line react-hooks/exhaustive-deps
  return { ...state, reload: () => reload.current?.() };
}

export function ErrorNote({ error }) {
  return error ? <div className="notice bad" role="alert">{error.message || String(error)}</div> : null;
}

export function copyText(text, toast) {
  const done = () => toast("Copied to clipboard");
  const fail = () => toast("Copy failed. Select the text and copy it manually.", "bad");
  const fallback = () => {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      if (ok) done(); else fail();
    } catch {
      fail();
    }
  };
  if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(done, fallback);
  else fallback();
}
