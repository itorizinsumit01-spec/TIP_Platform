import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, saveStore, useStore } from "./api";
import { Button, Field, Modal, ToastCtx } from "./ui";
import Overview from "./Overview";
import Iocs from "./Iocs";
import Vulns from "./Vulns";
import Advisories from "./Advisories";
import Sources from "./Sources";
import Hunt from "./Hunt";
import Exports from "./Exports";
import { RangeBar, RangeProvider } from "./range";
import Admin from "./Admin";
import "./styles.css";

const PAGES = [
  ["overview", "Overview", Overview, "o"], ["iocs", "Indicators", Iocs, "i"], ["vulns", "Vulnerabilities", Vulns, "v"],
  ["advisories", "Advisories", Advisories, "a"], ["sources", "By source", Sources, "s"], ["hunt", "Threat hunt", Hunt, "t"], ["exports", "Exports and reports", Exports, "e"], ["admin", "Administration", Admin, "x"],
];
const route = () => (location.hash.replace(/^#\/?/, "").split("?")[0] || "overview");

function Login({ onDone }) {
  const [u, setU] = useState(""); const [p, setP] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { await api("/api/auth/login", { method: "POST", body: { username: u, password: p } }); onDone(); }
    catch (x) { setErr(x.message); }
    setBusy(false);
  };
  return (
    <main className="login">
      <form onSubmit={submit}>
        <h1>Threat intelligence platform</h1>
        <p className="muted">Sign in to the SOC dashboard.</p>
        <Field label="Username"><input autoFocus autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} /></Field>
        <Field label="Password"><input type="password" autoComplete="current-password" value={p} onChange={(e) => setP(e.target.value)} /></Field>
        {err && <div className="notice bad" role="alert">{err}</div>}
        <Button kind="primary" busy={busy} type="submit" disabled={!u || !p}>Sign in</Button>
      </form>
    </main>
  );
}

function PasswordModal({ open, onClose }) {
  const [cur, setCur] = useState(""); const [nw, setNw] = useState(""); const [err, setErr] = useState(""); const toast = React.useContext(ToastCtx);
  const save = async () => { try { await api("/api/auth/password", { method: "POST", body: { current: cur, new: nw } }); toast("Password changed"); setCur(""); setNw(""); onClose(); } catch (e) { setErr(e.message); } };
  return (
    <Modal open={open} onClose={onClose} title="Change password" actions={<><Button kind="ghost" onClick={onClose}>Cancel</Button><Button kind="primary" disabled={!cur || nw.length < 12} onClick={save}>Change password</Button></>}>
      <Field label="Current password"><input type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} /></Field>
      <Field label="New password" hint="12 characters or more"><input type="password" autoComplete="new-password" value={nw} onChange={(e) => setNw(e.target.value)} /></Field>
      {err && <div className="notice bad" role="alert">{err}</div>}
    </Modal>
  );
}

const KEYS = [["/", "Focus search"], ["g then o / i / v / a / s / t / e / x", "Go to a page"], ["j and k", "Move down and up in a table"], ["Enter", "Open the highlighted row"],
  ["x", "Select the highlighted row"], ["b", "Add selected indicators to the blocklist"], ["t", "Switch light and dark theme"], ["?", "Show this list"], ["Esc", "Close a panel"]];

function App() {
  const [me, setMe] = useState(undefined);
  const [page, setPage] = useState(route());
  const [toasts, setToasts] = useState([]);
  const [theme, setTheme] = useState(() => useStore("tip.theme", "dark"));
  const [help, setHelp] = useState(false);
  const [pw, setPw] = useState(false);
  const toast = useCallback((text, kind = "ok") => {
    const id = Math.random();
    setToasts((t) => [...t, { id, text, kind }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), kind === "bad" ? 8000 : 4000);
  }, []);
  const load = useCallback(() => api("/api/auth/me").then(setMe, () => setMe(null)), []);
  useEffect(() => { load(); const u = () => setMe(null); window.addEventListener("tip:unauth", u); return () => window.removeEventListener("tip:unauth", u); }, [load]);
  useEffect(() => { const h = () => setPage(route()); window.addEventListener("hashchange", h); return () => window.removeEventListener("hashchange", h); }, []);
  useEffect(() => { document.documentElement.dataset.theme = theme; saveStore("tip.theme", theme); }, [theme]);
  useEffect(() => {
    let g = 0;
    const onKey = (e) => {
      if (e.target.closest("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) { if (e.key === "Escape") e.target.blur?.(); return; }
      if (e.key === "/") { e.preventDefault(); if (route() !== "iocs") location.hash = "#/iocs"; setTimeout(() => window.dispatchEvent(new Event("tip:search")), 60); }
      else if (e.key === "?") setHelp((h) => !h);
      else if (e.key === "t") setTheme((t) => (t === "dark" ? "light" : "dark"));
      else if (e.key === "g") { g = Date.now(); window.__tipG = g; }
      else if (Date.now() - g < 1500) { const p = PAGES.find((x) => x[3] === e.key); if (p) location.hash = `#/${p[0]}`; g = 0; window.__tipG = 0; }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  if (me === undefined) return <p className="muted" style={{ padding: 24 }}>Loading…</p>;
  if (me === null) return <ToastCtx.Provider value={toast}><div className="login-wrap"><Login onDone={load} /><footer className="corner-footer">developed and crafted by <span>SUMIT KUMAR RAM</span></footer></div></ToastCtx.Provider>;
  const [, , Page] = PAGES.find((p) => p[0] === page) || PAGES[0];
  return (
    <ToastCtx.Provider value={toast}>
      <a className="skip" href="#main">Skip to content</a>
      <div className="shell">
        <nav className="rail" aria-label="Main">
          <div className="brand"><span aria-hidden="true" className="mark" />Threat intel</div>
          {PAGES.map(([id, label, , key]) => (
            <a key={id} href={`#/${id}`} aria-current={page === id ? "page" : undefined} title={`Go to ${label} (g then ${key})`}>{label}</a>
          ))}
          <div className="rail-foot">
            <button className="linklike" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}</button>
            <button className="linklike" onClick={() => setHelp(true)}>Keyboard shortcuts</button>
          </div>
        </nav>
        <div className="main">
          <header className="topbar">
            <RangeBar />
            <span className="muted">Times are UTC</span>
            <span className="user">{me.username} <em>{me.role}</em></span>
            {me.kind === "session" && <Button kind="ghost" onClick={() => setPw(true)}>Change password</Button>}
            {me.kind === "session" && <Button kind="ghost" onClick={async () => { await api("/api/auth/logout", { method: "POST" }); setMe(null); }}>Sign out</Button>}
          </header>
          <main id="main" tabIndex={-1}><Page me={me} key={page} /></main>
          <footer className="corner-footer">developed and crafted by <span>SUMIT KUMAR RAM</span></footer>
        </div>
      </div>
      <Modal open={help} onClose={() => setHelp(false)} title="Keyboard shortcuts" actions={<Button onClick={() => setHelp(false)}>Close</Button>}>
        <dl className="keys">{KEYS.map(([k, d]) => <React.Fragment key={k}><dt><kbd>{k}</kbd></dt><dd>{d}</dd></React.Fragment>)}</dl>
      </Modal>
      <PasswordModal open={pw} onClose={() => setPw(false)} />
      <div className="toasts" aria-live="polite">{toasts.map((t) => <div key={t.id} className={`toast ${t.kind}`}>{t.text}</div>)}</div>
    </ToastCtx.Provider>
  );
}

createRoot(document.getElementById("root")).render(<RangeProvider><App /></RangeProvider>);
