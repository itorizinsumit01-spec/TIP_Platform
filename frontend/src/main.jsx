import React, { useCallback, useEffect, useRef, useState } from "react";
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

function CyberBg({ theme }) {
  const ref = useRef(null);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const ctx = canvas.getContext("2d");
    let raf = 0;
    let t = 0;
    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };
    resize();
    window.addEventListener("resize", resize);
    const pts = Array.from({ length: 34 }, (_, i) => ({
      x: (i * 97) % 1000 / 1000,
      y: (i * 53) % 1000 / 1000,
      vx: ((i % 5) - 2) * 0.00018 || 0.00012,
      vy: (((i + 2) % 5) - 2) * 0.00015 || -0.0001,
      r: 1.2 + (i % 3) * 0.7,
    }));
    const draw = () => {
      t += 0.008;
      const w = canvas.width, h = canvas.height;
      ctx.clearRect(0, 0, w, h);
      const isLight = theme === "light";
      // Flowing cyber-cable ribbons
      for (let k = 0; k < 5; k++) {
        ctx.beginPath();
        const yBase = h * (0.18 + k * 0.16);
        for (let x = 0; x <= w; x += 28) {
          const y = yBase + Math.sin(x * 0.0035 + t + k * 1.1) * 34 + Math.cos(x * 0.0018 - t * 0.7 + k) * 18;
          if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = isLight
          ? `rgba(13, 127, 146, ${0.06 + k * 0.01})`
          : k % 2 === 0 ? `rgba(16, 245, 160, ${0.055 + k * 0.01})` : `rgba(34, 211, 238, ${0.045 + k * 0.01})`;
        ctx.lineWidth = 1.15;
        ctx.stroke();
      }
      // Drifting glowing nodes & links
      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        p.x = (p.x + p.vx + 1) % 1;
        p.y = (p.y + p.vy + 1) % 1;
        const px = p.x * w, py = p.y * h;
        ctx.beginPath();
        ctx.arc(px, py, p.r, 0, Math.PI * 2);
        ctx.fillStyle = isLight ? "rgba(13, 127, 146, 0.22)" : (i % 3 === 0 ? "rgba(16, 245, 160, 0.35)" : "rgba(34, 211, 238, 0.28)");
        ctx.fill();
        for (let j = i + 1; j < pts.length; j++) {
          const q = pts[j];
          const dx = (p.x - q.x) * w, dy = (p.y - q.y) * h;
          const d = Math.hypot(dx, dy);
          if (d < 150) {
            ctx.beginPath();
            ctx.moveTo(px, py);
            ctx.lineTo(q.x * w, q.y * h);
            ctx.strokeStyle = isLight
              ? `rgba(13, 127, 146, ${(1 - d / 150) * 0.08})`
              : `rgba(16, 245, 160, ${(1 - d / 150) * 0.09})`;
            ctx.lineWidth = 0.7;
            ctx.stroke();
          }
        }
      }
      raf = requestAnimationFrame(draw);
    };
    raf = requestAnimationFrame(draw);
    return () => { cancelAnimationFrame(raf); window.removeEventListener("resize", resize); };
  }, [theme]);
  return <canvas ref={ref} className="cyber-bg" aria-hidden="true" />;
}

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

  if (me === undefined) return <><CyberBg theme={theme} /><p className="muted" style={{ padding: 24, position: "relative", zIndex: 1 }}>Loading…</p></>;
  if (me === null) return <ToastCtx.Provider value={toast}><CyberBg theme={theme} /><div className="login-wrap"><Login onDone={load} /><footer className="corner-footer">developed and crafted by <span>SUMIT KUMAR RAM</span></footer></div></ToastCtx.Provider>;
  const [, , Page] = PAGES.find((p) => p[0] === page) || PAGES[0];
  return (
    <ToastCtx.Provider value={toast}>
      <CyberBg theme={theme} />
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
