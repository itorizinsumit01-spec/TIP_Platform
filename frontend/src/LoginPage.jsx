import React, { useCallback, useEffect, useRef, useState } from "react";
import { api, saveStore, useStore } from "./api";

const SPEECH_LINES = [
  "Hello, Analyst!",
  "A very warm welcome to your Threat Intelligence Platform.",
  "I'm delighted to welcome you to your centralized Threat Intelligence Operations Center.",
  "This platform is designed to help you stay ahead of emerging cyber threats.",
  "Here, you can analyze Indicators of Compromise, investigate suspicious IP addresses and domains, examine malicious file hashes, enrich threat intelligence, and access actionable security insights.",
  "You can also explore threat intelligence feeds, investigate emerging threats, and leverage automated intelligence workflows.",
  "Everything you need for smarter threat investigation and intelligence analysis is right here.",
  "Please sign in to begin your intelligence operations.",
  "Stay Alert. Stay Informed. Stay Ahead!",
];

function pickFemaleVoice(voices) {
  if (!voices || !voices.length) return null;
  const en = voices.filter((v) => /^en([-_]|$)/i.test(v.lang));
  const pool = en.length ? en : voices;
  const preferred = [
    /aria|jenny|sonia|libby|sara|michelle|emma|ava|zoe/i,
    /google us english|google uk english female/i,
    /samantha|karen|victoria|moira|tessa|fiona/i,
    /zira|hazel|susan|eva|female|natural/i,
  ];
  for (const rx of preferred) {
    const match = pool.find((v) => rx.test(v.name));
    if (match) return match;
  }
  return pool[0];
}

function OfficerAvatar({ speaking, mouthPulse }) {
  const canvasRef = useRef(null);
  const stateRef = useRef({ speaking, mouthPulse });
  stateRef.current = { speaking, mouthPulse };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let raf = 0;
    let t = 0;
    let nextBlink = 2.4;
    let blinkProgress = 0;
    let mouthOpen = 0;
    let mouthTarget = 0;

    const W = 440;
    const H = 500;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = W * dpr;
    canvas.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const draw = () => {
      t += 0.016;
      const { speaking: isSpeaking, mouthPulse: pulse } = stateRef.current;

      // Natural blinking
      if (!reduced) {
        if (t >= nextBlink) {
          blinkProgress += 0.16;
          if (blinkProgress >= Math.PI) {
            blinkProgress = 0;
            nextBlink = t + 2.8 + Math.random() * 2.8;
          }
        }
      }
      const blink = Math.sin(blinkProgress);

      // Mouth envelope synced with speech
      if (isSpeaking && !reduced) {
        const syllable = 0.25 + 0.45 * Math.abs(Math.sin(t * 11.5)) + 0.25 * Math.abs(Math.sin(t * 17.3));
        mouthTarget = Math.min(1, syllable * (0.75 + pulse * 0.4));
      } else {
        mouthTarget = 0;
      }
      mouthOpen += (mouthTarget - mouthOpen) * 0.28;

      ctx.clearRect(0, 0, W, H);

      // Soft ambient studio halo behind officer
      const halo = ctx.createRadialGradient(W * 0.5, H * 0.44, 30, W * 0.5, H * 0.46, 220);
      halo.addColorStop(0, isSpeaking ? "rgba(34, 211, 238, 0.22)" : "rgba(59, 130, 246, 0.16)");
      halo.addColorStop(0.55, "rgba(59, 130, 246, 0.06)");
      halo.addColorStop(1, "rgba(11, 18, 32, 0)");
      ctx.fillStyle = halo;
      ctx.fillRect(0, 0, W, H);

      const breathe = reduced ? 0 : Math.sin(t * 1.4) * 2.2;
      const headTilt = reduced ? 0 : Math.sin(t * 0.8) * (isSpeaking ? 0.022 : 0.012);
      const headBob = reduced ? 0 : Math.sin(t * 1.4 - 0.5) * 2 + (isSpeaking ? Math.sin(t * 3.1) * 1.4 : 0);

      // Torso & Tailored Navy Blazer
      ctx.save();
      ctx.translate(W * 0.5, H + 12 + breathe);

      // Back hair silhouette
      ctx.fillStyle = "#1c1413";
      ctx.beginPath();
      ctx.ellipse(0, -290, 96, 128, 0, 0, Math.PI * 2);
      ctx.fill();

      // Shoulders & Blazer
      const blazerGrad = ctx.createLinearGradient(-150, -195, 150, 0);
      blazerGrad.addColorStop(0, "#142038");
      blazerGrad.addColorStop(0.5, "#1e2e4f");
      blazerGrad.addColorStop(1, "#0f172a");
      ctx.fillStyle = blazerGrad;
      ctx.beginPath();
      ctx.moveTo(-165, 0);
      ctx.quadraticCurveTo(-158, -145, -92, -172);
      ctx.lineTo(-42, -192);
      ctx.lineTo(42, -192);
      ctx.lineTo(92, -172);
      ctx.quadraticCurveTo(158, -145, 165, 0);
      ctx.closePath();
      ctx.fill();

      // Subtle rim-light on blazer shoulders
      ctx.strokeStyle = "rgba(147, 197, 253, 0.25)";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(-154, -40);
      ctx.quadraticCurveTo(-148, -142, -90, -170);
      ctx.moveTo(154, -40);
      ctx.quadraticCurveTo(148, -142, 90, -170);
      ctx.stroke();

      // Crisp white collared blouse
      const shirtGrad = ctx.createLinearGradient(0, -195, 0, -55);
      shirtGrad.addColorStop(0, "#f8fafc");
      shirtGrad.addColorStop(1, "#cbd5e1");
      ctx.fillStyle = shirtGrad;
      ctx.beginPath();
      ctx.moveTo(-40, -192);
      ctx.lineTo(0, -78);
      ctx.lineTo(40, -192);
      ctx.closePath();
      ctx.fill();

      // Blazer lapels
      ctx.fillStyle = "#162440";
      ctx.beginPath();
      ctx.moveTo(-42, -192);
      ctx.lineTo(-10, -72);
      ctx.lineTo(-56, -120);
      ctx.lineTo(-68, -176);
      ctx.closePath();
      ctx.fill();

      ctx.beginPath();
      ctx.moveTo(42, -192);
      ctx.lineTo(10, -72);
      ctx.lineTo(56, -120);
      ctx.lineTo(68, -176);
      ctx.closePath();
      ctx.fill();

      // Subtle TIP intelligence lapel pin
      ctx.fillStyle = "#22d3ee";
      ctx.beginPath();
      ctx.arc(44, -128, 4.2, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = "#93c5fd";
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.arc(44, -128, 7, 0, Math.PI * 2);
      ctx.stroke();

      // Neck with soft chin shadow
      const neckGrad = ctx.createLinearGradient(0, -238, 0, -170);
      neckGrad.addColorStop(0, "#c68b72");
      neckGrad.addColorStop(0.55, "#e2aa91");
      neckGrad.addColorStop(1, "#d99d84");
      ctx.fillStyle = neckGrad;
      ctx.beginPath();
      ctx.roundRect(-25, -236, 50, 66, 16);
      ctx.fill();
      ctx.restore();

      // Head group (tilts & bobs naturally)
      ctx.save();
      ctx.translate(W * 0.5, 206 + headBob);
      ctx.rotate(headTilt);

      // Ears
      ctx.fillStyle = "#d4987e";
      ctx.beginPath();
      ctx.ellipse(-67, 8, 9, 18, -0.1, 0, Math.PI * 2);
      ctx.ellipse(67, 8, 9, 18, 0.1, 0, Math.PI * 2);
      ctx.fill();

      // Face contour with studio key-light shading
      const faceGrad = ctx.createRadialGradient(-18, -16, 12, 0, 6, 95);
      faceGrad.addColorStop(0, "#f5cab5");
      faceGrad.addColorStop(0.65, "#e4a88e");
      faceGrad.addColorStop(1, "#c7886e");
      ctx.fillStyle = faceGrad;
      ctx.beginPath();
      ctx.moveTo(0, -92);
      ctx.bezierCurveTo(54, -92, 68, -42, 65, 8);
      ctx.bezierCurveTo(62, 54, 30, 86, 0, 88);
      ctx.bezierCurveTo(-30, 86, -62, 54, -65, 8);
      ctx.bezierCurveTo(-68, -42, -54, -92, 0, -92);
      ctx.closePath();
      ctx.fill();

      // Subtle cheekbone blush
      const blushL = ctx.createRadialGradient(-36, 22, 2, -36, 22, 24);
      blushL.addColorStop(0, "rgba(225, 112, 112, 0.18)");
      blushL.addColorStop(1, "rgba(225, 112, 112, 0)");
      ctx.fillStyle = blushL;
      ctx.beginPath();
      ctx.arc(-36, 22, 24, 0, Math.PI * 2);
      ctx.fill();

      const blushR = ctx.createRadialGradient(36, 22, 2, 36, 22, 24);
      blushR.addColorStop(0, "rgba(225, 112, 112, 0.18)");
      blushR.addColorStop(1, "rgba(225, 112, 112, 0)");
      ctx.fillStyle = blushR;
      ctx.beginPath();
      ctx.arc(36, 22, 24, 0, Math.PI * 2);
      ctx.fill();

      // Eyes (natural blinking + corneal catchlight)
      const eyeOpen = Math.max(0.06, 1 - blink);
      for (const side of [-1, 1]) {
        const ex = side * 26;
        const ey = -4;

        ctx.save();
        ctx.translate(ex, ey);
        ctx.scale(1, eyeOpen);

        // Sclera
        ctx.fillStyle = "#f8fafc";
        ctx.beginPath();
        ctx.ellipse(0, 0, 12.5, 7.2, 0, 0, Math.PI * 2);
        ctx.fill();

        // Iris
        const irisG = ctx.createRadialGradient(0, -1, 1, 0, 0, 6.2);
        irisG.addColorStop(0, "#3b2f2f");
        irisG.addColorStop(0.6, "#4a3728");
        irisG.addColorStop(1, "#1e1612");
        ctx.fillStyle = irisG;
        ctx.beginPath();
        ctx.arc(0, 0, 6, 0, Math.PI * 2);
        ctx.fill();

        // Pupil
        ctx.fillStyle = "#090b10";
        ctx.beginPath();
        ctx.arc(0, 0, 2.8, 0, Math.PI * 2);
        ctx.fill();

        // Specular catchlight
        ctx.fillStyle = "rgba(255, 255, 255, 0.9)";
        ctx.beginPath();
        ctx.arc(-2, -2, 1.4, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        // Upper lash line
        ctx.strokeStyle = "#1f1614";
        ctx.lineWidth = 2.1;
        ctx.beginPath();
        ctx.moveTo(ex - 13, ey - 1 * eyeOpen);
        ctx.quadraticCurveTo(ex, ey - 9 * eyeOpen, ex + 13, ey - 1 * eyeOpen);
        ctx.stroke();

        // Expressive eyebrow (lifts subtly when speaking)
        const browLift = isSpeaking ? Math.sin(t * 2.4) * 1.4 + 1.5 : 0;
        ctx.strokeStyle = "#2b1d19";
        ctx.lineWidth = 2.8;
        ctx.lineCap = "round";
        ctx.beginPath();
        ctx.moveTo(ex - 14 * side, ey - 16 - browLift);
        ctx.quadraticCurveTo(ex, ey - 22 - browLift, ex + 13 * side, ey - 17 - browLift * 0.5);
        ctx.stroke();
      }

      // Nose bridge & soft tip shadow
      ctx.strokeStyle = "rgba(176, 118, 94, 0.5)";
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(-2, -2);
      ctx.quadraticCurveTo(-4, 18, 0, 24);
      ctx.quadraticCurveTo(4, 24, 6, 21);
      ctx.stroke();

      // Animated Mouth & Lips
      const my = 46;
      const openH = mouthOpen * 9.5;
      const lipW = 19 - mouthOpen * 2.2;

      if (openH > 0.8) {
        // Inner mouth cavity + subtle teeth
        ctx.fillStyle = "#541a22";
        ctx.beginPath();
        ctx.ellipse(0, my + openH * 0.22, lipW * 0.78, openH * 0.72, 0, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = "#f8fafc";
        ctx.beginPath();
        ctx.roundRect(-lipW * 0.56, my - openH * 0.35, lipW * 1.12, Math.min(4.2, openH * 0.5), 2);
        ctx.fill();
      }

      // Upper & lower lips
      ctx.fillStyle = "#b85d68";
      ctx.beginPath();
      ctx.moveTo(-lipW, my);
      ctx.quadraticCurveTo(-lipW * 0.35, my - 4.5 - openH * 0.15, 0, my - 2.5 - openH * 0.15);
      ctx.quadraticCurveTo(lipW * 0.35, my - 4.5 - openH * 0.15, lipW, my);
      ctx.quadraticCurveTo(0, my + 1.5 - openH * 0.15, -lipW, my);
      ctx.fill();

      ctx.fillStyle = "#c96d78";
      ctx.beginPath();
      ctx.moveTo(-lipW, my);
      ctx.quadraticCurveTo(0, my + 7.5 + openH * 0.85, lipW, my);
      ctx.quadraticCurveTo(0, my + 2 + openH * 0.65, -lipW, my);
      ctx.fill();

      // Layered chestnut hair framing face
      const hairGrad = ctx.createLinearGradient(-75, -108, 75, 40);
      hairGrad.addColorStop(0, "#3a2520");
      hairGrad.addColorStop(0.5, "#241715");
      hairGrad.addColorStop(1, "#160e0d");
      ctx.fillStyle = hairGrad;

      // Top & swept bangs
      ctx.beginPath();
      ctx.moveTo(-72, -16);
      ctx.bezierCurveTo(-78, -76, -34, -108, 6, -105);
      ctx.bezierCurveTo(54, -102, 78, -68, 74, -10);
      ctx.bezierCurveTo(64, -54, 34, -76, 12, -74);
      ctx.bezierCurveTo(-18, -68, -56, -48, -72, -16);
      ctx.closePath();
      ctx.fill();

      // Side hair strands
      ctx.beginPath();
      ctx.moveTo(-72, -24);
      ctx.quadraticCurveTo(-86, 36, -70, 96);
      ctx.quadraticCurveTo(-56, 56, -62, 4);
      ctx.closePath();
      ctx.fill();

      ctx.beginPath();
      ctx.moveTo(74, -20);
      ctx.quadraticCurveTo(88, 36, 72, 96);
      ctx.quadraticCurveTo(58, 56, 62, 4);
      ctx.closePath();
      ctx.fill();

      ctx.restore();
      if (!reduced) raf = requestAnimationFrame(draw);
    };

    draw();
    return () => cancelAnimationFrame(raf);
  }, []);

  return <canvas ref={canvasRef} className="tip-officer-canvas" aria-hidden="true" />;
}

export default function LoginPage({ onDone }) {
  const [u, setU] = useState(() => useStore("tip.remember_user", ""));
  const [p, setP] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [remember, setRemember] = useState(() => Boolean(useStore("tip.remember_user", "")));
  const [forgotOpen, setForgotOpen] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const [supported] = useState(() => typeof window !== "undefined" && "speechSynthesis" in window && typeof SpeechSynthesisUtterance !== "undefined");
  const [speaking, setSpeaking] = useState(false);
  const [muted, setMuted] = useState(false);
  const [autoplayBlocked, setAutoplayBlocked] = useState(false);
  const [lineIdx, setLineIdx] = useState(0);
  const [mouthPulse, setMouthPulse] = useState(0);

  const runIdRef = useRef(0);
  const mutedRef = useRef(muted);
  mutedRef.current = muted;
  const autoplayBlockedRef = useRef(autoplayBlocked);
  autoplayBlockedRef.current = autoplayBlocked;
  const timerRef = useRef(null);

  const stopSpeech = useCallback(() => {
    runIdRef.current += 1;
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (supported) {
      try {
        const synth = window.speechSynthesis;
        if (synth.speaking || synth.pending) synth.cancel();
      } catch { /* ignore */ }
    }
    setSpeaking(false);
  }, [supported]);

  const speakSequence = useCallback((isAuto = false) => {
    if (!supported) return;
    stopSpeech();
    const myRun = ++runIdRef.current;
    const synth = window.speechSynthesis;
    const voice = pickFemaleVoice(synth.getVoices());

    const speakNext = (idx) => {
      if (runIdRef.current !== myRun) return;
      if (idx >= SPEECH_LINES.length) {
        setSpeaking(false);
        return;
      }
      setLineIdx(idx);
      const utt = new SpeechSynthesisUtterance(SPEECH_LINES[idx]);
      if (voice) utt.voice = voice;
      utt.lang = voice?.lang || "en-US";
      utt.rate = 0.96;
      utt.pitch = 1.03;
      utt.volume = mutedRef.current ? 0 : 1;

      let started = false;
      let autoCheck = null;
      if (isAuto && idx === 0) {
        autoCheck = setTimeout(() => {
          if (!started && runIdRef.current === myRun && !synth.speaking && !synth.pending) {
            setAutoplayBlocked(true);
            setSpeaking(false);
            runIdRef.current += 1;
          }
        }, 1800);
      }

      utt.onstart = () => {
        started = true;
        if (autoCheck) clearTimeout(autoCheck);
        if (runIdRef.current === myRun) {
          setAutoplayBlocked(false);
          setSpeaking(true);
        }
      };
      utt.onboundary = () => {
        if (runIdRef.current === myRun) setMouthPulse((v) => (v > 0.5 ? 0.25 : 0.9));
      };
      utt.onend = () => {
        if (autoCheck) clearTimeout(autoCheck);
        if (runIdRef.current !== myRun) return;
        setSpeaking(false);
        timerRef.current = setTimeout(() => speakNext(idx + 1), 320);
      };
      utt.onerror = (ev) => {
        if (autoCheck) clearTimeout(autoCheck);
        if (runIdRef.current !== myRun) return;
        if (isAuto && idx === 0 && (ev.error === "not-allowed" || ev.error === "interrupted")) {
          setAutoplayBlocked(true);
        }
        setSpeaking(false);
      };

      try {
        synth.speak(utt);
      } catch {
        if (isAuto) setAutoplayBlocked(true);
        setSpeaking(false);
      }
    };

    speakNext(0);
  }, [supported, stopSpeech]);

  useEffect(() => {
    if (!supported) return undefined;
    const synth = window.speechSynthesis;
    let triggered = false;
    const tryAuto = () => {
      if (triggered) return;
      triggered = true;
      speakSequence(true);
    };
    let initTimer = null;
    if (synth.getVoices().length) {
      tryAuto();
    } else {
      synth.addEventListener?.("voiceschanged", tryAuto, { once: true });
      initTimer = setTimeout(tryAuto, 250);
    }
    const onFirstGesture = () => {
      if (autoplayBlockedRef.current) {
        autoplayBlockedRef.current = false;
        speakSequence(false);
      }
    };
    window.addEventListener("pointerdown", onFirstGesture, { once: true, passive: true });
    window.addEventListener("keydown", onFirstGesture, { once: true, passive: true });
    return () => {
      if (initTimer) clearTimeout(initTimer);
      synth.removeEventListener?.("voiceschanged", tryAuto);
      window.removeEventListener("pointerdown", onFirstGesture);
      window.removeEventListener("keydown", onFirstGesture);
      stopSpeech();
    };
  }, [supported, speakSequence, stopSpeech]);

  const toggleMute = () => {
    const next = !muted;
    setMuted(next);
    if (speaking && supported) {
      // Restart current line with updated volume cleanly
      const cur = lineIdx;
      stopSpeech();
      mutedRef.current = next;
      const myRun = ++runIdRef.current;
      const synth = window.speechSynthesis;
      const voice = pickFemaleVoice(synth.getVoices());
      const resumeFrom = (idx) => {
        if (runIdRef.current !== myRun || idx >= SPEECH_LINES.length) {
          setSpeaking(false);
          return;
        }
        setLineIdx(idx);
        const utt = new SpeechSynthesisUtterance(SPEECH_LINES[idx]);
        if (voice) utt.voice = voice;
        utt.lang = voice?.lang || "en-US";
        utt.rate = 0.96;
        utt.pitch = 1.03;
        utt.volume = next ? 0 : 1;
        utt.onstart = () => { if (runIdRef.current === myRun) setSpeaking(true); };
        utt.onboundary = () => { if (runIdRef.current === myRun) setMouthPulse((v) => (v > 0.5 ? 0.25 : 0.9)); };
        utt.onend = () => {
          if (runIdRef.current !== myRun) return;
          setSpeaking(false);
          timerRef.current = setTimeout(() => resumeFrom(idx + 1), 320);
        };
        synth.speak(utt);
      };
      resumeFrom(cur);
    }
  };

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      await api("/api/auth/login", { method: "POST", body: { username: u, password: p } });
      saveStore("tip.remember_user", remember ? u : "");
      stopSpeech();
      onDone();
    } catch (x) {
      setErr(x.message);
    }
    setBusy(false);
  };

  return (
    <main className="tip-login-page">
      <div className="tip-login-shell">
        {/* Left: Virtual Intelligence Officer & Welcome Introduction */}
        <section className="tip-welcome-panel" aria-label="Platform Introduction">
          <div className="tip-officer-frame">
            <OfficerAvatar speaking={speaking} mouthPulse={mouthPulse} />
            <div className="tip-officer-badge">
              <span className={`tip-voice-dot ${speaking ? "active" : ""}`} aria-hidden="true" />
              <span>{speaking ? "Speaking…" : "Intelligence Officer · Standby"}</span>
            </div>
          </div>

          <div className="tip-intro-card">
            <div className="tip-intro-kicker">WELCOME, ANALYST</div>
            <h2 className="tip-intro-tagline">Your Intelligence. Your Advantage.</h2>

            <div className="tip-subtitle-box" aria-live="polite">
              <p key={lineIdx} className="tip-subtitle-active">{SPEECH_LINES[lineIdx]}</p>
              <div className="tip-subtitle-progress" aria-hidden="true">
                {SPEECH_LINES.map((_, i) => (
                  <span key={i} className={i === lineIdx ? "on" : i < lineIdx ? "done" : ""} />
                ))}
              </div>
            </div>

            {supported ? (
              <div className="tip-voice-controls">
                <button type="button" className="tip-voice-btn" onClick={toggleMute} aria-pressed={muted}>
                  {muted ? "Unmute" : "Mute"}
                </button>
              </div>
            ) : (
              <p className="tip-voice-unsupported">Voice synthesis is unavailable in this browser; subtitles remain active.</p>
            )}
          </div>
        </section>

        {/* Right: Minimalist Analyst Authentication Card */}
        <section className="tip-auth-panel" aria-label="Analyst Authentication">
          <form className="tip-auth-card" onSubmit={submit}>
            <div className="tip-auth-brand">
              <span className="mark" aria-hidden="true" />
              <span>Threat Intelligence Platform</span>
            </div>

            <h1>Analyst Authentication</h1>
            <p className="tip-auth-sub">Secure access to your intelligence workspace.</p>

            <label className="tip-auth-field">
              <span>Email or Username</span>
              <input
                autoFocus
                autoComplete="username"
                placeholder="Enter your username"
                value={u}
                onChange={(e) => setU(e.target.value)}
              />
            </label>

            <label className="tip-auth-field">
              <span>Password</span>
              <div className="tip-pw-wrap">
                <input
                  type={showPw ? "text" : "password"}
                  autoComplete="current-password"
                  placeholder="Enter your password"
                  value={p}
                  onChange={(e) => setP(e.target.value)}
                />
                <button
                  type="button"
                  className="tip-pw-eye"
                  onClick={() => setShowPw((s) => !s)}
                  aria-label={showPw ? "Hide password" : "Show password"}
                  title={showPw ? "Hide password" : "Show password"}
                >
                  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12z" />
                    <circle cx="12" cy="12" r="3" />
                    {showPw && <line x1="3" y1="3" x2="21" y2="21" />}
                  </svg>
                </button>
              </div>
            </label>

            <div className="tip-auth-row">
              <label className="tip-remember">
                <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
                <span>Remember Me</span>
              </label>
              <button type="button" className="tip-forgot" onClick={() => setForgotOpen((f) => !f)}>
                Forgot Password?
              </button>
            </div>

            {forgotOpen && (
              <div className="tip-forgot-note">
                Contact your SOC Administrator to reset your credentials, or run <code>python -m tip create-admin &lt;username&gt;</code> on the server.
              </div>
            )}

            {err && <div className="tip-auth-err" role="alert">{err}</div>}

            <button className="tip-auth-submit" type="submit" disabled={busy || !u || !p}>
              {busy ? "Signing In…" : "Sign In"}
            </button>
          </form>
        </section>
      </div>
    </main>
  );
}
