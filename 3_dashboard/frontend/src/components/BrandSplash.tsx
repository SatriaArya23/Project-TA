import React, { useEffect, useRef, useState } from "react";
import { BrandMark } from "./BrandMark";

const STAGES = [
  "INITIALIZING FLOWGUARD...",
  "LOADING DUAL-IF ENGINE...",
  "SYNCING TELEMETRY...",
  "READY",
];

export const BrandSplash: React.FC<{ onDone: () => void }> = ({ onDone }) => {
  const [lit, setLit] = useState(0);
  const [closing, setClosing] = useState(false);
  const closeTimerRef = useRef<number | null>(null);
  const aliveRef = useRef(true);

  const triggerClose = () => {
    if (!aliveRef.current || closeTimerRef.current !== null) return;
    setClosing(true);
    closeTimerRef.current = window.setTimeout(() => {
      if (aliveRef.current) onDone();
    }, 220);
  };

  useEffect(() => {
    aliveRef.current = true;
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const timers: number[] = [];

    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") triggerClose();
    };
    window.addEventListener("keydown", onKey);

    if (reduced) {
      setLit(12);
      timers.push(window.setTimeout(triggerClose, 300));
    } else {
      for (let i = 1; i <= 12; i++) {
        timers.push(window.setTimeout(() => aliveRef.current && setLit(i), 85 + (i - 1) * 120));
      }
      timers.push(window.setTimeout(triggerClose, 85 + 12 * 120 + 220));
    }

    return () => {
      aliveRef.current = false;
      window.removeEventListener("keydown", onKey);
      timers.forEach((t) => window.clearTimeout(t));
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
        closeTimerRef.current = null;
      }
    };
  }, [onDone]);

  const pct = Math.round((lit / 12) * 100);
  const msgIdx = lit >= 12 ? 3 : Math.min(2, Math.floor((lit / 12) * 3));

  return (
    <div
      className={`fg-splash${closing ? " selesai" : ""}`}
      id="fg-splash"
      role="status"
      aria-live="polite"
      aria-label="Loading FlowGuard Dashboard"
      onClick={triggerClose}
    >
      <div className="fg-splash-box">
        <div className="fg-splash-emblem">
          <BrandMark size="lg" animated />
        </div>
        <div className="fg-splash-title">FLOWGUARD</div>
        <div className="fg-splash-sub">Network Flow Anomaly Detection</div>
        <div className="fg-bar" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct}>
          {Array.from({ length: 12 }).map((_, idx) => (
            <span key={idx} className={`fg-bar-seg${idx < lit ? " nyala" : ""}`} />
          ))}
        </div>
        <div className="fg-splash-meta">
          <span className="fg-splash-msg">{STAGES[msgIdx]}</span>
          <span className="fg-splash-pct">{pct}%</span>
        </div>
      </div>
    </div>
  );
};
