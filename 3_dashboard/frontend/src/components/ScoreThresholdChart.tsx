import React, { useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { fmtDec, fmtNum } from "../api/client";

export interface ScoreScale {
  cutoff_medium: number;
  cutoff_high: number;
  min_a: number;
  ambang_a: number;
  high_a: number;
  top_a: number;
  min_c: number;
  ambang_c: number;
  high_c: number;
  top_c: number;
}

export interface ScorePoint {
  ip?: string;
  id?: number;
  waktu_lokal: string;
  waktu_pendek: string;
  flows?: number;
  anomali?: number;
  dst_port?: number;
  paket?: number;
  oleh: string;
  oleh_label: string;
  skor_a: number;
  skor_c: number;
  idx_a: number;
  idx_c: number;
  idx: number;
  tier: "normal" | "medium" | "high" | string;
  tier_label: string;
  diblokir?: boolean;
}

type SeriesMode = "dual" | "flow" | "agg";

const W = 960;
const H = 286;
const PAD_L = 56;
const PAD_R = 112;
const PAD_T = 18;
const PAD_B = 34;
const PLOT_W = W - PAD_L - PAD_R;
const PLOT_H = H - PAD_T - PAD_B;
const Y_TICKS = [0, 20, 40, 60, 80, 100];

const yFor = (val: number) => {
  const clamped = Math.max(0, Math.min(100, val));
  return PAD_T + PLOT_H * (1 - clamped / 100);
};

export const ScoreThresholdChart: React.FC<{
  mode: "model" | "ip";
  skala: ScoreScale | null | undefined;
  points: ScorePoint[];
  ariaLabel: string;
  emptyText?: string;
}> = ({ mode, skala, points, ariaLabel, emptyText = "No scored flows recorded yet." }) => {
  const navigate = useNavigate();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);
  const [series, setSeries] = useState<SeriesMode>("dual");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const mapped = useMemo(() => {
    const n = points.length;
    return points.map((p, i) => {
      const val = series === "flow" ? p.idx_a : series === "agg" ? p.idx_c : p.idx;
      const tier =
        series === "dual"
          ? p.tier
          : val >= 80
            ? "high"
            : val >= 60
              ? "medium"
              : "normal";
      const x = n <= 1 ? PAD_L + PLOT_W / 2 : PAD_L + (i / (n - 1)) * PLOT_W;
      const y = yFor(val);
      return { ...p, val, plotTier: tier, x, y };
    });
  }, [points, series]);

  const polyPath = useMemo(() => {
    if (mode !== "ip" || mapped.length < 2) return "";
    return mapped.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
  }, [mode, mapped]);

  const xLabels = useMemo(() => {
    const n = mapped.length;
    if (!n) return [];
    const maxLabels = 6;
    const step = Math.max(1, Math.ceil((n - 1) / (maxLabels - 1)));
    const out: { x: number; text: string }[] = [];
    for (let i = 0; i < n; i += step) {
      out.push({
        x: mapped[i].x,
        text: mode === "model" ? (mapped[i].ip || mapped[i].waktu_pendek) : mapped[i].waktu_pendek,
      });
    }
    if (n > 1 && out[out.length - 1]?.x !== mapped[n - 1].x) {
      const last = mapped[n - 1];
      if (last.x - (out[out.length - 1]?.x || 0) > 85) {
        out.push({ x: last.x, text: mode === "model" ? (last.ip || last.waktu_pendek) : last.waktu_pendek });
      }
    }
    return out;
  }, [mapped, mode]);

  const positionTooltip = (idx: number) => {
    setHoverIdx(idx);
    const pt = mapped[idx];
    if (!pt) return;
    window.requestAnimationFrame(() => {
      const svg = svgRef.current;
      const tip = tipRef.current;
      if (!svg || !tip) return;
      const scale = svg.clientWidth / W;
      const rawLeft = pt.x * scale;
      const minLeft = tip.offsetWidth / 2 + 6;
      const maxLeft = Math.max(minLeft, svg.clientWidth - tip.offsetWidth / 2 - 6);
      tip.style.left = `${Math.max(minLeft, Math.min(maxLeft, rawLeft))}px`;
      tip.style.top = `${Math.max(36, pt.y * scale)}px`;
    });
  };

  const y100 = yFor(100);
  const y80 = yFor(80);
  const y60 = yFor(60);
  const y0 = yFor(0);

  const thresholdDesc =
    series === "flow"
      ? `IF-Flow τ = ${fmtDec(skala?.ambang_a)} (High ≥ ${fmtDec(skala?.high_a)})`
      : series === "agg"
        ? `IF-Agg τ = ${fmtDec(skala?.ambang_c)} (High ≥ ${fmtDec(skala?.high_c)})`
        : `IF-Flow τ = ${fmtDec(skala?.ambang_a)} · IF-Agg τ = ${fmtDec(skala?.ambang_c)}`;

  const activeHover = hoverIdx !== null ? mapped[hoverIdx] : null;

  return (
    <div className="sc-wrap">
      <div className="sc-toolbar">
        <div className="sc-legend" aria-label="Anomaly severity zones">
          <span className="sc-leg-item">
            <span className="sc-dot normal" aria-hidden="true" />
            <span>Normal (0–59.9)</span>
          </span>
          <span className="sc-leg-item">
            <span className="sc-dot medium" aria-hidden="true" />
            <span>Medium Anomaly (60–79.9)</span>
          </span>
          <span className="sc-leg-item">
            <span className="sc-dot high" aria-hidden="true" />
            <span>High Anomaly (80–100)</span>
          </span>
          <span className="sc-tau-note mono">{thresholdDesc}</span>
        </div>

        <div className="wz-seg-group" role="tablist" aria-label="Score view selector">
          <button
            type="button"
            className={series === "dual" ? "aktif" : ""}
            onClick={() => setSeries("dual")}
          >
            Dual-IF
          </button>
          <button
            type="button"
            className={series === "flow" ? "aktif" : ""}
            onClick={() => setSeries("flow")}
          >
            IF-Flow
          </button>
          <button
            type="button"
            className={series === "agg" ? "aktif" : ""}
            onClick={() => setSeries("agg")}
          >
            IF-Agg
          </button>
        </div>
      </div>

      <div className={`sc-stage${activeHover ? " sorot" : ""}`}>
        <svg
          ref={svgRef}
          className="sc-svg"
          viewBox={`0 0 ${W} ${H}`}
          role="img"
          aria-label={ariaLabel}
          onMouseLeave={() => setHoverIdx(null)}
        >
          {/* Decision zone background bands */}
          <rect x={PAD_L} y={y100} width={PLOT_W} height={y80 - y100} className="sc-band-high" />
          <rect x={PAD_L} y={y80} width={PLOT_W} height={y60 - y80} className="sc-band-medium" />
          <rect x={PAD_L} y={y60} width={PLOT_W} height={y0 - y60} className="sc-band-normal" />

          {/* Right-side zone badges */}
          <text x={PAD_L + PLOT_W + 10} y={(y100 + y80) / 2 + 4} className="sc-zone-lbl high">
            HIGH (80–100)
          </text>
          <text x={PAD_L + PLOT_W + 10} y={(y80 + y60) / 2 + 4} className="sc-zone-lbl medium">
            MEDIUM (60–80)
          </text>
          <text x={PAD_L + PLOT_W + 10} y={(y60 + y0) / 2 + 4} className="sc-zone-lbl normal">
            NORMAL (0–60)
          </text>

          {/* Horizontal Y-axis grid lines (0, 20, 40, 60, 80, 100) */}
          {Y_TICKS.map((tick) => {
            const y = yFor(tick);
            const cls =
              tick === 80
                ? "sc-cut-high"
                : tick === 60
                  ? "sc-cut-med"
                  : tick === 0
                    ? "g-dasar"
                    : "g-garis";
            return (
              <g key={tick}>
                <line x1={PAD_L} x2={PAD_L + PLOT_W} y1={y} y2={y} className={cls} />
                <text x={PAD_L - 10} y={y + 4} className="g-teks" textAnchor="end">
                  {tick}
                </text>
              </g>
            );
          })}

          {/* Vertical Y-axis spine */}
          <line x1={PAD_L} x2={PAD_L} y1={PAD_T} y2={y0} className="g-dasar" />

          {/* Y-axis title */}
          <text
            x={16}
            y={PAD_T + PLOT_H / 2}
            className="sc-axis-title"
            textAnchor="middle"
            transform={`rotate(-90 16 ${PAD_T + PLOT_H / 2})`}
          >
            Anomaly Score (0–100)
          </text>

          {/* X-axis tick labels */}
          {xLabels.map((l, idx) => (
            <text key={idx} x={l.x} y={H - 10} className="g-teks" textAnchor="middle">
              {l.text}
            </text>
          ))}

          {/* IP trajectory polyline */}
          {polyPath && <path d={polyPath} className="sc-line" />}

          {/* Hover vertical crosshair */}
          {activeHover && (
            <line x1={activeHover.x} x2={activeHover.x} y1={PAD_T} y2={y0} className="sc-cross" />
          )}

          {/* Coordinate data points (stems on Model view + clickable IP nodes) */}
          {mapped.map((pt, idx) => {
            const isActive = hoverIdx === idx;
            const clickable = mode === "model" && Boolean(pt.ip);
            return (
              <g
                key={pt.ip ? `${pt.ip}-${idx}` : pt.id ?? idx}
                className={`sc-pt-grp${clickable ? " clickable" : ""}`}
                onMouseEnter={() => positionTooltip(idx)}
                onClick={() => {
                  if (clickable && pt.ip) navigate(`/ip/${encodeURIComponent(pt.ip)}`);
                }}
              >
                {mode === "model" && (
                  <line
                    x1={pt.x}
                    x2={pt.x}
                    y1={y0}
                    y2={pt.y}
                    className={`sc-stem ${pt.plotTier}${isActive ? " aktif" : ""}`}
                  />
                )}
                <circle
                  cx={pt.x}
                  cy={pt.y}
                  r={isActive ? 6.2 : mode === "model" ? 4.8 : 4.1}
                  className={`sc-dot-svg ${pt.plotTier}${isActive ? " aktif" : ""}`}
                />
                {/* Wide invisible hover hit column for effortless inspection */}
                <rect
                  x={pt.x - Math.max(7, PLOT_W / Math.max(12, mapped.length * 2))}
                  y={PAD_T}
                  width={Math.max(14, PLOT_W / Math.max(6, mapped.length))}
                  height={PLOT_H}
                  className="g-sasaran"
                />
              </g>
            );
          })}

          {!mapped.length && (
            <text x={PAD_L + PLOT_W / 2} y={PAD_T + PLOT_H / 2} className="sc-empty-svg" textAnchor="middle">
              {emptyText}
            </text>
          )}
        </svg>

        <div ref={tipRef} className="sc-tip" hidden={!activeHover}>
          {activeHover && (
            <>
              <div className="sc-tip-head">
                <strong className="mono">
                  {mode === "model" ? activeHover.ip : `${activeHover.waktu_lokal}`}
                </strong>
                <span className={`sc-tip-badge ${activeHover.plotTier}`}>
                  {activeHover.plotTier === "high"
                    ? "High Anomaly"
                    : activeHover.plotTier === "medium"
                      ? "Medium Anomaly"
                      : "Normal"}
                </span>
              </div>
              <div className="sc-tip-row">
                <span>Index ({series === "dual" ? "Dual-IF" : series === "flow" ? "IF-Flow" : "IF-Agg"}):</span>
                <strong className="mono">{activeHover.val.toFixed(1)} / 100</strong>
              </div>
              <div className="sc-tip-row">
                <span>IF-Flow / IF-Agg:</span>
                <span className="mono">
                  {fmtDec(activeHover.skor_a)} / {fmtDec(activeHover.skor_c)}
                </span>
              </div>
              {mode === "model" ? (
                <div className="sc-tip-foot">
                  {fmtNum(activeHover.flows)} flows · {fmtNum(activeHover.anomali)} flagged · Click to inspect IP
                </div>
              ) : (
                <div className="sc-tip-foot">
                  Port {activeHover.dst_port ?? "—"} · {fmtNum(activeHover.paket)} pkts · {activeHover.oleh_label}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
