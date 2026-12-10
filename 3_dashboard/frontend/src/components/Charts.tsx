import React, { useRef, useState } from "react";
import type { BarChartGeom, DonutGeom, LineChartGeom, SegmenGeom } from "../api/types";
import { fmtNum } from "../api/client";

export const LineChartSvg: React.FC<{
  geom: LineChartGeom | null | undefined;
  kelas: string;
  ariaLabel: string;
  isLive?: boolean;
}> = ({ geom, kelas, ariaLabel, isLive = false }) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);
  const [hover, setHover] = useState<{ x: number; y: number; title: string; subtitle: string } | null>(null);

  if (!geom) return null;

  const tinggiS = geom.dasar - geom.atas;

  const handleEnter = (p: LineChartGeom["sasaran"][number]) => {
    const cx = Number(p.x) + Number(p.w) / 2;
    const cy = Number(p.y);
    const parts = (p.tip || "").split("|");
    setHover({ x: cx, y: cy, title: parts[1] || "", subtitle: parts[0] || "" });

    window.requestAnimationFrame(() => {
      const svg = svgRef.current;
      const tip = tipRef.current;
      if (!svg || !tip) return;
      const scale = svg.clientWidth / (geom.lebar || 1000);
      const rawLeft = cx * scale;
      const minLeft = tip.offsetWidth / 2 + 4;
      const maxLeft = Math.max(minLeft, svg.clientWidth - tip.offsetWidth / 2 - 4);
      tip.style.left = `${Math.max(minLeft, Math.min(maxLeft, rawLeft))}px`;
      tip.style.top = `${cy * scale}px`;
    });
  };

  return (
    <div className={`grafik-garis${isLive ? " mode-live" : ""}${hover ? " sorot" : ""}`}>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${geom.lebar} ${geom.tinggi}`}
        role="img"
        aria-label={ariaLabel}
        onMouseLeave={() => setHover(null)}
      >
        {(geom.garis || []).map((l, i) => (
          <g key={i}>
            <line
              x1={geom.kiri}
              x2={geom.kanan}
              y1={l.y}
              y2={l.y}
              className={i === 0 ? "g-dasar" : "g-garis"}
            />
            <text x={geom.kiri - 8} y={(Number(l.y) + 4).toFixed(1)} className="g-teks" textAnchor="end">
              {l.teks}
            </text>
          </g>
        ))}

        {(geom.label || []).map((l, i) => (
          <text key={i} x={l.x} y={geom.y_label} className="g-teks" textAnchor="middle">
            {l.teks}
          </text>
        ))}

        {geom.area && <path d={geom.area} className={`g-area ${kelas}`} />}
        {geom.d && <path d={geom.d} className={`g-jalur ${kelas}`} />}

        {geom.akhir && (
          <>
            {isLive && <circle cx={geom.akhir.x} cy={geom.akhir.y} r={4} className={`g-ujung-cincin ${kelas}`} />}
            <circle cx={geom.akhir.x} cy={geom.akhir.y} r={4} className={`g-ujung ${kelas}`} />
          </>
        )}

        <line
          className="g-silang"
          x1={hover ? hover.x : 0}
          x2={hover ? hover.x : 0}
          y1={geom.atas}
          y2={geom.dasar}
        />
        <circle
          className={`g-ujung g-sorot ${kelas}`}
          r={4.5}
          cx={hover ? hover.x : 0}
          cy={hover ? hover.y : 0}
        />

        {(geom.sasaran || []).map((p, idx) => (
          <rect
            key={idx}
            className="g-sasaran"
            x={p.x}
            y={geom.atas}
            width={p.w}
            height={tinggiS}
            onMouseEnter={() => handleEnter(p)}
          />
        ))}
      </svg>

      <div ref={tipRef} className="g-tip" hidden={!hover}>
        {hover && (
          <>
            <b>{hover.title}</b>
            {hover.subtitle}
          </>
        )}
      </div>
    </div>
  );
};

export const BarChartSvg: React.FC<{
  geom: BarChartGeom | null | undefined;
  ariaLabel: string;
  anomali?: boolean;
}> = ({ geom, ariaLabel, anomali = false }) => {
  if (!geom) return null;
  return (
    <svg className="grafik" viewBox={`0 0 ${geom.lebar} ${geom.tinggi}`} role="img" aria-label={ariaLabel}>
      {(geom.garis || []).map((l, i) => (
        <g key={i}>
          <line x1={geom.kiri} x2={geom.kanan} y1={l.y} y2={l.y} className={i === 0 ? "g-dasar" : "g-garis"} />
          <text x={geom.kiri - 8} y={(Number(l.y) + 4).toFixed(1)} className="g-teks" textAnchor="end">
            {l.teks}
          </text>
        </g>
      ))}
      {(geom.label || []).map((l, i) => (
        <text key={i} x={l.x} y={geom.y_label} className="g-teks" textAnchor="middle">
          {l.teks}
        </text>
      ))}
      {(geom.batang || []).map((b, i) => (
        <g key={i} className="g-titik">
          <title>{b.tip}</title>
          <rect className="g-sasaran" x={b.x} y={b.y_atas} width={b.w} height={b.h_penuh} />
          {b.d && <path className={`g-batang${anomali ? " anomali" : ""}`} d={b.d} />}
        </g>
      ))}
    </svg>
  );
};

export const DonutChartSvg: React.FC<{
  donat: DonutGeom | null | undefined;
  unit?: string;
}> = ({ donat, unit = "anomalies" }) => {
  if (!donat) return null;
  const sz = donat.pusat * 2;
  return (
    <svg className="donat" viewBox={`0 0 ${sz} ${sz}`} role="img" aria-label={`${fmtNum(donat.total)} ${unit}`}>
      <circle className="donat-dasar" cx={donat.pusat} cy={donat.pusat} r={donat.r} strokeWidth={donat.tebal} />
      {donat.busur.map((b, i) => (
        <circle
          key={i}
          className={`donat-busur ${b.kelas}`}
          cx={donat.pusat}
          cy={donat.pusat}
          r={donat.r}
          strokeWidth={donat.tebal}
          strokeDasharray={b.dash}
          strokeDashoffset={b.offset}
          transform={`rotate(-90 ${donat.pusat} ${donat.pusat})`}
        >
          <title>{`${b.nama}: ${fmtNum(b.nilai)} (${Math.round(b.persen * 100)}%)`}</title>
        </circle>
      ))}
      <text x={donat.pusat} y={donat.pusat - 2} textAnchor="middle" className="donat-angka">
        {fmtNum(donat.total)}
      </text>
      <text x={donat.pusat} y={donat.pusat + 16} textAnchor="middle" className="donat-satuan">
        {unit}
      </text>
    </svg>
  );
};

export const SegmentedBarSvg: React.FC<{ seg: SegmenGeom | null | undefined }> = ({ seg }) => {
  if (!seg || !seg.bagian.length) return null;
  return (
    <svg className="segmen" viewBox={`0 0 ${seg.lebar} 8`} preserveAspectRatio="none" aria-hidden="true">
      {seg.bagian.map((b, i) => (
        <rect key={i} className={`seg ${b.kelas}`} x={b.x} y={0} width={b.w} height={8} rx={2}>
          <title>{`${b.nama}: ${fmtNum(b.nilai)}`}</title>
        </rect>
      ))}
    </svg>
  );
};

export const MeterSvg: React.FC<{ ratio: number | null | undefined }> = ({ ratio }) => {
  const v = Math.max(0, Math.min(1, Number(ratio || 0)));
  const cls = v >= 0.85 ? "bahaya" : v >= 0.65 ? "waspada" : "aman";
  return (
    <svg className={`meter ${cls}`} viewBox="0 0 100 5" preserveAspectRatio="none" aria-hidden="true">
      <rect className="meter-jalur" x={0} y={0} width={100} height={5} rx={2.5} />
      <rect className="meter-isi" x={0} y={0} width={Math.round(v * 100)} height={5} rx={2.5} />
    </svg>
  );
};

export const RatioBarSvg: React.FC<{ ratio: number; green?: boolean }> = ({ ratio, green = false }) => {
  const pct = Math.max(0, Math.min(100, Math.round(ratio * 100)));
  return (
    <svg className="bilah" viewBox="0 0 100 5" preserveAspectRatio="none" aria-hidden="true">
      <rect className="bilah-dasar" x={0} y={0} width={100} height={5} rx={2.5} />
      <rect className={`bilah-isi${green ? " hijau" : ""}`} x={0} y={0} width={pct} height={5} rx={2.5} />
    </svg>
  );
};
