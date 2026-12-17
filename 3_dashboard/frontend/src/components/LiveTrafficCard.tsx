import React, { useCallback, useEffect, useState } from "react";
import { apiFetch, fmtNum } from "../api/client";
import type { LineChartGeom } from "../api/types";
import { LineChartSvg } from "./Charts";

type LiveMode = "5m" | "1j" | "statis";

interface LiveResponse {
  sensor_aktif: boolean;
  label_jendela: string;
  total_aliran: number;
  total_anomali: number;
  aliran_terakhir: number;
  satuan_laju: string;
  g_aliran: LineChartGeom;
  g_anomali: LineChartGeom;
  diperbarui?: string;
  terakhir_lalu?: string;
  telegram_aktif?: boolean;
}

const STORAGE_KEY = "flowguard-traffic-mode";

export const LiveTrafficCard: React.FC<{
  rentang: string;
  namaRentang: string;
  zonaLabel: string;
  staticFlows: number;
  staticAliran: LineChartGeom;
  staticAnomali: LineChartGeom;
  onLiveTick?: (info: { diperbarui?: string; terakhir_lalu?: string; telegram_aktif?: boolean }) => void;
}> = ({ rentang, namaRentang, zonaLabel, staticFlows, staticAliran, staticAnomali, onLiveTick }) => {
  const [mode, setMode] = useState<LiveMode>(() => {
    if (rentang === "7h") return "statis";
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved === "5m" || saved === "1j" || saved === "statis") return saved;
    } catch {
      /* ignore */
    }
    return "5m";
  });
  const [liveData, setLiveData] = useState<LiveResponse | null>(null);

  useEffect(() => {
    if (rentang === "7h") {
      setMode("statis");
    }
  }, [rentang]);

  const fetchLive = useCallback(
    async (reqMode: "5m" | "1j") => {
      if (document.hidden) return;
      try {
        const d = await apiFetch<LiveResponse>(`/api/live-traffic?jendela=${encodeURIComponent(reqMode)}`);
        setLiveData(d);
        if (onLiveTick) {
          onLiveTick({
            diperbarui: d.diperbarui,
            terakhir_lalu: d.terakhir_lalu,
            telegram_aktif: d.telegram_aktif,
          });
        }
      } catch {
        /* keep previous graph on transient error */
      }
    },
    [onLiveTick]
  );

  useEffect(() => {
    if (mode === "statis") return;
    fetchLive(mode);
    const id = window.setInterval(() => fetchLive(mode), 3000);
    const onVis = () => {
      if (!document.hidden) fetchLive(mode);
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [mode, fetchLive]);

  const selectMode = (next: LiveMode) => {
    setMode(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      /* ignore */
    }
  };

  const isLive = mode !== "statis";
  const showAliran = isLive && liveData?.g_aliran ? liveData.g_aliran : staticAliran;
  const showAnomali = isLive && liveData?.g_anomali ? liveData.g_anomali : staticAnomali;

  const title = !isLive
    ? "Hourly Traffic"
    : liveData && !liveData.sensor_aktif
      ? "Recent Traffic"
      : "Live Traffic";

  const sub = isLive && liveData?.label_jendela ? liveData.label_jendela : `Last ${namaRentang} · ${zonaLabel}`;
  const totalBadge = isLive && liveData ? `${fmtNum(liveData.total_aliran)} flows` : `${fmtNum(staticFlows)} flows`;
  const statAliran = isLive && liveData ? `${fmtNum(liveData.aliran_terakhir)} ${liveData.satuan_laju || ""}` : "";
  const statAnomali = isLive && liveData ? `${fmtNum(liveData.total_anomali)} total` : "";

  return (
    <section className="wz-card">
      <div className="wz-card-head">
        <h2>
          <span className="live-judul">
            {isLive && (
              <span
                className={`live-dot${liveData && !liveData.sensor_aktif ? " diam" : ""}`}
                aria-hidden="true"
              />
            )}
            <span>{title}</span>
          </span>
          <small className="redup">{sub}</small>
        </h2>
        <div className="live-kontrol">
          <div className="live-pil" role="group" aria-label="Traffic chart mode">
            <button
              type="button"
              className={mode === "5m" ? "aktif" : ""}
              aria-pressed={mode === "5m"}
              onClick={() => selectMode("5m")}
            >
              Live 5m
            </button>
            <button
              type="button"
              className={mode === "1j" ? "aktif" : ""}
              aria-pressed={mode === "1j"}
              onClick={() => selectMode("1j")}
            >
              Live 1h
            </button>
            <button
              type="button"
              className={mode === "statis" ? "aktif" : ""}
              aria-pressed={mode === "statis"}
              onClick={() => selectMode("statis")}
            >
              {namaRentang}
            </button>
          </div>
          <span className="wz-count-pill">{totalBadge}</span>
        </div>
      </div>

      <div className="wz-inner">
        <div className="live-seri-head">
          <h3>
            <span className="kunci s1" aria-hidden="true" /> Flows Inspected
          </h3>
          <span className="redup kecil mono">{statAliran}</span>
        </div>
        <LineChartSvg geom={showAliran} kelas="s1" ariaLabel="Flows inspected" isLive={isLive} />

        <div className="live-seri-head">
          <h3>
            <span className="kunci s2" aria-hidden="true" /> Flagged Anomalies
          </h3>
          <span className="redup kecil mono">{statAnomali}</span>
        </div>
        <LineChartSvg geom={showAnomali} kelas="s2" ariaLabel="Flagged anomalies" isLive={isLive} />
      </div>
    </section>
  );
};
