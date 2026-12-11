import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { apiFetch, fmtNum, fmtPct, fmtDec } from "../api/client";
import type { AiResult } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";
import { LiveTrafficCard } from "../components/LiveTrafficCard";
import { DonutChartSvg, LineChartSvg, MeterSvg, SegmentedBarSvg } from "../components/Charts";
import { AiModelSelector } from "../components/AiModelSelector";

export const OverviewPage: React.FC = () => {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const rentang = params.get("rentang") === "7h" ? "7h" : "24j";

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [liveUpdated, setLiveUpdated] = useState<string | null>(null);
  const [liveHeartbeat, setLiveHeartbeat] = useState<string | null>(null);
  const [liveTelegram, setLiveTelegram] = useState<boolean | null>(null);

  const [aiProfil, setAiProfil] = useState("");
  const [aiModel, setAiModel] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState("");
  const [aiResult, setAiResult] = useState<AiResult | null>(null);

  const reqSeqRef = useRef(0);
  const inFlightRef = useRef(false);

  const loadData = useCallback(
    async (silent = false) => {
      if (silent && inFlightRef.current) return;
      const seq = ++reqSeqRef.current;
      inFlightRef.current = true;
      if (!silent) {
        setLoading(true);
        setError("");
      }
      try {
        const res = await apiFetch<any>(`/api/overview?rentang=${rentang}`);
        if (seq !== reqSeqRef.current) return;
        setData(res);
        setError("");
        if (!silent) {
          setLiveUpdated(null);
          setLiveHeartbeat(null);
          setLiveTelegram(null);
        }
      } catch (e: any) {
        if (seq !== reqSeqRef.current) return;
        if (!silent) {
          setError(e?.message || "Failed to load overview.");
        }
      } finally {
        if (seq === reqSeqRef.current) {
          inFlightRef.current = false;
          if (!silent) {
            setLoading(false);
          }
        }
      }
    },
    [rentang]
  );

  useEffect(() => {
    loadData(false);
    const id = window.setInterval(() => {
      if (!document.hidden) {
        loadData(true);
      }
    }, 5000);
    const onVis = () => {
      if (!document.hidden) {
        loadData(true);
      }
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      reqSeqRef.current++;
      inFlightRef.current = false;
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [loadData]);

  const handleLiveTick = useCallback(
    (info: { diperbarui?: string; terakhir_lalu?: string; telegram_aktif?: boolean }) => {
      if (info.diperbarui) setLiveUpdated(info.diperbarui);
      if (info.terakhir_lalu) setLiveHeartbeat(info.terakhir_lalu);
      if (typeof info.telegram_aktif === "boolean") setLiveTelegram(info.telegram_aktif);
    },
    []
  );

  const runAiSummary = async (paksa = false) => {
    setAiLoading(true);
    setAiError("");
    try {
      const res = await apiFetch<{ hasil: AiResult }>("/api/overview/ai-summary", {
        method: "POST",
        body: { rentang, profil_id: aiProfil, model: aiModel, paksa },
      });
      setAiResult(res.hasil);
    } catch (e: any) {
      setAiError(e?.message || "AI summary failed.");
    } finally {
      setAiLoading(false);
    }
  };

  const toolbar = (
    <>
      {data?.ready && (
        <span className="redup kecil">
          Updated to {liveUpdated || `${data.akhir_lokal} ${data.zona_label}`}
        </span>
      )}
      <div className="pil" role="group" aria-label="Time range">
        <button
          type="button"
          className={rentang === "24j" ? "aktif" : ""}
          onClick={() => setParams({ rentang: "24j" })}
        >
          24 hours
        </button>
        <button
          type="button"
          className={rentang === "7h" ? "aktif" : ""}
          onClick={() => setParams({ rentang: "7h" })}
        >
          7 days
        </button>
      </div>
    </>
  );

  if (loading && !data) {
    return (
      <Layout title="Overview" toolbar={toolbar}>
        <section className="wz-card">
          <p className="redup">Loading live network telemetry…</p>
        </section>
      </Layout>
    );
  }

  if (error) {
    return (
      <Layout title="Overview" toolbar={toolbar}>
        <p className="galat">{error}</p>
      </Layout>
    );
  }

  if (!data?.ready) {
    return (
      <Layout title="Overview">
        <section className="wz-card">
          <h2>Detection database not available yet</h2>
          <p className="catatan">
            Waiting for <code>nids-deteksi</code> to create <code>{data?.deteksi_db_path || "deteksi.db"}</code>.
          </p>
        </section>
      </Layout>
    );
  }

  const s = data.sensor;
  const tot = data.totals;
  const srv = data.server;
  const tgActive = liveTelegram !== null ? liveTelegram : s.telegram === "aktif";

  return (
    <Layout title="Overview" toolbar={toolbar}>
      {data.tertinggal && (
        <p className="peringatan">
          Detection telemetry is older than 48 hours. Check <code>nids-deteksi</code> status on the server.
        </p>
      )}

      {/* Telemetry Strip */}
      <dl className="wz-strip">
        <div className="wz-strip-item">
          <dt>Server</dt>
          <dd>{s.display_server}</dd>
        </div>
        <div className="wz-strip-item">
          <dt>Status</dt>
          <dd className="wz-strip-status">
            <span className={s.aktif ? "titik-ok" : "titik-mati"} aria-hidden="true" />
            <span>{s.aktif ? "Active" : "Offline"}</span>
          </dd>
        </div>
        <div className="wz-strip-item">
          <dt>Active Model</dt>
          <dd>
            {data.model ? (
              <Link to="/models">
                {data.model.nama}{" "}
                <span className="lencana model">{data.model.versi_label}</span>
              </Link>
            ) : (
              "—"
            )}
          </dd>
        </div>
        <div className="wz-strip-item">
          <dt>Flows Inspected ({data.nama_rentang})</dt>
          <dd>{fmtNum(tot.aliran)}</dd>
        </div>
        <div className="wz-strip-item">
          <dt>Anomalies</dt>
          <dd>
            {fmtNum(tot.anomali)}{" "}
            <span className="redup">({fmtPct(tot.rasio)})</span>
          </dd>
        </div>
        <div className="wz-strip-item">
          <dt>Telegram</dt>
          <dd>
            <span className="wz-tag">{tgActive ? "Active" : "Inactive"}</span>
          </dd>
        </div>
        <div className="wz-strip-item">
          <dt>Last Heartbeat</dt>
          <dd>{liveHeartbeat || s.terakhir_lalu || "—"}</dd>
        </div>
      </dl>

      {/* AI Assistant Bar (Admin & Analyst only) */}
      {user?.hak.pakai_ai && (
        <section className="wz-card ai-bar-card">
          <div className="ai-bar-atas">
            <h2>AI Assistant</h2>
            {data.ai_list?.profil?.length ? (
              <div className="ai-pemilih">
                <AiModelSelector
                  aiList={data.ai_list}
                  profilId={aiProfil}
                  model={aiModel}
                  onProfilChange={setAiProfil}
                  onModelChange={setAiModel}
                />
                <button
                  type="button"
                  className="utama sedang"
                  disabled={aiLoading}
                  onClick={() => runAiSummary(false)}
                >
                  {aiLoading ? "Analyzing…" : `Summarize ${data.nama_rentang} with AI`}
                </button>
              </div>
            ) : (
              <div className="aksi-baris">
                <span className="redup kecil">No AI API connection configured yet.</span>
                {user.hak.kelola_ai && (
                  <Link className="tombol" to="/ai?tab=koneksi">
                    Add API Connection
                  </Link>
                )}
              </div>
            )}
          </div>

          {aiError && <p className="galat">{aiError}</p>}

          {aiResult && (
            <div className="ai-hasil">
              <div className="ai-hasil-meta">
                <span className="lencana model">{aiResult.profil_nama}</span>
                <span className="lencana netral mono">{aiResult.model}</span>
                {aiResult.usage?.total ? (
                  <span className="token-pill kecil">
                    {aiResult.usage.perkiraan ? "~" : ""}
                    {fmtNum(aiResult.usage.total)} tokens
                  </span>
                ) : null}
                {aiResult.dari_cache && <span className="lencana ok">cached</span>}
                <button type="button" className="kecil" disabled={aiLoading} onClick={() => runAiSummary(true)}>
                  Regenerate
                </button>
              </div>
              <div className="ai-teks">{aiResult.teks}</div>
            </div>
          )}
        </section>
      )}

      {/* Row 1: Live Traffic + Anomaly Types + Triggering Model */}
      <div className="wz-grid-3">
        <LiveTrafficCard
          rentang={rentang}
          namaRentang={data.nama_rentang}
          zonaLabel={data.zona_label}
          staticFlows={tot.aliran}
          staticAliran={data.g_aliran}
          staticAnomali={data.g_anomali}
          onLiveTick={handleLiveTick}
        />

        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Anomaly Types</h2>
            <Link className="kecil" to="/anomalies">
              ↗
            </Link>
          </div>
          <SegmentedBarSvg seg={data.seg} />
          <p className="wz-subhead">Suspected Activity</p>
          <ul className="wz-tactic-list">
            {(data.kelompok || []).map((g: any) => (
              <li key={g.nama} className={g.aliran ? "" : "kosong"}>
                <span className="wz-tactic-kiri">
                  <span className={`swatch ${g.kelas}`} aria-hidden="true" />
                  <span>{g.nama}</span>
                </span>
                <span className="wz-count-pill">{fmtNum(g.aliran)}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Triggering Model</h2>
            <span className="wz-tag">IF-Flow or IF-Agg</span>
          </div>
          <div className="donat-baris">
            <DonutChartSvg donat={data.donat} unit="anomalies" />
          </div>
          <table className="legenda">
            <tbody>
              {(data.model_penanda || []).map((m: any) => (
                <tr key={m.kode} className={m.nilai ? "" : "kosong"}>
                  <td>
                    <span className={`dot-leg ${m.kelas}`} aria-hidden="true" />
                    {m.nama} ({fmtNum(m.nilai)})
                  </td>
                  <td className="kanan">{Math.round((m.persen || 0) * 100)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>

      {/* Row 2: Detection Summary & Top Source IPs + Server Health */}
      <div className="wz-grid-2">
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Detection Summary &amp; Top Source IPs</h2>
            {user?.hak.lapor && (
              <Link className="kecil" to="/near-threshold">
                Near-Threshold →
              </Link>
            )}
          </div>
          <div className="wz-vuln-split">
            <div className="wz-stat-stack">
              <div className="wz-stat-box merah">
                <p className="angka-stat">{fmtNum(tot.anomali)}</p>
                <p className="label-stat">Anomalies</p>
              </div>
              <div className="wz-stat-box waspada">
                <p className="angka-stat">{fmtNum(tot.ip_anomali)}</p>
                <p className="label-stat">Unique IPs</p>
              </div>
              <div className="wz-stat-box biru">
                <p className="angka-stat">{fmtNum(tot.notif_berhasil)}</p>
                <p className="label-stat">Alerts Sent</p>
              </div>
              {user?.hak.lapor && (
                <div className="wz-stat-box hijau">
                  <p className="angka-stat">{fmtNum(tot.review_terbuka)}</p>
                  <p className="label-stat">Open Reviews</p>
                </div>
              )}
            </div>

            <div className="wz-inner-table">
              <table>
                <thead>
                  <tr>
                    <th>Source IP</th>
                    <th className="kanan">Anomalies</th>
                    <th>Model</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top?.length ? (
                    data.top.map((t: any) => (
                      <tr key={t.src_ip}>
                        <td className="mono">
                          <Link to={`/ip/${encodeURIComponent(t.src_ip)}`}>{t.src_ip}</Link>{" "}
                          {t.diblokir && <span className="lencana mati">Blocked</span>}
                        </td>
                        <td className="kanan">{fmtNum(t.n)}</td>
                        <td>
                          <span className="lencana model">{t.oleh_label}</span>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr className="kosong">
                      <td colSpan={3}>No anomalies recorded in this period.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Server Health</h2>
            <div className="aksi-baris">
              <a className="tombol-sekunder" href={`/api/resources.csv?rentang=${rentang}`}>
                Download CSV
              </a>
              <span className={`lencana ${s.aktif ? "ok" : "mati"}`}>{s.aktif ? "Running" : "Stopped"}</span>
            </div>
          </div>

          <div className="wz-inner sd-inner">
            <div className="sd-tiles">
              <div className="sd-tile">
                <div className="sd-tile-head">
                  <span className="sd-tile-label">CPU</span>
                  <span className="sd-tile-sub">{srv?.cpu_inti ? `${srv.cpu_inti} cores` : "—"}</span>
                </div>
                <p className="angka-besar">{srv?.cpu_persen != null ? `${Math.round(srv.cpu_persen * 100)}%` : "—"}</p>
                <MeterSvg ratio={srv?.cpu_persen} />
              </div>

              <div className="sd-tile">
                <div className="sd-tile-head">
                  <span className="sd-tile-label">RAM</span>
                  <span className="sd-tile-sub">{srv?.ram_teks || "—"}</span>
                </div>
                <p className="angka-besar">{srv?.ram_persen != null ? `${Math.round(srv.ram_persen * 100)}%` : "—"}</p>
                <MeterSvg ratio={srv?.ram_persen} />
              </div>

              <div className="sd-tile">
                <div className="sd-tile-head">
                  <span className="sd-tile-label">DISK</span>
                  <span className="sd-tile-sub">{srv?.disk_teks || "—"}</span>
                </div>
                <p className="angka-besar">{srv?.disk_persen != null ? `${Math.round(srv.disk_persen * 100)}%` : "—"}</p>
                <MeterSvg ratio={srv?.disk_persen} />
              </div>
            </div>

            <dl className="sd-meta-bar">
              <div>
                <dt>Load Average</dt>
                <dd>{srv?.beban_teks || "—"}</dd>
              </div>
              <div>
                <dt>Uptime</dt>
                <dd>{srv?.nyala || "—"}</dd>
              </div>
              <div>
                <dt>Alert Latency (Med / Max)</dt>
                <dd>
                  {tot.lat_median != null ? `${tot.lat_median.toFixed(2)}s` : "—"} /{" "}
                  {tot.lat_maks != null ? `${tot.lat_maks.toFixed(2)}s` : "—"}
                </dd>
              </div>
            </dl>

            {data.sd_ringkas && (
              <div className="tren-sd">
                <div className="tren-sd-head">
                  <span className="tren-sd-judul">
                    Resource Overhead Trend{" "}
                    <span className="redup">({fmtNum(data.sd_ringkas.n_sampel)} samples)</span>
                  </span>
                </div>
                <div className="tren-sd-grid">
                  <div className="tren-sd-box">
                    <div className="tren-sd-box-head">
                      <span className="tren-sd-seri">
                        <span className="kunci s1" aria-hidden="true" /> CPU
                      </span>
                      <span className="tren-sd-stat">
                        avg <strong>{data.sd_ringkas.cpu_rata.toFixed(1)}%</strong> · max{" "}
                        <strong>{data.sd_ringkas.cpu_maks.toFixed(1)}%</strong>
                      </span>
                    </div>
                    <LineChartSvg geom={data.g_cpu} kelas="s1" ariaLabel="CPU usage trend" />
                  </div>

                  <div className="tren-sd-box">
                    <div className="tren-sd-box-head">
                      <span className="tren-sd-seri">
                        <span className="kunci s2" aria-hidden="true" /> RAM
                      </span>
                      <span className="tren-sd-stat">
                        avg <strong>{data.sd_ringkas.ram_rata.toFixed(1)}%</strong> · max{" "}
                        <strong>{data.sd_ringkas.ram_maks.toFixed(1)}%</strong>
                      </span>
                    </div>
                    <LineChartSvg geom={data.g_ram} kelas="s2" ariaLabel="RAM usage trend" />
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Row 3: Recent Anomalies */}
      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Recent Anomalies</h2>
          <Link className="tombol-sekunder" to="/anomalies">
            View all anomalies →
          </Link>
        </div>
        <div className="gulir">
          <table>
            <thead>
              <tr>
                <th>Time ({data.zona_label})</th>
                <th>Source IP</th>
                <th>Port</th>
                <th>Suspected Activity</th>
                <th>Model</th>
                <th className="kanan">IF-Flow</th>
                <th className="kanan">IF-Agg</th>
              </tr>
            </thead>
            <tbody>
              {data.terbaru?.length ? (
                data.terbaru.map((r: any) => (
                  <tr key={r.id}>
                    <td className="nowrap">{r.waktu_lokal}</td>
                    <td className="mono">
                      <Link to={`/ip/${encodeURIComponent(r.src_ip)}`}>{r.src_ip}</Link>{" "}
                      {r.diblokir && <span className="lencana mati">Blocked</span>}
                    </td>
                    <td className="mono">{r.dst_port}</td>
                    <td>{r.dugaan}</td>
                    <td>
                      <span className="lencana model">{r.oleh_label}</span>
                    </td>
                    <td className="kanan mono">{fmtDec(r.skor_a)}</td>
                    <td className="kanan mono">{fmtDec(r.skor_c)}</td>
                  </tr>
                ))
              ) : (
                <tr className="kosong">
                  <td colSpan={7}>No anomalies detected yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </Layout>
  );
};
