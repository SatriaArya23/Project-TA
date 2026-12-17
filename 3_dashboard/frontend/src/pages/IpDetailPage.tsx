import React, { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { apiFetch, fmtDec, fmtNum } from "../api/client";
import type { AiResult } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";
import { BarChartSvg } from "../components/Charts";
import { ScoreThresholdChart } from "../components/ScoreThresholdChart";
import { AiModelSelector } from "../components/AiModelSelector";

export const IpDetailPage: React.FC = () => {
  const { ip = "" } = useParams();
  const { user, org } = useAuth();

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [busyBlock, setBusyBlock] = useState(false);

  const [aiProfil, setAiProfil] = useState("");
  const [aiModel, setAiModel] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState("");
  const [aiResult, setAiResult] = useState<AiResult | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<any>(`/api/ip/${encodeURIComponent(ip)}`);
      setData(res);
    } catch (e: any) {
      setError(e?.message || "IP address not found.");
    } finally {
      setLoading(false);
    }
  }, [ip]);

  useEffect(() => {
    load();
  }, [load]);

  const handleBlock = async (durasi: string) => {
    setBusyBlock(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/blocks", {
        method: "POST",
        body: { ip, durasi, ket: "Blocked from IP detail view" },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Block failed.");
    } finally {
      setBusyBlock(false);
    }
  };

  const handleUnblock = async () => {
    if (!data?.diblokir?.cidr) return;
    setBusyBlock(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/blocks", {
        method: "DELETE",
        body: { cidr: data.diblokir.cidr },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Unblock failed.");
    } finally {
      setBusyBlock(false);
    }
  };

  const runAiAnalyze = async (paksa = false) => {
    setAiLoading(true);
    setAiError("");
    try {
      const res = await apiFetch<{ hasil: AiResult }>(`/api/ip/${encodeURIComponent(ip)}/ai-analyze`, {
        method: "POST",
        body: { profil_id: aiProfil, model: aiModel, paksa },
      });
      setAiResult(res.hasil);
    } catch (e: any) {
      setAiError(e?.message || "AI analysis failed.");
    } finally {
      setAiLoading(false);
    }
  };

  if (loading && !data) {
    return (
      <Layout title="IP Detail" subtitle={ip}>
        <section className="wz-card">
          <p className="redup">Loading IP intelligence…</p>
        </section>
      </Layout>
    );
  }

  if (!data) {
    return (
      <Layout title="IP Detail" subtitle={ip}>
        <p className="galat">{error || "IP address not found."}</p>
        <p>
          <Link className="tombol" to="/anomalies">
            ← Back to Anomalies
          </Link>
        </p>
      </Layout>
    );
  }

  const sum = data.summary;
  const prof = data.profil_skor;
  const tierBadgeCls =
    prof?.tier === "high" ? "mati" : prof?.tier === "medium" ? "waspada" : "ok";

  return (
    <Layout title="IP Detail" subtitle={data.ip}>
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      {/* Header + Actions */}
      <section className="model-kepala">
        <div>
          <h2 className="mono">
            {data.ip}{" "}
            {prof && <span className={`lencana ${tierBadgeCls}`}>{prof.tier_label}</span>}{" "}
            {data.diblokir ? (
              <span className="lencana mati">Blocked ({data.diblokir.cidr})</span>
            ) : (
              <span className="lencana netral">Not Blocked</span>
            )}
          </h2>
          <p className="catatan">
            First seen: {sum.awal_lokal} · Last seen: {sum.akhir_lokal} ({org.zona_label})
          </p>
        </div>

        <div className="aksi-bar-atas">
          {user?.hak.kelola_blokir &&
            (data.diblokir ? (
              <button type="button" disabled={busyBlock} onClick={handleUnblock}>
                Unblock IP
              </button>
            ) : (
              <>
                <button type="button" className="bahaya" disabled={busyBlock} onClick={() => handleBlock("1j")}>
                  Block 1 Hour
                </button>
                <button type="button" className="bahaya" disabled={busyBlock} onClick={() => handleBlock("permanen")}>
                  Block Permanently
                </button>
              </>
            ))}

          {user?.hak.lapor && (
            <>
              <Link
                className="tombol-sekunder"
                to={`/reviews?ip=${encodeURIComponent(data.ip)}&jenis=palsu&mulai=${encodeURIComponent(data.isi_mulai)}&akhir=${encodeURIComponent(data.isi_akhir)}`}
              >
                Mark False Alarm
              </Link>
              <Link
                className="tombol-sekunder"
                to={`/reviews?ip=${encodeURIComponent(data.ip)}&jenis=lolos&mulai=${encodeURIComponent(data.isi_mulai)}&akhir=${encodeURIComponent(data.isi_akhir)}`}
              >
                Report Missed Attack
              </Link>
            </>
          )}
        </div>
      </section>

      {/* KPI Strip */}
      <div className="kpi-baris">
        <div className="kpi-box">
          <p className="kpi-box-label">Total Flows</p>
          <p className="kpi-box-nilai">{fmtNum(sum.total)}</p>
        </div>
        <div className={`kpi-box${sum.anomali > 0 ? " bahaya" : ""}`}>
          <p className="kpi-box-label">Flagged Anomalies</p>
          <p className="kpi-box-nilai">{fmtNum(sum.anomali)}</p>
        </div>
        {prof && (
          <div className={`kpi-box${prof.tier === "high" ? " bahaya" : ""}`}>
            <p className="kpi-box-label">Peak Anomaly Index</p>
            <p className="kpi-box-nilai mono">{Number(prof.indeks_puncak || 0).toFixed(1)} / 100</p>
            <p className="kpi-box-sub">Avg: {Number(prof.indeks_rata || 0).toFixed(1)} · {prof.tier_label}</p>
          </div>
        )}
        <div className="kpi-box">
          <p className="kpi-box-label">Peak IF-Flow Score</p>
          <p className="kpi-box-nilai mono">{fmtDec(sum.maks_a)}</p>
          <p className="kpi-box-sub">Threshold: {fmtDec(sum.ambang_a)}</p>
        </div>
        <div className="kpi-box">
          <p className="kpi-box-label">Peak IF-Agg Score</p>
          <p className="kpi-box-nilai mono">{fmtDec(sum.maks_c)}</p>
          <p className="kpi-box-sub">Threshold: {fmtDec(sum.ambang_c)}</p>
        </div>
      </div>

      {/* Per-IP Anomaly Score Coordinate Trajectory (0-100) */}
      {prof && (
        <section className="wz-card">
          <div className="wz-card-head">
            <div>
              <h2>Anomaly Score Trajectory (0–100)</h2>
              <p className="catatan">{prof.alasan}</p>
            </div>
            <span className={`lencana ${tierBadgeCls}`}>{prof.tier_label}</span>
          </div>
          <ScoreThresholdChart
            mode="ip"
            skala={prof.skala}
            points={prof.riwayat_skor || []}
            ariaLabel={`Anomaly score trajectory for ${data.ip}`}
            emptyText="No recent flow scores available for this IP."
          />
        </section>
      )}

      {/* AI IP Analysis */}
      {user?.hak.pakai_ai && (
        <section className="wz-card ai-bar-card">
          <div className="ai-bar-atas">
            <h2>AI IP Threat Analysis</h2>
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
                  onClick={() => runAiAnalyze(false)}
                >
                  {aiLoading ? "Analyzing…" : "Analyze IP with AI"}
                </button>
              </div>
            ) : (
              <span className="redup kecil">Configure an AI API connection first to analyze this IP.</span>
            )}
          </div>
          {aiError && <p className="galat">{aiError}</p>}
          {aiResult && (
            <div className="ai-hasil">
              <div className="ai-hasil-meta">
                <span className="lencana model">{aiResult.profil_nama}</span>
                <span className="lencana netral mono">{aiResult.model}</span>
                {aiResult.usage?.total ? (
                  <span className="token-pill kecil">{fmtNum(aiResult.usage.total)} tokens</span>
                ) : null}
                <button type="button" className="kecil" disabled={aiLoading} onClick={() => runAiAnalyze(true)}>
                  Regenerate
                </button>
              </div>
              <div className="ai-teks">{aiResult.teks}</div>
            </div>
          )}
        </section>
      )}

      {/* Charts + Target Ports */}
      <div className="wz-grid-2">
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>48-Hour Activity ({org.zona_label})</h2>
          </div>
          <h3>Flows per hour</h3>
          <BarChartSvg geom={data.g_aliran} ariaLabel="IP hourly flows" />
          <h3>Anomalies per hour</h3>
          <BarChartSvg geom={data.g_anomali} ariaLabel="IP hourly anomalies" anomali />
        </section>

        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Target Ports</h2>
          </div>
          <div className="gulir">
            <table>
              <thead>
                <tr>
                  <th>Dst Port</th>
                  <th className="kanan">Total Flows</th>
                  <th className="kanan">Anomalies</th>
                </tr>
              </thead>
              <tbody>
                {data.ports?.length ? (
                  data.ports.map((p: any) => (
                    <tr key={p.dst_port}>
                      <td className="mono">{p.dst_port}</td>
                      <td className="kanan">{fmtNum(p.n)}</td>
                      <td className="kanan">{fmtNum(p.a)}</td>
                    </tr>
                  ))
                ) : (
                  <tr className="kosong">
                    <td colSpan={3}>No target ports recorded.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Anomaly or Observed Flow History */}
      <section className="wz-card">
        <div className="wz-card-head">
          <h2>
            {data.anomali?.length
              ? `Recent Anomaly Events for ${data.ip}`
              : `Recent Observed Normal Flows for ${data.ip}`}
          </h2>
          <span className="wz-count-pill">
            {fmtNum(data.anomali?.length ? data.anomali.length : (data.recent_flows || []).length)} rows
          </span>
        </div>
        <div className="gulir">
          {data.anomali?.length ? (
            <table>
              <thead>
                <tr>
                  <th>Time ({org.zona_label})</th>
                  <th>Dst Port</th>
                  <th>Suspected Activity</th>
                  <th>Model</th>
                  <th className="kanan">IF-Flow</th>
                  <th className="kanan">IF-Agg</th>
                  <th className="kanan">Packets</th>
                </tr>
              </thead>
              <tbody>
                {data.anomali.map((a: any) => (
                  <tr key={a.id}>
                    <td className="nowrap">{a.waktu_lokal}</td>
                    <td className="mono">{a.dst_port}</td>
                    <td>{a.dugaan}</td>
                    <td>
                      <span className="lencana model">{a.oleh_label}</span>
                    </td>
                    <td className="kanan mono">{fmtDec(a.skor_a)}</td>
                    <td className="kanan mono">{fmtDec(a.skor_c)}</td>
                    <td className="kanan">{fmtNum(a.paket)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Time ({org.zona_label})</th>
                  <th>Dst Port</th>
                  <th>Classification</th>
                  <th className="kanan">Score (0–100)</th>
                  <th className="kanan">IF-Flow</th>
                  <th className="kanan">IF-Agg</th>
                  <th className="kanan">Packets</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_flows?.length ? (
                  data.recent_flows.map((f: any) => (
                    <tr key={f.id}>
                      <td className="nowrap">{f.waktu_lokal}</td>
                      <td className="mono">{f.dst_port}</td>
                      <td>
                        <span className="lencana ok">{f.tier_label}</span>
                      </td>
                      <td className="kanan mono">{Number(f.idx || 0).toFixed(1)}</td>
                      <td className="kanan mono">{fmtDec(f.skor_a)}</td>
                      <td className="kanan mono">{fmtDec(f.skor_c)}</td>
                      <td className="kanan">{fmtNum(f.paket)}</td>
                    </tr>
                  ))
                ) : (
                  <tr className="kosong">
                    <td colSpan={7}>No flows recorded for this IP.</td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </Layout>
  );
};
