import React, { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiFetch, fmtNum, fmtSize } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";
import { BarChartSvg } from "../components/Charts";

export const TrafficLogsPage: React.FC = () => {
  const { user, org } = useAuth();
  const [params, setParams] = useSearchParams();
  const tanggal = params.get("tanggal") || "";
  const instalasi = params.get("instalasi") || "";
  const hal = Math.max(1, parseInt(params.get("hal") || "1", 10) || 1);

  const [summary, setSummary] = useState<any>(null);
  const [filesData, setFilesData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");

  const [durasi, setDurasi] = useState("24j");
  const [catatan, setCatatan] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const q = new URLSearchParams();
      if (instalasi) q.set("instalasi", instalasi);
      if (tanggal) {
        q.set("tanggal", tanggal);
        q.set("hal", String(hal));
      }
      const [sumRes, filesRes] = await Promise.all([
        apiFetch<any>("/api/traffic/summary"),
        apiFetch<any>(`/api/traffic/files?${q.toString()}`),
      ]);
      setSummary(sumRes);
      setFilesData(filesRes);
    } catch (e: any) {
      setError(e?.message || "Failed to load traffic logs.");
    } finally {
      setLoading(false);
    }
  }, [instalasi, tanggal, hal]);

  useEffect(() => {
    load();
  }, [load]);

  const sendCapture = async (aksi: "mulai" | "berhenti") => {
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/traffic/capture", {
        method: "POST",
        body: aksi === "mulai" ? { aksi, durasi, catatan } : { aksi },
      });
      setOkMsg(res.message);
      setCatatan("");
      await load();
    } catch (e: any) {
      setError(e?.message || "Capture control failed.");
    } finally {
      setBusy(false);
    }
  };

  const tot = summary?.total;
  const rekamSt = summary?.rekam_st;
  const isRecording = Boolean(rekamSt?.sedang_rekam);

  return (
    <Layout title="Traffic Logs" subtitle={tanggal || undefined}>
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      {/* Capture Control (Admin) */}
      {user?.hak.kelola_rekam && summary?.rekam_siap && (
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Packet Header Recorder</h2>
            <span className={`lencana ${isRecording ? "ok" : "netral"}`}>
              {isRecording ? `Recording (${rekamSt?.durasi_label || "active"})` : "Idle"}
            </span>
          </div>
          {isRecording ? (
            <div className="rekam-aksi">
              <p className="catatan atas">
                Header capture is currently running{rekamSt?.catatan ? ` · Note: ${rekamSt.catatan}` : ""}.
              </p>
              <button
                type="button"
                className="utama sedang bahaya atas-jarak"
                disabled={busy}
                onClick={() => sendCapture("berhenti")}
              >
                Stop &amp; Save Recording
              </button>
            </div>
          ) : (
            <form
              className="blokir-baris"
              onSubmit={(e) => {
                e.preventDefault();
                sendCapture("mulai");
              }}
            >
              <label>
                <span>Capture Duration</span>
                <select value={durasi} onChange={(e) => setDurasi(e.target.value)} disabled={busy}>
                  {(summary.durasi_rekam || []).map((d: any) => (
                    <option key={d.kode} value={d.kode}>
                      {d.label}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>Session Note (optional)</span>
                <input
                  type="text"
                  value={catatan}
                  onChange={(e) => setCatatan(e.target.value)}
                  placeholder="e.g. Baseline capture before model retrain"
                  disabled={busy}
                />
              </label>
              <div />
              <button type="submit" className="utama sedang" disabled={busy}>
                Start Recording
              </button>
            </form>
          )}
        </section>
      )}

      {/* KPI Totals */}
      {tot && (
        <div className="kpi-baris">
          <div className="kpi-box">
            <p className="kpi-box-label">Recorded Days</p>
            <p className="kpi-box-nilai">{fmtNum(tot.hari)}</p>
            <p className="kpi-box-sub">{fmtNum(tot.berkas)} hourly archives</p>
          </div>
          <div className="kpi-box">
            <p className="kpi-box-label">Total Packets</p>
            <p className="kpi-box-nilai">{fmtNum(tot.paket)}</p>
            <p className="kpi-box-sub">{fmtSize(tot.ukuran)} compressed</p>
          </div>
          <div className="kpi-box">
            <p className="kpi-box-label">Inbound Connections (SYN)</p>
            <p className="kpi-box-nilai">{fmtNum(tot.syn_masuk)}</p>
          </div>
          <div className="kpi-box">
            <p className="kpi-box-label">SSH Connection Attempts</p>
            <p className="kpi-box-nilai">{fmtNum(tot.syn_ssh)}</p>
          </div>
        </div>
      )}

      {/* Charts */}
      {summary && !tanggal && (
        <div className="wz-grid-2">
          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Daily Inbound Connections (Last 14 Days)</h2>
            </div>
            <BarChartSvg geom={summary.g_hari} ariaLabel="Daily inbound connections" />
          </section>
          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Hourly Inbound Connections (Last 48 Hours · {org.zona_label})</h2>
            </div>
            <BarChartSvg geom={summary.g_jam} ariaLabel="Hourly inbound connections" />
          </section>
        </div>
      )}

      {/* Table: Days or Hourly Drill-down */}
      <section className="wz-card">
        <div className="wz-card-head">
          <h2>{tanggal ? `Hourly Archives · ${tanggal}` : "Daily Traffic Archives"}</h2>
          <div className="aksi-baris">
            {filesData?.semua_inst?.length > 1 && (
              <select
                value={instalasi}
                onChange={(e) => {
                  const next = new URLSearchParams(params);
                  if (e.target.value) next.set("instalasi", e.target.value);
                  else next.delete("instalasi");
                  next.delete("hal");
                  setParams(next);
                }}
                aria-label="Filter installation"
              >
                <option value="">All sensors</option>
                {filesData.semua_inst.map((inst: string) => (
                  <option key={inst} value={inst}>
                    {inst}
                  </option>
                ))}
              </select>
            )}
            {tanggal && (
              <button
                type="button"
                onClick={() => {
                  const next = new URLSearchParams(params);
                  next.delete("tanggal");
                  next.delete("hal");
                  setParams(next);
                }}
              >
                ← All Days
              </button>
            )}
          </div>
        </div>

        <div className="gulir">
          {filesData?.mode === "hourly" ? (
            <table>
              <thead>
                <tr>
                  <th>Recorded ({org.zona_label})</th>
                  <th>Archive Filename</th>
                  <th className="kanan">Packets</th>
                  <th className="kanan">Inbound SYN</th>
                  <th className="kanan">External IPs</th>
                  <th className="kanan">Size</th>
                  <th>Download</th>
                </tr>
              </thead>
              <tbody>
                {filesData.rows?.length ? (
                  filesData.rows.map((f: any) => (
                    <tr key={f.id}>
                      <td className="nowrap">{f.direkam_lokal}</td>
                      <td className="mono">{f.nama}</td>
                      <td className="kanan">{fmtNum(f.paket)}</td>
                      <td className="kanan">{fmtNum(f.syn_masuk)}</td>
                      <td className="kanan">{fmtNum(f.ip_luar)}</td>
                      <td className="kanan">{fmtSize(f.ukuran)}</td>
                      <td>
                        <a className="tombol-sekunder" href={`/api/traffic/files/${f.id}/download`}>
                          .pcap.gz
                        </a>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr className="kosong">
                    <td colSpan={7}>No hourly archives found for {tanggal}.</td>
                  </tr>
                )}
              </tbody>
            </table>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Date ({org.zona_label})</th>
                  <th>Sensor</th>
                  <th className="kanan">Hours</th>
                  <th className="kanan">Packets</th>
                  <th className="kanan">Inbound SYN</th>
                  <th className="kanan">SSH SYN</th>
                  <th className="kanan">Size</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading && !filesData ? (
                  <tr className="kosong">
                    <td colSpan={8}>Loading traffic archives…</td>
                  </tr>
                ) : filesData?.hari?.length ? (
                  filesData.hari.map((h: any) => (
                    <tr key={`${h.instalasi}-${h.tanggal}`}>
                      <td className="nowrap tebal">{h.tanggal_label || h.tanggal}</td>
                      <td className="mono">{h.instalasi}</td>
                      <td className="kanan">{fmtNum(h.berkas)}</td>
                      <td className="kanan">{fmtNum(h.paket)}</td>
                      <td className="kanan">{fmtNum(h.syn_masuk)}</td>
                      <td className="kanan">{fmtNum(h.syn_ssh)}</td>
                      <td className="kanan">{fmtSize(h.ukuran)}</td>
                      <td>
                        <div className="aksi-baris">
                          <button
                            type="button"
                            onClick={() => setParams({ tanggal: h.tanggal, instalasi: h.instalasi })}
                          >
                            Hourly
                          </button>
                          <a
                            className="tombol-sekunder"
                            href={`/api/traffic/days/${encodeURIComponent(h.instalasi)}/${encodeURIComponent(h.tanggal)}/download`}
                          >
                            Daily .gz
                          </a>
                        </div>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr className="kosong">
                    <td colSpan={8}>No PCAP traffic archives uploaded yet.</td>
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
