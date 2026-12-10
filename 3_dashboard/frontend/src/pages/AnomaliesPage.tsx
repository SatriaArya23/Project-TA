import React, { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { apiFetch, fmtDec, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";

export const AnomaliesPage: React.FC = () => {
  const { org } = useAuth();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();

  const [ip, setIp] = useState(params.get("ip") || "");
  const [oleh, setOleh] = useState(params.get("oleh") || "");
  const [tanggal, setTanggal] = useState(params.get("tanggal") || "");
  const [cariIp, setCariIp] = useState("");
  const hal = Math.max(1, parseInt(params.get("hal") || "1", 10) || 1);

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    const q = new URLSearchParams();
    if (params.get("ip")) q.set("ip", params.get("ip")!);
    if (params.get("oleh")) q.set("oleh", params.get("oleh")!);
    if (params.get("tanggal")) q.set("tanggal", params.get("tanggal")!);
    q.set("hal", String(hal));
    try {
      const res = await apiFetch<any>(`/api/anomalies?${q.toString()}`);
      setData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load anomalies.");
    } finally {
      setLoading(false);
    }
  }, [params, hal]);

  useEffect(() => {
    load();
  }, [load]);

  const applyFilter = (e: React.FormEvent) => {
    e.preventDefault();
    const next: Record<string, string> = {};
    if (ip.trim()) next.ip = ip.trim();
    if (oleh) next.oleh = oleh;
    if (tanggal) next.tanggal = tanggal;
    setParams(next);
  };

  const resetFilter = () => {
    setIp("");
    setOleh("");
    setTanggal("");
    setParams({});
  };

  const handleQuickSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cariIp.trim()) return;
    setError("");
    try {
      const res = await apiFetch<any>(`/api/anomalies?cari=${encodeURIComponent(cariIp.trim())}`);
      if (res.redirect_ip) {
        navigate(`/ip/${encodeURIComponent(res.redirect_ip)}`);
      }
    } catch (err: any) {
      setError(err?.message || "IP lookup failed.");
    }
  };

  const totalPages = data ? Math.max(1, Math.ceil((data.total || 0) / (data.per || 50))) : 1;

  const toolbar = (
    <form className="cari-ip" onSubmit={handleQuickSearch}>
      <input
        type="text"
        value={cariIp}
        onChange={(e) => setCariIp(e.target.value)}
        placeholder="Jump to IP address…"
        aria-label="Inspect IP address"
      />
      <button type="submit">Inspect</button>
    </form>
  );

  return (
    <Layout title="Anomalies" toolbar={toolbar}>
      {error && <p className="galat">{error}</p>}

      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Detected Anomalies</h2>
          <span className="wz-count-pill">{fmtNum(data?.total || 0)} events</span>
        </div>

        <form className="anomali-saring" onSubmit={applyFilter}>
          <label>
            <span>Source IP</span>
            <input
              type="text"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="e.g. 185.220.101.4"
            />
          </label>
          <label>
            <span>Triggering Model</span>
            <select value={oleh} onChange={(e) => setOleh(e.target.value)}>
              <option value="">All models</option>
              <option value="A">IF-Flow only</option>
              <option value="C">IF-Agg only</option>
              <option value="A+C">Dual-IF (both)</option>
            </select>
          </label>
          <label>
            <span>Date ({org.zona_label})</span>
            <input type="date" value={tanggal} onChange={(e) => setTanggal(e.target.value)} />
          </label>
          <div className="aksi-baris">
            <button type="submit" className="utama sedang">
              Filter
            </button>
            <button type="button" onClick={resetFilter}>
              Reset
            </button>
          </div>
        </form>

        <div className="gulir atas-jarak">
          <table>
            <thead>
              <tr>
                <th>Time ({org.zona_label})</th>
                <th>Source IP</th>
                <th>Dst Port</th>
                <th>Suspected Activity</th>
                <th>Model</th>
                <th className="kanan">IF-Flow</th>
                <th className="kanan">IF-Agg</th>
                <th className="kanan">Packets</th>
              </tr>
            </thead>
            <tbody>
              {loading && !data ? (
                <tr className="kosong">
                  <td colSpan={8}>Loading anomalies…</td>
                </tr>
              ) : data?.rows?.length ? (
                data.rows.map((r: any) => (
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
                    <td className="kanan">{fmtNum(r.paket)}</td>
                  </tr>
                ))
              ) : (
                <tr className="kosong">
                  <td colSpan={8}>No anomalies match the current filters.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {totalPages > 1 && (
          <div className="halaman">
            <span>
              Page {hal} of {totalPages}
            </span>
            {hal > 1 && (
              <button
                type="button"
                onClick={() => {
                  const next = new URLSearchParams(params);
                  next.set("hal", String(hal - 1));
                  setParams(next);
                }}
              >
                ← Previous
              </button>
            )}
            {hal < totalPages && (
              <button
                type="button"
                onClick={() => {
                  const next = new URLSearchParams(params);
                  next.set("hal", String(hal + 1));
                  setParams(next);
                }}
              >
                Next →
              </button>
            )}
          </div>
        )}
      </section>
    </Layout>
  );
};
