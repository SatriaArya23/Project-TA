import React, { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { apiFetch, fmtDec, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";

export const ObservedIpsPage: React.FC = () => {
  const { org } = useAuth();
  const [params, setParams] = useSearchParams();
  const tier = params.get("tier") || "all";
  const cariParam = params.get("cari") || "";
  const hal = Math.max(1, parseInt(params.get("hal") || "1", 10) || 1);

  const [cariInput, setCariInput] = useState(cariParam);
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    const q = new URLSearchParams();
    if (tier && tier !== "all") q.set("tier", tier);
    if (cariParam) q.set("cari", cariParam);
    q.set("hal", String(hal));
    try {
      const res = await apiFetch<any>(`/api/observed-ips?${q.toString()}`);
      setData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load observed IPs.");
    } finally {
      setLoading(false);
    }
  }, [tier, cariParam, hal]);

  useEffect(() => {
    load();
  }, [load]);

  const setTier = (nextTier: string) => {
    const next: Record<string, string> = {};
    if (nextTier !== "all") next.tier = nextTier;
    if (cariParam) next.cari = cariParam;
    setParams(next);
  };

  const applySearch = (e: React.FormEvent) => {
    e.preventDefault();
    const next: Record<string, string> = {};
    if (tier !== "all") next.tier = tier;
    if (cariInput.trim()) next.cari = cariInput.trim();
    setParams(next);
  };

  const resetAll = () => {
    setCariInput("");
    setParams({});
  };

  const totalPages = data ? Math.max(1, Math.ceil((data.total || 0) / (data.per || 40))) : 1;
  const counts = data?.counts || { all: 0, high: 0, medium: 0, normal: 0 };

  return (
    <Layout title="Observed IPs" subtitle="All Monitored Sources (Normal & Anomalous)">
      {error && <p className="galat">{error}</p>}

      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Observed Source IPs</h2>
          <span className="wz-count-pill">{fmtNum(data?.total || 0)} IPs shown</span>
        </div>

        <div className="obs-filter-bar">
          <div className="wz-seg-group" role="tablist" aria-label="Filter IPs by severity tier">
            <button type="button" className={tier === "all" ? "aktif" : ""} onClick={() => setTier("all")}>
              All ({fmtNum(counts.all)})
            </button>
            <button type="button" className={tier === "high" ? "aktif" : ""} onClick={() => setTier("high")}>
              High ({fmtNum(counts.high)})
            </button>
            <button type="button" className={tier === "medium" ? "aktif" : ""} onClick={() => setTier("medium")}>
              Medium ({fmtNum(counts.medium)})
            </button>
            <button type="button" className={tier === "normal" ? "aktif" : ""} onClick={() => setTier("normal")}>
              Normal ({fmtNum(counts.normal)})
            </button>
          </div>

          <form className="cari-ip" onSubmit={applySearch}>
            <input
              type="text"
              value={cariInput}
              onChange={(e) => setCariInput(e.target.value)}
              placeholder="Filter by IP substring…"
              aria-label="Filter IP address"
            />
            <button type="submit">Search</button>
            {(cariParam || tier !== "all") && (
              <button type="button" onClick={resetAll}>
                Reset
              </button>
            )}
          </form>
        </div>

        <div className="gulir atas-jarak">
          <table>
            <thead>
              <tr>
                <th>Source IP</th>
                <th>Classification</th>
                <th className="kanan">Score (0–100)</th>
                <th>Model</th>
                <th className="kanan">IF-Flow Peak</th>
                <th className="kanan">IF-Agg Peak</th>
                <th className="kanan">Flows</th>
                <th className="kanan">Flagged</th>
                <th>Last Seen ({org.zona_label})</th>
              </tr>
            </thead>
            <tbody>
              {loading && !data ? (
                <tr className="kosong">
                  <td colSpan={9}>Loading observed IPs…</td>
                </tr>
              ) : data?.rows?.length ? (
                data.rows.map((r: any) => (
                  <tr key={r.ip}>
                    <td className="mono">
                      <Link to={`/ip/${encodeURIComponent(r.ip)}`}>{r.ip}</Link>{" "}
                      {r.diblokir && <span className="lencana mati">Blocked</span>}
                    </td>
                    <td>
                      <span
                        className={`lencana ${
                          r.tier === "high" ? "mati" : r.tier === "medium" ? "waspada" : "ok"
                        }`}
                      >
                        {r.tier_label}
                      </span>
                    </td>
                    <td className="kanan mono">
                      <strong>{Number(r.idx || 0).toFixed(1)}</strong>
                    </td>
                    <td>
                      <span className={`lencana ${r.tier === "normal" ? "netral" : "model"}`}>{r.oleh_label}</span>
                    </td>
                    <td className="kanan mono">{fmtDec(r.maks_a)}</td>
                    <td className="kanan mono">{fmtDec(r.maks_c)}</td>
                    <td className="kanan">{fmtNum(r.flows)}</td>
                    <td className="kanan">{fmtNum(r.anomali)}</td>
                    <td className="nowrap">{r.last_seen_lokal}</td>
                  </tr>
                ))
              ) : (
                <tr className="kosong">
                  <td colSpan={9}>No observed IPs match this filter.</td>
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
