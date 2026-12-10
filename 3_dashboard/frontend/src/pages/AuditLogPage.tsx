import React, { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiFetch, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";

export const AuditLogPage: React.FC = () => {
  const { org } = useAuth();
  const [params, setParams] = useSearchParams();

  const [kategori, setKategori] = useState(params.get("kategori") || "aksi");
  const [tanggal, setTanggal] = useState(params.get("tanggal") || "");
  const [cari, setCari] = useState(params.get("cari") || "");
  const hal = Math.max(1, parseInt(params.get("hal") || "1", 10) || 1);

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    const q = new URLSearchParams();
    q.set("kategori", params.get("kategori") || "aksi");
    if (params.get("tanggal")) q.set("tanggal", params.get("tanggal")!);
    if (params.get("cari")) q.set("cari", params.get("cari")!);
    q.set("hal", String(hal));
    try {
      const res = await apiFetch<any>(`/api/audit?${q.toString()}`);
      setData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load audit log.");
    } finally {
      setLoading(false);
    }
  }, [params, hal]);

  useEffect(() => {
    load();
  }, [load]);

  const applyFilter = (e: React.FormEvent) => {
    e.preventDefault();
    const next: Record<string, string> = { kategori };
    if (tanggal) next.tanggal = tanggal;
    if (cari.trim()) next.cari = cari.trim();
    setParams(next);
  };

  const resetFilter = () => {
    setKategori("aksi");
    setTanggal("");
    setCari("");
    setParams({});
  };

  const csvQuery = new URLSearchParams({
    kategori: params.get("kategori") || "aksi",
    ...(params.get("tanggal") ? { tanggal: params.get("tanggal")! } : {}),
    ...(params.get("cari") ? { cari: params.get("cari")! } : {}),
  }).toString();

  const ring = data?.ringkas;
  const totalPages = data ? Math.max(1, Math.ceil((data.total || 0) / (data.per || 50))) : 1;

  return (
    <Layout title="Audit Log">
      {error && <p className="galat">{error}</p>}

      {ring && (
        <dl className="wz-strip">
          <div className="wz-strip-item">
            <dt>Operational Actions</dt>
            <dd>
              {fmtNum(ring.aksi)} <span className="redup">({fmtNum(ring.semua)} total)</span>
            </dd>
          </div>
          <div className="wz-strip-item">
            <dt>Firewall &amp; Models</dt>
            <dd>{fmtNum(ring.keamanan)}</dd>
          </div>
          <div className="wz-strip-item">
            <dt>AI Assistant Activity</dt>
            <dd>{fmtNum(ring.ai)}</dd>
          </div>
          <div className="wz-strip-item">
            <dt>Failed / Denied</dt>
            <dd>{fmtNum(ring.peringatan)}</dd>
          </div>
        </dl>
      )}

      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Operational Audit Trail</h2>
          <div className="aksi-baris">
            <span className="wz-count-pill">{fmtNum(data?.total || 0)} events</span>
            <a className="tombol-sekunder" href={`/api/audit.csv?${csvQuery}`}>
              Download CSV
            </a>
          </div>
        </div>

        <form className="audit-saring" onSubmit={applyFilter}>
          <label>
            <span>Category</span>
            <select value={kategori} onChange={(e) => setKategori(e.target.value)}>
              {(data?.kategori_opsi || []).map((k: any) => (
                <option key={k.kode} value={k.kode}>
                  {k.label}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>Date ({org.zona_label})</span>
            <input type="date" value={tanggal} onChange={(e) => setTanggal(e.target.value)} />
          </label>
          <label>
            <span>Search</span>
            <input
              type="text"
              value={cari}
              onChange={(e) => setCari(e.target.value)}
              placeholder="Actor, IP, event, details…"
            />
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
                <th>Event</th>
                <th>Source</th>
                <th>Actor</th>
                <th>Status</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {loading && !data ? (
                <tr className="kosong">
                  <td colSpan={6}>Loading audit records…</td>
                </tr>
              ) : data?.rows?.length ? (
                data.rows.map((r: any) => (
                  <tr key={r.id}>
                    <td className="nowrap">{r.waktu_lokal}</td>
                    <td>
                      <span className={`lencana ${r.kls}`}>{r.label}</span>
                    </td>
                    <td>{r.sumber}</td>
                    <td>
                      {r.aktor} {r.ip && r.ip !== "-" && <span className="redup mono">({r.ip})</span>}
                    </td>
                    <td className="mono">{r.kode_http || "—"}</td>
                    <td className="teks-bungkus">{r.keterangan || r.nama_berkas || "—"}</td>
                  </tr>
                ))
              ) : (
                <tr className="kosong">
                  <td colSpan={6}>No audit entries match the current filters.</td>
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
