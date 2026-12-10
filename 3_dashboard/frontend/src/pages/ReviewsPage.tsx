import React, { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { apiFetch, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";

export const ReviewsPage: React.FC = () => {
  const { user, org } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();

  const [jenis, setJenis] = useState<"lolos" | "palsu">(params.get("jenis") === "palsu" ? "palsu" : "lolos");
  const [ip, setIp] = useState(params.get("ip") || "");
  const [mulai, setMulai] = useState(params.get("mulai") || "");
  const [akhir, setAkhir] = useState(params.get("akhir") || "");
  const [ket, setKet] = useState("");

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<any>("/api/reviews");
      setData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load reviews.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError("");
    try {
      const res = await apiFetch<{ id: number }>("/api/reviews", {
        method: "POST",
        body: { jenis, ip: ip.trim(), mulai, akhir, ket },
      });
      navigate(`/reviews/${res.id}`);
    } catch (e: any) {
      setError(e?.message || "Failed to submit review.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Layout title="Review">
      {error && <p className="galat">{error}</p>}

      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Submit Traffic Review Report</h2>
        </div>
        <form className="formulir" onSubmit={handleSubmit}>
          <fieldset className="pilihan">
            <label>
              <input
                type="radio"
                name="jenis"
                value="lolos"
                checked={jenis === "lolos"}
                onChange={() => setJenis("lolos")}
              />
              Missed Attack (should be flagged as anomaly)
            </label>
            <label>
              <input
                type="radio"
                name="jenis"
                value="palsu"
                checked={jenis === "palsu"}
                onChange={() => setJenis("palsu")}
              />
              False Alarm (legitimate traffic flagged by mistake)
            </label>
          </fieldset>

          <div className="baris baris-3">
            <label>
              <span>Source IP</span>
              <input
                type="text"
                value={ip}
                onChange={(e) => setIp(e.target.value)}
                required
                placeholder="e.g. 185.220.101.4"
              />
            </label>
            <label>
              <span>Start Time ({org.zona_label})</span>
              <input type="datetime-local" value={mulai} onChange={(e) => setMulai(e.target.value)} required />
            </label>
            <label>
              <span>End Time ({org.zona_label})</span>
              <input type="datetime-local" value={akhir} onChange={(e) => setAkhir(e.target.value)} required />
            </label>
          </div>

          <label>
            <span>Notes (optional)</span>
            <input
              type="text"
              className="penuh"
              value={ket}
              onChange={(e) => setKet(e.target.value)}
              placeholder="Explain why this traffic is an attack or benign activity"
            />
          </label>

          <div className="aksi-form">
            <button type="submit" className="utama sedang" disabled={submitting}>
              {submitting ? "Evaluating…" : "Submit & Re-evaluate"}
            </button>
          </div>
        </form>
      </section>

      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Review Queue</h2>
          <div className="aksi-baris">
            <span className="wz-count-pill">{fmtNum(data?.rows?.length || 0)} reports</span>
            {user?.hak.putuskan && (data?.antre || 0) > 0 && (
              <a className="tombol-sekunder" href="/api/reviews/export.json">
                Export Retraining JSON ({data.antre})
              </a>
            )}
          </div>
        </div>

        <div className="gulir">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Submitted ({org.zona_label})</th>
                <th>Type</th>
                <th>Source IP</th>
                <th>Reporter</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {loading && !data ? (
                <tr className="kosong">
                  <td colSpan={7}>Loading review queue…</td>
                </tr>
              ) : data?.rows?.length ? (
                data.rows.map((r: any) => (
                  <tr key={r.id}>
                    <td className="mono">#{r.id}</td>
                    <td className="nowrap">{r.dibuat_lokal}</td>
                    <td>
                      <span className={`lencana ${r.jenis === "lolos" ? "mati" : "waspada"}`}>
                        {r.jenis === "lolos" ? "Missed Attack" : "False Alarm"}
                      </span>
                    </td>
                    <td className="mono">
                      <Link to={`/ip/${encodeURIComponent(r.src_ip)}`}>{r.src_ip}</Link>
                    </td>
                    <td>{r.pelapor}</td>
                    <td>
                      <span className={`lencana status-${r.status}`}>{r.status_label}</span>
                    </td>
                    <td>
                      <Link className="tombol" to={`/reviews/${r.id}`}>
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))
              ) : (
                <tr className="kosong">
                  <td colSpan={7}>No traffic review reports submitted yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </Layout>
  );
};
