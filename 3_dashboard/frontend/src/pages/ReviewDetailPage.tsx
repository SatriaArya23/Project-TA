import React, { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { apiFetch, fmtDec, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";

export const ReviewDetailPage: React.FC = () => {
  const { id = "" } = useParams();
  const { user, org } = useAuth();

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [closeNote, setCloseNote] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<any>(`/api/reviews/${encodeURIComponent(id)}`);
      setData(res);
    } catch (e: any) {
      setError(e?.message || "Review report not found.");
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  const handleRecheck = async () => {
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      await apiFetch(`/api/reviews/${encodeURIComponent(id)}/recheck`, { method: "POST" });
      setOkMsg("Review re-evaluated against the latest active model.");
      await load();
    } catch (e: any) {
      setError(e?.message || "Re-evaluation failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleApply = async (modeTerapkan: "" | "anomali" | "normal") => {
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>(`/api/reviews/${encodeURIComponent(id)}/apply`, {
        method: "POST",
        body: { mode_terapkan: modeTerapkan },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Adaptation apply failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleClose = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>(`/api/reviews/${encodeURIComponent(id)}/close`, {
        method: "POST",
        body: { catatan: closeNote },
      });
      setOkMsg(res.message);
      setCloseNote("");
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to resolve review.");
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) {
    return (
      <Layout title="Review" subtitle={`#${id}`}>
        <section className="wz-card">
          <p className="redup">Loading review details…</p>
        </section>
      </Layout>
    );
  }

  if (!data) {
    return (
      <Layout title="Review" subtitle={`#${id}`}>
        <p className="galat">{error || "Review not found."}</p>
        <p>
          <Link className="tombol" to="/reviews">
            ← Back to Review Queue
          </Link>
        </p>
      </Layout>
    );
  }

  const r = data.review;
  const h = data.hasil;

  return (
    <Layout title="Review" subtitle={`#${r.id}`}>
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      <section className="model-kepala">
        <div>
          <h2>
            Review #{r.id} ·{" "}
            <span className="mono">
              <Link to={`/ip/${encodeURIComponent(r.src_ip)}`}>{r.src_ip}</Link>
            </span>{" "}
            <span className={`lencana status-${r.status}`}>{r.status_label}</span>
          </h2>
          <p className="catatan">
            Window: {r.mulai_lokal} → {r.akhir_lokal} ({org.zona_label}) · Reported by {r.pelapor}
          </p>
        </div>
        <div className="aksi-bar-atas">
          <button type="button" disabled={busy} onClick={handleRecheck}>
            Re-evaluate
          </button>
          <Link className="tombol-sekunder" to="/reviews">
            ← Back to Queue
          </Link>
        </div>
      </section>

      <div className="wz-grid-2">
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Report Metadata</h2>
          </div>
          <dl className="detail">
            <dt>Report Type</dt>
            <dd>{r.jenis === "lolos" ? "Missed Attack" : "False Alarm"}</dd>
            <dt>Source IP</dt>
            <dd className="mono">{r.src_ip}</dd>
            <dt>Reporter</dt>
            <dd>{r.pelapor}</dd>
            <dt>Submitted</dt>
            <dd>{r.dibuat_lokal}</dd>
            <dt>Notes</dt>
            <dd>{r.keterangan || "—"}</dd>
            {r.selesai_lokal && (
              <>
                <dt>Resolved At</dt>
                <dd>{r.selesai_lokal}</dd>
                <dt>Resolution Note</dt>
                <dd>{r.catatan_selesai || "—"}</dd>
              </>
            )}
          </dl>
        </section>

        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Re-evaluation Result</h2>
          </div>
          {h ? (
            <dl className="detail">
              <dt>Status</dt>
              <dd>
                <span className={`lencana status-${h.status}`}>{r.status_label}</span>
              </dd>
              <dt>Matching Flows</dt>
              <dd>{fmtNum(h.jumlah_aliran ?? h.total_aliran ?? 0)}</dd>
              <dt>Currently Flagged</dt>
              <dd>{fmtNum(h.terdeteksi ?? h.jumlah_anomali ?? 0)}</dd>
              {h.maks_a != null && (
                <>
                  <dt>Peak IF-Flow</dt>
                  <dd className="mono">{fmtDec(h.maks_a)}</dd>
                </>
              )}
              {h.maks_c != null && (
                <>
                  <dt>Peak IF-Agg</dt>
                  <dd className="mono">{fmtDec(h.maks_c)}</dd>
                </>
              )}
              {h.usulan && (
                <>
                  <dt>Suggested Threshold</dt>
                  <dd className="mono">
                    Model {h.usulan.model}: {fmtDec(h.usulan.ambang_baru)}
                  </dd>
                </>
              )}
            </dl>
          ) : (
            <p className="redup">No re-evaluation details stored yet.</p>
          )}
        </section>
      </div>

      {user?.hak.kelola_model && r.status !== "selesai" && (
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Administrator Actions</h2>
          </div>
          <div className="aksi-baris">
            {data.katalog_siap && (
              <>
                <button
                  type="button"
                  className="tombol-anomali"
                  disabled={busy}
                  onClick={() => handleApply("anomali")}
                >
                  Apply Anomaly Adaptation Now
                </button>
                <button
                  type="button"
                  className="tombol-normal"
                  disabled={busy}
                  onClick={() => handleApply("normal")}
                >
                  Apply Normal Adaptation Now
                </button>
              </>
            )}
          </div>

          <form className="formulir atas-jarak" onSubmit={handleClose}>
            <label>
              <span>Or mark resolved without model changes</span>
              <input
                type="text"
                className="penuh"
                value={closeNote}
                onChange={(e) => setCloseNote(e.target.value)}
                placeholder="Optional resolution note…"
              />
            </label>
            <div className="aksi-form">
              <button type="submit" disabled={busy}>
                Mark Resolved
              </button>
            </div>
          </form>
        </section>
      )}
    </Layout>
  );
};
