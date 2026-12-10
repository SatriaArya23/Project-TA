import React, { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { apiFetch, fmtNum, fmtPct } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";

export const NearThresholdPage: React.FC = () => {
  const { user, org } = useAuth();
  const [params, setParams] = useSearchParams();
  const rentang = params.get("rentang") === "7h" ? "7h" : "24j";

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [busyIp, setBusyIp] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<any>(`/api/near-threshold?rentang=${rentang}`);
      setData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load near-threshold candidates.");
    } finally {
      setLoading(false);
    }
  }, [rentang]);

  useEffect(() => {
    load();
  }, [load]);

  const decide = async (item: any, keputusan: "anomali" | "normal") => {
    setBusyIp(item.src_ip);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/near-threshold/decide", {
        method: "POST",
        body: {
          ip: item.src_ip,
          mulai_us: item.awal_us,
          akhir_us: item.akhir_us,
          keputusan,
        },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Adaptation failed.");
    } finally {
      setBusyIp(null);
    }
  };

  const toolbar = (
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
  );

  return (
    <Layout title="Anomalies" subtitle="Near-Threshold" toolbar={toolbar}>
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Near-Threshold Triage Queue</h2>
          <span className="wz-count-pill">{fmtNum(data?.total || 0)} candidates</span>
        </div>
        <p className="catatan atas">
          Source IPs whose Dual-IF anomaly scores came close to the active threshold without triggering an alarm.
          {user?.hak.kelola_model
            ? " Administrators can immediately teach the active model to flag or whitelist the pattern in-place."
            : " Analysts can forward suspicious candidates into the Review queue."}
        </p>

        <div className="gulir atas-jarak">
          <table>
            <thead>
              <tr>
                <th>Source IP</th>
                <th>Last Seen ({org.zona_label})</th>
                <th>Top Ports</th>
                <th className="kanan">Flows</th>
                <th className="kanan">Proximity</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {loading && !data ? (
                <tr className="kosong">
                  <td colSpan={6}>Scanning near-threshold candidates…</td>
                </tr>
              ) : data?.daftar?.length ? (
                data.daftar.map((it: any) => (
                  <tr key={it.src_ip}>
                    <td className="mono">
                      <Link to={`/ip/${encodeURIComponent(it.src_ip)}`}>{it.src_ip}</Link>{" "}
                      {it.diblokir && <span className="lencana mati">Blocked</span>}
                    </td>
                    <td className="nowrap">{it.akhir_lokal}</td>
                    <td className="mono">
                      {(it.port || []).map(([p, c]: [number, number]) => `${p} (${c})`).join(", ") || "—"}
                    </td>
                    <td className="kanan">{fmtNum(it.aliran)}</td>
                    <td className="kanan">
                      <span className="lencana waspada">{fmtPct(it.dekat, 1)}</span>
                    </td>
                    <td>
                      <div className="aksi-hampir">
                        {user?.hak.kelola_model ? (
                          <>
                            <button
                              type="button"
                              className="tombol-anomali"
                              disabled={busyIp === it.src_ip}
                              onClick={() => decide(it, "anomali")}
                            >
                              Confirm Anomaly
                            </button>
                            <button
                              type="button"
                              className="tombol-normal"
                              disabled={busyIp === it.src_ip}
                              onClick={() => decide(it, "normal")}
                            >
                              Mark Normal
                            </button>
                          </>
                        ) : (
                          <Link
                            className="tombol"
                            to={`/reviews?ip=${encodeURIComponent(it.src_ip)}&jenis=lolos&mulai=${encodeURIComponent(it.isi_mulai)}&akhir=${encodeURIComponent(it.isi_akhir)}`}
                          >
                            Submit Review
                          </Link>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <tr className="kosong">
                  <td colSpan={6}>No near-threshold candidates found in the last {data?.nama_rentang || "24 hours"}.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </Layout>
  );
};
