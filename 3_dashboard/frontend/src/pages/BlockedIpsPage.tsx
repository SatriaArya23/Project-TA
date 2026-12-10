import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { apiFetch, fmtNum } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";

export const BlockedIpsPage: React.FC = () => {
  const { user, org } = useAuth();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");

  const [ip, setIp] = useState("");
  const [durasi, setDurasi] = useState("24j");
  const [ket, setKet] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiFetch<any>("/api/blocks");
      setData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load blocked IPs.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/blocks", {
        method: "POST",
        body: { ip: ip.trim(), durasi, ket: ket.trim() },
      });
      setOkMsg(res.message);
      setIp("");
      setKet("");
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to block IP.");
    } finally {
      setBusy(false);
    }
  };

  const handleUnblock = async (cidr: string) => {
    if (!window.confirm(`Unblock ${cidr} from the firewall?`)) return;
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/blocks", {
        method: "DELETE",
        body: { cidr },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to unblock IP.");
    } finally {
      setBusy(false);
    }
  };

  const fw = data?.fw_status;

  return (
    <Layout title="Blocked IPs">
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      {user?.hak.kelola_blokir && data?.siap && (
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Manual IP / CIDR Block</h2>
            <span className="redup kecil">
              Min prefix: IPv4 /{data.prefiks_min?.[4] ?? 24} · IPv6 /{data.prefiks_min?.[6] ?? 64}
            </span>
          </div>
          <form className="blokir-baris" onSubmit={handleAdd}>
            <label>
              <span>IP Address or CIDR</span>
              <input
                type="text"
                value={ip}
                onChange={(e) => setIp(e.target.value)}
                required
                placeholder="e.g. 185.220.101.4 or 185.220.101.0/24"
              />
            </label>
            <label>
              <span>Duration</span>
              <select value={durasi} onChange={(e) => setDurasi(e.target.value)}>
                {(data.durasi_opsi || []).map((o: any) => (
                  <option key={o.kode} value={o.kode}>
                    {o.label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              <span>Reason</span>
              <input
                type="text"
                value={ket}
                onChange={(e) => setKet(e.target.value)}
                placeholder="e.g. Repeated SSH brute-force attempts"
              />
            </label>
            <button type="submit" className="utama sedang bahaya" disabled={busy}>
              Block IP
            </button>
          </form>
        </section>
      )}

      <section className="wz-card">
        <div className="wz-card-head">
          <h2>Active Firewall Blocklist</h2>
          <div className="aksi-baris">
            <span className="wz-count-pill">{fmtNum(data?.entri?.length || 0)} blocked</span>
            {fw && (
              <span className={`lencana ${fw.ok ? "ok" : "waspada"}`}>
                Firewall: {fw.ok ? "Synced" : "Pending"}
                {fw.waktu_lokal ? ` (${fw.waktu_lokal})` : ""}
              </span>
            )}
          </div>
        </div>

        <div className="gulir">
          <table>
            <thead>
              <tr>
                <th>IP / CIDR</th>
                <th>Duration</th>
                <th>Blocked At ({org.zona_label})</th>
                <th>Expires</th>
                <th>Actor</th>
                <th className="kanan">Flows (7d)</th>
                <th>Reason</th>
                {user?.hak.kelola_blokir && <th>Action</th>}
              </tr>
            </thead>
            <tbody>
              {loading && !data ? (
                <tr className="kosong">
                  <td colSpan={user?.hak.kelola_blokir ? 8 : 7}>Loading blocked IPs…</td>
                </tr>
              ) : data?.entri?.length ? (
                data.entri.map((e: any) => {
                  const singleIp = e.cidr.endsWith("/32") ? e.cidr.slice(0, -3) : e.cidr.includes("/") ? null : e.cidr;
                  return (
                    <tr key={e.cidr}>
                      <td className="mono">
                        {singleIp ? <Link to={`/ip/${encodeURIComponent(singleIp)}`}>{e.cidr}</Link> : e.cidr}
                      </td>
                      <td>
                        <span className="lencana waspada">{e.durasi_label || "Permanent"}</span>
                      </td>
                      <td className="nowrap">{e.waktu_lokal || "—"}</td>
                      <td className="nowrap">{e.kedaluwarsa_lokal || "Never"}</td>
                      <td>{e.oleh || "—"}</td>
                      <td className="kanan">{e.aliran != null ? fmtNum(e.aliran) : "—"}</td>
                      <td className="teks-bungkus">{e.keterangan || "—"}</td>
                      {user?.hak.kelola_blokir && (
                        <td>
                          <button type="button" disabled={busy} onClick={() => handleUnblock(e.cidr)}>
                            Unblock
                          </button>
                        </td>
                      )}
                    </tr>
                  );
                })
              ) : (
                <tr className="kosong">
                  <td colSpan={user?.hak.kelola_blokir ? 8 : 7}>No IP addresses are currently blocked.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </Layout>
  );
};
