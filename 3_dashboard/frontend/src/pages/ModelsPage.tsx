import React, { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { apiFetch, apiUpload, fmtDec, fmtNum, fmtPct, fmtSize } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout } from "../components/Layout";
import { ScoreThresholdChart } from "../components/ScoreThresholdChart";

export const ModelsPage: React.FC = () => {
  const { user, org } = useAuth();
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "katalog" || params.get("tab") === "ambang" ? params.get("tab")! : "ringkas";

  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [busy, setBusy] = useState(false);

  const [modePick, setModePick] = useState("A+C");
  const [contA, setContA] = useState("");
  const [contC, setContC] = useState("");
  const [thrAlasan, setThrAlasan] = useState("");

  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [upNama, setUpNama] = useState("");
  const [upVersi, setUpVersi] = useState("");
  const [upAlasan, setUpAlasan] = useState("");
  const [upSha, setUpSha] = useState("");
  const [upAktifkan, setUpAktifkan] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadPct, setUploadPct] = useState(0);
  const [uploadMsg, setUploadMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const reqSeqRef = useRef(0);
  const [renameState, setRenameState] = useState<Record<string, { nama: string; versi: string }>>({});

  const load = useCallback(async (silent = false) => {
    const seq = ++reqSeqRef.current;
    if (!silent) {
      setLoading(true);
      setError("");
    }
    try {
      const res = await apiFetch<any>("/api/models");
      if (seq !== reqSeqRef.current) return;
      setData(res);
      if (!silent) {
        setModePick(res.mode_aktif || "A+C");
        if (res.info?.A?.contamination != null) {
          setContA((res.info.A.contamination * 100).toFixed(2));
        }
        if (res.info?.C?.contamination != null) {
          setContC((res.info.C.contamination * 100).toFixed(2));
        }
      }
    } catch (e: any) {
      if (seq !== reqSeqRef.current) return;
      if (!silent) {
        setError(e?.message || "Failed to load model catalog.");
      }
    } finally {
      if (!silent && seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    load(false);
  }, [load]);

  const impStatus = data?.status_impor?.status;
  useEffect(() => {
    if (impStatus !== "menunggu" && impStatus !== "memproses") return;
    const id = window.setInterval(() => {
      if (!document.hidden) load(true);
    }, 2000);
    return () => window.clearInterval(id);
  }, [impStatus, load]);

  const canManage = Boolean(user?.hak.kelola_model);

  const saveMode = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/models/mode", {
        method: "POST",
        body: { mode: modePick },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to update detection mode.");
    } finally {
      setBusy(false);
    }
  };

  const activateModel = async (versi: string) => {
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/models/activate", {
        method: "POST",
        body: { versi },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to activate model.");
    } finally {
      setBusy(false);
    }
  };

  const deleteModel = async (versi: string, label: string) => {
    if (!window.confirm(`Delete model ${label} from the catalog?`)) return;
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>(`/api/models/${encodeURIComponent(versi)}`, {
        method: "DELETE",
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to delete model.");
    } finally {
      setBusy(false);
    }
  };

  const submitRename = async (e: React.FormEvent, versi: string, defNama: string, defVersi: string) => {
    e.preventDefault();
    const cur = renameState[versi] || { nama: defNama, versi: defVersi };
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/models/rename", {
        method: "POST",
        body: { versi, nama: cur.nama, versi_label: cur.versi },
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to rename model.");
    } finally {
      setBusy(false);
    }
  };

  const saveThresholds = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/models/thresholds", {
        method: "POST",
        body: { cont_a: contA, cont_c: contC, alasan: thrAlasan },
      });
      setOkMsg(res.message);
      setThrAlasan("");
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to update thresholds.");
    } finally {
      setBusy(false);
    }
  };

  const deleteRule = async (ruleId: string) => {
    if (!window.confirm(`Remove adaptation rule ${ruleId} from the active model?`)) return;
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>(`/api/models/rules/${encodeURIComponent(ruleId)}`, {
        method: "DELETE",
      });
      setOkMsg(res.message);
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to remove adaptation rule.");
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile) {
      const msg = "Select a model file first.";
      setError(msg);
      setUploadMsg({ kind: "err", text: msg });
      return;
    }
    if (uploadFile.size <= 0) {
      const msg = "Selected model file is empty (0 bytes).";
      setError(msg);
      setUploadMsg({ kind: "err", text: msg });
      return;
    }
    const maksBytes = (data?.maks_mb || 50) * 1024 * 1024;
    if (uploadFile.size > maksBytes) {
      const msg = `Selected file (${fmtSize(uploadFile.size)}) exceeds the ${data?.maks_mb || 50} MB limit.`;
      setError(msg);
      setUploadMsg({ kind: "err", text: msg });
      return;
    }
    setBusy(true);
    setUploading(true);
    setUploadPct(0);
    setUploadMsg(null);
    setError("");
    setOkMsg("");
    try {
      const fd = new FormData();
      fd.append("berkas", uploadFile);
      fd.append("nama", upNama);
      fd.append("versi_label", upVersi);
      fd.append("alasan", upAlasan);
      fd.append("sha256", upSha);
      fd.append("aktifkan", upAktifkan ? "true" : "false");
      const res = await apiUpload<{ message: string }>("/api/models/upload", fd, (pct) => setUploadPct(pct));
      setUploadPct(100);
      setOkMsg(res.message);
      setUploadMsg({ kind: "ok", text: res.message });
      setUploadFile(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
      setUpNama("");
      setUpVersi("");
      setUpAlasan("");
      setUpSha("");
      setUpAktifkan(false);
      await load(true);
    } catch (e: any) {
      const msg = e?.message || "Upload failed.";
      setError(msg);
      setUploadMsg({ kind: "err", text: msg });
    } finally {
      setUploading(false);
      setBusy(false);
    }
  };

  const dismissImportStatus = async () => {
    try {
      await apiFetch("/api/models/import-status", { method: "DELETE" });
      await load(true);
    } catch {
      /* ignore */
    }
  };

  const info = data?.info;
  const subLabel = tab === "katalog" ? "Catalog & Upload" : tab === "ambang" ? "Thresholds & Rules" : "Overview & Mode";

  return (
    <Layout title="Models" subtitle={subLabel}>
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      <div className="wz-page-tabs" role="tablist">
        <button
          type="button"
          className={tab === "ringkas" ? "aktif" : ""}
          onClick={() => setParams({ tab: "ringkas" })}
        >
          Overview &amp; Mode
        </button>
        <button
          type="button"
          className={tab === "katalog" ? "aktif" : ""}
          onClick={() => setParams({ tab: "katalog" })}
        >
          {canManage ? "Catalog & Upload" : "Model Catalog"}
        </button>
        <button
          type="button"
          className={tab === "ambang" ? "aktif" : ""}
          onClick={() => setParams({ tab: "ambang" })}
        >
          Thresholds &amp; Rules
        </button>
      </div>

      {loading && !data ? (
        <section className="wz-card">
          <p className="redup">Loading model telemetry…</p>
        </section>
      ) : (
        <>
          {tab === "ringkas" && (
            <>
              {info && (
                <section className="wz-card model-hero">
                  <div className="model-hero-atas">
                    <div className="model-hero-identitas">
                      <div className="model-hero-judul">
                        <h2>{info.nama || "FlowGuard Dual-IF"}</h2>
                        <span className="lencana model">{info.versi_label || "v1.0"}</span>
                        <span className={`lencana ${data.sinkron ? "ok" : "waspada"}`}>
                          {data.sinkron ? "Synchronized" : "Reloading engine…"}
                        </span>
                      </div>
                      <div className="model-meta-bar">
                        <span>
                          <strong>Mode:</strong> {data.mode_label}
                        </span>
                        <span>
                          <strong>Adaptations:</strong> {fmtNum((data.aturan_aktif || []).length)}
                        </span>
                        {info.jumlah_aliran_latih ? (
                          <span>
                            <strong>Training Flows:</strong> {fmtNum(info.jumlah_aliran_latih)}
                          </span>
                        ) : null}
                      </div>
                    </div>
                  </div>

                  <div className="submodel-grid">
                    <div className={`submodel-box${data.mode_aktif === "C" ? " nonaktif" : ""}`}>
                      <div className="submodel-kepala">
                        <span className="submodel-nama">IF-Flow (Model A)</span>
                        <span className={`lencana ${data.mode_aktif === "C" ? "netral" : "ok"}`}>
                          {data.mode_aktif === "C" ? "Disabled" : "Active"}
                        </span>
                      </div>
                      <dl className="submodel-metrik">
                        <div>
                          <dt>Features</dt>
                          <dd>68 per-flow</dd>
                        </div>
                        <div>
                          <dt>Contamination</dt>
                          <dd>{info.A?.contamination != null ? fmtPct(info.A.contamination) : "—"}</dd>
                        </div>
                        <div>
                          <dt>Threshold</dt>
                          <dd className="mono">{fmtDec(info.A?.ambang)}</dd>
                        </div>
                      </dl>
                    </div>

                    <div className={`submodel-box${data.mode_aktif === "A" ? " nonaktif" : ""}`}>
                      <div className="submodel-kepala">
                        <span className="submodel-nama">IF-Agg (Model C)</span>
                        <span className={`lencana ${data.mode_aktif === "A" ? "netral" : "ok"}`}>
                          {data.mode_aktif === "A" ? "Disabled" : "Active"}
                        </span>
                      </div>
                      <dl className="submodel-metrik">
                        <div>
                          <dt>Features</dt>
                          <dd>7 IP window</dd>
                        </div>
                        <div>
                          <dt>Contamination</dt>
                          <dd>{info.C?.contamination != null ? fmtPct(info.C.contamination) : "—"}</dd>
                        </div>
                        <div>
                          <dt>Threshold</dt>
                          <dd className="mono">{fmtDec(info.C?.ambang)}</dd>
                        </div>
                      </dl>
                    </div>
                  </div>
                </section>
              )}

              {/* Anomaly Decision Threshold Coordinate Map (0-100) */}
              <section className="wz-card">
                <div className="wz-card-head">
                  <div>
                    <h2>Anomaly Classification Threshold Map</h2>
                    <p className="catatan">
                      Real-time IP scores mapped to the 0–100 anomaly index (0–59.9 Normal · 60–79.9 Medium · 80–100 High). Click any IP point to inspect its detailed score trajectory.
                    </p>
                  </div>
                  <Link className="tombol-sekunder" to="/observed-ips">
                    All Observed IPs →
                  </Link>
                </div>
                <ScoreThresholdChart
                  mode="model"
                  skala={data?.peta_skor?.skala}
                  points={data?.peta_skor?.titik_ip || []}
                  ariaLabel="Model anomaly decision boundary and observed IP score map"
                  emptyText="No scored IPs recorded yet. Scores will appear as traffic is inspected."
                />
              </section>

              {/* Model Performance & Validation Metrics */}
              {data?.evaluasi_ringkas && (
                <section className="wz-card">
                  <div className="wz-card-head">
                    <h2>Model Performance &amp; Operational Telemetry</h2>
                    {data.evaluasi_ringkas.benchmark && (
                      <span className="lencana netral">CIC-IDS2017 Benchmark</span>
                    )}
                  </div>

                  {data.evaluasi_ringkas.benchmark && (
                    <>
                      <div className="eval-grid">
                        {(data.evaluasi_ringkas.benchmark.primary || []).map((m: any) => (
                          <div key={m.label} className="eval-kpi">
                            <span className="eval-kpi-label">{m.label}</span>
                            <strong className="eval-kpi-val mono">{m.value}</strong>
                            <span className="eval-kpi-hint">{m.hint}</span>
                          </div>
                        ))}
                      </div>

                      {data.evaluasi_ringkas.benchmark.per_attack?.length > 0 && (
                        <div className="eval-attack-strip">
                          <span className="eval-attack-title">Attack Recall Breakdown</span>
                          <div className="eval-attack-pills">
                            {data.evaluasi_ringkas.benchmark.per_attack.map((a: any) => (
                              <span key={a.label} className="eval-attack-pill">
                                <span>{a.label}</span>
                                <strong className="mono">{a.value}</strong>
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                      <p className="catatan">{data.evaluasi_ringkas.benchmark.note}</p>
                    </>
                  )}

                  {data.evaluasi_ringkas.operational && (
                    <div className="eval-ops-strip">
                      <div className="eval-ops-item">
                        <span>Total Flows Scored</span>
                        <strong className="mono">{fmtNum(data.evaluasi_ringkas.operational.total_flows)}</strong>
                      </div>
                      <div className="eval-ops-item ok">
                        <span>Normal Flows</span>
                        <strong className="mono">{fmtNum(data.evaluasi_ringkas.operational.normal_flows)}</strong>
                      </div>
                      <div className="eval-ops-item waspada">
                        <span>Medium Anomaly</span>
                        <strong className="mono">{fmtNum(data.evaluasi_ringkas.operational.medium_flows)}</strong>
                      </div>
                      <div className="eval-ops-item mati">
                        <span>High Anomaly</span>
                        <strong className="mono">{fmtNum(data.evaluasi_ringkas.operational.high_flows)}</strong>
                      </div>
                      <div className="eval-ops-item">
                        <span>Observed IPs (Normal / Anomalous)</span>
                        <strong className="mono">
                          {fmtNum(data.evaluasi_ringkas.operational.normal_ips)} /{" "}
                          {fmtNum(data.evaluasi_ringkas.operational.anomalous_ips)}
                        </strong>
                      </div>
                    </div>
                  )}
                </section>
              )}

              <section className="wz-card">
                <div className="wz-card-head">
                  <h2>Detection Mode</h2>
                </div>
                <form className="model-form" onSubmit={saveMode}>
                  <div className="mode-opsi">
                    {(data?.mode_opsi || []).map((opt: any) => (
                      <label key={opt.kode} className={`mode-kartu${modePick === opt.kode ? " terpilih" : ""}`}>
                        <input
                          type="radio"
                          name="mode"
                          value={opt.kode}
                          checked={modePick === opt.kode}
                          disabled={!canManage || busy}
                          onChange={() => setModePick(opt.kode)}
                        />
                        <span className="mode-isi">
                          <span className="mode-judul">{opt.judul}</span>
                          <span className="mode-ket">{opt.ket}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                  {canManage && data?.siap && (
                    <div className="aksi-form akhir">
                      <button type="submit" className="utama sedang" disabled={busy}>
                        Save Detection Mode
                      </button>
                    </div>
                  )}
                </form>
              </section>

              {/* Model Evolution Log (Castle Architecture) */}
              <section className="wz-card">
                <div className="wz-card-head">
                  <h2>Model Evolution Log</h2>
                  <span className="wz-count-pill">{fmtNum((data?.evolusi_aktif || []).length)} upgrades</span>
                </div>
                <div className="gulir">
                  <table>
                    <thead>
                      <tr>
                        <th>Version</th>
                        <th>Time ({org.zona_label})</th>
                        <th>Change</th>
                        <th>Actor</th>
                        <th>Summary</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data?.evolusi_aktif?.length ? (
                        data.evolusi_aktif.map((ev: any, idx: number) => (
                          <tr key={idx}>
                            <td>
                              <span className="lencana model">{ev.versi_label || "—"}</span>
                            </td>
                            <td className="nowrap">{ev.waktu_lokal || "—"}</td>
                            <td>
                              <span className="lencana netral">{ev.jenis || "upgrade"}</span>
                            </td>
                            <td>{ev.oleh || "system"}</td>
                            <td className="teks-bungkus">{ev.ringkas || "—"}</td>
                          </tr>
                        ))
                      ) : (
                        <tr className="kosong">
                          <td colSpan={5}>
                            No in-place upgrades recorded yet. Adaptations and threshold updates will be tracked here.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}

          {tab === "katalog" && (
            <>
              <section className="wz-card">
                <div className="wz-card-head">
                  <h2>Model Catalog</h2>
                  <span className="wz-count-pill">{fmtNum((data?.daftar_model || []).length)} models</span>
                </div>
                <div className="gulir">
                  <table>
                    <thead>
                      <tr>
                        <th>Model</th>
                        <th>Version</th>
                        <th>Status</th>
                        <th className="kanan">Rules</th>
                        <th className="kanan">Flows</th>
                        <th className="kanan">Flagged</th>
                        <th>Notes</th>
                        {canManage && <th>Actions</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {data?.daftar_model?.length ? (
                        data.daftar_model.map((m: any) => {
                          const rs = renameState[m.versi] || { nama: m.nama, versi: m.versi_label };
                          return (
                            <tr key={m.versi} className={m.aktif ? "baris-aktif" : ""}>
                              <td className="tebal">{m.nama}</td>
                              <td>
                                <span className="lencana model">{m.versi_label}</span>
                              </td>
                              <td>
                                {m.aktif ? (
                                  <span className="lencana ok">Active</span>
                                ) : (
                                  <span className="lencana netral">Stored</span>
                                )}
                              </td>
                              <td className="kanan">{fmtNum(m.jumlah_adaptasi)}</td>
                              <td className="kanan">{fmtNum(m.aliran)}</td>
                              <td className="kanan">{fmtNum(m.ditandai)}</td>
                              <td className="teks-bungkus">{m.alasan}</td>
                              {canManage && (
                                <td>
                                  <div className="aksi-baris">
                                    {!m.aktif && m.dalam_katalog && (
                                      <button type="button" disabled={busy} onClick={() => activateModel(m.versi)}>
                                        Activate
                                      </button>
                                    )}
                                    {m.dalam_katalog && (
                                      <details className="nama-popover">
                                        <summary>Rename</summary>
                                        <form
                                          className="nama-popover-form"
                                          onSubmit={(e) => submitRename(e, m.versi, m.nama, m.versi_label)}
                                        >
                                          <input
                                            type="text"
                                            value={rs.nama}
                                            onChange={(e) =>
                                              setRenameState((prev) => ({
                                                ...prev,
                                                [m.versi]: { ...rs, nama: e.target.value },
                                              }))
                                            }
                                            placeholder="Model name"
                                            required
                                          />
                                          <input
                                            type="text"
                                            className="versi-input"
                                            value={rs.versi}
                                            onChange={(e) =>
                                              setRenameState((prev) => ({
                                                ...prev,
                                                [m.versi]: { ...rs, versi: e.target.value },
                                              }))
                                            }
                                            placeholder="v1.0"
                                          />
                                          <button type="submit" disabled={busy}>
                                            Save
                                          </button>
                                        </form>
                                      </details>
                                    )}
                                    {!m.aktif && m.dalam_katalog && (
                                      <button
                                        type="button"
                                        className="bahaya"
                                        disabled={busy}
                                        onClick={() => deleteModel(m.versi, `${m.nama} (${m.versi_label})`)}
                                      >
                                        Delete
                                      </button>
                                    )}
                                  </div>
                                </td>
                              )}
                            </tr>
                          );
                        })
                      ) : (
                        <tr className="kosong">
                          <td colSpan={canManage ? 8 : 7}>No models registered yet.</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              {canManage && data?.siap && (
                <section className="wz-card">
                  <div className="wz-card-head">
                    <h2>Upload New Model</h2>
                    <span className="redup kecil">Max {data.maks_mb} MB</span>
                  </div>
                  <p className="redup kecil">
                    Supports FlowGuard Dual-IF scikit-learn packages: <code>.joblib</code>, <code>.pkl</code>,{" "}
                    <code>.pickle</code>, <code>.sav</code>, <code>.cpkl</code>, <code>.cloudpickle</code>, compressed (
                    <code>.gz</code>, <code>.bz2</code>, <code>.xz</code>, <code>.lzma</code>), or archives (
                    <code>.zip</code>, <code>.tar.gz</code>, <code>.tgz</code>).
                  </p>
                  {data?.status_impor && (
                    data.status_impor.status === "gagal" ? (
                      <div className="galat unggah-status-bar">
                        <span>
                          Import failed ({data.status_impor.nama}): {data.status_impor.pesan}
                        </span>
                        <button type="button" className="kecil" onClick={dismissImportStatus}>
                          Dismiss
                        </button>
                      </div>
                    ) : data.status_impor.status === "berhasil" ? (
                      <div className="unggah-status-bar">
                        <span className="lencana ok">Imported</span>
                        <span className="redup kecil">
                          {data.status_impor.nama}: {data.status_impor.pesan}
                        </span>
                        <button type="button" className="kecil" onClick={dismissImportStatus}>
                          Dismiss
                        </button>
                      </div>
                    ) : (
                      <p className="catatan">
                        Validating {data.status_impor.nama}… {data.status_impor.pesan}
                      </p>
                    )
                  )}
                  <form className="model-form" onSubmit={handleUpload}>
                    <label>
                      <span className="lbl-judul">Model Package</span>
                      <input
                        ref={fileInputRef}
                        type="file"
                        className="unggah-berkas"
                        accept=".joblib,.pkl,.pickle,.sav,.cpkl,.cloudpickle,.gz,.bz2,.xz,.lzma,.zip,.tgz"
                        onChange={(e) => {
                          setUploadFile(e.target.files?.[0] || null);
                          setUploadMsg(null);
                        }}
                      />
                      {uploadFile && (
                        <span className="redup kecil">
                          Selected: {uploadFile.name} ({fmtSize(uploadFile.size)})
                        </span>
                      )}
                    </label>
                    <div className="model-form-grid">
                      <label>
                        <span>Display Name</span>
                        <input
                          type="text"
                          value={upNama}
                          onChange={(e) => setUpNama(e.target.value)}
                          placeholder="e.g. FlowGuard Dual-IF"
                        />
                      </label>
                      <label>
                        <span>Version Label</span>
                        <input
                          type="text"
                          value={upVersi}
                          onChange={(e) => setUpVersi(e.target.value)}
                          placeholder="e.g. v2.0"
                        />
                      </label>
                    </div>
                    <label>
                      <span>Release Notes</span>
                      <input
                        type="text"
                        value={upAlasan}
                        onChange={(e) => setUpAlasan(e.target.value)}
                        placeholder="e.g. Retrained on 14-day production baseline"
                      />
                    </label>
                    <details className="opsi-lanjutan">
                      <summary>Optional SHA-256 checksum verification</summary>
                      <div className="opsi-lanjutan-isi">
                        <input
                          type="text"
                          value={upSha}
                          onChange={(e) => setUpSha(e.target.value)}
                          placeholder="64-character hex SHA-256"
                        />
                      </div>
                    </details>
                    <label className="cek-baris">
                      <input
                        type="checkbox"
                        checked={upAktifkan}
                        onChange={(e) => setUpAktifkan(e.target.checked)}
                      />
                      <span>Activate immediately after validation passes</span>
                    </label>
                    {uploading && (
                      <div className="unggah-progres-box">
                        <progress className="unggah-progres" max={100} value={uploadPct} />
                        <span className="redup kecil">
                          Uploading {uploadFile?.name || "model"} ({uploadPct}%)… Keep this tab open until upload completes.
                        </span>
                      </div>
                    )}
                    {uploadMsg && (
                      <p className={uploadMsg.kind === "err" ? "galat" : "berhasil"}>{uploadMsg.text}</p>
                    )}
                    <div className="aksi-form akhir">
                      <button type="submit" className="utama sedang" disabled={busy}>
                        {uploading ? `Uploading ${uploadPct}%…` : "Upload & Validate Model"}
                      </button>
                    </div>
                  </form>
                </section>
              )}
            </>
          )}

          {tab === "ambang" && (
            <>
              <section className="wz-card">
                <div className="wz-card-head">
                  <h2>Contamination Threshold Tuning (In-Place Upgrade)</h2>
                </div>
                <p className="catatan atas">
                  Adjusting contamination updates the active model’s thresholds in-place and records an upgrade in the
                  Model Evolution Log. Valid range:{" "}
                  <strong>
                    {fmtPct(data?.batas_min, 2)} – {fmtPct(data?.batas_maks, 1)}
                  </strong>
                  .
                </p>
                <form className="model-form atas-jarak" onSubmit={saveThresholds}>
                  <div className="model-form-grid">
                    <label>
                      <span>IF-Flow Contamination (%)</span>
                      <input
                        type="text"
                        value={contA}
                        onChange={(e) => setContA(e.target.value)}
                        disabled={!canManage || busy}
                        placeholder="e.g. 0.50"
                      />
                    </label>
                    <label>
                      <span>IF-Agg Contamination (%)</span>
                      <input
                        type="text"
                        value={contC}
                        onChange={(e) => setContC(e.target.value)}
                        disabled={!canManage || busy}
                        placeholder="e.g. 0.50"
                      />
                    </label>
                  </div>
                  <label>
                    <span>Reason / Change Note</span>
                    <input
                      type="text"
                      value={thrAlasan}
                      onChange={(e) => setThrAlasan(e.target.value)}
                      disabled={!canManage || busy}
                      placeholder="e.g. Tighten IF-Agg threshold to reduce false positives"
                    />
                  </label>
                  {canManage && data?.siap && (
                    <div className="aksi-form akhir">
                      <button type="submit" className="utama sedang" disabled={busy}>
                        Apply Threshold Upgrade
                      </button>
                    </div>
                  )}
                </form>
              </section>

              <section className="wz-card">
                <div className="wz-card-head">
                  <h2>Active Online Adaptation Rules</h2>
                  <span className="wz-count-pill">{fmtNum((data?.aturan_aktif || []).length)} rules</span>
                </div>
                <div className="gulir">
                  <table>
                    <thead>
                      <tr>
                        <th>Rule ID</th>
                        <th>Label</th>
                        <th>Match Mode</th>
                        <th>Created ({org.zona_label})</th>
                        <th>Actor</th>
                        <th>Notes</th>
                        {canManage && <th>Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {data?.aturan_aktif?.length ? (
                        data.aturan_aktif.map((a: any) => (
                          <tr key={a.id}>
                            <td className="mono">{a.id}</td>
                            <td>
                              <span className={`lencana ${a.label === "anomali" ? "mati" : "ok"}`}>
                                {a.label === "anomali" ? "ANOMALY" : "NORMAL"}
                              </span>
                            </td>
                            <td className="mono">{a.mode_cocok || "prototype"}</td>
                            <td className="nowrap">{a.dibuat_lokal || "—"}</td>
                            <td>{a.oleh || "—"}</td>
                            <td className="teks-bungkus">{a.catatan || "—"}</td>
                            {canManage && (
                              <td>
                                <button
                                  type="button"
                                  className="bahaya"
                                  disabled={busy}
                                  onClick={() => deleteRule(a.id)}
                                >
                                  Remove
                                </button>
                              </td>
                            )}
                          </tr>
                        ))
                      ) : (
                        <tr className="kosong">
                          <td colSpan={canManage ? 7 : 6}>
                            No online adaptation rules active on this model yet.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}
        </>
      )}
    </Layout>
  );
};
