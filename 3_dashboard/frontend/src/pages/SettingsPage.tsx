import React, { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiFetch } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout, UserAvatar } from "../components/Layout";
import { PasswordInput } from "../components/PasswordInput";
import { ProfileContent } from "./ProfilePage";

type TabKey = "org" | "notif" | "users" | "profil";

export const SettingsPage: React.FC = () => {
  const { user, refreshAuth } = useAuth();
  const [params, setParams] = useSearchParams();
  const rawTab = params.get("tab") || "org";
  const tab: TabKey = rawTab === "notif" || rawTab === "users" || rawTab === "profil" ? rawTab : "org";

  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [busy, setBusy] = useState(false);

  // Org state
  const [orgName, setOrgName] = useState("");
  const [orgTz, setOrgTz] = useState("WITA");
  const [tzOpts, setTzOpts] = useState<Array<{ kode: string; label: string }>>([]);

  // Telegram state
  const [tgReady, setTgReady] = useState(false);
  const [tgInfo, setTgInfo] = useState<any>(null);
  const [tgToken, setTgToken] = useState("");
  const [tgChatId, setTgChatId] = useState("");
  const [tgServer, setTgServer] = useState("");
  const [tgJeda, setTgJeda] = useState(15);
  const [tgMinAliran, setTgMinAliran] = useState(3);
  const [tgAktif, setTgAktif] = useState(true);
  const [detectedChats, setDetectedChats] = useState<any[]>([]);

  // Users state
  const [usersData, setUsersData] = useState<any>(null);
  const [newUser, setNewUser] = useState("");
  const [newName, setNewName] = useState("");
  const [newRole, setNewRole] = useState<"admin" | "analis" | "viewer">("analis");
  const [tempCred, setTempCred] = useState<{ username: string; password: string; action: string } | null>(null);

  const loadOrg = useCallback(async () => {
    try {
      const res = await apiFetch<any>("/api/settings/org");
      setOrgName(res.nama_organisasi || "");
      setOrgTz(res.zona_waktu || "WITA");
      setTzOpts(res.zona_opsi || []);
    } catch (e: any) {
      setError(e?.message || "Failed to load organization settings.");
    }
  }, []);

  const loadTelegram = useCallback(async () => {
    try {
      const res = await apiFetch<any>("/api/settings/telegram");
      setTgReady(Boolean(res.siap));
      setTgInfo(res.info);
      setTgChatId(res.info?.chat_id || "");
      setTgServer(res.info?.nama_server || "");
      setTgJeda(res.info?.jeda_menit ?? 15);
      setTgMinAliran(res.info?.min_aliran ?? 3);
      setTgAktif(Boolean(res.info?.aktif ?? true));
    } catch (e: any) {
      setError(e?.message || "Failed to load Telegram settings.");
    }
  }, []);

  const loadUsers = useCallback(async () => {
    try {
      const res = await apiFetch<any>("/api/users");
      setUsersData(res);
    } catch (e: any) {
      setError(e?.message || "Failed to load users.");
    }
  }, []);

  useEffect(() => {
    setError("");
    setOkMsg("");
    if (tab === "org") loadOrg();
    else if (tab === "notif") loadTelegram();
    else if (tab === "users") loadUsers();
  }, [tab, loadOrg, loadTelegram, loadUsers]);

  const saveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/settings/org", {
        method: "PUT",
        body: { nama_organisasi: orgName, zona_waktu: orgTz },
      });
      setOkMsg(res.message);
      await refreshAuth();
    } catch (e: any) {
      setError(e?.message || "Failed to save organization settings.");
    } finally {
      setBusy(false);
    }
  };

  const saveTelegram = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/settings/telegram", {
        method: "PUT",
        body: {
          bot_token: tgToken,
          chat_id: tgChatId,
          nama_server: tgServer,
          jeda_menit: Number(tgJeda) || 15,
          min_aliran: Number(tgMinAliran) || 3,
          aktif: tgAktif,
        },
      });
      setOkMsg(res.message);
      setTgToken("");
      setDetectedChats([]);
      await loadTelegram();
    } catch (e: any) {
      setError(e?.message || "Failed to save Telegram settings.");
    } finally {
      setBusy(false);
    }
  };

  const detectTelegram = async () => {
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string; chats: any[] }>("/api/settings/telegram/detect", {
        method: "POST",
        body: { bot_token: tgToken, chat_id: tgChatId, nama_server: tgServer, aktif: tgAktif },
      });
      setOkMsg(res.message);
      setDetectedChats(res.chats || []);
      if (res.chats?.length === 1 && !tgChatId) {
        setTgChatId(String(res.chats[0].id));
      }
      await loadTelegram();
    } catch (e: any) {
      setError(e?.message || "Bot verification failed.");
    } finally {
      setBusy(false);
    }
  };

  const testTelegram = async () => {
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/settings/telegram/test", {
        method: "POST",
        body: { bot_token: tgToken, chat_id: tgChatId, nama_server: tgServer, aktif: tgAktif },
      });
      setOkMsg(res.message);
    } catch (e: any) {
      setError(e?.message || "Test alert failed.");
    } finally {
      setBusy(false);
    }
  };

  const clearTelegram = async () => {
    if (!window.confirm("Clear saved dashboard Telegram bot credentials?")) return;
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/settings/telegram", { method: "DELETE" });
      setOkMsg(res.message);
      setTgToken("");
      setTgChatId("");
      setDetectedChats([]);
      await loadTelegram();
    } catch (e: any) {
      setError(e?.message || "Failed to clear Telegram credentials.");
    } finally {
      setBusy(false);
    }
  };

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    setTempCred(null);
    try {
      const res = await apiFetch<{ username: string; temporary_password: string }>("/api/users", {
        method: "POST",
        body: { username: newUser, nama: newName, peran: newRole },
      });
      setTempCred({ username: res.username, password: res.temporary_password, action: "created" });
      setNewUser("");
      setNewName("");
      await loadUsers();
    } catch (e: any) {
      setError(e?.message || "Failed to create user.");
    } finally {
      setBusy(false);
    }
  };

  const updateUser = async (uid: number, payload: { aksi: "peran" | "aktif" | "nonaktif" | "reset"; peran?: string }) => {
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ username: string; temporary_password?: string; message: string }>(
        `/api/users/${uid}`,
        { method: "PATCH", body: payload }
      );
      if (res.temporary_password) {
        setTempCred({ username: res.username, password: res.temporary_password, action: "password reset" });
      } else {
        setOkMsg(res.message);
      }
      await loadUsers();
    } catch (e: any) {
      setError(e?.message || "Failed to update user.");
    } finally {
      setBusy(false);
    }
  };

  const subLabel =
    tab === "notif"
      ? "Notifications"
      : tab === "users"
        ? "Users & Roles"
        : tab === "profil"
          ? "Profile & Security"
          : "Organization & Server";

  return (
    <Layout title="Settings" subtitle={subLabel}>
      {tab !== "profil" && okMsg && <p className="berhasil">{okMsg}</p>}
      {tab !== "profil" && error && <p className="galat">{error}</p>}

      <div className="wz-page-tabs" role="tablist">
        <button type="button" className={tab === "org" ? "aktif" : ""} onClick={() => setParams({ tab: "org" })}>
          Organization &amp; Server
        </button>
        <button type="button" className={tab === "notif" ? "aktif" : ""} onClick={() => setParams({ tab: "notif" })}>
          Notifications
        </button>
        <button type="button" className={tab === "users" ? "aktif" : ""} onClick={() => setParams({ tab: "users" })}>
          Users &amp; Roles
        </button>
        <button type="button" className={tab === "profil" ? "aktif" : ""} onClick={() => setParams({ tab: "profil" })}>
          Profile &amp; Security
        </button>
      </div>

      {tab === "org" && (
        <>
          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Organization &amp; Monitored VPS Identity</h2>
              <a className="tombol-sekunder" href="/docs" target="_blank" rel="noopener noreferrer">
                OpenAPI / Swagger Docs ↗
              </a>
            </div>

            <div className="branding-baris">
              <div className="branding-pratinjau">
                <span className="asuna-mark-stage" aria-hidden="true">
                  <img className="asuna-mark-sprite" src="/asuna-idle-sprite.png" alt="ASUNA" />
                </span>
                <span className="wz-brand-teks">
                  <span className="asuna-wordmark">
                    <span className="asuna-mark-teks">ASUNA</span>
                  </span>
                  <span className="wz-brand-sub">Anomaly Surveillance &amp; Network Alerts</span>
                </span>
              </div>
              <p className="catatan branding-ket">
                The ASUNA product logo and brand stay fixed across deployments. Set your company or monitored VPS label
                below to personalize the active status badge, overview header, login subtitle, and footer.
              </p>
            </div>

            <form className="model-form atas-jarak" onSubmit={saveOrg}>
              <div className="model-form-grid">
                <label>
                  <span>Organization / Monitored VPS Name</span>
                  <input
                    type="text"
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="e.g. VPS Nusantara Tech"
                    disabled={busy}
                  />
                </label>
                <label>
                  <span>Dashboard Display Timezone</span>
                  <select value={orgTz} onChange={(e) => setOrgTz(e.target.value)} disabled={busy}>
                    {tzOpts.map((z) => (
                      <option key={z.kode} value={z.kode}>
                        {z.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="aksi-form akhir">
                <button type="submit" className="utama sedang" disabled={busy}>
                  Save Settings
                </button>
              </div>
            </form>
          </section>
        </>
      )}

      {tab === "notif" && (
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Telegram Security Notifications</h2>
            <span className={`lencana ${tgInfo?.terkonfigurasi && tgInfo?.aktif ? "ok" : "netral"}`}>
              {tgInfo?.terkonfigurasi
                ? tgInfo?.aktif
                  ? `Active (${tgInfo.sumber || "dashboard"})`
                  : "Paused"
                : "Not configured"}
            </span>
          </div>

          {tgInfo && (
            <div className="tg-ringkas">
              <span>
                <strong>Token:</strong> <span className="mono">{tgInfo.token_samar || "Not set"}</span>
              </span>
              <span>
                <strong>Chat ID:</strong> <span className="mono">{tgInfo.chat_id || "Not set"}</span>
              </span>
              {tgInfo.diperbarui_lokal && (
                <span className="redup">Updated: {tgInfo.diperbarui_lokal}</span>
              )}
            </div>
          )}

          <form className="model-form atas-jarak" onSubmit={saveTelegram}>
            <div className="model-form-grid">
              <div className="tg-field-col">
                <label>
                  <span>Telegram Bot Token (from @BotFather)</span>
                  <PasswordInput
                    eyeLabel="Telegram bot token"
                    value={tgToken}
                    onChange={(e) => setTgToken(e.target.value)}
                    placeholder={tgInfo?.token_samar ? "Leave blank to keep existing token" : "123456:ABC-DEF..."}
                    disabled={busy || !tgReady}
                  />
                </label>
              </div>

              <label>
                <span>Recipient Chat ID (User or Group)</span>
                <input
                  type="text"
                  value={tgChatId}
                  onChange={(e) => setTgChatId(e.target.value)}
                  placeholder="e.g. 581920112 or -100123456789"
                  disabled={busy || !tgReady}
                />
              </label>

              <label>
                <span>Server Label in Alerts (optional)</span>
                <input
                  type="text"
                  value={tgServer}
                  onChange={(e) => setTgServer(e.target.value)}
                  placeholder="e.g. VPS Nusantara Tech"
                  disabled={busy || !tgReady}
                />
              </label>

              <label>
                <span>Alert Cooldown per IP (minutes)</span>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={tgJeda}
                  onChange={(e) => setTgJeda(Number(e.target.value))}
                  disabled={busy || !tgReady}
                />
              </label>

              <label>
                <span>Minimum Anomalous Flows per Alert</span>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={tgMinAliran}
                  onChange={(e) => setTgMinAliran(Number(e.target.value))}
                  disabled={busy || !tgReady}
                />
              </label>
            </div>

            {detectedChats.length > 0 && (
              <div className="tg-chat-daftar">
                <strong className="kecil">Detected recent Telegram chats (click to fill Chat ID):</strong>
                <div className="aksi-baris">
                  {detectedChats.map((c: any) => (
                    <button
                      key={c.id}
                      type="button"
                      className="tg-chat-pil"
                      onClick={() => setTgChatId(String(c.id))}
                    >
                      <span className="mono">{c.id}</span> · {c.nama || c.tipe}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <label className="cek-baris">
              <input
                type="checkbox"
                checked={tgAktif}
                onChange={(e) => setTgAktif(e.target.checked)}
                disabled={busy || !tgReady}
              />
              <span>Enable real-time Telegram anomaly alerts &amp; bot commands</span>
            </label>

            <div className="aksi-form antara">
              <div className="aksi-baris">
                <button type="button" disabled={busy || !tgReady} onClick={detectTelegram}>
                  Detect Chat ID
                </button>
                <button type="button" disabled={busy || !tgReady} onClick={testTelegram}>
                  Send Test Alert
                </button>
                {tgInfo?.ada_berkas && (
                  <button type="button" className="bahaya" disabled={busy} onClick={clearTelegram}>
                    Clear Saved Credentials
                  </button>
                )}
              </div>
              <button type="submit" className="utama sedang" disabled={busy || !tgReady}>
                Save Settings
              </button>
            </div>
          </form>
        </section>
      )}

      {tab === "users" && (
        <>
          {tempCred && (
            <div className="kotak-sandi">
              <p>
                <strong>
                  Temporary password for <code>{tempCred.username}</code> ({tempCred.action}):
                </strong>
              </p>
              <p className="sandi mono">{tempCred.password}</p>
              <p className="kecil redup">
                Copy and share this one-time password securely. The user will be required to change it on first sign-in.
              </p>
            </div>
          )}

          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Create User Account</h2>
            </div>
            <form className="formulir" onSubmit={createUser}>
              <div className="baris baris-3">
                <label>
                  <span>Username</span>
                  <input
                    type="text"
                    value={newUser}
                    onChange={(e) => setNewUser(e.target.value)}
                    required
                    placeholder="e.g. analyst_budi"
                    disabled={busy}
                  />
                </label>
                <label>
                  <span>Display Name</span>
                  <input
                    type="text"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="e.g. Budi Santoso"
                    disabled={busy}
                  />
                </label>
                <label>
                  <span>Role</span>
                  <select
                    value={newRole}
                    onChange={(e) => setNewRole(e.target.value as "admin" | "analis" | "viewer")}
                    disabled={busy}
                  >
                    <option value="admin">Administrator</option>
                    <option value="analis">Analyst</option>
                    <option value="viewer">Viewer</option>
                  </select>
                </label>
              </div>
              <div className="aksi-form">
                <button type="submit" className="utama sedang" disabled={busy}>
                  Create User &amp; Generate Password
                </button>
              </div>
            </form>
          </section>

          <section className="wz-card">
            <div className="wz-card-head">
              <h2>Users &amp; Role Permissions</h2>
            </div>
            <div className="gulir">
              <table>
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Last Sign-In</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(usersData?.rows || []).map((u: any) => {
                    const isSelf = u.id === user?.id;
                    return (
                      <tr key={u.id}>
                        <td>
                          <UserAvatar user={u} size="sm" />
                          <strong>{u.nama || u.username}</strong>{" "}
                          <span className="redup mono">@{u.username}</span>
                        </td>
                        <td>
                          <span className={`lencana peran-${u.peran}`}>{u.peran_label}</span>
                        </td>
                        <td>
                          {u.aktif ? (
                            <span className="lencana ok">Active</span>
                          ) : (
                            <span className="lencana mati">Inactive</span>
                          )}
                          {u.wajib_ganti_sandi && (
                            <>
                              {" "}
                              <span className="lencana waspada">Temp PW</span>
                            </>
                          )}
                        </td>
                        <td className="nowrap">{u.login_lokal || "Never"}</td>
                        <td>
                          {isSelf ? (
                            <span className="redup kecil">Current session</span>
                          ) : (
                            <div className="aksi-baris">
                              <select
                                value={u.peran}
                                disabled={busy}
                                aria-label={`Role for ${u.username}`}
                                onChange={(e) => updateUser(u.id, { aksi: "peran", peran: e.target.value })}
                              >
                                <option value="admin">Administrator</option>
                                <option value="analis">Analyst</option>
                                <option value="viewer">Viewer</option>
                              </select>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => updateUser(u.id, { aksi: u.aktif ? "nonaktif" : "aktif" })}
                              >
                                {u.aktif ? "Deactivate" : "Activate"}
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => {
                                  if (window.confirm(`Reset password for ${u.username}?`)) {
                                    updateUser(u.id, { aksi: "reset" });
                                  }
                                }}
                              >
                                Reset Password
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {tab === "profil" && <ProfileContent />}
    </Layout>
  );
};
