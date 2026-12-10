import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout, UserAvatar } from "../components/Layout";
import { PasswordInput } from "../components/PasswordInput";

export const ProfileContent: React.FC = () => {
  const { user, refreshAuth } = useAuth();
  const [meta, setMeta] = useState<any>(null);
  const [nama, setNama] = useState(user?.nama || "");
  const [avatarWarna, setAvatarWarna] = useState(user?.avatar_warna || "emas");
  const [foto, setFoto] = useState<File | null>(null);
  const [hapusFoto, setHapusFoto] = useState(false);

  const [sandiLama, setSandiLama] = useState("");
  const [sandiBaru, setSandiBaru] = useState("");
  const [ulang, setUlang] = useState("");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [okMsg, setOkMsg] = useState("");

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<any>("/api/profile");
      setMeta(res);
      setNama(res.user?.nama || "");
      setAvatarWarna(res.user?.avatar_warna || "emas");
    } catch (e: any) {
      setError(e?.message || "Failed to load profile.");
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const fd = new FormData();
      fd.append("nama", nama);
      fd.append("avatar_warna", avatarWarna);
      fd.append("hapus_foto", hapusFoto ? "true" : "false");
      if (foto) fd.append("foto", foto);
      const res = await apiFetch<{ message: string }>("/api/profile", {
        method: "POST",
        body: fd,
        isFormData: true,
      });
      setOkMsg(res.message);
      setFoto(null);
      setHapusFoto(false);
      await refreshAuth();
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to save profile.");
    } finally {
      setBusy(false);
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const res = await apiFetch<{ message: string }>("/api/profile/password", {
        method: "POST",
        body: { sandi_lama: sandiLama, sandi_baru: sandiBaru, ulang },
      });
      setOkMsg(res.message);
      setSandiLama("");
      setSandiBaru("");
      setUlang("");
      await refreshAuth();
      await load();
    } catch (e: any) {
      setError(e?.message || "Password update failed.");
    } finally {
      setBusy(false);
    }
  };

  if (!user) return null;

  return (
    <>
      {user.wajib_ganti_sandi && (
        <p className="peringatan">
          You signed in with a temporary password. Please set a new permanent password below (minimum{" "}
          {meta?.min_sandi || 12} characters) to unlock full dashboard access.
        </p>
      )}
      {okMsg && <p className="berhasil">{okMsg}</p>}
      {error && <p className="galat">{error}</p>}

      <div className="wz-grid-2">
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Account Profile</h2>
          </div>

          <div className="profil-kepala">
            <UserAvatar user={user} size="lg" />
            <div className="profil-identitas">
              <strong className="tebal">{user.nama || user.username}</strong>
              <span className="redup mono">@{user.username}</span>
              <span className={`lencana peran-${user.peran}`}>{user.peran_label}</span>
            </div>
          </div>

          <form className="formulir form-penuh atas-jarak" onSubmit={saveProfile}>
            <label>
              <span>Display Name</span>
              <input
                type="text"
                value={nama}
                onChange={(e) => setNama(e.target.value)}
                disabled={busy || user.wajib_ganti_sandi}
                placeholder="Your full name"
              />
            </label>

            <label>
              <span>Avatar Accent Color</span>
              <select
                value={avatarWarna}
                onChange={(e) => setAvatarWarna(e.target.value)}
                disabled={busy || user.wajib_ganti_sandi}
              >
                {(meta?.avatar_warna_opsi || []).map((c: any) => (
                  <option key={c.kode} value={c.kode}>
                    {c.label}
                  </option>
                ))}
              </select>
            </label>

            <label>
              <span>Profile Photo (PNG / JPG / WEBP, max 1 MB)</span>
              <input
                type="file"
                className="unggah-berkas"
                accept="image/png,image/jpeg,image/webp"
                disabled={busy || user.wajib_ganti_sandi}
                onChange={(e) => setFoto(e.target.files?.[0] || null)}
              />
            </label>

            {user.avatar_url && (
              <label className="cek-baris">
                <input
                  type="checkbox"
                  checked={hapusFoto}
                  onChange={(e) => setHapusFoto(e.target.checked)}
                  disabled={busy || user.wajib_ganti_sandi}
                />
                <span>Remove current profile photo</span>
              </label>
            )}

            <div className="aksi-form">
              <button type="submit" className="utama sedang" disabled={busy || user.wajib_ganti_sandi}>
                Save Profile
              </button>
            </div>
          </form>
        </section>

        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Change Password</h2>
          </div>
          <p className="catatan atas">
            Minimum {meta?.min_sandi || 12} characters. Updating your password automatically signs out active sessions
            on other devices.
          </p>
          <form className="formulir form-penuh atas-jarak" onSubmit={changePassword}>
            <label>
              <span>Current Password</span>
              <PasswordInput
                value={sandiLama}
                onChange={(e) => setSandiLama(e.target.value)}
                autoComplete="current-password"
                required
                disabled={busy}
              />
            </label>
            <label>
              <span>New Password</span>
              <PasswordInput
                value={sandiBaru}
                onChange={(e) => setSandiBaru(e.target.value)}
                autoComplete="new-password"
                required
                disabled={busy}
              />
            </label>
            <label>
              <span>Confirm New Password</span>
              <PasswordInput
                value={ulang}
                onChange={(e) => setUlang(e.target.value)}
                autoComplete="new-password"
                required
                disabled={busy}
              />
            </label>
            <div className="aksi-form">
              <button type="submit" className="utama sedang" disabled={busy}>
                Update Password
              </button>
            </div>
          </form>
        </section>
      </div>
    </>
  );
};

export const ProfilePage: React.FC = () => (
  <Layout title="Profile & Security">
    <ProfileContent />
  </Layout>
);
