import React, { useCallback, useEffect, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { Layout, UserAvatar } from "../components/Layout";
import { Icon } from "../components/Icons";
import { PasswordInput } from "../components/PasswordInput";
import { AvatarCropModal } from "../components/AvatarCropModal";

export const ProfileContent: React.FC = () => {
  const { user, refreshAuth } = useAuth();
  const [meta, setMeta] = useState<any>(null);
  const [nama, setNama] = useState(user?.nama || "");
  const [avatarWarna, setAvatarWarna] = useState(user?.avatar_warna || "emas");

  const [menuOpen, setMenuOpen] = useState(false);
  const [cropFile, setCropFile] = useState<File | null>(null);
  const [savingPhoto, setSavingPhoto] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const avatarWrapRef = useRef<HTMLDivElement | null>(null);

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

  // Close avatar popover on outside click or Escape
  useEffect(() => {
    if (!menuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (avatarWrapRef.current && !avatarWrapRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [menuOpen]);

  const triggerFilePicker = () => {
    setMenuOpen(false);
    fileInputRef.current?.click();
  };

  const onFileSelected = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0] || null;
    e.target.value = "";
    if (!f) return;
    if (!["image/png", "image/jpeg", "image/webp"].includes(f.type)) {
      setError("Please select a PNG, JPG, or WEBP image.");
      return;
    }
    setError("");
    setCropFile(f);
  };

  const uploadCroppedPhoto = async (blob: Blob) => {
    setSavingPhoto(true);
    setError("");
    setOkMsg("");
    try {
      const fd = new FormData();
      fd.append("nama", nama);
      fd.append("avatar_warna", avatarWarna);
      fd.append("hapus_foto", "false");
      fd.append("foto", new File([blob], "avatar.jpg", { type: "image/jpeg" }));
      const res = await apiFetch<{ message: string }>("/api/profile", {
        method: "POST",
        body: fd,
        isFormData: true,
      });
      setCropFile(null);
      setOkMsg(res.message);
      await refreshAuth();
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to update profile photo.");
    } finally {
      setSavingPhoto(false);
    }
  };

  const removePhoto = async () => {
    setMenuOpen(false);
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const fd = new FormData();
      fd.append("nama", nama);
      fd.append("avatar_warna", avatarWarna);
      fd.append("hapus_foto", "true");
      const res = await apiFetch<{ message: string }>("/api/profile", {
        method: "POST",
        body: fd,
        isFormData: true,
      });
      setOkMsg(res.message);
      await refreshAuth();
      await load();
    } catch (e: any) {
      setError(e?.message || "Failed to remove profile photo.");
    } finally {
      setBusy(false);
    }
  };

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    setOkMsg("");
    try {
      const fd = new FormData();
      fd.append("nama", nama);
      fd.append("avatar_warna", avatarWarna);
      fd.append("hapus_foto", "false");
      const res = await apiFetch<{ message: string }>("/api/profile", {
        method: "POST",
        body: fd,
        isFormData: true,
      });
      setOkMsg(res.message);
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

      {cropFile && (
        <AvatarCropModal
          file={cropFile}
          saving={savingPhoto}
          onCancel={() => setCropFile(null)}
          onConfirm={uploadCroppedPhoto}
        />
      )}

      <div className="wz-grid-2">
        <section className="wz-card">
          <div className="wz-card-head">
            <h2>Account Profile</h2>
          </div>

          <div className="profil-kepala">
            <div className="av-picker-wrap" ref={avatarWrapRef}>
              <button
                type="button"
                className="av-trigger"
                disabled={busy || user.wajib_ganti_sandi}
                aria-label="Change profile photo"
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                onClick={() => {
                  if (user.avatar_url) {
                    setMenuOpen((o) => !o);
                  } else {
                    triggerFilePicker();
                  }
                }}
              >
                <UserAvatar user={user} size="lg" />
                <span className="av-trigger-hover" aria-hidden="true">
                  <Icon name="camera" />
                </span>
                <span className="av-trigger-badge" aria-hidden="true">
                  <Icon name="camera" />
                </span>
              </button>

              <input
                ref={fileInputRef}
                type="file"
                className="sr"
                accept="image/png,image/jpeg,image/webp"
                tabIndex={-1}
                onChange={onFileSelected}
              />

              {menuOpen && (
                <div className="av-menu" role="menu">
                  <button type="button" role="menuitem" className="av-menu-item" onClick={triggerFilePicker}>
                    <Icon name="camera" />
                    <span>Change Photo</span>
                  </button>
                  {user.avatar_url && (
                    <button
                      type="button"
                      role="menuitem"
                      className="av-menu-item bahaya"
                      onClick={removePhoto}
                    >
                      <Icon name="trash" />
                      <span>Remove Photo</span>
                    </button>
                  )}
                </div>
              )}
            </div>

            <div className="profil-identitas">
              <strong className="tebal">{user.nama || user.username}</strong>
              <span className="redup mono">@{user.username}</span>
              <span className={`lencana peran-${user.peran}`}>{user.peran_label}</span>
              <span className="kecil redup">Click photo to change &amp; crop</span>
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
