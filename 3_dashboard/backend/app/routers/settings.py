# -*- coding: utf-8 -*-
"""Router Settings & Account: Organization/Server, Telegram Notifications, Users & Roles, Profile & Avatar."""
import os
import re
import secrets
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse

from ..config import pastikan_path_nids
from ..db import catat_audit, sekarang, simpan_pengaturan
from ..deps import (
    client_ip,
    get_cfg,
    get_db,
    get_deteksi_db,
    get_org_settings,
    require_auth,
    require_csrf,
    require_perm,
    require_perm_csrf,
    set_session_cookie,
)
from ..helpers import fmt_iso_lokal, status_modul, telegram_siap, waktu
from ..schemas import (
    OrgSettingsRequest,
    PasswordChangeRequest,
    TelegramActionRequest,
    TelegramSaveRequest,
    UserCreateRequest,
    UserUpdateRequest,
)
from ..security import (
    KET_PERAN,
    PERAN,
    hash_password,
    serialize_user,
    sidik_sandi,
    verifikasi_password,
)

pastikan_path_nids()
from nids import telegram_konfig  # noqa: E402

router = APIRouter(prefix="/api", tags=["Settings, Users & Profile"])

POLA_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
MIN_SANDI = 12
MAKS_AVATAR_BYTES = 1024 * 1024
AVATAR_WARNA = [
    ("emas", "Amber"), ("biru", "Blue"), ("hijau", "Emerald"),
    ("ungu", "Violet"), ("merah", "Coral"), ("abu", "Slate"),
]
_AVATAR_WARNA_SET = {k for k, _ in AVATAR_WARNA}
_AVATAR_MIME = {"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp"}
_HURUF_SANDI = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _sandi_sementara():
    bagian = ["".join(secrets.choice(_HURUF_SANDI) for _ in range(4)) for _ in range(3)]
    return "-".join(bagian)


def _cek_sandi_baru(p, baru, ulang):
    if len(baru) < MIN_SANDI:
        return "Password must be at least %d characters long." % MIN_SANDI
    if baru != ulang:
        return "Password confirmation does not match."
    if baru.lower() == p["username"].lower():
        return "Password cannot be the same as the username."
    return None


def _deteksi_gambar(data):
    if len(data) < 12:
        return None
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:3] == b"\xff\xd8\xff":
        return "jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def _dir_avatar(cfg):
    return os.path.join(cfg["DATA_DIR"], "avatar")


def _hapus_avatar(cfg, nama):
    if not nama:
        return
    p = os.path.join(_dir_avatar(cfg), os.path.basename(nama))
    if os.path.isfile(p):
        try:
            os.unlink(p)
        except OSError:
            pass


# ------------------------------------------------------------------ Organization & Server
@router.get("/settings/org")
def get_org(
    auth=Depends(require_perm("kelola_pengguna", "Only administrators can manage settings.")),
    org=Depends(get_org_settings),
):
    return {
        "nama_organisasi": org["nama_organisasi"],
        "zona_waktu": org["zona_waktu"],
        "zona_label": org["zona_label"],
        "zona_teks": org["zona_teks"],
        "zona_opsi": [{"kode": k, "label": lab, "offset": jam} for k, lab, jam in waktu.ZONA_OPSI],
    }


@router.put("/settings/org")
def save_org(
    body: OrgSettingsRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_pengguna", "Only administrators can change organization & server settings.")),
    db=Depends(get_db),
):
    p, _ = auth
    nama_org = body.nama_organisasi.strip()[:80]
    zona = body.zona_waktu.strip().upper()
    if zona not in waktu.ZONA_MAP:
        zona = "WITA"
    simpan_pengaturan(db, {
        "nama_organisasi": nama_org,
        "tagline_organisasi": "Anomaly Surveillance & Network Alerts",
        "zona_waktu": zona,
        "logo_berkas": "",
    })
    catat_audit(
        db, "PENGATURAN_ORG", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="server=%s, tz=%s" % (nama_org or "(default hostname)", zona),
    )
    return {"ok": True, "message": "Organization & server settings saved."}


# ------------------------------------------------------------------ Telegram Notifications
def _info_telegram(cfg, tz, db_det=None):
    env_tok = (os.environ.get("TELEGRAM_TOKEN") or "").strip() or None
    env_chat = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip() or None
    st = status_modul(db_det) if db_det is not None else None
    info = telegram_konfig.ringkas_aman(
        cfg.get("TELEGRAM_CONFIG_PATH"), env_token=env_tok, env_chat_id=env_chat, status_sensor=st
    )
    info["terkonfigurasi"] = bool(info.get("siap") or info.get("ada_token") or info.get("sensor_aktif"))
    if info.get("diperbarui_utc"):
        info["diperbarui_lokal"] = fmt_iso_lokal(info["diperbarui_utc"], tz)
    return info


@router.get("/settings/telegram")
def get_telegram(
    auth=Depends(require_perm("kelola_pengguna", "Only administrators can manage Telegram notification settings.")),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    return {"siap": telegram_siap(cfg), "info": _info_telegram(cfg, org["tz"], db_det)}


@router.put("/settings/telegram")
def save_telegram(
    body: TelegramSaveRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_pengguna", "Only administrators can manage Telegram notification settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not telegram_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared configuration directory is not available on this server.")
    try:
        res = telegram_konfig.simpan(
            cfg["TELEGRAM_CONFIG_PATH"],
            token=(body.bot_token.strip() if body.bot_token.strip() else None),
            chat_id=body.chat_id.strip(),
            nama_server=body.nama_server.strip()[:80],
            jeda_detik=body.jeda_menit * 60,
            min_aliran=body.min_aliran,
            aktif=bool(body.aktif),
            oleh=p["username"],
        )
    except (ValueError, RuntimeError) as ex:
        catat_audit(db, "TELEGRAM_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket=str(ex)[:200])
        raise HTTPException(status_code=400, detail=str(ex))
    catat_audit(
        db, "TELEGRAM_KONFIG", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="enabled=%s, chat_id=%s, cooldown=%dm, min_flows=%d" % (
            "yes" if res["aktif"] else "no", res["chat_id"] or "(env)", res["jeda_menit"], res["min_aliran"]
        ),
    )
    return {"ok": True, "message": "Telegram settings saved. Detection sensor and bot reload automatically within seconds."}


@router.post("/settings/telegram/detect")
def detect_telegram(
    body: TelegramActionRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_pengguna", "Only administrators can manage Telegram notification settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not telegram_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared configuration directory is not available on this server.")
    path = cfg["TELEGRAM_CONFIG_PATH"]
    eff = telegram_konfig.baca_efektif(
        path,
        env_token=(os.environ.get("TELEGRAM_TOKEN") or "").strip() or None,
        env_chat_id=(os.environ.get("TELEGRAM_CHAT_ID") or "").strip() or None,
    )
    tok = body.bot_token.strip() or eff["token"]
    if not tok:
        raise HTTPException(status_code=400, detail="Enter a Telegram Bot Token first before clicking Detect Chat ID.")
    try:
        hasil = telegram_konfig.deteksi_chat(tok, panggil=cfg.get("TELEGRAM_API_FN"))
        if body.bot_token.strip():
            telegram_konfig.simpan(
                path, token=body.bot_token.strip(), chat_id=body.chat_id.strip() or eff["chat_id"],
                nama_server=body.nama_server.strip()[:80] or eff["nama_server"],
                aktif=body.aktif if eff["ada_berkas"] else True,
                oleh=p["username"], izinkan_tanpa_chat=True,
            )
    except (ValueError, RuntimeError) as ex:
        catat_audit(db, "TELEGRAM_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket=str(ex)[:200])
        raise HTTPException(status_code=400, detail=str(ex))

    bot_label = ("@" + hasil["bot_username"]) if hasil["bot_username"] else (hasil["bot_nama"] or "Bot")
    if hasil["chat"]:
        msg = "Bot %s verified! Found %d recent %s — confirm the Recipient Chat ID and click Save Settings." % (
            bot_label, len(hasil["chat"]), "chat" if len(hasil["chat"]) == 1 else "chats"
        )
    elif hasil.get("konflik_polling"):
        msg = "Bot %s verified! Another active bot listener is polling this token, so enter your Chat ID manually." % bot_label
    else:
        msg = "Bot %s verified, but no recent messages were found. Open %s in Telegram, send /start, then click Detect Chat ID again." % (bot_label, bot_label)
    return {"ok": True, "message": msg, "bot_label": bot_label, "chats": hasil["chat"]}


@router.post("/settings/telegram/test")
def test_telegram(
    body: TelegramActionRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_pengguna", "Only administrators can manage Telegram notification settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not telegram_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared configuration directory is not available on this server.")
    path = cfg["TELEGRAM_CONFIG_PATH"]
    eff = telegram_konfig.baca_efektif(
        path,
        env_token=(os.environ.get("TELEGRAM_TOKEN") or "").strip() or None,
        env_chat_id=(os.environ.get("TELEGRAM_CHAT_ID") or "").strip() or None,
    )
    tok = body.bot_token.strip() or eff["token"]
    cid = body.chat_id.strip() or eff["chat_id"]
    if not tok:
        raise HTTPException(status_code=400, detail="Enter or save a Telegram Bot Token before sending a test alert.")
    if not cid:
        raise HTTPException(status_code=400, detail="Enter or detect a Recipient Chat ID before sending a test alert.")
    try:
        res = telegram_konfig.uji_kirim(
            tok, cid, nama_server=(body.nama_server.strip()[:80] or eff["nama_server"]),
            kirim=cfg.get("TELEGRAM_SEND_FN"),
        )
    except (ValueError, RuntimeError) as ex:
        catat_audit(db, "TELEGRAM_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket=str(ex)[:200])
        raise HTTPException(status_code=400, detail=str(ex))
    catat_audit(
        db, "TELEGRAM_UJI", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="chat_id=%s, latency=%.2fs" % (res["chat_id"], res["latensi_detik"]),
    )
    return {"ok": True, "message": "Test alert delivered to Chat ID %s in %.2fs." % (res["chat_id"], res["latensi_detik"])}


@router.delete("/settings/telegram")
def clear_telegram(
    request: Request,
    auth=Depends(require_perm_csrf("kelola_pengguna", "Only administrators can manage Telegram notification settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not telegram_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared configuration directory is not available on this server.")
    telegram_konfig.simpan(cfg["TELEGRAM_CONFIG_PATH"], hapus_token=True, chat_id="", oleh=p["username"], izinkan_tanpa_chat=True)
    catat_audit(db, "TELEGRAM_KONFIG", aktor=p["username"], ip=client_ip(request), kode=200, ket="cleared dashboard Telegram credentials")
    return {"ok": True, "message": "Saved dashboard Telegram credentials cleared."}


# ------------------------------------------------------------------ Users & Roles
@router.get("/users")
def list_users(
    auth=Depends(require_perm("kelola_pengguna", "Only administrators can manage users.")),
    db=Depends(get_db),
    org=Depends(get_org_settings),
):
    rows = db.execute(
        "SELECT * FROM pengguna ORDER BY aktif DESC, CASE peran WHEN 'admin' THEN 0 WHEN 'analis' THEN 1 ELSE 2 END, username"
    ).fetchall()
    items = []
    for r in rows:
        u = serialize_user(r)
        u["dibuat_lokal"] = fmt_iso_lokal(r["dibuat_utc"], org["tz"])
        u["login_lokal"] = fmt_iso_lokal(r["login_terakhir_utc"], org["tz"]) if r["login_terakhir_utc"] else None
        items.append(u)
    return {"rows": items, "roles": [{"kode": k, "label": PERAN[k], "ket": KET_PERAN[k]} for k in ("admin", "analis", "viewer")]}


@router.post("/users")
def create_user(
    body: UserCreateRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_pengguna", "Only administrators can manage users.")),
    db=Depends(get_db),
):
    admin, _ = auth
    username = body.username.strip().lower()[:32]
    nama = body.nama.strip()[:80]
    if not POLA_USERNAME.match(username):
        raise HTTPException(
            status_code=400,
            detail="Username must be 3–32 characters: lowercase letters, digits, dot, underscore, or hyphen.",
        )
    if db.execute("SELECT 1 FROM pengguna WHERE username = ?", (username,)).fetchone():
        raise HTTPException(status_code=400, detail="Username '%s' is already in use." % username)
    sandi = _sandi_sementara()
    db.execute(
        "INSERT INTO pengguna (username, hash_sandi, peran, dibuat_utc, nama, dibuat_oleh, wajib_ganti_sandi) "
        "VALUES (?, ?, ?, ?, ?, ?, 1)",
        (username, hash_password(sandi), body.peran, sekarang(), nama or None, admin["username"]),
    )
    db.commit()
    catat_audit(db, "PENGGUNA_TAMBAH", aktor=admin["username"], ip=client_ip(request), kode=200, ket="%s (role: %s)" % (username, body.peran))
    return {"ok": True, "username": username, "temporary_password": sandi, "aksi": "created"}


@router.patch("/users/{uid}")
def update_user(
    uid: int,
    body: UserUpdateRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_pengguna", "Only administrators can manage users.")),
    db=Depends(get_db),
):
    saya, _ = auth
    r = db.execute("SELECT * FROM pengguna WHERE id = ?", (uid,)).fetchone()
    if r is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if r["id"] == saya["id"]:
        raise HTTPException(status_code=400, detail="You cannot modify your own account here; update it in Profile & Security.")
    temp_pw = None
    if body.aksi == "peran":
        if body.peran not in PERAN:
            raise HTTPException(status_code=400, detail="Select a valid role.")
        db.execute("UPDATE pengguna SET peran = ? WHERE id = ?", (body.peran, uid))
        ket = "%s -> role %s" % (r["username"], body.peran)
    elif body.aksi in ("aktif", "nonaktif"):
        db.execute("UPDATE pengguna SET aktif = ? WHERE id = ?", (1 if body.aksi == "aktif" else 0, uid))
        ket = "%s -> %s" % (r["username"], "activated" if body.aksi == "aktif" else "deactivated")
    elif body.aksi == "reset":
        temp_pw = _sandi_sementara()
        db.execute("UPDATE pengguna SET hash_sandi = ?, wajib_ganti_sandi = 1 WHERE id = ?", (hash_password(temp_pw), uid))
        ket = "%s -> password reset" % r["username"]
    else:
        raise HTTPException(status_code=400, detail="Unknown action.")
    db.commit()
    catat_audit(db, "PENGGUNA_UBAH", aktor=saya["username"], ip=client_ip(request), kode=200, ket=ket)
    return {
        "ok": True,
        "username": r["username"],
        "temporary_password": temp_pw,
        "aksi": body.aksi,
        "message": "Account %s updated." % r["username"],
    }


# ------------------------------------------------------------------ Profile, Avatar & Password
@router.get("/avatars/{uid}")
def get_avatar(uid: int, auth=Depends(require_auth), db=Depends(get_db), cfg=Depends(get_cfg)):
    r = db.execute("SELECT avatar_berkas FROM pengguna WHERE id = ? AND aktif = 1", (uid,)).fetchone()
    if r is None or not r["avatar_berkas"]:
        raise HTTPException(status_code=404, detail="Avatar not found.")
    nama = os.path.basename(r["avatar_berkas"])
    path = os.path.join(_dir_avatar(cfg), nama)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Avatar file missing.")
    ext = nama.rsplit(".", 1)[-1].lower()
    mime = _AVATAR_MIME.get(ext)
    if not mime:
        raise HTTPException(status_code=404, detail="Unsupported avatar format.")
    return FileResponse(path, media_type=mime, headers={"Cache-Control": "private, max-age=3600"})


@router.get("/profile")
def get_profile(auth=Depends(require_auth)):
    p, _ = auth
    return {
        "user": serialize_user(p),
        "min_sandi": MIN_SANDI,
        "ket_peran": KET_PERAN,
        "avatar_warna_opsi": [{"kode": k, "label": lab} for k, lab in AVATAR_WARNA],
    }


@router.post("/profile")
async def update_profile(
    request: Request,
    nama: str = Form(default=""),
    avatar_warna: str = Form(default="emas"),
    hapus_foto: bool = Form(default=False),
    foto: Optional[UploadFile] = File(default=None),
    auth=Depends(require_csrf),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if p["wajib_ganti_sandi"]:
        raise HTTPException(status_code=400, detail="Change your temporary password first before editing your profile.")
    nama_clean = nama.strip()[:80]
    warna = avatar_warna.strip().lower()
    if warna not in _AVATAR_WARNA_SET:
        warna = p["avatar_warna"] or "emas"
    berkas_baru = p["avatar_berkas"]
    if hapus_foto and berkas_baru:
        _hapus_avatar(cfg, berkas_baru)
        berkas_baru = None
    if foto and foto.filename:
        data = await foto.read(MAKS_AVATAR_BYTES + 1)
        if len(data) > MAKS_AVATAR_BYTES:
            raise HTTPException(status_code=400, detail="Profile photo must not exceed 1 MB.")
        ext = _deteksi_gambar(data)
        if not ext:
            raise HTTPException(status_code=400, detail="Profile photo must be a valid PNG, JPG, or WEBP image.")
        folder = _dir_avatar(cfg)
        os.makedirs(folder, exist_ok=True)
        nama_file = "u%d_%s.%s" % (p["id"], secrets.token_hex(4), ext)
        with open(os.path.join(folder, nama_file), "wb") as out:
            out.write(data)
        _hapus_avatar(cfg, berkas_baru)
        berkas_baru = nama_file

    db.execute(
        "UPDATE pengguna SET nama = ?, avatar_warna = ?, avatar_berkas = ? WHERE id = ?",
        (nama_clean or None, warna, berkas_baru, p["id"]),
    )
    db.commit()
    catat_audit(db, "PROFIL_UBAH", aktor=p["username"], ip=client_ip(request), kode=200, ket="profile saved")
    p2 = db.execute("SELECT * FROM pengguna WHERE id = ?", (p["id"],)).fetchone()
    return {"ok": True, "message": "Account profile updated successfully.", "user": serialize_user(p2)}


@router.post("/profile/password")
def change_password(
    body: PasswordChangeRequest,
    request: Request,
    response: Response,
    auth=Depends(require_csrf),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, sesi = auth
    if not verifikasi_password(p["hash_sandi"], body.sandi_lama):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    err = _cek_sandi_baru(p, body.sandi_baru, body.ulang)
    if err:
        raise HTTPException(status_code=400, detail=err)
    h = hash_password(body.sandi_baru)
    db.execute("UPDATE pengguna SET hash_sandi = ?, wajib_ganti_sandi = 0 WHERE id = ?", (h, p["id"]))
    db.commit()
    sesi_baru = dict(sesi)
    sesi_baru["sv"] = sidik_sandi(h)
    set_session_cookie(response, cfg, sesi_baru)
    catat_audit(db, "GANTI_SANDI", aktor=p["username"], ip=client_ip(request), kode=200)
    p2 = db.execute("SELECT * FROM pengguna WHERE id = ?", (p["id"],)).fetchone()
    return {
        "ok": True,
        "message": "Password updated successfully. Active sessions on other devices have been signed out.",
        "user": serialize_user(p2),
    }
