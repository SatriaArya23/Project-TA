# -*- coding: utf-8 -*-
"""Router /api/auth/* & /api/meta: autentikasi sesi cookie, CSRF, status bar, dan metadata organisasi."""
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from ..db import catat_audit, sekarang
from ..deps import (
    clear_session_cookie,
    client_ip,
    get_cfg,
    get_db,
    get_deteksi_db,
    get_optional_auth,
    get_org_settings,
    require_csrf,
    set_session_cookie,
)
from ..helpers import status_modul
from ..schemas import LoginRequest
from ..security import (
    HASH_PALSU,
    catat_gagal_login,
    login_diblokir,
    mulai_payload_sesi,
    serialize_user,
    verifikasi_password,
)

router = APIRouter(prefix="/api", tags=["Authentication & Meta"])


def _sensor_status(db_det):
    if db_det is None:
        return None
    try:
        s = status_modul(db_det)
        return {
            "aktif": bool(s["aktif"]),
            "berhenti": s.get("berhenti"),
            "nama_server": s.get("nama_server") or "VPS",
            "telegram": s.get("telegram"),
            "terakhir_us": s.get("terakhir_us") or 0,
            "mulai_us": s.get("mulai_us") or 0,
        }
    except sqlite3.Error:
        return None


@router.get("/meta")
def public_meta(org=Depends(get_org_settings)):
    """Metadata publik aman untuk halaman Login (nama perusahaan/VPS dan zona waktu)."""
    return {
        "brand": "ASUNA",
        "tagline": "Anomaly Surveillance & Network Alerts",
        "nama_organisasi": org["nama_organisasi"],
        "zona_waktu": org["zona_waktu"],
        "zona_label": org["zona_label"],
        "zona_teks": org["zona_teks"],
    }


@router.post("/auth/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    ip = client_ip(request)
    username = body.username.strip()[:64]
    if login_diblokir(db, ip):
        catat_audit(db, "LOGIN_DIBLOKIR", aktor=username, ip=ip, kode=429)
        raise HTTPException(status_code=429, detail="Too many failed sign-in attempts. Try again in 15 minutes.")

    p = db.execute("SELECT * FROM pengguna WHERE username = ? AND aktif = 1", (username,)).fetchone()
    ok = verifikasi_password(p["hash_sandi"] if p else HASH_PALSU, body.password)
    if p and ok:
        sesi = mulai_payload_sesi(p)
        set_session_cookie(response, cfg, sesi)
        db.execute("UPDATE pengguna SET login_terakhir_utc = ? WHERE id = ?", (sekarang(), p["id"]))
        db.commit()
        catat_audit(db, "LOGIN_OK", aktor=username, ip=ip, kode=200)
        return {
            "user": serialize_user(p),
            "csrf_token": sesi["csrf"],
            "show_splash": True,
            "org": {
                "nama_organisasi": org["nama_organisasi"],
                "zona_waktu": org["zona_waktu"],
                "zona_label": org["zona_label"],
                "zona_teks": org["zona_teks"],
                "zona_offset": org["zona_offset"],
            },
            "sensor": _sensor_status(db_det),
        }

    catat_gagal_login(db, ip)
    catat_audit(db, "LOGIN_GAGAL", aktor=username, ip=ip, kode=401)
    raise HTTPException(status_code=401, detail="Invalid username or password.")


@router.post("/auth/logout")
def logout(
    request: Request,
    response: Response,
    auth=Depends(require_csrf),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    clear_session_cookie(response, cfg)
    catat_audit(db, "LOGOUT", aktor=p["username"], ip=client_ip(request), kode=200)
    return {"ok": True}


@router.get("/auth/me")
def me(
    auth=Depends(get_optional_auth),
    db_det=Depends(get_deteksi_db),
    org=Depends(get_org_settings),
):
    p, sesi = auth
    if p is None:
        return {
            "authenticated": False,
            "user": None,
            "csrf_token": None,
            "org": {
                "nama_organisasi": org["nama_organisasi"],
                "zona_waktu": org["zona_waktu"],
                "zona_label": org["zona_label"],
                "zona_teks": org["zona_teks"],
                "zona_offset": org["zona_offset"],
            },
            "sensor": None,
        }
    return {
        "authenticated": True,
        "user": serialize_user(p),
        "csrf_token": sesi["csrf"],
        "org": {
            "nama_organisasi": org["nama_organisasi"],
            "zona_waktu": org["zona_waktu"],
            "zona_label": org["zona_label"],
            "zona_teks": org["zona_teks"],
            "zona_offset": org["zona_offset"],
        },
        "sensor": _sensor_status(db_det),
    }
