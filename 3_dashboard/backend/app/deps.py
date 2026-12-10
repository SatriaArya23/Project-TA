# -*- coding: utf-8 -*-
"""Dependensi FastAPI (Depends): DB, autentikasi sesi cookie, RBAC, CSRF, dan pengaturan organisasi."""
import hmac
from typing import Optional

from fastapi import Depends, HTTPException, Request, Response

from .db import baca_pengaturan, buka, buka_deteksi, catat_audit
from .lib import waktu
from .security import (
    BATAS_DIAM_DETIK,
    BATAS_SESI_DETIK,
    baca_cookie_sesi,
    boleh_peran,
    buat_cookie_sesi,
    cek_csrf_token,
    kini_detik,
    sidik_sandi,
)


def get_cfg(request: Request) -> dict:
    return request.app.state.cfg


def client_ip(request: Request) -> str:
    cfg = get_cfg(request)
    if cfg.get("BEHIND_PROXY"):
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip() or "-"
    return (request.client.host if request.client else None) or "-"


def get_db(request: Request):
    con = buka(get_cfg(request)["DB_PATH"])
    try:
        yield con
    finally:
        con.close()


def get_deteksi_db(request: Request):
    con = buka_deteksi(get_cfg(request).get("DETEKSI_DB"))
    try:
        yield con
    finally:
        if con is not None:
            con.close()


def get_org_settings(db=Depends(get_db)) -> dict:
    raw = baca_pengaturan(db)
    tz, kode, label, jam = waktu.info_zona(raw.get("zona_waktu"))
    raw["zona_waktu"] = kode
    raw["zona_label"] = kode
    raw["zona_teks"] = label
    raw["zona_offset"] = jam
    raw["tz"] = tz
    return raw


def set_session_cookie(response: Response, cfg: dict, payload: dict):
    response.set_cookie(
        key=cfg["SESSION_COOKIE_NAME"],
        value=buat_cookie_sesi(cfg["SECRET_KEY"], payload),
        httponly=True,
        secure=bool(cfg.get("SESSION_COOKIE_SECURE", True)),
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, cfg: dict):
    response.delete_cookie(key=cfg["SESSION_COOKIE_NAME"], path="/")


def get_optional_auth(request: Request, response: Response, db=Depends(get_db)):
    """Kembalikan (user_row, session_dict) bila cookie sesi sah & belum kedaluwarsa, atau (None, None)."""
    cfg = get_cfg(request)
    raw = request.cookies.get(cfg["SESSION_COOKIE_NAME"])
    sesi = baca_cookie_sesi(cfg["SECRET_KEY"], raw)
    if not sesi or "uid" not in sesi:
        return None, None
    t = kini_detik()
    masuk, aktif = sesi.get("masuk"), sesi.get("aktif")
    if masuk is None or aktif is None or (t - aktif) > BATAS_DIAM_DETIK or (t - masuk) > BATAS_SESI_DETIK:
        clear_session_cookie(response, cfg)
        return None, None
    p = db.execute("SELECT * FROM pengguna WHERE id = ? AND aktif = 1", (sesi["uid"],)).fetchone()
    if p is None or not hmac.compare_digest(sesi.get("sv", ""), sidik_sandi(p["hash_sandi"])):
        clear_session_cookie(response, cfg)
        return None, None
    if (t - aktif) >= 60:
        sesi = dict(sesi)
        sesi["aktif"] = t
        set_session_cookie(response, cfg, sesi)
    return p, sesi


def require_auth(
    request: Request,
    auth=Depends(get_optional_auth),
):
    """Wajib login (dan memblokir akses non-profil bila akun wajib ganti password sementara)."""
    p, sesi = auth
    if p is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    path = request.url.path
    if p["wajib_ganti_sandi"] and not path.startswith(("/api/auth/", "/api/profile", "/api/avatars/", "/api/meta")):
        raise HTTPException(status_code=403, detail="Password change required before accessing dashboard.")
    return p, sesi


def require_csrf(request: Request, auth=Depends(require_auth)):
    """Validasi header X-CSRF-Token pada semua aksi mutasi (POST/PUT/PATCH/DELETE)."""
    p, sesi = auth
    hdr = request.headers.get("x-csrf-token") or request.headers.get("X-CSRF-Token") or ""
    if not cek_csrf_token(sesi, hdr):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token. Reload the page and try again.")
    return p, sesi


def require_perm(hak: str, pesan: Optional[str] = None):
    def _dep(request: Request, auth=Depends(require_auth), db=Depends(get_db)):
        p, sesi = auth
        if not boleh_peran(p["peran"], hak):
            try:
                catat_audit(
                    db, "AKSES_DITOLAK", aktor=p["username"], ip=client_ip(request),
                    kode=403, ket="%s %s (hak: %s)" % (request.method, request.url.path[:120], hak),
                )
            except Exception:
                pass
            raise HTTPException(status_code=403, detail=pesan or "Your account does not have permission for this action.")
        return p, sesi
    return _dep


def require_perm_csrf(hak: str, pesan: Optional[str] = None):
    def _dep(request: Request, auth=Depends(require_csrf), db=Depends(get_db)):
        p, sesi = auth
        if not boleh_peran(p["peran"], hak):
            try:
                catat_audit(
                    db, "AKSES_DITOLAK", aktor=p["username"], ip=client_ip(request),
                    kode=403, ket="%s %s (hak: %s)" % (request.method, request.url.path[:120], hak),
                )
            except Exception:
                pass
            raise HTTPException(status_code=403, detail=pesan or "Your account does not have permission for this action.")
        return p, sesi
    return _dep
