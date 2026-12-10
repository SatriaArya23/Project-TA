# -*- coding: utf-8 -*-
"""Keamanan FastAPI: sesi cookie bertanda tangan (itsdangerous), CSRF header, RBAC, dan token Bearer."""
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

from .db import sekarang

BATAS_GAGAL_LOGIN = 5
JENDELA_GAGAL_MENIT = 15
BATAS_DIAM_DETIK = 30 * 60       # 30 menit diam -> otomatis keluar
BATAS_SESI_DETIK = 12 * 3600     # maks 12 jam sejak login

PERAN = {"admin": "Administrator", "analis": "Analyst", "viewer": "Viewer"}
KET_PERAN = {
    "admin": "Full access, including user management, model tuning, blocking, and server settings",
    "analis": "View all data, submit missed-attack / false-alarm reviews, and use AI Assistant",
    "viewer": "Read-only monitoring access",
}
HAK = {
    "lapor": ("admin", "analis"),
    "lihat_audit": ("admin", "analis"),
    "putuskan": ("admin",),
    "kelola_pengguna": ("admin",),
    "kelola_blokir": ("admin",),
    "kelola_model": ("admin",),
    "kelola_rekam": ("admin",),
    "kelola_ai": ("admin",),
    "pakai_ai": ("admin", "analis"),
}
HASH_PALSU = "scrypt:32768:8:1$AAAAAAAAAAAAAAAA$" + "0" * 128


def buat_token():
    return secrets.token_urlsafe(32)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def sidik_sandi(hash_sandi):
    return hashlib.sha256(hash_sandi.encode("utf-8")).hexdigest()[:16]


def hash_password(sandi):
    return generate_password_hash(sandi)


def verifikasi_password(hash_sandi, sandi):
    return check_password_hash(hash_sandi or HASH_PALSU, sandi or "")


def kini_detik():
    return int(time.time())


def _serializer(secret_key):
    return URLSafeTimedSerializer(secret_key, salt="asuna-session-v1")


def buat_cookie_sesi(secret_key, payload):
    return _serializer(secret_key).dumps(payload)


def baca_cookie_sesi(secret_key, token):
    if not token:
        return None
    try:
        data = _serializer(secret_key).loads(token, max_age=BATAS_SESI_DETIK + 60)
        return data if isinstance(data, dict) else None
    except (BadSignature, SignatureExpired):
        return None


def mulai_payload_sesi(p):
    t = kini_detik()
    return {
        "uid": int(p["id"]),
        "sv": sidik_sandi(p["hash_sandi"]),
        "masuk": t,
        "aktif": t,
        "csrf": secrets.token_urlsafe(32),
    }


def hak_pengguna(peran):
    return {k: (peran in roles) for k, roles in HAK.items()}


def boleh_peran(peran, hak):
    return peran in HAK.get(hak, ())


def cek_csrf_token(sesi, header_val):
    expected = (sesi or {}).get("csrf") or ""
    sent = (header_val or "").strip()
    return bool(expected and sent and hmac.compare_digest(sent, expected))


def token_bearer(db, auth_header, peran):
    h = auth_header or ""
    if not h.startswith("Bearer "):
        return None
    token = h[7:].strip()
    if not token or len(token) > 200:
        return None
    baris = db.execute(
        "SELECT t.*, i.nama AS instalasi_nama, i.aktif AS instalasi_aktif "
        "FROM token t LEFT JOIN instalasi i ON i.id = t.instalasi_id "
        "WHERE t.hash = ? AND t.dicabut_utc IS NULL",
        (hash_token(token),),
    ).fetchone()
    if baris is None or baris["peran"] != peran:
        return None
    if peran == "upload" and not baris["instalasi_aktif"]:
        return None
    db.execute("UPDATE token SET terakhir_dipakai_utc = ? WHERE id = ?", (sekarang(), baris["id"]))
    db.commit()
    return baris


def login_diblokir(db, ip):
    batas = (datetime.now(timezone.utc) - timedelta(minutes=JENDELA_GAGAL_MENIT)).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute("DELETE FROM gagal_login WHERE waktu_utc < ?", (batas,))
    n = db.execute("SELECT COUNT(*) FROM gagal_login WHERE ip = ?", (ip,)).fetchone()[0]
    db.commit()
    return n >= BATAS_GAGAL_LOGIN


def catat_gagal_login(db, ip):
    db.execute("INSERT INTO gagal_login (ip, waktu_utc) VALUES (?, ?)", (ip, sekarang()))
    db.commit()


def serialize_user(p):
    return {
        "id": int(p["id"]),
        "username": p["username"],
        "nama": p["nama"] or "",
        "peran": p["peran"],
        "peran_label": PERAN.get(p["peran"], p["peran"]),
        "instalasi_id": p["instalasi_id"],
        "aktif": bool(p["aktif"]),
        "wajib_ganti_sandi": bool(p["wajib_ganti_sandi"]),
        "avatar_warna": p["avatar_warna"] or "emas",
        "avatar_berkas": p["avatar_berkas"] or "",
        "avatar_url": ("/api/avatars/%d?v=%s" % (p["id"], p["avatar_berkas"])) if p["avatar_berkas"] else None,
        "dibuat_utc": p["dibuat_utc"],
        "login_terakhir_utc": p["login_terakhir_utc"],
        "hak": hak_pengguna(p["peran"]),
    }
