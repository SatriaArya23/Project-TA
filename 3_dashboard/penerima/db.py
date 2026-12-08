# -*- coding: utf-8 -*-
"""Basis data SQLite: instalasi, token, pengguna, berkas diterima, catatan audit, dan umpan balik deteksi."""
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import current_app, g

SKEMA = """
CREATE TABLE IF NOT EXISTS instalasi (
    id          INTEGER PRIMARY KEY,
    nama        TEXT UNIQUE NOT NULL,
    keterangan  TEXT,
    dibuat_utc  TEXT NOT NULL,
    aktif       INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS token (
    id                   INTEGER PRIMARY KEY,
    hash                 TEXT UNIQUE NOT NULL,
    peran                TEXT NOT NULL CHECK (peran IN ('upload', 'read')),
    instalasi_id         INTEGER REFERENCES instalasi(id),
    label                TEXT NOT NULL,
    dibuat_utc           TEXT NOT NULL,
    dicabut_utc          TEXT,
    terakhir_dipakai_utc TEXT
);
CREATE TABLE IF NOT EXISTS pengguna (
    id          INTEGER PRIMARY KEY,
    username    TEXT UNIQUE NOT NULL,
    hash_sandi  TEXT NOT NULL,
    -- admin = atasan: kelola pengguna dan keputusan umpan balik
    -- analis = bawahan yang boleh melapor umpan balik, viewer = pemantau baca-saja
    peran       TEXT NOT NULL CHECK (peran IN ('admin', 'analis', 'viewer')),
    instalasi_id INTEGER REFERENCES instalasi(id),
    dibuat_utc  TEXT NOT NULL,
    aktif       INTEGER NOT NULL DEFAULT 1,
    nama        TEXT,                         -- nama lengkap (opsional)
    dibuat_oleh TEXT,                         -- username admin pembuat; NULL = lewat tanids-kelola
    wajib_ganti_sandi INTEGER NOT NULL DEFAULT 0,   -- 1 = password sementara, harus diganti saat masuk
    login_terakhir_utc TEXT,
    avatar_warna TEXT NOT NULL DEFAULT 'emas',
    avatar_berkas TEXT
);
CREATE TABLE IF NOT EXISTS berkas (
    id            INTEGER PRIMARY KEY,
    instalasi_id  INTEGER NOT NULL REFERENCES instalasi(id),
    nama          TEXT NOT NULL,
    ukuran        INTEGER NOT NULL,
    sha256        TEXT NOT NULL,
    diterima_utc  TEXT NOT NULL,
    ip_pengirim   TEXT,
    UNIQUE (instalasi_id, nama)
);
CREATE TABLE IF NOT EXISTS audit (
    id           INTEGER PRIMARY KEY,
    waktu_utc    TEXT NOT NULL,
    jenis        TEXT NOT NULL,
    instalasi    TEXT,
    aktor        TEXT,
    ip           TEXT,
    nama_berkas  TEXT,
    ukuran       INTEGER,
    sha256       TEXT,
    kode_http    INTEGER,
    keterangan   TEXT
);
CREATE TABLE IF NOT EXISTS gagal_login (
    ip         TEXT NOT NULL,
    waktu_utc  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS statistik (
    berkas_id     INTEGER PRIMARY KEY REFERENCES berkas(id) ON DELETE CASCADE,
    paket         INTEGER,
    syn_masuk     INTEGER,      -- percobaan koneksi TCP baru dari luar ke server
    syn_ssh       INTEGER,      -- ... yang menuju port 22
    rst_keluar    INTEGER,      -- paket RST dari server (koneksi ditolak / port tertutup)
    ip_luar       INTEGER,      -- jumlah IP luar berbeda yang mengirim ke server
    ip_luar_json  TEXT,
    port_json     TEXT,         -- [[port, jumlah], ...] port tujuan koneksi baru terbanyak
    dihitung_utc  TEXT NOT NULL,
    galat         TEXT
);
CREATE TABLE IF NOT EXISTS umpan_balik (
    id              INTEGER PRIMARY KEY,
    dibuat_utc      TEXT NOT NULL,
    pelapor         TEXT NOT NULL,
    jenis           TEXT NOT NULL CHECK (jenis IN ('lolos', 'palsu')),   -- serangan lolos / alarm palsu
    src_ip          TEXT NOT NULL,
    mulai_us        INTEGER NOT NULL,     -- rentang waktu kejadian (mikrodetik UTC)
    akhir_us        INTEGER NOT NULL,
    keterangan      TEXT,
    status          TEXT NOT NULL,        -- baru / sudah_terdeteksi / terdeteksi_penyesuaian / pelatihan_ulang / selesai ...
    hasil_json      TEXT,                 -- hasil periksa ulang di modul deteksi (nids.umpan_balik)
    diperiksa_utc   TEXT,
    selesai_utc     TEXT,
    catatan_selesai TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_waktu  ON audit (waktu_utc);
CREATE INDEX IF NOT EXISTS idx_berkas_waktu ON berkas (diterima_utc);
CREATE TABLE IF NOT EXISTS ai_chat (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL,
    waktu_utc       TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    koneksi_nama    TEXT,
    model           TEXT,
    konten          TEXT NOT NULL,
    token_masuk     INTEGER,
    token_keluar    INTEGER,
    token_total     INTEGER,
    token_perkiraan INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ai_chat_user ON ai_chat (username, id);
CREATE TABLE IF NOT EXISTS ai_penggunaan (
    id           INTEGER PRIMARY KEY,
    waktu_utc    TEXT NOT NULL,
    sumber       TEXT NOT NULL,
    username     TEXT,
    koneksi_nama TEXT,
    provider     TEXT,
    model        TEXT,
    token_masuk  INTEGER NOT NULL DEFAULT 0,
    token_keluar INTEGER NOT NULL DEFAULT 0,
    token_total  INTEGER NOT NULL DEFAULT 0,
    perkiraan    INTEGER NOT NULL DEFAULT 0,
    dari_cache   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ai_usage_waktu ON ai_penggunaan (waktu_utc);
CREATE TABLE IF NOT EXISTS pengaturan (
    kunci TEXT PRIMARY KEY,
    nilai TEXT
);
"""


def sekarang():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def buka(path):
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 10000")
    return con


def inisialisasi(path):
    con = buka(path)
    con.execute("PRAGMA journal_mode = WAL")
    con.executescript(SKEMA)
    con.commit()
    migrasi_pengguna(con)
    con.close()


def migrasi_pengguna(con):
    """Basis data lama: tabel pengguna hanya mengenal peran admin/viewer dan belum punya kolom baru.
    SQLite tidak bisa mengubah CHECK, jadi tabel dibuat ulang lalu isinya disalin (akun lama tetap
    sama). Di dalam BEGIN IMMEDIATE dan diperiksa ulang, agar aman bila beberapa worker gunicorn
    menjalankannya bersamaan."""
    def lama():
        return "wajib_ganti_sandi" not in con.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'pengguna'").fetchone()[0]
    if lama():
        awal = con.isolation_level
        con.isolation_level = None
        try:
            con.execute("BEGIN IMMEDIATE")
            if lama():
                buat = SKEMA[SKEMA.index("CREATE TABLE IF NOT EXISTS pengguna"):]
                buat = buat[:buat.index(");") + 2].replace("IF NOT EXISTS pengguna", "pengguna_baru")
                con.execute(buat)
                con.execute("INSERT INTO pengguna_baru (id, username, hash_sandi, peran, instalasi_id, dibuat_utc, aktif) "
                            "SELECT id, username, hash_sandi, peran, instalasi_id, dibuat_utc, aktif FROM pengguna")
                con.execute("DROP TABLE pengguna")
                con.execute("ALTER TABLE pengguna_baru RENAME TO pengguna")
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
        finally:
            con.isolation_level = awal
    kolom = {r[1] for r in con.execute("PRAGMA table_info(pengguna)").fetchall()}
    if "avatar_warna" not in kolom:
        con.execute("ALTER TABLE pengguna ADD COLUMN avatar_warna TEXT NOT NULL DEFAULT 'emas'")
        con.commit()
    if "avatar_berkas" not in kolom:
        con.execute("ALTER TABLE pengguna ADD COLUMN avatar_berkas TEXT")
        con.commit()
    kol_ai = {r[1] for r in con.execute("PRAGMA table_info(ai_chat)").fetchall()}
    diubah_ai = False
    for nama_kol, ddl in (
        ("token_masuk", "INTEGER"),
        ("token_keluar", "INTEGER"),
        ("token_total", "INTEGER"),
        ("token_perkiraan", "INTEGER NOT NULL DEFAULT 0"),
    ):
        if nama_kol not in kol_ai:
            con.execute("ALTER TABLE ai_chat ADD COLUMN %s %s" % (nama_kol, ddl))
            diubah_ai = True
    if diubah_ai:
        con.commit()


def koneksi():
    if "db" not in g:
        g.db = buka(current_app.config["DB_PATH"])
    return g.db


def tutup(_=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def catat_audit(jenis, instalasi=None, aktor=None, ip=None, nama=None, ukuran=None, sha=None,
                kode=None, ket=None, db=None, waktu_utc=None):
    db = db or koneksi()
    db.execute(
        "INSERT INTO audit (waktu_utc, jenis, instalasi, aktor, ip, nama_berkas, ukuran, sha256, kode_http, keterangan) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (waktu_utc or sekarang(), jenis, instalasi, aktor, ip, nama, ukuran, sha, kode, ket))
    db.commit()


def tarik_audit_eksternal(path_eksternal, db=None):
    """Tarik peristiwa audit dari layanan nids-bot / worker model ke tabel SQLite `audit`."""
    if not path_eksternal:
        return 0
    try:
        from nids import audit_bersama
    except ImportError:
        return 0
    entri = audit_bersama.kuras(path_eksternal)
    if not entri:
        return 0
    db = db or koneksi()
    for a in entri:
        db.execute(
            "INSERT INTO audit (waktu_utc, jenis, instalasi, aktor, ip, nama_berkas, ukuran, sha256, kode_http, keterangan) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (a.get("waktu_utc") or sekarang(), a.get("jenis"), a.get("instalasi"), a.get("aktor"),
             a.get("ip"), a.get("nama_berkas"), a.get("ukuran"), a.get("sha256"),
             a.get("kode_http"), a.get("keterangan")))
    db.commit()
    return len(entri)


def catat_penggunaan_ai(sumber, username, hasil, db=None):
    """Simpan pemakaian token AI untuk satu panggilan (dashboard chat / ringkasan / IP / uji)."""
    if not isinstance(hasil, dict):
        return
    u = hasil.get("usage") or {}
    dari_cache = 1 if hasil.get("dari_cache") else 0
    masuk = int(u.get("masuk") or 0)
    keluar = int(u.get("keluar") or 0)
    total = int(u.get("total") or (masuk + keluar))
    if not dari_cache and total <= 0:
        return
    db = db or koneksi()
    db.execute(
        "INSERT INTO ai_penggunaan (waktu_utc, sumber, username, koneksi_nama, provider, model, "
        "token_masuk, token_keluar, token_total, perkiraan, dari_cache) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (hasil.get("waktu_utc") or sekarang(), sumber, username,
         hasil.get("profil_nama") or hasil.get("profil"),
         hasil.get("provider"), hasil.get("model"),
         masuk, keluar, total, 1 if u.get("perkiraan") else 0, dari_cache),
    )
    db.commit()


def tarik_penggunaan_ai_eksternal(path_eksternal, db=None):
    """Tarik catatan pemakaian token AI dari layanan nids-bot ke tabel SQLite `ai_penggunaan`."""
    if not path_eksternal:
        return 0
    try:
        from nids import asisten_ai
    except ImportError:
        return 0
    entri = asisten_ai.kuras_penggunaan_eksternal(path_eksternal)
    if not entri:
        return 0
    db = db or koneksi()
    for e in entri:
        db.execute(
            "INSERT INTO ai_penggunaan (waktu_utc, sumber, username, koneksi_nama, provider, model, "
            "token_masuk, token_keluar, token_total, perkiraan, dari_cache) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (e.get("waktu_utc") or sekarang(), e.get("sumber") or "telegram", e.get("username"),
             e.get("koneksi_nama"), e.get("provider"), e.get("model"),
             int(e.get("token_masuk") or 0), int(e.get("token_keluar") or 0),
             int(e.get("token_total") or 0), int(e.get("perkiraan") or 0), int(e.get("dari_cache") or 0)),
        )
    db.commit()
    return len(entri)


def ringkas_penggunaan_ai(db=None, offset_jam=8):
    """Ringkasan pemakaian token AI (hari ini lokal, 30 hari, total akumulasi, serta rincian per model)."""
    db = db or koneksi()
    kini_utc = datetime.now(timezone.utc)
    tz_lokal = timezone(timedelta(hours=int(offset_jam)))
    awal_hari_lokal = kini_utc.astimezone(tz_lokal).replace(hour=0, minute=0, second=0, microsecond=0)
    awal_hari_iso = awal_hari_lokal.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    awal_30h_iso = (kini_utc - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _agg(where="", params=()):
        r = db.execute(
            "SELECT COUNT(*) AS panggilan, COALESCE(SUM(token_masuk), 0) AS masuk, "
            "COALESCE(SUM(token_keluar), 0) AS keluar, COALESCE(SUM(token_total), 0) AS total, "
            "COALESCE(SUM(dari_cache), 0) AS cache_hit, MAX(perkiraan) AS ada_perkiraan "
            "FROM ai_penggunaan" + where, params,
        ).fetchone()
        return {
            "panggilan": int(r["panggilan"] or 0),
            "masuk": int(r["masuk"] or 0),
            "keluar": int(r["keluar"] or 0),
            "total": int(r["total"] or 0),
            "cache_hit": int(r["cache_hit"] or 0),
            "ada_perkiraan": bool(r["ada_perkiraan"]),
        }

    per_model = [dict(r) for r in db.execute(
        "SELECT COALESCE(koneksi_nama, '-') AS koneksi_nama, COALESCE(model, '-') AS model, "
        "COUNT(*) AS panggilan, COALESCE(SUM(token_masuk), 0) AS masuk, "
        "COALESCE(SUM(token_keluar), 0) AS keluar, COALESCE(SUM(token_total), 0) AS total, "
        "MAX(waktu_utc) AS terakhir_utc "
        "FROM ai_penggunaan WHERE dari_cache = 0 "
        "GROUP BY COALESCE(koneksi_nama, '-'), COALESCE(model, '-') "
        "ORDER BY total DESC, panggilan DESC LIMIT 12"
    ).fetchall()]
    return {
        "hari_ini": _agg(" WHERE waktu_utc >= ?", (awal_hari_iso,)),
        "bulan_ini": _agg(" WHERE waktu_utc >= ?", (awal_30h_iso,)),
        "total": _agg(),
        "per_model": per_model,
    }


TAGLINE_BAWAAN = "Anomaly Surveillance & Network Alerts"
_TAGLINE_LAMA = ("", "Anomaly Detection", "Anomaly Surveillance and Unified Network Alerting")

PENGATURAN_BAWAAN = {
    "nama_organisasi": "",
    "tagline_organisasi": TAGLINE_BAWAAN,
    "logo_berkas": "",
    "zona_waktu": "WITA",
}


def baca_pengaturan(db=None):
    """Baca pengaturan organisasi & branding (nilai bawaan aman bila belum diatur)."""
    db = db or koneksi()
    hasil = dict(PENGATURAN_BAWAAN)
    for r in db.execute("SELECT kunci, nilai FROM pengaturan").fetchall():
        if r["kunci"] in hasil and r["nilai"] is not None:
            hasil[r["kunci"]] = r["nilai"]
    if hasil.get("tagline_organisasi") in _TAGLINE_LAMA:
        hasil["tagline_organisasi"] = TAGLINE_BAWAAN
    return hasil


def simpan_pengaturan(pasangan, db=None):
    """Simpan satu atau lebih kunci pengaturan organisasi ke SQLite."""
    db = db or koneksi()
    for k, v in pasangan.items():
        if k in PENGATURAN_BAWAAN:
            db.execute(
                "INSERT INTO pengaturan (kunci, nilai) VALUES (?, ?) "
                "ON CONFLICT(kunci) DO UPDATE SET nilai = excluded.nilai",
                (k, "" if v is None else str(v)),
            )
    db.commit()
