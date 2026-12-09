# -*- coding: utf-8 -*-
"""Dashboard web: login, rekaman lalu lintas (per hari / per jam), unduhan, catatan audit. Halaman utama = /deteksi."""
import os
import re
import secrets
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

from flask import (Blueprint, Response, abort, current_app, g, redirect, render_template, request, send_file,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import harian, statistik, waktu
from .api import ringkasan
from .db import (baca_pengaturan, catat_audit, koneksi, sekarang, simpan_pengaturan, tarik_audit_eksternal)
from .keamanan import (KET_PERAN, PERAN, boleh, catat_gagal_login, cek_csrf, csrf_token, ip_klien, login_diblokir,
                       mulai_sesi, pengguna_aktif, sidik_sandi, wajib_hak, wajib_login)
from nids import rekam_kendali  # noqa: E402
from nids import telegram_konfig  # noqa: E402

bp = Blueprint("web", __name__)
PER_HALAMAN = 50
# Hash palsu agar waktu respons sama, baik username ada maupun tidak.
HASH_PALSU = "scrypt:32768:8:1$AAAAAAAAAAAAAAAA$" + "0" * 128


def pengaturan_aktif():
    if "_pengaturan" not in g:
        raw = baca_pengaturan()
        tz, kode, label, jam = waktu.info_zona(raw.get("zona_waktu"))
        raw["zona_waktu"] = kode
        raw["zona_label"] = kode
        raw["zona_teks"] = label
        raw["zona_offset"] = jam
        raw["tz"] = tz
        g._pengaturan = raw
    return g._pengaturan


def _ambil_loader_login():
    return bool(session.pop("tampil_loader", False))


@bp.app_context_processor
def isi_template():
    org = pengaturan_aktif()
    return {
        "pengguna": pengguna_aktif(),
        "csrf_token": csrf_token,
        "nama_peran": PERAN,
        "boleh_kelola_pengguna": boleh("kelola_pengguna"),
        "boleh_rekam": boleh("kelola_rekam"),
        "boleh_audit": boleh("lihat_audit"),
        "branding": org,
        "zona_label": org["zona_label"],
        "zona_teks": org["zona_teks"],
        "tampilkan_loader_login": _ambil_loader_login,
    }


@bp.app_template_filter("wita")
def filter_wita(iso_utc):
    return waktu.teks_wita(waktu.dari_iso(iso_utc), tz=pengaturan_aktif()["tz"])


@bp.app_template_filter("direkam")
def filter_direkam(nama):
    return waktu.teks_wita(waktu.mulai_rekam(nama), tz=pengaturan_aktif()["tz"])


@bp.app_template_filter("lalu")
def filter_lalu(iso_utc):
    return waktu.teks_lalu(waktu.dari_iso(iso_utc))


@bp.app_template_filter("macet")
def filter_macet(iso_utc):
    return waktu.macet(waktu.dari_iso(iso_utc))


@bp.app_template_filter("tanggal")
def filter_tanggal(t):
    return harian.teks_tanggal(t)


@bp.app_template_filter("angka")
def filter_angka(n):
    return "{:,}".format(int(n or 0))


@bp.app_template_filter("ukuran")
def ukuran(n):
    n = float(n or 0)
    for s in ("B", "KB", "MB", "GB"):
        if n < 1024 or s == "GB":
            return ("%.0f %s" if s == "B" else "%.1f %s") % (n, s)
        n /= 1024


def lingkup():
    """instalasi_id yang boleh dilihat pengguna (None = semua)."""
    p = pengguna_aktif()
    return None if p["peran"] == "admin" else p["instalasi_id"]


def halaman():
    try:
        return max(1, int(request.args.get("hal", 1)))
    except ValueError:
        return 1


# ----------------------------------------------------------------------- login
@bp.route("/login", methods=["GET", "POST"])
def login():
    pesan = None
    if request.method == "POST":
        cek_csrf()
        ip = ip_klien()
        username = request.form.get("username", "").strip()[:64]
        if login_diblokir(ip):
            pesan = "Too many failed sign-in attempts. Try again in 15 minutes."
            catat_audit("LOGIN_DIBLOKIR", aktor=username, ip=ip, kode=429)
        else:
            p = koneksi().execute("SELECT * FROM pengguna WHERE username = ? AND aktif = 1", (username,)).fetchone()
            ok = check_password_hash(p["hash_sandi"] if p else HASH_PALSU, request.form.get("password", ""))
            if p and ok:
                session.clear()
                session.permanent = False       # cookie sesi browser; batas 30 menit diam / 12 jam dicek di server
                mulai_sesi(p)
                session["tampil_loader"] = True
                koneksi().execute("UPDATE pengguna SET login_terakhir_utc = ? WHERE id = ?", (sekarang(), p["id"]))
                catat_audit("LOGIN_OK", aktor=username, ip=ip, kode=200)
                lanjut = request.args.get("lanjut", "")
                aman = lanjut.startswith("/") and not lanjut.startswith("//") and not urlsplit(lanjut).netloc
                return redirect(lanjut if aman else url_for("deteksi.ringkasan"))
            catat_gagal_login(ip)
            catat_audit("LOGIN_GAGAL", aktor=username, ip=ip, kode=401)
            pesan = "Invalid username or password."
    return render_template("login.html", pesan=pesan), (401 if pesan else 200)


@bp.post("/logout")
def logout():
    cek_csrf()
    session.clear()
    return redirect(url_for("web.login"))


# ----------------------------------------------------------------------- halaman
@bp.get("/")
@wajib_login
def akar():
    return redirect(url_for("deteksi.ringkasan"))


def _rekam_siap():
    path = current_app.config.get("REKAM_CMD_PATH")
    if not path:
        return False
    folder = os.path.dirname(os.path.abspath(path))
    return os.path.isdir(folder) and os.access(folder, os.W_OK)


DURASI_REKAM_EN = [
    ("1j", "1 hour", 3600),
    ("6j", "6 hours", 21600),
    ("24j", "24 hours", 86400),
    ("3h", "3 days", 259200),
    ("7h", "7 days", 604800),
    ("terus", "Continuous", None),
]
_REKAM_LABEL_EN = {
    "1 jam": "1 hour", "6 jam": "6 hours", "24 jam": "24 hours",
    "3 hari": "3 days", "7 hari": "7 days", "Terus-menerus": "Continuous",
}


@bp.get("/rekaman")
@wajib_login
def beranda():
    lingk = lingkup()
    org = pengaturan_aktif()
    rows = harian.baris(koneksi(), lingk)
    hari = harian.per_hari(rows)
    siap = _rekam_siap()
    rekam_st = rekam_kendali.baca_status(current_app.config.get("REKAM_STATUS_PATH")) if siap else None
    if rekam_st and rekam_st.get("durasi_label"):
        rekam_st = dict(rekam_st)
        rekam_st["durasi_label"] = _REKAM_LABEL_EN.get(rekam_st["durasi_label"], rekam_st["durasi_label"])
    rekam_cmd = rekam_kendali.baca_perintah(current_app.config.get("REKAM_CMD_PATH")) if siap else None
    ok_pesan = session.pop("_rekam_ok", None)
    galat_pesan = session.pop("_rekam_galat", None)
    return render_template("beranda.html", ringkasan=[r for r in ringkasan(lingk) if r["aktif"] or r["jumlah"]],
                           hari=hari[:7], total=harian.total(hari), g_hari=harian.grafik_harian(hari),
                           g_jam=harian.grafik_per_jam(rows, tz=org["tz"], zona_label=org["zona_label"]),
                           rekam_siap=siap, rekam_st=rekam_st,
                           rekam_cmd=rekam_cmd, durasi_rekam=DURASI_REKAM_EN,
                           ok_pesan=ok_pesan, galat_pesan=galat_pesan)


@bp.post("/rekaman/kendali")
@wajib_login
def kendali_rekaman():
    cek_csrf()
    wajib_hak("kelola_rekam", "Only administrators can start or stop traffic recording.")
    if not _rekam_siap():
        abort(503, "Shared recorder directory is not available on this server (run pasang-deteksi.sh).")
    f, p = request.form, pengguna_aktif()
    aksi = f.get("aksi", "")
    path_cmd = current_app.config["REKAM_CMD_PATH"]
    try:
        if aksi == "mulai":
            durasi = f.get("durasi", "24j")
            catatan = f.get("catatan", "")[:120]
            cmd = rekam_kendali.minta_mulai(path_cmd, durasi=durasi, oleh=p["username"], catatan=catatan)
            dur_en = _REKAM_LABEL_EN.get(cmd["durasi_label"], cmd["durasi_label"])
            catat_audit("REKAM_MULAI", aktor=p["username"], ip=ip_klien(), kode=200,
                        ket="durasi=%s (%s)" % (cmd["durasi_label"], cmd["catatan"] or "-"))
            session["_rekam_ok"] = "Start recording command (%s) sent. Recorder service activates within a few seconds." % dur_en
        elif aksi == "berhenti":
            rekam_kendali.minta_berhenti(path_cmd, oleh=p["username"])
            catat_audit("REKAM_BERHENTI", aktor=p["username"], ip=ip_klien(), kode=200, ket="stop & save")
            session["_rekam_ok"] = "Stop recording command sent. Latest packet headers are being finalized and archived."
        else:
            catat_audit("REKAM_MULAI_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="unknown action: " + aksi)
            raise ValueError("Unknown recording control action.")
    except ValueError as e:
        catat_audit("REKAM_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket=str(e))
        session["_rekam_galat"] = str(e)
    return redirect(url_for("web.beranda"))


@bp.get("/berkas")
@wajib_login
def berkas():
    """Tanpa ?tanggal: satu baris per hari. Dengan ?tanggal=YYYY-MM-DD: berkas per jam hari itu."""
    lingk, hal = lingkup(), halaman()
    db = koneksi()
    if not request.args.get("tanggal"):
        hari = harian.per_hari(harian.baris(db, lingk, request.args.get("instalasi") if lingk is None else None))
        semua_inst = db.execute("SELECT nama FROM instalasi ORDER BY nama").fetchall() if lingk is None else []
        return render_template("hari.html", hari=hari, total=harian.total(hari), semua_inst=semua_inst)
    syarat, nilai = [], []
    if lingk is not None:
        syarat.append("b.instalasi_id = ?"); nilai.append(lingk)
    elif request.args.get("instalasi"):
        syarat.append("i.nama = ?"); nilai.append(request.args["instalasi"])
    rentang = waktu.rentang_nama_untuk_tanggal_wita(request.args.get("tanggal"))
    if rentang:                                   # tanggal WITA -> rentang nama berkas (UTC)
        syarat.append("b.nama >= ? AND b.nama < ?"); nilai.extend(rentang)
    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""
    dasar = (" FROM berkas b JOIN instalasi i ON i.id = b.instalasi_id"
             " LEFT JOIN statistik s ON s.berkas_id = b.id" + where)
    total = db.execute("SELECT COUNT(*)" + dasar, nilai).fetchone()[0]
    rows = db.execute("SELECT b.*, i.nama AS instalasi, s.paket, s.syn_masuk, s.ip_luar" + dasar +
                      " ORDER BY b.nama DESC, b.id DESC LIMIT ? OFFSET ?",
                      nilai + [PER_HALAMAN, (hal - 1) * PER_HALAMAN]).fetchall()
    semua_inst = db.execute("SELECT nama FROM instalasi ORDER BY nama").fetchall() if lingk is None else []
    pilih_inst = rows[0]["instalasi"] if rows else request.args.get("instalasi")
    return render_template("berkas.html", rows=rows, total=total, hal=hal, per=PER_HALAMAN, semua_inst=semua_inst,
                           tanggal=request.args.get("tanggal"), pilih_inst=pilih_inst)


@bp.get("/berkas/<int:berkas_id>/unduh")
@wajib_login
def unduh(berkas_id):
    lingk = lingkup()
    r = koneksi().execute("SELECT b.*, i.nama AS instalasi FROM berkas b JOIN instalasi i ON i.id = b.instalasi_id "
                          "WHERE b.id = ?", (berkas_id,)).fetchone()
    if r is None or (lingk is not None and r["instalasi_id"] != lingk):
        abort(404)
    catat_audit("UNDUH", instalasi=r["instalasi"], aktor=pengguna_aktif()["username"], ip=ip_klien(),
                nama=r["nama"], ukuran=r["ukuran"], sha=r["sha256"], kode=200, ket="lewat dashboard")
    return send_file(os.path.join(current_app.config["BERKAS_DIR"], r["instalasi"], r["nama"]),
                     mimetype="application/gzip", as_attachment=True, download_name=r["nama"])


@bp.get("/hari/<instalasi>/<tanggal>/unduh")
@wajib_login
def unduh_hari(instalasi, tanggal):
    """Semua rekaman per jam pada satu tanggal WITA, digabung menjadi satu berkas pcap.gz."""
    lingk = lingkup()
    db = koneksi()
    inst = db.execute("SELECT * FROM instalasi WHERE nama = ?", (instalasi,)).fetchone()
    rentang = waktu.rentang_nama_untuk_tanggal_wita(tanggal)
    if inst is None or rentang is None or (lingk is not None and inst["id"] != lingk):
        abort(404)
    rows = db.execute("SELECT nama, ukuran FROM berkas WHERE instalasi_id = ? AND nama >= ? AND nama < ? "
                      "ORDER BY nama", (inst["id"],) + tuple(rentang)).fetchall()
    if not rows:
        abort(404)
    nama = "harian_%s_%s.hdr.pcap.gz" % (instalasi, tanggal)
    folder = os.path.join(current_app.config["BERKAS_DIR"], instalasi)
    catat_audit("UNDUH_HARIAN", instalasi=instalasi, aktor=pengguna_aktif()["username"], ip=ip_klien(), nama=nama,
                ukuran=sum(r["ukuran"] for r in rows), kode=200,
                ket="%d berkas per jam digabung (%s s.d. %s)" % (len(rows), rows[0]["nama"], rows[-1]["nama"]))
    return Response(statistik.gabung_gzip([os.path.join(folder, r["nama"]) for r in rows]),
                    mimetype="application/gzip",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % nama})


KATEGORI_AUDIT = [
    ("aksi", "Security & Admin Actions", None),
    ("semua", "All Records (incl. uploads)", ()),
    ("blokir", "Blocking & Firewall", ("BLOKIR_", "TELEGRAM_BLOKIR", "TELEGRAM_BUKA")),
    ("deteksi", "Review & Adaptation", ("UMPAN_BALIK", "ADAPTASI_", "UNDUH_KASUS")),
    ("model", "Model Management", ("MODEL_",)),
    ("ai", "AI Assistant", ("AI_", "TELEGRAM_AI")),
    ("pengguna", "Auth, Users & Settings", ("LOGIN_", "LOGOUT", "PENGGUNA_", "GANTI_SANDI", "PROFIL_UBAH", "PENGATURAN_ORG", "TELEGRAM_KONFIG", "TELEGRAM_UJI", "TELEGRAM_GAGAL", "AKSES_DITOLAK", "AUDIT_EKSPOR")),
    ("rekaman", "Traffic Capture & PCAP", ("UPLOAD_", "UNDUH", "REKAM_")),
]
_AUDIT_KAT_MAP = {k: awalan for k, _, awalan in KATEGORI_AUDIT}

LABEL_AUDIT = {
    "BLOKIR_TAMBAH": "Manual IP Block",
    "BLOKIR_HAPUS": "Unblock IP",
    "BLOKIR_GAGAL": "IP Block Rejected",
    "TELEGRAM_BLOKIR": "Block IP",
    "TELEGRAM_BLOKIR_GAGAL": "Block IP Failed",
    "TELEGRAM_BUKA": "Unblock IP",
    "ADAPTASI_TAMBAH": "Add Model Adaptation",
    "ADAPTASI_HAPUS": "Remove Model Adaptation",
    "ADAPTASI_GAGAL": "Model Adaptation Failed",
    "MODEL_MODE": "Change Detection Mode",
    "MODEL_AKTIFKAN": "Activate Model Version",
    "MODEL_NAMA": "Rename Model Profile",
    "MODEL_AMBANG": "Adjust Model Threshold",
    "MODEL_HAPUS": "Delete Model Version",
    "MODEL_UNGGAH": "Upload New Model",
    "MODEL_IMPOR_OK": "Model Validation Passed",
    "MODEL_IMPOR_GAGAL": "Model Validation Failed",
    "MODEL_GAGAL": "Model Update Failed",
    "UMPAN_BALIK": "Traffic Review",
    "UNDUH_KASUS": "Export Retraining Cases",
    "AI_TAMBAH": "Add AI Connection",
    "AI_AKTIFKAN": "Set Default AI Connection",
    "AI_MODEL": "Change Default AI Model",
    "AI_SYNC_MODEL": "Refresh AI Model List",
    "AI_UJI": "Test AI Connection",
    "AI_HAPUS": "Delete AI Connection",
    "AI_TANYA": "AI Assistant Chat",
    "AI_RINGKAS": "AI Security Summary",
    "AI_ANALISIS_IP": "AI IP Analysis",
    "AI_CHAT_RESET": "Reset AI Chat",
    "AI_GAGAL": "AI Request Failed",
    "PENGATURAN_ORG": "Update Organization Branding",
    "TELEGRAM_KONFIG": "Update Telegram Settings",
    "TELEGRAM_UJI": "Send Telegram Test Alert",
    "TELEGRAM_GAGAL": "Telegram Action Failed",
    "TELEGRAM_AI": "AI Assistant Command",
    "TELEGRAM_AI_GAGAL": "AI Command Failed",
    "REKAM_MULAI": "Start Traffic Recording",
    "REKAM_BERHENTI": "Stop Traffic Recording",
    "UPLOAD_DITERIMA": "PCAP Archive Received",
    "UPLOAD_DUPLIKAT": "Duplicate PCAP Archive",
    "UNDUH": "Download PCAP Archive",
    "UNDUH_HARIAN": "Download Daily Archive",
    "LOGIN_OK": "Sign-In Succeeded",
    "LOGIN_GAGAL": "Sign-In Failed",
    "LOGOUT": "Sign Out",
    "AKSES_DITOLAK": "Access Denied (RBAC)",
    "PENGGUNA_TAMBAH": "Create User Account",
    "PENGGUNA_UBAH": "Update User Account",
    "PROFIL_UBAH": "Update Profile",
    "GANTI_SANDI": "Change Password",
    "AUDIT_EKSPOR": "Export Audit CSV",
}


def _meta_audit(row):
    j = row["jenis"] or ""
    aktor = row["aktor"] or ""
    if "GAGAL" in j or "DITOLAK" in j:
        kls = "mati"
    elif j.startswith(("ADAPTASI_", "MODEL_")):
        kls = "model"
    elif j.startswith(("TELEGRAM_BLOKIR", "TELEGRAM_BUKA", "BLOKIR_", "REKAM_")) or j == "AI_HAPUS":
        kls = "waspada"
    elif j.startswith(("AI_", "TELEGRAM_AI", "PENGGUNA_")) or j in ("UMPAN_BALIK", "LOGIN_OK", "PROFIL_UBAH", "GANTI_SANDI", "PENGATURAN_ORG", "TELEGRAM_KONFIG", "TELEGRAM_UJI"):
        kls = "ok"
    else:
        kls = "netral"

    if j in ("TELEGRAM_KONFIG", "TELEGRAM_UJI", "TELEGRAM_GAGAL"):
        sumber = "Web Dashboard"
    elif j.startswith("TELEGRAM_") or aktor.startswith(("telegram", "tg:")):
        sumber = "Telegram Bot"
    elif j.startswith("UPLOAD_"):
        sumber = "Recorder / API"
    elif j.startswith("MODEL_IMPOR"):
        sumber = "Model Service"
    else:
        sumber = "Web Dashboard"

    label = LABEL_AUDIT.get(j) or j.replace("_", " ").capitalize()
    return {"label": label, "kls": kls, "sumber": sumber}


@bp.get("/audit")
@wajib_login
def audit():
    wajib_hak("lihat_audit", "Only administrators and analysts can view the operational audit log.")
    p = pengguna_aktif()
    hal = halaman()
    db = koneksi()
    tarik_audit_eksternal(current_app.config.get("AUDIT_EKSTERNAL_PATH"), db=db)

    syarat_scope, nilai_scope = [], []
    if p["peran"] == "viewer":
        if p["instalasi_id"] is not None:
            row_inst = db.execute("SELECT nama FROM instalasi WHERE id = ?", (p["instalasi_id"],)).fetchone()
            syarat_scope.append("instalasi = ?")
            nilai_scope.append(row_inst["nama"] if row_inst else "__tidak_ada__")
        else:
            syarat_scope.append("1 = 0")

    where_scope = (" WHERE " + " AND ".join(syarat_scope)) if syarat_scope else ""
    ringkas_row = db.execute(
        "SELECT "
        "COUNT(*) AS semua, "
        "SUM(CASE WHEN jenis NOT IN ('UPLOAD_DITERIMA','UPLOAD_DUPLIKAT') THEN 1 ELSE 0 END) AS aksi, "
        "SUM(CASE WHEN jenis LIKE 'BLOKIR_%' OR jenis LIKE 'TELEGRAM_BLOKIR%' OR jenis = 'TELEGRAM_BUKA' "
        "    OR jenis LIKE 'MODEL_%' OR jenis LIKE 'ADAPTASI_%' OR jenis = 'UMPAN_BALIK' THEN 1 ELSE 0 END) AS keamanan, "
        "SUM(CASE WHEN jenis LIKE 'AI_%' OR jenis LIKE 'TELEGRAM_AI%' THEN 1 ELSE 0 END) AS ai, "
        "SUM(CASE WHEN jenis LIKE '%GAGAL%' OR jenis = 'AKSES_DITOLAK' OR kode_http >= 400 THEN 1 ELSE 0 END) AS peringatan "
        "FROM audit" + where_scope,
        nilai_scope,
    ).fetchone()
    ringkas_audit = {
        "aksi": ringkas_row["aksi"] or 0,
        "semua": ringkas_row["semua"] or 0,
        "keamanan": ringkas_row["keamanan"] or 0,
        "ai": ringkas_row["ai"] or 0,
        "peringatan": ringkas_row["peringatan"] or 0,
    }

    syarat, nilai = list(syarat_scope), list(nilai_scope)
    kat = request.args.get("kategori", "aksi").strip().lower()
    if kat not in _AUDIT_KAT_MAP:
        kat = "aksi"
    awalan = _AUDIT_KAT_MAP[kat]
    if kat == "aksi":
        syarat.append("jenis NOT IN ('UPLOAD_DITERIMA', 'UPLOAD_DUPLIKAT')")
    elif awalan:
        syarat.append("(" + " OR ".join("jenis LIKE ?" for _ in awalan) + ")")
        nilai.extend(a + "%" for a in awalan)

    tanggal_s = (request.args.get("tanggal") or "").strip()
    if tanggal_s:
        rentang = waktu.rentang_nama_untuk_tanggal_wita(tanggal_s)
        if rentang:
            t0 = "%s-%s-%sT%s:%s:%sZ" % (rentang[0][4:8], rentang[0][8:10], rentang[0][10:12],
                                         rentang[0][13:15], rentang[0][15:17], rentang[0][17:19])
            t1 = "%s-%s-%sT%s:%s:%sZ" % (rentang[1][4:8], rentang[1][8:10], rentang[1][10:12],
                                         rentang[1][13:15], rentang[1][15:17], rentang[1][17:19])
            syarat.append("waktu_utc >= ? AND waktu_utc < ?")
            nilai.extend([t0, t1])

    cari = (request.args.get("cari") or "").strip()[:80]
    if cari:
        like = "%" + cari + "%"
        syarat.append("(COALESCE(jenis,'') LIKE ? OR COALESCE(aktor,'') LIKE ? OR COALESCE(ip,'') LIKE ? "
                      "OR COALESCE(nama_berkas,'') LIKE ? OR COALESCE(keterangan,'') LIKE ?)")
        nilai.extend([like] * 5)

    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""

    if request.args.get("format") == "csv":
        import csv
        import io
        rows_csv = db.execute("SELECT * FROM audit" + where + " ORDER BY waktu_utc DESC, id DESC LIMIT 5000", nilai).fetchall()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["waktu_utc", "jenis", "instalasi", "aktor", "ip", "nama_berkas", "ukuran", "sha256", "kode_http", "keterangan"])
        for a in rows_csv:
            w.writerow([a["waktu_utc"], a["jenis"], a["instalasi"] or "", a["aktor"] or "", a["ip"] or "",
                        a["nama_berkas"] or "", "" if a["ukuran"] is None else a["ukuran"], a["sha256"] or "",
                        "" if a["kode_http"] is None else a["kode_http"], a["keterangan"] or ""])
        catat_audit("AUDIT_EKSPOR", aktor=p["username"], ip=ip_klien(), kode=200,
                    ket="%d baris (%s)" % (len(rows_csv), kat), db=db)
        return Response(buf.getvalue(), mimetype="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="audit_asuna.csv"'})

    total = db.execute("SELECT COUNT(*) FROM audit" + where, nilai).fetchone()[0]
    raw_rows = db.execute("SELECT * FROM audit" + where + " ORDER BY waktu_utc DESC, id DESC LIMIT ? OFFSET ?",
                          nilai + [PER_HALAMAN, (hal - 1) * PER_HALAMAN]).fetchall()
    rows = []
    for r in raw_rows:
        item = dict(r)
        item.update(_meta_audit(r))
        rows.append(item)
    return render_template("audit.html", rows=rows, total=total, hal=hal, per=PER_HALAMAN,
                           kategori_opsi=KATEGORI_AUDIT, kategori=kat, tanggal=tanggal_s, cari=cari,
                           ringkas_audit=ringkas_audit)


# ----------------------------------------------------------------------- akun, profil & pengaturan pengguna
POLA_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
MIN_SANDI = 10
AVATAR_WARNA = [
    ("emas", "Gold"),
    ("biru", "Blue"),
    ("hijau", "Green"),
    ("ungu", "Purple"),
    ("merah", "Red"),
    ("gelap", "Graphite"),
]
_AVATAR_WARNA_VALID = {k for k, _ in AVATAR_WARNA}
_AVATAR_MIME = {"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp"}
MAKS_AVATAR_BYTES = 1024 * 1024


def _deteksi_gambar(data):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", "image/webp"
    return None, None


def _dir_avatar():
    return os.path.join(current_app.config["DATA_DIR"], "avatar")


def _dir_branding():
    return os.path.join(current_app.config["DATA_DIR"], "branding")


def _hapus_berkas_branding(nama_berkas):
    if not nama_berkas:
        return
    p = os.path.join(_dir_branding(), os.path.basename(nama_berkas))
    if os.path.isfile(p):
        try:
            os.unlink(p)
        except OSError:
            pass


def _hapus_berkas_avatar(nama_berkas):
    if not nama_berkas:
        return
    p = os.path.join(_dir_avatar(), os.path.basename(nama_berkas))
    if os.path.isfile(p):
        try:
            os.unlink(p)
        except OSError:
            pass


SETTINGS_TABS = ("branding", "notifications", "users", "profile")


def _settings_tab(val=None, default="branding"):
    t = (val if val is not None else (request.args.get("tab") or request.form.get("tab") or default)).strip().lower()
    return t if t in SETTINGS_TABS else default


def _tujuan_akun(lanjut):
    if not boleh("kelola_pengguna"):
        return None
    if lanjut == "/pengguna":
        return url_for("web.pengguna", tab="profile")
    if lanjut in ("/pengguna?tab=profile", "/pengguna?tab=branding", "/pengguna?tab=notifications", "/pengguna?tab=users"):
        return lanjut
    return None


def _telegram_siap():
    path = current_app.config.get("TELEGRAM_CONFIG_PATH")
    if not path:
        return False
    folder = os.path.dirname(os.path.abspath(path))
    return os.path.isdir(folder) and os.access(folder, os.W_OK)


def _status_sensor_deteksi():
    """Baca tabel status dari deteksi.db secara baca-saja (opsional) untuk mengetahui status Telegram env."""
    path = current_app.config.get("DETEKSI_DB")
    if not path or not os.path.isfile(path):
        return None
    con = None
    try:
        con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
        return {r[0]: r[1] for r in con.execute("SELECT kunci, nilai FROM status")}
    except sqlite3.Error:
        return None
    finally:
        if con is not None:
            con.close()


def _info_telegram():
    path = current_app.config.get("TELEGRAM_CONFIG_PATH")
    env_tok = (os.environ.get("TELEGRAM_TOKEN") or "").strip() or None
    env_chat = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip() or None
    st = _status_sensor_deteksi()
    if not path:
        return telegram_konfig.ringkas_aman(None, env_token=env_tok, env_chat_id=env_chat, status_sensor=st)
    return telegram_konfig.ringkas_aman(path, env_token=env_tok, env_chat_id=env_chat, status_sensor=st)


def sandi_sementara():
    return secrets.token_urlsafe(9)          # 12 karakter acak; wajib diganti saat pertama masuk


def cek_sandi_baru(p, baru, ulang):
    if len(baru) < MIN_SANDI:
        return "New password must be at least %d characters." % MIN_SANDI
    if baru != ulang:
        return "Password confirmation does not match."
    if baru.lower() == p["username"].lower():
        return "Password cannot be the same as the username."
    if check_password_hash(p["hash_sandi"], baru):
        return "New password must differ from the current password."
    return None


def _proses_ubah_profil(p, f, berkas_foto):
    """Perbarui nama lengkap, username, warna avatar, dan/atau foto profil akun aktif."""
    username_baru = (f.get("username") or p["username"]).strip().lower()[:32]
    nama_baru = (f.get("nama") or "").strip()[:80]
    warna_req = (f.get("avatar_warna") or p["avatar_warna"] or "emas").strip().lower()
    if warna_req not in _AVATAR_WARNA_VALID:
        warna_req = "emas"

    if not POLA_USERNAME.match(username_baru):
        return None, "Username must be 3–32 characters: lowercase letters, digits, dot, underscore, or hyphen."

    db = koneksi()
    if username_baru != p["username"]:
        sudah = db.execute("SELECT 1 FROM pengguna WHERE username = ? AND id != ?", (username_baru, p["id"])).fetchone()
        if sudah:
            return None, "Username '%s' is already in use." % username_baru

    avatar_berkas_baru = p["avatar_berkas"]
    if f.get("hapus_foto") == "1" and avatar_berkas_baru:
        _hapus_berkas_avatar(avatar_berkas_baru)
        avatar_berkas_baru = None

    if berkas_foto and berkas_foto.filename:
        data = berkas_foto.read(MAKS_AVATAR_BYTES + 1)
        if len(data) > MAKS_AVATAR_BYTES:
            return None, "Profile photo must not exceed 1 MB."
        ext, _ = _deteksi_gambar(data)
        if not ext:
            return None, "Profile photo must be a valid PNG, JPG, or WEBP image."
        folder = _dir_avatar()
        os.makedirs(folder, exist_ok=True)
        nama_file = "u%d_%s.%s" % (p["id"], secrets.token_hex(4), ext)
        path_baru = os.path.join(folder, nama_file)
        with open(path_baru, "wb") as out:
            out.write(data)
        _hapus_berkas_avatar(avatar_berkas_baru)
        avatar_berkas_baru = nama_file

    username_lama = p["username"]
    db.execute(
        "UPDATE pengguna SET username = ?, nama = ?, avatar_warna = ?, avatar_berkas = ? WHERE id = ?",
        (username_baru, nama_baru or None, warna_req, avatar_berkas_baru, p["id"]),
    )
    if username_baru != username_lama:
        db.execute("UPDATE ai_chat SET username = ? WHERE username = ?", (username_baru, username_lama))
    db.commit()
    g.pop("pengguna", None)
    rincian = []
    if username_baru != username_lama:
        rincian.append("username %s->%s" % (username_lama, username_baru))
    if nama_baru != (p["nama"] or ""):
        rincian.append("name updated")
    if avatar_berkas_baru != p["avatar_berkas"]:
        rincian.append("photo updated" if avatar_berkas_baru else "photo removed")
    if warna_req != (p["avatar_warna"] or "emas"):
        rincian.append("color=%s" % warna_req)
    catat_audit("PROFIL_UBAH", aktor=username_baru, ip=ip_klien(), kode=200,
                ket=", ".join(rincian) or "profile saved")
    return "Account profile updated successfully.", None


@bp.get("/branding/logo")
def logo_organisasi():
    """Logo kustom organisasi (publik agar tampil pada halaman login); 404 bila memakai wordmark ASUNA default."""
    org = pengaturan_aktif()
    nama = os.path.basename(org.get("logo_berkas") or "")
    if not nama:
        abort(404)
    path = os.path.join(_dir_branding(), nama)
    if not os.path.isfile(path):
        abort(404)
    ext = nama.rsplit(".", 1)[-1].lower()
    mime = _AVATAR_MIME.get(ext)
    if not mime:
        abort(404)
    return send_file(path, mimetype=mime, max_age=3600)


@bp.post("/pengaturan/organisasi")
@wajib_login
def simpan_organisasi():
    """Khusus administrator: atur nama organisasi, tagline, zona waktu, dan logo kustom (white-label)."""
    cek_csrf()
    wajib_hak("kelola_pengguna", "Only administrators can change organization branding.")
    f = request.form
    org_lama = pengaturan_aktif()
    nama_org = (f.get("nama_organisasi") or "").strip()[:80]
    tagline = (f.get("tagline_organisasi") or "").strip()[:80] or "Anomaly Surveillance & Network Alerts"
    zona = (f.get("zona_waktu") or "WITA").strip().upper()
    if zona not in waktu.ZONA_MAP:
        zona = "WITA"

    logo_baru = org_lama.get("logo_berkas") or ""
    if f.get("hapus_logo") == "1" and logo_baru:
        _hapus_berkas_branding(logo_baru)
        logo_baru = ""

    berkas_logo = request.files.get("logo")
    if berkas_logo and berkas_logo.filename:
        data = berkas_logo.read(MAKS_AVATAR_BYTES + 1)
        if len(data) > MAKS_AVATAR_BYTES:
            session["_kilas_galat"] = "Organization logo must not exceed 1 MB."
            return redirect(url_for("web.pengguna", tab="branding"))
        ext, _ = _deteksi_gambar(data)
        if not ext:
            session["_kilas_galat"] = "Logo must be a valid PNG, JPG, or WEBP image."
            return redirect(url_for("web.pengguna", tab="branding"))
        folder = _dir_branding()
        os.makedirs(folder, exist_ok=True)
        nama_file = "org_%s.%s" % (secrets.token_hex(5), ext)
        with open(os.path.join(folder, nama_file), "wb") as out:
            out.write(data)
        _hapus_berkas_branding(logo_baru)
        logo_baru = nama_file

    simpan_pengaturan({
        "nama_organisasi": nama_org,
        "tagline_organisasi": tagline,
        "zona_waktu": zona,
        "logo_berkas": logo_baru,
    })
    g.pop("_pengaturan", None)
    rincian = ["org=%s" % (nama_org or "(default ASUNA)"), "tz=%s" % zona]
    if logo_baru != (org_lama.get("logo_berkas") or ""):
        rincian.append("custom logo updated" if logo_baru else "reverted to ASUNA wordmark")
    catat_audit("PENGATURAN_ORG", aktor=pengguna_aktif()["username"], ip=ip_klien(), kode=200,
                ket=", ".join(rincian))
    session["_kilas_ok"] = "Organization identity & branding updated successfully."
    return redirect(url_for("web.pengguna", tab="branding"))


@bp.post("/pengaturan/telegram")
@wajib_login
def simpan_telegram():
    """Khusus administrator: konfigurasi Bot Token, Chat ID, deteksi otomatis chat, dan kirim pesan uji Telegram."""
    cek_csrf()
    wajib_hak("kelola_pengguna", "Only administrators can manage Telegram notification settings.")
    if not _telegram_siap():
        abort(503, "Shared configuration directory is not available on this server.")

    f = request.form
    p = pengguna_aktif()
    aksi = (f.get("aksi") or "simpan").strip().lower()
    path = current_app.config["TELEGRAM_CONFIG_PATH"]
    env_tok = (os.environ.get("TELEGRAM_TOKEN") or "").strip() or None
    env_chat = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip() or None
    eff = telegram_konfig.baca_efektif(path, env_token=env_tok, env_chat_id=env_chat)

    token_in = (f.get("bot_token") or "").strip()
    chat_in = (f.get("chat_id") or "").strip()
    nama_server = (f.get("nama_server") or "").strip()[:80]
    aktif = f.get("aktif") == "1"

    try:
        if aksi == "deteksi":
            tok = token_in or eff["token"]
            if not tok:
                raise ValueError("Enter a Telegram Bot Token first before clicking Detect Chat ID.")
            hasil = telegram_konfig.deteksi_chat(tok, panggil=current_app.config.get("TELEGRAM_API_FN"))
            # Token terverifikasi valid oleh Telegram getMe -> simpan agar tidak hilang saat halaman dimuat ulang
            if token_in:
                telegram_konfig.simpan(
                    path, token=token_in, chat_id=chat_in or eff["chat_id"],
                    nama_server=nama_server or eff["nama_server"],
                    aktif=aktif if eff["ada_berkas"] else True,
                    oleh=p["username"], izinkan_tanpa_chat=True,
                )
            bot_label = ("@" + hasil["bot_username"]) if hasil["bot_username"] else (hasil["bot_nama"] or "Bot")
            session["_tg_bot"] = bot_label
            session["_tg_chats"] = hasil["chat"]
            if hasil["chat"]:
                if not chat_in and not eff["chat_id"]:
                    session["_tg_chat_saran"] = hasil["chat"][0]["chat_id"]
                session["_kilas_ok"] = (
                    "Bot %s verified! Found %d recent %s — confirm the Recipient Chat ID below and click Save Settings."
                    % (bot_label, len(hasil["chat"]), "chat" if len(hasil["chat"]) == 1 else "chats")
                )
            elif hasil.get("konflik_polling"):
                session["_kilas_ok"] = (
                    "Bot %s verified! Another active bot listener is polling this token, so enter your Chat ID manually."
                    % bot_label
                )
            else:
                session["_kilas_ok"] = (
                    "Bot %s verified, but no recent messages were found. Open %s in Telegram, send /start, then click Detect Chat ID again."
                    % (bot_label, bot_label)
                )
        elif aksi == "uji":
            tok = token_in or eff["token"]
            cid = chat_in or eff["chat_id"]
            if not tok:
                raise ValueError("Enter or save a Telegram Bot Token before sending a test alert.")
            if not cid:
                raise ValueError("Enter or detect a Recipient Chat ID before sending a test alert.")
            res = telegram_konfig.uji_kirim(
                tok, cid, nama_server=(nama_server or eff["nama_server"]),
                kirim=current_app.config.get("TELEGRAM_SEND_FN"),
            )
            catat_audit("TELEGRAM_UJI", aktor=p["username"], ip=ip_klien(), kode=200,
                        ket="chat_id=%s, latency=%.2fs" % (res["chat_id"], res["latensi_detik"]))
            session["_kilas_ok"] = "Test alert delivered to Chat ID %s in %.2fs." % (res["chat_id"], res["latensi_detik"])
        elif aksi == "hapus":
            telegram_konfig.simpan(path, hapus_token=True, chat_id="", oleh=p["username"], izinkan_tanpa_chat=True)
            catat_audit("TELEGRAM_KONFIG", aktor=p["username"], ip=ip_klien(), kode=200,
                        ket="cleared dashboard Telegram credentials")
            session["_kilas_ok"] = "Saved dashboard Telegram credentials cleared."
        elif aksi == "simpan":
            try:
                jeda_menit = int((f.get("jeda_menit") or "10").strip())
            except ValueError:
                raise ValueError("Alert cooldown must be a whole number of minutes (1–120).")
            if jeda_menit < 1 or jeda_menit > 120:
                raise ValueError("Alert cooldown must be between 1 and 120 minutes.")
            try:
                min_aliran = int((f.get("min_aliran") or "3").strip())
            except ValueError:
                raise ValueError("Minimum anomalies per alert must be a whole number (1–50).")
            res = telegram_konfig.simpan(
                path,
                token=(token_in if token_in else None),
                chat_id=chat_in,
                nama_server=nama_server,
                jeda_detik=jeda_menit * 60,
                min_aliran=min_aliran,
                aktif=aktif,
                oleh=p["username"],
            )
            catat_audit("TELEGRAM_KONFIG", aktor=p["username"], ip=ip_klien(), kode=200,
                        ket="enabled=%s, chat_id=%s, cooldown=%dm, min_flows=%d" % (
                            "yes" if res["aktif"] else "no", res["chat_id"] or "(env)",
                            res["jeda_menit"], res["min_aliran"]))
            session["_kilas_ok"] = "Telegram settings saved. Detection sensor and bot will reload automatically within seconds."
        else:
            raise ValueError("Unknown Telegram settings action.")
    except (ValueError, RuntimeError) as ex:
        catat_audit("TELEGRAM_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket=str(ex)[:200])
        session["_kilas_galat"] = str(ex)
    return redirect(url_for("web.pengguna", tab="notifications"))


@bp.get("/avatar/<int:uid>")
@wajib_login
def avatar_pengguna(uid):
    r = koneksi().execute("SELECT avatar_berkas FROM pengguna WHERE id = ? AND aktif = 1", (uid,)).fetchone()
    if r is None or not r["avatar_berkas"]:
        abort(404)
    nama = os.path.basename(r["avatar_berkas"])
    path = os.path.join(_dir_avatar(), nama)
    if not os.path.isfile(path):
        abort(404)
    ext = nama.rsplit(".", 1)[-1].lower()
    mime = _AVATAR_MIME.get(ext)
    if not mime:
        abort(404)
    return send_file(path, mimetype=mime, max_age=3600)


@bp.route("/akun", methods=["GET", "POST"])
@wajib_login
def akun():
    """Profil & keamanan akun sendiri: ubah profil/foto dan ganti password."""
    p = pengguna_aktif()
    pesan_sandi = pesan_profil = ok = None
    if request.method == "POST":
        cek_csrf()
        f = request.form
        aksi = (f.get("aksi") or "sandi").strip()
        kembali = None if p["wajib_ganti_sandi"] else _tujuan_akun(f.get("lanjut", "").strip())

        if aksi == "profil":
            if p["wajib_ganti_sandi"]:
                pesan_profil = "Change your temporary password first before editing your profile."
            else:
                ok_p, err_p = _proses_ubah_profil(p, f, request.files.get("foto"))
                if err_p:
                    pesan_profil = err_p
                else:
                    ok = ok_p
                    p = pengguna_aktif()
                    if kembali:
                        session["_kilas_ok"] = ok
                        return redirect(kembali)
        else:
            if not check_password_hash(p["hash_sandi"], f.get("sandi_lama", "")):
                pesan_sandi = "Current password is incorrect."
            else:
                pesan_sandi = cek_sandi_baru(p, f.get("sandi_baru", ""), f.get("ulang", ""))
            if pesan_sandi is None:
                h = generate_password_hash(f["sandi_baru"])
                db = koneksi()
                db.execute("UPDATE pengguna SET hash_sandi = ?, wajib_ganti_sandi = 0 WHERE id = ?", (h, p["id"]))
                db.commit()
                session["sv"] = sidik_sandi(h)                 # sesi ini tetap masuk, sesi lain keluar
                catat_audit("GANTI_SANDI", aktor=p["username"], ip=ip_klien(), kode=200)
                if p["wajib_ganti_sandi"]:
                    return redirect(url_for("deteksi.ringkasan"))
                ok = "Password updated successfully. Active sessions on other devices have been signed out."
                if kembali:
                    session["_kilas_ok"] = ok
                    return redirect(kembali)
                p = db.execute("SELECT * FROM pengguna WHERE id = ?", (p["id"],)).fetchone()

        if kembali and (pesan_profil or pesan_sandi):
            session["_kilas_galat"] = pesan_profil or pesan_sandi
            return redirect(kembali)

    pesan_total = pesan_profil or pesan_sandi
    return (render_template("akun.html", p=p, pesan=pesan_sandi, pesan_profil=pesan_profil, ok=ok,
                            min_sandi=MIN_SANDI, ket_peran=KET_PERAN, avatar_warna_opsi=AVATAR_WARNA),
            400 if pesan_total else 200)


def daftar_pengguna():
    return koneksi().execute("SELECT * FROM pengguna ORDER BY aktif DESC, CASE peran WHEN 'admin' THEN 0 "
                             "WHEN 'analis' THEN 1 ELSE 2 END, username").fetchall()


def tampil_pengguna(pesan=None, baru=None, kode=200, isi=None, ok=None, tab=None):
    ok_kilas = session.pop("_kilas_ok", None)
    galat_kilas = session.pop("_kilas_galat", None)
    tg_chats = session.pop("_tg_chats", None)
    tg_bot = session.pop("_tg_bot", None)
    tg_chat_saran = session.pop("_tg_chat_saran", None)
    cur_tab = _settings_tab(tab)
    return render_template("pengguna.html", rows=daftar_pengguna(), pesan=pesan or galat_kilas, ok=ok or ok_kilas,
                           baru=baru, isi=isi or {}, ket_peran=KET_PERAN, min_sandi=MIN_SANDI,
                           avatar_warna_opsi=AVATAR_WARNA, zona_opsi=waktu.ZONA_OPSI,
                           tg_siap=_telegram_siap(), tg_info=_info_telegram(),
                           tg_chats=tg_chats, tg_bot=tg_bot, tg_chat_saran=tg_chat_saran,
                           p=pengguna_aktif(), tab=cur_tab), kode


@bp.route("/pengguna", methods=["GET", "POST"])
@wajib_login
def pengguna():
    """Khusus administrator: pengaturan organisasi, pengguna, & profil admin."""
    wajib_hak("kelola_pengguna", "Only administrators can manage settings and users.")
    if request.method == "GET":
        return tampil_pengguna()
    cek_csrf()
    f = request.form
    isi = {"username": f.get("username", "").strip().lower()[:32], "nama": f.get("nama", "").strip()[:80],
           "peran": f.get("peran", "")}
    if not POLA_USERNAME.match(isi["username"]):
        return tampil_pengguna("Username must be 3–32 characters: lowercase letters, digits, dot, underscore, or hyphen.",
                               kode=400, isi=isi, tab="users")
    if isi["peran"] not in PERAN:
        return tampil_pengguna("Select a valid role.", kode=400, isi=isi, tab="users")
    db = koneksi()
    if db.execute("SELECT 1 FROM pengguna WHERE username = ?", (isi["username"],)).fetchone():
        return tampil_pengguna("Username '%s' is already in use." % isi["username"], kode=400, isi=isi, tab="users")
    sandi = sandi_sementara()
    admin = pengguna_aktif()["username"]
    db.execute("INSERT INTO pengguna (username, hash_sandi, peran, dibuat_utc, nama, dibuat_oleh, wajib_ganti_sandi) "
               "VALUES (?, ?, ?, ?, ?, ?, 1)", (isi["username"], generate_password_hash(sandi), isi["peran"],
                                                 sekarang(), isi["nama"] or None, admin))
    db.commit()
    catat_audit("PENGGUNA_TAMBAH", aktor=admin, ip=ip_klien(), kode=200,
                ket="%s (role: %s)" % (isi["username"], isi["peran"]))
    return tampil_pengguna(baru={"username": isi["username"], "sandi": sandi, "aksi": "created"}, tab="users")


@bp.post("/pengguna/<int:uid>")
@wajib_login
def ubah_pengguna(uid):
    wajib_hak("kelola_pengguna", "Only administrators can manage users.")
    cek_csrf()
    saya = pengguna_aktif()
    db = koneksi()
    r = db.execute("SELECT * FROM pengguna WHERE id = ?", (uid,)).fetchone()
    if r is None:
        abort(404)
    if r["id"] == saya["id"]:
        # mencegah administrator mengunci dirinya sendiri (dan menghilangkan admin terakhir)
        return tampil_pengguna("You cannot modify your own account here; update it in Profile & Security.",
                               kode=400, tab="users")
    aksi = request.form.get("aksi")
    baru = None
    if aksi == "peran" and request.form.get("peran") in PERAN:
        db.execute("UPDATE pengguna SET peran = ? WHERE id = ?", (request.form["peran"], uid))
        ket = "%s -> role %s" % (r["username"], request.form["peran"])
    elif aksi in ("nonaktif", "aktif"):
        db.execute("UPDATE pengguna SET aktif = ? WHERE id = ?", (1 if aksi == "aktif" else 0, uid))
        ket = "%s -> %s" % (r["username"], "activated" if aksi == "aktif" else "deactivated")
    elif aksi == "reset":
        sandi = sandi_sementara()
        db.execute("UPDATE pengguna SET hash_sandi = ?, wajib_ganti_sandi = 1 WHERE id = ?",
                   (generate_password_hash(sandi), uid))
        ket = "%s -> password reset" % r["username"]
        baru = {"username": r["username"], "sandi": sandi, "aksi": "reset"}
    else:
        abort(400, "Unknown action.")
    db.commit()
    catat_audit("PENGGUNA_UBAH", aktor=saya["username"], ip=ip_klien(), kode=200, ket=ket)
    if baru:
        return tampil_pengguna(baru=baru, tab="users")
    return redirect(url_for("web.pengguna", tab="users"))
