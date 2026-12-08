# -*- coding: utf-8 -*-
"""Dashboard web: login, rekaman lalu lintas (per hari / per jam), unduhan, catatan audit. Halaman utama = /deteksi."""
import os
import re
import secrets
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


@bp.app_context_processor
def isi_template():
    org = pengaturan_aktif()
    return {
        "pengguna": pengguna_aktif(),
        "csrf_token": csrf_token,
        "nama_peran": PERAN,
        "boleh_kelola_pengguna": boleh("kelola_pengguna"),
        "boleh_rekam": boleh("kelola_rekam"),
        "branding": org,
        "zona_label": org["zona_label"],
        "zona_teks": org["zona_teks"],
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
    return "{:,}".format(int(n or 0)).replace(",", ".")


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
            pesan = "Terlalu banyak percobaan gagal. Coba lagi 15 menit lagi."
            catat_audit("LOGIN_DIBLOKIR", aktor=username, ip=ip, kode=429)
        else:
            p = koneksi().execute("SELECT * FROM pengguna WHERE username = ? AND aktif = 1", (username,)).fetchone()
            ok = check_password_hash(p["hash_sandi"] if p else HASH_PALSU, request.form.get("password", ""))
            if p and ok:
                session.clear()
                session.permanent = False       # cookie sesi browser; batas 30 menit diam / 12 jam dicek di server
                mulai_sesi(p)
                koneksi().execute("UPDATE pengguna SET login_terakhir_utc = ? WHERE id = ?", (sekarang(), p["id"]))
                catat_audit("LOGIN_OK", aktor=username, ip=ip, kode=200)
                lanjut = request.args.get("lanjut", "")
                aman = lanjut.startswith("/") and not lanjut.startswith("//") and not urlsplit(lanjut).netloc
                return redirect(lanjut if aman else url_for("deteksi.ringkasan"))
            catat_gagal_login(ip)
            catat_audit("LOGIN_GAGAL", aktor=username, ip=ip, kode=401)
            pesan = "Username atau password salah."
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


@bp.get("/rekaman")
@wajib_login
def beranda():
    lingk = lingkup()
    rows = harian.baris(koneksi(), lingk)
    hari = harian.per_hari(rows)
    siap = _rekam_siap()
    rekam_st = rekam_kendali.baca_status(current_app.config.get("REKAM_STATUS_PATH")) if siap else None
    rekam_cmd = rekam_kendali.baca_perintah(current_app.config.get("REKAM_CMD_PATH")) if siap else None
    ok_pesan = session.pop("_rekam_ok", None)
    galat_pesan = session.pop("_rekam_galat", None)
    return render_template("beranda.html", ringkasan=[r for r in ringkasan(lingk) if r["aktif"] or r["jumlah"]],
                           hari=hari[:7], total=harian.total(hari), g_hari=harian.grafik_harian(hari),
                           g_jam=harian.grafik_per_jam(rows), rekam_siap=siap, rekam_st=rekam_st,
                           rekam_cmd=rekam_cmd, durasi_rekam=rekam_kendali.DURASI_OPSI,
                           ok_pesan=ok_pesan, galat_pesan=galat_pesan)


@bp.post("/rekaman/kendali")
@wajib_login
def kendali_rekaman():
    cek_csrf()
    wajib_hak("kelola_rekam", "Hanya administrator yang dapat memulai atau menghentikan perekaman.")
    if not _rekam_siap():
        abort(503, "Folder bersama perekam belum tersedia di server ini (jalankan pasang-deteksi.sh).")
    f, p = request.form, pengguna_aktif()
    aksi = f.get("aksi", "")
    path_cmd = current_app.config["REKAM_CMD_PATH"]
    try:
        if aksi == "mulai":
            durasi = f.get("durasi", "24j")
            catatan = f.get("catatan", "")[:120]
            cmd = rekam_kendali.minta_mulai(path_cmd, durasi=durasi, oleh=p["username"], catatan=catatan)
            catat_audit("REKAM_MULAI", aktor=p["username"], ip=ip_klien(), kode=200,
                        ket="durasi=%s (%s)" % (cmd["durasi_label"], cmd["catatan"] or "-"))
            session["_rekam_ok"] = "Perintah mulai perekaman (%s) dikirim. Layanan perekam aktif dalam beberapa detik." % cmd["durasi_label"]
        elif aksi == "berhenti":
            rekam_kendali.minta_berhenti(path_cmd, oleh=p["username"])
            catat_audit("REKAM_BERHENTI", aktor=p["username"], ip=ip_klien(), kode=200, ket="hentikan & simpan")
            session["_rekam_ok"] = "Perintah hentikan perekaman dikirim. Berkas header terbaru sedang diproses & diunggah ke arsip."
        else:
            catat_audit("REKAM_MULAI_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="aksi tidak dikenal: " + aksi)
            raise ValueError("Aksi kendali perekaman tidak dikenal.")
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
    ("aksi", "Aksi keamanan & admin", None),
    ("semua", "Semua catatan (termasuk upload)", ()),
    ("blokir", "Blokir & firewall", ("BLOKIR_", "TELEGRAM_BLOKIR", "TELEGRAM_BUKA")),
    ("deteksi", "Periksa ulang & adaptasi", ("UMPAN_BALIK", "ADAPTASI_", "UNDUH_KASUS")),
    ("model", "Manajemen model", ("MODEL_",)),
    ("ai", "Asisten AI", ("AI_", "TELEGRAM_AI")),
    ("pengguna", "Login & hak akses", ("LOGIN_", "LOGOUT", "PENGGUNA_", "GANTI_SANDI", "PROFIL_UBAH", "PENGATURAN_ORG", "AKSES_DITOLAK", "AUDIT_EKSPOR")),
    ("rekaman", "Rekaman & unggah PCAP", ("UPLOAD_", "UNDUH", "REKAM_")),
]
_AUDIT_KAT_MAP = {k: awalan for k, _, awalan in KATEGORI_AUDIT}

LABEL_AUDIT = {
    "BLOKIR_TAMBAH": "Blokir IP manual",
    "BLOKIR_HAPUS": "Buka blokir IP",
    "BLOKIR_GAGAL": "Blokir IP ditolak",
    "TELEGRAM_BLOKIR": "Blokir IP",
    "TELEGRAM_BLOKIR_GAGAL": "Blokir IP gagal",
    "TELEGRAM_BUKA": "Buka blokir IP",
    "ADAPTASI_TAMBAH": "Tambah adaptasi model",
    "ADAPTASI_HAPUS": "Hapus adaptasi model",
    "ADAPTASI_GAGAL": "Adaptasi model gagal",
    "MODEL_MODE": "Ubah mode deteksi",
    "MODEL_AKTIFKAN": "Aktifkan versi model",
    "MODEL_NAMA": "Ubah nama model",
    "MODEL_AMBANG": "Sesuaikan ambang model",
    "MODEL_HAPUS": "Hapus versi model",
    "MODEL_UNGGAH": "Unggah model baru",
    "MODEL_IMPOR_OK": "Validasi model selesai",
    "MODEL_IMPOR_GAGAL": "Validasi model gagal",
    "MODEL_GAGAL": "Pengaturan model gagal",
    "UMPAN_BALIK": "Periksa ulang traffic",
    "UNDUH_KASUS": "Ekspor kasus pelatihan",
    "AI_TAMBAH": "Tambah koneksi AI",
    "AI_AKTIFKAN": "Ubah koneksi AI default",
    "AI_MODEL": "Ubah model AI default",
    "AI_SYNC_MODEL": "Muat ulang daftar model",
    "AI_UJI": "Uji koneksi AI",
    "AI_HAPUS": "Hapus koneksi AI",
    "AI_TANYA": "Chat Asisten AI",
    "AI_RINGKAS": "Ringkasan keamanan AI",
    "AI_ANALISIS_IP": "Analisis IP oleh AI",
    "AI_CHAT_RESET": "Reset obrolan AI",
    "AI_GAGAL": "Permintaan AI gagal",
    "PENGATURAN_ORG": "Ubah identitas & branding",
    "TELEGRAM_AI": "Perintah Asisten AI",
    "TELEGRAM_AI_GAGAL": "Perintah AI gagal",
    "REKAM_MULAI": "Mulai rekaman traffic",
    "REKAM_BERHENTI": "Hentikan rekaman traffic",
    "UPLOAD_DITERIMA": "Arsip PCAP diterima",
    "UPLOAD_DUPLIKAT": "Arsip PCAP duplikat",
    "UNDUH": "Unduh arsip PCAP",
    "UNDUH_HARIAN": "Unduh arsip harian",
    "LOGIN_OK": "Login berhasil",
    "LOGIN_GAGAL": "Login gagal",
    "LOGOUT": "Keluar sesi",
    "AKSES_DITOLAK": "Akses ditolak (RBAC)",
    "PENGGUNA_TAMBAH": "Tambah akun pengguna",
    "PENGGUNA_UBAH": "Ubah akun pengguna",
    "PROFIL_UBAH": "Ubah profil akun",
    "GANTI_SANDI": "Ganti kata sandi",
    "AUDIT_EKSPOR": "Ekspor audit CSV",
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
    elif j.startswith(("AI_", "TELEGRAM_AI", "PENGGUNA_")) or j in ("UMPAN_BALIK", "LOGIN_OK", "PROFIL_UBAH", "GANTI_SANDI"):
        kls = "ok"
    else:
        kls = "netral"

    if j.startswith("TELEGRAM_") or aktor.startswith(("telegram", "tg:")):
        sumber = "Bot Telegram"
    elif j.startswith("UPLOAD_"):
        sumber = "Perekam / API"
    elif j.startswith("MODEL_IMPOR"):
        sumber = "Layanan Model"
    else:
        sumber = "Dashboard Web"

    label = LABEL_AUDIT.get(j) or j.replace("_", " ").capitalize()
    return {"label": label, "kls": kls, "sumber": sumber}


@bp.get("/audit")
@wajib_login
def audit():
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
    ("emas", "Emas"),
    ("biru", "Biru"),
    ("hijau", "Hijau"),
    ("ungu", "Ungu"),
    ("merah", "Merah"),
    ("gelap", "Grafit"),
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


def _tujuan_akun(lanjut):
    return url_for("web.pengguna") if lanjut == "/pengguna" and boleh("kelola_pengguna") else None


def sandi_sementara():
    return secrets.token_urlsafe(9)          # 12 karakter acak; wajib diganti saat pertama masuk


def cek_sandi_baru(p, baru, ulang):
    if len(baru) < MIN_SANDI:
        return "Password baru minimal %d karakter." % MIN_SANDI
    if baru != ulang:
        return "Ulangi password tidak sama."
    if baru.lower() == p["username"].lower():
        return "Password tidak boleh sama dengan username."
    if check_password_hash(p["hash_sandi"], baru):
        return "Password baru harus berbeda dari password sekarang."
    return None


def _proses_ubah_profil(p, f, berkas_foto):
    """Perbarui nama lengkap, username, warna avatar, dan/atau foto profil akun aktif."""
    username_baru = (f.get("username") or p["username"]).strip().lower()[:32]
    nama_baru = (f.get("nama") or "").strip()[:80]
    warna_req = (f.get("avatar_warna") or p["avatar_warna"] or "emas").strip().lower()
    if warna_req not in _AVATAR_WARNA_VALID:
        warna_req = "emas"

    if not POLA_USERNAME.match(username_baru):
        return None, "Username 3–32 karakter: huruf kecil, angka, titik, garis bawah, atau tanda hubung."

    db = koneksi()
    if username_baru != p["username"]:
        sudah = db.execute("SELECT 1 FROM pengguna WHERE username = ? AND id != ?", (username_baru, p["id"])).fetchone()
        if sudah:
            return None, "Username '%s' sudah dipakai." % username_baru

    avatar_berkas_baru = p["avatar_berkas"]
    if f.get("hapus_foto") == "1" and avatar_berkas_baru:
        _hapus_berkas_avatar(avatar_berkas_baru)
        avatar_berkas_baru = None

    if berkas_foto and berkas_foto.filename:
        data = berkas_foto.read(MAKS_AVATAR_BYTES + 1)
        if len(data) > MAKS_AVATAR_BYTES:
            return None, "Ukuran foto profil maksimal 1 MB."
        ext, _ = _deteksi_gambar(data)
        if not ext:
            return None, "Format foto profil harus PNG, JPG, atau WEBP yang valid."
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
        rincian.append("nama diperbarui")
    if avatar_berkas_baru != p["avatar_berkas"]:
        rincian.append("foto profil diperbarui" if avatar_berkas_baru else "foto profil dihapus")
    if warna_req != (p["avatar_warna"] or "emas"):
        rincian.append("warna=%s" % warna_req)
    catat_audit("PROFIL_UBAH", aktor=username_baru, ip=ip_klien(), kode=200,
                ket=", ".join(rincian) or "profil disimpan")
    return "Profil akun berhasil diperbarui.", None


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
    wajib_hak("kelola_pengguna", "Hanya administrator yang dapat mengubah identitas organisasi.")
    f = request.form
    org_lama = pengaturan_aktif()
    nama_org = (f.get("nama_organisasi") or "").strip()[:80]
    tagline = (f.get("tagline_organisasi") or "").strip()[:80] or "Anomaly Detection"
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
            session["_kilas_galat"] = "Ukuran logo organisasi maksimal 1 MB."
            return redirect(url_for("web.pengguna"))
        ext, _ = _deteksi_gambar(data)
        if not ext:
            session["_kilas_galat"] = "Format logo harus PNG, JPG, atau WEBP yang valid."
            return redirect(url_for("web.pengguna"))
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
    rincian = ["org=%s" % (nama_org or "(default ASUNA)"), "zona=%s" % zona]
    if logo_baru != (org_lama.get("logo_berkas") or ""):
        rincian.append("logo kustom diperbarui" if logo_baru else "kembali ke logo teks ASUNA")
    catat_audit("PENGATURAN_ORG", aktor=pengguna_aktif()["username"], ip=ip_klien(), kode=200,
                ket=", ".join(rincian))
    session["_kilas_ok"] = "Identitas organisasi & branding berhasil diperbarui."
    return redirect(url_for("web.pengguna"))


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
                pesan_profil = "Ganti password sementara terlebih dahulu sebelum mengubah profil."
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
                pesan_sandi = "Password sekarang salah."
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
                ok = "Password berhasil diganti. Sesi di perangkat lain otomatis keluar."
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


def tampil_pengguna(pesan=None, baru=None, kode=200, isi=None, ok=None):
    ok_kilas = session.pop("_kilas_ok", None)
    galat_kilas = session.pop("_kilas_galat", None)
    return render_template("pengguna.html", rows=daftar_pengguna(), pesan=pesan or galat_kilas, ok=ok or ok_kilas,
                           baru=baru, isi=isi or {}, ket_peran=KET_PERAN, min_sandi=MIN_SANDI,
                           avatar_warna_opsi=AVATAR_WARNA, zona_opsi=waktu.ZONA_OPSI, p=pengguna_aktif()), kode


@bp.route("/pengguna", methods=["GET", "POST"])
@wajib_login
def pengguna():
    """Khusus administrator: tambah akun bawahan (analis / pemantau) atau administrator lain."""
    wajib_hak("kelola_pengguna", "Hanya administrator yang dapat mengelola pengguna.")
    if request.method == "GET":
        return tampil_pengguna()
    cek_csrf()
    f = request.form
    isi = {"username": f.get("username", "").strip().lower()[:32], "nama": f.get("nama", "").strip()[:80],
           "peran": f.get("peran", "")}
    if not POLA_USERNAME.match(isi["username"]):
        return tampil_pengguna("Username 3–32 karakter: huruf kecil, angka, titik, garis bawah, atau tanda hubung.",
                               kode=400, isi=isi)
    if isi["peran"] not in PERAN:
        return tampil_pengguna("Pilih peran.", kode=400, isi=isi)
    db = koneksi()
    if db.execute("SELECT 1 FROM pengguna WHERE username = ?", (isi["username"],)).fetchone():
        return tampil_pengguna("Username '%s' sudah dipakai." % isi["username"], kode=400, isi=isi)
    sandi = sandi_sementara()
    admin = pengguna_aktif()["username"]
    db.execute("INSERT INTO pengguna (username, hash_sandi, peran, dibuat_utc, nama, dibuat_oleh, wajib_ganti_sandi) "
               "VALUES (?, ?, ?, ?, ?, ?, 1)", (isi["username"], generate_password_hash(sandi), isi["peran"],
                                                 sekarang(), isi["nama"] or None, admin))
    db.commit()
    catat_audit("PENGGUNA_TAMBAH", aktor=admin, ip=ip_klien(), kode=200,
                ket="%s (peran: %s)" % (isi["username"], isi["peran"]))
    return tampil_pengguna(baru={"username": isi["username"], "sandi": sandi, "aksi": "dibuat"})


@bp.post("/pengguna/<int:uid>")
@wajib_login
def ubah_pengguna(uid):
    wajib_hak("kelola_pengguna", "Hanya administrator yang dapat mengelola pengguna.")
    cek_csrf()
    saya = pengguna_aktif()
    db = koneksi()
    r = db.execute("SELECT * FROM pengguna WHERE id = ?", (uid,)).fetchone()
    if r is None:
        abort(404)
    if r["id"] == saya["id"]:
        # mencegah administrator mengunci dirinya sendiri (dan menghilangkan admin terakhir)
        return tampil_pengguna("Akun Anda sendiri tidak dapat diubah dari sini; ganti password lewat halaman Akun.",
                               kode=400)
    aksi = request.form.get("aksi")
    baru = None
    if aksi == "peran" and request.form.get("peran") in PERAN:
        db.execute("UPDATE pengguna SET peran = ? WHERE id = ?", (request.form["peran"], uid))
        ket = "%s -> peran %s" % (r["username"], request.form["peran"])
    elif aksi in ("nonaktif", "aktif"):
        db.execute("UPDATE pengguna SET aktif = ? WHERE id = ?", (1 if aksi == "aktif" else 0, uid))
        ket = "%s -> %s" % (r["username"], "diaktifkan" if aksi == "aktif" else "dinonaktifkan")
    elif aksi == "reset":
        sandi = sandi_sementara()
        db.execute("UPDATE pengguna SET hash_sandi = ?, wajib_ganti_sandi = 1 WHERE id = ?",
                   (generate_password_hash(sandi), uid))
        ket = "%s -> password di-reset" % r["username"]
        baru = {"username": r["username"], "sandi": sandi, "aksi": "di-reset"}
    else:
        abort(400, "Tindakan tidak dikenal.")
    db.commit()
    catat_audit("PENGGUNA_UBAH", aktor=saya["username"], ip=ip_klien(), kode=200, ket=ket)
    if baru:
        return tampil_pengguna(baru=baru)
    return redirect(url_for("web.pengguna"))
