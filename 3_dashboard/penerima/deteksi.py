# -*- coding: utf-8 -*-
"""Dashboard hasil deteksi + modul periksa ulang & adaptasi model.

Membaca log SQLite modul deteksi (nids-deteksi, /var/lib/nids-deteksi/deteksi.db) dalam mode
BACA-SAJA. Laporan periksa ulang disimpan di basis data penerima sendiri (tabel umpan_balik).

Halaman:
  /deteksi                    ringkasan 24 jam / 7 hari: jenis anomali, model penanda, grafik per jam,
                              notifikasi, kondisi server, IP teratas, anomali terbaru
  /deteksi/anomali            daftar anomali (saring IP / tanggal / model); ?cari=<ip> membuka rincian IP apa pun
  /deteksi/hampir             IP "hampir anomali": tidak ditandai, tetapi skornya di atas batas aman periksa ulang
                              -> titik awal mencari serangan yang lolos
  /deteksi/ip/<ip>            rincian satu IP sumber
  /deteksi/model              model aktif, evaluasi, riwayat versi
  /deteksi/umpan-balik        laporan "serangan lolos" / "alarm palsu" -> periksa ulang -> hasil
"""
import csv
import hashlib
import io
import ipaddress
import json
import os
import sqlite3
import statistics
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from flask import (Blueprint, Response, abort, current_app, g, jsonify, redirect, render_template,
                   request, session, url_for)

from . import grafik, harian, sistem, statistik, waktu  # noqa: F401  (statistik menyiapkan sys.path untuk nids)
from .db import (catat_audit, catat_penggunaan_ai, koneksi, ringkas_penggunaan_ai, sekarang,
                 tarik_penggunaan_ai_eksternal)
from .web import pengaturan_aktif
from .keamanan import boleh, cek_csrf, ip_klien, pengguna_aktif, wajib_hak, wajib_login
from nids.dugaan import dugaan  # noqa: E402
from nids.umpan_balik import (BATAS_CONTAMINATION, TEKS_STATUS, ambang_model, hampir_anomali,  # noqa: E402
                              kedekatan, periksa_ulang)
from nids import adaptasi  # noqa: E402
from nids import asisten_ai  # noqa: E402
from nids import blokir as daftar_blokir  # noqa: E402
from nids import katalog_model  # noqa: E402
from nids import rekam_kendali  # noqa: E402

bp = Blueprint("deteksi", __name__, url_prefix="/deteksi")
PER_HALAMAN = 50
JAM = 3600 * 1_000_000
HARI = 24 * JAM
BATAS_AKTIF_US = 180 * 1_000_000           # detak jantung modul ditulis tiap 60 detik
MAKS_RENTANG_HARI = 7


# ------------------------------------------------------------------ bantuan
def db_deteksi():
    """Koneksi baca-saja ke log deteksi, atau None bila belum ada."""
    if "db_deteksi" in g:
        return g.db_deteksi
    path = current_app.config.get("DETEKSI_DB")
    con = None
    if path and os.path.exists(path):
        try:
            con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
            con.row_factory = sqlite3.Row
            con.execute("SELECT 1 FROM aliran LIMIT 1")
        except sqlite3.Error:
            con = None
    g.db_deteksi = con
    return con


def tutup_deteksi(_=None):
    con = g.pop("db_deteksi", None)
    if con is not None:
        con.close()


def dt_us(us):
    return datetime.fromtimestamp(us / 1e6, timezone.utc) if us else None


def sekarang_us():
    return int(datetime.now(timezone.utc).timestamp() * 1e6)


def wajib_lapor():
    wajib_hak("lapor", "Only administrators and analysts can submit traffic review reports.")


def wajib_putuskan():
    wajib_hak("putuskan", "Only administrators can resolve review reports.")


def ip_valid(teks):
    try:
        return str(ipaddress.ip_address((teks or "").strip()))
    except ValueError:
        return None


def _tz_aktif():
    try:
        return pengaturan_aktif()["tz"]
    except RuntimeError:
        return waktu.WITA


def baca_wita(teks):
    """'YYYY-MM-DDTHH:MM' (input datetime-local, zona aktif) -> mikrodetik UTC."""
    try:
        d = datetime.strptime((teks or "").strip()[:16], "%Y-%m-%dT%H:%M").replace(tzinfo=_tz_aktif())
    except ValueError:
        return None
    return int(d.timestamp() * 1e6)


def isi_wita(us):
    return dt_us(us).astimezone(_tz_aktif()).strftime("%Y-%m-%dT%H:%M") if us else ""


def status_modul(db):
    s = {r["kunci"]: r["nilai"] for r in db.execute("SELECT kunci, nilai FROM status")}
    terakhir = int(s.get("terakhir_us") or 0)
    s["aktif"] = s.get("berhenti") != "ya" and terakhir and sekarang_us() - terakhir < BATAS_AKTIF_US
    s["terakhir_us"] = terakhir
    return s


def akhir_data(db):
    """Acuan 'sekarang' untuk grafik: waktu data terakhir (sama dengan jam dinding bila modul berjalan)."""
    t = db.execute("SELECT MAX(waktu_selesai_us) FROM aliran").fetchone()[0]
    return min(t, sekarang_us()) if t else sekarang_us()


def model_aktif(db):
    r = db.execute("SELECT * FROM model ORDER BY id DESC LIMIT 1").fetchone()
    return (dict(r), json.loads(r["info_json"])) if r else (None, None)


def _zona_aktif():
    try:
        org = pengaturan_aktif()
        return org["tz"], org["zona_label"]
    except RuntimeError:
        return waktu.WITA, "WITA"


def grafik_jam(db, akhir_us, jam=48, src_ip=None):
    """Aliran diperiksa & anomali per jam (zona aktif), `jam` jam sampai akhir_us."""
    tz, zlabel = _zona_aktif()
    akhir = dt_us(akhir_us).replace(minute=0, second=0, microsecond=0)
    awal = akhir - timedelta(hours=jam - 1)
    a0 = int(awal.timestamp())
    if src_ip:
        rows = db.execute("SELECT waktu_selesai_us / 3600000000 * 3600 AS j, COUNT(*), SUM(oleh != '') FROM aliran "
                          "WHERE src_ip = ? AND waktu_selesai_us >= ? GROUP BY j", (src_ip, a0 * 1_000_000))
    else:
        rows = db.execute("SELECT menit_utc / 3600 * 3600 AS j, SUM(aliran), SUM(anomali) FROM ringkasan "
                          "WHERE menit_utc >= ? GROUP BY j", (a0,))
    per = {r[0]: (r[1] or 0, r[2] or 0) for r in rows}
    t_aliran, t_anomali = [], []
    for i in range(jam):
        k = awal + timedelta(hours=i)
        n, m = per.get(int(k.timestamp()), (0, 0))
        w = k.astimezone(tz)
        lab = "%02d:00" % w.hour if w.hour % 6 == 0 else ""
        kapan = "%d %s %02d:00 %s" % (w.day, waktu.BULAN[w.month - 1], w.hour, zlabel)
        t_aliran.append((lab, n, "%s: %s flows inspected" % (kapan, angka(n))))
        t_anomali.append((lab, m, "%s: %s anomalies of %s flows (%s)" % (kapan, angka(m), angka(n), filter_persen(m / n if n else 0))))
    hasil = []
    for t in (t_aliran, t_anomali):
        gr = harian.grafik(t)
        gr["label"] = [x for x in gr["label"] if x["teks"]]
        hasil.append(gr)
    return hasil


def angka(n):
    return "{:,}".format(int(n or 0))


def persen(x, d=2):
    return ("%." + str(d) + "f%%") % ((x or 0) * 100) if x is not None else "—"


# ------------------------------------------------------------------ filter template
@bp.app_template_filter("wita_us")
def filter_wita_us(us):
    if not us:
        return "—"
    d = dt_us(int(us)).astimezone(_tz_aktif())
    return "%d %s %d, %02d:%02d:%02d" % (d.day, waktu.BULAN[d.month - 1], d.year, d.hour, d.minute, d.second)


@bp.app_template_filter("lalu_us")
def filter_lalu_us(us):
    return waktu.teks_lalu(dt_us(int(us))) if us else ""


@bp.app_template_filter("persen")
def filter_persen(x, d=2):
    return persen(x, d)


@bp.app_template_filter("desimal")
def filter_desimal(x, d=4):
    return ("%." + str(d) + "f") % x if isinstance(x, (int, float)) else (x if x is not None else "—")


TEKS_STATUS_EN = {
    "baru": "Pending",
    "tidak_ada_aliran": "No flows from this IP in the selected time window",
    "tidak_ada_alarm": "No alerts for this IP in the selected time window",
    "sudah_terdeteksi": "Already detected by active model",
    "terdeteksi_penyesuaian": "Detected after threshold adjustment",
    "dapat_diadaptasi_normal": "Near-threshold — ready to adapt as normal traffic",
    "pelatihan_ulang": "Queued for retraining",
    "selesai": "Resolved",
}


@bp.app_template_filter("teks_status")
def filter_teks_status(s):
    return TEKS_STATUS_EN.get(s, TEKS_STATUS.get(s, s))


NAMA_MODEL = {"A": "IF-Flow", "C": "IF-Agg", "A+C": "Dual-IF"}


@bp.app_template_filter("nama_model")
def filter_nama_model(kode):
    if not kode:
        return ""
    bagian = [NAMA_MODEL.get(x.strip(), x.strip()) for x in str(kode).split(",") if x.strip()]
    return ", ".join(dict.fromkeys(bagian))


def status_bar():
    """Status singkat modul deteksi untuk bilah atas setiap halaman (None bila log belum ada)."""
    db = db_deteksi()
    if db is None:
        return None
    try:
        return status_modul(db)
    except sqlite3.Error:
        return None


def blokir_siap():
    path = current_app.config.get("BLOKIR_PATH")
    if not path:
        return False
    folder = os.path.dirname(os.path.abspath(path))
    return os.path.isdir(folder) and os.access(folder, os.W_OK)


def katalog_siap():
    folder = current_app.config.get("MODEL_DIR")
    return bool(folder) and os.path.isdir(folder) and os.access(folder, os.W_OK)


def ai_siap():
    path = current_app.config.get("AI_CONFIG_PATH")
    if not path:
        return False
    folder = os.path.dirname(os.path.abspath(path))
    return os.path.isdir(folder) and os.access(folder, os.W_OK)


def daftar_ai():
    path = current_app.config.get("AI_CONFIG_PATH")
    if not path:
        return {"aktif": None, "profil": []}
    try:
        return asisten_ai.daftar_aman(path)
    except (OSError, ValueError):
        return {"aktif": None, "profil": []}


def _ai_transport_kw():
    tr = current_app.config.get("AI_TRANSPORT")
    return {"transport": tr} if tr is not None else {}


def _model_terpilih(form):
    mk = (form.get("model_kustom") or "").strip()
    if mk:
        return mk
    mp = (form.get("model_pilih") or "").strip()
    if mp and mp != "__kustom__":
        return mp
    return None


def _aturan_adaptasi_aktif():
    if katalog_siap():
        kat = baca_katalog()
        aktif = katalog_model.cari(kat, kat.get("aktif"))
        if aktif:
            return list(aktif.get("adaptasi") or []), aktif
    db = db_deteksi()
    if db is not None:
        _, info = model_aktif(db)
        if info:
            return list(info.get("adaptasi") or []), info
    return [], None


def baca_katalog():
    folder = current_app.config.get("MODEL_DIR")
    if not folder or not os.path.isdir(folder):
        return {"aktif": None, "mode": "A+C", "revisi": 0, "model": []}
    try:
        return katalog_model.baca(folder)
    except (OSError, ValueError):
        return {"aktif": None, "mode": "A+C", "revisi": 0, "model": []}


def _parse_persen(teks, label):
    t = (teks or "").strip().replace(",", ".")
    if not t:
        return None
    try:
        v = float(t)
    except ValueError:
        raise ValueError("Invalid contamination value for %s." % label)
    return v / 100.0


def entri_diblokir():
    """Isi daftar IP diblokir aktif (cached per-request di g)."""
    if "entri_diblokir" not in g:
        path = current_app.config.get("BLOKIR_PATH")
        try:
            g.entri_diblokir = daftar_blokir.baca(path) if path else []
        except (OSError, ValueError):
            g.entri_diblokir = []
    return g.entri_diblokir


def blokir_ip(ip):
    return daftar_blokir.cocok_dengan(entri_diblokir(), ip)


def _kilas():
    return session.pop("_kilas_ok", None), session.pop("_kilas_galat", None)


def _ip_dilindungi(db):
    hasil = [ip_klien()]
    if db is not None:
        try:
            r = db.execute("SELECT nilai FROM status WHERE kunci = 'server_ip'").fetchone()
            if r and r[0]:
                hasil.extend(x.strip() for x in r[0].split(",") if x.strip())
        except sqlite3.Error:
            pass
    try:
        r = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=3)
        for baris in r.stdout.splitlines():
            bagian = baris.split()
            for i, tok in enumerate(bagian):
                if tok in ("inet", "inet6") and i + 1 < len(bagian):
                    hasil.append(bagian[i + 1].split("/")[0])
    except Exception:
        pass
    return hasil


@bp.app_context_processor
def isi_template():
    return {"boleh_lapor": boleh("lapor"), "boleh_putuskan": boleh("putuskan"),
            "boleh_blokir": boleh("kelola_blokir"),
            "boleh_model": boleh("kelola_model"), "boleh_ai": boleh("kelola_ai"),
            "boleh_pakai_ai": boleh("pakai_ai"), "katalog_siap": katalog_siap,
            "ai_siap": ai_siap, "daftar_ai": daftar_ai,
            "blokir_siap": blokir_siap, "blokir_ip": blokir_ip, "status_bar": status_bar}


# ------------------------------------------------------------------ halaman
RENTANG = {"24j": ("24 hours", 1), "7h": ("7 days", 7)}
# dugaan jenis kejadian (sama dengan pesan Telegram) -> kelompok di grafik, dengan kelas warna tetap
KELOMPOK = [("Port Scan", "s1"), ("SSH Brute Force", "s2"), ("Connection Flood (DoS)", "s3"), ("Other", "s4")]
_KE_KELOMPOK = {"Pemindaian port": "Port Scan",
                "Percobaan login SSH berulang (brute force)": "SSH Brute Force",
                "Banjir koneksi (indikasi DoS)": "Connection Flood (DoS)"}
MODEL_PENANDA = [("A", "IF-Flow", "per-flow (68 features)", "s1"), ("C", "IF-Agg", "IP behavior (7 features)", "s2"),
                 ("A+C", "Dual-IF", "both models agree", "s3")]
MODE_OPSI_EN = [
    ("A+C", "Dual-IF (IF-Flow + IF-Agg)", "68 per-flow features + 7 aggregated IP behavioral features"),
    ("A", "IF-Flow only", "68 per-flow packet and header features"),
    ("C", "IF-Agg only", "7 sliding-window IP aggregation features (300s)"),
]
MODE_LABEL_EN = {k: j for k, j, _ in MODE_OPSI_EN}
DURASI_BLOKIR_EN = [
    ("1j", "1 hour", 3600),
    ("24j", "24 hours", 86400),
    ("7h", "7 days", 604800),
    ("permanen", "Permanent", None),
]
_BLOKIR_LABEL_EN = {
    "1 jam": "1 hour", "24 jam": "24 hours", "7 hari": "7 days", "Permanen": "Permanent",
}
MODEL_TABS = ("overview", "catalog", "rules")
AI_TABS = ("chat", "usage", "connections")
AI_KONTEKS_OPSI = [
    ("anomali", "Anomalies & Top IPs", True),
    ("blokir", "Blocked IPs & Firewall", True),
    ("model", "Models, Thresholds & Rules", True),
    ("hampir", "Near-Threshold IPs", False),
    ("rekaman", "Traffic Logs Summary", False),
    ("server", "Server Health & Reviews", False),
]


def grafik_garis_jam(db, akhir_us, hari):
    """Aliran diperiksa & anomali per jam (zona aktif) selama `hari` hari sampai akhir_us -> dua grafik garis."""
    tz, _ = _zona_aktif()
    jam = 24 * hari
    akhir = dt_us(akhir_us).replace(minute=0, second=0, microsecond=0)
    awal = akhir - timedelta(hours=jam - 1)
    per = {r[0]: (r[1] or 0, r[2] or 0) for r in db.execute(
        "SELECT menit_utc / 3600 * 3600 AS j, SUM(aliran), SUM(anomali) FROM ringkasan WHERE menit_utc >= ? "
        "GROUP BY j", (int(awal.timestamp()),))}
    t_aliran, t_anomali = [], []
    for i in range(jam):
        k = awal + timedelta(hours=i)
        n, m = per.get(int(k.timestamp()), (0, 0))
        w = k.astimezone(tz)
        if hari == 1:
            lab = "%02d:00" % w.hour if w.hour % 3 == 0 else ""
        else:
            lab = "%d %s" % (w.day, waktu.BULAN[w.month - 1]) if w.hour == 0 else ""
        kapan = "%d %s, %02d:00–%02d:59" % (w.day, waktu.BULAN[w.month - 1], w.hour, w.hour)
        t_aliran.append((lab, n, "%s|%s flows inspected" % (kapan, angka(n))))
        t_anomali.append((lab, m, "%s|%s anomalies" % (kapan, angka(m))))
    return grafik.garis(t_aliran), grafik.garis(t_anomali, tinggi=150)


def grafik_live(db, jendela="5m"):
    """Grafik lalu lintas real-time bergulir (5 menit per 5 detik, atau 1 jam per 1 menit)."""
    jendela = jendela if jendela in ("5m", "1j") else "5m"
    tz, zlabel = _zona_aktif()
    kini_us = sekarang_us()
    s = status_modul(db)
    akhir_us = akhir_data(db)
    live_mode = bool(s["aktif"]) or (kini_us - akhir_us <= 300_000_000)
    acuan_s = (kini_us if live_mode else akhir_us) // 1_000_000

    t_aliran, t_anomali = [], []
    if jendela == "5m":
        step, n_pts = 5, 60
        akhir_b = (acuan_s // step) * step
        awal_b = akhir_b - (n_pts - 1) * step
        rows = db.execute(
            "SELECT (waktu_selesai_us / 5000000) * 5 AS b, COUNT(*) AS n, "
            "SUM(CASE WHEN oleh != '' THEN 1 ELSE 0 END) AS m "
            "FROM aliran WHERE waktu_selesai_us >= ? AND waktu_selesai_us < ? GROUP BY b",
            (awal_b * 1_000_000, (akhir_b + step) * 1_000_000),
        )
        per = {int(r[0]): (int(r[1] or 0), int(r[2] or 0)) for r in rows}
        for i in range(n_pts):
            ts = awal_b + i * step
            n, m = per.get(ts, (0, 0))
            w = datetime.fromtimestamp(ts, timezone.utc).astimezone(tz)
            w2 = datetime.fromtimestamp(ts + step - 1, timezone.utc).astimezone(tz)
            lab = "%02d:%02d" % (w.hour, w.minute) if (ts % 60 == 0) else ""
            kapan = "%02d:%02d:%02d–%02d:%02d:%02d %s" % (
                w.hour, w.minute, w.second, w2.hour, w2.minute, w2.second, zlabel
            )
            t_aliran.append((lab, n, "%s|%s flows inspected" % (kapan, angka(n))))
            t_anomali.append((lab, m, "%s|%s anomalies" % (kapan, angka(m))))
        label_jendela = "Last 5 min · 5s buckets · %s" % zlabel
        satuan_laju = "flows / 5s"
    else:
        step, n_pts = 60, 60
        akhir_b = (acuan_s // step) * step
        awal_b = akhir_b - (n_pts - 1) * step
        rows = db.execute(
            "SELECT menit_utc, aliran, anomali FROM ringkasan WHERE menit_utc >= ? AND menit_utc <= ?",
            (awal_b, akhir_b),
        )
        per = {int(r[0]): (int(r[1] or 0), int(r[2] or 0)) for r in rows}
        for i in range(n_pts):
            ts = awal_b + i * step
            n, m = per.get(ts, (0, 0))
            w = datetime.fromtimestamp(ts, timezone.utc).astimezone(tz)
            lab = "%02d:%02d" % (w.hour, w.minute) if (w.minute % 10 == 0) else ""
            kapan = "%d %s, %02d:%02d %s" % (w.day, waktu.BULAN[w.month - 1], w.hour, w.minute, zlabel)
            t_aliran.append((lab, n, "%s|%s flows inspected" % (kapan, angka(n))))
            t_anomali.append((lab, m, "%s|%s anomalies" % (kapan, angka(m))))
        label_jendela = "Last 1 hour · 1m buckets · %s" % zlabel
        satuan_laju = "flows / min"

    total_aliran = sum(x[1] for x in t_aliran)
    total_anomali = sum(x[1] for x in t_anomali)
    g_aliran = grafik.garis(t_aliran)
    g_anomali = grafik.garis(t_anomali, tinggi=150)
    return {
        "jendela": jendela,
        "label_jendela": label_jendela,
        "satuan_laju": satuan_laju,
        "zona": zlabel,
        "mode_waktu": "live" if live_mode else "historis",
        "total_aliran": total_aliran,
        "total_anomali": total_anomali,
        "aliran_terakhir": t_aliran[-1][1] if t_aliran else 0,
        "anomali_terakhir": t_anomali[-1][1] if t_anomali else 0,
        "g_aliran": g_aliran,
        "g_anomali": g_anomali,
        "diperbarui": "%s %s" % (filter_wita_us(akhir_us), zlabel),
        "terakhir_lalu": filter_lalu_us(s["terakhir_us"]),
        "sensor_aktif": bool(s["aktif"]),
        "telegram_aktif": s.get("telegram") == "aktif",
        "server_us": kini_us,
    }


def tren_sumber_daya(db, akhir_us, hari):
    """Riwayat overhead CPU & RAM VPS selama `hari` hari -> (ringkasan, g_cpu, g_ram) atau (None, None, None)."""
    tz, zlabel = _zona_aktif()
    try:
        maks_sd = db.execute("SELECT MAX(waktu_us) FROM sumber_daya").fetchone()[0]
    except sqlite3.OperationalError:
        return None, None, None
    if not maks_sd:
        return None, None, None
    acuan_us = max(akhir_us, int(maks_sd))
    awal_us = acuan_us - hari * HARI
    rows = db.execute(
        "SELECT waktu_us, cpu_persen, beban_1m, ram_persen, ram_pakai_mb, ram_total_mb, disk_persen, "
        "antrian, aliran_aktif FROM sumber_daya WHERE waktu_us >= ? ORDER BY waktu_us ASC",
        (awal_us,),
    ).fetchall()
    if not rows:
        return None, None, None

    cpu_vals = [float(r["cpu_persen"] or 0) * 100.0 for r in rows]
    ram_vals = [float(r["ram_persen"] or 0) * 100.0 for r in rows]
    ram_mbs = [float(r["ram_pakai_mb"] or 0) for r in rows]
    ringkas = {
        "n_sampel": len(rows),
        "cpu_rata": sum(cpu_vals) / len(cpu_vals),
        "cpu_maks": max(cpu_vals),
        "ram_rata": sum(ram_vals) / len(ram_vals),
        "ram_maks": max(ram_vals),
        "ram_mb_rata": sum(ram_mbs) / len(ram_mbs),
        "ram_mb_maks": max(ram_mbs),
        "ram_total_mb": float(rows[-1]["ram_total_mb"] or 0),
    }

    # Kelompokkan per jam bila sudah >= 2 jam berbeda; bila sensor baru berjalan (<2 jam), tampilkan per sampel menit
    per_jam = {}
    for r in rows:
        j = (int(r["waktu_us"]) // 3_600_000_000) * 3600
        per_jam.setdefault(j, []).append(r)

    t_cpu, t_ram = [], []
    if len(per_jam) >= 2:
        jam = 24 * hari
        akhir = dt_us(acuan_us).replace(minute=0, second=0, microsecond=0)
        awal = akhir - timedelta(hours=jam - 1)
        for i in range(jam):
            k = awal + timedelta(hours=i)
            bucket = per_jam.get(int(k.timestamp()))
            w = k.astimezone(tz)
            if hari == 1:
                lab = "%02d:00" % w.hour if w.hour % 6 == 0 else ""
            else:
                lab = "%d %s" % (w.day, waktu.BULAN[w.month - 1]) if w.hour == 0 else ""
            kapan = "%d %s, %02d:00–%02d:59" % (w.day, waktu.BULAN[w.month - 1], w.hour, w.hour)
            if bucket:
                c_avg = sum(float(x["cpu_persen"] or 0) * 100.0 for x in bucket) / len(bucket)
                r_avg = sum(float(x["ram_persen"] or 0) * 100.0 for x in bucket) / len(bucket)
                mb_avg = sum(float(x["ram_pakai_mb"] or 0) for x in bucket) / len(bucket)
                t_cpu.append((lab, round(c_avg, 1), "%s|CPU %.1f%% (%d samples)" % (kapan, c_avg, len(bucket))))
                t_ram.append((lab, round(r_avg, 1), "%s|RAM %.1f%% (%.0f MB)" % (kapan, r_avg, mb_avg)))
            else:
                t_cpu.append((lab, None, "%s|no samples" % kapan))
                t_ram.append((lab, None, "%s|no samples" % kapan))
    else:
        cuplikan = rows[-60:]
        langkah_lab = max(1, len(cuplikan) // 4)
        for idx, r in enumerate(cuplikan):
            w = dt_us(int(r["waktu_us"])).astimezone(tz)
            lab = "%02d:%02d" % (w.hour, w.minute) if (idx % langkah_lab == 0 or idx == len(cuplikan) - 1) else ""
            kapan = "%d %s, %02d:%02d %s" % (w.day, waktu.BULAN[w.month - 1], w.hour, w.minute, zlabel)
            c_v = float(r["cpu_persen"] or 0) * 100.0
            r_v = float(r["ram_persen"] or 0) * 100.0
            mb_v = float(r["ram_pakai_mb"] or 0)
            t_cpu.append((lab, round(c_v, 1), "%s|CPU %.1f%%" % (kapan, c_v)))
            t_ram.append((lab, round(r_v, 1), "%s|RAM %.1f%% (%.0f MB)" % (kapan, r_v, mb_v)))

    maks_cpu = min(100, max(20, grafik._bulat(max((v for _, v, _ in t_cpu if v is not None), default=0))))
    g_cpu = grafik.garis(t_cpu, tinggi=132, lebar=460, maks_tetap=maks_cpu, satuan="%")
    g_ram = grafik.garis(t_ram, tinggi=132, lebar=460, maks_tetap=100, satuan="%")
    return ringkas, g_cpu, g_ram


def kelompok_anomali(rows):
    """Anomali per dugaan jenis kejadian dan per model penanda."""
    kel = {n: {"nama": n, "kelas": k, "aliran": 0, "ip": set(), "terakhir": 0} for n, k in KELOMPOK}
    model = {k: 0 for k, *_ in MODEL_PENANDA}
    for r in rows:
        f = {k: r[k] or 0 for k in ("agg_ip_aliran", "agg_ip_port_unik", "agg_ip_aliran_ssh")}
        g = kel[_KE_KELOMPOK.get(dugaan(f), "Other")]
        g["aliran"] += 1
        g["ip"].add(r["src_ip"])
        g["terakhir"] = max(g["terakhir"], r["waktu_selesai_us"])
        if r["oleh"] in model:
            model[r["oleh"]] += 1
    daftar = [dict(g, ip=len(g["ip"])) for g in kel.values()]
    total = sum(g["aliran"] for g in daftar)
    for g in daftar:
        g["persen"] = g["aliran"] / total if total else 0
    bag_model = [dict(kode=k, nama=n, ket=ket, kelas=c, nilai=model[k], persen=model[k] / total if total else 0)
                 for k, n, ket, c in MODEL_PENANDA]
    return (daftar, grafik.segmen([(g["nama"], g["aliran"], g["kelas"]) for g in daftar]) if total else None,
            bag_model, grafik.donat([(b["nama"], b["nilai"], b["kelas"]) for b in bag_model]) if total else None)


def _render_ringkasan(rentang_req=None, hasil_ai=None, galat_ai=None):
    db = db_deteksi()
    if db is None:
        return render_template("deteksi/belum.html", path=current_app.config.get("DETEKSI_DB"))
    rentang = rentang_req if rentang_req in RENTANG else "24j"
    nama_rentang, hari = RENTANG[rentang]
    akhir = akhir_data(db)
    awal = akhir - hari * HARI
    s = status_modul(db)
    n = db.execute("SELECT COALESCE(SUM(aliran), 0), COALESCE(SUM(anomali), 0) FROM ringkasan WHERE menit_utc >= ?",
                   (awal // 1_000_000,)).fetchone()
    rows = db.execute("SELECT src_ip, oleh, waktu_selesai_us, agg_ip_aliran, agg_ip_port_unik, agg_ip_aliran_ssh "
                      "FROM anomali WHERE waktu_selesai_us >= ?", (awal,)).fetchall()
    kelompok, seg, model_penanda, donat = kelompok_anomali(rows)
    ip_anomali = len({r["src_ip"] for r in rows})
    notif = db.execute("SELECT COUNT(*), COALESCE(SUM(berhasil), 0), COUNT(DISTINCT src_ip) FROM notifikasi "
                       "WHERE waktu_kirim_us >= ?", (awal,)).fetchone()
    lat = [r[0] / 1e6 for r in db.execute(
        "SELECT waktu_terima_us - waktu_log_us FROM notifikasi WHERE berhasil = 1 AND waktu_terima_us IS NOT NULL "
        "AND waktu_kirim_us >= ?", (awal,))]
    top = db.execute(
        "SELECT src_ip, COUNT(*) AS n, GROUP_CONCAT(DISTINCT oleh) AS oleh, MIN(waktu_selesai_us) AS awal, "
        "MAX(waktu_selesai_us) AS akhir, COUNT(DISTINCT dst_port) AS port, MAX(agg_ip_port_unik) AS port_unik, "
        "MAX(agg_ip_aliran_ssh) AS ssh FROM anomali WHERE waktu_selesai_us >= ? GROUP BY src_ip "
        "ORDER BY n DESC LIMIT 10", (awal,)).fetchall()
    terbaru = db.execute("SELECT * FROM anomali ORDER BY waktu_selesai_us DESC LIMIT 10").fetchall()
    g_aliran, g_anomali = grafik_garis_jam(db, akhir, hari)
    sd_ringkas, g_cpu, g_ram = tren_sumber_daya(db, akhir, hari)
    m, info = model_aktif(db)
    if katalog_siap():
        kat = baca_katalog()
        ak = katalog_model.cari(kat, kat.get("aktif")) if kat.get("model") else None
        if ak:
            info = dict(info or {})
            info.update({
                "versi": ak["versi"],
                "nama": ak.get("nama") or katalog_model.NAMA_MODEL_BAWAAN,
                "versi_label": ak.get("versi_label") or "v1.0",
            })
    if info:
        info = dict(info)
        info["nama"] = katalog_model._nama_bersih(info.get("nama"), info.get("versi", ""))
        info["versi_label"] = info.get("versi_label") or "v1.0"
    terbuka = koneksi().execute("SELECT COUNT(*) FROM umpan_balik WHERE status != 'selesai'").fetchone()[0]
    ok_pesan, galat_kilas = _kilas()
    galat_pesan = galat_ai or galat_kilas
    return render_template("deteksi/ringkasan.html", s=s, akhir=akhir, n=n, rentang=rentang, nama_rentang=nama_rentang,
                           semua_rentang=RENTANG, kelompok=kelompok, seg=seg, model_penanda=model_penanda,
                           donat=donat, ip_anomali=ip_anomali, notif=notif,
                           lat_median=statistics.median(lat) if lat else None, lat_maks=max(lat) if lat else None,
                           top=top, terbaru=terbaru, g_aliran=g_aliran, g_anomali=g_anomali,
                           sd_ringkas=sd_ringkas, g_cpu=g_cpu, g_ram=g_ram, model=m, info=info,
                           terbuka=terbuka, server=sistem.kondisi(), tertinggal=sekarang_us() - akhir > 2 * HARI,
                           ok_pesan=ok_pesan, galat_pesan=galat_pesan, hasil_ai=hasil_ai, ai_list=daftar_ai())


@bp.get("")
@wajib_login
def ringkasan():
    return _render_ringkasan(request.args.get("rentang"))


@bp.get("/api/live-traffic")
@wajib_login
def api_live_traffic():
    """Data JSON ringan untuk grafik lalu lintas real-time (polling 3 detik oleh grafik.js)."""
    db = db_deteksi()
    if db is None:
        return jsonify(error="Detection log not available"), 404
    jendela = (request.args.get("jendela") or "5m").strip().lower()
    if jendela not in ("5m", "1j"):
        jendela = "5m"
    return jsonify(grafik_live(db, jendela=jendela))


@bp.get("/sumber-daya.csv")
@wajib_login
def unduh_sumber_daya_csv():
    db = db_deteksi()
    if db is None:
        abort(404)
    rentang = request.args.get("rentang") or "24j"
    hari_map = {"24j": 1, "7h": 7, "30h": 30}
    if rentang not in hari_map:
        rentang = "24j"
    hari = hari_map[rentang]
    try:
        maks_sd = db.execute("SELECT MAX(waktu_us) FROM sumber_daya").fetchone()[0]
        if maks_sd:
            awal_us = int(maks_sd) - hari * HARI
            rows = db.execute(
                "SELECT waktu_us, cpu_persen, beban_1m, ram_persen, ram_pakai_mb, ram_total_mb, disk_persen, "
                "antrian, aliran_aktif FROM sumber_daya WHERE waktu_us >= ? ORDER BY waktu_us ASC",
                (awal_us,),
            ).fetchall()
        else:
            rows = []
    except sqlite3.OperationalError:
        rows = []

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["waktu_wita", "waktu_utc", "cpu_persen", "beban_1m", "ram_persen", "ram_pakai_mb",
                "ram_total_mb", "disk_persen", "antrian", "aliran_aktif"])
    for r in rows:
        d_utc = dt_us(int(r["waktu_us"]))
        d_wita = d_utc.astimezone(waktu.WITA)
        w.writerow([
            d_wita.strftime("%Y-%m-%d %H:%M:%S"),
            d_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "%.2f" % (float(r["cpu_persen"] or 0) * 100.0),
            ("%.3f" % float(r["beban_1m"])) if r["beban_1m"] is not None else "",
            "%.2f" % (float(r["ram_persen"] or 0) * 100.0),
            "%.1f" % float(r["ram_pakai_mb"] or 0),
            "%.1f" % float(r["ram_total_mb"] or 0),
            ("%.2f" % (float(r["disk_persen"]) * 100.0)) if r["disk_persen"] is not None else "",
            int(r["antrian"] or 0),
            int(r["aliran_aktif"] or 0),
        ])
    isi = "\ufeff" + buf.getvalue()
    return Response(
        isi,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="overhead-vps-%s.csv"' % rentang},
    )


@bp.post("/ringkas-ai")
@wajib_login
def ringkas_ai():
    cek_csrf()
    wajib_hak("pakai_ai", "Only administrators and analysts can use the AI Assistant.")
    db = db_deteksi()
    if db is None:
        return redirect(url_for("deteksi.ringkasan"))
    rentang = request.form.get("rentang") if request.form.get("rentang") in RENTANG else "24j"
    hari = RENTANG[rentang][1]
    profil_id = request.form.get("profil_id", "").strip() or None
    model_req = _model_terpilih(request.form)
    paksa = request.form.get("paksa") == "1"
    p = pengguna_aktif()
    try:
        hasil = asisten_ai.analisis_ringkasan(
            current_app.config["AI_CONFIG_PATH"], db, hari=hari, profil_id=profil_id,
            model_override=model_req, paksa_baru=paksa, **_ai_transport_kw(),
        )
        catat_penggunaan_ai("ringkasan", p["username"], hasil)
        u = hasil.get("usage") or {}
        tok_ket = " · cache" if hasil.get("dari_cache") else (" · %d tokens" % int(u.get("total") or 0))
        catat_audit("AI_RINGKAS", aktor=p["username"], ip=ip_klien(), kode=200,
                    ket="%s · %s (%s)%s" % (rentang, hasil["profil_nama"], hasil["model"], tok_ket))
        return _render_ringkasan(rentang, hasil_ai=hasil)
    except (ValueError, RuntimeError) as e:
        catat_audit("AI_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="ringkas: " + str(e))
        return _render_ringkasan(rentang, galat_ai=str(e)), 400


def cari_ip(db, teks):
    """-> (ip, pesan galat). ip berisi alamat bila pernah tercatat di log deteksi."""
    ip = ip_valid(teks)
    if ip is None:
        return None, "“%s” is not a valid IP address." % teks[:64]
    if db.execute("SELECT 1 FROM aliran WHERE src_ip = ? LIMIT 1", (ip,)).fetchone() is None:
        return None, ("IP %s has not been recorded by the detection engine yet: it has not opened any connections "
                      "since logging started, or its traffic was not captured." % ip)
    return ip, None


@bp.get("/hampir")
@wajib_login
def hampir():
    db = db_deteksi()
    if db is None:
        return redirect(url_for("deteksi.ringkasan"))
    rentang = request.args.get("rentang") if request.args.get("rentang") in RENTANG else "24j"
    nama_rentang, hari = RENTANG[rentang]
    akhir = akhir_data(db)
    aturan_aktif, _ = _aturan_adaptasi_aktif()
    kasus_selesai = [dict(x) for x in koneksi().execute(
        "SELECT src_ip, mulai_us, akhir_us FROM umpan_balik WHERE status = 'selesai'").fetchall()]
    daftar = hampir_anomali(
        db, akhir - hari * HARI,
        aturan_adaptasi=aturan_aktif,
        kasus_selesai=kasus_selesai,
    )
    tampil = daftar[:30]
    for p in tampil:
        p["port"] = db.execute("SELECT dst_port, COUNT(*) FROM aliran WHERE src_ip = ? AND waktu_selesai_us >= ? "
                               "GROUP BY dst_port ORDER BY 2 DESC LIMIT 3", (p["src_ip"], p["awal"])).fetchall()
        p["isi_mulai"], p["isi_akhir"] = isi_wita(p["awal"] - 60_000_000), isi_wita(p["akhir"] + 60_000_000)
        p["awal_us"], p["akhir_us"] = p["awal"] - 60_000_000, p["akhir"] + 60_000_000
    ok_pesan, galat_pesan = _kilas()
    return render_template("deteksi/hampir.html", daftar=tampil, total=len(daftar), rentang=rentang,
                           nama_rentang=nama_rentang, semua_rentang=RENTANG, akhir=akhir,
                           batas=BATAS_CONTAMINATION, ok_pesan=ok_pesan, galat_pesan=galat_pesan)


@bp.post("/hampir/putuskan")
@wajib_login
def hampir_putuskan():
    cek_csrf()
    wajib_hak("kelola_model", "Only administrators can adapt the model directly from Near-Threshold.")
    if not katalog_siap():
        abort(503, "Model catalog directory is not available on this server (run pasang-deteksi.sh).")
    db, db_pen = db_deteksi(), koneksi()
    if db is None:
        return redirect(url_for("deteksi.ringkasan"))
    f, p = request.form, pengguna_aktif()
    ip = ip_valid(f.get("ip"))
    keputusan = f.get("keputusan", "").strip()
    try:
        mulai, akhir = int(f.get("mulai_us", "0")), int(f.get("akhir_us", "0"))
    except ValueError:
        mulai = akhir = 0
    if ip is None or keputusan not in ("anomali", "normal") or akhir <= mulai:
        session["_kilas_galat"] = "Invalid near-threshold decision parameters."
        return redirect(url_for("deteksi.hampir"))

    jenis_ub = "lolos" if keputusan == "anomali" else "palsu"
    catatan = f.get("catatan", "").strip()[:160] or (
        "near-threshold review: confirmed anomaly" if keputusan == "anomali"
        else "near-threshold review: not an anomaly (normal)")
    cur = db_pen.execute(
        "INSERT INTO umpan_balik (dibuat_utc, pelapor, jenis, src_ip, mulai_us, akhir_us, keterangan, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'baru')", (sekarang(), p["username"], jenis_ub, ip, mulai, akhir, catatan))
    ub_id = cur.lastrowid

    aturan_aktif, info_aktif = _aturan_adaptasi_aktif()
    hasil = periksa_ulang(db, jenis_ub, ip, mulai, akhir, aturan_adaptasi=aturan_aktif)
    simpan_hasil(db_pen, ub_id, hasil)
    try:
        aturan = adaptasi.ekstrak_prototipe(
            db, ip, mulai, akhir, label=keputusan, model_info=info_aktif,
            oleh=p["username"], catatan=catatan, ub_id=ub_id,
        )
        kw_amb = {}
        if keputusan == "anomali" and hasil.get("status") == "terdeteksi_penyesuaian" and hasil.get("usulan"):
            u = hasil["usulan"]
            kw_amb = {"ambang_a": u["ambang_baru"]} if u["model"] == "A" else {"ambang_c": u["ambang_baru"]}
        baru = katalog_model.tambah_adaptasi(
            current_app.config["MODEL_DIR"], aturan,
            nama="",
            alasan="review #%d (%s · %s)" % (ub_id, keputusan, ip),
            oleh=p["username"], **kw_amb,
        )
    except ValueError as e:
        catat_audit("ADAPTASI_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400,
                    ket="#%d %s: %s" % (ub_id, ip, e))
        session["_kilas_galat"] = str(e)
        return redirect(url_for("deteksi.hampir"))

    v_tampil = baru.get("versi_label") or baru["versi"]
    catatan_ok = "adapted (%s) on model %s (%s)" % (keputusan, v_tampil, baru["versi"])
    db_pen.execute("UPDATE umpan_balik SET status = 'selesai', selesai_utc = ?, catatan_selesai = ? WHERE id = ?",
                   (sekarang(), catatan_ok, ub_id))
    db_pen.commit()
    catat_audit("ADAPTASI_TAMBAH", aktor=p["username"], ip=ip_klien(), kode=200,
                ket="#%d %s -> %s (%s / %s, mode=%s)" % (ub_id, ip, keputusan, v_tampil, baru["versi"], aturan["mode_cocok"]))
    session["_kilas_ok"] = (
        "Pattern for %s classified as %s on model %s (%s). Similar traffic will be matched automatically (%s)."
        % (ip, "ANOMALY" if keputusan == "anomali" else "NORMAL (Not an Anomaly)", baru.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_tampil, aturan["mode_cocok"])
    )
    return redirect(url_for("deteksi.hampir", rentang=f.get("rentang") or "24j"))


@bp.get("/anomali")
@wajib_login
def anomali():
    db = db_deteksi()
    if db is None:
        return redirect(url_for("deteksi.ringkasan"))
    pesan = None
    if request.args.get("cari", "").strip():
        ip_cari, pesan = cari_ip(db, request.args["cari"].strip())
        if ip_cari:
            return redirect(url_for("deteksi.rincian_ip", ip=ip_cari))
    try:
        hal = max(1, int(request.args.get("hal", 1)))
    except ValueError:
        hal = 1
    syarat, nilai = [], []
    ip = ip_valid(request.args.get("ip"))
    if ip:
        syarat.append("src_ip = ?"); nilai.append(ip)
    if request.args.get("oleh") in ("A", "C", "A+C"):
        syarat.append("oleh = ?"); nilai.append(request.args["oleh"])
    t = baca_wita((request.args.get("tanggal") or "") + "T00:00")
    if t:
        syarat.append("waktu_selesai_us >= ? AND waktu_selesai_us < ?"); nilai += [t, t + HARI]
    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""
    total = db.execute("SELECT COUNT(*) FROM anomali" + where, nilai).fetchone()[0]
    rows = db.execute("SELECT * FROM anomali" + where + " ORDER BY waktu_selesai_us DESC LIMIT ? OFFSET ?",
                      nilai + [PER_HALAMAN, (hal - 1) * PER_HALAMAN]).fetchall()
    ok_pesan, galat_pesan = _kilas()
    return render_template("deteksi/anomali.html", rows=rows, total=total, hal=hal, per=PER_HALAMAN,
                           pesan=pesan or galat_pesan, ok_pesan=ok_pesan,
                           cari=request.args.get("cari", "") if pesan else "",
                           ip=ip or "", oleh=request.args.get("oleh", ""), tanggal=request.args.get("tanggal", ""))


def _render_ip(ip, hasil_ai=None, galat_ai=None):
    ip = ip_valid(ip)
    db = db_deteksi()
    if ip is None or db is None:
        abort(404)
    r = db.execute("SELECT COUNT(*) AS aliran, SUM(oleh != '') AS ditandai, MIN(waktu_selesai_us) AS awal, "
                   "MAX(waktu_selesai_us) AS akhir, COUNT(DISTINCT dst_port) AS port FROM aliran WHERE src_ip = ?",
                   (ip,)).fetchone()
    if not r["aliran"]:
        abort(404)
    port = db.execute("SELECT dst_port, COUNT(*) AS n, SUM(oleh != '') AS ditandai FROM aliran WHERE src_ip = ? "
                      "GROUP BY dst_port ORDER BY n DESC LIMIT 10", (ip,)).fetchall()
    anom = db.execute("SELECT * FROM anomali WHERE src_ip = ? ORDER BY waktu_selesai_us DESC LIMIT 50", (ip,)).fetchall()
    notif = db.execute("SELECT * FROM notifikasi WHERE src_ip = ? ORDER BY id DESC LIMIT 20", (ip,)).fetchall()
    g_aliran, g_anomali = grafik_jam(db, r["akhir"], src_ip=ip)
    ub = koneksi().execute("SELECT * FROM umpan_balik WHERE src_ip = ? ORDER BY id DESC", (ip,)).fetchall()
    am, skor = ambang_model(db), {}
    for mid, ma, mc in db.execute("SELECT model_id, MAX(skor_a), MAX(skor_c) FROM aliran WHERE src_ip = ? "
                                  "GROUP BY model_id", (ip,)):
        for s in kedekatan(am, mid, ma, mc):
            if s["model"] not in skor or s["persentil"] > skor[s["model"]]["persentil"]:
                skor[s["model"]] = s
    ok_pesan, galat_kilas = _kilas()
    galat_pesan = galat_ai or galat_kilas
    return render_template("deteksi/ip.html", ip=ip, r=r, port=port, anom=anom, notif=notif, g_aliran=g_aliran,
                           g_anomali=g_anomali, ub=ub, skor=[skor[k] for k in ("A", "C") if k in skor],
                           diblokir=blokir_ip(ip), durasi_opsi=DURASI_BLOKIR_EN,
                           ok_pesan=ok_pesan, galat_pesan=galat_pesan,
                           hasil_ai=hasil_ai, ai_list=daftar_ai(),
                           isi_mulai=isi_wita(r["awal"]),
                           isi_akhir=isi_wita(r["akhir"] + 60_000_000))


@bp.get("/ip/<ip>")
@wajib_login
def rincian_ip(ip):
    return _render_ip(ip)


@bp.post("/ip/<ip>/analisis-ai")
@wajib_login
def analisis_ip_ai(ip):
    cek_csrf()
    wajib_hak("pakai_ai", "Only administrators and analysts can use the AI Assistant.")
    db = db_deteksi()
    ip_norm = ip_valid(ip)
    if db is None or ip_norm is None:
        abort(404)
    profil_id = request.form.get("profil_id", "").strip() or None
    model_req = _model_terpilih(request.form)
    paksa = request.form.get("paksa") == "1"
    p = pengguna_aktif()
    try:
        hasil = asisten_ai.analisis_ip(
            current_app.config["AI_CONFIG_PATH"], db, ip_norm, profil_id=profil_id,
            model_override=model_req,
            diblokir=bool(blokir_ip(ip_norm)),
            paksa_baru=paksa, **_ai_transport_kw(),
        )
        catat_penggunaan_ai("analisis_ip", p["username"], hasil)
        u = hasil.get("usage") or {}
        tok_ket = " · cache" if hasil.get("dari_cache") else (" · %d tokens" % int(u.get("total") or 0))
        catat_audit("AI_ANALISIS_IP", aktor=p["username"], ip=ip_klien(), kode=200,
                    ket="%s · %s (%s)%s" % (ip_norm, hasil["profil_nama"], hasil["model"], tok_ket))
        return _render_ip(ip_norm, hasil_ai=hasil)
    except (ValueError, RuntimeError) as e:
        catat_audit("AI_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="ip %s: %s" % (ip_norm, e))
        return _render_ip(ip_norm, galat_ai=str(e)), 400


@bp.route("/model", methods=["GET", "POST"])
@wajib_login
def model():
    db = db_deteksi()
    siap = katalog_siap()
    folder = current_app.config.get("MODEL_DIR")
    if db is None and not siap:
        return redirect(url_for("deteksi.ringkasan"))

    tab = (request.args.get("tab") or request.form.get("tab") or "overview").strip().lower()
    if tab not in MODEL_TABS:
        tab = "overview"

    galat_form = None
    isi_ambang = None
    if request.method == "POST":
        cek_csrf()
        wajib_hak("kelola_model", "Only administrators can update model settings.")
        if not siap:
            abort(503, "Model catalog directory is not available on this server (run pasang-deteksi.sh).")
        f, p = request.form, pengguna_aktif()
        aksi = f.get("aksi", "")
        target_tab = {
            "mode": "overview",
            "aktifkan": "catalog",
            "nama": (tab if tab in ("overview", "catalog") else "catalog"),
            "hapus": "catalog",
            "hapus_adaptasi": "rules", "ambang": "rules",
        }.get(aksi, tab)
        tab = target_tab
        try:
            if aksi == "mode":
                mode = f.get("mode", "")
                katalog_model.atur_mode(folder, mode, oleh=p["username"])
                label = MODE_LABEL_EN.get(mode, mode)
                catat_audit("MODEL_MODE", aktor=p["username"], ip=ip_klien(), kode=200, ket=label)
                session["_kilas_ok"] = "Detection mode changed to %s. The engine reloads automatically within seconds." % label
            elif aksi == "aktifkan":
                versi = f.get("versi", "").strip()
                entri = katalog_model.aktifkan(folder, versi, oleh=p["username"])
                v_lbl = entri.get("versi_label") or entri["versi"]
                catat_audit("MODEL_AKTIFKAN", aktor=p["username"], ip=ip_klien(), kode=200,
                            ket="%s %s (%s)" % (entri.get("nama") or "-", v_lbl, entri["versi"]))
                session["_kilas_ok"] = "Model %s (%s) activated. The engine reloads automatically without restart." % (
                    entri.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl)
            elif aksi == "nama":
                versi = f.get("versi", "").strip()
                nama = f.get("nama", "").strip()
                versi_label = f.get("versi_label", "").strip()
                entri = katalog_model.ubah_nama(folder, versi, nama, versi_label=(versi_label or None), oleh=p["username"])
                v_lbl = entri.get("versi_label") or entri["versi"]
                catat_audit("MODEL_NAMA", aktor=p["username"], ip=ip_klien(), kode=200,
                            ket="%s -> %s (%s)" % (entri["versi"], entri["nama"], v_lbl))
                session["_kilas_ok"] = "Model updated to “%s” (%s)." % (entri["nama"], v_lbl)
            elif aksi == "hapus":
                versi = f.get("versi", "").strip()
                dihapus = katalog_model.hapus(folder, versi, oleh=p["username"])
                if dihapus is None:
                    raise ValueError("Model version not found in catalog.")
                v_lbl = dihapus.get("versi_label") or dihapus["versi"]
                catat_audit("MODEL_HAPUS", aktor=p["username"], ip=ip_klien(), kode=200,
                            ket="%s (%s)" % (v_lbl, dihapus["versi"]))
                session["_kilas_ok"] = "Model %s (%s) deleted from catalog." % (
                    dihapus.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl)
            elif aksi == "hapus_adaptasi":
                id_at = f.get("id_aturan", "").strip()
                baru = katalog_model.hapus_adaptasi(folder, id_at, oleh=p["username"])
                if baru is None:
                    raise ValueError("Adaptation rule not found on active model.")
                v_lbl = baru.get("versi_label") or baru["versi"]
                catat_audit("ADAPTASI_HAPUS", aktor=p["username"], ip=ip_klien(), kode=200,
                            ket="%s (model %s / %s)" % (id_at, v_lbl, baru["versi"]))
                session["_kilas_ok"] = "Adaptation rule %s removed; active model updated to %s." % (id_at, v_lbl)
            elif aksi == "ambang":
                isi_ambang = {"cont_a": f.get("cont_a", "").strip(), "cont_c": f.get("cont_c", "").strip(),
                              "nama": f.get("nama", "").strip()[:80], "alasan": f.get("alasan", "").strip()[:200]}
                ca = _parse_persen(isi_ambang["cont_a"], "IF-Flow")
                cc = _parse_persen(isi_ambang["cont_c"], "IF-Agg")
                baru = katalog_model.buat_turunan_ambang(
                    folder, versi_sumber=f.get("versi_sumber") or None,
                    contamination_a=ca, contamination_c=cc,
                    nama=isi_ambang["nama"], alasan=isi_ambang["alasan"],
                    oleh=p["username"], aktifkan_langsung=True,
                )
                v_lbl = baru.get("versi_label") or baru["versi"]
                catat_audit("MODEL_AMBANG", aktor=p["username"], ip=ip_klien(), kode=200,
                            ket="%s (%s) (A=%s, C=%s)" % (
                                v_lbl, baru["versi"],
                                baru["A"].get("contamination"), baru["C"].get("contamination")))
                session["_kilas_ok"] = "Active model %s upgraded to %s. Engine reloads automatically without restart." % (
                    baru.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl)
            else:
                raise ValueError("Unknown model action.")
        except ValueError as e:
            catat_audit("MODEL_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="%s: %s" % (aksi, e))
            galat_form = str(e)
        else:
            return redirect(url_for("deteksi.model", tab=target_tab))

    riwayat = []
    live_versi = live_mode = None
    if db is not None:
        for r in db.execute("SELECT * FROM model ORDER BY id DESC").fetchall():
            info_r = json.loads(r["info_json"])
            n = db.execute("SELECT COUNT(*), SUM(oleh != '') FROM aliran WHERE model_id = ?", (r["id"],)).fetchone()
            riwayat.append({"id": r["id"], "versi": r["versi"], "aktif_sejak_us": r["aktif_sejak_us"], "info": info_r,
                            "aliran": n[0], "ditandai": n[1] or 0})
        st = status_modul(db)
        live_versi = st.get("model_versi") or (riwayat[0]["versi"] if riwayat else None)
        live_mode = st.get("model_mode") or (riwayat[0]["info"].get("mode") if riwayat else "A+C")

    katalog = baca_katalog() if siap else {"aktif": None, "mode": live_mode or "A+C", "revisi": 0, "model": []}
    aktif_katalog = katalog_model.cari(katalog, katalog.get("aktif")) if katalog["model"] else None
    info = aktif_katalog or (dict(riwayat[0]["info"]) if riwayat else None)
    if info:
        info = dict(info)
        info["nama"] = katalog_model._nama_bersih(info.get("nama"), info.get("versi", ""))
        info["versi_label"] = info.get("versi_label") or "v1.0"
    mode_aktif = katalog.get("mode") if katalog["model"] else (info.get("mode", "A+C") if info else "A+C")
    sinkron = (not aktif_katalog or live_versi is None
               or (live_versi == aktif_katalog["versi"] and (live_mode or "A+C") == mode_aktif))

    if isi_ambang is None:
        ca_def = info["A"].get("contamination") if (info and isinstance(info.get("A"), dict)) else None
        cc_def = info["C"].get("contamination") if (info and isinstance(info.get("C"), dict)) else None
        isi_ambang = {
            "cont_a": ("%.2f" % (ca_def * 100)) if ca_def is not None else "",
            "cont_c": ("%.2f" % (cc_def * 100)) if cc_def is not None else "",
            "nama": "",
            "alasan": "",
        }

    ok_pesan, galat_kilas = _kilas()
    galat_pesan = galat_form or galat_kilas
    status_impor = katalog_model.baca_status_impor(folder) if siap else None

    # Gabungkan katalog & riwayat log menjadi satu daftar terpadu (tanpa tabel duplikat)
    stat_versi = {}
    for r in riwayat:
        v = r["versi"]
        if v not in stat_versi:
            stat_versi[v] = {"aliran": 0, "ditandai": 0, "aktif_sejak_us": r["aktif_sejak_us"]}
        stat_versi[v]["aliran"] += r["aliran"]
        stat_versi[v]["ditandai"] += r["ditandai"]

    daftar_model = []
    if siap and katalog["model"]:
        v_to_lbl = {m["versi"]: (m.get("versi_label") or "v1.0") for m in katalog["model"]}
        for m in katalog["model"]:
            id_terkait = [m["versi"]] + [x for x in (m.get("versi_tergabung") or []) if x != m["versi"]]
            aliran_tot = sum((stat_versi.get(vid) or {}).get("aliran", 0) for vid in id_terkait)
            ditandai_tot = sum((stat_versi.get(vid) or {}).get("ditandai", 0) for vid in id_terkait)
            st_v = stat_versi.get(m["versi"]) or {}
            ind = m.get("induk")
            daftar_model.append({
                "versi": m["versi"],
                "versi_label": m.get("versi_label") or "v1.0",
                "nama": katalog_model._nama_bersih(m.get("nama"), m["versi"]),
                "induk": ind,
                "induk_label": v_to_lbl.get(ind, ind) if ind else None,
                "alasan": m.get("alasan") or "initial training",
                "oleh": m.get("oleh") or "",
                "aktif": (m["versi"] == katalog.get("aktif")),
                "dalam_katalog": True,
                "jumlah_adaptasi": len(m.get("adaptasi") or []),
                "jumlah_aliran_latih": m.get("jumlah_aliran_latih"),
                "periode_latih": m.get("periode_latih"),
                "aktif_sejak_us": st_v.get("aktif_sejak_us"),
                "aliran": aliran_tot,
                "ditandai": ditandai_tot,
                "A": m.get("A") or {},
                "C": m.get("C") or {},
            })
    else:
        total_r = len(riwayat)
        for i, r in enumerate(riwayat):
            inf = r["info"]
            v_lbl = inf.get("versi_label") or ("v1.%d" % max(0, total_r - 1 - i))
            daftar_model.append({
                "versi": r["versi"],
                "versi_label": v_lbl,
                "nama": katalog_model._nama_bersih(inf.get("nama"), r["versi"]),
                "induk": inf.get("induk"),
                "induk_label": inf.get("induk"),
                "alasan": inf.get("alasan") or ("retraining" if inf.get("evaluasi_umpan_balik") else "initial training"),
                "oleh": inf.get("oleh") or "",
                "aktif": (i == 0),
                "dalam_katalog": False,
                "jumlah_adaptasi": len(inf.get("adaptasi") or []),
                "jumlah_aliran_latih": inf.get("jumlah_aliran_latih"),
                "periode_latih": inf.get("periode_latih"),
                "aktif_sejak_us": r["aktif_sejak_us"],
                "aliran": r["aliran"],
                "ditandai": r["ditandai"],
                "A": inf.get("A") or {},
                "C": inf.get("C") or {},
            })

    return render_template(
        "deteksi/model.html",
        tab=tab,
        riwayat=riwayat, daftar_model=daftar_model, info=info, katalog=katalog, siap=siap,
        aturan_aktif=(info.get("adaptasi") or []) if info else [],
        evolusi_aktif=(info.get("riwayat_evolusi") or []) if info else [],
        mode_aktif=mode_aktif, mode_opsi=MODE_OPSI_EN, mode_label=MODE_LABEL_EN,
        batas_min=katalog_model.BATAS_CONTAMINATION_MIN, batas_maks=katalog_model.BATAS_CONTAMINATION_MAKS,
        isi_ambang=isi_ambang, sinkron=sinkron, live_versi=live_versi,
        status_impor=status_impor, maks_mb=katalog_model.MAKS_UKURAN_MODEL // (1024 * 1024),
        ok_pesan=ok_pesan, galat_pesan=galat_pesan,
    ), (400 if galat_form else 200)


@bp.post("/model/unggah")
@wajib_login
def unggah_model():
    cek_csrf()
    wajib_hak("kelola_model", "Only administrators can upload model files.")
    if not katalog_siap():
        abort(503, "Model catalog directory is not available on this server (run pasang-deteksi.sh).")
    folder = current_app.config["MODEL_DIR"]
    berkas = request.files.get("berkas")
    nama = request.form.get("nama", "").strip()[:80]
    versi_label = request.form.get("versi_label", "").strip()[:24]
    alasan = request.form.get("alasan", "").strip()[:200]
    sha_harap = request.form.get("sha256", "").strip()
    aktifkan = request.form.get("aktifkan") == "1"

    if berkas is None or not (berkas.filename or "").strip():
        session["_kilas_galat"] = "Select a .joblib model file first."
        return redirect(url_for("deteksi.model", tab="catalog"))
    if not berkas.filename.lower().endswith(".joblib"):
        session["_kilas_galat"] = "Model file must have a .joblib extension."
        return redirect(url_for("deteksi.model", tab="catalog"))

    masuk_dir = katalog_model.dir_masuk(folder)
    os.makedirs(masuk_dir, exist_ok=True)
    nama_sementara = "unggah_%s.joblib" % uuid.uuid4().hex[:12]
    tujuan = os.path.join(masuk_dir, nama_sementara)
    h = hashlib.sha256()
    total = 0
    try:
        with open(tujuan, "wb") as out:
            while True:
                pot = berkas.stream.read(1 << 16)
                if not pot:
                    break
                total += len(pot)
                if total > katalog_model.MAKS_UKURAN_MODEL:
                    raise ValueError("File size exceeds the %d MB limit." % (katalog_model.MAKS_UKURAN_MODEL // (1024 * 1024)))
                h.update(pot)
                out.write(pot)
        if total == 0:
            raise ValueError("Uploaded .joblib file is empty.")
        try:
            os.chmod(tujuan, 0o660)
        except OSError:
            pass
        sha = h.hexdigest()
        p = pengguna_aktif()
        katalog_model.antre_impor(
            folder, nama_sementara, sha, nama=nama, alasan=alasan, oleh=p["username"],
            sha_diharapkan=sha_harap, aktifkan=aktifkan, versi_label=versi_label,
        )
        catat_audit("MODEL_UNGGAH", aktor=p["username"], ip=ip_klien(), sha=sha, ukuran=total, kode=200,
                    ket="%s (%s)" % (nama or berkas.filename[:60], "activate immediately" if aktifkan else "stored"))
        session["_kilas_ok"] = "Model file accepted (SHA-256 %s…). Validation by nids-model is underway; refresh in a few seconds." % sha[:12]
    except ValueError as e:
        if os.path.exists(tujuan):
            try:
                os.unlink(tujuan)
            except OSError:
                pass
        session["_kilas_galat"] = str(e)
    return redirect(url_for("deteksi.model", tab="catalog"))


# ------------------------------------------------------------------ Asisten Multi-AI Dinamis & Chat
def _riwayat_chat_user(db_pen, username):
    return [dict(r) for r in db_pen.execute(
        "SELECT id, waktu_utc, role, koneksi_nama, model, konten, "
        "token_masuk, token_keluar, token_total, token_perkiraan FROM ai_chat "
        "WHERE username = ? ORDER BY id DESC LIMIT 20", (username,)).fetchall()][::-1]


def _ringkas_rekaman_untuk_ai(db_pen, p_aktif):
    """Ringkasan agregat Traffic Logs (tanpa payload paket) untuk konteks AI Chat."""
    lingk = None if p_aktif["peran"] == "admin" else p_aktif["instalasi_id"]
    rows = harian.baris(db_pen, lingk)
    hari = harian.per_hari(rows)
    tot = harian.total(hari)
    return {
        "hari_terekam": tot["hari"],
        "total_berkas": tot["berkas"],
        "total_paket": tot["paket"],
        "percobaan_koneksi_masuk": tot["syn_masuk"],
        "koneksi_ke_ssh": tot["syn_ssh"],
        "ukuran_total_bytes": tot["ukuran"],
        "7_hari_terakhir": [{
            "tanggal": h["tanggal"].isoformat(),
            "instalasi": h["instalasi"],
            "jam_terekam": h["berkas"],
            "paket": h["paket"],
            "syn_masuk": h["syn_masuk"],
            "syn_ssh": h["syn_ssh"],
            "ip_luar": h["ip_luar"],
        } for h in hari[:7]],
    }


@bp.route("/ai", methods=["GET", "POST"])
@wajib_login
def ai_halaman():
    wajib_hak("pakai_ai", "Only administrators and analysts can access the AI Assistant.")
    path = current_app.config.get("AI_CONFIG_PATH")
    siap = ai_siap()
    db_pen = koneksi()
    p_aktif = pengguna_aktif()
    pesan = ok = None
    hasil_tanya = None
    tab = (request.args.get("tab") or request.form.get("tab") or "chat").strip().lower()
    if tab not in AI_TABS:
        tab = "chat"
    if request.method == "GET" and tab == "connections" and not boleh("kelola_ai"):
        return redirect(url_for("deteksi.ai_halaman", tab="chat"))
    konteks_sesi = [c for c in (session.get("_ai_konteks") or list(asisten_ai.CAKUPAN_BAWAAN))
                    if c in asisten_ai.CAKUPAN_SEMUA]
    konteks_aktif = konteks_sesi or list(asisten_ai.CAKUPAN_BAWAAN)
    isi = {"nama": "", "provider": "openai", "model": "", "base_url": "", "tanya": "",
           "profil_id": "", "model_pilih": ""}

    if request.method == "POST":
        cek_csrf()
        f, p = request.form, p_aktif
        aksi = f.get("aksi", "")
        if aksi in ("chat_baru", "tanya"):
            tab = "chat"
        elif aksi in ("tambah", "segarkan", "aktifkan", "ubah_model", "hapus", "uji"):
            tab = "connections"
        try:
            if aksi == "chat_baru":
                wajib_hak("pakai_ai", "Only administrators and analysts can manage AI chat history.")
                db_pen.execute("DELETE FROM ai_chat WHERE username = ?", (p["username"],))
                db_pen.commit()
                catat_audit("AI_CHAT_RESET", aktor=p["username"], ip=ip_klien(), kode=200, ket="new conversation")
                session["_kilas_ok"] = "Started a new AI chat session."
                return redirect(url_for("deteksi.ai_halaman", tab="chat"))
            if aksi == "tanya":
                wajib_hak("pakai_ai", "Only administrators and analysts can use the AI Assistant.")
                db = db_deteksi()
                isi["tanya"] = f.get("pertanyaan", "").strip()[:1000]
                isi["profil_id"] = f.get("profil_id", "").strip()
                model_req = _model_terpilih(f)
                isi["model_pilih"] = model_req or ""
                if f.get("konteks_dikirim") == "1":
                    dipilih = [c for c in f.getlist("konteks") if c in asisten_ai.CAKUPAN_SEMUA]
                    konteks_aktif = dipilih or ["anomali"]
                    session["_ai_konteks"] = konteks_aktif
                hist_db = _riwayat_chat_user(db_pen, p["username"])
                riwayat_kirim = [{"role": m["role"], "content": m["konten"]} for m in hist_db[-10:]]
                aturan_ad = kasus_sel = ring_rekam = st_rekam = srv_info = jml_rev = None
                if "hampir" in konteks_aktif:
                    aturan_ad, _ = _aturan_adaptasi_aktif()
                    kasus_sel = [dict(x) for x in db_pen.execute(
                        "SELECT src_ip, mulai_us, akhir_us FROM umpan_balik WHERE status = 'selesai'").fetchall()]
                if "rekaman" in konteks_aktif:
                    ring_rekam = _ringkas_rekaman_untuk_ai(db_pen, p)
                    r_st_path = current_app.config.get("REKAM_STATUS_PATH")
                    st_rekam = rekam_kendali.baca_status(r_st_path) if r_st_path else None
                if "server" in konteks_aktif:
                    srv_info = sistem.kondisi()
                    jml_rev = db_pen.execute("SELECT COUNT(*) FROM umpan_balik WHERE status != 'selesai'").fetchone()[0]
                hasil_tanya = asisten_ai.chat_keamanan(
                    path, db, isi["tanya"], riwayat_chat=riwayat_kirim,
                    profil_id=(isi["profil_id"] or None), model_override=model_req,
                    cakupan=konteks_aktif,
                    path_blokir=current_app.config.get("BLOKIR_PATH"),
                    path_blokir_status=current_app.config.get("BLOKIR_STATUS_PATH"),
                    model_dir=current_app.config.get("MODEL_DIR"),
                    aturan_adaptasi=aturan_ad, kasus_selesai=kasus_sel,
                    ringkasan_rekaman=ring_rekam, status_rekam=st_rekam,
                    info_server=srv_info, jumlah_review_terbuka=jml_rev,
                    **_ai_transport_kw(),
                )
                wkt = sekarang()
                u = hasil_tanya.get("usage") or {}
                t_in = int(u.get("masuk") or 0)
                t_out = int(u.get("keluar") or 0)
                t_tot = int(u.get("total") or (t_in + t_out))
                t_est = 1 if u.get("perkiraan") else 0
                db_pen.execute(
                    "INSERT INTO ai_chat (username, waktu_utc, role, koneksi_nama, model, konten) VALUES (?,?,?,?,?,?)",
                    (p["username"], wkt, "user", hasil_tanya["profil_nama"], hasil_tanya["model"], isi["tanya"]))
                db_pen.execute(
                    "INSERT INTO ai_chat (username, waktu_utc, role, koneksi_nama, model, konten, "
                    "token_masuk, token_keluar, token_total, token_perkiraan) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (p["username"], hasil_tanya["waktu_utc"], "assistant",
                     hasil_tanya["profil_nama"], hasil_tanya["model"], hasil_tanya["teks"],
                     t_in, t_out, t_tot, t_est))
                db_pen.commit()
                catat_penggunaan_ai("chat", p["username"], hasil_tanya, db=db_pen)
                isi["tanya"] = ""
                catat_audit("AI_TANYA", aktor=p["username"], ip=ip_klien(), kode=200,
                            ket="%s (%s · %d tokens): %s" % (hasil_tanya["profil_nama"], hasil_tanya["model"],
                                                             t_tot, f.get("pertanyaan", "").strip()[:70]))
            else:
                wajib_hak("kelola_ai", "Only administrators can manage AI API connections.")
                if not siap:
                    abort(503, "Shared configuration directory is not available on this server (run pasang-deteksi.sh).")
                if aksi == "tambah":
                    isi.update({
                        "nama": f.get("nama", "").strip()[:60],
                        "provider": f.get("provider", "openai").strip(),
                        "model": f.get("model", "").strip()[:120],
                        "base_url": f.get("base_url", "").strip()[:240],
                    })
                    baru = asisten_ai.tambah_profil(
                        path, nama=isi["nama"], provider=isi["provider"], model=isi["model"],
                        api_key=f.get("api_key", ""), base_url=isi["base_url"],
                        oleh=p["username"], jadikan_aktif=(f.get("aktifkan") == "1"),
                        **_ai_transport_kw(),
                    )
                    catat_audit("AI_TAMBAH", aktor=p["username"], ip=ip_klien(), kode=200,
                                ket="%s (%s · %d models)" % (baru["nama"], baru["provider"], len(baru.get("models") or [])))
                    session["_kilas_ok"] = "AI connection “%s” saved (%d models available; default: %s)." % (
                        baru["nama"], len(baru.get("models") or []), baru["model"])
                    return redirect(url_for("deteksi.ai_halaman", tab="connections"))
                elif aksi == "segarkan":
                    seg = asisten_ai.segarkan_model(path, f.get("id", ""), **_ai_transport_kw())
                    catat_audit("AI_SYNC_MODEL", aktor=p["username"], ip=ip_klien(), kode=200,
                                ket="%s -> %d models" % (seg["nama"], len(seg.get("models") or [])))
                    session["_kilas_ok"] = "Model list for “%s” refreshed (%d models found)." % (
                        seg["nama"], len(seg.get("models") or []))
                    return redirect(url_for("deteksi.ai_halaman", tab="connections"))
                elif aksi == "aktifkan":
                    dipilih = asisten_ai.aktifkan_profil(path, f.get("id", ""))
                    catat_audit("AI_AKTIFKAN", aktor=p["username"], ip=ip_klien(), kode=200, ket=dipilih["nama"])
                    session["_kilas_ok"] = "Default AI connection switched to “%s”." % dipilih["nama"]
                    return redirect(url_for("deteksi.ai_halaman", tab="connections"))
                elif aksi == "ubah_model":
                    dipilih = asisten_ai.ubah_model_profil(path, f.get("id", ""), f.get("model", ""))
                    catat_audit("AI_MODEL", aktor=p["username"], ip=ip_klien(), kode=200,
                                ket="%s -> %s" % (dipilih["nama"], dipilih["model"]))
                    session["_kilas_ok"] = "Default model for “%s” changed to %s." % (dipilih["nama"], dipilih["model"])
                    return redirect(url_for("deteksi.ai_halaman", tab="connections"))
                elif aksi == "hapus":
                    dihapus = asisten_ai.hapus_profil(path, f.get("id", ""))
                    if not dihapus:
                        raise ValueError("AI connection not found.")
                    catat_audit("AI_HAPUS", aktor=p["username"], ip=ip_klien(), kode=200, ket=dihapus["nama"])
                    session["_kilas_ok"] = "AI connection “%s” deleted." % dihapus["nama"]
                    return redirect(url_for("deteksi.ai_halaman", tab="connections"))
                elif aksi == "uji":
                    res = asisten_ai.uji_profil(path, f.get("id", ""), **_ai_transport_kw())
                    catat_penggunaan_ai("uji", p["username"], res, db=db_pen)
                    u_uji = res.get("usage") or {}
                    catat_audit("AI_UJI", aktor=p["username"], ip=ip_klien(), kode=200,
                                ket="%s (%s · %.2fs · %d tokens)" % (res["profil"], res["model"], res["latensi_detik"],
                                                                      int(u_uji.get("total") or 0)))
                    session["_kilas_ok"] = "Connection to “%s” (%s) succeeded in %.2fs (%d tokens): %s" % (
                        res["profil"], res["model"], res["latensi_detik"], int(u_uji.get("total") or 0), res["balasan"])
                    return redirect(url_for("deteksi.ai_halaman", tab="connections"))
                else:
                    raise ValueError("Unknown AI configuration action.")
        except (ValueError, RuntimeError) as e:
            catat_audit("AI_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="%s: %s" % (aksi or "-", e))
            pesan = str(e)

    ok_kilas, galat_kilas = _kilas()
    ai_list = daftar_ai()
    tarik_penggunaan_ai_eksternal(current_app.config.get("AI_USAGE_EKSTERNAL_PATH"), db=db_pen)
    riwayat_chat = _riwayat_chat_user(db_pen, p_aktif["username"])
    sesi_token_masuk = sum(int(m.get("token_masuk") or 0) for m in riwayat_chat if m.get("role") == "assistant")
    sesi_token_keluar = sum(int(m.get("token_keluar") or 0) for m in riwayat_chat if m.get("role") == "assistant")
    sesi_token_total = sum(int(m.get("token_total") or 0) for m in riwayat_chat if m.get("role") == "assistant")
    usage_ringkas = ringkas_penggunaan_ai(db=db_pen, offset_jam=pengaturan_aktif()["zona_offset"])
    return render_template(
        "deteksi/ai.html",
        tab=tab,
        ai_list=ai_list, siap=siap, provider_opsi=asisten_ai.PROVIDER_OPSI,
        isi=isi, hasil_tanya=hasil_tanya, riwayat_chat=riwayat_chat,
        sesi_token_masuk=sesi_token_masuk, sesi_token_keluar=sesi_token_keluar, sesi_token_total=sesi_token_total,
        usage_ringkas=usage_ringkas,
        konteks_opsi=AI_KONTEKS_OPSI, konteks_aktif=konteks_aktif,
        ok_pesan=ok or ok_kilas, galat_pesan=pesan or galat_kilas,
    ), (400 if pesan else 200)


# ------------------------------------------------------------------ umpan balik
def simpan_hasil(db_pen, ub_id, hasil):
    db_pen.execute("UPDATE umpan_balik SET status = ?, hasil_json = ?, diperiksa_utc = ? WHERE id = ?",
                   (hasil["status"], json.dumps(hasil), sekarang(), ub_id))
    db_pen.commit()


@bp.route("/umpan-balik", methods=["GET", "POST"])
@wajib_login
def umpan_balik():
    db_pen = koneksi()
    pesan = None
    isi = {"jenis": request.args.get("jenis", "lolos"), "ip": request.args.get("ip", ""),
           "mulai": request.args.get("mulai", ""), "akhir": request.args.get("akhir", ""), "ket": ""}
    if request.method == "POST":
        cek_csrf()
        wajib_lapor()
        f = request.form
        isi = {"jenis": f.get("jenis"), "ip": f.get("ip", "")[:64], "mulai": f.get("mulai", ""),
               "akhir": f.get("akhir", ""), "ket": f.get("ket", "")[:500]}
        ip, mulai, akhir = ip_valid(isi["ip"]), baca_wita(isi["mulai"]), baca_wita(isi["akhir"])
        db = db_deteksi()
        if isi["jenis"] not in ("lolos", "palsu"):
            pesan = "Select a report type."
        elif ip is None:
            pesan = "Invalid source IP address."
        elif mulai is None or akhir is None or akhir <= mulai:
            pesan = "Invalid time window (end time must be after start time)."
        elif akhir - mulai > MAKS_RENTANG_HARI * HARI:
            pesan = "Maximum time window is %d days." % MAKS_RENTANG_HARI
        elif db is None:
            pesan = "Detection database is not available yet."
        else:
            p = pengguna_aktif()
            cur = db_pen.execute(
                "INSERT INTO umpan_balik (dibuat_utc, pelapor, jenis, src_ip, mulai_us, akhir_us, keterangan, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'baru')", (sekarang(), p["username"], isi["jenis"], ip, mulai, akhir,
                                                        isi["ket"].strip() or None))
            ub_id = cur.lastrowid
            aturan_aktif, _ = _aturan_adaptasi_aktif()
            hasil = periksa_ulang(db, isi["jenis"], ip, mulai, akhir, aturan_adaptasi=aturan_aktif)
            simpan_hasil(db_pen, ub_id, hasil)
            catat_audit("UMPAN_BALIK", aktor=p["username"], ip=ip_klien(), kode=200,
                        ket="#%d %s %s -> %s" % (ub_id, isi["jenis"], ip, hasil["status"]))
            return redirect(url_for("deteksi.rincian_umpan_balik", ub_id=ub_id))
    rows = db_pen.execute("SELECT * FROM umpan_balik ORDER BY id DESC LIMIT 200").fetchall()
    antre = sum(1 for r in rows if r["status"] == "pelatihan_ulang")
    return render_template("deteksi/umpan_balik.html", rows=rows, isi=isi, pesan=pesan, antre=antre,
                           batas=BATAS_CONTAMINATION), (400 if pesan else 200)


@bp.get("/umpan-balik/<int:ub_id>")
@wajib_login
def rincian_umpan_balik(ub_id):
    r = koneksi().execute("SELECT * FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone()
    if r is None:
        abort(404)
    hasil = json.loads(r["hasil_json"]) if r["hasil_json"] else None
    ok_pesan, galat_pesan = _kilas()
    model_diterapkan = None
    kat_mode = "A+C"
    kat_aktif = None
    if katalog_siap():
        kat = baca_katalog()
        kat_mode = kat.get("mode", "A+C")
        kat_aktif = kat.get("aktif")
        tanda_id = ("umpan balik #%d" % ub_id, "review #%d" % ub_id)
        cat = r["catatan_selesai"] or ""
        for m in kat.get("model", []):
            al_low = (m.get("alasan") or "").lower()
            ev_cocok = any(
                e.get("ub_id") == ub_id or any(td in (e.get("ringkas") or "").lower() for td in tanda_id)
                for e in (m.get("riwayat_evolusi") or [])
            )
            ad_cocok = any(a.get("ub_id") == ub_id for a in (m.get("adaptasi") or []))
            if ev_cocok or ad_cocok or any(td in al_low for td in tanda_id) or (m.get("versi") and m["versi"] in cat):
                model_diterapkan = m
                break
    return render_template("deteksi/umpan_balik_rincian.html", r=r, h=hasil,
                           model_diterapkan=model_diterapkan,
                           model_aktif_katalog=(model_diterapkan is not None and model_diterapkan.get("versi") == kat_aktif),
                           mode_label=MODE_LABEL_EN.get(kat_mode, kat_mode),
                           ok_pesan=ok_pesan, galat_pesan=galat_pesan)


@bp.post("/umpan-balik/<int:ub_id>/terapkan")
@wajib_login
def terapkan_umpan_balik(ub_id):
    cek_csrf()
    wajib_hak("kelola_model", "Only administrators can apply model adaptations or thresholds.")
    if not katalog_siap():
        abort(503, "Model catalog directory is not available on this server (run pasang-deteksi.sh).")
    db_pen, db = koneksi(), db_deteksi()
    r = db_pen.execute("SELECT * FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone()
    if r is None:
        abort(404)
    hasil = json.loads(r["hasil_json"]) if r["hasil_json"] else None
    mode_t = request.form.get("mode_terapkan", "").strip()
    p = pengguna_aktif()

    # Tentukan label adaptasi ('anomali' atau 'normal') & opsional penyesuaian ambang global
    label_ad = None
    kw_amb = {}
    if mode_t in ("anomali", "normal"):
        label_ad = mode_t
    elif hasil and hasil.get("status") == "terdeteksi_penyesuaian" and hasil.get("usulan"):
        label_ad = "anomali"
        u = hasil["usulan"]
        kw_amb = {"ambang_a": u["ambang_baru"]} if u["model"] == "A" else {"ambang_c": u["ambang_baru"]}
    elif hasil and hasil.get("status") in ("dapat_diadaptasi_normal", "pelatihan_ulang") and r["jenis"] == "palsu":
        label_ad = "normal"
    elif hasil and hasil.get("status") in ("pelatihan_ulang", "sudah_terdeteksi") and r["jenis"] == "lolos":
        label_ad = "anomali"

    if label_ad is None:
        session["_kilas_galat"] = "This report cannot be applied automatically to the model."
        return redirect(url_for("deteksi.rincian_umpan_balik", ub_id=ub_id))

    if mode_t == "anomali" and hasil and hasil.get("status") == "terdeteksi_penyesuaian" and hasil.get("usulan"):
        u = hasil["usulan"]
        kw_amb = {"ambang_a": u["ambang_baru"]} if u["model"] == "A" else {"ambang_c": u["ambang_baru"]}

    _, info_aktif = _aturan_adaptasi_aktif()
    try:
        if db is not None:
            aturan = adaptasi.ekstrak_prototipe(
                db, r["src_ip"], r["mulai_us"], r["akhir_us"], label=label_ad,
                model_info=info_aktif, oleh=p["username"],
                catatan=r["keterangan"] or ("review #%d" % ub_id), ub_id=ub_id,
            )
            baru = katalog_model.tambah_adaptasi(
                current_app.config["MODEL_DIR"], aturan,
                nama="",
                alasan="review #%d (%s · %s)" % (ub_id, label_ad, r["src_ip"]),
                oleh=p["username"], **kw_amb,
            )
            v_lbl = baru.get("versi_label") or baru["versi"]
            audit_jenis = "ADAPTASI_TAMBAH"
            audit_ket = "#%d %s -> %s (model %s / %s, mode=%s)" % (ub_id, r["src_ip"], label_ad, v_lbl, baru["versi"], aturan["mode_cocok"])
        else:
            if not kw_amb:
                raise ValueError("Detection log is unavailable for adaptation feature extraction.")
            baru = katalog_model.buat_turunan_ambang(
                current_app.config["MODEL_DIR"],
                nama="",
                alasan="review #%d (%s)" % (ub_id, r["src_ip"]),
                oleh=p["username"], aktifkan_langsung=True, **kw_amb,
            )
            v_lbl = baru.get("versi_label") or baru["versi"]
            audit_jenis = "MODEL_AMBANG"
            audit_ket = "review #%d -> %s (%s)" % (ub_id, v_lbl, baru["versi"])
    except ValueError as e:
        catat_audit("ADAPTASI_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="#%d: %s" % (ub_id, e))
        session["_kilas_galat"] = str(e)
        return redirect(url_for("deteksi.rincian_umpan_balik", ub_id=ub_id))

    catatan = "automatically applied on model %s (%s)" % (v_lbl, label_ad)
    db_pen.execute("UPDATE umpan_balik SET status = 'selesai', selesai_utc = ?, catatan_selesai = ? WHERE id = ?",
                   (sekarang(), catatan, ub_id))
    db_pen.commit()
    catat_audit(audit_jenis, aktor=p["username"], ip=ip_klien(), kode=200, ket=audit_ket)
    session["_kilas_ok"] = (
        "Adaptation (%s) and update applied as model %s (%s). Similar traffic will be matched automatically."
        % ("ANOMALY" if label_ad == "anomali" else "NORMAL", baru.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl)
    )
    return redirect(url_for("deteksi.rincian_umpan_balik", ub_id=ub_id))


@bp.post("/umpan-balik/<int:ub_id>/periksa")
@wajib_login
def periksa_lagi(ub_id):
    cek_csrf()
    wajib_lapor()
    db_pen, db = koneksi(), db_deteksi()
    r = db_pen.execute("SELECT * FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone()
    if r is None or db is None:
        abort(404)
    aturan_aktif, _ = _aturan_adaptasi_aktif()
    hasil = periksa_ulang(db, r["jenis"], r["src_ip"], r["mulai_us"], r["akhir_us"], aturan_adaptasi=aturan_aktif)
    simpan_hasil(db_pen, ub_id, hasil)
    catat_audit("UMPAN_BALIK", aktor=pengguna_aktif()["username"], ip=ip_klien(), kode=200,
                ket="#%d diperiksa ulang -> %s" % (ub_id, hasil["status"]))
    return redirect(url_for("deteksi.rincian_umpan_balik", ub_id=ub_id))


@bp.post("/umpan-balik/<int:ub_id>/selesai")
@wajib_login
def tandai_selesai(ub_id):
    cek_csrf()
    wajib_putuskan()
    db_pen = koneksi()
    if db_pen.execute("SELECT 1 FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone() is None:
        abort(404)
    catatan = request.form.get("catatan", "")[:300].strip() or None
    db_pen.execute("UPDATE umpan_balik SET status = 'selesai', selesai_utc = ?, catatan_selesai = ? WHERE id = ?",
                   (sekarang(), catatan, ub_id))
    db_pen.commit()
    catat_audit("UMPAN_BALIK", aktor=pengguna_aktif()["username"], ip=ip_klien(), kode=200,
                ket="#%d selesai: %s" % (ub_id, catatan or "-"))
    return redirect(url_for("deteksi.rincian_umpan_balik", ub_id=ub_id))


@bp.get("/umpan-balik/kasus.json")
@wajib_login
def ekspor_kasus():
    """Kasus antrean pelatihan ulang -> masukan `latih_model.py --umpan-balik` di laptop peneliti."""
    wajib_putuskan()
    rows = koneksi().execute("SELECT * FROM umpan_balik WHERE status = 'pelatihan_ulang' ORDER BY id").fetchall()
    data = {"diekspor_utc": sekarang(), "kasus": [
        {"id": r["id"], "jenis": r["jenis"], "src_ip": r["src_ip"], "mulai_us": r["mulai_us"],
         "akhir_us": r["akhir_us"], "keterangan": r["keterangan"]} for r in rows]}
    catat_audit("UNDUH_KASUS", aktor=pengguna_aktif()["username"], ip=ip_klien(), kode=200,
                ket="%d kasus pelatihan ulang" % len(rows))
    return Response(json.dumps(data, indent=2, ensure_ascii=False), mimetype="application/json",
                    headers={"Content-Disposition": 'attachment; filename="kasus_pelatihan_ulang.json"'})


# ------------------------------------------------------------------ IP diblokir (firewall manual)
def _tujuan_aman(lanjut):
    if not lanjut or not lanjut.startswith("/deteksi") or lanjut.startswith("//"):
        return None
    u = urlsplit(lanjut)
    return lanjut if not u.scheme and not u.netloc else None


@bp.route("/blokir", methods=["GET", "POST"])
@wajib_login
def blokir():
    path = current_app.config.get("BLOKIR_PATH")
    siap = blokir_siap()
    pesan = ok = None
    isi = {"ip": request.args.get("ip", ""), "durasi": request.args.get("durasi", "1j"), "ket": ""}
    if request.method == "POST":
        cek_csrf()
        wajib_hak("kelola_blokir", "Only administrators can block or unblock IPs.")
        if not siap:
            abort(503, "Shared detection directory does not exist (run pasang-deteksi.sh).")
        f, p = request.form, pengguna_aktif()
        lanjut = _tujuan_aman(f.get("lanjut", "").strip())
        if f.get("aksi") == "hapus":
            cidr = f.get("cidr", "")
            dihapus = daftar_blokir.hapus(path, cidr)
            g.pop("entri_diblokir", None)
            if dihapus:
                catat_audit("BLOKIR_HAPUS", aktor=p["username"], ip=ip_klien(), kode=200, ket=dihapus["cidr"])
                ok = "Unblocked %s. Firewall rules will update within seconds." % dihapus["cidr"]
            else:
                pesan = "Block entry not found or already expired."
        else:
            isi = {"ip": f.get("ip", "")[:64], "durasi": f.get("durasi", "permanen")[:16],
                   "ket": f.get("ket", "")[:120]}
            try:
                baru = daftar_blokir.tambah(
                    path, isi["ip"], durasi=isi["durasi"], keterangan=isi["ket"], oleh=p["username"],
                    ip_dilindungi=_ip_dilindungi(db_deteksi()),
                )
            except ValueError as e:
                catat_audit("BLOKIR_GAGAL", aktor=p["username"], ip=ip_klien(), kode=400, ket="%s: %s" % (isi["ip"], e))
                pesan = str(e)
            else:
                g.pop("entri_diblokir", None)
                dur_en = _BLOKIR_LABEL_EN.get(baru["durasi_label"], baru["durasi_label"])
                catat_audit("BLOKIR_TAMBAH", aktor=p["username"], ip=ip_klien(), kode=200,
                            ket="%s [%s] (%s)" % (baru["cidr"], dur_en, baru["keterangan"] or "-"))
                ok = "IP %s blocked (%s). Firewall rules will sync within seconds." % (
                    baru["cidr"], dur_en)
                isi = {"ip": "", "durasi": "1j", "ket": ""}
        if lanjut:
            if ok:
                session["_kilas_ok"] = ok
            if pesan:
                session["_kilas_galat"] = pesan
            return redirect(lanjut)
    entri = [dict(e) for e in entri_diblokir()]
    db = db_deteksi()
    for e in entri:
        if e.get("durasi_label"):
            e["durasi_label"] = _BLOKIR_LABEL_EN.get(e["durasi_label"], e["durasi_label"])
        e["aliran"] = None
        if db is not None:
            try:
                n = ipaddress.ip_network(e["cidr"], strict=False)
                if n.num_addresses == 1:
                    e["aliran"] = db.execute("SELECT COUNT(*) FROM aliran WHERE src_ip = ? AND waktu_selesai_us >= ?",
                                             (str(n.network_address), sekarang_us() - 7 * HARI)).fetchone()[0]
            except ValueError:
                pass
    fw_status = daftar_blokir.baca_status(current_app.config.get("BLOKIR_STATUS_PATH"))
    return render_template("deteksi/blokir.html", entri=entri, pesan=pesan, ok=ok, isi=isi, siap=siap,
                           durasi_opsi=DURASI_BLOKIR_EN, prefiks=daftar_blokir.PREFIKS_MIN,
                           fw_status=fw_status), (400 if pesan else 200)
