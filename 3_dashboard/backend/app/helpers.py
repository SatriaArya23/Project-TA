# -*- coding: utf-8 -*-
"""Helper domain NIDS bersama untuk semua router FastAPI (deteksi, model, blokir, AI, rekaman)."""
import ipaddress
import json
import os
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone

from .config import pastikan_path_nids

pastikan_path_nids()

from nids import adaptasi, asisten_ai, blokir as daftar_blokir, katalog_model, rekam_kendali  # noqa: E402
from nids.dugaan import dugaan  # noqa: E402
from nids.umpan_balik import BATAS_CONTAMINATION, TEKS_STATUS, ambang_model, hampir_anomali, kedekatan, periksa_ulang  # noqa: E402
from .lib import grafik, harian, sistem, waktu  # noqa: E402

PER_HALAMAN = 50
JAM = 3600 * 1_000_000
HARI = 24 * JAM
BATAS_AKTIF_US = 180 * 1_000_000
MAKS_RENTANG_HARI = 7

RENTANG = {"24j": ("24 hours", 1), "7h": ("7 days", 7)}
KELOMPOK = [("Port Scan", "s1"), ("SSH Brute Force", "s2"), ("Connection Flood (DoS)", "s3"), ("Other", "s4")]
_KE_KELOMPOK = {
    "Pemindaian port": "Port Scan",
    "Percobaan login SSH berulang (brute force)": "SSH Brute Force",
    "Banjir koneksi (indikasi DoS)": "Connection Flood (DoS)",
}


def dugaan_en(fitur):
    raw = dugaan(fitur)
    if raw in _KE_KELOMPOK:
        return _KE_KELOMPOK[raw]
    if raw == "Pola koneksi tidak biasa":
        return "Unusual connection pattern"
    return raw
MODEL_PENANDA = [
    ("A", "IF-Flow", "per-flow (68 features)", "s1"),
    ("C", "IF-Agg", "IP behavior (7 features)", "s2"),
    ("A+C", "Dual-IF", "both models agree", "s3"),
]
MODE_OPSI_EN = [
    {"kode": "A+C", "judul": "Dual-IF (IF-Flow + IF-Agg)", "ket": "68 per-flow features + 7 aggregated IP behavioral features"},
    {"kode": "A", "judul": "IF-Flow only", "ket": "68 per-flow packet and header features"},
    {"kode": "C", "judul": "IF-Agg only", "ket": "7 sliding-window IP aggregation features (300s)"},
]
MODE_LABEL_EN = {x["kode"]: x["judul"] for x in MODE_OPSI_EN}
DURASI_BLOKIR_EN = [
    {"kode": "1j", "label": "1 hour", "detik": 3600},
    {"kode": "24j", "label": "24 hours", "detik": 86400},
    {"kode": "7h", "label": "7 days", "detik": 604800},
    {"kode": "permanen", "label": "Permanent", "detik": None},
]
BLOKIR_LABEL_EN = {"1 jam": "1 hour", "24 jam": "24 hours", "7 hari": "7 days", "Permanen": "Permanent"}
DURASI_REKAM_EN = [
    {"kode": "1j", "label": "1 hour", "detik": 3600},
    {"kode": "6j", "label": "6 hours", "detik": 21600},
    {"kode": "24j", "label": "24 hours", "detik": 86400},
    {"kode": "3h", "label": "3 days", "detik": 259200},
    {"kode": "7h", "label": "7 days", "detik": 604800},
    {"kode": "terus", "label": "Continuous", "detik": None},
]
REKAM_LABEL_EN = {
    "1 jam": "1 hour", "6 jam": "6 hours", "24 jam": "24 hours",
    "3 hari": "3 days", "7 hari": "7 days", "Terus-menerus": "Continuous",
}
NAMA_MODEL = {"A": "IF-Flow", "C": "IF-Agg", "A+C": "Dual-IF"}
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


def dt_us(us):
    return datetime.fromtimestamp(us / 1e6, timezone.utc) if us else None


def sekarang_us():
    return int(datetime.now(timezone.utc).timestamp() * 1e6)


def ip_valid(teks):
    try:
        return str(ipaddress.ip_address((teks or "").strip()))
    except ValueError:
        return None


def angka(n):
    return "{:,}".format(int(n or 0))


def persen(x, d=2):
    return ("%." + str(d) + "f%%") % ((x or 0) * 100) if x is not None else "—"


def fmt_wita_us(us, tz):
    if not us:
        return "—"
    d = dt_us(int(us)).astimezone(tz)
    return "%d %s %d, %02d:%02d:%02d" % (d.day, waktu.BULAN[d.month - 1], d.year, d.hour, d.minute, d.second)


def fmt_lalu_us(us):
    return waktu.teks_lalu(dt_us(int(us))) if us else ""


def fmt_iso_lokal(iso_utc, tz):
    return waktu.teks_wita(waktu.dari_iso(iso_utc), tz=tz)


def baca_lokal_us(teks, tz):
    try:
        d = datetime.strptime((teks or "").strip()[:16], "%Y-%m-%dT%H:%M").replace(tzinfo=tz)
    except ValueError:
        return None
    return int(d.timestamp() * 1e6)


def isi_lokal(us, tz):
    return dt_us(us).astimezone(tz).strftime("%Y-%m-%dT%H:%M") if us else ""


def nama_model_str(kode):
    if not kode:
        return ""
    bagian = [NAMA_MODEL.get(x.strip(), x.strip()) for x in str(kode).split(",") if x.strip()]
    return ", ".join(dict.fromkeys(bagian))


def teks_status_en(s):
    return TEKS_STATUS_EN.get(s, TEKS_STATUS.get(s, s))


def status_modul(db):
    s = {r["kunci"]: r["nilai"] for r in db.execute("SELECT kunci, nilai FROM status")}
    terakhir = int(s.get("terakhir_us") or 0)
    s["aktif"] = bool(s.get("berhenti") != "ya" and terakhir and (sekarang_us() - terakhir) < BATAS_AKTIF_US)
    s["terakhir_us"] = terakhir
    s["mulai_us"] = int(s.get("mulai_us") or 0)
    return s


def akhir_data(db):
    t = db.execute("SELECT MAX(waktu_selesai_us) FROM aliran").fetchone()[0]
    return min(int(t), sekarang_us()) if t else sekarang_us()


def model_aktif(db):
    r = db.execute("SELECT * FROM model ORDER BY id DESC LIMIT 1").fetchone()
    return (dict(r), json.loads(r["info_json"])) if r else (None, None)


def _dir_writable(path):
    if not path:
        return False
    folder = os.path.dirname(os.path.abspath(path))
    return os.path.isdir(folder) and os.access(folder, os.W_OK)


def blokir_siap(cfg):
    return _dir_writable(cfg.get("BLOKIR_PATH"))


def katalog_siap(cfg):
    folder = cfg.get("MODEL_DIR")
    return bool(folder) and os.path.isdir(folder) and os.access(folder, os.W_OK)


def ai_siap(cfg):
    return _dir_writable(cfg.get("AI_CONFIG_PATH"))


def rekam_siap(cfg):
    return _dir_writable(cfg.get("REKAM_CMD_PATH"))


def telegram_siap(cfg):
    return _dir_writable(cfg.get("TELEGRAM_CONFIG_PATH"))


def baca_katalog(cfg):
    folder = cfg.get("MODEL_DIR")
    if not folder or not os.path.isdir(folder):
        return {"aktif": None, "mode": "A+C", "revisi": 0, "model": []}
    try:
        return katalog_model.baca(folder)
    except (OSError, ValueError):
        return {"aktif": None, "mode": "A+C", "revisi": 0, "model": []}


def aturan_adaptasi_aktif(cfg, db_det):
    if katalog_siap(cfg):
        kat = baca_katalog(cfg)
        aktif = katalog_model.cari(kat, kat.get("aktif"))
        if aktif:
            return list(aktif.get("adaptasi") or []), aktif
    if db_det is not None:
        _, info = model_aktif(db_det)
        if info:
            return list(info.get("adaptasi") or []), info
    return [], None


def daftar_ai(cfg):
    path = cfg.get("AI_CONFIG_PATH")
    if not path:
        return {"aktif": None, "profil": []}
    try:
        return asisten_ai.daftar_aman(path)
    except (OSError, ValueError):
        return {"aktif": None, "profil": []}


def ai_transport_kw(cfg):
    tr = cfg.get("AI_TRANSPORT")
    return {"transport": tr} if tr is not None else {}


def entri_diblokir(cfg):
    path = cfg.get("BLOKIR_PATH")
    try:
        return daftar_blokir.baca(path) if path else []
    except (OSError, ValueError):
        return []


def blokir_ip(cfg, ip):
    return daftar_blokir.cocok_dengan(entri_diblokir(cfg), ip)


def ip_dilindungi(db_det, ip_client):
    hasil = [ip_client]
    if db_det is not None:
        try:
            r = db_det.execute("SELECT nilai FROM status WHERE kunci = 'server_ip'").fetchone()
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


def grafik_garis_jam(db, akhir_us, hari, tz):
    jam = 24 * hari
    akhir = dt_us(akhir_us).replace(minute=0, second=0, microsecond=0)
    awal = akhir - timedelta(hours=jam - 1)
    per = {
        r[0]: (r[1] or 0, r[2] or 0)
        for r in db.execute(
            "SELECT menit_utc / 3600 * 3600 AS j, SUM(aliran), SUM(anomali) FROM ringkasan WHERE menit_utc >= ? GROUP BY j",
            (int(awal.timestamp()),),
        )
    }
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


def grafik_live(db, jendela, org):
    jendela = jendela if jendela in ("5m", "1j") else "5m"
    tz, zlabel = org["tz"], org["zona_label"]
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

    return {
        "jendela": jendela,
        "label_jendela": label_jendela,
        "satuan_laju": satuan_laju,
        "zona": zlabel,
        "mode_waktu": "live" if live_mode else "historis",
        "total_aliran": sum(x[1] for x in t_aliran),
        "total_anomali": sum(x[1] for x in t_anomali),
        "aliran_terakhir": t_aliran[-1][1] if t_aliran else 0,
        "anomali_terakhir": t_anomali[-1][1] if t_anomali else 0,
        "g_aliran": grafik.garis(t_aliran),
        "g_anomali": grafik.garis(t_anomali, tinggi=150),
        "diperbarui": "%s %s" % (fmt_wita_us(akhir_us, tz), zlabel),
        "terakhir_lalu": fmt_lalu_us(s["terakhir_us"]),
        "sensor_aktif": bool(s["aktif"]),
        "telegram_aktif": s.get("telegram") == "aktif",
        "server_us": kini_us,
    }


def tren_sumber_daya(db, akhir_us, hari, org):
    tz, zlabel = org["tz"], org["zona_label"]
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
            lab = ("%02d:00" % w.hour if w.hour % 6 == 0 else "") if hari == 1 else (
                "%d %s" % (w.day, waktu.BULAN[w.month - 1]) if w.hour == 0 else ""
            )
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
    return (
        ringkas,
        grafik.garis(t_cpu, tinggi=132, lebar=460, maks_tetap=maks_cpu, satuan="%"),
        grafik.garis(t_ram, tinggi=132, lebar=460, maks_tetap=100, satuan="%"),
    )


def kelompok_anomali(rows):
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
    bag_model = [
        {"kode": k, "nama": n, "ket": ket, "kelas": c, "nilai": model[k], "persen": model[k] / total if total else 0}
        for k, n, ket, c in MODEL_PENANDA
    ]
    return (
        daftar,
        grafik.segmen([(g["nama"], g["aliran"], g["kelas"]) for g in daftar]) if total else None,
        bag_model,
        grafik.donat([(b["nama"], b["nilai"], b["kelas"]) for b in bag_model]) if total else None,
    )


def grafik_jam_ip(db, akhir_us, src_ip, org, jam=48):
    tz, zlabel = org["tz"], org["zona_label"]
    akhir = dt_us(akhir_us).replace(minute=0, second=0, microsecond=0)
    awal = akhir - timedelta(hours=jam - 1)
    a0 = int(awal.timestamp())
    rows = db.execute(
        "SELECT waktu_selesai_us / 3600000000 * 3600 AS j, COUNT(*), SUM(oleh != '') FROM aliran "
        "WHERE src_ip = ? AND waktu_selesai_us >= ? GROUP BY j",
        (src_ip, a0 * 1_000_000),
    )
    per = {r[0]: (r[1] or 0, r[2] or 0) for r in rows}
    t_aliran, t_anomali = [], []
    for i in range(jam):
        k = awal + timedelta(hours=i)
        n, m = per.get(int(k.timestamp()), (0, 0))
        w = k.astimezone(tz)
        lab = "%02d:00" % w.hour if w.hour % 6 == 0 else ""
        kapan = "%d %s %02d:00 %s" % (w.day, waktu.BULAN[w.month - 1], w.hour, zlabel)
        t_aliran.append((lab, n, "%s: %s flows inspected" % (kapan, angka(n))))
        t_anomali.append((lab, m, "%s: %s anomalies of %s flows (%s)" % (kapan, angka(m), angka(n), persen(m / n if n else 0))))
    out = []
    for t in (t_aliran, t_anomali):
        gr = harian.grafik(t)
        gr["label"] = [x for x in gr["label"] if x["teks"]]
        out.append(gr)
    return out


# ------------------------------------------------------------------ 0-100 Anomaly Index & Model Evaluation
BATAS_INDEKS_SEDANG = 60.0
BATAS_INDEKS_TINGGI = 80.0


def kalibrasi_skala_model(info):
    """Hitung batas kalibrasi 0-100 berbasis distribusi kuantil & ambang aktif IF-Flow (A) dan IF-Agg (C).

    Pemetaan piecewise linear yang transparan:
      - 0..60  : Normal Traffic (skor <= ambang aktif tau)
      - 60..80 : Medium Anomaly (ambang < skor <= batas tinggi)
      - 80..100: High Anomaly   (skor > batas tinggi / kesepakatan Dual-IF)
    """
    out = {"cutoff_medium": BATAS_INDEKS_SEDANG, "cutoff_high": BATAS_INDEKS_TINGGI}
    for kode, key_sfx, def_amb in (("A", "a", 0.65), ("C", "c", 0.65)):
        sub = (info.get(kode) if isinstance(info, dict) else None) or {}
        amb = sub.get("ambang")
        if amb is None:
            amb = sub.get("threshold")
        amb = float(amb) if amb is not None else def_amb
        kuantil = sub.get("kuantil") or []
        if isinstance(kuantil, list) and len(kuantil) >= 2:
            q_vals = [float(pair[1]) for pair in kuantil if isinstance(pair, (list, tuple)) and len(pair) >= 2]
        else:
            q_vals = []
        s_min = min(q_vals[0], amb - 0.08) if q_vals else max(0.25, amb - 0.35)
        if s_min >= amb - 0.02:
            s_min = max(0.0, amb - 0.25)
        q_max = q_vals[-1] if q_vals else amb + 0.08
        s_top = max(amb + 0.06, q_max + 0.03)
        s_high = amb + (s_top - amb) * 0.5
        out["min_" + key_sfx] = round(s_min, 4)
        out["ambang_" + key_sfx] = round(amb, 4)
        out["high_" + key_sfx] = round(s_high, 4)
        out["top_" + key_sfx] = round(s_top, 4)
    return out


def skor_ke_indeks(skor, s_min, ambang, s_top):
    if skor is None:
        return 0.0
    s = float(skor)
    if s <= ambang:
        span = max(ambang - s_min, 0.01)
        val = BATAS_INDEKS_SEDANG * max(0.0, min(1.0, (s - s_min) / span))
    else:
        span = max(s_top - ambang, 0.03)
        val = BATAS_INDEKS_SEDANG + (100.0 - BATAS_INDEKS_SEDANG) * max(0.0, min(1.0, (s - ambang) / span))
    return round(max(0.0, min(100.0, val)), 1)


def tier_dari_indeks(indeks, oleh=""):
    if not (oleh or "").strip() and indeks < BATAS_INDEKS_SEDANG:
        return "normal", "Normal Traffic"
    if not (oleh or "").strip():
        return "normal", "Normal Traffic"
    if indeks >= BATAS_INDEKS_TINGGI:
        return "high", "High Anomaly"
    return "medium", "Medium Anomaly"


def hitung_indeks_aliran(skor_a, skor_c, oleh, skala):
    idx_a = skor_ke_indeks(skor_a, skala["min_a"], skala["ambang_a"], skala["top_a"])
    idx_c = skor_ke_indeks(skor_c, skala["min_c"], skala["ambang_c"], skala["top_c"])
    oleh_s = (oleh or "").strip()
    raw_max = max(idx_a, idx_c)
    if not oleh_s:
        idx = min(raw_max, 59.5)
    else:
        idx = max(raw_max, 62.0)
        if oleh_s == "A+C":
            # Kesepakatan kedua model paralel (IF-Flow + IF-Agg) mendorong keyakinan ke zona tinggi
            idx = min(100.0, max(idx + 5.0, 81.0))
    idx = round(idx, 1)
    tier, tier_label = tier_dari_indeks(idx, oleh_s)
    return {
        "idx_a": idx_a,
        "idx_c": idx_c,
        "idx": idx,
        "tier": tier,
        "tier_label": tier_label,
    }


def _fmt_en_val(v):
    s = str(v).strip()
    if "," in s and "." not in s:
        s = s.replace(",", ".")
    return s


def _parse_num_en(v):
    try:
        s = str(v).strip().replace(",", ".").rstrip("%")
        return float(s)
    except ValueError:
        return None


def ringkas_evaluasi_model(info, db_det, skala):
    """Susun kartu metrik evaluasi model (benchmark validasi tersimpan + telemetri operasional live)."""
    benchmark = None
    ev = (info.get("evaluasi") if isinstance(info, dict) else None) or {}
    bagian = ev.get("bagian") if isinstance(ev, dict) else None
    if isinstance(bagian, list) and bagian:
        b0 = bagian[0] or {}
        raw_m = b0.get("metrik") or {}
        low_map = {str(k).strip().lower(): _fmt_en_val(v) for k, v in raw_m.items()}

        precision = low_map.get("precision")
        recall = low_map.get("recall (detection rate)") or low_map.get("recall")
        f1 = low_map.get("f1-score") or low_map.get("f1")
        fpr = low_map.get("false positive rate") or low_map.get("fpr")
        roc_auc = low_map.get("roc-auc") or low_map.get("auc")
        accuracy = low_map.get("accuracy") or low_map.get("akurasi")

        # Jika benchmark CIC-IDS2017 tidak menyertakan accuracy eksplisit, hitung dari recall & FPR pada split uji
        # (P = 445,089 serangan; N = 1,391,581 normal; total = 1,836,670 aliran).
        judul_raw = str(b0.get("judul") or "")
        if not accuracy and "cic-ids2017" in judul_raw.lower():
            r_val = _parse_num_en(recall)
            f_val = _parse_num_en(fpr)
            if r_val is not None and f_val is not None:
                p_cnt, n_cnt = 445089.0, 1391581.0
                acc = ((r_val / 100.0) * p_cnt + (1.0 - f_val / 100.0) * n_cnt) / (p_cnt + n_cnt)
                accuracy = "%.1f%%" % (acc * 100.0)

        primary = []
        for lab, val, hint in (
            ("Precision", precision, "Share of flagged alerts that are true attacks"),
            ("Recall", recall, "Detection rate across all benchmark attacks"),
            ("F1-Score", f1, "Harmonic balance of precision and recall"),
            ("Accuracy", accuracy, "Overall correct classification on test split"),
            ("ROC-AUC", roc_auc, "Threshold-independent separability score"),
            ("False Positive Rate", fpr, "Normal flows misclassified as anomalies"),
        ):
            if val:
                primary.append({"label": lab, "value": val, "hint": hint})

        per_attack = []
        for raw_k, en_k in (
            ("deteksi brute force ssh", "SSH Brute Force"),
            ("deteksi port scan", "Port Scan"),
            ("deteksi dos", "DoS / HTTP Flood"),
        ):
            if raw_k in low_map:
                per_attack.append({"label": en_k, "value": low_map[raw_k]})

        if primary:
            benchmark = {
                "title": "Dual-IF Benchmark Evaluation (CIC-IDS2017 Test Split)"
                if "cic-ids2017" in judul_raw.lower()
                else (judul_raw or "Model Benchmark Evaluation"),
                "note": "Offline validation on labeled CIC-IDS2017 test data (signed log1p). Live VPS traffic is unlabeled and continuously monitored below.",
                "primary": primary,
                "per_attack": per_attack,
            }

    ops = {
        "total_flows": 0,
        "normal_flows": 0,
        "medium_flows": 0,
        "high_flows": 0,
        "observed_ips": 0,
        "normal_ips": 0,
        "anomalous_ips": 0,
    }
    if db_det is not None:
        try:
            row = db_det.execute(
                "SELECT COUNT(*), SUM(CASE WHEN oleh = '' THEN 1 ELSE 0 END), "
                "COUNT(DISTINCT src_ip) FROM aliran"
            ).fetchone()
            tot_f = int(row[0] or 0)
            norm_f = int(row[1] or 0)
            obs_ip = int(row[2] or 0)
            high_f = int(
                db_det.execute(
                    "SELECT COUNT(*) FROM aliran WHERE oleh != '' AND "
                    "(oleh = 'A+C' OR skor_a >= ? OR skor_c >= ?)",
                    (skala["high_a"], skala["high_c"]),
                ).fetchone()[0]
                or 0
            )
            anom_f = max(0, tot_f - norm_f)
            med_f = max(0, anom_f - high_f)
            anom_ip = int(
                db_det.execute("SELECT COUNT(DISTINCT src_ip) FROM aliran WHERE oleh != ''").fetchone()[0] or 0
            )
            ops = {
                "total_flows": tot_f,
                "normal_flows": norm_f,
                "medium_flows": med_f,
                "high_flows": high_f,
                "observed_ips": obs_ip,
                "normal_ips": max(0, obs_ip - anom_ip),
                "anomalous_ips": anom_ip,
            }
        except sqlite3.Error:
            pass

    return {"benchmark": benchmark, "operational": ops}


def peta_skor_ip(db_det, skala, cfg, tz, limit_total=54):
    """Ambil sampel berimbang IP Normal, Medium Anomaly, dan High Anomaly terbaru untuk grafik koordinat 0-100."""
    if db_det is None:
        return []
    try:
        rows = db_det.execute(
            "SELECT src_ip, COUNT(*) AS flows, SUM(CASE WHEN oleh != '' THEN 1 ELSE 0 END) AS anomali, "
            "MAX(waktu_selesai_us) AS last_us, MAX(skor_a) AS maks_a, MAX(skor_c) AS maks_c, "
            "MAX(CASE WHEN oleh = 'A+C' THEN 3 WHEN oleh = 'A' THEN 2 WHEN oleh = 'C' THEN 1 ELSE 0 END) AS prio "
            "FROM aliran GROUP BY src_ip ORDER BY last_us DESC LIMIT 400"
        ).fetchall()
    except sqlite3.Error:
        return []

    prio_map = {3: "A+C", 2: "A", 1: "C", 0: ""}
    buckets = {"normal": [], "medium": [], "high": []}
    for r in rows:
        oleh_s = prio_map.get(int(r["prio"] or 0), "")
        sc = hitung_indeks_aliran(r["maks_a"], r["maks_c"], oleh_s, skala)
        w = dt_us(int(r["last_us"])).astimezone(tz)
        item = {
            "ip": r["src_ip"],
            "waktu_us": int(r["last_us"]),
            "waktu_lokal": fmt_wita_us(int(r["last_us"]), tz),
            "waktu_pendek": "%02d:%02d" % (w.hour, w.minute),
            "flows": int(r["flows"] or 0),
            "anomali": int(r["anomali"] or 0),
            "oleh": oleh_s,
            "oleh_label": nama_model_str(oleh_s) if oleh_s else "Normal",
            "skor_a": round(float(r["maks_a"] or 0.0), 4),
            "skor_c": round(float(r["maks_c"] or 0.0), 4),
            "idx_a": sc["idx_a"],
            "idx_c": sc["idx_c"],
            "idx": sc["idx"],
            "tier": sc["tier"],
            "tier_label": sc["tier_label"],
            "diblokir": bool(blokir_ip(cfg, r["src_ip"])),
        }
        buckets[sc["tier"]].append(item)

    # Pilih sampel proporsional agar Normal, Medium, dan High semua terwakili jelas pada grafik
    quota = max(1, limit_total // 3)
    picked = []
    leftover = []
    for t in ("normal", "medium", "high"):
        picked.extend(buckets[t][:quota])
        leftover.extend(buckets[t][quota:])
    if len(picked) < limit_total and leftover:
        leftover.sort(key=lambda x: x["waktu_us"], reverse=True)
        picked.extend(leftover[: limit_total - len(picked)])

    picked.sort(key=lambda x: x["waktu_us"])
    return picked

