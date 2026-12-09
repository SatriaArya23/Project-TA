# -*- coding: utf-8 -*-
"""Uji halaman Deteksi & loop umpan balik di dashboard:  python -m pytest -q tests"""
import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_penerima import app as app_dasar, csrf, masuk          # noqa: E402,F401  (fixture)
from penerima import statistik                                   # noqa: E402,F401  (menyiapkan path paket nids)
from nids.log_anomali import LogAnomali                          # noqa: E402

T0 = 1_761_800_000_000_000          # akhir Okt 2025 (UTC), mikrodetik
MENIT = 60_000_000
PENYERANG, LAMBAT, NYARIS = "203.0.113.66", "198.51.100.7", "198.51.100.9"


def kuantil(ambang, p_ambang, maks):
    """Sebaran skor latih buatan: naik linear sampai `ambang` di p = p_ambang, lalu sampai `maks` di p = 1."""
    k = [[i / 1000, ambang * (i / 1000) / p_ambang] for i in range(0, int(p_ambang * 1000) + 1)]
    return k + [[1.0, maks]]


def aliran(ip, t, port=443, sa=0.40, sc=0.30):
    return {"Waktu Selesai": t, "_mulai_us": t - 1000, "Flow Duration": 1000, "Source IP": ip, "Source Port": 40000,
            "Destination IP": "192.0.2.10", "Destination Port": port, "Protocol": 6, "Total Fwd Packets": 3,
            "Total Backward Packets": 2, "agg_ip_aliran": 1, "agg_ip_port_unik": 1, "agg_ip_rasio_gagal": 0.0,
            "agg_ip_aliran_ssh": 0, "agg_s24_ip_unik": 1, "agg_s24_aliran": 1, "agg_s24_port_unik": 1}


@pytest.fixture
def db_deteksi(tmp_path):
    path = str(tmp_path / "deteksi.db")
    log = LogAnomali(path)
    info = {"versi": "m20251030-000000", "hutan": "m20251030-000000", "jendela_detik": 300,
            "dilatih_utc": "2025-10-30T00:00:00Z", "jumlah_aliran_latih": 1000,
            "A": {"contamination": 0.001, "ambang": 0.70, "jumlah_fitur": 68, "kuantil": kuantil(0.70, 0.999, 0.9)},
            "C": {"contamination": 0.01, "ambang": 0.60, "jumlah_fitur": 7, "kuantil": kuantil(0.60, 0.99, 0.9)},
            "evaluasi": {"bagian": [{"judul": "Rancangan pada CIC-IDS2017", "metrik": {"F1-score": "0,874"}}]}}
    log.catat_model(info, kini_us=T0)
    model = SimpleNamespace(A=SimpleNamespace(ambang=0.70), C=SimpleNamespace(ambang=0.60))
    fs, hs = [], []
    for i in range(300):                                            # pengunjung normal
        fs.append(aliran("198.18.0.%d" % (i % 50 + 1), T0 + i * MENIT)); hs.append((0.40, 0.30, ""))
    for i in range(40):                                             # pemindaian: ditandai Model C
        fs.append(aliran(PENYERANG, T0 + 100 * MENIT + i * 1_000_000, port=1000 + i)); hs.append((0.45, 0.85, "C"))
    for i in range(5):                                              # serangan lambat: jauh di bawah ambang
        fs.append(aliran(LAMBAT, T0 + 200 * MENIT + i * MENIT, port=22)); hs.append((0.40, 0.50, ""))
    for i in range(5):                                              # nyaris: sedikit di bawah ambang C
        fs.append(aliran(NYARIS, T0 + 210 * MENIT + i * MENIT, port=22)); hs.append((0.40, 0.59, ""))
    log.catat(fs, hs, model, waktu_log_us="selesai")
    log.status(terakhir_us=T0 + 299 * MENIT, berhenti="tidak", nama_server="uji", telegram="aktif")
    log.tutup()
    return path


@pytest.fixture
def c(app_dasar, db_deteksi):
    app_dasar.config["DETEKSI_DB"] = db_deteksi
    k = app_dasar.test_client()
    masuk(k, "satria", "sandi-admin-123")
    return k


def wita(us):
    from datetime import datetime, timedelta, timezone
    return (datetime.fromtimestamp(us / 1e6, timezone.utc) + timedelta(hours=8)).strftime("%Y-%m-%dT%H:%M")


def lapor(c, jenis, ip, mulai, akhir, token=None):
    return c.post("/deteksi/umpan-balik", data={"csrf": token or csrf(c, "/deteksi/umpan-balik"), "jenis": jenis,
                                                 "ip": ip, "mulai": wita(mulai), "akhir": wita(akhir), "ket": "uji"})


def test_halaman_deteksi(c):
    h = c.get("/deteksi").get_data(as_text=True)
    assert "Anomaly Types" in h and "<svg" in h and PENYERANG in h and "m20251030-000000" in h
    assert "Flows Inspected" in h and "350" in h                  # 300 + 40 + 5 + 5 aliran
    assert "Triggering Model" in h and "Server Health" in h and "data-grafik" in h and 'style="' not in h
    assert "asuna-wordmark" in h and "asuna-mark-ikon" not in h   # pure text ASUNA logo (no shield SVG)
    h7 = c.get("/deteksi?rentang=7h").get_data(as_text=True)
    assert "7 days" in h7 and h7.count("g-sasaran") >= 2 * 168      # dua grafik garis, satu titik per jam
    h = c.get("/deteksi/anomali?ip=" + PENYERANG).get_data(as_text=True)
    assert "40 flows" in h and "198.18.0.1<" not in h
    h = c.get("/deteksi/ip/" + PENYERANG).get_data(as_text=True)
    assert "Flagged Anomalies" in h and "Report Missed Attack" in h
    h = c.get("/deteksi/model?tab=overview").get_data(as_text=True)
    assert "F1-score" in h and "0,874" in h
    h_cat = c.get("/deteksi/model?tab=catalog").get_data(as_text=True)
    assert "Model Catalog" in h_cat
    assert c.get("/deteksi/ip/bukan-ip").status_code == 404
    assert c.get("/deteksi/ip/192.0.2.99").status_code == 404


def test_hampir_anomali_dan_cari_ip(c):
    h = c.get("/deteksi/hampir").get_data(as_text=True)
    # hanya NYARIS (skor C 0,59, ambang 0,60) di atas batas aman; LAMBAT terlalu jauh, PENYERANG sudah ditandai
    assert NYARIS in h and LAMBAT not in h and PENYERANG + "<" not in h and "1 source IP" in h
    assert "Review" in h and "jenis=lolos" in h and 'style="' not in h
    assert 'aria-current="page">' in h and '<h1 class="judul-hal">Anomalies</h1>' in h   # menu Anomalies aktif
    # cari IP: IP normal tetap bisa dibuka rinciannya, lengkap dengan skor tertinggi vs ambang
    r = c.get("/deteksi/anomali?cari=" + LAMBAT)
    assert r.status_code == 302 and r.headers["Location"].endswith("/deteksi/ip/" + LAMBAT)
    h = c.get("/deteksi/ip/" + LAMBAT).get_data(as_text=True)
    assert "Peak IF-Agg Score" in h and "0.500" in h and "Report Missed Attack" in h
    assert "has not been recorded" in c.get("/deteksi/anomali?cari=192.0.2.99").get_data(as_text=True)
    assert "not a valid IP address" in c.get("/deteksi/anomali?cari=halo").get_data(as_text=True)


def test_tanpa_log_deteksi(app_dasar, tmp_path):
    app_dasar.config["DETEKSI_DB"] = str(tmp_path / "tidak-ada.db")
    k = app_dasar.test_client()
    masuk(k, "satria", "sandi-admin-123")
    assert "not connected" in k.get("/deteksi").get_data(as_text=True).lower()


def test_loop_umpan_balik_di_dashboard(c, db_deteksi):
    # 1) nyaris di bawah ambang -> terdeteksi setelah penyesuaian ambang (contamination ~2,6% <= 5%)
    r = lapor(c, "lolos", NYARIS, T0 + 209 * MENIT, T0 + 216 * MENIT)
    assert r.status_code == 302
    h = c.get(r.headers["Location"]).get_data(as_text=True)
    assert "Detected after threshold adjustment" in h and "--ambang-c 0.58999999" in h
    # 2) serangan lambat jauh di bawah ambang -> pelatihan ulang
    r = lapor(c, "lolos", LAMBAT, T0 + 199 * MENIT, T0 + 206 * MENIT)
    assert "Queued for retraining" in c.get(r.headers["Location"]).get_data(as_text=True)
    # 3) penyerang yang sudah tertangkap
    r = lapor(c, "lolos", PENYERANG, T0 + 99 * MENIT, T0 + 102 * MENIT)
    assert "Already detected" in c.get(r.headers["Location"]).get_data(as_text=True)
    # 4) alarm palsu -> pelatihan ulang sebagai data normal
    r = lapor(c, "palsu", PENYERANG, T0 + 99 * MENIT, T0 + 102 * MENIT)
    assert "learned as benign traffic" in c.get(r.headers["Location"]).get_data(as_text=True)
    # ekspor kasus untuk latih_model.py --umpan-balik
    kasus = json.loads(c.get("/deteksi/umpan-balik/kasus.json").get_data(as_text=True))["kasus"]
    assert sorted((k["jenis"], k["src_ip"]) for k in kasus) == [("lolos", LAMBAT), ("palsu", PENYERANG)]
    # tandai selesai
    tok = csrf(c, "/deteksi/umpan-balik/2")
    c.post("/deteksi/umpan-balik/2/selesai", data={"csrf": tok, "catatan": "model m2"})
    assert "model m2" in c.get("/deteksi/umpan-balik/2").get_data(as_text=True)
    assert len(json.loads(c.get("/deteksi/umpan-balik/kasus.json").get_data(as_text=True))["kasus"]) == 1
    # log deteksi tidak disentuh dashboard (dibuka baca-saja)
    import sqlite3
    con = sqlite3.connect(db_deteksi)
    assert con.execute("SELECT name FROM sqlite_master WHERE name = 'umpan_balik'").fetchone() is None
    con.close()


def test_validasi_dan_hak_akses(c, app_dasar, db_deteksi):
    assert lapor(c, "lolos", "bukan-ip", T0, T0 + MENIT).status_code == 400
    assert lapor(c, "lolos", NYARIS, T0 + MENIT, T0).status_code == 400              # akhir < mulai
    assert lapor(c, "lolos", NYARIS, T0, T0 + 8 * 24 * 60 * MENIT).status_code == 400  # > 7 hari
    assert lapor(c, "lolos", NYARIS, T0, T0 + MENIT, token="salah").status_code == 400
    v = app_dasar.test_client()
    masuk(v, "paktut", "sandi-paktut-123")
    assert v.get("/deteksi").status_code == 200
    assert "New Report" not in v.get("/deteksi/umpan-balik").get_data(as_text=True)
    assert lapor(v, "lolos", NYARIS, T0, T0 + MENIT).status_code == 403
    assert v.get("/deteksi/umpan-balik/kasus.json").status_code == 403


def test_tepercaya_dihapus(c):
    assert c.get("/deteksi/tepercaya").status_code == 404
    nav = c.get("/deteksi").get_data(as_text=True)
    assert "IP tepercaya" not in nav and "/deteksi/tepercaya" not in nav
    for label in ("Overview", "Anomalies", "All Anomalies", "Near-Threshold",
                  "Models", "Overview &amp; Mode", "Catalog &amp; Upload", "Thresholds &amp; Rules",
                  "Review", "AI Assistant", "AI Chat", "Token Usage", "API Connections",
                  "Blocked IPs", "Traffic Logs", "Audit Log",
                  "Settings", "Organization &amp; Branding", "Users &amp; Roles", "Profile &amp; Security"):
        assert label in nav


def test_ip_diblokir(c, app_dasar, tmp_path):
    folder = tmp_path / "bersama"
    folder.mkdir(exist_ok=True)
    app_dasar.config["BLOKIR_PATH"] = str(folder / "ip_diblokir.json")
    app_dasar.config["BLOKIR_STATUS_PATH"] = str(folder / "ip_diblokir_status.json")

    h = c.get("/deteksi/blokir").get_data(as_text=True)
    assert "does not exist" not in h and "No IP addresses are currently blocked" in h and 'style="' not in h

    blokir = lambda ip, dur="1j", ket="", lanjut="": c.post("/deteksi/blokir", data={
        "csrf": csrf(c, "/deteksi/blokir"), "aksi": "tambah", "ip": ip, "durasi": dur, "ket": ket, "lanjut": lanjut})
    assert blokir("127.0.0.1").status_code == 400
    assert blokir("10.0.0.0/8").status_code == 400

    r = blokir(PENYERANG, "1j", "port scan")
    assert r.status_code == 200 and "blocked" in r.get_data(as_text=True).lower()
    assert blokir(PENYERANG).status_code == 400                      # duplikat

    # indikator diblokir tampil di rincian IP dan daftar anomali
    hi = c.get("/deteksi/ip/" + PENYERANG).get_data(as_text=True)
    assert "Blocked</span>" in hi and "Unblock IP" in hi and 'style="' not in hi
    ha = c.get("/deteksi/anomali").get_data(as_text=True)
    assert "Blocked</span>" in ha and ">Unblock</button>" in ha and 'style="' not in ha
    assert "BLOKIR_TAMBAH" in c.get("/audit").get_data(as_text=True)

    # blokir/buka dengan redirect cepat dari halaman rincian IP
    r_buka = c.post("/deteksi/blokir", data={"csrf": csrf(c, "/deteksi/ip/" + PENYERANG), "aksi": "hapus",
                                             "cidr": PENYERANG + "/32", "lanjut": "/deteksi/ip/" + PENYERANG})
    assert r_buka.status_code == 302 and r_buka.headers["Location"].endswith("/deteksi/ip/" + PENYERANG)
    hi2 = c.get("/deteksi/ip/" + PENYERANG).get_data(as_text=True)
    assert "Unblocked" in hi2 and "Block IP</button>" in hi2
    assert "BLOKIR_HAPUS" in c.get("/audit").get_data(as_text=True)

    # pemantau (viewer) tidak dapat memblokir
    v = app_dasar.test_client()
    masuk(v, "paktut", "sandi-paktut-123")
    hv = v.get("/deteksi/blokir").get_data(as_text=True)
    assert "Only administrators" in hv and 'name="ip"' not in hv
    assert v.post("/deteksi/blokir", data={"csrf": csrf(v, "/deteksi/blokir"), "aksi": "tambah",
                                           "ip": PENYERANG, "durasi": "1j"}).status_code == 403


def test_login_tengah_tanpa_foto_latar(app_dasar):
    k = app_dasar.test_client()
    h = k.get("/login").get_data(as_text=True)
    assert "Sign in to ASUNA" in h and "asuna-wordmark" in h and "asuna-mark-pixel" in h and "asuna-logo.png" in h
    assert "favicon.png" in h and "data-lihat-sandi" in h
    assert "ASUNA · Anomaly Detection" not in h and "asuna-mark-ikon" not in h
    assert k.get("/static/asuna-logo.png").status_code == 200 and k.get("/static/favicon.png").status_code == 200
    assert "logo-hotdog.png" not in h and "foto-anemon" not in h and "foto-karang" not in h and "wz-login-media" not in h
    assert 'style="' not in h


def test_kelola_model_katalog_dan_terapkan_umpan_balik(c, app_dasar, tmp_path):
    from nids import katalog_model

    mdir = str(tmp_path / "katalog-model")
    os.makedirs(mdir, exist_ok=True)
    app_dasar.config["MODEL_DIR"] = mdir

    # Buat dua berkas .joblib tiruan dan daftarkan ke katalog (dashboard tidak memuat isi joblib)
    f1, f2 = tmp_path / "m1.joblib", tmp_path / "m2.joblib"
    f1.write_bytes(b"joblib-1")
    f2.write_bytes(b"joblib-2")
    info1 = {
        "versi": "m20251030-000000", "hutan": "m20251030-000000", "jendela_detik": 300,
        "dilatih_utc": "2025-10-30T00:00:00Z", "jumlah_aliran_latih": 1000,
        "A": {"contamination": 0.001, "ambang": 0.70, "jumlah_fitur": 68, "transformasi": "log",
              "kuantil": kuantil(0.70, 0.999, 0.9)},
        "C": {"contamination": 0.01, "ambang": 0.60, "jumlah_fitur": 7, "transformasi": "log",
              "kuantil": kuantil(0.60, 0.99, 0.9)},
    }
    info2 = dict(info1, versi="m20251105-000000", hutan="m20251105-000000", jumlah_aliran_latih=5000)
    katalog_model.daftar_dari_file(mdir, str(f1), info1, nama="Baseline Normal", oleh="sistem", aktifkan=True)
    katalog_model.daftar_dari_file(mdir, str(f2), info2, nama="Profil Hari Ramai", oleh="satria", aktifkan=False)

    # Halaman model terpecah rapi ke 3 sub-tab tanpa inline style
    h = c.get("/deteksi/model?tab=overview").get_data(as_text=True)
    assert "Baseline Normal" in h and "Active Detection Mode" in h and "Upload New Model" not in h and 'style="' not in h
    hc = c.get("/deteksi/model?tab=catalog").get_data(as_text=True)
    assert "Baseline Normal" in hc and "Profil Hari Ramai" in hc
    assert "Upload New Model" in hc and "Model Catalog" in hc and 'style="' not in hc
    hr = c.get("/deteksi/model?tab=rules").get_data(as_text=True)
    assert "Sub-Model Thresholds" in hr and "Active Adaptation Rules" in hr and 'style="' not in hr

    # 1) Ubah mode ke IF-Agg saja
    r = c.post("/deteksi/model", data={"csrf": csrf(c, "/deteksi/model"), "aksi": "mode", "mode": "C"})
    assert r.status_code == 302 and "tab=overview" in r.headers["Location"]
    assert katalog_model.baca(mdir)["mode"] == "C"
    assert "IF-Agg only" in c.get("/deteksi/model?tab=overview").get_data(as_text=True)

    # 1b) Unggah berkas .joblib masuk ke antrean validasi worker nids-model
    import io
    r_up = c.post("/deteksi/model/unggah", data={
        "csrf": csrf(c, "/deteksi/model?tab=catalog"),
        "berkas": (io.BytesIO(b"isi-model-dummy-joblib"), "eksperimen_v3.joblib"),
        "nama": "Model Baru V3",
        "alasan": "hasil latih laptop",
    }, content_type="multipart/form-data")
    assert r_up.status_code == 302 and "tab=catalog" in r_up.headers["Location"]
    antre = katalog_model.baca_antrean_impor(mdir)
    assert antre is not None and antre["nama"] == "Model Baru V3"
    assert "MODEL_UNGGAH" in c.get("/audit").get_data(as_text=True)

    # Tolak ekstensi bukan .joblib
    r_up_bad = c.post("/deteksi/model/unggah", data={
        "csrf": csrf(c, "/deteksi/model?tab=catalog"),
        "berkas": (io.BytesIO(b"halo"), "bukan_model.txt"),
    }, content_type="multipart/form-data")
    assert r_up_bad.status_code == 302
    assert "must have a .joblib extension" in c.get("/deteksi/model?tab=catalog").get_data(as_text=True)

    # 2) Ubah ambang di luar batas aman -> 400
    r_bad = c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"), "aksi": "ambang", "cont_a": "25", "cont_c": "1.0"
    })
    assert r_bad.status_code == 400 and "harus antara" in r_bad.get_data(as_text=True)

    # 3) Ubah ambang valid -> meng-upgrade model aktif secara in-place (tetap 2 baris di katalog, versi naik v1.0 -> v1.1)
    r_ok = c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"), "aksi": "ambang",
        "cont_a": "0,25", "cont_c": "1,50", "nama": "Sensitif Uji", "alasan": "uji dashboard"
    })
    assert r_ok.status_code == 302
    kat = katalog_model.baca(mdir)
    assert len(kat["model"]) == 2
    assert kat["aktif"] == "m20251030-000000"
    m_aktif = katalog_model.cari(kat, "m20251030-000000")
    assert m_aktif["versi_label"] == "v1.1" and len(m_aktif["riwayat_evolusi"]) == 1
    assert "Model Evolution Log" in c.get("/deteksi/model?tab=rules").get_data(as_text=True)

    # 4) Ubah nama profil, pindah ke model kedua (m20251105-000000), lalu aktifkan balik & hapus model kedua
    assert c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"), "aksi": "nama", "versi": "m20251030-000000", "nama": "Label Baru"
    }).status_code == 302
    assert katalog_model.cari(katalog_model.baca(mdir), "m20251030-000000")["nama"] == "Label Baru"

    assert c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"), "aksi": "aktifkan", "versi": "m20251105-000000"
    }).status_code == 302
    assert katalog_model.baca(mdir)["aktif"] == "m20251105-000000"

    assert c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"), "aksi": "aktifkan", "versi": "m20251030-000000"
    }).status_code == 302
    assert c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"), "aksi": "hapus", "versi": "m20251105-000000"
    }).status_code == 302
    assert katalog_model.cari(katalog_model.baca(mdir), "m20251105-000000") is None
    assert os.path.exists(os.path.join(mdir, "m20251030-000000.joblib"))    # berkas model aktif tetap aman!

    # Tidak boleh hapus model yang aktif
    assert c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"), "aksi": "hapus", "versi": "m20251030-000000"
    }).status_code == 400

    # 5) Tombol 1-klik "Apply suggested threshold now" dari Review -> upgrade in-place (tetap 1 model!)
    r_ub = lapor(c, "lolos", NYARIS, T0 + 209 * MENIT, T0 + 216 * MENIT)
    url_ub = r_ub.headers["Location"]
    h_ub = c.get(url_ub).get_data(as_text=True)
    assert "Apply suggested threshold now" in h_ub and 'style="' not in h_ub
    r_terap = c.post(url_ub + "/terapkan", data={"csrf": csrf(c, url_ub)})
    assert r_terap.status_code == 302
    assert len(katalog_model.baca(mdir)["model"]) == 1
    assert katalog_model.cari(katalog_model.baca(mdir), "m20251030-000000")["versi_label"] == "v1.2"
    h_ub2 = c.get(url_ub).get_data(as_text=True)
    assert "automatically applied on model" in h_ub2 and "Resolved</span>" in h_ub2
    assert "Threshold Adjustment History" in h_ub2 and "IF-Agg" in h_ub2
    assert ">Details</a>" in c.get("/deteksi/umpan-balik").get_data(as_text=True)

    # 6) Audit log mencatat aksi & pemantau (viewer) tidak bisa mengubah model
    audit = c.get("/audit").get_data(as_text=True)
    for ev in ("MODEL_MODE", "MODEL_AMBANG", "MODEL_NAMA", "MODEL_AKTIFKAN", "MODEL_HAPUS"):
        assert ev in audit

    v = app_dasar.test_client()
    masuk(v, "paktut", "sandi-paktut-123")
    hv = v.get("/deteksi/model").get_data(as_text=True)
    assert "Only administrators can change" in hv and 'name="mode"' not in hv
    assert v.post("/deteksi/model", data={
        "csrf": csrf(v, "/deteksi/model"), "aksi": "mode", "mode": "A"
    }).status_code == 403


def test_kontrol_rekam_tab_rekaman(c, app_dasar, tmp_path):
    from nids import rekam_kendali

    folder = tmp_path / "bersama-rekam"
    folder.mkdir()
    app_dasar.config["REKAM_CMD_PATH"] = str(folder / "rekam_perintah.json")
    app_dasar.config["REKAM_STATUS_PATH"] = str(folder / "rekam_status.json")

    h = c.get("/rekaman").get_data(as_text=True)
    assert "Traffic Capture Control" in h and "Start Traffic Recording" in h and 'style="' not in h

    r = c.post("/rekaman/kendali", data={
        "csrf": csrf(c, "/rekaman"), "aksi": "mulai", "durasi": "6j", "catatan": "uji rekam"
    })
    assert r.status_code == 302
    cmd = rekam_kendali.baca_perintah(app_dasar.config["REKAM_CMD_PATH"])
    assert cmd["aksi"] == "mulai" and cmd["durasi"] == "6j"

    # Simulasikan worker sudah menyalakan perekam -> tombol Stop tampil
    rekam_kendali.simpan_status(app_dasar.config["REKAM_STATUS_PATH"], {
        "terpasang": True, "aktif": True, "durasi_label": "6 jam", "pesan": "Recording active"
    })
    h2 = c.get("/rekaman").get_data(as_text=True)
    assert "Recording" in h2 and "6 hours" in h2 and "Stop &amp; Save Recording Now" in h2

    r_stop = c.post("/rekaman/kendali", data={"csrf": csrf(c, "/rekaman"), "aksi": "berhenti"})
    assert r_stop.status_code == 302
    assert rekam_kendali.baca_perintah(app_dasar.config["REKAM_CMD_PATH"])["aksi"] == "berhenti"
    audit = c.get("/audit").get_data(as_text=True)
    assert "REKAM_MULAI" in audit and "REKAM_BERHENTI" in audit

    # Viewer tidak boleh mengendalikan perekam
    v = app_dasar.test_client()
    masuk(v, "paktut", "sandi-paktut-123")
    assert v.post("/rekaman/kendali", data={"csrf": csrf(v, "/rekaman"), "aksi": "mulai", "durasi": "1j"}).status_code == 403


def test_multi_ai_dashboard_ringkasan_dan_ip(c, app_dasar, tmp_path):
    from nids import asisten_ai

    asisten_ai._CACHE.clear()
    folder = tmp_path / "bersama-ai"
    folder.mkdir()
    app_dasar.config["AI_CONFIG_PATH"] = str(folder / "ai_konfig.json")

    def fake_ai(url, payload, headers):
        if "generativelanguage" in url:
            return {"candidates": [{"content": {"parts": [{"text": "Analisis Gemini: risiko tinggi port scan."}]}}]}
        return {"choices": [{"message": {"content": "Analisis OpenAI: indikasi port scan, sarankan blokir 24 jam."}}]}

    app_dasar.config["AI_TRANSPORT"] = fake_ai

    # Tambah 2 profil AI (OpenAI + Gemini)
    r1 = c.post("/deteksi/ai", data={
        "csrf": csrf(c, "/deteksi/ai?tab=connections"), "aksi": "tambah",
        "nama": "OpenAI Utama", "provider": "openai", "model": "gpt-4o-mini",
        "api_key": "sk-rahasia-asli-99887766", "aktifkan": "1",
    })
    assert r1.status_code == 302 and "tab=connections" in r1.headers["Location"]
    r2 = c.post("/deteksi/ai", data={
        "csrf": csrf(c, "/deteksi/ai?tab=connections"), "aksi": "tambah",
        "nama": "Gemini Kedua", "provider": "gemini", "model": "gemini-2.5-flash",
        "api_key": "AIzaSecretKey554433",
    })
    assert r2.status_code == 302 and "tab=connections" in r2.headers["Location"]

    hai = c.get("/deteksi/ai?tab=connections").get_data(as_text=True)
    assert "OpenAI Utama" in hai and "Gemini Kedua" in hai and "2 profiles" in hai
    assert "sk-rahasia-asli-99887766" not in hai and "AIzaSecretKey554433" not in hai   # kunci tak pernah bocor!
    assert 'style="' not in hai

    # Uji koneksi & Ringkas Ringkasan + Analisis IP (bisa memilih profil ke-2)
    profil = asisten_ai.daftar_aman(app_dasar.config["AI_CONFIG_PATH"])["profil"]
    id_openai = next(p["id"] for p in profil if p["nama"] == "OpenAI Utama")
    id_gemini = next(p["id"] for p in profil if p["nama"] == "Gemini Kedua")

    r_uji = c.post("/deteksi/ai", data={"csrf": csrf(c, "/deteksi/ai?tab=connections"), "aksi": "uji", "id": id_openai})
    assert r_uji.status_code == 302
    assert "succeeded in" in c.get("/deteksi/ai?tab=connections").get_data(as_text=True)

    r_ringkas = c.post("/deteksi/ringkas-ai", data={
        "csrf": csrf(c, "/deteksi"), "rentang": "24j", "profil_id": id_openai
    })
    assert r_ringkas.status_code == 200 and "Analisis OpenAI" in r_ringkas.get_data(as_text=True)

    r_ip = c.post("/deteksi/ip/" + PENYERANG + "/analisis-ai", data={
        "csrf": csrf(c, "/deteksi/ip/" + PENYERANG), "profil_id": id_gemini
    })
    assert r_ip.status_code == 200 and "Analisis Gemini" in r_ip.get_data(as_text=True)

    r_tanya = c.post("/deteksi/ai", data={
        "csrf": csrf(c, "/deteksi/ai?tab=chat"), "aksi": "tanya", "pertanyaan": "Apa ancaman terbesar hari ini?"
    })
    assert r_tanya.status_code == 200 and "Analisis OpenAI" in r_tanya.get_data(as_text=True)

    # Switch default & hapus profil
    assert c.post("/deteksi/ai", data={"csrf": csrf(c, "/deteksi/ai?tab=connections"), "aksi": "aktifkan", "id": id_gemini}).status_code == 302
    assert asisten_ai.baca(app_dasar.config["AI_CONFIG_PATH"])["aktif"] == id_gemini
    assert c.post("/deteksi/ai", data={"csrf": csrf(c, "/deteksi/ai?tab=connections"), "aksi": "hapus", "id": id_openai}).status_code == 302
    assert len(asisten_ai.baca(app_dasar.config["AI_CONFIG_PATH"])["profil"]) == 1

    # Audit log & RBAC viewer
    audit = c.get("/audit").get_data(as_text=True)
    for ev in ("AI_TAMBAH", "AI_UJI", "AI_RINGKAS", "AI_ANALISIS_IP", "AI_TANYA", "AI_AKTIFKAN", "AI_HAPUS"):
        assert ev in audit

    v = app_dasar.test_client()
    masuk(v, "paktut", "sandi-paktut-123")
    assert v.get("/deteksi/ai").status_code == 403
    assert v.post("/deteksi/ai", data={"csrf": csrf(v, "/deteksi"), "aksi": "tambah", "nama": "X"}).status_code == 403
    assert v.post("/deteksi/ringkas-ai", data={"csrf": csrf(v, "/deteksi"), "rentang": "24j"}).status_code == 403


def test_tren_overhead_sumber_daya_dan_csv(c, db_deteksi):
    # Catat beberapa sampel overhead CPU/RAM lintas 3 jam ke deteksi.db
    log = LogAnomali(db_deteksi)
    for jam in range(3):
        for mnt in (0, 30):
            ts = T0 + (jam * 60 + mnt) * MENIT
            info = {
                "cpu_persen": 0.08 + 0.04 * jam,
                "beban": [0.15 + 0.05 * jam, 0.12, 0.10],
                "ram_persen": 0.35 + 0.03 * jam,
                "ram_pakai": int((700 + 60 * jam) * 1024 * 1024),
                "ram_total": 2048 * 1024 * 1024,
                "disk_persen": 0.28,
            }
            assert log.catat_sumber_daya(info, waktu_us=ts, antrian=jam * 2, aliran_aktif=10 + jam) is True
    assert log.catat_sumber_daya(None) is False
    log.tutup()

    # Halaman Overview menampilkan ringkasan tren overhead + 2 grafik SVG + tombol Download CSV (tanpa inline style)
    h = c.get("/deteksi").get_data(as_text=True)
    assert "Resource Overhead Trend" in h and "6 samples" in h and "/deteksi/sumber-daya.csv" in h
    assert "VPS CPU usage trend (%)" in h and "VPS RAM usage trend (%)" in h
    assert 'style="' not in h

    # Verifikasi grafik.garis melewati celah None (tidak menarik garis turun ke 0% sebelum sampel tersedia)
    from penerima import grafik
    g_celah = grafik.garis([("18.00", None, "kosong"), ("19.00", None, "kosong"),
                            ("20.00", 20.0, "a"), ("21.00", 22.0, "b")],
                           tinggi=130, lebar=460, maks_tetap=100, satuan="%")
    assert g_celah["d"].count("M") == 1 and g_celah["d"].count("L") == 1
    assert g_celah["akhir"]["v"] == 22.0

    # Ekspor CSV mengembalikan UTF-8 BOM, header lengkap, dan 6 baris data + 1 header
    r_csv = c.get("/deteksi/sumber-daya.csv?rentang=24j")
    assert r_csv.status_code == 200 and "text/csv" in r_csv.content_type
    assert 'overhead-vps-24j.csv' in r_csv.headers.get("Content-Disposition", "")
    teks_csv = r_csv.get_data(as_text=True)
    assert teks_csv.startswith("\ufeffwaktu_wita,waktu_utc,cpu_persen,beban_1m,ram_persen,ram_pakai_mb")
    baris = [x for x in teks_csv.splitlines() if x.strip()]
    assert len(baris) == 7

    # Uji retensi buang_lama ikut memangkas sumber_daya yang kadaluarsa
    log2 = LogAnomali(db_deteksi)
    log2.buang_lama(hari=1, hari_aliran=1)
    sisa = log2.db.execute("SELECT COUNT(*) FROM sumber_daya").fetchone()[0]
    log2.tutup()
    assert sisa == 0


def test_ai_token_usage_multi_provider_dan_telegram(c, app_dasar, db_deteksi, tmp_path):
    from nids import asisten_ai, laporan

    asisten_ai._CACHE.clear()
    folder = tmp_path / "ai-token"
    folder.mkdir()
    path_ai = str(folder / "ai_konfig.json")
    path_usage_ext = str(folder / "ai_penggunaan_eksternal.jsonl")
    app_dasar.config["AI_CONFIG_PATH"] = path_ai
    app_dasar.config["AI_USAGE_EKSTERNAL_PATH"] = path_usage_ext

    def fake_ai(url, payload, headers):
        if "generativelanguage" in url:
            return {
                "candidates": [{"content": {"parts": [{"text": "Ringkasan Gemini akurat."}]}}],
                "usageMetadata": {"promptTokenCount": 420, "candidatesTokenCount": 180, "totalTokenCount": 600},
            }
        if "anthropic" in url:
            return {
                "content": [{"type": "text", "text": "Analisis Claude lengkap."}],
                "usage": {"input_tokens": 510, "output_tokens": 240},
            }
        return {
            "choices": [{"message": {"content": "Jawaban OpenAI untuk chat dashboard."}}],
            "usage": {"prompt_tokens": 800, "completion_tokens": 250, "total_tokens": 1050},
        }

    app_dasar.config["AI_TRANSPORT"] = fake_ai

    # Tambah 3 provider: OpenAI, Gemini, Anthropic
    for nama, prov, mod, key in (
        ("OpenAI Token", "openai", "gpt-4o-mini", "sk-tok-1111"),
        ("Gemini Token", "gemini", "gemini-2.5-flash", "AIzaTok2222"),
        ("Claude Token", "anthropic", "claude-3-5-haiku-latest", "sk-ant-3333"),
    ):
        assert c.post("/deteksi/ai", data={
            "csrf": csrf(c, "/deteksi/ai"), "aksi": "tambah",
            "nama": nama, "provider": prov, "model": mod, "api_key": key,
        }).status_code == 302

    profs = {p["nama"]: p["id"] for p in asisten_ai.daftar_aman(path_ai)["profil"]}

    # 1) Chat di dashboard (OpenAI -> 1,050 tokens)
    r_chat = c.post("/deteksi/ai", data={
        "csrf": csrf(c, "/deteksi/ai?tab=chat"), "aksi": "tanya",
        "profil_id": profs["OpenAI Token"], "pertanyaan": "Ringkas ancaman saat ini",
    })
    assert r_chat.status_code == 200
    h_chat = r_chat.get_data(as_text=True)
    assert "1,050 tokens this session" in h_chat
    assert "1,050 tokens (800 in · 250 out)" in h_chat
    assert 'style="' not in h_chat

    # 2) Analisis IP pakai Claude (750 tokens) + panggil ulang (cache -> 0 new tokens)
    r_ip1 = c.post("/deteksi/ip/" + PENYERANG + "/analisis-ai", data={
        "csrf": csrf(c, "/deteksi/ip/" + PENYERANG), "profil_id": profs["Claude Token"],
    })
    assert r_ip1.status_code == 200 and "750 tokens (510 in · 240 out)" in r_ip1.get_data(as_text=True)
    r_ip2 = c.post("/deteksi/ip/" + PENYERANG + "/analisis-ai", data={
        "csrf": csrf(c, "/deteksi/ip/" + PENYERANG), "profil_id": profs["Claude Token"],
    })
    assert r_ip2.status_code == 200 and "cached · 0 new tokens" in r_ip2.get_data(as_text=True)

    # 3) Pemanggilan via Telegram Bot (tetap bahasa Indonesia! aktifkan Gemini -> 600 token) masuk ke antrean eksternal & tersinkron ke dashboard
    asisten_ai.aktifkan_profil(path_ai, profs["Gemini Token"])
    teks_tg = laporan.aksi_ai_telegram(
        "tanya", "Apakah ada port scan?", db_deteksi, path_ai=path_ai,
        transport=fake_ai, path_usage=path_usage_ext, aktor="telegram (@admin)",
    )
    assert "600 token (420 in · 180 out)" in teks_tg

    # Total kumulatif di sub-tab Token Usage = 1050 + 750 + 600 = 2,400 tokens!
    h_usage = c.get("/deteksi/ai?tab=usage").get_data(as_text=True)
    assert "AI Token Usage" in h_usage and 'style="' not in h_usage
    assert "2,400" in h_usage and "OpenAI Token" in h_usage and "Claude Token" in h_usage and "Gemini Token" in h_usage


def test_organisasi_branding_dan_zona_waktu(c, app_dasar):
    import io

    # Awalnya memakai wordmark ASUNA teks murni & belum ada logo kustom
    assert c.get("/branding/logo").status_code == 404
    h0 = c.get("/pengguna?tab=branding").get_data(as_text=True)
    assert "Organization &amp; Branding" in h0 and "asuna-mark-ikon" not in h0 and 'style="' not in h0
    assert "Self-Hosted" not in h0 and "Dashboard Font" not in h0
    assert "Anomaly Surveillance &amp; Network Alerts" in h0

    # Admin mengubah nama organisasi, tagline, zona waktu -> WIB, dan unggah logo PNG valid
    png_min = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
               b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
               b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82")
    r_up = c.post("/pengaturan/organisasi", data={
        "csrf": csrf(c, "/pengguna?tab=branding"),
        "nama_organisasi": "PT Contoh Nusantara",
        "tagline_organisasi": "VPS Security Shield",
        "zona_waktu": "WIB",
        "logo": (io.BytesIO(png_min), "logo.png"),
    }, content_type="multipart/form-data")
    assert r_up.status_code == 302 and "tab=branding" in r_up.headers["Location"]

    # Logo kustom dapat diakses publik (halaman login) & header/footer mencerminkan organisasi + WIB
    r_logo = app_dasar.test_client().get("/branding/logo")
    assert r_logo.status_code == 200 and r_logo.mimetype == "image/png"
    h_login = app_dasar.test_client().get("/login").get_data(as_text=True)
    assert "PT Contoh Nusantara" in h_login and "/branding/logo" in h_login
    h_dash = c.get("/deteksi").get_data(as_text=True)
    assert "PT Contoh Nusantara" in h_dash and "WIB (UTC+7)" in h_dash and 'style="' not in h_dash
    assert "PENGATURAN_ORG" in c.get("/audit").get_data(as_text=True)

    # Hapus logo kustom -> kembali ke logo teks ASUNA
    r_rm = c.post("/pengaturan/organisasi", data={
        "csrf": csrf(c, "/pengguna"),
        "nama_organisasi": "",
        "tagline_organisasi": "Anomaly Detection",
        "zona_waktu": "WITA",
        "hapus_logo": "1",
    })
    assert r_rm.status_code == 302
    assert c.get("/branding/logo").status_code == 404
    h_back = c.get("/deteksi").get_data(as_text=True)
    assert "asuna-wordmark" in h_back

    # Pemantau (viewer) ditolak mengubah branding
    v = app_dasar.test_client()
    masuk(v, "paktut", "sandi-paktut-123")
    assert v.post("/pengaturan/organisasi", data={
        "csrf": csrf(v, "/deteksi"), "nama_organisasi": "Ilegal",
    }).status_code == 403


def test_ai_chat_konteks_modular_blokir_model_rekaman(c, app_dasar, db_deteksi, tmp_path):
    from nids import asisten_ai, blokir as daftar_blokir, laporan

    folder = tmp_path / "ai-ctx"
    folder.mkdir()
    path_ai = str(folder / "ai_konfig.json")
    path_blk = str(folder / "ip_diblokir.json")
    path_blk_st = str(folder / "ip_diblokir_status.json")
    app_dasar.config["AI_CONFIG_PATH"] = path_ai
    app_dasar.config["BLOKIR_PATH"] = path_blk
    app_dasar.config["BLOKIR_STATUS_PATH"] = path_blk_st

    daftar_blokir.tambah(path_blk, PENYERANG, durasi="24j", keterangan="port scan uji", oleh="satria")
    captured = []

    def fake_ai(url, payload, headers, method="POST"):
        if method == "GET":
            return {"data": [{"id": "gpt-4o"}]}
        captured.append(payload)
        return {
            "choices": [{"message": {"content": "Terblokir: " + PENYERANG}}],
            "usage": {"prompt_tokens": 500, "completion_tokens": 80, "total_tokens": 580},
        }

    app_dasar.config["AI_TRANSPORT"] = fake_ai
    asisten_ai.tambah_profil(path_ai, nama="OpenAI Ctx", provider="openai", model="gpt-4o",
                             api_key="sk-ctx-secret-999", oleh="satria", jadikan_aktif=True, transport=fake_ai)

    # 1) Default checkboxes: Anomalies + Blocked IPs + Models (tanpa Near-Threshold / Traffic Logs / Server)
    h_page = c.get("/deteksi/ai?tab=chat").get_data(as_text=True)
    assert "Context shared with AI" in h_page and "Blocked IPs &amp; Firewall" in h_page and 'style="' not in h_page
    r1 = c.post("/deteksi/ai", data={
        "csrf": csrf(c, "/deteksi/ai?tab=chat"), "aksi": "tanya",
        "konteks_dikirim": "1", "konteks": ["anomali", "blokir", "model"],
        "pertanyaan": "Sebutkan IP yang diblokir dan ambang model aktif",
    })
    assert r1.status_code == 200
    sys1 = captured[-1]["messages"][0]["content"]
    assert PENYERANG + "/32" in sys1 and "port scan uji" in sys1
    assert '"model_deteksi"' in sys1 and '"ambang_skor": 0.7' in sys1
    assert '"hampir_anomali"' not in sys1 and '"traffic_logs"' not in sys1 and '"kesehatan_server"' not in sys1
    assert "sk-ctx-secret-999" not in sys1

    # 2) Centang semua 6 konteks -> hampir_anomali (NYARIS), traffic_logs, dan kesehatan_server ikut terkirim
    r2 = c.post("/deteksi/ai", data={
        "csrf": csrf(c, "/deteksi/ai?tab=chat"), "aksi": "tanya",
        "konteks_dikirim": "1", "konteks": ["anomali", "blokir", "model", "hampir", "rekaman", "server"],
        "pertanyaan": "Cek hampir anomali, traffic logs, dan kesehatan server",
    })
    assert r2.status_code == 200
    sys2 = captured[-1]["messages"][0]["content"]
    assert '"hampir_anomali"' in sys2 and NYARIS in sys2
    assert '"traffic_logs"' in sys2 and '"kesehatan_server"' in sys2

    # 3) Hanya centang 'anomali' -> ip_diblokir & model_deteksi tidak dikirim (hemat token!)
    r3 = c.post("/deteksi/ai", data={
        "csrf": csrf(c, "/deteksi/ai?tab=chat"), "aksi": "tanya",
        "konteks_dikirim": "1", "konteks": ["anomali"],
        "pertanyaan": "Ringkas anomali saja",
    })
    assert r3.status_code == 200
    sys3 = captured[-1]["messages"][0]["content"]
    assert '"ringkasan_anomali"' in sys3 and '"ip_diblokir"' not in sys3 and '"model_deteksi"' not in sys3

    # 4) Telegram /tanya juga otomatis menerima daftar IP diblokir
    laporan.aksi_ai_telegram("tanya", "IP apa saja yang diblokir?", db_deteksi, path_ai=path_ai,
                             path_blokir=path_blk, transport=fake_ai)
    sys_tg = captured[-1]["messages"][0]["content"]
    assert PENYERANG + "/32" in sys_tg and '"ip_diblokir"' in sys_tg


def test_nama_versi_model_semantik_dan_pembersihan_ui(c, app_dasar, db_deteksi, tmp_path):
    from nids import katalog_model

    kat_dir = str(tmp_path / "katalog_ui")
    os.makedirs(kat_dir)
    app_dasar.config["MODEL_DIR"] = kat_dir
    dummy_joblib = os.path.join(kat_dir, "m20261208-133959-680.joblib")
    with open(dummy_joblib, "wb") as f:
        f.write(b"dummy")
    ringkas = {
        "versi": "m20261208-133959-680",
        "jendela_detik": 300,
        "mode": "A+C",
        "A": {"ambang": 0.7, "contamination": 0.001, "jumlah_fitur": 68},
        "C": {"ambang": 0.65, "contamination": 0.0075, "jumlah_fitur": 7},
    }
    katalog_model.daftar_dari_file(kat_dir, dummy_joblib, ringkas, oleh="sistem", aktifkan=True)

    # Awalnya tampil sebagai ASUNA Dual-IF & v1.0 pada Overview maupun Models
    h_ov = c.get("/deteksi").get_data(as_text=True)
    assert "ASUNA Dual-IF" in h_ov and "v1.0" in h_ov
    h_mod = c.get("/deteksi/model").get_data(as_text=True)
    assert "ASUNA Dual-IF" in h_mod and "v1.0" in h_mod and "Model Name &amp; Version" in h_mod

    # Admin mengubah nama model & versi menjadi ASUNA Core + v2.1 (input '2.1' -> 'v2.1')
    r_upd = c.post("/deteksi/model", data={
        "csrf": csrf(c, "/deteksi/model"),
        "aksi": "nama",
        "tab": "overview",
        "versi": "m20261208-133959-680",
        "nama": "ASUNA Core",
        "versi_label": "2.1",
    })
    assert r_upd.status_code == 302
    assert "ASUNA Core" in c.get("/deteksi").get_data(as_text=True)
    assert "v2.1" in c.get("/deteksi/model").get_data(as_text=True)

    # Verifikasi pembersihan UI (Gambar 3, 4, 5)
    h_rev = c.get("/deteksi/umpan-balik").get_data(as_text=True)
    assert "alur-ringkas" not in h_rev and "safe limits IF-Flow" not in h_rev
    h_usage = c.get("/deteksi/ai?tab=usage").get_data(as_text=True)
    assert "Chat · Summary · IP Analysis · Telegram" not in h_usage
    h_brand = c.get("/pengguna?tab=branding").get_data(as_text=True)
    assert "PT Hotdog Water Sport" not in h_brand and "Acme Cloud Corp" in h_brand


def test_live_traffic_api_dan_markup(c, app_dasar, tmp_path):
    # 1) Tanpa login -> redirect ke /login
    anon = app_dasar.test_client()
    assert anon.get("/deteksi/api/live-traffic").status_code == 302

    # 2) Markup Overview menyertakan kontrol Live 5m / Live 1h tanpa inline style
    h = c.get("/deteksi").get_data(as_text=True)
    assert "data-live-traffic" in h and "Live 5m" in h and "Live 1h" in h and 'style="' not in h

    # 3) Endpoint live 5m (60 bucket x 5 detik) dan 1j (60 bucket x 1 menit)
    r5 = c.get("/deteksi/api/live-traffic?jendela=5m")
    assert r5.status_code == 200 and "no-store" in r5.headers.get("Cache-Control", "")
    d5 = r5.get_json()
    assert d5["jendela"] == "5m" and len(d5["g_aliran"]["sasaran"]) == 60 and len(d5["g_anomali"]["sasaran"]) == 60
    assert d5["total_aliran"] >= 1 and d5["diperbarui"] and d5["zona"]

    r1 = c.get("/deteksi/api/live-traffic?jendela=1j")
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["jendela"] == "1j" and len(d1["g_aliran"]["sasaran"]) == 60 and d1["total_aliran"] >= 1

    # 4) Bila log deteksi belum tersedia -> 404 JSON
    lama_db = app_dasar.config["DETEKSI_DB"]
    app_dasar.config["DETEKSI_DB"] = str(tmp_path / "hilang.db")
    try:
        assert c.get("/deteksi/api/live-traffic").status_code == 404
    finally:
        app_dasar.config["DETEKSI_DB"] = lama_db


def test_pengaturan_notifikasi_telegram_dashboard(c, app_dasar, tmp_path):
    from penerima import db as pdb

    tg_path = str(tmp_path / "telegram_konfig.json")
    app_dasar.config["TELEGRAM_CONFIG_PATH"] = tg_path
    tok_rahasia = "8123456789:AAH_rahasia_dashboard_token_xyz"
    chat_det = "777888999"
    sent = []

    def fake_api(tok, metode, params=None, batas_waktu=12):
        assert tok == tok_rahasia
        if metode == "getMe":
            return {"ok": True, "result": {"username": "asuna_corp_bot", "first_name": "ASUNA Corp"}}
        if metode == "getUpdates":
            return {"ok": True, "result": [
                {"update_id": 10, "message": {"chat": {"id": int(chat_det), "type": "private", "first_name": "Budi"}}},
                {"update_id": 11, "message": {"chat": {"id": -1001122334455, "type": "supergroup", "title": "SOC Ops"}}},
            ]}
        raise AssertionError(metode)

    def fake_send(tok, cid, teks):
        sent.append((tok, cid, teks))
        return True, 1761800000, None

    app_dasar.config["TELEGRAM_API_FN"] = fake_api
    app_dasar.config["TELEGRAM_SEND_FN"] = fake_send

    # 1) Tab Notifications tampil bersih (sensor fixture punya telegram='aktif' -> Active · Server Env)
    h0 = c.get("/pengguna?tab=notifications").get_data(as_text=True)
    assert "Telegram Notifications" in h0 and "Active · Server Env" in h0 and 'style="' not in h0
    assert "Detect Chat ID" in h0 and "Send Test Alert" in h0

    # 2) Detect Chat ID -> memverifikasi bot, menyimpan token tersamarkan, dan menampilkan daftar chat
    r_det = c.post("/pengaturan/telegram", data={
        "csrf": csrf(c, "/pengguna?tab=notifications"),
        "aksi": "deteksi",
        "bot_token": tok_rahasia,
        "aktif": "1",
    }, follow_redirects=True)
    h_det = r_det.get_data(as_text=True)
    assert r_det.status_code == 200
    assert "@asuna_corp_bot" in h_det and "SOC Ops" in h_det and chat_det in h_det
    assert tok_rahasia not in h_det           # token mentah TIDAK BOLEH pernah muncul di HTML

    # 3) Save Settings dengan token kosong -> tetap mempertahankan token tersimpan
    r_save = c.post("/pengaturan/telegram", data={
        "csrf": csrf(c, "/pengguna?tab=notifications"),
        "aksi": "simpan",
        "bot_token": "",
        "chat_id": chat_det,
        "nama_server": "Acme Prod VPS",
        "jeda_menit": "5",
        "min_aliran": "2",
        "aktif": "1",
    }, follow_redirects=True)
    h_save = r_save.get_data(as_text=True)
    assert r_save.status_code == 200 and "Connected · Dashboard" in h_save and tok_rahasia not in h_save
    with open(tg_path, encoding="utf-8") as f:
        saved = json.load(f)
    assert saved["token"] == tok_rahasia and saved["chat_id"] == chat_det and saved["jeda_detik"] == 300

    # 4) Send Test Alert menggunakan kredensial tersimpan (tanpa perlu mengetik token lagi)
    r_uji = c.post("/pengaturan/telegram", data={
        "csrf": csrf(c, "/pengguna?tab=notifications"),
        "aksi": "uji",
    }, follow_redirects=True)
    h_uji = r_uji.get_data(as_text=True)
    assert r_uji.status_code == 200 and "Test alert delivered to Chat ID " + chat_det in h_uji
    assert len(sent) == 1 and sent[0][0] == tok_rahasia and "Acme Prod VPS" in sent[0][2]

    # 5) Audit log mencatat aksi Telegram dengan sumber Web Dashboard & tanpa token mentah
    with app_dasar.app_context():
        rows_audit = pdb.koneksi().execute(
            "SELECT jenis, keterangan FROM audit WHERE jenis IN ('TELEGRAM_KONFIG', 'TELEGRAM_UJI')"
        ).fetchall()
    jenis_set = {r["jenis"] for r in rows_audit}
    assert "TELEGRAM_KONFIG" in jenis_set and "TELEGRAM_UJI" in jenis_set
    assert all(tok_rahasia not in (r["keterangan"] or "") for r in rows_audit)

    # 6) Analis / viewer tidak boleh mengubah konfigurasi Telegram (403)
    with app_dasar.app_context():
        from werkzeug.security import generate_password_hash
        con = pdb.koneksi()
        con.execute(
            "INSERT INTO pengguna(username, hash_sandi, peran, aktif, wajib_ganti_sandi, dibuat_utc) "
            "VALUES ('analis_tg', ?, 'analis', 1, 0, '2026-01-01T00:00:00Z')",
            (generate_password_hash("sandi-analis-123"),),
        )
        con.commit()
    ka = app_dasar.test_client()
    masuk(ka, "analis_tg", "sandi-analis-123")
    r_forbid = ka.post("/pengaturan/telegram", data={"csrf": csrf(ka, "/deteksi"), "aksi": "simpan"})
    assert r_forbid.status_code == 403

    # 7) Clear Saved Token mengosongkan kredensial dashboard
    r_clr = c.post("/pengaturan/telegram", data={
        "csrf": csrf(c, "/pengguna?tab=notifications"),
        "aksi": "hapus",
    }, follow_redirects=True)
    assert r_clr.status_code == 200 and "Saved dashboard Telegram credentials cleared" in r_clr.get_data(as_text=True)


def test_tampilan_navbar_dan_akses_per_peran(c, app_dasar):
    """Admin, Analyst, dan Viewer hanya melihat menu & fitur sesuai kapabilitas masing-masing."""
    from werkzeug.security import generate_password_hash
    from penerima import db as pdb

    with app_dasar.app_context():
        con = pdb.koneksi()
        con.execute(
            "INSERT INTO pengguna(username, nama, hash_sandi, peran, aktif, wajib_ganti_sandi, dibuat_utc) "
            "VALUES ('analis_ui', 'Analis Uji', ?, 'analis', 1, 0, '2026-01-01T00:00:00Z')",
            (generate_password_hash("sandi-analis-ui-123"),),
        )
        con.commit()

    # 1) Administrator melihat seluruh menu (termasuk Settings, Notifications, API Connections, Review, Capture Control)
    h_adm = c.get("/deteksi").get_data(as_text=True)
    for item in ("Overview &amp; Mode", "Catalog &amp; Upload", ">Review<", "AI Assistant", "API Connections", "Settings", "Notifications"):
        assert item in h_adm
    assert "Traffic Capture Control" in c.get("/rekaman").get_data(as_text=True)

    # 2) Analyst: boleh Review & AI Chat/Usage, TETAPI tidak melihat API Connections, Settings, atau Upload/Capture
    ka = app_dasar.test_client()
    masuk(ka, "analis_ui", "sandi-analis-ui-123")
    h_an = ka.get("/deteksi").get_data(as_text=True)
    assert ">Review<" in h_an and "AI Assistant" in h_an and "AI Chat" in h_an and "Token Usage" in h_an
    assert "API Connections" not in h_an and "Settings" not in h_an and "Catalog &amp; Upload" not in h_an
    assert 'style="' not in h_an
    # Akses langsung ?tab=connections oleh Analyst diarahkan kembali ke AI Chat
    r_an_conn = ka.get("/deteksi/ai?tab=connections")
    assert r_an_conn.status_code == 302 and "tab=chat" in r_an_conn.headers["Location"]
    h_an_ai = ka.get("/deteksi/ai?tab=chat").get_data(as_text=True)
    assert "AI Chat" in h_an_ai and "API Connections" not in h_an_ai
    assert "Traffic Capture Control" not in ka.get("/rekaman").get_data(as_text=True)

    # 3) Viewer: mode baca-saja bersih — TANPA Audit Log, TANPA Near-Threshold, TANPA AI Assistant, TANPA Review, TANPA Settings, TANPA Capture Control
    kv = app_dasar.test_client()
    masuk(kv, "paktut", "sandi-paktut-123")
    h_vw = kv.get("/deteksi").get_data(as_text=True)
    assert "Overview" in h_vw and "Anomalies" in h_vw and "Models" in h_vw and "Blocked IPs" in h_vw and "Traffic Logs" in h_vw
    assert "AI Assistant" not in h_vw and "/deteksi/ai" not in h_vw
    assert "/deteksi/umpan-balik" not in h_vw and "Settings" not in h_vw and "Catalog &amp; Upload" not in h_vw
    assert "Audit Log" not in h_vw and 'href="/audit"' not in h_vw
    assert "Near-Threshold" not in h_vw and "/deteksi/hampir" not in h_vw
    assert 'style="' not in h_vw
    assert kv.get("/deteksi/ai").status_code == 403
    assert kv.get("/audit").status_code == 403
    h_vw_hampir = kv.get("/deteksi/hampir").get_data(as_text=True)
    assert "<th>Actions</th>" not in h_vw_hampir and "Review →" not in h_vw_hampir
    assert "Traffic Capture Control" not in kv.get("/rekaman").get_data(as_text=True)
