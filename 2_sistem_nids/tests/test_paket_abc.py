# -*- coding: utf-8 -*-
"""Uji Paket A (impor & validasi .joblib), Paket B (kendali rekam), dan Paket C (Multi-AI + Telegram)."""
import bz2
import gzip
import hashlib
import io
import lzma
import os
import pickle
import stat
import sys
import tarfile
import zipfile
from types import SimpleNamespace

import joblib
import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import impor_model                                        # noqa: E402
import rekam_kendali as rk_worker                         # noqa: E402
from nids import asisten_ai, katalog_model                # noqa: E402
from nids import rekam_kendali as rk                      # noqa: E402
from nids.agregasi import FITUR_AGREGASI                  # noqa: E402
from nids.aliran import FITUR                             # noqa: E402
from nids.laporan import aksi_ai_telegram                 # noqa: E402
from nids.log_anomali import LogAnomali                   # noqa: E402
from nids.model import ModelDeteksi, latih                # noqa: E402


def _df_latih(seed=7, n=260):
    rng = np.random.default_rng(seed)
    data = {k: rng.normal(10.0, 2.0, size=n) for k in FITUR}
    for k in FITUR_AGREGASI:
        data[k] = rng.normal(2.0, 0.5, size=n)
    return pd.DataFrame(data)


def _sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


# ------------------------------------------------------------------ Paket A: impor & smoke-test .joblib
def test_impor_model_valid_dan_tolak_tidak_sah(tmp_path):
    kat = str(tmp_path / "model")
    masuk = katalog_model.dir_masuk(kat)
    os.makedirs(masuk, exist_ok=True)

    # Daftarkan model awal terlebih dahulu
    p0 = str(tmp_path / "awal.joblib")
    paket0 = latih(_df_latih(seed=1), info={"versi": "v-awal"})
    joblib.dump(paket0, p0)
    katalog_model.pastikan_awal(kat, p0, ModelDeteksi(paket0).ringkas())

    # 1) Unggah model baru yang valid dengan SHA-256 cocok
    p_baru = os.path.join(masuk, "upload_ok.joblib")
    paket1 = latih(_df_latih(seed=2), info={"versi": "v-eksp-2"})
    joblib.dump(paket1, p_baru)
    sha1 = _sha(p_baru)
    katalog_model.antre_impor(kat, "upload_ok.joblib", sha1, nama="Eksperimen Bagus",
                              alasan="uji valid", oleh="satria", sha_diharapkan=sha1, aktifkan=False)
    st = impor_model.validasi_dan_impor(kat)
    assert st["status"] == "berhasil" and st["versi"] == "v-eksp-2"
    assert not os.path.exists(p_baru)                                   # berkas masuk dibersihkan
    d = katalog_model.baca(kat)
    assert d["aktif"] == "v-awal"                                       # tidak langsung menimpa aktif
    assert katalog_model.cari(d, "v-eksp-2")["nama"] == "Eksperimen Bagus"

    # 2) Tolak SHA-256 tidak cocok
    p_sha = os.path.join(masuk, "upload_sha.joblib")
    joblib.dump(paket1, p_sha)
    katalog_model.antre_impor(kat, "upload_sha.joblib", _sha(p_sha), oleh="satria", sha_diharapkan="0" * 64)
    st_sha = impor_model.validasi_dan_impor(kat)
    assert st_sha["status"] == "gagal" and "SHA-256 checksum mismatch" in st_sha["pesan"]
    assert not os.path.exists(p_sha)

    # 3) Tolak berkas rusak / bukan joblib
    p_rusak = os.path.join(masuk, "rusak.joblib")
    open(p_rusak, "wb").write(b"bukan berkas joblib")
    katalog_model.antre_impor(kat, "rusak.joblib", _sha(p_rusak), oleh="satria")
    st_rusak = impor_model.validasi_dan_impor(kat)
    assert st_rusak["status"] == "gagal" and "Failed to load" in st_rusak["pesan"]
    assert katalog_model.baca(kat)["aktif"] == "v-awal"                 # model aktif tetap aman


def test_impor_model_multiformat_dan_keamanan(tmp_path, monkeypatch):
    kat = str(tmp_path / "model_mf")
    masuk = katalog_model.dir_masuk(kat)
    os.makedirs(masuk, exist_ok=True)

    p0 = str(tmp_path / "awal.joblib")
    paket0 = latih(_df_latih(seed=1), info={"versi": "v-awal"})
    joblib.dump(paket0, p0)
    katalog_model.pastikan_awal(kat, p0, ModelDeteksi(paket0).ringkas())

    def enqueue_and_import(filename, writer, nama="", ext_expected=""):
        p = os.path.join(masuk, filename)
        writer(p)
        katalog_model.antre_impor(kat, filename, _sha(p), nama=nama or filename, oleh="satria")
        st = impor_model.validasi_dan_impor(kat)
        assert st["status"] == "berhasil", (filename, st)
        assert not os.path.exists(p)
        ent = katalog_model.cari(katalog_model.baca(kat), st["versi"])
        assert ent["berkas"].endswith(".joblib")
        assert os.path.exists(os.path.join(kat, ent["berkas"]))
        assert ent.get("format_unggah") == ext_expected
        # File terkanonisasi tetap bisa dimuat oleh deteksi.py (ModelDeteksi.muat)
        assert ModelDeteksi.muat(os.path.join(kat, ent["berkas"])).versi == ent["versi"]

    # 1) Pickle / Sav / Compressed (.pkl, .sav, .joblib.gz, .bz2, .xz)
    def write_pkl(p, seed, versi):
        with open(p, "wb") as f:
            pickle.dump(latih(_df_latih(seed=seed), info={"versi": versi}), f)

    def write_jgz(p):
        with gzip.open(p, "wb") as gf:
            joblib.dump(latih(_df_latih(seed=5), info={"versi": "v-jgz"}), gf)

    def write_bz2(p):
        with bz2.open(p, "wb") as bf:
            bf.write(pickle.dumps(latih(_df_latih(seed=6), info={"versi": "v-bz2"})))

    def write_xz(p):
        with lzma.open(p, "wb") as xf:
            xf.write(pickle.dumps(latih(_df_latih(seed=7), info={"versi": "v-xz"})))

    enqueue_and_import("m_pkl.pkl", lambda p: write_pkl(p, 3, "v-pkl"), ext_expected="pkl")
    enqueue_and_import("m_sav.sav", lambda p: write_pkl(p, 4, "v-sav"), ext_expected="sav")
    enqueue_and_import("m_jgz.joblib.gz", write_jgz, ext_expected="joblib.gz")
    enqueue_and_import("m_bz2.bz2", write_bz2, ext_expected="bz2")
    enqueue_and_import("m_xz.xz", write_xz, ext_expected="xz")

    # 2) ZIP archive (1 model + metadata README + sampah __MACOSX diabaikan)
    def write_zip(p):
        raw_pkl = pickle.dumps(latih(_df_latih(seed=8), info={"versi": "v-zip"}))
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("README.txt", b"model documentation")
            zf.writestr("__MACOSX/._model.pkl", b"appledouble")
            zf.writestr("bundle/asuna_dual_if.pkl", raw_pkl)

    enqueue_and_import("m_bundle.zip", write_zip, ext_expected="zip")

    # 3) TAR.GZ archive
    def write_tar(p):
        buf = io.BytesIO()
        joblib.dump(latih(_df_latih(seed=9), info={"versi": "v-tar"}), buf)
        raw = buf.getvalue()
        with tarfile.open(p, "w:gz") as tf:
            ti = tarfile.TarInfo("package/model.joblib")
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))

    enqueue_and_import("m_tar.tar.gz", write_tar, ext_expected="tar.gz")

    # 4) Tolak dict non Dual-IF (tanpa A & C) dan model tunggal sklearn tanpa wrapper A/C
    p_non = os.path.join(masuk, "not_dual.pkl")
    with open(p_non, "wb") as f:
        pickle.dump({"state_dict": [1, 2, 3]}, f)
    katalog_model.antre_impor(kat, "not_dual.pkl", _sha(p_non), oleh="satria")
    st_non = impor_model.validasi_dan_impor(kat)
    assert st_non["status"] == "gagal" and "FlowGuard Dual-IF" in st_non["pesan"]

    from sklearn.ensemble import IsolationForest
    p_bare = os.path.join(masuk, "bare_if.pkl")
    with open(p_bare, "wb") as f:
        pickle.dump(IsolationForest(random_state=1).fit(np.ones((20, 16))), f)
    katalog_model.antre_impor(kat, "bare_if.pkl", _sha(p_bare), oleh="satria")
    st_bare = impor_model.validasi_dan_impor(kat)
    assert st_bare["status"] == "gagal" and "IsolationForest (16 features)" in st_bare["pesan"] and "FlowGuard" in st_bare["pesan"]

    # 5) Tolak ZIP path traversal & symlink & >1 model
    p_trav = os.path.join(masuk, "trav.zip")
    with zipfile.ZipFile(p_trav, "w") as zf:
        zf.writestr("../../evil.pkl", b"x")
    katalog_model.antre_impor(kat, "trav.zip", _sha(p_trav), oleh="satria")
    st_trav = impor_model.validasi_dan_impor(kat)
    assert st_trav["status"] == "gagal" and "unsafe path" in st_trav["pesan"].lower()

    p_sym = os.path.join(masuk, "sym.zip")
    with zipfile.ZipFile(p_sym, "w") as zf:
        zi = zipfile.ZipInfo("link.pkl")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    katalog_model.antre_impor(kat, "sym.zip", _sha(p_sym), oleh="satria")
    st_sym = impor_model.validasi_dan_impor(kat)
    assert st_sym["status"] == "gagal" and "symlink" in st_sym["pesan"].lower()

    # 6) Anti zip-bomb / gzip-bomb limit
    monkeypatch.setattr(katalog_model, "MAKS_UKURAN_DEKOMPRESI", 2048)
    p_bomb = os.path.join(masuk, "bomb.gz")
    with gzip.open(p_bomb, "wb") as gf:
        gf.write(b"A" * 8192)
    katalog_model.antre_impor(kat, "bomb.gz", _sha(p_bomb), oleh="satria")
    st_bomb = impor_model.validasi_dan_impor(kat)
    assert st_bomb["status"] == "gagal" and "exceed" in st_bomb["pesan"].lower()


# ------------------------------------------------------------------ Paket B: kendali rekam
def test_rekam_kendali_mulai_berhenti_dan_autostop(tmp_path):
    p_cmd = str(tmp_path / "rekam_perintah.json")
    p_st = str(tmp_path / "rekam_status.json")
    state = {"aktif": False, "aksi_log": []}

    def fake_sys(*args):
        state["aksi_log"].append(args)
        if args == ("start", rk_worker.RECORDER_UNIT):
            state["aktif"] = True
        elif args == ("stop", rk_worker.RECORDER_UNIT):
            state["aktif"] = False
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    t0 = 1_761_800_000.0
    rk.minta_mulai(p_cmd, durasi="1j", oleh="satria", catatan="hari ramai", kini=t0)
    st = rk_worker.sinkron(p_cmd, p_st, kini=t0, cek_aktif=lambda: state["aktif"],
                           cek_terpasang=lambda: True, jalankan=fake_sys)
    assert st["aktif"] is True and st["durasi_label"] == "1 jam" and st["batas_utc"] is not None

    # Lewat 1 jam + 10 detik -> auto-stop dan memicu traffic-uploader
    st2 = rk_worker.sinkron(p_cmd, p_st, kini=t0 + 3610, cek_aktif=lambda: state["aktif"],
                            cek_terpasang=lambda: True, jalankan=fake_sys)
    assert st2["aktif"] is False and "otomatis" in st2["pesan"]
    assert ("start", "--no-block", rk_worker.UPLOADER_UNIT) in state["aksi_log"]

    # Mulai lagi lalu hentikan manual
    rk.minta_mulai(p_cmd, durasi="terus", oleh="satria", kini=t0 + 4000)
    rk_worker.sinkron(p_cmd, p_st, kini=t0 + 4000, cek_aktif=lambda: state["aktif"],
                      cek_terpasang=lambda: True, jalankan=fake_sys)
    assert state["aktif"] is True
    rk.minta_berhenti(p_cmd, oleh="satria", kini=t0 + 4050)
    st3 = rk_worker.sinkron(p_cmd, p_st, kini=t0 + 4050, cek_aktif=lambda: state["aktif"],
                            cek_terpasang=lambda: True, jalankan=fake_sys)
    assert st3["aktif"] is False and "dihentikan" in st3["pesan"]


# ------------------------------------------------------------------ Paket C: Multi-AI + Telegram
def test_multi_ai_provider_validasi_cache_dan_telegram(tmp_path):
    p_ai = str(tmp_path / "ai_konfig.json")
    asisten_ai._CACHE.clear()

    # Validasi SSRF & HTTPS
    with pytest.raises(ValueError):
        asisten_ai.tambah_profil(p_ai, "Buruk", "openai_compat", "m", api_key="k",
                                 base_url="http://169.254.169.254/latest/meta-data")
    with pytest.raises(ValueError):
        asisten_ai.tambah_profil(p_ai, "HTTP Luar", "openai_compat", "m", api_key="k",
                                 base_url="http://api.contoh.example/v1")

    # Tambah > 1 profil AI (OpenAI, Gemini, Anthropic, plus Ollama lokal tanpa key)
    p1 = asisten_ai.tambah_profil(p_ai, "OpenAI Utama", "openai", "gpt-4o-mini",
                                  api_key="sk-test-1234567890", oleh="satria", jadikan_aktif=True)
    p2 = asisten_ai.tambah_profil(p_ai, "Gemini Cadangan", "gemini", "gemini-2.5-flash",
                                  api_key="AIzaSyTestKey1234", oleh="satria")
    p3 = asisten_ai.tambah_profil(p_ai, "Claude Analis", "anthropic", "claude-3-5-haiku-latest",
                                  api_key="sk-ant-test9999", oleh="satria")
    asisten_ai.tambah_profil(p_ai, "Ollama Lokal", "openai_compat", "llama3.2",
                             base_url="http://127.0.0.1:11434/v1", oleh="satria")

    aman = asisten_ai.daftar_aman(p_ai)
    assert len(aman["profil"]) == 4 and aman["aktif"] == p1["id"]
    for item in aman["profil"]:
        assert "api_key" not in item
        assert "1234567890" not in item["kunci_samar"]

    panggilan = []

    def fake_http(url, payload, headers):
        panggilan.append((url, payload, headers))
        if "generativelanguage" in url:
            return {"candidates": [{"content": {"parts": [{"text": "Ringkasan Gemini OK"}]}}]}
        if "anthropic" in url:
            return {"content": [{"type": "text", "text": "Ringkasan Claude OK"}]}
        return {"choices": [{"message": {"content": "Ringkasan OpenAI OK"}}]}

    # Uji 3 format provider berbeda
    assert asisten_ai.uji_profil(p_ai, p1["id"], transport=fake_http)["balasan"] == "Ringkasan OpenAI OK"
    assert asisten_ai.uji_profil(p_ai, p2["id"], transport=fake_http)["balasan"] == "Ringkasan Gemini OK"
    assert asisten_ai.uji_profil(p_ai, p3["id"], transport=fake_http)["balasan"] == "Ringkasan Claude OK"

    # Buat deteksi.db kecil untuk uji analisis IP, ringkasan, cache, dan bot Telegram
    db_path = str(tmp_path / "deteksi.db")
    log = LogAnomali(db_path)
    log.catat_model({"versi": "v1", "jendela_detik": 300,
                     "A": {"ambang": 0.7, "contamination": 0.001, "kuantil": [[0.0, 0.1], [1.0, 0.9]]},
                     "C": {"ambang": 0.6, "contamination": 0.01, "kuantil": [[0.0, 0.1], [1.0, 0.9]]}})
    f = {"Waktu Selesai": 1_761_800_000_000_000, "_mulai_us": 1_761_799_999_000_000, "Flow Duration": 1000,
         "Source IP": "203.0.113.77", "Source Port": 40000, "Destination IP": "192.0.2.10", "Destination Port": 22,
         "Protocol": 6, "Total Fwd Packets": 4, "Total Backward Packets": 1, "agg_ip_aliran": 35,
         "agg_ip_port_unik": 1, "agg_ip_rasio_gagal": 0.9, "agg_ip_aliran_ssh": 35,
         "agg_s24_ip_unik": 1, "agg_s24_aliran": 35, "agg_s24_port_unik": 1}
    log.catat([f], [(0.45, 0.88, "C")], SimpleNamespace(A=SimpleNamespace(ambang=0.7), C=SimpleNamespace(ambang=0.6)),
              waktu_log_us="selesai")
    log.tutup()

    # Bot Telegram: /ai, /analisis (1st live, 2nd cached!), /ringkasai, /tanya, ganti AI aktif
    t_list = aksi_ai_telegram("ai", "", db_path, path_ai=p_ai, transport=fake_http)
    assert "OpenAI Utama" in t_list and "Gemini Cadangan" in t_list

    n_sebelum = len(panggilan)
    t_an1 = aksi_ai_telegram("analisis", "203.0.113.77", db_path, path_ai=p_ai, transport=fake_http)
    assert "Ringkasan OpenAI OK" in t_an1 and len(panggilan) == n_sebelum + 1
    t_an2 = aksi_ai_telegram("analisis", "203.0.113.77", db_path, path_ai=p_ai, transport=fake_http)
    assert "(cache)" in t_an2 and len(panggilan) == n_sebelum + 1       # hemat kuota: dari cache!

    t_sw = aksi_ai_telegram("ai", "Gemini Cadangan", db_path, path_ai=p_ai, transport=fake_http)
    assert "Gemini Cadangan" in t_sw
    t_rg = aksi_ai_telegram("ringkasai", "24j", db_path, path_ai=p_ai, transport=fake_http)
    assert "Ringkasan Gemini OK" in t_rg
    t_tn = aksi_ai_telegram("tanya", "Ada brute force SSH?", db_path, path_ai=p_ai, transport=fake_http)
    assert "Ringkasan Gemini OK" in t_tn


def test_dynamic_models_discovery_chat_dan_reasoning(tmp_path):
    p_ai = str(tmp_path / "ai_dyn.json")
    asisten_ai._CACHE.clear()
    req_log = []

    def fake_dyn(url, payload, headers, method="GET"):
        req_log.append((method, url, payload))
        if method == "GET" and url.endswith("/v1/models") and "openai" in url:
            return {"data": [{"id": "gpt-4o-mini"}, {"id": "o4-mini"}, {"id": "gpt-5"}, {"id": "whisper-1"}]}
        if method == "GET" and "generativelanguage" in url:
            return {"models": [
                {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"]},
            ]}
        if method == "GET" and "anthropic" in url:
            return {"data": [{"id": "claude-sonnet-4-20250514"}]}
        return {"choices": [{"message": {"content": "Siap, model reasoning aktif."}}]}

    # Tambah tanpa mengisi field model -> ambil daftar model otomatis
    po = asisten_ai.tambah_profil(p_ai, "OpenAI Dinamis", "openai", model="",
                                  api_key="sk-dyn-11112222", oleh="satria", jadikan_aktif=True, transport=fake_dyn)
    assert "o4-mini" in po["models"] and "gpt-5" in po["models"] and "whisper-1" not in po["models"]

    pg = asisten_ai.tambah_profil(p_ai, "Gemini Dinamis", "gemini", model="",
                                  api_key="AIzaDynKey1234", oleh="satria", transport=fake_dyn)
    assert pg["models"] == ["gemini-2.5-pro"] and pg["model"] == "gemini-2.5-pro"

    pa = asisten_ai.tambah_profil(p_ai, "Claude Dinamis", "anthropic", model="",
                                  api_key="sk-ant-dyn1234", oleh="satria", transport=fake_dyn)
    assert pa["models"] == ["claude-sonnet-4-20250514"]

    db_path = str(tmp_path / "deteksi.db")
    log = LogAnomali(db_path)
    log.catat_model({"versi": "v1", "jendela_detik": 300})

    # Chat multi-turn + model_override o4-mini (wajib max_completion_tokens, tanpa temperature non-default)
    res = asisten_ai.chat_keamanan(
        p_ai, log.db, "Apakah scan berbahaya?",
        riwayat_chat=[{"role": "user", "content": "Halo"}, {"role": "assistant", "content": "Halo SOC"}],
        profil_id=po["id"], model_override="o4-mini", transport=fake_dyn,
    )
    log.tutup()
    assert res["model"] == "o4-mini" and "Siap" in res["teks"]
    post_reqs = [(u, pl) for m, u, pl in req_log if m == "POST"]
    assert post_reqs[-1][1]["model"] == "o4-mini"
    assert "max_completion_tokens" in post_reqs[-1][1] and "temperature" not in post_reqs[-1][1]
    assert len(post_reqs[-1][1]["messages"]) >= 4

    # Telegram /models dan /modelai
    t_mods = aksi_ai_telegram("models", "", db_path, path_ai=p_ai, transport=fake_dyn)
    assert "o4-mini" in t_mods
    t_swm = aksi_ai_telegram("modelai", "o4-mini", db_path, path_ai=p_ai, transport=fake_dyn)
    assert "o4-mini" in t_swm
    assert asisten_ai.baca(p_ai)["profil"][0]["model"] == "o4-mini"


def test_adaptasi_model_anomali_dan_normal_serta_guard(tmp_path):
    from nids import adaptasi
    from nids.detektor import Detektor
    from nids.umpan_balik import BATAS_CONTAMINATION, hampir_anomali

    df = _df_latih(seed=11, n=260)
    paket = latih(df, info={"versi": "v-ad-0"})
    base_row = {k: float(df.iloc[0][k]) for k in list(FITUR) + list(FITUR_AGREGASI)}

    flow_atk = dict(base_row, **{
        "Waktu Selesai": 1_761_800_100_000_000, "_mulai_us": 1_761_800_090_000_000,
        "Source IP": "198.51.100.10", "Source Port": 51000, "Destination IP": "192.0.2.10",
        "Destination Port": 8080, "Protocol": 6, "Total Fwd Packets": 8, "Total Backward Packets": 1,
        "Flow Duration": 5000.0, "agg_ip_aliran": 15.0, "agg_ip_port_unik": 15.0,
    })
    flow_legit = dict(base_row, **{
        "Waktu Selesai": 1_761_800_110_000_000, "_mulai_us": 1_761_800_100_000_000,
        "Source IP": "203.0.113.50", "Source Port": 52000, "Destination IP": "192.0.2.10",
        "Destination Port": 9443, "Protocol": 6, "Total Fwd Packets": 40, "Total Backward Packets": 35,
        "Flow Duration": 90000.0, "Flow Bytes/s": 400.0, "agg_ip_aliran": 9.0, "agg_ip_port_unik": 1.0,
    })

    # Kalibrasi kuantil & ambang agar flow_atk & flow_legit berada tepat di zona "hampir anomali"
    m_awal = ModelDeteksi(paket)
    r0, _, _ = m_awal.nilai_detail([flow_atk, flow_legit])
    sa0, sc0 = max(r0[0][0], r0[1][0]), max(r0[0][1], r0[1][1])
    min_sa, min_sc = min(r0[0][0], r0[1][0]), min(r0[0][1], r0[1][1])
    paket["A"]["threshold"] = sa0 + 0.04
    paket["C"]["threshold"] = sc0 + 0.04
    paket["A"]["kuantil"] = [[0.0, 0.0], [0.995, min_sa - 0.02], [1.0, sa0 + 0.2]]
    paket["C"]["kuantil"] = [[0.0, 0.0], [0.96, min_sc - 0.02], [1.0, sc0 + 0.2]]

    kat = str(tmp_path / "model")
    p0 = str(tmp_path / "base.joblib")
    joblib.dump(paket, p0)
    katalog_model.pastikan_awal(kat, p0, ModelDeteksi(paket).ringkas())

    db_path = str(tmp_path / "deteksi.db")
    log = LogAnomali(db_path)
    pengawas = katalog_model.PengawasModel(kat, periksa_detik=0)
    det = Detektor(ModelDeteksi(paket), log=log, katalog=pengawas, berkas_model=p0, waktu_log="selesai")

    hasil_awal, xa_awal, xc_awal = det.model.nilai_detail([flow_atk, flow_legit])
    assert hasil_awal[0][2] == "" and hasil_awal[1][2] == ""
    log.catat([flow_atk, flow_legit], hasil_awal, det.model, waktu_log_us="selesai", vektor=(xa_awal, xc_awal))

    hampir0 = hampir_anomali(log.db, 0)
    assert {x["src_ip"] for x in hampir0} == {"198.51.100.10", "203.0.113.50"}

    # 1) Admin putuskan flow_atk = ANOMALI -> tambah aturan & hot-reload
    at_atk = adaptasi.ekstrak_prototipe(
        log.db, "198.51.100.10", 1_761_800_000_000_000, 1_761_800_200_000_000,
        label="anomali", model_info=det.model.ringkas(), oleh="satria", catatan="scan 8080",
    )
    assert at_atk["mode_cocok"] == "vektor"
    v_atk = katalog_model.tambah_adaptasi(kat, at_atk, oleh="satria")
    assert det.periksa_katalog(paksa=True) is True
    assert len(det.model.adaptasi) == 1

    # Kejadian serupa dari IP BERBEDA langsung terdeteksi sebagai ANOMALI (bukan hampir anomali)
    flow_atk_baru = dict(flow_atk, **{"Source IP": "198.51.100.99", "Total Fwd Packets": 9})
    det_atk_baru, _, _ = det.model.nilai_detail([flow_atk_baru])
    assert det_atk_baru[0][2] != ""
    hampir1 = hampir_anomali(log.db, 0, aturan_adaptasi=det.model.adaptasi)
    assert [x["src_ip"] for x in hampir1] == ["203.0.113.50"]

    # 2) Admin putuskan flow_legit = NORMAL -> tambah aturan & hot-reload
    at_norm = adaptasi.ekstrak_prototipe(
        log.db, "203.0.113.50", 1_761_800_000_000_000, 1_761_800_200_000_000,
        label="normal", model_info=det.model.ringkas(), oleh="satria", catatan="backup internal",
    )
    katalog_model.tambah_adaptasi(kat, at_norm, oleh="satria")
    assert det.periksa_katalog(paksa=True) is True
    assert hampir_anomali(log.db, 0, aturan_adaptasi=det.model.adaptasi) == []

    # IP BERBEDA dengan pola backup serupa pada port 9443 disupresi di bawah batas aman
    flow_legit_baru = dict(flow_legit, **{"Source IP": "203.0.113.99", "Total Fwd Packets": 39})
    det_norm_baru, xa_n, xc_n = det.model.nilai_detail([flow_legit_baru])
    ba, bc = det.model.batas_aman()
    assert det_norm_baru[0][2] == "" and det_norm_baru[0][0] <= ba and det_norm_baru[0][1] <= bc

    # Guard SSH port 22: aturan normal port 9443 TIDAK pernah menekan lalu lintas SSH port 22
    assert adaptasi.cocokkan(
        [at_norm], vec_a=xa_n[0].tolist(), vec_c=xc_n[0].tolist(), dst_port=22, protokol=6, paket=75
    ) is None
    # Uji rollback / hapus adaptasi
    v_del = katalog_model.hapus_adaptasi(kat, v_atk["adaptasi"][0]["id"], oleh="satria")
    assert v_del is not None and len(v_del["adaptasi"]) == 1
    log.tutup()


def test_telegram_menu_ringkas_dan_pemilih_ai_inline(tmp_path, monkeypatch):
    import bot
    from nids.laporan import PERINTAH_MENU, aksi_ai_callback_telegram, panel_ai_telegram

    # Menu Telegram ringkas (<= 8 perintah inti, deskripsi rapi tanpa contoh panjang)
    assert len(PERINTAH_MENU) == 8
    nama_cmd = [c for c, _ in PERINTAH_MENU]
    assert "ai" in nama_cmd and "tanya" in nama_cmd and "status" in nama_cmd
    assert all(len(d) <= 40 for _, d in PERINTAH_MENU)

    p_ai = str(tmp_path / "ai_inline.json")
    models_openai = ["gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini", "o4-mini", "o3-mini",
                     "gpt-5", "gpt-5-mini", "gpt-4-turbo", "chatgpt-4o-latest"]

    def fake_tr(url, payload, headers, method="GET"):
        if "openai" in url:
            return {"data": [{"id": m} for m in models_openai]}
        return {"models": [{"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
                           {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]}]}

    asisten_ai.tambah_profil(p_ai, "OpenAI Utama", "openai", model="gpt-4.1",
                             api_key="sk-inline-11112222", oleh="satria", jadikan_aktif=True, transport=fake_tr)
    asisten_ai.tambah_profil(p_ai, "Gemini Kantor", "gemini", model="gemini-2.5-flash",
                             api_key="AIzaInline1234", oleh="satria", transport=fake_tr)

    # 1) Panel /ai menampilkan status + tombol koneksi + Ganti Model (semua callback_data <= 64 byte)
    t_menu, mk_menu = panel_ai_telegram(p_ai, tampilan="menu")
    assert "OpenAI Utama" in t_menu and "gpt-4.1" in t_menu
    semua_cb = [b["callback_data"] for row in mk_menu["inline_keyboard"] for b in row]
    assert "ai:list:0" in semua_cb and "ai:p:1" in semua_cb and all(len(c) <= 64 for c in semua_cb)

    # 2) Klik Ganti Model -> halaman 1 (8 tombol) & halaman 2 (sisa model)
    t_l0, mk_l0, _, _ = aksi_ai_callback_telegram("ai:list:0", path_ai=p_ai)
    assert "Hal 1/2" in t_l0
    cb_l0 = [b["callback_data"] for row in mk_l0["inline_keyboard"] for b in row]
    assert "ai:list:1" in cb_l0 and "ai:menu" in cb_l0

    # 3) Klik tombol model gpt-4o -> langsung mengubah model aktif tanpa ketik manual
    daftar_m = asisten_ai.daftar_aman(p_ai)["profil"][0]["models"]
    idx_4o = daftar_m.index("gpt-4o")
    t_ok, mk_ok, toast, audit_ket = aksi_ai_callback_telegram("ai:m:%d:0" % idx_4o, path_ai=p_ai)
    assert "gpt-4o" in t_ok and "gpt-4o" in toast and "gpt-4o" in audit_ket
    assert asisten_ai.baca(p_ai)["profil"][0]["model"] == "gpt-4o"

    # 4) Klik tombol koneksi Gemini Kantor -> aktif berpindah + uji tangani_callback in-place editMessageText
    panggilan = []
    monkeypatch.setattr(bot, "panggil_api", lambda *a, **kw: panggilan.append(a))
    bot.tangani_callback({"id": "cb-x", "data": "ai:p:1", "from": {"username": "asing"},
                          "message": {"chat": {"id": 99999}, "message_id": 10}},
                         "tok", "12345", str(tmp_path / "x.db"), str(tmp_path / "b.json"), path_ai=p_ai)
    assert panggilan == []                                             # chat asing diabaikan!

    audit_path = str(tmp_path / "audit_ekst.jsonl")
    bot.tangani_callback({"id": "cb-1", "data": "ai:p:1", "from": {"username": "satria"},
                          "message": {"chat": {"id": 12345}, "message_id": 88}},
                         "tok", "12345", str(tmp_path / "x.db"), str(tmp_path / "b.json"),
                         path_audit=audit_path, path_ai=p_ai)
    aktif_skrg = asisten_ai.baca(p_ai)["aktif"]
    assert next(p for p in asisten_ai.baca(p_ai)["profil"] if p["id"] == aktif_skrg)["nama"] == "Gemini Kantor"
    assert any(c[1] == "answerCallbackQuery" for c in panggilan)
    assert any(c[1] == "editMessageText" for c in panggilan)
    assert "TELEGRAM_AI" in open(audit_path, encoding="utf-8").read()


def test_tombol_analisis_ai_di_notifikasi_telegram(tmp_path, monkeypatch):
    import bot
    from types import SimpleNamespace
    from nids.laporan import aksi_ai_ip_callback_telegram
    from nids.telegram import susun_tombol_blokir

    # 1) Pesan alert memuat baris blokir + baris tombol Analisis AI dengan callback_data <= 64 byte (IPv4 & IPv6)
    mk4 = susun_tombol_blokir("203.0.113.66")
    cbs4 = [b["callback_data"] for row in mk4["inline_keyboard"] for b in row]
    assert "blk:1j:203.0.113.66" in cbs4 and "ai:ip:203.0.113.66" in cbs4 and all(len(x) <= 64 for x in cbs4)
    mk6 = susun_tombol_blokir("2001:0db8:85a3:0000:0000:8a2e:0370:7334")
    cbs6 = [b["callback_data"] for row in mk6["inline_keyboard"] for b in row]
    assert all(len(x) <= 64 for x in cbs6)

    # 2) Siapkan deteksi.db + profil AI tiruan
    db_path = str(tmp_path / "deteksi.db")
    log = LogAnomali(db_path)
    log.catat_model({"versi": "m-ai-cb", "jendela_detik": 300})
    t0 = 1_761_800_000_000_000
    f = {"Waktu Selesai": t0, "_mulai_us": t0 - 1000, "Flow Duration": 1000,
         "Source IP": "203.0.113.66", "Source Port": 40000, "Destination IP": "192.0.2.10",
         "Destination Port": 22, "Protocol": 6, "Total Fwd Packets": 5, "Total Backward Packets": 2,
         "agg_ip_aliran": 25, "agg_ip_port_unik": 1, "agg_ip_rasio_gagal": 0.9, "agg_ip_aliran_ssh": 25,
         "agg_s24_ip_unik": 1, "agg_s24_aliran": 25, "agg_s24_port_unik": 1}
    mdl = SimpleNamespace(A=SimpleNamespace(ambang=0.7), C=SimpleNamespace(ambang=0.6))
    log.catat([f], [(0.5, 0.85, "C")], mdl, waktu_log_us="selesai")
    log.tutup()

    p_ai = str(tmp_path / "ai_cb.json")
    def fake_tr(url, payload, headers, method="GET"):
        if method == "GET":
            return {"data": [{"id": "gpt-4.1-mini"}]}
        return {"choices": [{"message": {"content": "IP 203.0.113.66 menunjukkan indikasi SSH brute force. Disarankan blokir 1 jam."}}]}

    asisten_ai.tambah_profil(p_ai, "OpenAI Alert", "openai", model="gpt-4.1-mini",
                             api_key="sk-alert-123456", oleh="satria", jadikan_aktif=True, transport=fake_tr)

    # 3) Uji aksi_ai_ip_callback_telegram langsung -> menghasilkan analisis + tombol blokir cepat
    teks, mk, ket, ok = aksi_ai_ip_callback_telegram("203.0.113.66", db_path, path_ai=p_ai, transport=fake_tr)
    assert ok is True and "Analisis AI · 203.0.113.66" in teks and "SSH brute force" in teks
    assert "tombol analisis 203.0.113.66" in ket
    cb_lanjut = [b["callback_data"] for row in mk["inline_keyboard"] for b in row]
    assert "blk:1j:203.0.113.66" in cb_lanjut and "blk:perm:203.0.113.66" in cb_lanjut

    # 4) IP tidak valid ditolak bersih
    _, mk_bad, _, ok_bad = aksi_ai_ip_callback_telegram("bukan-ip", db_path, path_ai=p_ai, transport=fake_tr)
    assert ok_bad is False and mk_bad is None

    # 5) Uji tangani_callback di bot.py: jawab answerCallbackQuery, kirim pesan BARU (tidak menimpa alert asli), catat audit
    api_calls, sent_msgs = [], []
    monkeypatch.setattr(bot, "panggil_api", lambda *a, **kw: api_calls.append(a))
    monkeypatch.setattr(bot, "kirim_telegram", lambda tok, cid, t, reply_markup=None: (sent_msgs.append((t, reply_markup)) or (True, 0, None)))
    monkeypatch.setattr(bot, "aksi_ai_ip_callback_telegram",
                        lambda ip_s, pl, path_ai=None, path_blokir=None: aksi_ai_ip_callback_telegram(
                            ip_s, pl, path_ai=path_ai, path_blokir=path_blokir, transport=fake_tr))
    audit_path = str(tmp_path / "audit_ai_ip.jsonl")
    bot.tangani_callback({"id": "cb-ip-1", "data": "ai:ip:203.0.113.66", "from": {"username": "satria"},
                          "message": {"chat": {"id": 12345}, "message_id": 99}},
                         "tok", "12345", db_path, str(tmp_path / "blokir.json"),
                         path_audit=audit_path, path_ai=p_ai)
    assert any(c[1] == "answerCallbackQuery" for c in api_calls)
    assert not any(c[1] == "editMessageText" for c in api_calls)      # pesan alert asli tetap utuh!
    assert len(sent_msgs) == 1 and "SSH brute force" in sent_msgs[0][0]
    assert sent_msgs[0][1] is not None
    assert "TELEGRAM_AI" in open(audit_path, encoding="utf-8").read()


def test_openrouter_preset_dan_normalisasi_url(tmp_path):
    p_ai = str(tmp_path / "ai_or.json")
    asisten_ai._CACHE.clear()
    calls = []

    def fake_tr(url, payload, headers, method="GET"):
        calls.append((method, url, headers, payload))
        if method == "GET" and url.endswith("/models"):
            return {"data": [
                {"id": "z-ai/glm-5"},
                {"id": "~recursive/flint-latest:free"},
                {"id": "openai/gpt-4o-mini"},
                {"id": "openrouter/auto"},
                {"id": "openrouter/free"},
            ]}
        return {
            "choices": [{"message": {"content": "OpenRouter OK"}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17},
        }

    # 1) Preset OpenRouter langsung tanpa mengisi base_url dan model -> otomatis pakai openrouter.ai & urutkan auto/free di atas
    p_or = asisten_ai.tambah_profil(
        p_ai, "OpenRouter Utama", "openrouter", model="", api_key="sk-or-v1-abc123456789",
        oleh="satria", jadikan_aktif=True, transport=fake_tr,
    )
    assert p_or["base_url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert p_or["model"] == "openrouter/auto"
    assert p_or["models"][:3] == ["openrouter/auto", "openrouter/free", "openai/gpt-4o-mini"]
    assert "~recursive/flint-latest:free" in p_or["models"]
    assert calls[0][1] == "https://openrouter.ai/api/v1/models"
    assert calls[0][2].get("X-Title") == "FlowGuard"

    res = asisten_ai.uji_profil(p_ai, p_or["id"], transport=fake_tr)
    assert res["balasan"] == "OpenRouter OK" and res["usage"]["total"] == 17
    assert calls[-1][1] == "https://openrouter.ai/api/v1/chat/completions"
    assert calls[-1][2].get("X-Title") == "FlowGuard"

    # 2) Auto-deteksi OpenRouter dari prefiks sk-or- bila pengguna masih memilih openai_compat tanpa base_url
    p_auto = asisten_ai.tambah_profil(
        p_ai, "OpenRouter Compat", "openai_compat", model="", api_key="sk-or-v1-xyz987654321",
        base_url="", oleh="satria", transport=fake_tr,
    )
    assert p_auto["base_url"] == "https://openrouter.ai/api/v1/chat/completions"

    # 3) Normalisasi URL tanpa https:// (openrouter.ai/api/v1 -> https://openrouter.ai/api/v1) & root openrouter.ai
    assert asisten_ai.validasi_url("openrouter.ai/api/v1", "openai_compat") == "https://openrouter.ai/api/v1"
    assert asisten_ai.validasi_url("openrouter.ai", "openai_compat") == "https://openrouter.ai/api/v1/chat/completions"
    assert asisten_ai.validasi_url("localhost:11434/v1", "openai_compat") == "http://localhost:11434/v1"
    # SSRF & http eksternal eksplisit tetap ditolak!
    with pytest.raises(ValueError):
        asisten_ai.validasi_url("http://openrouter.ai/api/v1", "openai_compat")
    with pytest.raises(ValueError):
        asisten_ai.validasi_url("ftp://openrouter.ai/api/v1", "openai_compat")
