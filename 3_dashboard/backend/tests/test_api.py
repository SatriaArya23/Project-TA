# -*- coding: utf-8 -*-
"""Test suite terpadu untuk Backend FastAPI FlowGuard (REST API, RBAC, CSRF, Swagger /docs, Uploader v1)."""
import gzip
import hashlib
import io
import os
import sys

import joblib
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(BACKEND_DIR))
sys.path.insert(0, BACKEND_DIR)
sys.path.insert(0, os.path.join(REPO_ROOT, "2_sistem_nids"))

from app import create_app  # noqa: E402
from app.db import buka, sekarang  # noqa: E402
from app.security import buat_token, hash_password, hash_token  # noqa: E402
from nids import katalog_model  # noqa: E402
from nids.agregasi import FITUR_AGREGASI  # noqa: E402
from nids.aliran import FITUR  # noqa: E402
from nids.log_anomali import LogAnomali, sekarang_us  # noqa: E402
from nids.model import ModelDeteksi, latih  # noqa: E402


@pytest.fixture
def env(tmp_path):
    data_dir = tmp_path / "data"
    bersama = tmp_path / "bersama"
    model_dir = bersama / "model"
    det_dir = tmp_path / "deteksi"
    for d in (data_dir, bersama, model_dir, det_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Latih model sintetis kecil untuk deteksi & adaptasi
    rng = np.random.default_rng(7)
    df = pd.DataFrame({
        **{k: rng.normal(10.0, 2.0, size=220) for k in FITUR},
        **{k: rng.normal(2.0, 0.5, size=220) for k in FITUR_AGREGASI},
    })
    paket = latih(df, info={"versi": "m20261210-100000", "nama": "FlowGuard Dual-IF"})
    base = {k: float(df.iloc[0][k]) for k in list(FITUR) + list(FITUR_AGREGASI)}
    now_us = sekarang_us()
    f_atk = dict(base, **{
        "Waktu Selesai": now_us - 120_000_000, "_mulai_us": now_us - 125_000_000,
        "Source IP": "198.51.100.25", "Source Port": 44100, "Destination IP": "192.0.2.5",
        "Destination Port": 22, "Protocol": 6, "Total Fwd Packets": 40, "Total Backward Packets": 1,
        "agg_ip_aliran": 45.0, "agg_ip_port_unik": 1.0, "agg_ip_aliran_ssh": 45.0,
    })
    f_near = dict(base, **{
        "Waktu Selesai": now_us - 60_000_000, "_mulai_us": now_us - 65_000_000,
        "Source IP": "203.0.113.88", "Source Port": 55200, "Destination IP": "192.0.2.5",
        "Destination Port": 8080, "Protocol": 6, "Total Fwd Packets": 10, "Total Backward Packets": 2,
        "agg_ip_aliran": 12.0, "agg_ip_port_unik": 12.0,
    })
    m_tmp = ModelDeteksi(paket)
    res0, _, _ = m_tmp.nilai_detail([f_atk, f_near])
    paket["A"]["threshold"] = float(res0[1][0]) + 0.03
    paket["C"]["threshold"] = float(res0[1][1]) + 0.03
    paket["A"]["kuantil"] = [[0.0, 0.0], [0.995, float(res0[1][0]) - 0.02], [1.0, float(res0[0][0]) + 0.2]]
    paket["C"]["kuantil"] = [[0.0, 0.0], [0.96, float(res0[1][1]) - 0.02], [1.0, float(res0[0][1]) + 0.2]]
    m = ModelDeteksi(paket)
    p0 = str(tmp_path / "m0.joblib")
    joblib.dump(paket, p0)
    katalog_model.pastikan_awal(str(model_dir), p0, m.ringkas())

    det_db = str(det_dir / "deteksi.db")
    log = LogAnomali(det_db)
    log.catat_model(m.ringkas(), kini_us=now_us)
    det_res, xa, xc = m.nilai_detail([f_atk, f_near])
    log.catat([f_atk, f_near], [(0.9, 0.9, "A+C"), (det_res[1][0], det_res[1][1], "")], m, waktu_log_us="selesai", vektor=(xa, xc))
    log.status(terakhir_us=now_us, mulai_us=now_us - 3600_000_000, berhenti="tidak",
               nama_server="VPS Uji", telegram="aktif", model_versi="m20261210-100000", model_mode="A+C")
    log.tutup()

    ai_calls = []

    def fake_ai(url, payload, headers, method="GET"):
        ai_calls.append((method, url, payload))
        if method == "GET" and url.endswith("/models"):
            return {"data": [{"id": "openrouter/auto"}, {"id": "openrouter/free"}, {"id": "openai/gpt-4o-mini"}]}
        return {
            "choices": [{"message": {"content": "Analisis keamanan OK."}}],
            "usage": {"prompt_tokens": 120, "completion_tokens": 35, "total_tokens": 155},
        }

    def fake_tg_api(tok, met, params=None, **kw):
        if met == "getMe":
            return {"ok": True, "result": {"username": "asuna_test_bot", "first_name": "ASUNA"}}
        return {"ok": True, "result": [{"message": {"chat": {"id": 999888, "type": "private", "first_name": "Satria"}}}]}

    def fake_tg_send(tok, cid, teks, reply_markup=None, **kw):
        return True, 0.12, None

    app = create_app({
        "DATA_DIR": str(data_dir),
        "SECRET_KEY": "fastapi-test-secret-key",
        "SESSION_COOKIE_SECURE": False,
        "BEHIND_PROXY": False,
        "DETEKSI_DB": det_db,
        "MODEL_DIR": str(model_dir),
        "BLOKIR_PATH": str(bersama / "ip_diblokir.json"),
        "BLOKIR_STATUS_PATH": str(bersama / "ip_diblokir_status.json"),
        "REKAM_CMD_PATH": str(bersama / "rekam_perintah.json"),
        "REKAM_STATUS_PATH": str(bersama / "rekam_status.json"),
        "AI_CONFIG_PATH": str(bersama / "ai_konfig.json"),
        "AI_USAGE_EKSTERNAL_PATH": str(bersama / "ai_penggunaan_eksternal.jsonl"),
        "TELEGRAM_CONFIG_PATH": str(bersama / "telegram_konfig.json"),
        "AUDIT_EKSTERNAL_PATH": str(bersama / "audit_eksternal.jsonl"),
        "AI_TRANSPORT": fake_ai,
        "TELEGRAM_API_FN": fake_tg_api,
        "TELEGRAM_SEND_FN": fake_tg_send,
    })

    con = buka(app.state.cfg["DB_PATH"])
    con.execute("INSERT INTO instalasi (nama, keterangan, dibuat_utc) VALUES ('vps-uji', 'Uji', ?)", (sekarang(),))
    inst_id = con.execute("SELECT id FROM instalasi WHERE nama = 'vps-uji'").fetchone()[0]
    tok_up = buat_token()
    tok_rd = buat_token()
    con.execute("INSERT INTO token (hash, peran, instalasi_id, label, dibuat_utc) VALUES (?, 'upload', ?, 'rec', ?)",
                (hash_token(tok_up), inst_id, sekarang()))
    con.execute("INSERT INTO token (hash, peran, instalasi_id, label, dibuat_utc) VALUES (?, 'read', ?, 'rd', ?)",
                (hash_token(tok_rd), inst_id, sekarang()))
    for uname, pw, role in (
        ("admin", "AdminPass12345!", "admin"),
        ("analis", "AnalisPass12345!", "analis"),
    ):
        con.execute(
            "INSERT INTO pengguna (username, nama, hash_sandi, peran, aktif, wajib_ganti_sandi, dibuat_utc) "
            "VALUES (?, ?, ?, ?, 1, 0, ?)",
            (uname, uname.capitalize(), hash_password(pw), role, sekarang()),
        )
    con.commit()
    con.close()
    return {"app": app, "tok_up": tok_up, "tok_rd": tok_rd, "ai_calls": ai_calls}


def _login(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    d = r.json()
    return {"X-CSRF-Token": d["csrf_token"]}, d


def test_uploader_v1_and_swagger_docs_guard(env):
    c = TestClient(env["app"])
    assert c.get("/api/v1/health").json()["status"] == "ok"
    # Swagger /docs & /openapi.json diblokir untuk anonim (401)
    assert c.get("/docs").status_code == 401
    assert c.get("/openapi.json").status_code == 401

    # Upload PCAP gzip lewat /api/v1/upload/<nama>
    raw = gzip.compress(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    sha = hashlib.sha256(raw).hexdigest()
    r_up = c.put(
        "/api/v1/upload/cap_20261210_120000.hdr.pcap.gz",
        content=raw,
        headers={
            "Authorization": "Bearer " + env["tok_up"],
            "X-Content-SHA256": sha,
            "Content-Length": str(len(raw)),
        },
    )
    assert r_up.status_code == 201, r_up.text
    r_fl = c.get("/api/v1/files", headers={"Authorization": "Bearer " + env["tok_rd"]})
    assert r_fl.status_code == 200 and r_fl.json()["total"] == 1

    # Login sebagai Analyst -> /docs ditolak (403)
    can = TestClient(env["app"])
    _login(can, "analis", "AnalisPass12345!")
    assert can.get("/docs").status_code == 403
    assert can.get("/openapi.json").status_code == 403

    # Login sebagai Admin -> Scalar /docs dan /openapi.json terbuka (200)
    ca = TestClient(env["app"])
    _login(ca, "admin", "AdminPass12345!")
    assert ca.get("/docs").status_code == 200 and "@scalar/api-reference" in ca.get("/docs").text
    spec = ca.get("/openapi.json").json()
    assert spec["info"]["title"] == "FlowGuard NIDS REST API" and "/api/overview" in spec["paths"]


def test_rbac_csrf_and_full_admin_workflow(env):
    ca = TestClient(env["app"])
    hdr, login_data = _login(ca, "admin", "AdminPass12345!")
    assert login_data["show_splash"] is True and login_data["user"]["peran"] == "admin"

    # CSRF wajib pada POST
    assert ca.post("/api/blocks", json={"ip": "203.0.113.99", "durasi": "1j"}).status_code == 403

    # Overview + Live Traffic + Anomalies + IP Detail
    ov = ca.get("/api/overview").json()
    assert ov["ready"] is True and ov["model"]["nama"] == "FlowGuard Dual-IF"
    lt = ca.get("/api/live-traffic?jendela=5m").json()
    assert lt["jendela"] == "5m" and "g_aliran" in lt
    an = ca.get("/api/anomalies").json()
    assert an["total"] >= 1
    ipd = ca.get("/api/ip/198.51.100.25").json()
    assert ipd["ip"] == "198.51.100.25" and ipd["summary"]["total"] >= 1

    # Block & Unblock IP
    rb = ca.post("/api/blocks", headers=hdr, json={"ip": "198.51.100.25", "durasi": "1j", "ket": "ssh attack"})
    assert rb.status_code == 200 and ca.get("/api/blocks").json()["entri"][0]["cidr"] == "198.51.100.25/32"

    # Models: Castle Evolution rename + threshold update + Near-Threshold adaptation
    assert ca.post("/api/models/rename", headers=hdr, json={
        "versi": "m20261210-100000", "nama": "FlowGuard Core", "versi_label": "1.0"
    }).status_code == 200
    assert ca.post("/api/models/thresholds", headers=hdr, json={
        "cont_a": "0.20", "cont_c": "1.50", "alasan": "tune test"
    }).status_code == 200
    m_data = ca.get("/api/models").json()
    assert len(m_data["daftar_model"]) == 1 and m_data["info"]["versi_label"] == "v1.1"
    assert len(m_data["evolusi_aktif"]) >= 1

    # Multi-AI: Add OpenRouter connection (tanpa base_url) + Chat (semua 6 konteks terkirim!) + Usage
    r_ai = ca.post("/api/ai/connections", headers=hdr, json={
        "nama": "OpenRouter", "provider": "openrouter", "api_key": "sk-or-v1-test123456", "aktifkan": True,
    })
    assert r_ai.status_code == 200, r_ai.text
    r_chat = ca.post("/api/ai/chat", headers=hdr, json={"pertanyaan": "Ringkas semua ancaman & blokir IP"})
    assert r_chat.status_code == 200 and r_chat.json()["sesi_token_total"] == 155
    last_sys = [p for m, u, p in env["ai_calls"] if m == "POST"][-1]["messages"][0]["content"]
    for k in ('"ringkasan_anomali"', '"ip_diblokir"', '"model_deteksi"', '"hampir_anomali"', '"traffic_logs"', '"kesehatan_server"'):
        assert k in last_sys
    assert ca.get("/api/ai/usage").json()["usage"]["total"]["total"] == 155

    # Settings: Organization & Server + Telegram self-service + Users
    assert ca.put("/api/settings/org", headers=hdr, json={"nama_organisasi": "VPS Acme Corp", "zona_waktu": "WIB"}).status_code == 200
    assert ca.get("/api/meta").json()["nama_organisasi"] == "VPS Acme Corp"
    assert ca.post("/api/settings/telegram/detect", headers=hdr, json={"bot_token": "123456:AAHtesttoken1234567890"}).status_code == 200
    assert ca.put("/api/settings/telegram", headers=hdr, json={
        "bot_token": "123456:AAHtesttoken1234567890", "chat_id": "999888", "jeda_menit": 5, "min_aliran": 3, "aktif": True
    }).status_code == 200
    tg_get = ca.get("/api/settings/telegram")
    assert tg_get.status_code == 200 and tg_get.json()["info"]["terkonfigurasi"] is True
    assert ca.post("/api/settings/telegram/test", headers=hdr, json={}).status_code == 200

    # Audit Log + CSV
    aud = ca.get("/api/audit?kategori=aksi").json()
    assert aud["total"] >= 5
    assert "text/csv" in ca.get("/api/audit.csv").headers["content-type"]

    # Peran 'viewer' sudah dihapus -> pembuatan akun viewer harus ditolak (422)
    assert ca.post("/api/users", headers=hdr, json={"username": "no_viewer", "nama": "No", "peran": "viewer"}).status_code == 422

    # RBAC Analyst: boleh AI Chat, Usage, Audit, Review, Near-Threshold; ditolak AI Connections, Settings, Block
    can = TestClient(env["app"])
    hdr_an, _ = _login(can, "analis", "AnalisPass12345!")
    assert can.get("/api/overview").status_code == 200
    assert can.get("/api/anomalies").status_code == 200
    assert can.get("/api/models").status_code == 200
    assert can.get("/api/blocks").status_code == 200
    assert can.get("/api/ai/chat").status_code == 200
    assert can.get("/api/ai/usage").status_code == 200
    assert can.get("/api/audit").status_code == 200
    assert can.get("/api/near-threshold").status_code == 200
    assert can.get("/api/reviews").status_code == 200
    assert can.get("/api/ai/connections").status_code == 403
    assert can.get("/api/settings/org").status_code == 403
    assert can.get("/api/users").status_code == 403
    assert can.post("/api/blocks", headers=hdr_an, json={"ip": "203.0.113.10", "durasi": "1j"}).status_code == 403


def test_users_profile_reviews_and_traffic_capture(env):
    ca = TestClient(env["app"])
    hdr, _ = _login(ca, "admin", "AdminPass12345!")

    # Create new user -> forced password change until changed
    ru = ca.post("/api/users", headers=hdr, json={"username": "budi.ops", "nama": "Budi Ops", "peran": "analis"})
    assert ru.status_code == 200
    tmp_pw = ru.json()["temporary_password"]
    assert len(tmp_pw) >= 12

    cb = TestClient(env["app"])
    hdr_b, b_login = _login(cb, "budi.ops", tmp_pw)
    assert b_login["user"]["wajib_ganti_sandi"] is True
    assert cb.get("/api/overview").status_code == 403  # wajib ganti sandi dulu
    rcp = cb.post("/api/profile/password", headers=hdr_b, json={
        "sandi_lama": tmp_pw, "sandi_baru": "BudiBaru2026!!", "ulang": "BudiBaru2026!!",
    })
    assert rcp.status_code == 200 and rcp.json()["user"]["wajib_ganti_sandi"] is False
    assert cb.get("/api/overview").status_code == 200

    # Traffic summary + capture control
    ts = ca.get("/api/traffic/summary").json()
    assert ts["rekam_siap"] is True
    assert ca.post("/api/traffic/capture", headers=hdr, json={"aksi": "mulai", "durasi": "1j", "catatan": "uji"}).status_code == 200
    assert ca.post("/api/traffic/capture", headers=hdr, json={"aksi": "berhenti"}).status_code == 200

    # Review submission + detail + close
    nt = ca.get("/api/near-threshold?rentang=24j").json()
    assert nt["ready"] is True
    rr = ca.post("/api/reviews", headers=hdr, json={
        "jenis": "palsu", "ip": "198.51.100.25", "mulai": "2026-12-09T00:00", "akhir": "2026-12-11T23:59", "ket": "false alarm test"
    })
    assert rr.status_code == 200, rr.text
    rid = rr.json()["id"]
    assert ca.get(f"/api/reviews/{rid}").status_code == 200
    assert ca.post(f"/api/reviews/{rid}/close", headers=hdr, json={"catatan": "reviewed"}).status_code == 200


def test_upload_model_multiformat(env):
    import pickle
    import zipfile

    ca = TestClient(env["app"])
    hdr, _ = _login(ca, "admin", "AdminPass12345!")

    rm = ca.get("/api/models")
    assert rm.status_code == 200
    assert ".pkl" in rm.json()["format_didukung"]
    assert ".zip" in rm.json()["format_didukung"]
    assert ".tar.gz" in rm.json()["format_didukung"]

    model_dir = env["app"].state.cfg["MODEL_DIR"]
    payload_pkl = pickle.dumps({"dummy": 1})

    # Accepted formats preserve extension cleanly in import queue
    for fname, body in (
        ("model_v2.pkl", payload_pkl),
        ("archive.zip", b"PK\x03\x04dummy-zip-payload"),
        ("bundle.tar.gz", b"\x1f\x8b\x08\x00dummy-tgz"),
        ("model.joblib.gz", gzip.compress(payload_pkl)),
    ):
        r_ok = ca.post(
            "/api/models/upload",
            headers=hdr,
            data={"nama": f"Test {fname}", "versi_label": "v2.0", "aktifkan": "false"},
            files={"berkas": (fname, io.BytesIO(body), "application/octet-stream")},
        )
        assert r_ok.status_code == 200, (fname, r_ok.text)
        tugas = katalog_model.baca_antrean_impor(model_dir)
        assert tugas is not None
        ext = katalog_model.ekstensi_model_sah(fname)
        assert tugas["berkas_masuk"].endswith(ext)
        assert os.path.exists(os.path.join(katalog_model.dir_masuk(model_dir), tugas["berkas_masuk"]))

    # Unsupported formats (.pt, .onnx, .keras) rejected with clear 400
    for bad_name in ("weights.pt", "net.onnx", "deep.keras", ".pkl"):
        r_bad = ca.post(
            "/api/models/upload",
            headers=hdr,
            data={"nama": "Bad"},
            files={"berkas": (bad_name, io.BytesIO(b"123"), "application/octet-stream")},
        )
        assert r_bad.status_code == 400, (bad_name, r_bad.text)
        assert "Unsupported model format" in r_bad.json()["detail"]

    # Also test real ZIP packaging passes SHA check at API layer
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("dual_if.pkl", payload_pkl)
    zip_bytes = buf.getvalue()
    sha_zip = hashlib.sha256(zip_bytes).hexdigest()
    r_sha = ca.post(
        "/api/models/upload",
        headers=hdr,
        data={"nama": "Signed Zip", "sha256": sha_zip},
        files={"berkas": ("signed.zip", io.BytesIO(zip_bytes), "application/zip")},
    )
    assert r_sha.status_code == 200
    assert sha_zip[:12] in r_sha.json()["message"]
