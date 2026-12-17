# -*- coding: utf-8 -*-
"""Test suite lanjutan untuk seluruh router & lapisan keamanan Backend FastAPI FlowGuard."""
import gzip
import hashlib
import io
import os
import sys

from fastapi.testclient import TestClient

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.dirname(TESTS_DIR)
REPO_ROOT = os.path.dirname(os.path.dirname(BACKEND_DIR))
for _p in (TESTS_DIR, BACKEND_DIR, os.path.join(REPO_ROOT, "2_sistem_nids")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from nids import audit_bersama, katalog_model  # noqa: E402
from test_api import _login, env  # noqa: E402, F401


def test_auth_lockout_and_public_meta(env):
    c = TestClient(env["app"])
    meta = c.get("/api/meta")
    assert meta.status_code == 200
    assert meta.json()["brand"] == "FlowGuard"
    assert meta.json()["tagline"] == "Network Flow Anomaly Detection"

    # 5 percobaan gagal berturut-turut memicu lockout (429 pada percobaan ke-6)
    for _ in range(5):
        r = c.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
        assert r.status_code == 401
    r_lock = c.post("/api/auth/login", json={"username": "admin", "password": "AdminPass12345!"})
    assert r_lock.status_code == 429


def test_auth_logout_and_password_change_invalidates_other_sessions(env):
    c1 = TestClient(env["app"])
    c2 = TestClient(env["app"])
    hdr1, _ = _login(c1, "admin", "AdminPass12345!")
    _login(c2, "admin", "AdminPass12345!")

    assert c1.get("/api/auth/me").json()["authenticated"] is True
    assert c1.post("/api/auth/logout", headers=hdr1).status_code == 200
    assert c1.get("/api/auth/me").json()["authenticated"] is False
    assert c1.get("/api/overview").status_code == 401

    # Login ulang di c1 lalu ubah sandi -> sesi lama di c2 harus langsung hangus (401)
    hdr1, _ = _login(c1, "admin", "AdminPass12345!")
    r_pw = c1.post(
        "/api/profile/password",
        headers=hdr1,
        json={"sandi_lama": "AdminPass12345!", "sandi_baru": "AdminBaru2026!!", "ulang": "AdminBaru2026!!"},
    )
    assert r_pw.status_code == 200
    assert c1.get("/api/overview").status_code == 200
    assert c2.get("/api/overview").status_code == 401


def test_csrf_enforced_on_mutating_endpoints(env):
    ca = TestClient(env["app"])
    _login(ca, "admin", "AdminPass12345!")
    bad_hdr = {"X-CSRF-Token": "invalid-token"}

    assert ca.post("/api/blocks", json={"ip": "203.0.113.5", "durasi": "1j"}).status_code == 403
    assert ca.post("/api/blocks", headers=bad_hdr, json={"ip": "203.0.113.5", "durasi": "1j"}).status_code == 403
    assert ca.put("/api/settings/org", json={"nama_organisasi": "X", "zona_waktu": "WITA"}).status_code == 403
    assert ca.post("/api/models/mode", json={"mode": "A"}).status_code == 403
    assert ca.delete("/api/models/import-status").status_code == 403
    assert ca.post("/api/ai/chat/reset").status_code == 403


def test_strict_two_role_rbac_boundaries(env):
    can = TestClient(env["app"])
    hdr, _ = _login(can, "analis", "AnalisPass12345!")

    # Endpoint baca/kerja yang diizinkan bagi Analyst
    for path in (
        "/api/auth/me",
        "/api/overview",
        "/api/live-traffic?jendela=5m",
        "/api/resources.csv",
        "/api/anomalies",
        "/api/near-threshold",
        "/api/ip/198.51.100.25",
        "/api/models",
        "/api/blocks",
        "/api/audit",
        "/api/audit.csv",
        "/api/ai/chat",
        "/api/ai/usage",
        "/api/traffic/summary",
        "/api/reviews",
        "/api/profile",
    ):
        assert can.get(path).status_code == 200, path

    # Endpoint khusus Administrator harus menolak Analyst (403)
    assert can.get("/api/settings/org").status_code == 403
    assert can.put("/api/settings/org", headers=hdr, json={"nama_organisasi": "No", "zona_waktu": "WIB"}).status_code == 403
    assert can.get("/api/settings/telegram").status_code == 403
    assert can.put("/api/settings/telegram", headers=hdr, json={"chat_id": "123"}).status_code == 403
    assert can.delete("/api/settings/telegram", headers=hdr).status_code == 403
    assert can.get("/api/users").status_code == 403
    assert can.post("/api/users", headers=hdr, json={"username": "xuser", "nama": "X", "peran": "analis"}).status_code == 403
    assert can.post("/api/models/mode", headers=hdr, json={"mode": "A"}).status_code == 403
    assert can.delete("/api/models/import-status", headers=hdr).status_code == 403
    assert can.post("/api/blocks", headers=hdr, json={"ip": "203.0.113.10", "durasi": "1j"}).status_code == 403
    assert can.request("DELETE", "/api/blocks", headers=hdr, json={"cidr": "203.0.113.10/32"}).status_code == 403
    assert can.get("/api/ai/connections").status_code == 403
    assert can.post("/api/ai/connections", headers=hdr, json={"nama": "X", "provider": "openai", "api_key": "sk-1"}).status_code == 403
    assert can.post("/api/traffic/capture", headers=hdr, json={"aksi": "mulai", "durasi": "1j"}).status_code == 403
    assert can.get("/docs").status_code == 403


def test_models_mode_import_status_dismiss_and_adaptation_rules(env):
    ca = TestClient(env["app"])
    hdr, _ = _login(ca, "admin", "AdminPass12345!")
    model_dir = env["app"].state.cfg["MODEL_DIR"]

    # Ganti mode A -> C -> A+C
    for mode in ("A", "C", "A+C"):
        r = ca.post("/api/models/mode", headers=hdr, json={"mode": mode})
        assert r.status_code == 200
        assert ca.get("/api/models").json()["mode_aktif"] == mode

    # Status impor gagal harus tampil lalu bisa dihapus lewat DELETE /api/models/import-status
    # (sekaligus membuktikan route /import-status tidak tertimpa route dinamis /{versi})
    katalog_model.tulis_status_impor(
        model_dir,
        {
            "status": "gagal",
            "nama": "test",
            "pesan": "Incompatible model schema: uploaded standalone IsolationForest (16 features).",
            "waktu_utc": "2026-12-16T08:00:00Z",
        },
    )
    m_before = ca.get("/api/models").json()
    assert m_before["status_impor"]["status"] == "gagal"

    r_dismiss = ca.delete("/api/models/import-status", headers=hdr)
    assert r_dismiss.status_code == 200, r_dismiss.text
    assert r_dismiss.json()["ok"] is True
    assert ca.get("/api/models").json()["status_impor"] is None

    # Keputusan Hampir Anomali -> membuat aturan adaptasi -> hapus aturan adaptasi
    nt = ca.get("/api/near-threshold?rentang=24j").json()
    assert len(nt["daftar"]) >= 1
    k = nt["daftar"][0]
    r_dec = ca.post(
        "/api/near-threshold/decide",
        headers=hdr,
        json={
            "ip": k["src_ip"],
            "mulai_us": k["awal_us"],
            "akhir_us": k["akhir_us"],
            "keputusan": "normal",
            "catatan": "legit monitor",
        },
    )
    assert r_dec.status_code == 200, r_dec.text
    rules = ca.get("/api/models").json()["aturan_aktif"]
    assert len(rules) >= 1
    rule_id = rules[0]["id"]
    r_del_rule = ca.delete(f"/api/models/rules/{rule_id}", headers=hdr)
    assert r_del_rule.status_code == 200, r_del_rule.text
    assert all(r["id"] != rule_id for r in ca.get("/api/models").json()["aturan_aktif"])


def test_blocks_anti_lockout_and_unblock_flow(env):
    ca = TestClient(env["app"])
    hdr, _ = _login(ca, "admin", "AdminPass12345!")

    # Anti-lockout: loopback, IP privat, dan rentang CIDR terlalu lebar wajib ditolak (400)
    for forbidden in ("127.0.0.1", "192.168.1.10", "10.0.0.5", "198.51.0.0/8", "bukan-ip"):
        r_bad = ca.post("/api/blocks", headers=hdr, json={"ip": forbidden, "durasi": "1j"})
        assert r_bad.status_code == 400, (forbidden, r_bad.text)

    # Blokir IPv4 dan IPv6 lalu buka kembali
    assert ca.post("/api/blocks", headers=hdr, json={"ip": "203.0.113.45", "durasi": "24j", "ket": "scan"}).status_code == 200
    assert ca.post("/api/blocks", headers=hdr, json={"ip": "2001:db8::42", "durasi": "permanen", "ket": "v6"}).status_code == 200
    cidrs = {e["cidr"] for e in ca.get("/api/blocks").json()["entri"]}
    assert "203.0.113.45/32" in cidrs and "2001:db8::42/128" in cidrs

    r_un = ca.request("DELETE", "/api/blocks", headers=hdr, json={"cidr": "203.0.113.45/32"})
    assert r_un.status_code == 200
    # Hapus ulang entri yang sudah tidak ada -> 404
    r_un2 = ca.request("DELETE", "/api/blocks", headers=hdr, json={"cidr": "203.0.113.45/32"})
    assert r_un2.status_code == 404


def test_detection_queries_csv_and_ai_analysis(env):
    ca = TestClient(env["app"])
    hdr, _ = _login(ca, "admin", "AdminPass12345!")

    assert ca.get("/api/overview?rentang=7h").json()["rentang"] == "7h"
    assert ca.get("/api/live-traffic?jendela=1j").json()["jendela"] == "1j"

    csv_r = ca.get("/api/resources.csv?rentang=24j")
    assert csv_r.status_code == 200
    assert "text/csv" in csv_r.headers["content-type"]
    assert "cpu_persen" in csv_r.text

    # Filter & pencarian cepat IP pada /api/anomalies
    an = ca.get("/api/anomalies?ip=198.51.100.25&oleh=A%2BC").json()
    assert an["total"] >= 1
    assert ca.get("/api/anomalies?cari=not-an-ip").status_code == 400
    assert ca.get("/api/anomalies?cari=198.51.100.25").json()["redirect_ip"] == "198.51.100.25"
    assert ca.get("/api/anomalies?cari=198.51.100.250").status_code == 404

    # Tambah koneksi AI lalu uji ringkasan overview & analisis per-IP
    assert ca.post(
        "/api/ai/connections",
        headers=hdr,
        json={"nama": "OR", "provider": "openrouter", "api_key": "sk-or-v1-abc", "aktifkan": True},
    ).status_code == 200
    r_sum = ca.post("/api/overview/ai-summary", headers=hdr, json={"rentang": "24j"})
    assert r_sum.status_code == 200 and r_sum.json()["hasil"]["teks"]
    r_ip = ca.post("/api/ip/198.51.100.25/ai-analyze", headers=hdr, json={})
    assert r_ip.status_code == 200 and r_ip.json()["hasil"]["teks"]


def test_ai_connections_lifecycle_and_chat_reset(env):
    ca = TestClient(env["app"])
    hdr, _ = _login(ca, "admin", "AdminPass12345!")

    r1 = ca.post(
        "/api/ai/connections",
        headers=hdr,
        json={"nama": "Primary", "provider": "openrouter", "api_key": "sk-or-1", "aktifkan": True},
    )
    r2 = ca.post(
        "/api/ai/connections",
        headers=hdr,
        json={"nama": "Secondary", "provider": "openrouter", "api_key": "sk-or-2", "aktifkan": False},
    )
    assert r1.status_code == 200 and r2.status_code == 200
    pid2 = r2.json()["profile"]["id"]

    assert ca.post(f"/api/ai/connections/{pid2}/activate", headers=hdr).status_code == 200
    assert ca.patch(f"/api/ai/connections/{pid2}/model", headers=hdr, json={"model": "openai/gpt-4o-mini"}).status_code == 200
    assert ca.post(f"/api/ai/connections/{pid2}/refresh", headers=hdr).status_code == 200
    assert ca.post(f"/api/ai/connections/{pid2}/test", headers=hdr).status_code == 200

    assert ca.post("/api/ai/chat", headers=hdr, json={"pertanyaan": "Status server?"}).status_code == 200
    assert len(ca.get("/api/ai/chat").json()["riwayat"]) == 2
    assert ca.post("/api/ai/chat/reset", headers=hdr).status_code == 200
    assert ca.get("/api/ai/chat").json()["riwayat"] == []

    assert ca.delete(f"/api/ai/connections/{pid2}", headers=hdr).status_code == 200
    assert ca.delete(f"/api/ai/connections/{pid2}", headers=hdr).status_code == 404


def test_audit_external_merge_filters_and_csv(env):
    ca = TestClient(env["app"])
    _login(ca, "admin", "AdminPass12345!")

    ext_path = env["app"].state.cfg["AUDIT_EKSTERNAL_PATH"]
    audit_bersama.tulis(
        ext_path,
        "TELEGRAM_BLOKIR",
        aktor="tg:@SatriaArya23",
        kode=200,
        ket="198.51.100.77/32 [Permanent]",
        waktu_utc="2026-12-16T08:00:00Z",
    )

    aud = ca.get("/api/audit?cari=198.51.100.77").json()
    assert aud["total"] == 1
    assert aud["rows"][0]["jenis"] == "TELEGRAM_BLOKIR"
    assert aud["rows"][0]["kode_http"] == 200

    csv_r = ca.get("/api/audit.csv?cari=198.51.100.77")
    assert csv_r.status_code == 200
    assert "TELEGRAM_BLOKIR" in csv_r.text


def test_settings_users_lifecycle_and_telegram_clear(env):
    ca = TestClient(env["app"])
    hdr, me_data = _login(ca, "admin", "AdminPass12345!")
    admin_id = me_data["user"]["id"]

    # Validasi username tidak sah & duplikat
    assert ca.post("/api/users", headers=hdr, json={"username": "Bad User!", "nama": "X", "peran": "analis"}).status_code == 400
    assert ca.post("/api/users", headers=hdr, json={"username": "admin", "nama": "Dup", "peran": "admin"}).status_code == 400

    # Tidak boleh mengubah akun sendiri dari halaman manajemen user
    assert ca.patch(f"/api/users/{admin_id}", headers=hdr, json={"aksi": "nonaktif"}).status_code == 400

    # Buat user baru, ubah peran, nonaktifkan, aktifkan kembali, dan reset sandi
    r_new = ca.post("/api/users", headers=hdr, json={"username": "dewi.sec", "nama": "Dewi", "peran": "analis"})
    assert r_new.status_code == 200
    users = ca.get("/api/users").json()["rows"]
    dewi = next(u for u in users if u["username"] == "dewi.sec")

    assert ca.patch(f"/api/users/{dewi['id']}", headers=hdr, json={"aksi": "peran", "peran": "admin"}).status_code == 200
    assert ca.patch(f"/api/users/{dewi['id']}", headers=hdr, json={"aksi": "nonaktif"}).status_code == 200
    cd = TestClient(env["app"])
    assert cd.post("/api/auth/login", json={"username": "dewi.sec", "password": r_new.json()["temporary_password"]}).status_code == 401

    assert ca.patch(f"/api/users/{dewi['id']}", headers=hdr, json={"aksi": "aktif"}).status_code == 200
    r_rst = ca.patch(f"/api/users/{dewi['id']}", headers=hdr, json={"aksi": "reset"})
    assert r_rst.status_code == 200 and len(r_rst.json()["temporary_password"]) >= 12

    # Telegram save lalu hapus kredensial
    assert ca.put(
        "/api/settings/telegram",
        headers=hdr,
        json={"bot_token": "123456:AAHtesttoken1234567890", "chat_id": "999888", "aktif": True},
    ).status_code == 200
    assert ca.delete("/api/settings/telegram", headers=hdr).status_code == 200
    assert ca.get("/api/settings/telegram").json()["info"]["ada_token"] is False


def test_profile_avatar_upload_serve_and_remove(env):
    ca = TestClient(env["app"])
    hdr, me_data = _login(ca, "admin", "AdminPass12345!")
    uid = me_data["user"]["id"]

    # Berkas bukan gambar ditolak (400)
    r_bad = ca.post(
        "/api/profile",
        headers=hdr,
        data={"nama": "Admin", "avatar_warna": "biru"},
        files={"foto": ("fake.png", io.BytesIO(b"not-a-real-image-file"), "image/png")},
    )
    assert r_bad.status_code == 400

    # Header PNG valid diterima dan disajikan lewat /api/avatars/{uid}
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    r_ok = ca.post(
        "/api/profile",
        headers=hdr,
        data={"nama": "Satria Admin", "avatar_warna": "biru"},
        files={"foto": ("avatar.png", io.BytesIO(png_bytes), "image/png")},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["user"]["avatar_url"]
    r_img = ca.get(f"/api/avatars/{uid}")
    assert r_img.status_code == 200 and r_img.headers["content-type"] == "image/png"

    # Hapus foto profil
    r_rm = ca.post("/api/profile", headers=hdr, data={"nama": "Satria Admin", "avatar_warna": "emas", "hapus_foto": "true"})
    assert r_rm.status_code == 200 and r_rm.json()["user"]["avatar_url"] is None
    assert ca.get(f"/api/avatars/{uid}").status_code == 404


def test_uploader_v1_edge_cases_and_token_scope(env):
    c = TestClient(env["app"])
    raw = gzip.compress(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    sha = hashlib.sha256(raw).hexdigest()
    hdr_up = {"Authorization": "Bearer " + env["tok_up"]}
    hdr_rd = {"Authorization": "Bearer " + env["tok_rd"]}

    # Token salah -> 401; token upload tidak diterima di endpoint read -> 401
    assert c.get("/api/v1/files", headers={"Authorization": "Bearer invalid"}).status_code == 401
    assert c.get("/api/v1/files", headers=hdr_up).status_code == 401
    # Non-gzip -> 415
    bad_raw = b"plain-text-not-gzip"
    assert c.put(
        "/api/v1/upload/cap_20261216_010000.hdr.pcap.gz",
        content=bad_raw,
        headers={**hdr_up, "X-Content-SHA256": hashlib.sha256(bad_raw).hexdigest(), "Content-Length": str(len(bad_raw))},
    ).status_code == 415
    # Checksum tidak cocok -> 422
    assert c.put(
        "/api/v1/upload/cap_20261216_020000.hdr.pcap.gz",
        content=raw,
        headers={**hdr_up, "X-Content-SHA256": "0" * 64, "Content-Length": str(len(raw))},
    ).status_code == 422
    # Unggah sah -> 201, duplikat nama sama -> 409
    url = "/api/v1/upload/cap_20261216_030000.hdr.pcap.gz"
    r_ok = c.put(url, content=raw, headers={**hdr_up, "X-Content-SHA256": sha, "Content-Length": str(len(raw))})
    assert r_ok.status_code == 201
    r_dup = c.put(url, content=raw, headers={**hdr_up, "X-Content-SHA256": sha, "Content-Length": str(len(raw))})
    assert r_dup.status_code == 409

    # Endpoint baca dengan token read
    assert c.get("/api/v1/summary", headers=hdr_rd).status_code == 200
    fl = c.get("/api/v1/files", headers=hdr_rd).json()
    assert fl["total"] == 1
    fid = fl["items"][0]["id"]
    assert c.get(f"/api/v1/files/{fid}/download", headers=hdr_rd).status_code == 200
    assert c.get("/api/v1/audit", headers=hdr_rd).status_code == 200


def test_score_threshold_map_metrics_and_observed_ips(env):
    ca = TestClient(env["app"])
    _login(ca, "admin", "AdminPass12345!")

    # /api/models mengembalikan peta_skor (skala 0-100 & titik_ip) + evaluasi_ringkas operasional
    m = ca.get("/api/models").json()
    assert m["peta_skor"]["skala"]["cutoff_medium"] == 60.0
    assert m["peta_skor"]["skala"]["cutoff_high"] == 80.0
    ips_on_chart = {p["ip"]: p for p in m["peta_skor"]["titik_ip"]}
    assert "198.51.100.25" in ips_on_chart and ips_on_chart["198.51.100.25"]["idx"] >= 60.0
    assert "203.0.113.88" in ips_on_chart and ips_on_chart["203.0.113.88"]["tier"] == "normal"
    assert ips_on_chart["203.0.113.88"]["idx"] < 60.0
    assert m["evaluasi_ringkas"]["operational"]["total_flows"] >= 2
    assert m["evaluasi_ringkas"]["operational"]["normal_ips"] >= 1
    assert m["evaluasi_ringkas"]["operational"]["anomalous_ips"] >= 1

    # /api/ip/{ip} untuk IP anomali vs IP normal mengembalikan profil_skor 0-100 yang jelas
    atk = ca.get("/api/ip/198.51.100.25").json()
    assert atk["profil_skor"]["tier"] in ("medium", "high")
    assert atk["profil_skor"]["indeks_puncak"] >= 60.0
    assert len(atk["profil_skor"]["riwayat_skor"]) >= 1
    assert "Anomaly" in atk["profil_skor"]["alasan"]

    norm = ca.get("/api/ip/203.0.113.88").json()
    assert norm["profil_skor"]["tier"] == "normal"
    assert norm["profil_skor"]["indeks_puncak"] < 60.0
    assert len(norm["recent_flows"]) >= 1
    assert "below the active Dual-IF decision thresholds" in norm["profil_skor"]["alasan"]

    # /api/observed-ips mendukung filter all / normal / high dan pencarian IP
    obs_all = ca.get("/api/observed-ips").json()
    assert obs_all["ready"] is True and obs_all["counts"]["all"] >= 2
    obs_norm = ca.get("/api/observed-ips?tier=normal").json()
    assert any(r["ip"] == "203.0.113.88" and r["tier"] == "normal" for r in obs_norm["rows"])
    assert all(r["tier"] == "normal" for r in obs_norm["rows"])
    obs_search = ca.get("/api/observed-ips?cari=203.0.113").json()
    assert len(obs_search["rows"]) == 1 and obs_search["rows"][0]["ip"] == "203.0.113.88"
