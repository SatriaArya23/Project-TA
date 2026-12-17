# -*- coding: utf-8 -*-
"""Uji konfigurasi Telegram bersama & hot-reload (nids-deteksi & nids-bot)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot                                      # noqa: E402
from nids import telegram_konfig                # noqa: E402
from nids.telegram import Notifikasi            # noqa: E402

TOKEN_A = "123456789:AAH_test_token_alpha_123456"
TOKEN_B = "987654321:BBH_test_token_bravo_987654"
CHAT_A = "555123456"
CHAT_B = "-1001987654321"


def test_validasi_dan_samarkan():
    assert telegram_konfig.validasi_token("  " + TOKEN_A + " ") == TOKEN_A
    assert telegram_konfig.validasi_chat_id(" " + CHAT_B + " ") == CHAT_B
    samar = telegram_konfig.samarkan_token(TOKEN_A)
    assert "••••" in samar and "AAH_test_token" not in samar and samar.startswith("123456")
    assert telegram_konfig.samarkan_token("") == ""

    with pytest.raises(ValueError):
        telegram_konfig.validasi_token("bukan-token")
    with pytest.raises(ValueError):
        telegram_konfig.validasi_token("123:pendek")
    with pytest.raises(ValueError):
        telegram_konfig.validasi_chat_id("abc12345")


def test_simpan_baca_efektif_dan_fallback_env(tmp_path):
    p = str(tmp_path / "telegram_konfig.json")

    # 1) Sebelum berkas dibuat: fallback ke env
    cfg_env = telegram_konfig.baca_efektif(p, env_token=TOKEN_A, env_chat_id=CHAT_A, env_nama_server="VPS Env")
    assert cfg_env["siap"] is True and cfg_env["sumber"] == "env" and cfg_env["nama_server"] == "VPS Env"

    # 2) Tanpa env dan tanpa berkas -> ringkas_aman baca status sensor 'aktif' sebagai server_env
    r_srv = telegram_konfig.ringkas_aman(p, status_sensor={"telegram": "aktif", "nama_server": "VPS Uji", "jeda_notifikasi": "300"})
    assert r_srv["sumber"] == "server_env" and r_srv["siap"] is True and r_srv["nama_server"] == "VPS Uji"
    assert r_srv["jeda_menit"] == 5 and "token" not in r_srv

    # 3) Simpan lewat dashboard -> override env, token tidak muncul utuh pada ringkas_aman
    res = telegram_konfig.simpan(p, token=TOKEN_B, chat_id=CHAT_B, nama_server="VPS Baru",
                                 jeda_detik=180, min_aliran=5, aktif=True, oleh="satria")
    assert res["sumber"] == "dashboard" and res["siap"] is True and res["ada_token"] is True
    assert TOKEN_B not in str(res) and res["chat_id"] == CHAT_B and res["jeda_menit"] == 3 and res["min_aliran"] == 5

    # 4) Simpan ulang dengan token kosong -> token tersimpan dipertahankan, bisa menjeda (aktif=False)
    res2 = telegram_konfig.simpan(p, token="", chat_id=CHAT_B, nama_server="VPS Baru",
                                  jeda_detik=240, min_aliran=4, aktif=False, oleh="satria")
    assert res2["aktif"] is False and res2["siap"] is False and res2["ada_token"] is True
    eff = telegram_konfig.baca_efektif(p, env_token=TOKEN_A, env_chat_id=CHAT_A)
    assert eff["token"] == TOKEN_B and eff["siap"] is False and eff["jeda_detik"] == 240

    # 5) Hapus kredensial tersimpan -> kembali ke fallback env bila ada
    telegram_konfig.simpan(p, hapus_token=True, chat_id="", aktif=True, oleh="satria", izinkan_tanpa_chat=True)
    eff2 = telegram_konfig.baca_efektif(p, env_token=TOKEN_A, env_chat_id=CHAT_A)
    assert eff2["token"] == TOKEN_A and eff2["chat_id"] == CHAT_A and eff2["sumber"] == "env"


def test_deteksi_chat_dan_konflik_409():
    def fake_api(tok, metode, params=None, batas_waktu=12):
        assert tok == TOKEN_A
        if metode == "getMe":
            return {"ok": True, "result": {"username": "asuna_demo_bot", "first_name": "ASUNA Demo"}}
        if metode == "getUpdates":
            return {"ok": True, "result": [
                {"update_id": 1, "message": {"chat": {"id": int(CHAT_A), "type": "private", "first_name": "Satria", "username": "satria"}}},
                {"update_id": 2, "message": {"chat": {"id": int(CHAT_B), "type": "supergroup", "title": "SOC Alerts"}}},
                {"update_id": 3, "message": {"chat": {"id": int(CHAT_A), "type": "private", "first_name": "Satria", "username": "satria"}}},
            ]}
        raise AssertionError(metode)

    hasil = telegram_konfig.deteksi_chat(TOKEN_A, panggil=fake_api)
    assert hasil["bot_username"] == "asuna_demo_bot" and hasil["konflik_polling"] is False
    assert [c["chat_id"] for c in hasil["chat"]] == [CHAT_A, CHAT_B]
    assert hasil["chat"][1]["judul"] == "SOC Alerts" and hasil["chat"][1]["tipe"] == "supergroup"

    def fake_409(tok, metode, params=None, batas_waktu=12):
        if metode == "getMe":
            return {"ok": True, "result": {"username": "asuna_live_bot", "first_name": "ASUNA Live"}}
        raise RuntimeError("HTTP 409 Conflict: terminated by other getUpdates request")

    hasil409 = telegram_konfig.deteksi_chat(TOKEN_A, panggil=fake_409)
    assert hasil409["bot_username"] == "asuna_live_bot" and hasil409["konflik_polling"] is True and hasil409["chat"] == []


def test_uji_kirim():
    dikirim = []

    def fake_send(tok, cid, teks):
        dikirim.append((tok, cid, teks))
        return True, 1700000000, None

    res = telegram_konfig.uji_kirim(TOKEN_A, CHAT_A, nama_server="VPS Uji", kirim=fake_send)
    assert res["ok"] is True and res["chat_id"] == CHAT_A and res["latensi_detik"] >= 0
    assert len(dikirim) == 1 and "VPS Uji" in dikirim[0][2] and "Uji Koneksi Telegram" in dikirim[0][2]

    with pytest.raises(RuntimeError, match="chat not found"):
        telegram_konfig.uji_kirim(TOKEN_A, CHAT_A, kirim=lambda t, c, tx: (False, None, "HTTP 400 chat not found"))


def test_notifikasi_dan_bot_hot_reload(tmp_path):
    p = str(tmp_path / "telegram_konfig.json")
    # Mulai tanpa env dan tanpa berkas -> nonaktif
    notif = Notifikasi(None, None, sinkron=True, path_konfig=p, periksa_detik=0)
    assert notif.aktif is False
    assert bot._muat_kredensial(p, "", "") == ("", "", False)

    # Admin mengisi lewat dashboard -> hot-reload langsung mengaktifkan Notifikasi & bot
    telegram_konfig.simpan(p, token=TOKEN_A, chat_id=CHAT_A, nama_server="PT Demo",
                           jeda_detik=120, min_aliran=2, aktif=True, oleh="admin")
    assert notif.periksa_konfig() is True
    assert notif.aktif is True and notif.token == TOKEN_A and notif.chat_id == CHAT_A
    assert notif.nama_server == "PT Demo" and notif.jeda == 120 and notif.min_aliran == 2
    assert bot._muat_kredensial(p, "", "") == (TOKEN_A, CHAT_A, True)

    # Tidak berubah -> periksa_konfig mengembalikan False (murah, cukup stat)
    assert notif.periksa_konfig() is False

    # Admin menjeda notifikasi -> langsung nonaktif
    telegram_konfig.simpan(p, chat_id=CHAT_A, aktif=False, oleh="admin")
    assert notif.periksa_konfig() is True
    assert notif.aktif is False
    assert bot._muat_kredensial(p, "", "") == (TOKEN_A, CHAT_A, False)


def test_gaya_telegram_tanpa_emote_kartun():
    """Notifikasi & tombol Telegram memakai simbol tipografi bersih (Opsi A), tanpa emote kartun."""
    from nids.telegram import susun_pesan, susun_tombol_blokir
    from nids.laporan import BANTUAN, tombol_blokir_ip

    emote_terlarang = ("🔴", "🟠", "🟢", "🟡", "✅", "❌", "🚫", "🔒", "🔓", "🧠", "🤖", "🛡️", "📊", "🔎", "⚠️", "🧪", "📋", "⚡", "ℹ️")
    f = {
        "_mulai_us": 1_761_800_000_000_000, "Destination Port": 22,
        "agg_ip_aliran": 35, "agg_ip_port_unik": 1, "agg_ip_rasio_gagal": 0.9, "agg_ip_aliran_ssh": 35,
    }
    msg = susun_pesan("203.0.113.66", [(1, f, (0.85, 0.88, "A+C"))], 0, "VPS Uji", 300)
    assert msg.startswith("▲ <b>ASUNA · Anomali TINGGI</b>") and "ASUNA NIDS" not in msg
    mk = susun_tombol_blokir("203.0.113.66")
    assert "⊘ Blokir 1 Jam" in str(mk) and "⊗ Blokir Permanen" in str(mk) and "✦ Analisis AI" in str(mk)
    mk_buka = tombol_blokir_ip("203.0.113.66", diblokir=True)
    assert "↺ Buka Blokir" in str(mk_buka) and "ASUNA NIDS" not in BANTUAN
    gabungan = msg + str(mk) + str(mk_buka) + BANTUAN
    for em in emote_terlarang:
        assert em not in gabungan, f"Found disallowed cartoon emoji {em!r} in Telegram output"
