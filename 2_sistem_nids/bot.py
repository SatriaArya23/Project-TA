# -*- coding: utf-8 -*-
"""
Bot Telegram NIDS: pemantauan & kontrol blokir IP manual untuk administrator (layanan nids-bot).

  /status      modul deteksi berjalan? ringkasan 24 jam, kondisi server
  /ringkasan   anomali 24 jam (atau /ringkasan 7h) per jenis + IP teratas
  /ip <ip>     rincian satu IP sumber
  /hampir      IP yang hampir ditandai anomali
  /diblokir    daftar IP yang sedang diblokir di firewall
  /blokir      blokir IP manual: /blokir <ip> [1j|24j|7h|permanen] [alasan]
  /buka        buka blokir IP: /buka <ip>
  /bantuan     daftar perintah

Keamanan:
* Hanya menjawab pesan & tombol interaktif (callback_query) dari chat TELEGRAM_CHAT_ID;
  pesan atau klik dari chat lain diabaikan tanpa balasan.
* Memakai long polling (getUpdates), jadi tidak perlu membuka port apa pun di server.
* Pemblokiran firewall dijalankan oleh layanan terpisah (nids-blokir.path) setelah menulis daftar ke JSON bersama.

Token & chat ID dibaca dari lingkungan (TELEGRAM_TOKEN, TELEGRAM_CHAT_ID; di server /etc/nids-deteksi/rahasia.env).
"""
import argparse
import os
import signal
import sys
import time
import traceback
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nids import asisten_ai                                       # noqa: E402
from nids import audit_bersama                                    # noqa: E402
from nids import blokir as bk                                       # noqa: E402
from nids.laporan import (PERINTAH_MENU, aksi_ai_callback_telegram,   # noqa: E402
                          aksi_ai_ip_callback_telegram, aksi_ai_telegram,
                          aksi_blokir_telegram, jawab, panel_ai_telegram)
from nids.sistem import kondisi                                   # noqa: E402
from nids.telegram import kirim_telegram, panggil_api             # noqa: E402
from nids import telegram_konfig                                  # noqa: E402

BATAS_PER_MENIT = 20


def cetak(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def urai(teks):
    """'/ip@NamaBot 1.2.3.4' -> ('ip', '1.2.3.4'); bukan perintah -> None."""
    teks = (teks or "").strip()
    if not teks.startswith("/"):
        return None
    kepala, _, sisa = teks[1:].partition(" ")
    perintah = kepala.split("@", 1)[0].strip().lower()
    return (perintah, sisa.strip()) if perintah else None


def urai_callback(data):
    """'blk:1j:1.2.3.4' / 'blk:perm:1.2.3.4' / 'unblk:1.2.3.4' -> (aksi, argumen) atau None."""
    bagian = (data or "").strip().split(":", 2)
    if len(bagian) == 3 and bagian[0] == "blk" and bagian[2]:
        durasi = "permanen" if bagian[1] == "perm" else bagian[1]
        return "blokir", "%s %s via tombol Telegram" % (bagian[2], durasi)
    if len(bagian) == 2 and bagian[0] == "unblk" and bagian[1]:
        return "buka", bagian[1]
    return None


def label_pengirim(obj):
    f = obj.get("from") or {}
    u = f.get("username")
    if u:
        return "telegram (@%s)" % u
    nama = " ".join(x for x in (f.get("first_name"), f.get("last_name")) if x).strip()
    return ("telegram (%s)" % nama) if nama else "telegram"


def tangani_callback(cb, token, chat, path_log, path_blokir, path_audit=None, path_ai=asisten_ai.PATH_BAWAAN,
                     path_ai_usage=None):
    msg = cb.get("message") or {}
    dari_chat = str((msg.get("chat") or {}).get("id", ""))
    if dari_chat != chat:
        cetak("callback dari chat lain diabaikan (chat id %s)" % dari_chat)
        return
    data_cb = (cb.get("data") or "").strip()
    if data_cb.startswith("ai:ip:"):
        ip_req = data_cb[6:].strip()
        oleh = label_pengirim(cb)
        try:
            panggil_api(token, "answerCallbackQuery",
                        {"callback_query_id": cb["id"], "text": ("Menganalisis %s dengan AI…" % ip_req)[:180]},
                        batas_waktu=10)
        except RuntimeError as ex:
            cetak("answerCallbackQuery gagal:", ex)
        kw_cb = {"path_ai": path_ai, "path_blokir": path_blokir}
        if path_ai_usage:
            kw_cb["path_usage"] = path_ai_usage
            kw_cb["aktor"] = oleh
        teks, markup, ket_audit, ok_ai = aksi_ai_ip_callback_telegram(ip_req, path_log, **kw_cb)
        if path_audit and ket_audit:
            audit_bersama.tulis(path_audit, "TELEGRAM_AI" if ok_ai else "TELEGRAM_AI_GAGAL",
                                aktor=oleh, kode=(200 if ok_ai else 400), ket=ket_audit)
        ok, _, ket = kirim_telegram(token, chat, teks, reply_markup=markup)
        cetak("tombol %s oleh %s -> %s" % (data_cb, oleh, "terkirim" if ok else "GAGAL: %s" % ket))
        return
    if data_cb.startswith("ai:"):
        oleh = label_pengirim(cb)
        teks, markup, toast, ket_audit = aksi_ai_callback_telegram(data_cb, path_ai=path_ai)
        if path_audit and ket_audit:
            gagal = ket_audit.startswith("gagal")
            audit_bersama.tulis(path_audit, "TELEGRAM_AI_GAGAL" if gagal else "TELEGRAM_AI",
                                aktor=oleh, kode=(400 if gagal else 200), ket=ket_audit)
        try:
            panggil_api(token, "answerCallbackQuery", {"callback_query_id": cb["id"], "text": toast[:180]},
                        batas_waktu=10)
        except RuntimeError as ex:
            cetak("answerCallbackQuery gagal:", ex)
        if teks is not None and msg.get("message_id"):
            payload = {"chat_id": chat, "message_id": msg["message_id"], "text": teks,
                       "parse_mode": "HTML", "disable_web_page_preview": True}
            if markup is not None:
                payload["reply_markup"] = markup
            try:
                panggil_api(token, "editMessageText", payload, batas_waktu=10)
            except RuntimeError as ex:
                if "message is not modified" not in str(ex).lower():
                    cetak("editMessageText gagal:", ex)
        cetak("tombol %s oleh %s -> %s" % (data_cb, oleh, toast))
        return
    hasil_urai = urai_callback(data_cb)
    if not hasil_urai:
        try:
            panggil_api(token, "answerCallbackQuery", {"callback_query_id": cb["id"], "text": "Tombol tidak dikenal"},
                        batas_waktu=10)
        except RuntimeError:
            pass
        return
    aksi, arg = hasil_urai
    oleh = label_pengirim(cb)
    teks, markup, ringkas = aksi_blokir_telegram(aksi, arg, oleh, path_blokir, path_log=path_log)
    if path_audit:
        gagal = teks.startswith("×") or teks.startswith("Format:")
        j = ("TELEGRAM_BLOKIR_GAGAL" if aksi == "blokir" else "TELEGRAM_BUKA") if gagal else (
            "TELEGRAM_BLOKIR" if aksi == "blokir" else "TELEGRAM_BUKA")
        audit_bersama.tulis(path_audit, j, aktor=oleh, kode=(400 if gagal else 200), ket=ringkas)
    try:
        panggil_api(token, "answerCallbackQuery", {"callback_query_id": cb["id"], "text": ringkas[:180]},
                    batas_waktu=10)
    except RuntimeError as ex:
        cetak("answerCallbackQuery gagal:", ex)
    if markup is not None and msg.get("message_id"):
        try:
            panggil_api(token, "editMessageReplyMarkup",
                        {"chat_id": chat, "message_id": msg["message_id"], "reply_markup": markup},
                        batas_waktu=10)
        except RuntimeError as ex:
            cetak("editMessageReplyMarkup gagal:", ex)
    ok, _, ket = kirim_telegram(token, chat, teks)
    cetak("tombol %s oleh %s -> %s" % (aksi, oleh, "terkirim" if ok else "GAGAL: %s" % ket))


def _muat_kredensial(path_konfig, env_token, env_chat):
    """Baca kredensial Telegram efektif (dashboard JSON > env). Kembalikan (token, chat, siap)."""
    cfg = telegram_konfig.baca_efektif(path_konfig or None, env_token=env_token, env_chat_id=env_chat)
    return cfg["token"], cfg["chat_id"], bool(cfg["siap"])


def _tidur_pantau(detik, berhenti):
    akhir = time.monotonic() + detik
    while not berhenti["ya"] and time.monotonic() < akhir:
        time.sleep(min(0.5, max(0.05, akhir - time.monotonic())))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default="/var/lib/nids-deteksi/deteksi.db")
    ap.add_argument("--diblokir", default=bk.PATH_BAWAAN)
    ap.add_argument("--ai-konfig", default=asisten_ai.PATH_BAWAAN)
    ap.add_argument("--ai-usage", default=asisten_ai.USAGE_PATH_BAWAAN)
    ap.add_argument("--audit-eksternal", default=audit_bersama.PATH_BAWAAN)
    ap.add_argument("--telegram-konfig", default=os.environ.get("NIDS_TELEGRAM_CONFIG", telegram_konfig.PATH_BAWAAN))
    a = ap.parse_args()

    env_token = (os.environ.get("TELEGRAM_TOKEN") or "").strip()
    env_chat = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip()
    berhenti = {"ya": False}
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: berhenti.update(ya=True))

    token_aktif = chat_aktif = ""
    sudah_tunggu = False
    mulai, offset, jejak = time.time(), None, deque()

    while not berhenti["ya"]:
        token, chat, siap = _muat_kredensial(a.telegram_konfig, env_token, env_chat)
        if not siap:
            if not sudah_tunggu or token_aktif:
                cetak("Telegram belum aktif / dijeda; menunggu konfigurasi dari dashboard atau env...")
                sudah_tunggu = True
                token_aktif = chat_aktif = ""
            _tidur_pantau(5, berhenti)
            continue

        sudah_tunggu = False
        if token != token_aktif or chat != chat_aktif:
            perubahan = bool(token_aktif)
            token_aktif, chat_aktif = token, chat
            offset = None
            mulai = time.time()
            try:
                panggil_api(token, "setMyCommands",
                            {"commands": [{"command": c, "description": d} for c, d in PERINTAH_MENU]},
                            batas_waktu=15)
            except RuntimeError as ex:
                cetak("setMyCommands gagal:", ex)
            cetak("konfigurasi Telegram diperbarui (hot-reload)" if perubahan
                  else "bot berjalan (long polling); hanya menjawab chat yang dikonfigurasi")

        try:
            r = panggil_api(token, "getUpdates",
                            {"timeout": 20, "offset": offset, "allowed_updates": ["message", "callback_query"]},
                            batas_waktu=30)
        except RuntimeError as ex:
            cetak("getUpdates gagal:", ex)
            _tidur_pantau(5, berhenti)
            continue
        for u in r.get("result", []):
            offset = u["update_id"] + 1
            if "callback_query" in u:
                try:
                    tangani_callback(u["callback_query"], token, chat, a.log, a.diblokir,
                                     path_audit=a.audit_eksternal, path_ai=a.ai_konfig,
                                     path_ai_usage=a.ai_usage)
                except Exception as ex:
                    traceback.print_exc()
                    cetak("galat callback:", ex)
                continue
            m = u.get("message") or {}
            dari_chat = str((m.get("chat") or {}).get("id", ""))
            if dari_chat != chat:
                cetak("pesan dari chat lain diabaikan (chat id %s)" % dari_chat)
                continue
            if m.get("date", 0) < mulai - 120:                 # tumpukan pesan lama saat bot mati
                continue
            p = urai(m.get("text"))
            if not p:
                continue
            kini = time.time()
            while jejak and kini - jejak[0] > 60:
                jejak.popleft()
            if len(jejak) >= BATAS_PER_MENIT:
                continue
            jejak.append(kini)
            markup = None
            try:
                oleh_tg = label_pengirim(m)
                if p[0] in ("blokir", "buka"):
                    teks, markup, ringkas = aksi_blokir_telegram(p[0], p[1], oleh_tg, a.diblokir, path_log=a.log)
                    gagal = teks.startswith("×") or teks.startswith("Format:")
                    j = ("TELEGRAM_BLOKIR_GAGAL" if gagal else "TELEGRAM_BLOKIR") if p[0] == "blokir" else "TELEGRAM_BUKA"
                    audit_bersama.tulis(a.audit_eksternal, j, aktor=oleh_tg, kode=(400 if gagal else 200), ket=ringkas)
                elif p[0] in ("ai", "modelai", "models", "analisis", "ringkasai", "tanya"):
                    if p[0] == "ai" and not p[1]:
                        teks, markup = panel_ai_telegram(a.ai_konfig, tampilan="menu")
                    elif p[0] == "models" and not p[1]:
                        teks, markup = panel_ai_telegram(a.ai_konfig, tampilan="list", hal=0, segarkan=True)
                    else:
                        teks = aksi_ai_telegram(p[0], p[1], a.log, path_ai=a.ai_konfig, path_blokir=a.diblokir,
                                                path_usage=a.ai_usage, aktor=oleh_tg)
                        if p[0] in ("ai", "modelai") and teks.startswith("✓"):
                            markup = {"inline_keyboard": [[
                                {"text": "≡ Ganti Model", "callback_data": "ai:list:0"},
                                {"text": "✦ Panel AI", "callback_data": "ai:menu"},
                            ]]}
                    gagal = teks.startswith("×")
                    audit_bersama.tulis(a.audit_eksternal, "TELEGRAM_AI_GAGAL" if gagal else "TELEGRAM_AI",
                                        aktor=oleh_tg, kode=(400 if gagal else 200),
                                        ket="/%s %s" % (p[0], (p[1] or "")[:120]))
                else:
                    teks = jawab(a.log, p[0], p[1], kondisi() if p[0] == "status" else None,
                                 diblokir=a.diblokir)
            except Exception as ex:                           # jangan sampai bot mati karena satu perintah
                traceback.print_exc()
                teks = "Maaf, terjadi galat saat memproses perintah (%s)." % type(ex).__name__
            ok, _, ket = kirim_telegram(token, chat, teks, reply_markup=markup)
            cetak("/%s oleh %s -> %s" % (p[0], (m.get("from") or {}).get("username") or "-",
                                         "terkirim" if ok else "GAGAL: %s" % ket))
    cetak("bot berhenti")
    return 0


if __name__ == "__main__":
    sys.exit(main())
