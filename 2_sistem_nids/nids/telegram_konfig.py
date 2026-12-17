# -*- coding: utf-8 -*-
"""
Konfigurasi notifikasi Telegram bersama (dashboard FlowGuard, nids-deteksi, dan nids-bot).

* Disimpan di `/var/lib/nids-bersama/telegram_konfig.json` (izin 0660, tulis atomik + flock)
  sehingga administrator perusahaan baru cukup memasukkan Bot Token & Chat ID lewat dashboard
  (`Settings > Notifications`) tanpa menyentuh SSH atau berkas `.env`.
* Tetap kompatibel dengan konfigurasi lama (`/etc/nids-deteksi/rahasia.env`): bila berkas JSON
  belum dibuat atau token/chat belum diisi di dashboard, `baca_efektif()` otomatis memakai
  variabel lingkungan `TELEGRAM_TOKEN` dan `TELEGRAM_CHAT_ID`.
* Token bot tidak pernah dikembalikan secara utuh oleh `ringkas_aman()` dan selalu disamarkan
  dalam pesan galat.

Hanya memakai pustaka standar Python.
"""
import contextlib
import html
import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

from .log_anomali import sekarang_us
from .telegram import kirim_telegram, panggil_api, teks_wita

PATH_BAWAAN = "/var/lib/nids-bersama/telegram_konfig.json"

_TOKEN_RE = re.compile(r"^\d{5,20}:[A-Za-z0-9_-]{10,120}$")
_CHAT_ID_RE = re.compile(r"^-?\d{5,20}$")

JEDA_MIN_DETIK = 60
JEDA_MAKS_DETIK = 7200
MIN_ALIRAN_MIN = 1
MIN_ALIRAN_MAKS = 50


def _sekarang_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def samarkan_token(token):
    """Samarkan Bot Token untuk ditampilkan di UI/log; jangan pernah membocorkan rahasia."""
    t = (token or "").strip()
    if not t:
        return ""
    if len(t) <= 10:
        return "••••" + t[-3:]
    return "%s••••%s" % (t[:6], t[-4:])


def validasi_token(token):
    t = (token or "").strip()
    if not _TOKEN_RE.match(t):
        raise ValueError("Invalid Telegram Bot Token format (expected e.g. 123456789:AAH...).")
    return t


def validasi_chat_id(chat_id):
    c = str(chat_id or "").strip()
    if not _CHAT_ID_RE.match(c):
        raise ValueError("Invalid Telegram Chat ID (expected numeric ID, e.g. 123456789 or -1001234567890).")
    return c


def _batas_int(val, bawaan, mn, mx, label):
    if val is None or val == "":
        return bawaan
    try:
        n = int(val)
    except (TypeError, ValueError):
        raise ValueError("Invalid integer value for %s." % label)
    if n < mn or n > mx:
        raise ValueError("%s must be between %d and %d." % (label, mn, mx))
    return n


@contextlib.contextmanager
def _kunci(path):
    if fcntl is None:
        yield
        return
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    lock_path = os.path.join(folder, ".telegram_konfig.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o660)
    try:
        try:
            os.fchmod(fd, 0o660)
        except OSError:
            pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def baca_mentah(path=PATH_BAWAAN):
    """Baca JSON mentah dari disk; kembalikan None bila berkas belum ada atau rusak."""
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _tulis_atomik(path, data):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".telegram_konfig.", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        try:
            os.chmod(tmp, 0o660)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def baca_efektif(path=PATH_BAWAAN, env_token=None, env_chat_id=None, env_nama_server="",
                 env_jeda=600, env_min_aliran=3):
    """Gabungkan konfigurasi dashboard (prioritas utama) dengan fallback env server."""
    raw = baca_mentah(path)
    e_tok = (env_token or "").strip()
    e_chat = (env_chat_id or "").strip()
    e_nama = (env_nama_server or "").strip()

    if raw is not None:
        r_tok = (raw.get("token") or "").strip()
        r_chat = str(raw.get("chat_id") or "").strip()
        token = r_tok or e_tok
        chat_id = r_chat or e_chat
        aktif = bool(raw.get("aktif", True))
        nama_server = (raw.get("nama_server") or "").strip() or e_nama
        try:
            jeda = max(JEDA_MIN_DETIK, min(JEDA_MAKS_DETIK, int(raw.get("jeda_detik") or env_jeda)))
        except (TypeError, ValueError):
            jeda = int(env_jeda)
        try:
            min_aliran = max(MIN_ALIRAN_MIN, min(MIN_ALIRAN_MAKS, int(raw.get("min_aliran") or env_min_aliran)))
        except (TypeError, ValueError):
            min_aliran = int(env_min_aliran)
        if r_tok and r_chat:
            sumber = "dashboard"
        elif token and chat_id:
            sumber = "env"
        elif r_tok:
            sumber = "dashboard_sebagian"
        else:
            sumber = "belum"
        diperbarui_utc = raw.get("diperbarui_utc")
        diperbarui_oleh = raw.get("diperbarui_oleh") or ""
    else:
        token = e_tok
        chat_id = e_chat
        aktif = True
        nama_server = e_nama
        jeda = max(JEDA_MIN_DETIK, min(JEDA_MAKS_DETIK, int(env_jeda)))
        min_aliran = max(MIN_ALIRAN_MIN, min(MIN_ALIRAN_MAKS, int(env_min_aliran)))
        sumber = "env" if (token and chat_id) else "belum"
        diperbarui_utc = None
        diperbarui_oleh = ""

    return {
        "aktif": aktif,
        "siap": bool(aktif and token and chat_id),
        "token": token,
        "chat_id": chat_id,
        "nama_server": nama_server,
        "jeda_detik": jeda,
        "min_aliran": min_aliran,
        "sumber": sumber,
        "diperbarui_utc": diperbarui_utc,
        "diperbarui_oleh": diperbarui_oleh,
        "ada_berkas": raw is not None,
    }


def simpan(path=PATH_BAWAAN, token=None, chat_id=None, nama_server=None, jeda_detik=None,
           min_aliran=None, aktif=None, oleh="", hapus_token=False, izinkan_tanpa_chat=False):
    """Simpan konfigurasi Telegram secara atomik. Token kosong mempertahankan token tersimpan."""
    with _kunci(path):
        lama = baca_mentah(path) or {}
        if hapus_token:
            token_baru = ""
        elif token is not None and str(token).strip() != "":
            token_baru = validasi_token(token)
        else:
            token_baru = (lama.get("token") or "").strip()

        if hapus_token and (chat_id is None or str(chat_id).strip() == ""):
            chat_baru = ""
        elif chat_id is not None:
            c = str(chat_id).strip()
            if c:
                chat_baru = validasi_chat_id(c)
            elif token_baru and not izinkan_tanpa_chat:
                raise ValueError("Recipient Chat ID is required when a Bot Token is configured.")
            else:
                chat_baru = ""
        else:
            chat_baru = str(lama.get("chat_id") or "").strip()

        nama_baru = ((nama_server if nama_server is not None else lama.get("nama_server")) or "").strip()[:80]
        jeda_baru = _batas_int(
            jeda_detik if jeda_detik is not None else lama.get("jeda_detik", 600),
            600, JEDA_MIN_DETIK, JEDA_MAKS_DETIK, "Alert cooldown (seconds)",
        )
        min_baru = _batas_int(
            min_aliran if min_aliran is not None else lama.get("min_aliran", 3),
            3, MIN_ALIRAN_MIN, MIN_ALIRAN_MAKS, "Minimum anomalies per alert",
        )
        aktif_baru = bool(lama.get("aktif", True)) if aktif is None else bool(aktif)

        data = {
            "aktif": aktif_baru,
            "token": token_baru,
            "chat_id": chat_baru,
            "nama_server": nama_baru,
            "jeda_detik": jeda_baru,
            "min_aliran": min_baru,
            "diperbarui_utc": _sekarang_utc(),
            "diperbarui_oleh": (oleh or "").strip()[:64],
        }
        _tulis_atomik(path, data)
    return ringkas_aman(path)


def ringkas_aman(path=PATH_BAWAAN, env_token=None, env_chat_id=None, status_sensor=None):
    """Ringkasan aman untuk template dashboard — TIDAK PERNAH memuat Bot Token mentah."""
    cfg = baca_efektif(path, env_token=env_token, env_chat_id=env_chat_id)
    st = status_sensor or {}
    sensor_tg_aktif = st.get("telegram") == "aktif"
    sumber = cfg["sumber"]

    nama_server = cfg["nama_server"] or (st.get("nama_server") or "").strip()
    jeda_detik = cfg["jeda_detik"]
    min_aliran = cfg["min_aliran"]
    if not cfg["ada_berkas"] and st:
        try:
            if st.get("jeda_notifikasi"):
                jeda_detik = max(JEDA_MIN_DETIK, min(JEDA_MAKS_DETIK, int(st["jeda_notifikasi"])))
        except (TypeError, ValueError):
            pass
        try:
            if st.get("min_aliran_notifikasi"):
                min_aliran = max(MIN_ALIRAN_MIN, min(MIN_ALIRAN_MAKS, int(st["min_aliran_notifikasi"])))
        except (TypeError, ValueError):
            pass

    if sumber == "belum" and sensor_tg_aktif:
        sumber = "server_env"

    siap = cfg["siap"] or (sumber == "server_env" and cfg["aktif"])
    return {
        "aktif": cfg["aktif"],
        "siap": siap,
        "ada_token": bool(cfg["token"]),
        "token_samar": samarkan_token(cfg["token"]),
        "chat_id": cfg["chat_id"],
        "nama_server": nama_server,
        "jeda_detik": jeda_detik,
        "jeda_menit": max(1, round(jeda_detik / 60)),
        "min_aliran": min_aliran,
        "sumber": sumber,
        "sensor_aktif": sensor_tg_aktif,
        "diperbarui_utc": cfg["diperbarui_utc"],
        "diperbarui_oleh": cfg["diperbarui_oleh"],
        "ada_berkas": cfg["ada_berkas"],
    }


def deteksi_chat(token, panggil=None):
    """Verifikasi Bot Token via `getMe` dan temukan daftar chat terbaru via `getUpdates`."""
    tok = validasi_token(token)
    call = panggil or panggil_api

    me = call(tok, "getMe", None, batas_waktu=12)
    if not isinstance(me, dict) or not me.get("ok") or not isinstance(me.get("result"), dict):
        raise RuntimeError("Bot token verification failed (Telegram getMe returned an error).")
    bot_res = me["result"]
    bot_username = (bot_res.get("username") or "").strip()
    bot_nama = (bot_res.get("first_name") or "").strip()

    konflik_polling = False
    hasil_upd = []
    try:
        upd = call(tok, "getUpdates", {"limit": 25, "timeout": 0}, batas_waktu=12)
        if isinstance(upd, dict) and upd.get("ok"):
            hasil_upd = upd.get("result") or []
    except RuntimeError as ex:
        teks_ex = str(ex).lower()
        if "409" in teks_ex or "conflict" in teks_ex:
            konflik_polling = True
        else:
            raise

    terlihat = {}
    urutan = []
    for u in reversed(hasil_upd):
        if not isinstance(u, dict):
            continue
        msg = (u.get("message") or u.get("edited_message") or u.get("channel_post")
               or (u.get("callback_query") or {}).get("message") or {})
        ch = msg.get("chat") or {}
        cid = str(ch.get("id") or "").strip()
        if not cid or cid in terlihat:
            continue
        judul = (ch.get("title") or " ".join(
            x for x in (ch.get("first_name"), ch.get("last_name")) if x
        )).strip() or cid
        item = {
            "chat_id": cid,
            "judul": judul[:80],
            "tipe": (ch.get("type") or "private").strip(),
            "username": (ch.get("username") or "").strip(),
        }
        terlihat[cid] = item
        urutan.append(item)

    return {
        "bot_username": bot_username,
        "bot_nama": bot_nama,
        "chat": urutan[:10],
        "konflik_polling": konflik_polling,
    }


def uji_kirim(token, chat_id, nama_server="", kirim=None):
    """Kirim pesan uji ke Telegram dan ukur latensi pengirimannya."""
    tok = validasi_token(token)
    cid = validasi_chat_id(chat_id)
    send = kirim or kirim_telegram
    e = html.escape
    nama = (nama_server or "").strip()
    baris = [
        "✓ <b>FlowGuard · Uji Koneksi Telegram</b>",
        "%s%s" % (("<b>%s</b> · " % e(nama)) if nama else "", teks_wita(sekarang_us())),
        "",
        "Notifikasi Telegram berhasil terhubung melalui dashboard FlowGuard.",
        "Peringatan anomali jaringan dan perintah bot akan dikirim ke chat ini.",
    ]
    t0 = time.monotonic()
    ok, tg_date, ket = send(tok, cid, "\n".join(baris))
    dt = time.monotonic() - t0
    if not ok:
        raise RuntimeError(ket or "Failed to send Telegram test message.")
    return {
        "ok": True,
        "chat_id": cid,
        "latensi_detik": round(dt, 2),
        "telegram_date": tg_date,
    }
