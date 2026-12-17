# -*- coding: utf-8 -*-
"""Konfigurasi backend FastAPI FlowGuard (membaca variabel lingkungan PENERIMA_* yang sama)."""
import os
import sys


def pastikan_path_nids():
    """Pastikan paket `nids` (2_sistem_nids atau /opt/ta-nids-server/nids) dapat diimpor."""
    lokasi = os.environ.get("PENERIMA_NIDS_PATH")
    kandidat = [lokasi] if lokasi else []
    cur = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        kandidat.append(cur)
        kandidat.append(os.path.join(cur, "2_sistem_nids"))
        kandidat.append(os.path.join(cur, "nids-deteksi"))
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    for p in kandidat:
        if p and os.path.isdir(os.path.join(p, "nids")) and p not in sys.path:
            sys.path.append(p)


def muat_konfigurasi(uji=None):
    """Bangun dict konfigurasi server dari environment + override opsional untuk pengujian."""
    cfg = {
        "DATA_DIR": os.environ.get("PENERIMA_DATA_DIR", "/var/lib/ta-nids-server"),
        "SECRET_KEY": os.environ.get("PENERIMA_SECRET_KEY"),
        "MAX_UPLOAD_MB": int(os.environ.get("PENERIMA_MAX_UPLOAD_MB", "512")),
        "MIN_FREE_MB": int(os.environ.get("PENERIMA_MIN_FREE_MB", "2048")),
        "SESSION_COOKIE_SECURE": os.environ.get("PENERIMA_COOKIE_SECURE", "1") == "1",
        "SESSION_COOKIE_NAME": "flowguard_sesi",
        "BEHIND_PROXY": os.environ.get("PENERIMA_BEHIND_PROXY", "1") == "1",
        "DETEKSI_DB": os.environ.get("PENERIMA_DETEKSI_DB", "/var/lib/nids-deteksi/deteksi.db"),
        "BLOKIR_PATH": os.environ.get("PENERIMA_BLOKIR", "/var/lib/nids-bersama/ip_diblokir.json"),
        "BLOKIR_STATUS_PATH": os.environ.get("PENERIMA_BLOKIR_STATUS", "/var/lib/nids-bersama/ip_diblokir_status.json"),
        "MODEL_DIR": os.environ.get("PENERIMA_MODEL_DIR", "/var/lib/nids-bersama/model"),
        "REKAM_CMD_PATH": os.environ.get("PENERIMA_REKAM_CMD", "/var/lib/nids-bersama/rekam_perintah.json"),
        "REKAM_STATUS_PATH": os.environ.get("PENERIMA_REKAM_STATUS", "/var/lib/nids-bersama/rekam_status.json"),
        "AI_CONFIG_PATH": os.environ.get("PENERIMA_AI_CONFIG", "/var/lib/nids-bersama/ai_konfig.json"),
        "AI_USAGE_EKSTERNAL_PATH": os.environ.get(
            "PENERIMA_AI_USAGE_EKSTERNAL", "/var/lib/nids-bersama/ai_penggunaan_eksternal.jsonl"
        ),
        "TELEGRAM_CONFIG_PATH": os.environ.get(
            "PENERIMA_TELEGRAM_CONFIG", "/var/lib/nids-bersama/telegram_konfig.json"
        ),
        "AUDIT_EKSTERNAL_PATH": os.environ.get(
            "PENERIMA_AUDIT_EKSTERNAL", "/var/lib/nids-bersama/audit_eksternal.jsonl"
        ),
        "DOCS_PUBLIC": os.environ.get("PENERIMA_DOCS_PUBLIC", "0") == "1",
        "CORS_ORIGINS": [
            x.strip() for x in (os.environ.get("PENERIMA_CORS_ORIGINS") or "").split(",") if x.strip()
        ],
        "AI_TRANSPORT": None,
        "TELEGRAM_API_FN": None,
        "TELEGRAM_SEND_FN": None,
    }
    if uji:
        cfg.update(uji)
    if not cfg.get("SECRET_KEY"):
        raise RuntimeError("PENERIMA_SECRET_KEY belum diatur")
    cfg["DB_PATH"] = os.path.join(cfg["DATA_DIR"], "penerima.db")
    cfg["BERKAS_DIR"] = os.path.join(cfg["DATA_DIR"], "berkas")
    os.makedirs(cfg["BERKAS_DIR"], exist_ok=True)
    return cfg
