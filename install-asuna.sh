#!/usr/bin/env bash
# ==============================================================================
# FlowGuard NIDS — Self-Hosted One-Command Installer untuk Server VPS Ubuntu
# ==============================================================================
# Pasang seluruh stack FlowGuard (Dashboard Web + Mesin Deteksi Dual-IF + Firewall
# nftables + Bot Telegram opsional + Branding Organisasi) pada VPS Ubuntu 22.04/24.04.
#
# Contoh pemakaian cepat:
#   # 1. Mode interaktif (dipandu langkah demi langkah):
#   sudo bash install-asuna.sh
#
#   # 2. Mode otomatis tanpa domain (akses aman via SSH tunnel):
#   sudo bash install-asuna.sh \
#       --org "PT Contoh Teknologi" \
#       --server-name "VPS Produksi" \
#       --no-domain --timezone WIB \
#       --baseline-minutes 5 \
#       --admin-user admin
#
#   # 3. Mode produksi dengan HTTPS Let's Encrypt & Bot Telegram:
#   sudo bash install-asuna.sh \
#       --org "PT Contoh Teknologi" \
#       --server-name "VPS Produksi" \
#       --domain nids.contoh.co.id \
#       --timezone WITA \
#       --model /path/ke/model.joblib \
#       --telegram-token "123456:ABC..." \
#       --telegram-chat-id "987654321" \
#       --admin-user admin
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
ORG_NAME=""
TAGLINE="Anomaly Surveillance & Network Alerts"
SERVER_NAME=""
DOMAIN=""
NO_DOMAIN=0
VPN_ONLY=0
PORT=8090
IFACE=""
TIMEZONE="WITA"
MODEL_PATH=""
BASELINE_MIN=0
ADMIN_USER=""
TG_TOKEN=""
TG_CHAT_ID=""
NON_INTERACTIVE=0

usage() {
    cat <<EOF
FlowGuard NIDS — Self-Hosted VPS Installer

Opsi:
  --org "<Nama>"            Nama perusahaan/organisasi (tampil di status bar & metadata)
  --server-name "<Nama>"    Label server VPS di status bar & notifikasi (default: hostname)
  --domain <host>           Domain HTTPS dashboard (otomatis Let's Encrypt via Nginx)
  --vpn-only                Kunci dashboard, REST API, & /docs hanya lewat VPN Tailscale (100.64.0.0/10)
  --no-domain               Tanpa domain publik; API hanya di 127.0.0.1:PORT (SSH tunnel)
  --port <angka>            Port lokal backend FastAPI/Uvicorn (default: 8090)
  --iface <eth0>            Antarmuka jaringan utama untuk sensor (default: deteksi otomatis)
  --timezone <ZONA>         Zona waktu tampilan: WIB | WITA | WIT | UTC (default: WITA)
  --model <file>            Pakai berkas model Dual-IF (.joblib) yang sudah ada
  --baseline-minutes <N>    Rekam baseline awal header-only N menit lalu latih model otomatis
  --telegram-token <tok>    Token Bot Telegram (opsional)
  --telegram-chat-id <id>   Chat ID penerima notifikasi Telegram (opsional)
  --admin-user <username>   Buat akun administrator awal (sandi acak aman ditampilkan sekali)
  -y, --yes                 Jalankan tanpa prompt interaktif
  -h, --help                Tampilkan bantuan ini
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --org)              ORG_NAME="$2"; shift 2 ;;
        --tagline)          TAGLINE="$2"; shift 2 ;;
        --server-name)      SERVER_NAME="$2"; shift 2 ;;
        --domain)           DOMAIN="$2"; shift 2 ;;
        --vpn-only)         VPN_ONLY=1; shift ;;
        --no-domain)        NO_DOMAIN=1; shift ;;
        --port)             PORT="$2"; shift 2 ;;
        --iface)            IFACE="$2"; shift 2 ;;
        --timezone)         TIMEZONE="${2^^}"; shift 2 ;;
        --model)            MODEL_PATH="$2"; shift 2 ;;
        --baseline-minutes) BASELINE_MIN="$2"; shift 2 ;;
        --telegram-token)   TG_TOKEN="$2"; shift 2 ;;
        --telegram-chat-id) TG_CHAT_ID="$2"; shift 2 ;;
        --admin-user)       ADMIN_USER="$2"; shift 2 ;;
        -y|--yes)           NON_INTERACTIVE=1; shift ;;
        -h|--help)          usage; exit 0 ;;
        *) echo "[!] Opsi tidak dikenal: $1" >&2; usage; exit 1 ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "[!] Jalankan installer sebagai root (sudo bash install-asuna.sh)." >&2; exit 1; }
[[ -x "$ROOT_DIR/3_dashboard/deploy/pasang.sh" || -f "$ROOT_DIR/3_dashboard/deploy/pasang.sh" ]] || {
    echo "[!] Jalankan install-asuna.sh dari folder root repositori FlowGuard." >&2; exit 1;
}

step() { echo; echo "==> $*"; }
ok()   { echo "[ok] $*"; }

# Mode interaktif ringan bila dijalankan tanpa flag penting
if [[ $NON_INTERACTIVE -eq 0 && -t 0 && -z "$DOMAIN" && $NO_DOMAIN -eq 0 ]]; then
    echo "============================================================"
    echo "  FlowGuard NIDS — Instalasi Mandiri (Self-Hosted VPS Edition)"
    echo "============================================================"
    read -r -p "Nama organisasi/perusahaan [kosong = FlowGuard]: " inp_org
    [[ -n "$inp_org" ]] && ORG_NAME="$inp_org"
    def_srv="$(hostname -s 2>/dev/null || echo 'VPS-Utama')"
    read -r -p "Nama server VPS [$def_srv]: " inp_srv
    SERVER_NAME="${inp_srv:-$def_srv}"
    read -r -p "Zona waktu tampilan (WIB/WITA/WIT/UTC) [$TIMEZONE]: " inp_tz
    [[ -n "$inp_tz" ]] && TIMEZONE="${inp_tz^^}"
    read -r -p "Domain dashboard HTTPS (kosongkan untuk mode lokal/SSH tunnel): " inp_dom
    if [[ -n "$inp_dom" ]]; then
        DOMAIN="$inp_dom"
    else
        NO_DOMAIN=1
    fi
    if [[ -z "$MODEL_PATH" && ! -f /etc/nids-deteksi/model.joblib ]]; then
        read -r -p "Durasi rekam baseline awal (menit) untuk melatih model pertama [5]: " inp_min
        BASELINE_MIN="${inp_min:-5}"
    fi
    read -r -p "Buat akun admin awal? Masukkan username (kosong = lewati): " inp_adm
    [[ -n "$inp_adm" ]] && ADMIN_USER="$inp_adm"
    read -r -p "Token Bot Telegram (opsional, Enter untuk lewati): " inp_tg
    if [[ -n "$inp_tg" ]]; then
        TG_TOKEN="$inp_tg"
        read -r -p "Chat ID Telegram penerima alert: " TG_CHAT_ID
    fi
fi

SERVER_NAME="${SERVER_NAME:-$(hostname -s 2>/dev/null || echo 'FlowGuard-VPS')}"
IFACE="${IFACE:-$(ip route show default | awk '{print $5; exit}')}"
[[ -n "$DOMAIN" ]] || NO_DOMAIN=1

# 1. Pasang Dashboard FlowGuard (FastAPI + Uvicorn + React SPA)
step "1/4 · Memasang Dashboard Web FlowGuard (FastAPI + React SPA)"
if [[ $NO_DOMAIN -eq 1 ]]; then
    bash "$ROOT_DIR/3_dashboard/deploy/pasang.sh" --tanpa-domain --port "$PORT"
else
    DASH_ARGS=(--domain "$DOMAIN" --port "$PORT")
    [[ $VPN_ONLY -eq 1 ]] && DASH_ARGS+=(--vpn-only)
    bash "$ROOT_DIR/3_dashboard/deploy/pasang.sh" "${DASH_ARGS[@]}"
fi

# 2. Konfigurasi Branding Organisasi & Zona Waktu
step "2/4 · Mengatur identitas organisasi, zona waktu ($TIMEZONE), & akun admin"
tanids-kelola pengaturan-org --nama "$ORG_NAME" --tagline "$TAGLINE" --zona "$TIMEZONE"
if [[ -n "$ADMIN_USER" ]]; then
    tanids-kelola pengguna-tambah "$ADMIN_USER" --peran admin --sandi-acak
fi

# 3. Persiapan model Dual-IF khusus VPS ini (bila belum ada model)
FITUR_TMP=""
if [[ -z "$MODEL_PATH" && ! -f /etc/nids-deteksi/model.joblib ]]; then
    BASELINE_MIN="${BASELINE_MIN:-5}"
    if ! [[ "$BASELINE_MIN" =~ ^[0-9]+$ ]] || [[ "$BASELINE_MIN" -lt 1 ]]; then
        BASELINE_MIN=5
    fi
    step "3/4 · Merekam baseline lalu lintas header-only (${BASELINE_MIN} menit) di antarmuka $IFACE"
    export DEBIAN_FRONTEND=noninteractive
    for pkg in tcpdump python3-venv; do
        dpkg -s "$pkg" >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y -qq "$pkg" >/dev/null; }
    done
    TMP_DIR="$(mktemp -d /tmp/flowguard-baseline-XXXXXX)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    PCAP_INIT="$TMP_DIR/baseline_awal.pcap"
    echo "[i] Menangkap header paket (maks 160 byte, tanpa payload) selama ${BASELINE_MIN} menit..."
    timeout "$((BASELINE_MIN * 60))" tcpdump -i "$IFACE" -s 160 -n -U -w "$PCAP_INIT" >/dev/null 2>&1 || true
    install -d -m 755 /opt/nids-deteksi
    [[ -x /opt/nids-deteksi/venv/bin/python ]] || python3 -m venv /opt/nids-deteksi/venv
    /opt/nids-deteksi/venv/bin/pip install -q --disable-pip-version-check -r "$ROOT_DIR/2_sistem_nids/requirements.txt"
    FITUR_TMP="$TMP_DIR/baseline_fitur.parquet"
    /opt/nids-deteksi/venv/bin/python "$ROOT_DIR/2_sistem_nids/deteksi.py" putar-ulang "$PCAP_INIT" --fitur "$FITUR_TMP"
    ok "Ekstraksi fitur baseline selesai ($FITUR_TMP)"
else
    step "3/4 · Model Dual-IF sudah tersedia (melewati perekaman baseline awal)"
fi

# 4. Pasang Mesin Deteksi, Bot Telegram, & Firewall nftables
step "4/4 · Memasang Mesin Deteksi Real-Time Dual-IF, Bot Telegram, & Firewall"
DETEKSI_ARGS=(--nama-server "$SERVER_NAME" --antarmuka "$IFACE")
if [[ -n "$FITUR_TMP" ]]; then
    DETEKSI_ARGS+=(--latih "$FITUR_TMP")
elif [[ -n "$MODEL_PATH" ]]; then
    DETEKSI_ARGS+=(--model "$MODEL_PATH")
fi
bash "$ROOT_DIR/2_sistem_nids/deploy/pasang-deteksi.sh" "${DETEKSI_ARGS[@]}"

if [[ -n "$TG_TOKEN" && -n "$TG_CHAT_ID" ]]; then
    umask 077
    cat > /etc/nids-deteksi/rahasia.env <<EOF
TELEGRAM_TOKEN=$TG_TOKEN
TELEGRAM_CHAT_ID=$TG_CHAT_ID
EOF
    chmod 600 /etc/nids-deteksi/rahasia.env
    chown root:root /etc/nids-deteksi/rahasia.env
    systemctl restart nids-deteksi.service nids-bot.service
    ok "Kredensial Bot Telegram tersimpan & layanan di-restart"
fi

echo
echo "============================================================"
echo "  FlowGuard NIDS siap melindungi server: $SERVER_NAME"
echo "============================================================"
if [[ $NO_DOMAIN -eq 1 ]]; then
    echo "  Dashboard : http://127.0.0.1:$PORT (buka lewat: ssh -L $PORT:127.0.0.1:$PORT root@<ip-vps>)"
else
    echo "  Dashboard : https://$DOMAIN"
fi
echo "  Branding  : ${ORG_NAME:-FlowGuard (Default)} · Zona waktu: $TIMEZONE"
echo "  Tips      : Anda dapat mengubah nama organisasi, zona waktu, Telegram, & koneksi API AI di menu Settings / AI Assistant."
