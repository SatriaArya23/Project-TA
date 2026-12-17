#!/usr/bin/env bash
# Pasang atau perbarui FlowGuard Dashboard (FastAPI + Uvicorn + React SPA) di Ubuntu (sebagai root):
#
#   sudo bash deploy/pasang.sh --domain nids.example.com [--vpn-only]
#   sudo bash deploy/pasang.sh --tanpa-domain      # hanya di 127.0.0.1:PORT (buka lewat SSH tunnel)
#
# Aman dijalankan ulang: konfigurasi, kunci rahasia, basis data, dan berkas diterima dipertahankan.
set -euo pipefail

DOMAIN=""; PORT=8090; TANPA_DOMAIN=0; VPN_ONLY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) DOMAIN="$2"; shift 2 ;;
        --port)   PORT="$2"; shift 2 ;;
        --tanpa-domain) TANPA_DOMAIN=1; shift ;;
        --vpn-only) VPN_ONLY=1; shift ;;
        *) echo "Opsi tidak dikenal: $1"; exit 1 ;;
    esac
done
[[ $EUID -eq 0 ]] || { echo "Jalankan sebagai root."; exit 1; }
if [[ $TANPA_DOMAIN -eq 0 ]]; then
    [[ "$DOMAIN" =~ ^[a-z0-9.-]+\.[a-z]{2,}$ ]] || { echo "Wajib: --domain nama.host.anda (atau --tanpa-domain)"; exit 1; }
fi
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "Port tidak valid"; exit 1; }

SRC="$(cd "$(dirname "$0")/.." && pwd)"
APP=/opt/ta-nids-server; DATA=/var/lib/ta-nids-server; ETC=/etc/ta-nids-server
NGINX_CONF=/etc/nginx/sites-available/ta-nids-server
ok() { echo "[ok] $*"; }

# 1. paket dan user
export DEBIAN_FRONTEND=noninteractive
dpkg -s python3-venv >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y -qq python3-venv >/dev/null; }
id tanids >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin tanids
install -d -o tanids -g tanids -m 750 "$DATA"
install -d -o root -g tanids -m 750 "$ETC"
if getent group nids >/dev/null 2>&1; then
    usermod -aG nids tanids
    install -d -o root -g nids -m 2770 /var/lib/nids-bersama
fi
ok "user tanids dan folder data siap"

# 2. konfigurasi (dibuat sekali)
if [[ ! -f "$ETC/config.env" ]]; then
    umask 077
    cat > "$ETC/config.env" <<EOF
PENERIMA_DATA_DIR=$DATA
PENERIMA_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
PENERIMA_MAX_UPLOAD_MB=512
PENERIMA_MIN_FREE_MB=2048
PENERIMA_COOKIE_SECURE=$((1 - TANPA_DOMAIN))
PENERIMA_BEHIND_PROXY=$((1 - TANPA_DOMAIN))
EOF
    umask 022
    chown root:tanids "$ETC/config.env"; chmod 640 "$ETC/config.env"
    ok "konfigurasi baru dibuat di $ETC/config.env"
fi

# 3. backend FastAPI + paket nids + frontend React SPA
install -d -m 755 "$APP"
rm -rf "$APP/backend"
cp -r "$SRC/backend" "$APP/backend"
cp "$SRC/kelola.py" "$APP/kelola.py"
NIDS_SRC=""
for p in "$SRC/nids" "$SRC/../2_sistem_nids/nids" "$SRC/../nids-deteksi/nids"; do [[ -d "$p" ]] && { NIDS_SRC="$p"; break; }; done
[[ -n "$NIDS_SRC" ]] || { echo "Paket nids tidak ditemukan (salin folder 2_sistem_nids di samping 3_dashboard)." >&2; exit 1; }
rm -rf "$APP/nids"
cp -r "$NIDS_SRC" "$APP/nids"
find "$APP/backend" "$APP/nids" -name __pycache__ -prune -exec rm -rf {} +
chown -R tanids:tanids "$APP/backend" "$APP/kelola.py"
chown -R root:root "$APP/nids"

# Bangun frontend React/TS bila belum tersedia dist/
if [[ ! -f "$SRC/frontend/dist/index.html" ]]; then
    if command -v npm >/dev/null 2>&1; then
        (cd "$SRC/frontend" && npm ci --silent && npm run build)
    else
        echo "Frontend dist/ belum dibangun dan npm tidak tersedia. Jalankan 'npm run build' di 3_dashboard/frontend lebih dulu." >&2
        exit 1
    fi
fi
install -d -o tanids -g tanids -m 755 "$APP/frontend"
rm -rf "$APP/frontend/dist.new"
cp -r "$SRC/frontend/dist" "$APP/frontend/dist.new"
chown -R tanids:tanids "$APP/frontend/dist.new"
rm -rf "$APP/frontend/dist"
mv "$APP/frontend/dist.new" "$APP/frontend/dist"

[[ -x "$APP/venv/bin/python" ]] || python3 -m venv "$APP/venv"
"$APP/venv/bin/pip" install -q --disable-pip-version-check -r "$APP/backend/requirements.txt"
install -m 755 "$SRC/deploy/tanids-kelola" /usr/local/bin/tanids-kelola
ok "backend FastAPI & frontend SPA terpasang di $APP"

# 4. layanan systemd (Uvicorn)
sed "s/__PORT__/$PORT/" "$SRC/deploy/ta-nids-server.service" > /etc/systemd/system/ta-nids-server.service
systemctl daemon-reload
systemctl enable ta-nids-server.service >/dev/null 2>&1
systemctl restart ta-nids-server.service
sleep 2
systemctl is-active --quiet ta-nids-server.service || { journalctl -u ta-nids-server -n 30 --no-pager; exit 1; }
curl -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null && ok "layanan ta-nids-server berjalan (127.0.0.1:$PORT)"

if [[ $TANPA_DOMAIN -eq 1 ]]; then
    echo
    echo "[ok] mode tanpa domain: API berjalan di 127.0.0.1:$PORT (tidak dibuka ke internet)."
    echo "     Sajikan frontend/dist melalui Nginx lokal atau SSH tunnel."
    echo "     Akun admin: sudo tanids-kelola pengguna-tambah <username> --peran admin"
    exit 0
fi

# 5. nginx + sertifikat (+ opsional Tailscale VPN-only)
VPN_LINE="# Akses publik HTTPS aktif (gunakan --vpn-only untuk mengunci ke Tailscale VPN)"
if [[ $VPN_ONLY -eq 1 ]]; then
    install -d -m 755 /etc/nginx/snippets
    install -m 644 "$SRC/deploy/asuna-vpn-only.conf" /etc/nginx/snippets/asuna-vpn-only.conf
    VPN_LINE="include /etc/nginx/snippets/asuna-vpn-only.conf;"
    ok "aturan VPN-only (Tailscale 100.64.0.0/10) dipasang di /etc/nginx/snippets/asuna-vpn-only.conf"
fi

pasang_nginx() {   # $1 = templat
    sed "s/__DOMAIN__/$DOMAIN/g; s/__PORT__/$PORT/g; s|__VPN_INCLUDE__|$VPN_LINE|g" "$1" > "$NGINX_CONF.baru"
    cp -f "$NGINX_CONF" "$NGINX_CONF.lama" 2>/dev/null || true
    mv "$NGINX_CONF.baru" "$NGINX_CONF"
    ln -sf "$NGINX_CONF" /etc/nginx/sites-enabled/ta-nids-server
    if ! nginx -t 2>/tmp/nginx-t.log; then
        cat /tmp/nginx-t.log
        if [[ -f "$NGINX_CONF.lama" ]]; then mv "$NGINX_CONF.lama" "$NGINX_CONF"
        else rm -f "$NGINX_CONF" /etc/nginx/sites-enabled/ta-nids-server; fi
        echo "nginx -t gagal; konfigurasi dikembalikan, nginx TIDAK dimuat ulang."; exit 1
    fi
    rm -f "$NGINX_CONF.lama"
    local baris_awal
    baris_awal=$(wc -l < /var/log/nginx/error.log 2>/dev/null || echo 0)
    systemctl reload nginx
    sleep 2
    if tail -n +"$((baris_awal + 1))" /var/log/nginx/error.log 2>/dev/null | grep -q "\[emerg\]"; then
        tail -n +"$((baris_awal + 1))" /var/log/nginx/error.log | grep "\[emerg\]"
        echo "PERINGATAN: nginx menolak konfigurasi baru dan tetap memakai yang lama."; exit 1
    fi
}
if [[ ! -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]]; then
    pasang_nginx "$SRC/deploy/nginx-penerima-http.conf"
    certbot certonly --nginx -d "$DOMAIN" --non-interactive --agree-tos \
        --deploy-hook "systemctl reload nginx"
    ok "sertifikat Let's Encrypt untuk $DOMAIN dibuat (diperpanjang otomatis oleh certbot.timer)"
fi
pasang_nginx "$SRC/deploy/nginx-penerima.conf"
ok "nginx melayani https://$DOMAIN"

curl -fsS "https://$DOMAIN/api/v1/health" >/dev/null && ok "uji https://$DOMAIN/api/v1/health berhasil"
echo
echo "Langkah berikutnya (sekali saja):"
echo "  sudo tanids-kelola instalasi-tambah <nama-server>"
echo "  sudo tanids-kelola token-buat --peran upload --instalasi <nama-server> --label <label> --keluar - > token.txt"
echo "  sudo tanids-kelola pengguna-tambah <username> --peran admin"
