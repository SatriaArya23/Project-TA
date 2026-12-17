# 3_dashboard — Backend REST API (FastAPI) + Frontend SPA (React/TypeScript) FlowGuard (`ta-nids-server`)

Bagian server dan antarmuka web *decoupled* dari sistem **FlowGuard — Network Flow Anomaly Detection**.
Komponen ini memisahkan secara tegas **Backend REST API (FastAPI + Uvicorn)** dan **Frontend SPA (React 18 + TypeScript + Vite)** yang disajikan oleh Nginx HTTPS (mendukung isolasi jaringan privat **Tailscale VPN** via `--vpn-only`).

| Fitur | Keterangan |
|---|---|
| **Backend REST API** | FastAPI + Uvicorn (`127.0.0.1:8090`), dokumentasi interaktif **Scalar `/docs`** & `/openapi.json` (khusus Administrator), kontrak unggah `PUT /api/v1/upload/<nama>` dengan verifikasi SHA-256 & tolak duplikat (`409`) |
| **Frontend SPA** | React 18 + TypeScript + Vite (`frontend/dist`), *Strict CSP* (`default-src 'self'`, tanpa *inline style/script*), mode terang/gelap, logo vektor animasi FlowGuard, grafik *Live Traffic* SVG (`5m`, `1h`, `24h`), serta grafik koordinat skor anomali `0–100` (Normal / Medium / High) |
| **RBAC 2 Peran** | **Administrator** (akses penuh: pengaturan, pengguna, blokir IP, manajemen model, koneksi AI, `/docs`) dan **Analyst** (monitoring, analisis AI, audit, review) |
| **Deteksi & Adaptasi** | Overview, Anomalies, Near-Threshold (keputusan 1-klik Anomali/Normal), **Observed IPs** (termasuk IP normal), IP Detail (grafik koordinat skor `0–100` & alasan klasifikasi), Review & adaptasi prototipe vektor secara *in-place* (`v1.0 → v1.1 → ...`) |
| **Katalog Model** | Grafik koordinat batas ambang `0–100`, metrik evaluasi model (Precision, Recall, F1-Score, Accuracy, ROC-AUC, FPR), ganti mode (`Dual-IF`, `IF-Flow`, `IF-Agg`), sesuaikan ambang, unggah paket model `Dual-IF` dalam 17 format, dan hapus status impor |
| **Asisten Multi-AI** | Multi-provider (OpenAI, Google Gemini, Anthropic Claude, OpenRouter, OpenAI-Compatible), auto-fetch `/models`, obrolan *multi-turn* dengan 6 konteks telemetri otomatis (tanpa payload), serta pelacakan token per pesan & agregat |
| **Blokir IP (`nftables`)** | Tambah/buka blokir IP atau CIDR (maks `/24` IPv4, `/64` IPv6) lewat antrean `ip_diblokir.json` (`nids-blokir`) dengan proteksi *anti-lockout* |
| **Settings & Telegram** | Pengaturan nama server/organisasi, zona waktu (`WIB/WITA/WIT/UTC`), konfigurasi Bot Telegram *self-service* (auto-detect Chat ID & test alert), manajemen pengguna, serta profil & avatar |
| **Log Aktivitas** | Audit lintas layanan (`Web Dashboard`, `Telegram Bot`, `Model Service`, `Recorder / API`), filter kategori/tanggal/cari, dan ekspor CSV |
| **Keamanan** | Uvicorn berjalan sebagai user `tanids` tanpa *root*, Nginx HTTPS + opsional Tailscale VPN (`asuna-vpn-only.conf`), CSRF token, lockout login (5x gagal → `429`), invalidasi sesi saat ganti sandi |

## Struktur

```text
3_dashboard/
├── backend/
│   ├── asgi.py              # Titik masuk Uvicorn (`uvicorn asgi:app`)
│   ├── requirements.txt     # Dependensi Python backend (FastAPI, Uvicorn, Pydantic, dll.)
│   ├── app/
│   │   ├── __init__.py      # App factory, CORS/security headers, & Scalar /docs guard
│   │   ├── config.py        # Konfigurasi & integrasi path 2_sistem_nids
│   │   ├── db.py            # SQLite WAL, migrasi skema, audit, & pelacakan token AI
│   │   ├── security.py      # Hashing sandi, sesi cookie bertanda tangan, CSRF, RBAC 2 peran
│   │   ├── deps.py          # Dependency injection FastAPI (auth, RBAC, CSRF, DB)
│   │   ├── schemas.py       # Pydantic v2 schemas untuk validasi & OpenAPI
│   │   └── routers/         # auth, detection, models, blocks, ai, traffic, reviews, audit, settings, uploader
│   └── tests/               # Test suite FastAPI (test_api.py + test_api_extended.py — 17 uji)
├── frontend/
│   ├── package.json         # React 18, React Router, TypeScript, Vite
│   └── src/                 # Halaman SPA, komponen grafik SVG, API client, tema terang/gelap
├── kelola.py                # CLI manajemen instalasi, token API, & akun (di server: sudo tanids-kelola ...)
├── requirements.txt         # Merujuk ke backend/requirements.txt
└── deploy/
    ├── pasang.sh            # Installer / updater server (FastAPI + Uvicorn + React SPA + Nginx + --vpn-only)
    ├── ta-nids-server.service
    ├── nginx-penerima.conf
    ├── asuna-vpn-only.conf  # Pembatasan akses Nginx ke Tailscale CGNAT (100.64.0.0/10) + loopback
    └── tanids-kelola
```

Lokasi di server: kode `/opt/ta-nids-server` (`backend/` + `frontend/dist/`), konfigurasi `/etc/ta-nids-server/config.env`, data `/var/lib/ta-nids-server/` (`penerima.db` + `berkas/<instalasi>/<nama>`).

## Pemasangan / Pembaruan

```bash
# Salin folder 3_dashboard dan 2_sistem_nids berdampingan di server (pastikan frontend sudah di-build atau Node.js tersedia):
sudo bash 3_dashboard/deploy/pasang.sh --domain penerima.example.com --vpn-only
```

Skrip aman dijalankan ulang (kunci rahasia, basis data, dan berkas tetap dipertahankan). Konfigurasi Nginx diuji (`nginx -t`) sebelum dimuat ulang.

## Mengelola lewat CLI (`tanids-kelola`)

```bash
sudo tanids-kelola instalasi-tambah vps-utama --keterangan "Server VPS Produksi"
sudo tanids-kelola instalasi-daftar
sudo tanids-kelola statistik-hitung

# Token API untuk perekam (upload) atau integrasi baca (read):
sudo tanids-kelola token-buat --peran upload --instalasi vps-utama --label recorder --keluar - > token.txt
sudo tanids-kelola token-buat --peran read   --instalasi vps-utama --label api-read
sudo tanids-kelola token-daftar
sudo tanids-kelola token-cabut 6

# Akun dashboard (peran: admin / analis):
sudo tanids-kelola pengguna-tambah satria --peran admin
sudo tanids-kelola pengguna-tambah budi   --peran analis --sandi-acak
sudo tanids-kelola pengguna-nonaktif budi
```

## API Perekam (`/api/v1/*`)

Semua respons berformat JSON dengan stempel waktu UTC (`YYYY-MM-DDTHH:MM:SSZ`). Endpoint `/api/v1/*` tetap terbuka untuk agen perekam (`Authorization: Bearer <token>`) meski antarmuka web dikunci dengan `--vpn-only`.

| Endpoint | Token | Keterangan |
|---|---|---|
| `PUT /api/v1/upload/<nama>` | `upload` | Unggah arsip `.hdr.pcap.gz` + header `X-Content-SHA256` (`201`, `409` duplikat, `415` bukan gzip, `422` checksum salah) |
| `GET /api/v1/summary` | `read` | Rekap jumlah berkas, ukuran total, dan aktivitas 24 jam per instalasi |
| `GET /api/v1/files` | `read` | Daftar berkas diterima (`since`, `until`, `installation`, `limit`, `offset`) |
| `GET /api/v1/files/<id>/download` | `read` | Unduh berkas rekaman (tercatat di audit) |
| `GET /api/v1/audit` | `read` | Catatan audit API |
| `GET /api/v1/health` | — | Health check ringan tanpa token |

Dokumentasi interaktif seluruh endpoint REST API dashboard tersedia pada **`/docs`** (Scalar UI) dan **`/openapi.json`** setelah login sebagai **Administrator**.

## Pengembangan & Pengujian Lokal

```bash
# Backend tests (17 uji FastAPI: Auth, Lockout, CSRF, RBAC, Models, Score Map, Observed IPs, Blocks, Multi-AI, Audit, Settings, Profile, Uploader v1)
pip install -r 3_dashboard/backend/requirements.txt pytest httpx
python -m pytest -v 3_dashboard/backend/tests

# Build frontend React + TypeScript
cd 3_dashboard/frontend
npm install
npm run build
```
