<div align="center">

# FlowGuard — Network Flow Anomaly Detection (`Dual-IF`)

**Rancang Bangun Network Intrusion Detection System (NIDS) Berbasis Machine Learning (*Unsupervised Anomaly Detection*) untuk Deteksi Anomali, Monitoring, Notifikasi Real-Time, dan Pemblokiran IP pada Server VPS**

[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-Isolation_Forest-F7931E?logo=scikitlearn&logoColor=white)](https://scikit-learn.org)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI_%2B_Uvicorn-009688?logo=fastapi&logoColor=white)](3_dashboard/backend/)
[![React](https://img.shields.io/badge/Frontend-React_18_%2B_TypeScript_%2B_Vite-61DAFB?logo=react&logoColor=black)](3_dashboard/frontend/)
[![SQLite](https://img.shields.io/badge/Storage-SQLite_WAL-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org)
[![Telegram](https://img.shields.io/badge/Alerting-Telegram_Bot_API-26A5E4?logo=telegram&logoColor=white)](2_sistem_nids/)
[![Ubuntu](https://img.shields.io/badge/Target-Ubuntu_systemd_%2B_nftables_%2B_Tailscale-E95420?logo=ubuntu&logoColor=white)](2_sistem_nids/deploy/)

*Sistem deteksi intrusi jaringan mandiri tanpa ketergantungan aturan signature maupun layanan pihak ketiga wajib — mencakup perekaman header privasi-aman terkendali dari dashboard, deteksi Dual Isolation Forest (`IF-Flow` dan `IF-Agg`) dengan lapisan adaptasi online & evolusi model in-place, katalog & impor paket model 17 format (`joblib`, `pkl`, terkompresi, arsip) secara hot-reload, asisten Multi-AI dinamis (on-demand, bebas pilih provider & model), audit lintas layanan, bot Telegram & dashboard web decoupled (**FastAPI + React/TypeScript** terproteksi Tailscale VPN), hingga pemblokiran IP via `nftables`.*

</div>

---

## Ringkasan Proyek

Server VPS ber-IP publik terus-menerus menjadi sasaran pemindaian port (*port scan*), *brute force* SSH, hingga banjir permintaan (*flood*). IDS berbasis *signature* hanya mengenali pola yang sudah terdaftar pada basis aturan, sedangkan layanan keamanan awan komersial bergantung pada biaya langganan dan ekosistem tertutup.

Proyek Tugas Akhir ini membangun **sistem NIDS *end-to-end* berbasis Isolation Forest** yang mempelajari perilaku lalu lintas normal server target secara *unsupervised*, menjalankan deteksi *real-time* yang dapat **beradaptasi secara *online*** atas keputusan verifikasi admin, mencatat log terstruktur & audit lintas layanan, menyajikan dashboard web terpisah (*decoupled*) **FastAPI + React/TypeScript** dan bot Telegram **FlowGuard** beserta **Asisten Multi-AI dinamis**, serta mendukung pemblokiran alamat IP penyerang secara manual lewat firewall kernel (`nftables`).

### Arsitektur `Dual-IF` (`IF-Flow` + `IF-Agg`) + Adaptasi Online

Eksperimen awal menggunakan fitur per aliran (*per-flow*) tunggal gagal menangkap serangan bertipe **anomali kolektif** (*port scan* 0,23% dan *brute force* SSH 0,08% pada CIC-IDS2017) karena tiap koneksi individual terlihat normal. Di sisi lain, menyatukan semua fitur ke dalam satu model (`IF-Joint`) membuat fitur agregasi jarang terpilih oleh pohon acak.

Solusi yang diterapkan adalah **arsitektur paralel `Dual-IF` dengan gerbang logika `OR` serta lapisan adaptasi online**:
- **`IF-Flow` (68 fitur aliran gaya CICFlowMeter):** mendeteksi anomali karakteristik paket dan laju pada satu sesi komunikasi dua arah (misalnya *DoS / HTTP flood*).
- **`IF-Agg` (7 fitur agregasi jendela 300 detik):** mendeteksi anomali kolektif berdasarkan perilaku IP sumber dan subnet `/24` maupun `/64` (jumlah aliran, port unik, rasio koneksi gagal, aliran ke SSH, serta aktivitas terdistribusi per subnet).
- **Transformasi & Pembersihan Baseline:** seluruh fitur dinormalisasi dengan transformasi *signed* log (`sgn(x) * ln(1 + |x|)`) sebelum standardisasi, serta data latih lokal dibersihkan dari IP/subnet pemindai intens agar batas normal tidak melebar.
- **Lapisan Adaptasi Berbasis Vektor Fitur (`adaptasi.py`) & Evolusi In-Place:** vektor standar aliran anomali & mendekati ambang disimpan ke tabel `aliran_fitur`. Saat admin menetapkan kejadian *Near-Threshold* / *Review* sebagai **Anomaly** atau **Not an Anomaly**, sistem mengekstrak prototipe *centroid* + radius jarak RMS dan memperbarui model aktif secara *in-place* (menaikkan versi minor semantik `v1.0 -> v1.1 -> v1.2`) lalu memuatnya ulang ke `nids-deteksi` secara *hot-reload* tanpa *restart*.

---

## Diagram Alur Sistem

Diagram alur ringkas di bawah merangkum alur kerja sistem secara keseluruhan, mulai dari penangkapan lalu lintas, deteksi **Dual-IF + Adaptasi Online**, kendali model/rekaman, **Asisten Multi-AI Dinamis**, audit lintas layanan, pemblokiran IP, hingga pelatihan ulang *offline*:

```mermaid
flowchart TB
    subgraph Z1["Zona 1: Server VPS Target (Real-Time)"]
        NET["Lalu Lintas Jaringan Masuk"] --> CAP["1. Penangkap Paket tcpdump (Header maks 160 byte, tanpa root)"]
        CAP --> REC["Perekam Arsip Per Jam (Payload dinolkan, gzip, HTTPS + SHA-256)"]
        CAP --> FEAT["2. Ekstraksi Fitur Identik (68 fitur aliran + 7 fitur agregasi 300 dtk)"]
        FEAT --> INF["3. Inferensi Dual-IF + Lapisan Adaptasi (IF-Flow OR IF-Agg + Prototipe RMS)"]
        INF --> DEC{"Skor melewati ambang?"}
        DEC -- "Tidak" --> LOGN["Catat Ringkasan, Skor & Vektor Batas (deteksi.db + aliran_fitur)"]
        DEC -- "Ya" --> LOGA["4. Catat Log Anomali + Vektor SQLite WAL (deteksi.db)"]
        LOGA --> TG["5. Bot Telegram FlowGuard (>=3 anomali/5 mnt atau kesepakatan Dual-IF)"]
        LOGA --> API["6a. Backend REST API (FastAPI + Uvicorn + Scalar /docs + RBAC)"]
        API --> SPA["6b. Frontend SPA (React 18 + TypeScript + Vite, via Nginx HTTPS + Tailscale VPN)"]
    end

    subgraph Z3["Kendali Admin, Adaptasi Online, Multi-AI & Audit"]
        SPA -- "Putuskan Near-Threshold / Review" --> ADP["7. Adaptasi Prototipe & Evaluasi Kuantil (adaptasi.py + umpan_balik.py)"]
        ADP -- "Hot-reload aturan/ambang/mode (in-place)" --> KAT["Katalog Model Bersama (katalog_model.py)"]
        KAT -. "Muat ulang <=5 detik (tanpa restart)" .-> INF
        SPA -- "Mulai / Berhenti Rekam" --> RKM["Kendali Perekam (nids-rekam-kendali)"]
        RKM -. "Kontrol layanan rekam" .-> REC
        SPA -- "Chat Multi-Turn / Ringkas" --> AI["Asisten Multi-AI Dinamis (/models otomatis: OpenAI, Gemini, Claude, OpenRouter, Compat)"]
        TG -- "Perintah /ai /models /modelai /analisis" --> AI
        AI -. "Kirim ringkasan statistik saja (tanpa payload)" .-> LOGA
        SPA -- "Blokir / Buka IP" --> QBLK["Antrean ip_diblokir.json (validasi anti-lockout)"]
        TG -- "Perintah /blokir /buka /diblokir" --> QBLK
        QBLK --> NFT["Layanan nids-blokir -> Firewall nftables (inet nids_blokir)"]
        TG -. "Audit eksternal" .-> AUD["Log Aktivitas Terpusat (/audit + Filter & Ekspor CSV)"]
        API --> AUD
    end

    subgraph Z2["Zona 2: Laptop Peneliti (Offline)"]
        REC -. "Unduh arsip header + CIC-IDS2017" .-> TRN["Putar Ulang Pipa Identik, Pembersihan Baseline & Latih IF-Flow / IF-Agg"]
        ADP -. "Ekspor kasus review JSON" .-> TRN
        TRN --> VAL["Validasi Metrik (CIC-IDS2017 & Simulasi VPS Uji)"]
        VAL --> PKG["Paket Dual-IF (.joblib / .pkl / .gz / .zip / .tar.gz)"]
        PKG -- "Unggah via Dashboard -> Validasi nids-model" --> KAT
    end
```

### 1. Arsitektur Umum Sistem (3 Zona)

![Arsitektur Umum Sistem NIDS](docs/diagrams/gambar_3_2_arsitektur_nids.png)

### 2. Diagram Alur Sistem Real-Time pada Server VPS

![Alur Real-Time Server VPS](docs/diagrams/gambar_3_3_alur_server_nids.png)

### 3. Diagram Alur Pelatihan & Pemutakhiran Model Offline

![Alur Pelatihan dan Evaluasi Offline](docs/diagrams/gambar_3_4_alur_laptop_nids.png)

> Sumber diagram yang dapat disunting tersedia pada [`docs/diagrams/Arsitektur_Sistem_NIDS_Revisi.drawio`](docs/diagrams/Arsitektur_Sistem_NIDS_Revisi.drawio).

---

## Ringkasan Hasil Uji Rancangan

### 1. Evaluasi Rancangan pada Dataset Benchmark CIC-IDS2017

| Metrik / Kategori | `IF-Flow` Awal | `Dual-IF` (`IF-Flow + IF-Agg`) + Transformasi Log |
|---|---:|---:|
| **F1-Score** | 0,610 | **0,872** |
| **Recall (Detection Rate)** | — | **94,6%** |
| **Precision** | — | **81,0%** |
| **False Positive Rate (FPR)** | 9,26% | **7,1%** |
| **ROC-AUC** | — | **0,951** |
| Deteksi **Port Scan** | 0,23% | **99,97%** |
| Deteksi **SSH Brute Force** | 0,08% | **100,0%** |
| Deteksi **DoS** | 78,0% | **92,5%** |

### 2. Penalaan pada Data Lalu Lintas Server Nyata (20 Hari, 79.616 Aliran)
- Varian terpilih (**transformasi *signed* `log1p` + pembersihan sumber/subnet pemindai pada data latih**) meningkatkan deteksi IP penyerang dari **264 → 933 IP** dan cakupan aliran serangan intens dari **84% → 92%**, dengan *false positive* pengunjung web terjaga pada **0,95%** (< 1%).
- Waktu inferensi ringan (**~3,85 µs/aliran**), memungkinkan pemantauan kontinu pada VPS berkapasitas 1 vCPU dan 4 GB RAM.

---

## Fitur Utama

- **Mesin Deteksi Real-Time & Adaptasi Online (`nids-deteksi`):** penangkapan header paket `tcpdump` tanpa hak *root* (`CAP_NET_RAW`), *micro-batching* (≤ 1 detik), filter lalu lintas keluar server, penyimpanan vektor fitur ternormalisasi (`aliran_fitur`), serta **lapisan adaptasi jarak vektor RMS (`adaptasi.py`)** dengan pemuatan ulang otomatis ≤ 5 detik tanpa *restart*.
- **Dashboard Web FlowGuard Terpisah (`FastAPI` + `React 18 / TypeScript / Vite`):** arsitektur *decoupled* antara REST API (`ta-nids-server` di Uvicorn + dokumentasi interaktif **Scalar `/docs`** khusus Admin) dan Frontend SPA yang disajikan melalui Nginx HTTPS + pembatasan akses **Tailscale VPN (`100.64.0.0/10`)**. Mencakup **Overview** (grafik *Live Traffic* 5m/1h/24h, tren *overhead* CPU/RAM + ekspor CSV), **Anomalies** (*All Anomalies*, *Near-Threshold*, *Observed IPs* termasuk IP normal), **Models** (grafik koordinat batas skor `0–100` Normal/Medium/High, metrik evaluasi Precision/Recall/F1/Accuracy/ROC-AUC/FPR), **Review**, **AI Assistant** (*Chat*, *Token Usage*, *API Connections*), **Blocked IPs**, **Traffic Logs**, **Audit Log**, **Settings** (*Organization & Server*, *Notifications*, *Users & Roles*, *Profile & Security*), mode terang/gelap, serta RBAC 2 peran tegas (**Administrator / Analyst**).
- **Manajemen Katalog Model & Impor Multi-Format:** admin dapat beralih mode deteksi (`Dual-IF`, `IF-Flow Only`, `IF-Agg Only`), menyesuaikan ambang & aturan adaptasi secara *in-place* (evolusi versi `v1.0 -> v1.1 -> ...`), mengunggah paket model scikit-learn `Dual-IF` dalam 17 ekstensi (`.joblib`, `.pkl`, `.pickle`, `.sav`, `.cpkl`, `.cloudpickle`, versi terkompresi `.gz/.bz2/.xz/.lzma`, serta arsip `.zip/.tar.gz/.tgz`) yang divalidasi otomatis oleh layanan terisolasi `nids-model`, serta mengendalikan perekaman *traffic* (`nids-rekam-kendali`) dari **Traffic Logs**.
- **Asisten Multi-AI Dinamis, Obrolan Multi-Turn, & Pelacakan Token:** mendukung banyak koneksi AI sekaligus (**OpenAI**, **Google Gemini**, **Anthropic Claude**, **OpenRouter**, dan **OpenAI-Compatible** seperti Groq/DeepSeek/Ollama), penemuan daftar model otomatis via `/models`, pengiriman otomatis seluruh 6 konteks telemetri ringkas tanpa *payload* paket, serta **pelacakan pemakaian token AI** (per pesan chat, total sesi, dan ringkasan harian/30 hari/kumulatif per model).
- **Pemblokiran IP Manual Terproteksi (`nids-blokir`):** administrator dapat memblokir maupun membuka blokir IP atau rentang jaringan (maksimal `/24` IPv4 dan `/64` IPv6) lewat dashboard maupun bot Telegram (`/blokir`, `/buka`, `/diblokir`) melalui firewall kernel `nftables` (`inet nids_blokir`), lengkap dengan validasi **anti-lockout**.
- **Audit Lintas Layanan & Ekspor CSV:** pencatatan peristiwa terpusat di `/audit` yang mengagregasikan aksi web, bot Telegram, serta worker `nids-model` melalui antrean atomik `audit_eksternal.jsonl`, mencatat penolakan akses (`403`) & kegagalan operasi, filter kategori/tanggal/pencarian, serta ekspor CSV.
- **Notifikasi & Bot Telegram FlowGuard (`nids-bot` + `nids-pantau`):** peringatan anomali anti-spam bergaya simbol operasional bersih, konfigurasi *self-service* langsung dari dashboard (**Settings → Telegram Notifications**), perintah `/status`, `/ringkasan`, `/ip`, `/hampir`, `/blokir`, `/buka`, `/diblokir`, `/ai`, `/models`, `/modelai`, `/analisis`, `/ringkasai`, `/tanya`, serta pemantau kesehatan layanan tiap 2 menit.

---

## Instalasi Cepat di VPS Anda (Produk Self-Hosted FlowGuard)

FlowGuard dirancang generik sehingga dapat dipasang secara mandiri di server VPS Ubuntu 22.04/24.04 milik organisasi maupun individu mana pun — tanpa mengirim *payload* lalu lintas keluar server:

```bash
git clone https://github.com/SatriaArya23/Project-TA.git flowguard-nids
cd flowguard-nids

# Mode interaktif (dipandu: nama server/organisasi, zona waktu, HTTPS/VPN, baseline awal, admin, & Telegram):
sudo bash install-asuna.sh

# Atau mode otomatis 1 perintah (dengan isolasi Tailscale VPN):
sudo bash install-asuna.sh \
  --org "Nama Perusahaan Anda" \
  --server-name "VPS Produksi" \
  --domain nids.domainanda.com \
  --timezone WIB \
  --baseline-minutes 5 \
  --admin-user admin \
  --vpn-only
```

Setelah terpasang, admin dapat menyesuaikan nama server/organisasi, zona waktu (`WIB/WITA/WIT/UTC`), bot Telegram, akun Analyst/Admin, serta koneksi API AI langsung dari menu **Settings** dan **AI Assistant**.

---

## Struktur Repositori

```text
Project-TA/
├── install-asuna.sh            # Installer mandiri 1-perintah untuk memasang FlowGuard di VPS Ubuntu
├── 1_perekam_traffic/          # Perekam header paket per jam (payload dinolkan, gzip, unggah HTTPS + SHA-256)
├── 2_sistem_nids/              # Mesin deteksi Dual-IF + adaptasi, bot Telegram, pemantau, blokir nftables (46 uji)
│   ├── nids/                   # pcap, aliran (68), agregasi (7), model, adaptasi, katalog_model, asisten_ai,
│   │                           # telegram_konfig, audit_bersama, rekam_kendali, umpan_balik, log_anomali, blokir, laporan
│   ├── deteksi.py              # Program utama (mode langsung & putar-ulang identik)
│   ├── latih_model.py          # Pelatihan IF-Flow & IF-Agg (+ pembersihan data & umpan balik)
│   ├── ubah_ambang.py          # Penalaan ambang tanpa melatih ulang pohon
│   ├── impor_model.py          # Worker nids-model untuk validasi & impor paket model 17 format
│   ├── rekam_kendali.py        # Worker kendali layanan perekaman dari dashboard
│   ├── blokir.py               # Layanan sinkronisasi antrean IP ke firewall nftables
│   ├── bot.py & pantau.py      # Bot Telegram ASUNA & pemantau kesehatan systemd
│   └── tests/                  # Unit test deteksi, adaptasi, katalog, AI dinamis, Telegram, bot, & blokir IP
├── 3_dashboard/                # Dashboard Web Decoupled FlowGuard (FastAPI + React/TypeScript/Vite)
│   ├── backend/                # REST API FastAPI + Uvicorn + Scalar /docs + SQLite WAL (17 uji)
│   ├── frontend/               # SPA React 18 + TypeScript + Vite (Strict CSP, zero inline styles)
│   ├── kelola.py               # CLI admin (tanids-kelola) untuk instalasi, token API, & akun
│   └── deploy/                 # pasang.sh, unit systemd Uvicorn, templat Nginx SPA + asuna-vpn-only.conf
├── 4_notebook/                 # Notebook Jupyter 00–07 (dataset, preprocessing, training, evaluasi, penalaan)
├── 5_simulasi_serangan/        # Simulator serangan terkendali & evaluator metrik (4 uji)
└── docs/
    └── diagrams/               # Diagram arsitektur & alur kerja (.drawio & PNG resolusi tinggi)
```

> **Catatan Privasi & Keamanan Repositori:** Repositori publik ini hanya memuat kode sumber, skrip pengujian, notebook tanpa *output* mentah, dan diagram arsitektur. Data eksperimen mentah (CIC-IDS2017 dan rekaman lalu lintas server), berkas model terlatih (`.joblib`), basis data (`.db`), kredensial/token/API key, alamat IP server asli, serta aset visual milik perusahaan studi kasus tidak disertakan.

---

## Pengujian Otomatis

Seluruh **67 pengujian otomatis** berjalan secara lokal tanpa koneksi ke server maupun panggilan API AI nyata (*mock transport*):

```bash
# 1. Modul deteksi NIDS, adaptasi fitur, katalog model, AI dinamis, Telegram, bot, & blokir IP (46 uji)
python -m pytest -q 2_sistem_nids/tests

# 2. Backend REST API FastAPI FlowGuard (Auth, Lockout, CSRF, RBAC 2 peran, Models, Score Map, Observed IPs, Blocks, Multi-AI, Audit, Settings, Uploader v1 — 17 uji)
python -m pytest -q 3_dashboard/backend/tests

# 3. Simulator serangan lokal & perhitungan metrik evaluasi (4 uji)
python -m pytest -q 5_simulasi_serangan/tests
```

---

## Keamanan & Privasi Desain

- **Privasi Lalu Lintas:** perekaman hanya menyalin 160 byte header paket dan menolkan *payload* sebelum meninggalkan server; isi komunikasi pengguna tidak pernah disimpan maupun dikirim ke API AI.
- **Pemisahan Hak Istimewa:** perekam dan mesin deteksi berjalan tanpa hak *root* (`CAP_NET_RAW`), *dashboard* berjalan baca-saja terhadap `deteksi.db`, impor model (`nids-model`) dan manipulasi `nftables` (`nids-blokir`) diisolasi pada unit `systemd` terpisah.
- **Keamanan Aplikasi Web & Akses Privat:** antarmuka web dapat dikunci khusus ke jaringan privat **Tailscale VPN (`100.64.0.0/10`)** melalui Nginx (`--vpn-only`), dilengkapi *Content Security Policy* ketat (`default-src 'self'`, tanpa *inline style/script*), proteksi CSRF, pembatasan percobaan login per IP (5 gagal → lockout 15 menit), invalidasi sesi otomatis saat ganti sandi, penyamaran API key AI di UI, validasi anti-SSRF endpoint AI, serta pencatatan audit lintas layanan.

---

<div align="center">

Dikembangkan sebagai proyek Tugas Akhir oleh **Putu Satria Arya Putra**  
Program Studi Teknologi Informasi, Fakultas Teknik, Universitas Udayana

</div>
