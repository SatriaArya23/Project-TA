# -*- coding: utf-8 -*-
"""Router /api/audit: jejak audit operasional lintas layanan (Web, Telegram, Model, Recorder) + ekspor CSV."""
import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response

from ..db import catat_audit, tarik_audit_eksternal
from ..deps import client_ip, get_cfg, get_db, get_org_settings, require_perm
from ..helpers import PER_HALAMAN, fmt_iso_lokal

router = APIRouter(prefix="/api", tags=["Operational Audit Log"])

KATEGORI_AUDIT = [
    ("aksi", "Security & Admin Actions", None),
    ("semua", "All Records (incl. uploads)", ()),
    ("blokir", "Blocking & Firewall", ("BLOKIR_", "TELEGRAM_BLOKIR", "TELEGRAM_BUKA")),
    ("deteksi", "Review & Adaptation", ("UMPAN_BALIK", "ADAPTASI_", "UNDUH_KASUS")),
    ("model", "Model Management", ("MODEL_",)),
    ("ai", "AI Assistant", ("AI_", "TELEGRAM_AI")),
    ("pengguna", "Auth, Users & Settings", (
        "LOGIN_", "LOGOUT", "PENGGUNA_", "GANTI_SANDI", "PROFIL_UBAH", "PENGATURAN_ORG",
        "TELEGRAM_KONFIG", "TELEGRAM_UJI", "TELEGRAM_GAGAL", "AKSES_DITOLAK", "AUDIT_EKSPOR",
    )),
    ("rekaman", "Traffic Capture & PCAP", ("UPLOAD_", "UNDUH", "REKAM_")),
]
_AUDIT_KAT_MAP = {k: awalan for k, _, awalan in KATEGORI_AUDIT}

LABEL_AUDIT = {
    "BLOKIR_TAMBAH": "Manual IP Block",
    "BLOKIR_HAPUS": "Unblock IP",
    "BLOKIR_GAGAL": "IP Block Rejected",
    "TELEGRAM_BLOKIR": "Block IP",
    "TELEGRAM_BLOKIR_GAGAL": "Block IP Failed",
    "TELEGRAM_BUKA": "Unblock IP",
    "ADAPTASI_TAMBAH": "Add Model Adaptation",
    "ADAPTASI_HAPUS": "Remove Model Adaptation",
    "ADAPTASI_GAGAL": "Model Adaptation Failed",
    "MODEL_MODE": "Change Detection Mode",
    "MODEL_AKTIFKAN": "Activate Model Version",
    "MODEL_NAMA": "Rename Model Profile",
    "MODEL_AMBANG": "Adjust Model Threshold",
    "MODEL_HAPUS": "Delete Model Version",
    "MODEL_UNGGAH": "Upload New Model",
    "MODEL_IMPOR_OK": "Model Validation Passed",
    "MODEL_IMPOR_GAGAL": "Model Validation Failed",
    "MODEL_GAGAL": "Model Update Failed",
    "UMPAN_BALIK": "Traffic Review",
    "UNDUH_KASUS": "Export Retraining Cases",
    "AI_TAMBAH": "Add AI Connection",
    "AI_AKTIFKAN": "Set Default AI Connection",
    "AI_MODEL": "Change Default AI Model",
    "AI_SYNC_MODEL": "Refresh AI Model List",
    "AI_UJI": "Test AI Connection",
    "AI_HAPUS": "Delete AI Connection",
    "AI_TANYA": "AI Assistant Chat",
    "AI_RINGKAS": "AI Security Summary",
    "AI_ANALISIS_IP": "AI IP Analysis",
    "AI_CHAT_RESET": "Reset AI Chat",
    "AI_GAGAL": "AI Request Failed",
    "PENGATURAN_ORG": "Update Organization & Server",
    "TELEGRAM_KONFIG": "Update Telegram Settings",
    "TELEGRAM_UJI": "Send Telegram Test Alert",
    "TELEGRAM_GAGAL": "Telegram Action Failed",
    "TELEGRAM_AI": "AI Assistant Command",
    "TELEGRAM_AI_GAGAL": "AI Command Failed",
    "REKAM_MULAI": "Start Traffic Recording",
    "REKAM_BERHENTI": "Stop Traffic Recording",
    "UPLOAD_DITERIMA": "PCAP Archive Received",
    "UPLOAD_DUPLIKAT": "Duplicate PCAP Archive",
    "UNDUH": "Download PCAP Archive",
    "UNDUH_HARIAN": "Download Daily Archive",
    "LOGIN_OK": "Sign-In Succeeded",
    "LOGIN_GAGAL": "Sign-In Failed",
    "LOGIN_DIBLOKIR": "Sign-In Rate Limited",
    "LOGOUT": "Sign Out",
    "AKSES_DITOLAK": "Access Denied (RBAC)",
    "PENGGUNA_TAMBAH": "Create User Account",
    "PENGGUNA_UBAH": "Update User Account",
    "PROFIL_UBAH": "Update Profile",
    "GANTI_SANDI": "Change Password",
    "AUDIT_EKSPOR": "Export Audit CSV",
}


def _meta_audit(row):
    j = row["jenis"] or ""
    aktor = row["aktor"] or ""
    if "GAGAL" in j or "DITOLAK" in j or "DIBLOKIR" in j:
        kls = "mati"
    elif j.startswith(("ADAPTASI_", "MODEL_")):
        kls = "model"
    elif j.startswith(("TELEGRAM_BLOKIR", "TELEGRAM_BUKA", "BLOKIR_", "REKAM_")) or j == "AI_HAPUS":
        kls = "waspada"
    elif j.startswith(("AI_", "TELEGRAM_AI", "PENGGUNA_")) or j in (
        "UMPAN_BALIK", "LOGIN_OK", "PROFIL_UBAH", "GANTI_SANDI", "PENGATURAN_ORG", "TELEGRAM_KONFIG", "TELEGRAM_UJI",
    ):
        kls = "ok"
    else:
        kls = "netral"

    if j in ("TELEGRAM_KONFIG", "TELEGRAM_UJI", "TELEGRAM_GAGAL"):
        sumber = "Web Dashboard"
    elif j.startswith("TELEGRAM_") or aktor.startswith(("telegram", "tg:")):
        sumber = "Telegram Bot"
    elif j.startswith("UPLOAD_"):
        sumber = "Recorder / API"
    elif j.startswith("MODEL_IMPOR"):
        sumber = "Model Service"
    else:
        sumber = "Web Dashboard"

    label = LABEL_AUDIT.get(j) or j.replace("_", " ").capitalize()
    return {"label": label, "kls": kls, "sumber": sumber}


def _build_where(kategori: str, tanggal: str, cari: str, tz):
    syarat, nilai = [], []
    kat = kategori if kategori in _AUDIT_KAT_MAP else "aksi"
    awalan = _AUDIT_KAT_MAP[kat]
    if kat == "aksi":
        syarat.append("jenis NOT IN ('UPLOAD_DITERIMA', 'UPLOAD_DUPLIKAT')")
    elif awalan:
        syarat.append("(" + " OR ".join("jenis LIKE ?" for _ in awalan) + ")")
        nilai.extend(a + "%" for a in awalan)
    if tanggal:
        try:
            d0 = datetime.strptime(tanggal[:10], "%Y-%m-%d").replace(tzinfo=tz)
            awal_utc = d0.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            akhir_utc = (d0 + timedelta(days=1)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            syarat.append("waktu_utc >= ? AND waktu_utc < ?")
            nilai.extend([awal_utc, akhir_utc])
        except ValueError:
            pass
    q = (cari or "").strip()[:80]
    if q:
        pola = "%" + q + "%"
        syarat.append("(aktor LIKE ? OR ip LIKE ? OR jenis LIKE ? OR keterangan LIKE ? OR nama_berkas LIKE ?)")
        nilai.extend([pola] * 5)
    return kat, (" WHERE " + " AND ".join(syarat)) if syarat else "", nilai


@router.get("/audit")
def get_audit(
    kategori: str = Query(default="aksi"),
    tanggal: str = Query(default=""),
    cari: str = Query(default=""),
    hal: int = Query(default=1, ge=1),
    auth=Depends(require_perm("lihat_audit", "Only administrators and analysts can view the operational audit log.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    tarik_audit_eksternal(db, cfg.get("AUDIT_EKSTERNAL_PATH"))
    ringkas_row = db.execute(
        "SELECT COUNT(*) AS semua, "
        "SUM(CASE WHEN jenis NOT IN ('UPLOAD_DITERIMA','UPLOAD_DUPLIKAT') THEN 1 ELSE 0 END) AS aksi, "
        "SUM(CASE WHEN jenis LIKE 'BLOKIR_%' OR jenis LIKE 'TELEGRAM_BLOKIR%' OR jenis = 'TELEGRAM_BUKA' "
        "    OR jenis LIKE 'MODEL_%' OR jenis LIKE 'ADAPTASI_%' OR jenis = 'UMPAN_BALIK' THEN 1 ELSE 0 END) AS keamanan, "
        "SUM(CASE WHEN jenis LIKE 'AI_%' OR jenis LIKE 'TELEGRAM_AI%' THEN 1 ELSE 0 END) AS ai, "
        "SUM(CASE WHEN jenis LIKE '%GAGAL%' OR jenis = 'AKSES_DITOLAK' OR kode_http >= 400 THEN 1 ELSE 0 END) AS peringatan "
        "FROM audit"
    ).fetchone()
    kat, where, nilai = _build_where(kategori.strip().lower(), tanggal.strip(), cari, org["tz"])
    total = db.execute("SELECT COUNT(*) FROM audit" + where, nilai).fetchone()[0]
    rows = db.execute(
        "SELECT * FROM audit" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        nilai + [PER_HALAMAN, (hal - 1) * PER_HALAMAN],
    ).fetchall()
    items = []
    for r in rows:
        meta = _meta_audit(r)
        items.append({
            "id": r["id"],
            "waktu_utc": r["waktu_utc"],
            "waktu_lokal": fmt_iso_lokal(r["waktu_utc"], org["tz"]),
            "jenis": r["jenis"],
            "label": meta["label"],
            "kls": meta["kls"],
            "sumber": meta["sumber"],
            "instalasi": r["instalasi"],
            "aktor": r["aktor"] or "-",
            "ip": r["ip"] or "-",
            "nama_berkas": r["nama_berkas"],
            "kode_http": r["kode_http"],
            "keterangan": r["keterangan"] or "",
        })
    return {
        "ringkas": {
            "aksi": int(ringkas_row["aksi"] or 0),
            "semua": int(ringkas_row["semua"] or 0),
            "keamanan": int(ringkas_row["keamanan"] or 0),
            "ai": int(ringkas_row["ai"] or 0),
            "peringatan": int(ringkas_row["peringatan"] or 0),
        },
        "kategori_opsi": [{"kode": k, "label": lab} for k, lab, _ in KATEGORI_AUDIT],
        "kategori": kat,
        "rows": items,
        "total": int(total),
        "hal": hal,
        "per": PER_HALAMAN,
    }


@router.get("/audit.csv")
def export_audit_csv(
    request: Request,
    kategori: str = Query(default="aksi"),
    tanggal: str = Query(default=""),
    cari: str = Query(default=""),
    auth=Depends(require_perm("lihat_audit", "Only administrators and analysts can export the audit log.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    p, _ = auth
    tarik_audit_eksternal(db, cfg.get("AUDIT_EKSTERNAL_PATH"))
    kat, where, nilai = _build_where(kategori.strip().lower(), tanggal.strip(), cari, org["tz"])
    rows = db.execute("SELECT * FROM audit" + where + " ORDER BY id DESC LIMIT 5000", nilai).fetchall()
    catat_audit(db, "AUDIT_EKSPOR", aktor=p["username"], ip=client_ip(request), kode=200, ket="kategori=%s (%d rows)" % (kat, len(rows)))

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time_local", "time_utc", "event", "code", "source", "actor", "ip", "http_status", "details"])
    for r in rows:
        meta = _meta_audit(r)
        w.writerow([
            fmt_iso_lokal(r["waktu_utc"], org["tz"]), r["waktu_utc"], meta["label"], r["jenis"],
            meta["sumber"], r["aktor"] or "", r["ip"] or "", r["kode_http"] or "", r["keterangan"] or "",
        ])
    return Response(
        content="\ufeff" + buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="flowguard-audit-%s.csv"' % kat},
    )
