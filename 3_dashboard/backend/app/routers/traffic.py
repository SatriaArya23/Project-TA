# -*- coding: utf-8 -*-
"""Router /api/traffic/*: ringkasan rekaman lalu lintas (PCAP headers), daftar per hari/jam, unduh, & kendali perekam."""
import os
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, StreamingResponse

from ..db import catat_audit
from ..deps import client_ip, get_cfg, get_db, get_org_settings, require_auth, require_perm_csrf
from ..helpers import (
    DURASI_REKAM_EN,
    PER_HALAMAN,
    REKAM_LABEL_EN,
    fmt_iso_lokal,
    harian,
    rekam_kendali,
    rekam_siap,
    waktu,
)
from ..lib import statistik
from ..schemas import CaptureControlRequest

router = APIRouter(prefix="/api/traffic", tags=["Traffic Logs & Capture"])


def _lingkup(p):
    return None if p["peran"] == "admin" else p["instalasi_id"]


def _ringkasan_inst(db, instalasi_id=None):
    where, nilai = ("WHERE i.id = ?", [instalasi_id]) if instalasi_id is not None else ("", [])
    rows = db.execute(
        "SELECT i.nama, i.keterangan, i.aktif, COUNT(b.id) AS jumlah, COALESCE(SUM(b.ukuran), 0) AS total, "
        "MIN(b.diterima_utc) AS pertama, MAX(b.diterima_utc) AS terakhir, MAX(b.nama) AS nama_terbaru, "
        "SUM(CASE WHEN b.diterima_utc >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 day') THEN 1 ELSE 0 END) AS sehari "
        "FROM instalasi i LEFT JOIN berkas b ON b.instalasi_id = i.id " + where + " GROUP BY i.id ORDER BY i.nama",
        nilai,
    ).fetchall()
    return [dict(r) for r in rows if r["aktif"] or r["jumlah"]]


def _serialize_hari(hari_list):
    out = []
    for h in hari_list:
        it = dict(h)
        if hasattr(it.get("tanggal"), "isoformat"):
            it["tanggal_iso"] = it["tanggal"].isoformat()
            it["tanggal_label"] = harian.teks_tanggal(it["tanggal"])
            it["tanggal"] = it["tanggal_iso"]
        out.append(it)
    return out


@router.get("/summary")
def traffic_summary(
    auth=Depends(require_auth),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    p, _ = auth
    lingk = _lingkup(p)
    rows = harian.baris(db, lingk)
    hari = harian.per_hari(rows)
    siap = rekam_siap(cfg)
    rekam_st = rekam_kendali.baca_status(cfg.get("REKAM_STATUS_PATH")) if siap else None
    if rekam_st and rekam_st.get("durasi_label"):
        rekam_st = dict(rekam_st)
        rekam_st["durasi_label"] = REKAM_LABEL_EN.get(rekam_st["durasi_label"], rekam_st["durasi_label"])
    rekam_cmd = rekam_kendali.baca_perintah(cfg.get("REKAM_CMD_PATH")) if siap else None
    return {
        "ringkasan": _ringkasan_inst(db, lingk),
        "hari": _serialize_hari(hari[:7]),
        "total": harian.total(hari),
        "g_hari": harian.grafik_harian(hari),
        "g_jam": harian.grafik_per_jam(rows, tz=org["tz"], zona_label=org["zona_label"]),
        "rekam_siap": siap,
        "rekam_st": rekam_st,
        "rekam_cmd": rekam_cmd,
        "durasi_rekam": DURASI_REKAM_EN,
        "zona_label": org["zona_label"],
    }


@router.get("/files")
def traffic_files(
    instalasi: Optional[str] = None,
    tanggal: Optional[str] = None,
    hal: int = Query(default=1, ge=1),
    auth=Depends(require_auth),
    db=Depends(get_db),
    org=Depends(get_org_settings),
):
    p, _ = auth
    lingk = _lingkup(p)
    semua_inst = [r["nama"] for r in db.execute("SELECT nama FROM instalasi ORDER BY nama").fetchall()] if lingk is None else []
    if not tanggal:
        hari = harian.per_hari(harian.baris(db, lingk, instalasi if lingk is None else None))
        return {
            "mode": "days",
            "hari": _serialize_hari(hari),
            "total": harian.total(hari),
            "semua_inst": semua_inst,
        }

    syarat, nilai = [], []
    if lingk is not None:
        syarat.append("b.instalasi_id = ?")
        nilai.append(lingk)
    elif instalasi:
        syarat.append("i.nama = ?")
        nilai.append(instalasi)
    rentang = waktu.rentang_nama_untuk_tanggal_wita(tanggal)
    if rentang:
        syarat.append("b.nama >= ? AND b.nama < ?")
        nilai.extend(rentang)
    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""
    dasar = " FROM berkas b JOIN instalasi i ON i.id = b.instalasi_id LEFT JOIN statistik s ON s.berkas_id = b.id" + where
    total = db.execute("SELECT COUNT(*)" + dasar, nilai).fetchone()[0]
    rows = db.execute(
        "SELECT b.*, i.nama AS instalasi, s.paket, s.syn_masuk, s.ip_luar" + dasar
        + " ORDER BY b.nama DESC, b.id DESC LIMIT ? OFFSET ?",
        nilai + [PER_HALAMAN, (hal - 1) * PER_HALAMAN],
    ).fetchall()
    items = [
        {
            "id": r["id"],
            "instalasi": r["instalasi"],
            "nama": r["nama"],
            "ukuran": r["ukuran"],
            "sha256": r["sha256"],
            "direkam_lokal": waktu.teks_wita(waktu.mulai_rekam(r["nama"]), tz=org["tz"]),
            "diterima_lokal": fmt_iso_lokal(r["diterima_utc"], org["tz"]),
            "paket": r["paket"],
            "syn_masuk": r["syn_masuk"],
            "ip_luar": r["ip_luar"],
        }
        for r in rows
    ]
    return {
        "mode": "hourly",
        "tanggal": tanggal,
        "pilih_inst": (rows[0]["instalasi"] if rows else instalasi),
        "semua_inst": semua_inst,
        "rows": items,
        "total": int(total),
        "hal": hal,
        "per": PER_HALAMAN,
    }


@router.get("/files/{berkas_id}/download")
def download_file(
    berkas_id: int,
    request: Request,
    auth=Depends(require_auth),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    lingk = _lingkup(p)
    r = db.execute(
        "SELECT b.*, i.nama AS instalasi FROM berkas b JOIN instalasi i ON i.id = b.instalasi_id WHERE b.id = ?",
        (berkas_id,),
    ).fetchone()
    if r is None or (lingk is not None and r["instalasi_id"] != lingk):
        raise HTTPException(status_code=404, detail="File not found.")
    catat_audit(
        db, "UNDUH", instalasi=r["instalasi"], aktor=p["username"], ip=client_ip(request),
        nama=r["nama"], ukuran=r["ukuran"], sha=r["sha256"], kode=200, ket="lewat dashboard",
    )
    return FileResponse(
        os.path.join(cfg["BERKAS_DIR"], r["instalasi"], r["nama"]),
        media_type="application/gzip",
        filename=r["nama"],
    )


@router.get("/days/{instalasi}/{tanggal}/download")
def download_day(
    instalasi: str,
    tanggal: str,
    request: Request,
    auth=Depends(require_auth),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    lingk = _lingkup(p)
    inst = db.execute("SELECT * FROM instalasi WHERE nama = ?", (instalasi,)).fetchone()
    rentang = waktu.rentang_nama_untuk_tanggal_wita(tanggal)
    if inst is None or rentang is None or (lingk is not None and inst["id"] != lingk):
        raise HTTPException(status_code=404, detail="Daily archive not found.")
    rows = db.execute(
        "SELECT nama, ukuran FROM berkas WHERE instalasi_id = ? AND nama >= ? AND nama < ? ORDER BY nama",
        (inst["id"],) + tuple(rentang),
    ).fetchall()
    if not rows:
        raise HTTPException(status_code=404, detail="No recordings found for this date.")
    nama = "harian_%s_%s.hdr.pcap.gz" % (instalasi, tanggal)
    folder = os.path.join(cfg["BERKAS_DIR"], instalasi)
    catat_audit(
        db, "UNDUH_HARIAN", instalasi=instalasi, aktor=p["username"], ip=client_ip(request),
        nama=nama, ukuran=sum(r["ukuran"] for r in rows), kode=200,
        ket="%d berkas per jam digabung (%s s.d. %s)" % (len(rows), rows[0]["nama"], rows[-1]["nama"]),
    )
    return StreamingResponse(
        statistik.gabung_gzip([os.path.join(folder, r["nama"]) for r in rows]),
        media_type="application/gzip",
        headers={"Content-Disposition": 'attachment; filename="%s"' % nama},
    )


@router.post("/capture")
def capture_control(
    body: CaptureControlRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_rekam", "Only administrators can start or stop traffic recording.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not rekam_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared recorder directory is not available on this server.")
    path_cmd = cfg["REKAM_CMD_PATH"]
    try:
        if body.aksi == "mulai":
            cmd = rekam_kendali.minta_mulai(path_cmd, durasi=body.durasi, oleh=p["username"], catatan=body.catatan)
            dur_en = REKAM_LABEL_EN.get(cmd["durasi_label"], cmd["durasi_label"])
            catat_audit(
                db, "REKAM_MULAI", aktor=p["username"], ip=client_ip(request), kode=200,
                ket="durasi=%s (%s)" % (cmd["durasi_label"], cmd["catatan"] or "-"),
            )
            return {"ok": True, "message": "Start recording command (%s) sent. Recorder service activates within a few seconds." % dur_en}
        rekam_kendali.minta_berhenti(path_cmd, oleh=p["username"])
        catat_audit(db, "REKAM_BERHENTI", aktor=p["username"], ip=client_ip(request), kode=200, ket="stop & save")
        return {"ok": True, "message": "Stop recording command sent. Latest packet headers are being finalized and archived."}
    except ValueError as e:
        catat_audit(db, "REKAM_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket=str(e))
        raise HTTPException(status_code=400, detail=str(e))
