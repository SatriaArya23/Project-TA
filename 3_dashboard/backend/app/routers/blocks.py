# -*- coding: utf-8 -*-
"""Router /api/blocks: daftar IP diblokir manual, tambah blokir (admin), dan buka blokir (admin)."""
import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Request

from ..db import catat_audit
from ..deps import client_ip, get_cfg, get_db, get_deteksi_db, get_org_settings, require_auth, require_perm_csrf
from ..helpers import (
    BLOKIR_LABEL_EN,
    DURASI_BLOKIR_EN,
    HARI,
    blokir_siap,
    daftar_blokir,
    entri_diblokir,
    fmt_iso_lokal,
    ip_dilindungi,
    sekarang_us,
)
from ..schemas import BlockCreateRequest, BlockDeleteRequest

router = APIRouter(prefix="/api/blocks", tags=["Blocked IPs & Firewall"])


@router.get("")
def list_blocks(
    auth=Depends(require_auth),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    tz = org["tz"]
    siap = blokir_siap(cfg)
    entri = [dict(e) for e in entri_diblokir(cfg)]
    for e in entri:
        if e.get("durasi_label"):
            e["durasi_label"] = BLOKIR_LABEL_EN.get(e["durasi_label"], e["durasi_label"])
        e["waktu_lokal"] = fmt_iso_lokal(e.get("waktu_utc"), tz)
        e["kedaluwarsa_lokal"] = fmt_iso_lokal(e.get("kedaluwarsa_utc"), tz) if e.get("kedaluwarsa_utc") else None
        e["aliran"] = None
        if db_det is not None:
            try:
                n = ipaddress.ip_network(e["cidr"], strict=False)
                if n.num_addresses == 1:
                    e["aliran"] = db_det.execute(
                        "SELECT COUNT(*) FROM aliran WHERE src_ip = ? AND waktu_selesai_us >= ?",
                        (str(n.network_address), sekarang_us() - 7 * HARI),
                    ).fetchone()[0]
            except ValueError:
                pass
    fw_status = daftar_blokir.baca_status(cfg.get("BLOKIR_STATUS_PATH"))
    if isinstance(fw_status, dict) and fw_status.get("waktu_utc"):
        fw_status = dict(fw_status)
        fw_status["waktu_lokal"] = fmt_iso_lokal(fw_status.get("waktu_utc"), tz)
    return {
        "siap": siap,
        "entri": entri,
        "durasi_opsi": DURASI_BLOKIR_EN,
        "prefiks_min": daftar_blokir.PREFIKS_MIN,
        "fw_status": fw_status,
    }


@router.post("")
def add_block(
    body: BlockCreateRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_blokir", "Only administrators can block or unblock IPs.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not blokir_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared detection directory does not exist (run pasang-deteksi.sh).")
    try:
        baru = daftar_blokir.tambah(
            cfg["BLOKIR_PATH"],
            body.ip.strip(),
            durasi=body.durasi.strip(),
            keterangan=body.ket.strip(),
            oleh=p["username"],
            ip_dilindungi=ip_dilindungi(db_det, client_ip(request)),
        )
    except ValueError as e:
        catat_audit(db, "BLOKIR_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="%s: %s" % (body.ip, e))
        raise HTTPException(status_code=400, detail=str(e))
    dur_en = BLOKIR_LABEL_EN.get(baru["durasi_label"], baru["durasi_label"])
    catat_audit(
        db, "BLOKIR_TAMBAH", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s [%s] (%s)" % (baru["cidr"], dur_en, baru["keterangan"] or "-"),
    )
    return {
        "ok": True,
        "message": "IP %s blocked (%s). Firewall rules will sync within seconds." % (baru["cidr"], dur_en),
        "entry": baru,
    }


@router.delete("")
def delete_block(
    body: BlockDeleteRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_blokir", "Only administrators can block or unblock IPs.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not blokir_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared detection directory does not exist (run pasang-deteksi.sh).")
    dihapus = daftar_blokir.hapus(cfg["BLOKIR_PATH"], body.cidr.strip())
    if not dihapus:
        raise HTTPException(status_code=404, detail="Block entry not found or already expired.")
    catat_audit(db, "BLOKIR_HAPUS", aktor=p["username"], ip=client_ip(request), kode=200, ket=dihapus["cidr"])
    return {
        "ok": True,
        "message": "Unblocked %s. Firewall rules will update within seconds." % dihapus["cidr"],
        "entry": dihapus,
    }
