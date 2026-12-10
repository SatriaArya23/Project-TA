# -*- coding: utf-8 -*-
"""Router /api/reviews: antrean umpan balik (false alarm / missed attack), periksa ulang, adaptasi online, ekspor."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from ..db import catat_audit, sekarang
from ..deps import (
    client_ip,
    get_cfg,
    get_db,
    get_deteksi_db,
    get_org_settings,
    require_perm,
    require_perm_csrf,
)
from ..helpers import (
    BATAS_CONTAMINATION,
    HARI,
    MAKS_RENTANG_HARI,
    MODE_LABEL_EN,
    adaptasi,
    aturan_adaptasi_aktif,
    baca_katalog,
    baca_lokal_us,
    fmt_iso_lokal,
    fmt_wita_us,
    ip_valid,
    katalog_model,
    katalog_siap,
    periksa_ulang,
    teks_status_en,
)
from ..schemas import ReviewApplyRequest, ReviewCloseRequest, ReviewCreateRequest

router = APIRouter(prefix="/api/reviews", tags=["Traffic Reviews & Adaptation"])


def _row_to_dict(r, tz):
    return {
        "id": r["id"],
        "dibuat_utc": r["dibuat_utc"],
        "dibuat_lokal": fmt_iso_lokal(r["dibuat_utc"], tz),
        "pelapor": r["pelapor"],
        "jenis": r["jenis"],
        "src_ip": r["src_ip"],
        "mulai_us": r["mulai_us"],
        "akhir_us": r["akhir_us"],
        "mulai_lokal": fmt_wita_us(r["mulai_us"], tz),
        "akhir_lokal": fmt_wita_us(r["akhir_us"], tz),
        "keterangan": r["keterangan"] or "",
        "status": r["status"],
        "status_label": teks_status_en(r["status"]),
        "diperiksa_utc": r["diperiksa_utc"],
        "selesai_utc": r["selesai_utc"],
        "selesai_lokal": fmt_iso_lokal(r["selesai_utc"], tz) if r["selesai_utc"] else None,
        "catatan_selesai": r["catatan_selesai"] or "",
    }


@router.get("")
def list_reviews(
    auth=Depends(require_perm("lapor", "Only administrators and analysts can access traffic reviews.")),
    db=Depends(get_db),
    org=Depends(get_org_settings),
):
    tz = org["tz"]
    rows = db.execute("SELECT * FROM umpan_balik ORDER BY id DESC LIMIT 200").fetchall()
    items = [_row_to_dict(r, tz) for r in rows]
    return {
        "rows": items,
        "antre": sum(1 for r in rows if r["status"] == "pelatihan_ulang"),
        "batas": BATAS_CONTAMINATION,
    }


@router.post("")
def create_review(
    body: ReviewCreateRequest,
    request: Request,
    auth=Depends(require_perm_csrf("lapor", "Only administrators and analysts can submit traffic review reports.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    p, _ = auth
    tz = org["tz"]
    ip = ip_valid(body.ip)
    mulai = baca_lokal_us(body.mulai, tz)
    akhir = baca_lokal_us(body.akhir, tz)
    if ip is None:
        raise HTTPException(status_code=400, detail="Invalid source IP address.")
    if mulai is None or akhir is None or akhir <= mulai:
        raise HTTPException(status_code=400, detail="Invalid time window (end time must be after start time).")
    if akhir - mulai > MAKS_RENTANG_HARI * HARI:
        raise HTTPException(status_code=400, detail="Maximum time window is %d days." % MAKS_RENTANG_HARI)
    if db_det is None:
        raise HTTPException(status_code=503, detail="Detection database is not available yet.")

    cur = db.execute(
        "INSERT INTO umpan_balik (dibuat_utc, pelapor, jenis, src_ip, mulai_us, akhir_us, keterangan, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'baru')",
        (sekarang(), p["username"], body.jenis, ip, mulai, akhir, body.ket.strip() or None),
    )
    ub_id = cur.lastrowid
    aturan_aktif, _ = aturan_adaptasi_aktif(cfg, db_det)
    hasil = periksa_ulang(db_det, body.jenis, ip, mulai, akhir, aturan_adaptasi=aturan_aktif)
    db.execute(
        "UPDATE umpan_balik SET status = ?, hasil_json = ?, diperiksa_utc = ? WHERE id = ?",
        (hasil["status"], json.dumps(hasil), sekarang(), ub_id),
    )
    db.commit()
    catat_audit(
        db, "UMPAN_BALIK", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="#%d %s %s -> %s" % (ub_id, body.jenis, ip, hasil["status"]),
    )
    return {"ok": True, "id": ub_id, "status": hasil["status"], "hasil": hasil}


@router.get("/export.json")
def export_retraining_cases(
    request: Request,
    auth=Depends(require_perm("putuskan", "Only administrators can export retraining cases.")),
    db=Depends(get_db),
):
    p, _ = auth
    rows = db.execute("SELECT * FROM umpan_balik WHERE status = 'pelatihan_ulang' ORDER BY id").fetchall()
    data = {
        "diekspor_utc": sekarang(),
        "kasus": [
            {
                "id": r["id"], "jenis": r["jenis"], "src_ip": r["src_ip"],
                "mulai_us": r["mulai_us"], "akhir_us": r["akhir_us"], "keterangan": r["keterangan"],
            }
            for r in rows
        ],
    }
    catat_audit(db, "UNDUH_KASUS", aktor=p["username"], ip=client_ip(request), kode=200, ket="%d kasus pelatihan ulang" % len(rows))
    return Response(
        content=json.dumps(data, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="kasus_pelatihan_ulang.json"'},
    )


@router.get("/{ub_id}")
def review_detail(
    ub_id: int,
    auth=Depends(require_perm("lapor", "Only administrators and analysts can view traffic reviews.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    r = db.execute("SELECT * FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone()
    if r is None:
        raise HTTPException(status_code=404, detail="Review report not found.")
    hasil = json.loads(r["hasil_json"]) if r["hasil_json"] else None
    model_diterapkan = None
    kat_mode = "A+C"
    kat_aktif = None
    if katalog_siap(cfg):
        kat = baca_katalog(cfg)
        kat_mode = kat.get("mode", "A+C")
        kat_aktif = kat.get("aktif")
        tanda_id = ("umpan balik #%d" % ub_id, "review #%d" % ub_id)
        cat = r["catatan_selesai"] or ""
        for m in kat.get("model", []):
            al_low = (m.get("alasan") or "").lower()
            ev_cocok = any(
                e.get("ub_id") == ub_id or any(td in (e.get("ringkas") or "").lower() for td in tanda_id)
                for e in (m.get("riwayat_evolusi") or [])
            )
            ad_cocok = any(a.get("ub_id") == ub_id for a in (m.get("adaptasi") or []))
            if ev_cocok or ad_cocok or any(td in al_low for td in tanda_id) or (m.get("versi") and m["versi"] in cat):
                model_diterapkan = {
                    "versi": m.get("versi"),
                    "nama": m.get("nama") or katalog_model.NAMA_MODEL_BAWAAN,
                    "versi_label": m.get("versi_label") or "v1.0",
                }
                break
    return {
        "review": _row_to_dict(r, org["tz"]),
        "hasil": hasil,
        "katalog_siap": katalog_siap(cfg),
        "model_diterapkan": model_diterapkan,
        "model_aktif_katalog": (model_diterapkan is not None and model_diterapkan.get("versi") == kat_aktif),
        "mode_label": MODE_LABEL_EN.get(kat_mode, kat_mode),
    }


@router.post("/{ub_id}/recheck")
def review_recheck(
    ub_id: int,
    request: Request,
    auth=Depends(require_perm_csrf("lapor", "Only administrators and analysts can re-evaluate reviews.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    r = db.execute("SELECT * FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone()
    if r is None or db_det is None:
        raise HTTPException(status_code=404, detail="Review report or detection database not found.")
    aturan_aktif, _ = aturan_adaptasi_aktif(cfg, db_det)
    hasil = periksa_ulang(db_det, r["jenis"], r["src_ip"], r["mulai_us"], r["akhir_us"], aturan_adaptasi=aturan_aktif)
    db.execute(
        "UPDATE umpan_balik SET status = ?, hasil_json = ?, diperiksa_utc = ? WHERE id = ?",
        (hasil["status"], json.dumps(hasil), sekarang(), ub_id),
    )
    db.commit()
    catat_audit(
        db, "UMPAN_BALIK", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="#%d diperiksa ulang -> %s" % (ub_id, hasil["status"]),
    )
    return {"ok": True, "hasil": hasil}


@router.post("/{ub_id}/apply")
def review_apply(
    ub_id: int,
    body: ReviewApplyRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can apply model adaptations or thresholds.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    r = db.execute("SELECT * FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone()
    if r is None:
        raise HTTPException(status_code=404, detail="Review report not found.")
    hasil = json.loads(r["hasil_json"]) if r["hasil_json"] else None
    mode_t = body.mode_terapkan.strip()

    label_ad = None
    kw_amb = {}
    if mode_t in ("anomali", "normal"):
        label_ad = mode_t
    elif hasil and hasil.get("status") == "terdeteksi_penyesuaian" and hasil.get("usulan"):
        label_ad = "anomali"
        u = hasil["usulan"]
        kw_amb = {"ambang_a": u["ambang_baru"]} if u["model"] == "A" else {"ambang_c": u["ambang_baru"]}
    elif hasil and hasil.get("status") in ("dapat_diadaptasi_normal", "pelatihan_ulang") and r["jenis"] == "palsu":
        label_ad = "normal"
    elif hasil and hasil.get("status") in ("pelatihan_ulang", "sudah_terdeteksi") and r["jenis"] == "lolos":
        label_ad = "anomali"

    if label_ad is None:
        raise HTTPException(status_code=400, detail="This report cannot be applied automatically to the model.")
    if mode_t == "anomali" and hasil and hasil.get("status") == "terdeteksi_penyesuaian" and hasil.get("usulan"):
        u = hasil["usulan"]
        kw_amb = {"ambang_a": u["ambang_baru"]} if u["model"] == "A" else {"ambang_c": u["ambang_baru"]}

    _, info_aktif = aturan_adaptasi_aktif(cfg, db_det)
    try:
        if db_det is not None:
            aturan = adaptasi.ekstrak_prototipe(
                db_det, r["src_ip"], r["mulai_us"], r["akhir_us"], label=label_ad,
                model_info=info_aktif, oleh=p["username"],
                catatan=r["keterangan"] or ("review #%d" % ub_id), ub_id=ub_id,
            )
            baru = katalog_model.tambah_adaptasi(
                cfg["MODEL_DIR"], aturan, nama="",
                alasan="review #%d (%s · %s)" % (ub_id, label_ad, r["src_ip"]),
                oleh=p["username"], **kw_amb,
            )
            v_lbl = baru.get("versi_label") or baru["versi"]
            audit_jenis = "ADAPTASI_TAMBAH"
            audit_ket = "#%d %s -> %s (model %s / %s, mode=%s)" % (
                ub_id, r["src_ip"], label_ad, v_lbl, baru["versi"], aturan["mode_cocok"]
            )
        else:
            if not kw_amb:
                raise ValueError("Detection log is unavailable for adaptation feature extraction.")
            baru = katalog_model.buat_turunan_ambang(
                cfg["MODEL_DIR"], nama="", alasan="review #%d (%s)" % (ub_id, r["src_ip"]),
                oleh=p["username"], aktifkan_langsung=True, **kw_amb,
            )
            v_lbl = baru.get("versi_label") or baru["versi"]
            audit_jenis = "MODEL_AMBANG"
            audit_ket = "review #%d -> %s (%s)" % (ub_id, v_lbl, baru["versi"])
    except ValueError as e:
        catat_audit(db, "ADAPTASI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="#%d: %s" % (ub_id, e))
        raise HTTPException(status_code=400, detail=str(e))

    catatan = "automatically applied on model %s (%s)" % (v_lbl, label_ad)
    db.execute(
        "UPDATE umpan_balik SET status = 'selesai', selesai_utc = ?, catatan_selesai = ? WHERE id = ?",
        (sekarang(), catatan, ub_id),
    )
    db.commit()
    catat_audit(db, audit_jenis, aktor=p["username"], ip=client_ip(request), kode=200, ket=audit_ket)
    return {
        "ok": True,
        "message": "Adaptation (%s) applied on model %s (%s)." % (
            "ANOMALY" if label_ad == "anomali" else "NORMAL", baru.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl
        ),
        "model": baru,
    }


@router.post("/{ub_id}/close")
def review_close(
    ub_id: int,
    body: ReviewCloseRequest,
    request: Request,
    auth=Depends(require_perm_csrf("putuskan", "Only administrators can resolve review reports.")),
    db=Depends(get_db),
):
    p, _ = auth
    if db.execute("SELECT 1 FROM umpan_balik WHERE id = ?", (ub_id,)).fetchone() is None:
        raise HTTPException(status_code=404, detail="Review report not found.")
    catatan = body.catatan.strip()[:300] or None
    db.execute(
        "UPDATE umpan_balik SET status = 'selesai', selesai_utc = ?, catatan_selesai = ? WHERE id = ?",
        (sekarang(), catatan, ub_id),
    )
    db.commit()
    catat_audit(db, "UMPAN_BALIK", aktor=p["username"], ip=client_ip(request), kode=200, ket="#%d selesai: %s" % (ub_id, catatan or "-"))
    return {"ok": True, "message": "Review #%d marked as resolved." % ub_id}
