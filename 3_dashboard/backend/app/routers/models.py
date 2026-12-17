# -*- coding: utf-8 -*-
"""Router /api/models: katalog Dual-IF, Castle Evolution, mode deteksi, threshold, aturan adaptasi, unggah model."""
import hashlib
import json
import os
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from ..db import catat_audit
from ..deps import client_ip, get_cfg, get_db, get_deteksi_db, get_org_settings, require_auth, require_perm_csrf
from ..helpers import (
    MODE_LABEL_EN,
    MODE_OPSI_EN,
    baca_katalog,
    fmt_iso_lokal,
    fmt_wita_us,
    kalibrasi_skala_model,
    katalog_model,
    katalog_siap,
    peta_skor_ip,
    ringkas_evaluasi_model,
    status_modul,
)
from ..schemas import ModelActivateRequest, ModelModeRequest, ModelRenameRequest, ModelThresholdsRequest

router = APIRouter(prefix="/api/models", tags=["Models & Adaptation"])


def _parse_persen(teks, label):
    t = (teks or "").strip().replace(",", ".")
    if not t:
        return None
    try:
        v = float(t)
    except ValueError:
        raise ValueError("Invalid contamination value for %s." % label)
    return v / 100.0


@router.get("")
def get_models(
    auth=Depends(require_auth),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    tz = org["tz"]
    siap = katalog_siap(cfg)
    folder = cfg.get("MODEL_DIR")
    riwayat = []
    live_versi = live_mode = None
    if db_det is not None:
        for r in db_det.execute("SELECT * FROM model ORDER BY id DESC").fetchall():
            info_r = json.loads(r["info_json"])
            n = db_det.execute("SELECT COUNT(*), SUM(oleh != '') FROM aliran WHERE model_id = ?", (r["id"],)).fetchone()
            riwayat.append({
                "id": r["id"], "versi": r["versi"], "aktif_sejak_us": r["aktif_sejak_us"],
                "info": info_r, "aliran": int(n[0] or 0), "ditandai": int(n[1] or 0),
            })
        st = status_modul(db_det)
        live_versi = st.get("model_versi") or (riwayat[0]["versi"] if riwayat else None)
        live_mode = st.get("model_mode") or (riwayat[0]["info"].get("mode") if riwayat else "A+C")

    katalog = baca_katalog(cfg) if siap else {"aktif": None, "mode": live_mode or "A+C", "revisi": 0, "model": []}
    aktif_katalog = katalog_model.cari(katalog, katalog.get("aktif")) if katalog["model"] else None
    info = aktif_katalog or (dict(riwayat[0]["info"]) if riwayat else None)
    if info:
        info = dict(info)
        info["nama"] = katalog_model._nama_bersih(info.get("nama"), info.get("versi", ""))
        info["versi_label"] = info.get("versi_label") or "v1.0"
    mode_aktif = katalog.get("mode") if katalog["model"] else (info.get("mode", "A+C") if info else "A+C")
    sinkron = (
        not aktif_katalog
        or live_versi is None
        or (live_versi == aktif_katalog["versi"] and (live_mode or "A+C") == mode_aktif)
    )

    stat_versi = {}
    for r in riwayat:
        v = r["versi"]
        if v not in stat_versi:
            stat_versi[v] = {"aliran": 0, "ditandai": 0, "aktif_sejak_us": r["aktif_sejak_us"]}
        stat_versi[v]["aliran"] += r["aliran"]
        stat_versi[v]["ditandai"] += r["ditandai"]

    daftar_model = []
    if siap and katalog["model"]:
        v_to_lbl = {m["versi"]: (m.get("versi_label") or "v1.0") for m in katalog["model"]}
        for m in katalog["model"]:
            id_terkait = [m["versi"]] + [x for x in (m.get("versi_tergabung") or []) if x != m["versi"]]
            aliran_tot = sum((stat_versi.get(vid) or {}).get("aliran", 0) for vid in id_terkait)
            ditandai_tot = sum((stat_versi.get(vid) or {}).get("ditandai", 0) for vid in id_terkait)
            st_v = stat_versi.get(m["versi"]) or {}
            ind = m.get("induk")
            daftar_model.append({
                "versi": m["versi"],
                "versi_label": m.get("versi_label") or "v1.0",
                "nama": katalog_model._nama_bersih(m.get("nama"), m["versi"]),
                "induk": ind,
                "induk_label": v_to_lbl.get(ind, ind) if ind else None,
                "alasan": m.get("alasan") or "initial training",
                "oleh": m.get("oleh") or "",
                "aktif": (m["versi"] == katalog.get("aktif")),
                "dalam_katalog": True,
                "jumlah_adaptasi": len(m.get("adaptasi") or []),
                "jumlah_aliran_latih": m.get("jumlah_aliran_latih"),
                "periode_latih": m.get("periode_latih"),
                "aktif_sejak_us": st_v.get("aktif_sejak_us"),
                "aktif_sejak_lokal": fmt_wita_us(st_v.get("aktif_sejak_us"), tz) if st_v.get("aktif_sejak_us") else None,
                "aliran": aliran_tot,
                "ditandai": ditandai_tot,
                "A": m.get("A") or {},
                "C": m.get("C") or {},
            })
    else:
        total_r = len(riwayat)
        for i, r in enumerate(riwayat):
            inf = r["info"]
            v_lbl = inf.get("versi_label") or ("v1.%d" % max(0, total_r - 1 - i))
            daftar_model.append({
                "versi": r["versi"],
                "versi_label": v_lbl,
                "nama": katalog_model._nama_bersih(inf.get("nama"), r["versi"]),
                "induk": inf.get("induk"),
                "induk_label": inf.get("induk"),
                "alasan": inf.get("alasan") or ("retraining" if inf.get("evaluasi_umpan_balik") else "initial training"),
                "oleh": inf.get("oleh") or "",
                "aktif": (i == 0),
                "dalam_katalog": False,
                "jumlah_adaptasi": len(inf.get("adaptasi") or []),
                "jumlah_aliran_latih": inf.get("jumlah_aliran_latih"),
                "periode_latih": inf.get("periode_latih"),
                "aktif_sejak_us": r["aktif_sejak_us"],
                "aktif_sejak_lokal": fmt_wita_us(r["aktif_sejak_us"], tz),
                "aliran": r["aliran"],
                "ditandai": r["ditandai"],
                "A": inf.get("A") or {},
                "C": inf.get("C") or {},
            })

    aturan_aktif = []
    for a in ((info.get("adaptasi") or []) if info else []):
        it = dict(a)
        it["dibuat_lokal"] = fmt_iso_lokal(a.get("dibuat_utc"), tz) if a.get("dibuat_utc") else ""
        aturan_aktif.append(it)

    evolusi_aktif = []
    for e in ((info.get("riwayat_evolusi") or []) if info else []):
        it = dict(e)
        it["waktu_lokal"] = fmt_iso_lokal(e.get("waktu_utc"), tz) if e.get("waktu_utc") else ""
        evolusi_aktif.append(it)

    skala = kalibrasi_skala_model(info)
    evaluasi_ringkas = ringkas_evaluasi_model(info, db_det, skala)
    titik_ip = peta_skor_ip(db_det, skala, cfg, tz, limit_total=54)

    return {
        "siap": siap,
        "info": info,
        "daftar_model": daftar_model,
        "aturan_aktif": aturan_aktif,
        "evolusi_aktif": evolusi_aktif,
        "mode_aktif": mode_aktif,
        "mode_label": MODE_LABEL_EN.get(mode_aktif, mode_aktif),
        "mode_opsi": MODE_OPSI_EN,
        "sinkron": sinkron,
        "live_versi": live_versi,
        "status_impor": katalog_model.baca_status_impor(folder) if siap else None,
        "batas_min": katalog_model.BATAS_CONTAMINATION_MIN,
        "batas_maks": katalog_model.BATAS_CONTAMINATION_MAKS,
        "maks_mb": katalog_model.MAKS_UKURAN_MODEL // (1024 * 1024),
        "format_didukung": list(katalog_model.EKSTENSI_MODEL_VALID),
        "evaluasi_ringkas": evaluasi_ringkas,
        "peta_skor": {
            "skala": skala,
            "titik_ip": titik_ip,
        },
    }


@router.post("/mode")
def set_mode(
    body: ModelModeRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can update model settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    try:
        katalog_model.atur_mode(cfg["MODEL_DIR"], body.mode, oleh=p["username"])
    except ValueError as e:
        catat_audit(db, "MODEL_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="mode: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    label = MODE_LABEL_EN.get(body.mode, body.mode)
    catat_audit(db, "MODEL_MODE", aktor=p["username"], ip=client_ip(request), kode=200, ket=label)
    return {"ok": True, "message": "Detection mode changed to %s. Engine reloads automatically within seconds." % label}


@router.post("/activate")
def activate_model(
    body: ModelActivateRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can update model settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    try:
        entri = katalog_model.aktifkan(cfg["MODEL_DIR"], body.versi.strip(), oleh=p["username"])
    except ValueError as e:
        catat_audit(db, "MODEL_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="aktifkan: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    v_lbl = entri.get("versi_label") or entri["versi"]
    catat_audit(
        db, "MODEL_AKTIFKAN", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s %s (%s)" % (entri.get("nama") or "-", v_lbl, entri["versi"]),
    )
    return {
        "ok": True,
        "message": "Model %s (%s) activated. Engine reloads automatically without restart." % (
            entri.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl
        ),
    }


@router.post("/rename")
def rename_model(
    body: ModelRenameRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can update model settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    try:
        entri = katalog_model.ubah_nama(
            cfg["MODEL_DIR"], body.versi.strip(), body.nama.strip(),
            versi_label=((body.versi_label or "").strip() or None), oleh=p["username"],
        )
    except ValueError as e:
        catat_audit(db, "MODEL_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="nama: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    v_lbl = entri.get("versi_label") or entri["versi"]
    catat_audit(
        db, "MODEL_NAMA", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s -> %s (%s)" % (entri["versi"], entri["nama"], v_lbl),
    )
    return {"ok": True, "message": "Model updated to “%s” (%s)." % (entri["nama"], v_lbl), "model": entri}


@router.post("/thresholds")
def adjust_thresholds(
    body: ModelThresholdsRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can update model settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    try:
        ca = _parse_persen(body.cont_a, "IF-Flow")
        cc = _parse_persen(body.cont_c, "IF-Agg")
        baru = katalog_model.buat_turunan_ambang(
            cfg["MODEL_DIR"],
            versi_sumber=(body.versi_sumber or None),
            contamination_a=ca, contamination_c=cc,
            nama=body.nama.strip()[:80], alasan=body.alasan.strip()[:200],
            oleh=p["username"], aktifkan_langsung=True,
        )
    except ValueError as e:
        catat_audit(db, "MODEL_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="ambang: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    v_lbl = baru.get("versi_label") or baru["versi"]
    catat_audit(
        db, "MODEL_AMBANG", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s (%s) (A=%s, C=%s)" % (v_lbl, baru["versi"], baru["A"].get("contamination"), baru["C"].get("contamination")),
    )
    return {
        "ok": True,
        "message": "Active model %s upgraded to %s. Engine reloads automatically without restart." % (
            baru.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl
        ),
        "model": baru,
    }


@router.delete("/import-status")
def dismiss_import_status(
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can manage model import status.")),
    cfg=Depends(get_cfg),
):
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    katalog_model.hapus_status_impor(cfg["MODEL_DIR"])
    return {"ok": True}


@router.delete("/{versi}")
def delete_model(
    versi: str,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can update model settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    try:
        dihapus = katalog_model.hapus(cfg["MODEL_DIR"], versi.strip(), oleh=p["username"])
        if dihapus is None:
            raise ValueError("Model version not found in catalog.")
    except ValueError as e:
        catat_audit(db, "MODEL_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="hapus: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    v_lbl = dihapus.get("versi_label") or dihapus["versi"]
    catat_audit(db, "MODEL_HAPUS", aktor=p["username"], ip=client_ip(request), kode=200, ket="%s (%s)" % (v_lbl, dihapus["versi"]))
    return {"ok": True, "message": "Model %s (%s) deleted from catalog." % (dihapus.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_lbl)}


@router.delete("/rules/{rule_id}")
def delete_adaptation_rule(
    rule_id: str,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can update model settings.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    try:
        baru = katalog_model.hapus_adaptasi(cfg["MODEL_DIR"], rule_id.strip(), oleh=p["username"])
        if baru is None:
            raise ValueError("Adaptation rule not found on active model.")
    except ValueError as e:
        catat_audit(db, "MODEL_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="hapus_adaptasi: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    v_lbl = baru.get("versi_label") or baru["versi"]
    catat_audit(
        db, "ADAPTASI_HAPUS", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s (model %s / %s)" % (rule_id, v_lbl, baru["versi"]),
    )
    return {"ok": True, "message": "Adaptation rule %s removed; active model updated to %s." % (rule_id, v_lbl)}


@router.post("/upload")
async def upload_model(
    request: Request,
    berkas: UploadFile = File(...),
    nama: str = Form(default=""),
    versi_label: str = Form(default=""),
    alasan: str = Form(default=""),
    sha256: str = Form(default=""),
    aktifkan: bool = Form(default=False),
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can upload model files.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    fname = (berkas.filename or "").strip()
    if not fname:
        raise HTTPException(status_code=400, detail="Select a model file first.")
    ext = katalog_model.ekstensi_model_sah(fname)
    if not ext:
        raise HTTPException(
            status_code=400,
            detail="Unsupported model format. Allowed: %s." % katalog_model.LABEL_FORMAT_MODEL,
        )

    folder = cfg["MODEL_DIR"]
    masuk_dir = katalog_model.dir_masuk(folder)
    os.makedirs(masuk_dir, exist_ok=True)
    nama_sementara = "unggah_%s%s" % (uuid.uuid4().hex[:12], ext)
    tujuan = os.path.join(masuk_dir, nama_sementara)
    h = hashlib.sha256()
    total = 0
    try:
        with open(tujuan, "wb") as out:
            while True:
                pot = await berkas.read(1 << 16)
                if not pot:
                    break
                total += len(pot)
                if total > katalog_model.MAKS_UKURAN_MODEL:
                    raise ValueError("File size exceeds the %d MB limit." % (katalog_model.MAKS_UKURAN_MODEL // (1024 * 1024)))
                h.update(pot)
                out.write(pot)
        if total == 0:
            raise ValueError("Uploaded model file is empty.")
        try:
            os.chmod(tujuan, 0o660)
        except OSError:
            pass
        sha = h.hexdigest()
        katalog_model.antre_impor(
            folder, nama_sementara, sha,
            nama=nama.strip()[:80], alasan=alasan.strip()[:200], oleh=p["username"],
            sha_diharapkan=sha256.strip(), aktifkan=bool(aktifkan), versi_label=versi_label.strip()[:24],
        )
        catat_audit(
            db, "MODEL_UNGGAH", aktor=p["username"], ip=client_ip(request), sha=sha, ukuran=total, kode=200,
            ket="%s (%s)" % (nama.strip() or fname[:60], "activate immediately" if aktifkan else "stored"),
        )
        return {
            "ok": True,
            "sha256": sha,
            "message": "Model file accepted (SHA-256 %s…). Validation by nids-model is underway." % sha[:12],
        }
    except ValueError as e:
        if os.path.exists(tujuan):
            try:
                os.unlink(tujuan)
            except OSError:
                pass
        raise HTTPException(status_code=400, detail=str(e))
