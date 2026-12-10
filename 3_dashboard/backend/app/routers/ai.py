# -*- coding: utf-8 -*-
"""Router /api/ai/*: AI Assistant Chat (semua 6 konteks terkunci aktif), Token Usage, & API Connections."""
from fastapi import APIRouter, Depends, HTTPException, Request

from ..db import (
    catat_audit,
    catat_penggunaan_ai,
    ringkas_penggunaan_ai,
    sekarang,
    tarik_penggunaan_ai_eksternal,
)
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
    ai_siap,
    ai_transport_kw,
    asisten_ai,
    aturan_adaptasi_aktif,
    daftar_ai,
    fmt_iso_lokal,
    harian,
    rekam_kendali,
    sistem,
)
from ..schemas import AiChatAskRequest, AiConnectionCreateRequest, AiConnectionModelUpdateRequest

router = APIRouter(prefix="/api/ai", tags=["AI Assistant"])


def _riwayat_chat_user(db, username, tz):
    rows = [
        dict(r)
        for r in db.execute(
            "SELECT id, waktu_utc, role, koneksi_nama, model, konten, "
            "token_masuk, token_keluar, token_total, token_perkiraan FROM ai_chat "
            "WHERE username = ? ORDER BY id DESC LIMIT 20",
            (username,),
        ).fetchall()
    ][::-1]
    for m in rows:
        m["waktu_lokal"] = fmt_iso_lokal(m["waktu_utc"], tz)
    return rows


def _ringkas_rekaman(db, p_aktif):
    lingk = None if p_aktif["peran"] == "admin" else p_aktif["instalasi_id"]
    rows = harian.baris(db, lingk)
    hari = harian.per_hari(rows)
    tot = harian.total(hari)
    return {
        "hari_terekam": tot["hari"],
        "total_berkas": tot["berkas"],
        "total_paket": tot["paket"],
        "percobaan_koneksi_masuk": tot["syn_masuk"],
        "koneksi_ke_ssh": tot["syn_ssh"],
        "ukuran_total_bytes": tot["ukuran"],
        "7_hari_terakhir": [
            {
                "tanggal": h["tanggal"].isoformat(),
                "instalasi": h["instalasi"],
                "jam_terekam": h["berkas"],
                "paket": h["paket"],
                "syn_masuk": h["syn_masuk"],
                "syn_ssh": h["syn_ssh"],
                "ip_luar": h["ip_luar"],
            }
            for h in hari[:7]
        ],
    }


@router.get("/chat")
def get_chat(
    auth=Depends(require_perm("pakai_ai", "Only administrators and analysts can access the AI Assistant.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    p, _ = auth
    riwayat = _riwayat_chat_user(db, p["username"], org["tz"])
    return {
        "siap": ai_siap(cfg),
        "ai_list": daftar_ai(cfg),
        "riwayat": riwayat,
        "sesi_token_masuk": sum(int(m.get("token_masuk") or 0) for m in riwayat if m.get("role") == "assistant"),
        "sesi_token_keluar": sum(int(m.get("token_keluar") or 0) for m in riwayat if m.get("role") == "assistant"),
        "sesi_token_total": sum(int(m.get("token_total") or 0) for m in riwayat if m.get("role") == "assistant"),
    }


@router.post("/chat")
def post_chat(
    body: AiChatAskRequest,
    request: Request,
    auth=Depends(require_perm_csrf("pakai_ai", "Only administrators and analysts can use the AI Assistant.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    p, _ = auth
    tanya = body.pertanyaan.strip()[:1000]
    hist_db = _riwayat_chat_user(db, p["username"], org["tz"])
    riwayat_kirim = [{"role": m["role"], "content": m["konten"]} for m in hist_db[-10:]]
    aturan_ad, _ = aturan_adaptasi_aktif(cfg, db_det)
    kasus_sel = [
        dict(x)
        for x in db.execute("SELECT src_ip, mulai_us, akhir_us FROM umpan_balik WHERE status = 'selesai'").fetchall()
    ]
    ring_rekam = _ringkas_rekaman(db, p)
    r_st_path = cfg.get("REKAM_STATUS_PATH")
    st_rekam = rekam_kendali.baca_status(r_st_path) if r_st_path else None
    srv_info = sistem.kondisi()
    jml_rev = db.execute("SELECT COUNT(*) FROM umpan_balik WHERE status != 'selesai'").fetchone()[0]
    try:
        hasil = asisten_ai.chat_keamanan(
            cfg["AI_CONFIG_PATH"], db_det, tanya, riwayat_chat=riwayat_kirim,
            profil_id=(body.profil_id or None), model_override=(body.model or None),
            cakupan=asisten_ai.CAKUPAN_SEMUA,
            path_blokir=cfg.get("BLOKIR_PATH"),
            path_blokir_status=cfg.get("BLOKIR_STATUS_PATH"),
            model_dir=cfg.get("MODEL_DIR"),
            aturan_adaptasi=aturan_ad, kasus_selesai=kasus_sel,
            ringkasan_rekaman=ring_rekam, status_rekam=st_rekam,
            info_server=srv_info, jumlah_review_terbuka=jml_rev,
            **ai_transport_kw(cfg),
        )
    except (ValueError, RuntimeError) as e:
        catat_audit(db, "AI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="tanya: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))

    wkt = sekarang()
    u = hasil.get("usage") or {}
    t_in = int(u.get("masuk") or 0)
    t_out = int(u.get("keluar") or 0)
    t_tot = int(u.get("total") or (t_in + t_out))
    t_est = 1 if u.get("perkiraan") else 0
    db.execute(
        "INSERT INTO ai_chat (username, waktu_utc, role, koneksi_nama, model, konten) VALUES (?,?,?,?,?,?)",
        (p["username"], wkt, "user", hasil["profil_nama"], hasil["model"], tanya),
    )
    db.execute(
        "INSERT INTO ai_chat (username, waktu_utc, role, koneksi_nama, model, konten, "
        "token_masuk, token_keluar, token_total, token_perkiraan) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (p["username"], hasil["waktu_utc"], "assistant", hasil["profil_nama"], hasil["model"], hasil["teks"],
         t_in, t_out, t_tot, t_est),
    )
    db.commit()
    catat_penggunaan_ai(db, "chat", p["username"], hasil)
    catat_audit(
        db, "AI_TANYA", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s (%s · %d tokens): %s" % (hasil["profil_nama"], hasil["model"], t_tot, tanya[:70]),
    )
    riwayat = _riwayat_chat_user(db, p["username"], org["tz"])
    return {
        "ok": True,
        "hasil": hasil,
        "riwayat": riwayat,
        "sesi_token_masuk": sum(int(m.get("token_masuk") or 0) for m in riwayat if m.get("role") == "assistant"),
        "sesi_token_keluar": sum(int(m.get("token_keluar") or 0) for m in riwayat if m.get("role") == "assistant"),
        "sesi_token_total": sum(int(m.get("token_total") or 0) for m in riwayat if m.get("role") == "assistant"),
    }


@router.post("/chat/reset")
def reset_chat(
    request: Request,
    auth=Depends(require_perm_csrf("pakai_ai", "Only administrators and analysts can manage AI chat history.")),
    db=Depends(get_db),
):
    p, _ = auth
    db.execute("DELETE FROM ai_chat WHERE username = ?", (p["username"],))
    db.commit()
    catat_audit(db, "AI_CHAT_RESET", aktor=p["username"], ip=client_ip(request), kode=200, ket="new conversation")
    return {"ok": True, "message": "Started a new AI chat session."}


@router.get("/usage")
def get_usage(
    auth=Depends(require_perm("pakai_ai", "Only administrators and analysts can view AI token usage.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    tarik_penggunaan_ai_eksternal(db, cfg.get("AI_USAGE_EKSTERNAL_PATH"))
    ringkas = ringkas_penggunaan_ai(db, offset_jam=org["zona_offset"])
    for row in ringkas["per_model"]:
        row["terakhir_lokal"] = fmt_iso_lokal(row.get("terakhir_utc"), org["tz"])
    return {"usage": ringkas, "zona_label": org["zona_label"]}


@router.get("/connections")
def list_connections(
    auth=Depends(require_perm("kelola_ai", "Only administrators can manage AI API connections.")),
    cfg=Depends(get_cfg),
):
    return {
        "siap": ai_siap(cfg),
        "ai_list": daftar_ai(cfg),
        "providers": [
            {"id": k, "label": lab, "default_url": u, "default_model": m, "requires_key": w}
            for k, lab, u, m, w in asisten_ai.PROVIDER_OPSI
        ],
    }


@router.post("/connections")
def create_connection(
    body: AiConnectionCreateRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_ai", "Only administrators can manage AI API connections.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not ai_siap(cfg):
        raise HTTPException(status_code=503, detail="Shared configuration directory is not available on this server.")
    try:
        baru = asisten_ai.tambah_profil(
            cfg["AI_CONFIG_PATH"],
            nama=body.nama.strip()[:60], provider=body.provider.strip(),
            model=body.model.strip()[:120], api_key=body.api_key, base_url=body.base_url.strip()[:240],
            oleh=p["username"], jadikan_aktif=bool(body.aktifkan), **ai_transport_kw(cfg),
        )
    except (ValueError, RuntimeError) as e:
        catat_audit(db, "AI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="tambah: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    catat_audit(
        db, "AI_TAMBAH", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s (%s · %d models)" % (baru["nama"], baru["provider"], len(baru.get("models") or [])),
    )
    return {
        "ok": True,
        "message": "AI connection “%s” saved (%d models available; default: %s)." % (
            baru["nama"], len(baru.get("models") or []), baru["model"]
        ),
        "profile": baru,
    }


@router.post("/connections/{pid}/activate")
def activate_connection(
    pid: str,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_ai", "Only administrators can manage AI API connections.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    try:
        dipilih = asisten_ai.aktifkan_profil(cfg["AI_CONFIG_PATH"], pid)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    catat_audit(db, "AI_AKTIFKAN", aktor=p["username"], ip=client_ip(request), kode=200, ket=dipilih["nama"])
    return {"ok": True, "message": "Default AI connection switched to “%s”." % dipilih["nama"]}


@router.patch("/connections/{pid}/model")
def change_connection_model(
    pid: str,
    body: AiConnectionModelUpdateRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_ai", "Only administrators can manage AI API connections.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    try:
        dipilih = asisten_ai.ubah_model_profil(cfg["AI_CONFIG_PATH"], pid, body.model)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    catat_audit(db, "AI_MODEL", aktor=p["username"], ip=client_ip(request), kode=200, ket="%s -> %s" % (dipilih["nama"], dipilih["model"]))
    return {"ok": True, "message": "Default model for “%s” changed to %s." % (dipilih["nama"], dipilih["model"])}


@router.post("/connections/{pid}/refresh")
def refresh_connection(
    pid: str,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_ai", "Only administrators can manage AI API connections.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    try:
        seg = asisten_ai.segarkan_model(cfg["AI_CONFIG_PATH"], pid, **ai_transport_kw(cfg))
    except (ValueError, RuntimeError) as e:
        catat_audit(db, "AI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="segarkan: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    catat_audit(db, "AI_SYNC_MODEL", aktor=p["username"], ip=client_ip(request), kode=200, ket="%s -> %d models" % (seg["nama"], len(seg.get("models") or [])))
    return {"ok": True, "message": "Model list for “%s” refreshed (%d models found)." % (seg["nama"], len(seg.get("models") or []))}


@router.post("/connections/{pid}/test")
def test_connection(
    pid: str,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_ai", "Only administrators can manage AI API connections.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    try:
        res = asisten_ai.uji_profil(cfg["AI_CONFIG_PATH"], pid, **ai_transport_kw(cfg))
    except (ValueError, RuntimeError) as e:
        catat_audit(db, "AI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="uji: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    catat_penggunaan_ai(db, "uji", p["username"], res)
    u = res.get("usage") or {}
    catat_audit(
        db, "AI_UJI", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s (%s · %.2fs · %d tokens)" % (res["profil"], res["model"], res["latensi_detik"], int(u.get("total") or 0)),
    )
    return {
        "ok": True,
        "message": "Connection to “%s” (%s) succeeded in %.2fs (%d tokens): %s" % (
            res["profil"], res["model"], res["latensi_detik"], int(u.get("total") or 0), res["balasan"]
        ),
        "result": res,
    }


@router.delete("/connections/{pid}")
def delete_connection(
    pid: str,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_ai", "Only administrators can manage AI API connections.")),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    dihapus = asisten_ai.hapus_profil(cfg["AI_CONFIG_PATH"], pid)
    if not dihapus:
        raise HTTPException(status_code=404, detail="AI connection not found.")
    catat_audit(db, "AI_HAPUS", aktor=p["username"], ip=client_ip(request), kode=200, ket=dihapus["nama"])
    return {"ok": True, "message": "AI connection “%s” deleted." % dihapus["nama"]}
