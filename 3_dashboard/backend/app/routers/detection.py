# -*- coding: utf-8 -*-
"""Router deteksi: /api/overview, /api/live-traffic, /api/anomalies, /api/near-threshold, /api/ip/{ip}, /api/resources.csv."""
import csv
import io
import sqlite3
import statistics
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from ..db import catat_audit, catat_penggunaan_ai, sekarang
from ..deps import (
    client_ip,
    get_cfg,
    get_db,
    get_deteksi_db,
    get_org_settings,
    require_auth,
    require_perm,
    require_perm_csrf,
)
from ..helpers import (
    BATAS_CONTAMINATION,
    HARI,
    PER_HALAMAN,
    RENTANG,
    adaptasi,
    ai_transport_kw,
    akhir_data,
    asisten_ai,
    aturan_adaptasi_aktif,
    baca_katalog,
    baca_lokal_us,
    blokir_ip,
    daftar_ai,
    dt_us,
    dugaan_en,
    fmt_lalu_us,
    fmt_wita_us,
    grafik_garis_jam,
    grafik_jam_ip,
    grafik_live,
    hampir_anomali,
    hitung_indeks_aliran,
    ip_valid,
    isi_lokal,
    kalibrasi_skala_model,
    katalog_model,
    katalog_siap,
    kelompok_anomali,
    model_aktif,
    nama_model_str,
    periksa_ulang,
    sekarang_us,
    sistem,
    status_modul,
    tren_sumber_daya,
    waktu,
)
from ..schemas import AiIpAnalyzeRequest, AiSummaryRequest, NearThresholdDecideRequest

router = APIRouter(prefix="/api", tags=["Detection & Telemetry"])


@router.get("/overview")
def overview(
    rentang: str = Query(default="24j"),
    auth=Depends(require_auth),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    if db_det is None:
        return {"ready": False, "deteksi_db_path": cfg.get("DETEKSI_DB")}
    r_key = rentang if rentang in RENTANG else "24j"
    nama_rentang, hari = RENTANG[r_key]
    tz, zlabel = org["tz"], org["zona_label"]
    akhir = akhir_data(db_det)
    awal = akhir - hari * HARI
    s = status_modul(db_det)
    n = db_det.execute(
        "SELECT COALESCE(SUM(aliran), 0), COALESCE(SUM(anomali), 0) FROM ringkasan WHERE menit_utc >= ?",
        (awal // 1_000_000,),
    ).fetchone()
    rows = db_det.execute(
        "SELECT src_ip, oleh, waktu_selesai_us, agg_ip_aliran, agg_ip_port_unik, agg_ip_aliran_ssh "
        "FROM anomali WHERE waktu_selesai_us >= ?",
        (awal,),
    ).fetchall()
    kelompok, seg, model_penanda, donat = kelompok_anomali(rows)
    ip_anomali = len({r["src_ip"] for r in rows})
    notif = db_det.execute(
        "SELECT COUNT(*), COALESCE(SUM(berhasil), 0), COUNT(DISTINCT src_ip) FROM notifikasi WHERE waktu_kirim_us >= ?",
        (awal,),
    ).fetchone()
    lat = [
        r[0] / 1e6
        for r in db_det.execute(
            "SELECT waktu_terima_us - waktu_log_us FROM notifikasi WHERE berhasil = 1 AND waktu_terima_us IS NOT NULL "
            "AND waktu_kirim_us >= ?",
            (awal,),
        )
    ]
    top_rows = db_det.execute(
        "SELECT src_ip, COUNT(*) AS n, GROUP_CONCAT(DISTINCT oleh) AS oleh, MIN(waktu_selesai_us) AS awal, "
        "MAX(waktu_selesai_us) AS akhir, COUNT(DISTINCT dst_port) AS port, MAX(agg_ip_port_unik) AS port_unik, "
        "MAX(agg_ip_aliran_ssh) AS ssh FROM anomali WHERE waktu_selesai_us >= ? GROUP BY src_ip ORDER BY n DESC LIMIT 10",
        (awal,),
    ).fetchall()
    top = [
        {
            "src_ip": r["src_ip"],
            "n": int(r["n"]),
            "oleh": r["oleh"],
            "oleh_label": nama_model_str(r["oleh"]),
            "port": int(r["port"] or 0),
            "port_unik": int(r["port_unik"] or 0),
            "ssh": int(r["ssh"] or 0),
            "diblokir": bool(blokir_ip(cfg, r["src_ip"])),
        }
        for r in top_rows
    ]
    terbaru_rows = db_det.execute("SELECT * FROM anomali ORDER BY waktu_selesai_us DESC LIMIT 10").fetchall()
    terbaru = [
        {
            "id": r["id"],
            "waktu_selesai_us": r["waktu_selesai_us"],
            "waktu_lokal": fmt_wita_us(r["waktu_selesai_us"], tz),
            "src_ip": r["src_ip"],
            "dst_port": r["dst_port"],
            "oleh": r["oleh"],
            "oleh_label": nama_model_str(r["oleh"]),
            "skor_a": r["skor_a"],
            "skor_c": r["skor_c"],
            "dugaan": dugaan_en({k: r[k] or 0 for k in ("agg_ip_aliran", "agg_ip_port_unik", "agg_ip_aliran_ssh")}),
            "diblokir": bool(blokir_ip(cfg, r["src_ip"])),
        }
        for r in terbaru_rows
    ]
    g_aliran, g_anomali = grafik_garis_jam(db_det, akhir, hari, tz)
    sd_ringkas, g_cpu, g_ram = tren_sumber_daya(db_det, akhir, hari, org)
    _, info = model_aktif(db_det)
    if katalog_siap(cfg):
        kat = baca_katalog(cfg)
        ak = katalog_model.cari(kat, kat.get("aktif")) if kat.get("model") else None
        if ak:
            info = dict(info or {})
            info.update({
                "versi": ak["versi"],
                "nama": ak.get("nama") or katalog_model.NAMA_MODEL_BAWAAN,
                "versi_label": ak.get("versi_label") or "v1.0",
            })
    if info:
        info = dict(info)
        info["nama"] = katalog_model._nama_bersih(info.get("nama"), info.get("versi", ""))
        info["versi_label"] = info.get("versi_label") or "v1.0"
    terbuka = db.execute("SELECT COUNT(*) FROM umpan_balik WHERE status != 'selesai'").fetchone()[0]

    return {
        "ready": True,
        "rentang": r_key,
        "nama_rentang": nama_rentang,
        "akhir_us": akhir,
        "akhir_lokal": fmt_wita_us(akhir, tz),
        "tertinggal": (sekarang_us() - akhir) > 2 * HARI,
        "zona_label": zlabel,
        "sensor": {
            "aktif": bool(s["aktif"]),
            "berhenti": s.get("berhenti"),
            "nama_server": s.get("nama_server") or "VPS",
            "display_server": org["nama_organisasi"] or s.get("nama_server") or "VPS",
            "telegram": s.get("telegram"),
            "terakhir_us": s.get("terakhir_us"),
            "terakhir_lalu": fmt_lalu_us(s.get("terakhir_us")),
            "mulai_us": s.get("mulai_us"),
            "mulai_lokal": fmt_wita_us(s.get("mulai_us"), tz),
        },
        "model": {
            "versi": info.get("versi") if info else None,
            "nama": info.get("nama") if info else None,
            "versi_label": info.get("versi_label") if info else None,
        } if info else None,
        "totals": {
            "aliran": int(n[0]),
            "anomali": int(n[1]),
            "rasio": (n[1] / n[0]) if n[0] else 0.0,
            "ip_anomali": ip_anomali,
            "notif_total": int(notif[0]),
            "notif_berhasil": int(notif[1]),
            "notif_ip": int(notif[2]),
            "lat_median": statistics.median(lat) if lat else None,
            "lat_maks": max(lat) if lat else None,
            "review_terbuka": int(terbuka),
        },
        "kelompok": kelompok,
        "seg": seg,
        "model_penanda": model_penanda,
        "donat": donat,
        "top": top,
        "terbaru": terbaru,
        "g_aliran": g_aliran,
        "g_anomali": g_anomali,
        "sd_ringkas": sd_ringkas,
        "g_cpu": g_cpu,
        "g_ram": g_ram,
        "server": sistem.kondisi(),
        "ai_list": daftar_ai(cfg),
    }


@router.get("/live-traffic")
def live_traffic(
    jendela: str = Query(default="5m"),
    auth=Depends(require_auth),
    db_det=Depends(get_deteksi_db),
    org=Depends(get_org_settings),
):
    if db_det is None:
        raise HTTPException(status_code=404, detail="Detection log not available")
    return grafik_live(db_det, jendela=jendela, org=org)


@router.get("/resources.csv")
def download_resources_csv(
    rentang: str = Query(default="24j"),
    auth=Depends(require_auth),
    db_det=Depends(get_deteksi_db),
):
    if db_det is None:
        raise HTTPException(status_code=404, detail="Detection log not available")
    hari_map = {"24j": 1, "7h": 7, "30h": 30}
    r_key = rentang if rentang in hari_map else "24j"
    hari = hari_map[r_key]
    try:
        maks_sd = db_det.execute("SELECT MAX(waktu_us) FROM sumber_daya").fetchone()[0]
        if maks_sd:
            rows = db_det.execute(
                "SELECT waktu_us, cpu_persen, beban_1m, ram_persen, ram_pakai_mb, ram_total_mb, disk_persen, "
                "antrian, aliran_aktif FROM sumber_daya WHERE waktu_us >= ? ORDER BY waktu_us ASC",
                (int(maks_sd) - hari * HARI,),
            ).fetchall()
        else:
            rows = []
    except sqlite3.OperationalError:
        rows = []

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "waktu_wita", "waktu_utc", "cpu_persen", "beban_1m", "ram_persen", "ram_pakai_mb",
        "ram_total_mb", "disk_persen", "antrian", "aliran_aktif",
    ])
    for r in rows:
        d_utc = dt_us(int(r["waktu_us"]))
        d_wita = d_utc.astimezone(waktu.WITA)
        w.writerow([
            d_wita.strftime("%Y-%m-%d %H:%M:%S"),
            d_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "%.2f" % (float(r["cpu_persen"] or 0) * 100.0),
            ("%.3f" % float(r["beban_1m"])) if r["beban_1m"] is not None else "",
            "%.2f" % (float(r["ram_persen"] or 0) * 100.0),
            "%.1f" % float(r["ram_pakai_mb"] or 0),
            "%.1f" % float(r["ram_total_mb"] or 0),
            ("%.2f" % (float(r["disk_persen"]) * 100.0)) if r["disk_persen"] is not None else "",
            int(r["antrian"] or 0),
            int(r["aliran_aktif"] or 0),
        ])
    return Response(
        content="\ufeff" + buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="overhead-vps-%s.csv"' % r_key},
    )


@router.post("/overview/ai-summary")
def ai_overview_summary(
    body: AiSummaryRequest,
    request: Request,
    auth=Depends(require_perm_csrf("pakai_ai", "Only administrators and analysts can use the AI Assistant.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if db_det is None:
        raise HTTPException(status_code=404, detail="Detection log not available")
    r_key = body.rentang if body.rentang in RENTANG else "24j"
    hari = RENTANG[r_key][1]
    try:
        hasil = asisten_ai.analisis_ringkasan(
            cfg["AI_CONFIG_PATH"], db_det, hari=hari,
            profil_id=(body.profil_id or None), model_override=(body.model or None),
            paksa_baru=bool(body.paksa), **ai_transport_kw(cfg),
        )
    except (ValueError, RuntimeError) as e:
        catat_audit(db, "AI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="ringkas: " + str(e))
        raise HTTPException(status_code=400, detail=str(e))
    catat_penggunaan_ai(db, "ringkasan", p["username"], hasil)
    u = hasil.get("usage") or {}
    tok_ket = " · cache" if hasil.get("dari_cache") else (" · %d tokens" % int(u.get("total") or 0))
    catat_audit(
        db, "AI_RINGKAS", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s · %s (%s)%s" % (r_key, hasil["profil_nama"], hasil["model"], tok_ket),
    )
    return {"hasil": hasil}


@router.get("/anomalies")
def anomalies(
    ip: Optional[str] = None,
    oleh: Optional[str] = None,
    tanggal: Optional[str] = None,
    cari: Optional[str] = None,
    hal: int = Query(default=1, ge=1),
    auth=Depends(require_auth),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    if db_det is None:
        return {"ready": False, "rows": [], "total": 0, "hal": hal, "per": PER_HALAMAN}
    tz = org["tz"]
    if cari and cari.strip():
        ip_c = ip_valid(cari.strip())
        if ip_c is None:
            raise HTTPException(status_code=400, detail="“%s” is not a valid IP address." % cari.strip()[:64])
        if db_det.execute("SELECT 1 FROM aliran WHERE src_ip = ? LIMIT 1", (ip_c,)).fetchone() is None:
            raise HTTPException(
                status_code=404,
                detail="IP %s has not been recorded by the detection engine yet." % ip_c,
            )
        return {"redirect_ip": ip_c}

    syarat, nilai = [], []
    ip_norm = ip_valid(ip) if ip else None
    if ip_norm:
        syarat.append("src_ip = ?")
        nilai.append(ip_norm)
    if oleh in ("A", "C", "A+C"):
        syarat.append("oleh = ?")
        nilai.append(oleh)
    if tanggal:
        t = baca_lokal_us(tanggal + "T00:00", tz)
        if t:
            syarat.append("waktu_selesai_us >= ? AND waktu_selesai_us < ?")
            nilai += [t, t + HARI]
    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""
    total = db_det.execute("SELECT COUNT(*) FROM anomali" + where, nilai).fetchone()[0]
    rows = db_det.execute(
        "SELECT * FROM anomali" + where + " ORDER BY waktu_selesai_us DESC LIMIT ? OFFSET ?",
        nilai + [PER_HALAMAN, (hal - 1) * PER_HALAMAN],
    ).fetchall()
    items = [
        {
            "id": r["id"],
            "waktu_selesai_us": r["waktu_selesai_us"],
            "waktu_lokal": fmt_wita_us(r["waktu_selesai_us"], tz),
            "src_ip": r["src_ip"],
            "src_port": r["src_port"],
            "dst_ip": r["dst_ip"],
            "dst_port": r["dst_port"],
            "protokol": r["protokol"],
            "oleh": r["oleh"],
            "oleh_label": nama_model_str(r["oleh"]),
            "skor_a": r["skor_a"],
            "ambang_a": r["ambang_a"],
            "skor_c": r["skor_c"],
            "ambang_c": r["ambang_c"],
            "paket": r["paket"],
            "dugaan": dugaan_en({k: r[k] or 0 for k in ("agg_ip_aliran", "agg_ip_port_unik", "agg_ip_aliran_ssh")}),
            "diblokir": bool(blokir_ip(cfg, r["src_ip"])),
        }
        for r in rows
    ]
    return {"ready": True, "rows": items, "total": int(total), "hal": hal, "per": PER_HALAMAN}


@router.get("/near-threshold")
def near_threshold(
    rentang: str = Query(default="24j"),
    auth=Depends(require_perm("lapor", "Only administrators and analysts can access Near-Threshold triage.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    if db_det is None:
        return {"ready": False, "daftar": [], "total": 0}
    r_key = rentang if rentang in RENTANG else "24j"
    nama_rentang, hari = RENTANG[r_key]
    tz = org["tz"]
    akhir = akhir_data(db_det)
    aturan_aktif, _ = aturan_adaptasi_aktif(cfg, db_det)
    kasus_selesai = [
        dict(x)
        for x in db.execute("SELECT src_ip, mulai_us, akhir_us FROM umpan_balik WHERE status = 'selesai'").fetchall()
    ]
    daftar = hampir_anomali(db_det, akhir - hari * HARI, aturan_adaptasi=aturan_aktif, kasus_selesai=kasus_selesai)
    tampil = []
    for item in daftar[:30]:
        it = dict(item)
        ports = db_det.execute(
            "SELECT dst_port, COUNT(*) FROM aliran WHERE src_ip = ? AND waktu_selesai_us >= ? "
            "GROUP BY dst_port ORDER BY 2 DESC LIMIT 3",
            (it["src_ip"], it["awal"]),
        ).fetchall()
        it["port"] = [[int(x[0] or 0), int(x[1] or 0)] for x in ports]
        it["isi_mulai"] = isi_lokal(it["awal"] - 60_000_000, tz)
        it["isi_akhir"] = isi_lokal(it["akhir"] + 60_000_000, tz)
        it["awal_us"] = int(it["awal"] - 60_000_000)
        it["akhir_us"] = int(it["akhir"] + 60_000_000)
        it["awal_lokal"] = fmt_wita_us(it["awal"], tz)
        it["akhir_lokal"] = fmt_wita_us(it["akhir"], tz)
        it["diblokir"] = bool(blokir_ip(cfg, it["src_ip"]))
        tampil.append(it)
    return {
        "ready": True,
        "rentang": r_key,
        "nama_rentang": nama_rentang,
        "akhir_us": akhir,
        "akhir_lokal": fmt_wita_us(akhir, tz),
        "total": len(daftar),
        "daftar": tampil,
        "batas": BATAS_CONTAMINATION,
    }


@router.post("/near-threshold/decide")
def near_threshold_decide(
    body: NearThresholdDecideRequest,
    request: Request,
    auth=Depends(require_perm_csrf("kelola_model", "Only administrators can adapt the model directly from Near-Threshold.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    if not katalog_siap(cfg):
        raise HTTPException(status_code=503, detail="Model catalog directory is not available on this server.")
    if db_det is None:
        raise HTTPException(status_code=404, detail="Detection database is not available.")
    ip = ip_valid(body.ip)
    if ip is None or body.akhir_us <= body.mulai_us:
        raise HTTPException(status_code=400, detail="Invalid near-threshold decision parameters.")
    jenis_ub = "lolos" if body.keputusan == "anomali" else "palsu"
    catatan = body.catatan.strip()[:160] or (
        "near-threshold review: confirmed anomaly"
        if body.keputusan == "anomali"
        else "near-threshold review: not an anomaly (normal)"
    )
    cur = db.execute(
        "INSERT INTO umpan_balik (dibuat_utc, pelapor, jenis, src_ip, mulai_us, akhir_us, keterangan, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'baru')",
        (sekarang(), p["username"], jenis_ub, ip, body.mulai_us, body.akhir_us, catatan),
    )
    ub_id = cur.lastrowid
    aturan_aktif, info_aktif = aturan_adaptasi_aktif(cfg, db_det)
    hasil = periksa_ulang(db_det, jenis_ub, ip, body.mulai_us, body.akhir_us, aturan_adaptasi=aturan_aktif)
    import json
    db.execute(
        "UPDATE umpan_balik SET status = ?, hasil_json = ?, diperiksa_utc = ? WHERE id = ?",
        (hasil["status"], json.dumps(hasil), sekarang(), ub_id),
    )
    try:
        aturan = adaptasi.ekstrak_prototipe(
            db_det, ip, body.mulai_us, body.akhir_us, label=body.keputusan, model_info=info_aktif,
            oleh=p["username"], catatan=catatan, ub_id=ub_id,
        )
        kw_amb = {}
        if body.keputusan == "anomali" and hasil.get("status") == "terdeteksi_penyesuaian" and hasil.get("usulan"):
            u = hasil["usulan"]
            kw_amb = {"ambang_a": u["ambang_baru"]} if u["model"] == "A" else {"ambang_c": u["ambang_baru"]}
        baru = katalog_model.tambah_adaptasi(
            cfg["MODEL_DIR"], aturan, nama="",
            alasan="review #%d (%s · %s)" % (ub_id, body.keputusan, ip),
            oleh=p["username"], **kw_amb,
        )
    except ValueError as e:
        db.commit()
        catat_audit(db, "ADAPTASI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="#%d %s: %s" % (ub_id, ip, e))
        raise HTTPException(status_code=400, detail=str(e))

    v_tampil = baru.get("versi_label") or baru["versi"]
    db.execute(
        "UPDATE umpan_balik SET status = 'selesai', selesai_utc = ?, catatan_selesai = ? WHERE id = ?",
        (sekarang(), "adapted (%s) on model %s (%s)" % (body.keputusan, v_tampil, baru["versi"]), ub_id),
    )
    db.commit()
    catat_audit(
        db, "ADAPTASI_TAMBAH", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="#%d %s -> %s (%s / %s, mode=%s)" % (ub_id, ip, body.keputusan, v_tampil, baru["versi"], aturan["mode_cocok"]),
    )
    return {
        "ok": True,
        "message": "Pattern for %s classified as %s on model %s (%s)." % (
            ip, "ANOMALY" if body.keputusan == "anomali" else "NORMAL", baru.get("nama") or katalog_model.NAMA_MODEL_BAWAAN, v_tampil
        ),
        "model": baru,
    }


@router.get("/ip/{ip}")
def ip_detail(
    ip: str,
    auth=Depends(require_auth),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    ip_norm = ip_valid(ip)
    if db_det is None or ip_norm is None:
        raise HTTPException(status_code=404, detail="IP address not found")
    r = db_det.execute(
        "SELECT COUNT(*) AS total, SUM(oleh != '') AS anomali, MIN(waktu_selesai_us) AS awal, "
        "MAX(waktu_selesai_us) AS akhir, MAX(skor_a) AS maks_a, MAX(skor_c) AS maks_c "
        "FROM aliran WHERE src_ip = ?",
        (ip_norm,),
    ).fetchone()
    if not r["total"]:
        raise HTTPException(status_code=404, detail="No flows recorded for %s" % ip_norm)
    tz = org["tz"]
    port_rows = db_det.execute(
        "SELECT dst_port, COUNT(*) AS n, SUM(oleh != '') AS a FROM aliran WHERE src_ip = ? "
        "GROUP BY dst_port ORDER BY n DESC LIMIT 12",
        (ip_norm,),
    ).fetchall()
    anom_rows = db_det.execute(
        "SELECT * FROM anomali WHERE src_ip = ? ORDER BY waktu_selesai_us DESC LIMIT 50", (ip_norm,)
    ).fetchall()
    g_aliran, g_anomali = grafik_jam_ip(db_det, r["akhir"], ip_norm, org, jam=48)
    _, info = model_aktif(db_det)
    if katalog_siap(cfg):
        kat = baca_katalog(cfg)
        ak = katalog_model.cari(kat, kat.get("aktif")) if kat.get("model") else None
        if ak:
            info = dict(ak)
    skala = kalibrasi_skala_model(info)
    amb_a = skala["ambang_a"]
    amb_c = skala["ambang_c"]

    # Ambil 80 aliran terbaru milik IP ini (baik normal maupun anomali) untuk grafik koordinat 0-100
    flow_rows = db_det.execute(
        "SELECT id, waktu_selesai_us, dst_port, protokol, paket, skor_a, skor_c, oleh "
        "FROM aliran WHERE src_ip = ? ORDER BY waktu_selesai_us DESC LIMIT 80",
        (ip_norm,),
    ).fetchall()
    riwayat_skor = []
    for fr in reversed(flow_rows):
        sc = hitung_indeks_aliran(fr["skor_a"], fr["skor_c"], fr["oleh"], skala)
        w_dt = dt_us(int(fr["waktu_selesai_us"])).astimezone(tz)
        riwayat_skor.append({
            "id": int(fr["id"]),
            "waktu_us": int(fr["waktu_selesai_us"]),
            "waktu_lokal": fmt_wita_us(int(fr["waktu_selesai_us"]), tz),
            "waktu_pendek": "%02d:%02d" % (w_dt.hour, w_dt.minute),
            "dst_port": int(fr["dst_port"] or 0),
            "protokol": int(fr["protokol"] or 0),
            "paket": int(fr["paket"] or 0),
            "oleh": fr["oleh"] or "",
            "oleh_label": nama_model_str(fr["oleh"]) if fr["oleh"] else "Normal",
            "skor_a": round(float(fr["skor_a"] or 0.0), 4),
            "skor_c": round(float(fr["skor_c"] or 0.0), 4),
            "idx_a": sc["idx_a"],
            "idx_c": sc["idx_c"],
            "idx": sc["idx"],
            "tier": sc["tier"],
            "tier_label": sc["tier_label"],
        })

    # Tentukan kategori puncak & penjelasan klasifikasi IP secara objektif
    prio_row = db_det.execute(
        "SELECT MAX(CASE WHEN oleh = 'A+C' THEN 3 WHEN oleh = 'A' THEN 2 WHEN oleh = 'C' THEN 1 ELSE 0 END) "
        "FROM aliran WHERE src_ip = ?",
        (ip_norm,),
    ).fetchone()
    prio_map = {3: "A+C", 2: "A", 1: "C", 0: ""}
    oleh_puncak = prio_map.get(int(prio_row[0] or 0), "")
    puncak_sc = hitung_indeks_aliran(r["maks_a"], r["maks_c"], oleh_puncak, skala)
    indeks_puncak = max([x["idx"] for x in riwayat_skor] + [puncak_sc["idx"]])
    indeks_rata = round(sum(x["idx"] for x in riwayat_skor) / len(riwayat_skor), 1) if riwayat_skor else puncak_sc["idx"]
    if int(r["anomali"] or 0) == 0:
        tier_ip, tier_label_ip = "normal", "Normal Traffic"
        indeks_puncak = min(indeks_puncak, 59.5)
    elif indeks_puncak >= 80.0:
        tier_ip, tier_label_ip = "high", "High Anomaly"
    else:
        tier_ip, tier_label_ip = "medium", "Medium Anomaly"

    top_port_txt = ("port %d" % int(port_rows[0]["dst_port"])) if port_rows else "multiple ports"
    if tier_ip == "normal":
        alasan_ip = (
            "All %d recorded flows remained below the active Dual-IF decision thresholds "
            "(peak index %.1f/100; IF-Flow %.4f vs %.4f, IF-Agg %.4f vs %.4f; primary target %s)."
            % (int(r["total"]), indeks_puncak, float(r["maks_a"] or 0), amb_a, float(r["maks_c"] or 0), amb_c, top_port_txt)
        )
    elif tier_ip == "high":
        alasan_ip = (
            "Classified as High Anomaly (peak %.1f/100 >= 80): %d of %d flows exceeded the active thresholds "
            "via %s (peak IF-Flow %.4f vs %.4f; peak IF-Agg %.4f vs %.4f; primary target %s)."
            % (
                indeks_puncak, int(r["anomali"] or 0), int(r["total"]),
                nama_model_str(oleh_puncak), float(r["maks_a"] or 0), amb_a, float(r["maks_c"] or 0), amb_c, top_port_txt,
            )
        )
    else:
        alasan_ip = (
            "Classified as Medium Anomaly (peak %.1f/100 in 60–79.9): %d of %d flows crossed the decision threshold "
            "via %s (peak IF-Flow %.4f vs %.4f; peak IF-Agg %.4f vs %.4f; primary target %s)."
            % (
                indeks_puncak, int(r["anomali"] or 0), int(r["total"]),
                nama_model_str(oleh_puncak), float(r["maks_a"] or 0), amb_a, float(r["maks_c"] or 0), amb_c, top_port_txt,
            )
        )

    recent_flows = list(reversed(riwayat_skor))[:30]

    return {
        "ip": ip_norm,
        "summary": {
            "total": int(r["total"]),
            "anomali": int(r["anomali"] or 0),
            "awal_us": r["awal"],
            "akhir_us": r["akhir"],
            "awal_lokal": fmt_wita_us(r["awal"], tz),
            "akhir_lokal": fmt_wita_us(r["akhir"], tz),
            "maks_a": r["maks_a"],
            "maks_c": r["maks_c"],
            "ambang_a": amb_a,
            "ambang_c": amb_c,
        },
        "profil_skor": {
            "skala": skala,
            "tier": tier_ip,
            "tier_label": tier_label_ip,
            "indeks_puncak": round(indeks_puncak, 1),
            "indeks_rata": indeks_rata,
            "oleh_puncak": oleh_puncak,
            "oleh_label": nama_model_str(oleh_puncak) if oleh_puncak else "Normal",
            "alasan": alasan_ip,
            "riwayat_skor": riwayat_skor,
        },
        "diblokir": blokir_ip(cfg, ip_norm),
        "isi_mulai": isi_lokal(r["awal"], tz),
        "isi_akhir": isi_lokal(r["akhir"] + 60_000_000, tz),
        "ports": [{"dst_port": int(x["dst_port"] or 0), "n": int(x["n"]), "a": int(x["a"] or 0)} for x in port_rows],
        "recent_flows": recent_flows,
        "anomali": [
            {
                "id": a["id"],
                "waktu_selesai_us": a["waktu_selesai_us"],
                "waktu_lokal": fmt_wita_us(a["waktu_selesai_us"], tz),
                "dst_port": a["dst_port"],
                "protokol": a["protokol"],
                "oleh": a["oleh"],
                "oleh_label": nama_model_str(a["oleh"]),
                "skor_a": a["skor_a"],
                "skor_c": a["skor_c"],
                "paket": a["paket"],
                "dugaan": dugaan_en({k: a[k] or 0 for k in ("agg_ip_aliran", "agg_ip_port_unik", "agg_ip_aliran_ssh")}),
            }
            for a in anom_rows
        ],
        "g_aliran": g_aliran,
        "g_anomali": g_anomali,
        "ai_list": daftar_ai(cfg),
    }


@router.get("/observed-ips")
def observed_ips(
    tier: str = Query(default="all"),
    cari: Optional[str] = None,
    hal: int = Query(default=1, ge=1),
    auth=Depends(require_auth),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
    org=Depends(get_org_settings),
):
    """Daftar seluruh IP yang diamati mesin deteksi (termasuk trafik Normal, Medium, dan High Anomaly)."""
    if db_det is None:
        return {"ready": False, "rows": [], "counts": {"all": 0, "normal": 0, "medium": 0, "high": 0}, "total": 0, "hal": hal, "per": 40}
    tz = org["tz"]
    _, info = model_aktif(db_det)
    if katalog_siap(cfg):
        kat = baca_katalog(cfg)
        ak = katalog_model.cari(kat, kat.get("aktif")) if kat.get("model") else None
        if ak:
            info = dict(ak)
    skala = kalibrasi_skala_model(info)

    cari_q = (cari or "").strip()
    syarat, nilai = [], []
    if cari_q:
        syarat.append("src_ip LIKE ?")
        nilai.append("%" + cari_q[:64] + "%")
    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""
    raw_rows = db_det.execute(
        "SELECT src_ip, COUNT(*) AS flows, SUM(CASE WHEN oleh != '' THEN 1 ELSE 0 END) AS anomali, "
        "MAX(waktu_selesai_us) AS last_us, MAX(skor_a) AS maks_a, MAX(skor_c) AS maks_c, "
        "MAX(CASE WHEN oleh = 'A+C' THEN 3 WHEN oleh = 'A' THEN 2 WHEN oleh = 'C' THEN 1 ELSE 0 END) AS prio, "
        "MIN(dst_port) AS sample_port "
        "FROM aliran" + where + " GROUP BY src_ip ORDER BY last_us DESC LIMIT 1200",
        nilai,
    ).fetchall()

    prio_map = {3: "A+C", 2: "A", 1: "C", 0: ""}
    counts = {"all": 0, "normal": 0, "medium": 0, "high": 0}
    semua = []
    for r in raw_rows:
        oleh_s = prio_map.get(int(r["prio"] or 0), "")
        sc = hitung_indeks_aliran(r["maks_a"], r["maks_c"], oleh_s, skala)
        counts["all"] += 1
        counts[sc["tier"]] += 1
        if tier in ("normal", "medium", "high") and sc["tier"] != tier:
            continue
        semua.append({
            "ip": r["src_ip"],
            "last_seen_lokal": fmt_wita_us(int(r["last_us"]), tz),
            "flows": int(r["flows"] or 0),
            "anomali": int(r["anomali"] or 0),
            "maks_a": round(float(r["maks_a"] or 0.0), 4),
            "maks_c": round(float(r["maks_c"] or 0.0), 4),
            "idx": sc["idx"],
            "tier": sc["tier"],
            "tier_label": sc["tier_label"],
            "oleh_label": nama_model_str(oleh_s) if oleh_s else "Normal",
            "diblokir": bool(blokir_ip(cfg, r["src_ip"])),
        })

    per = 40
    total = len(semua)
    mulai_idx = (hal - 1) * per
    return {
        "ready": True,
        "skala": skala,
        "counts": counts,
        "total": total,
        "hal": hal,
        "per": per,
        "tier": tier if tier in ("all", "normal", "medium", "high") else "all",
        "rows": semua[mulai_idx : mulai_idx + per],
    }


@router.post("/ip/{ip}/ai-analyze")
def ip_ai_analyze(
    ip: str,
    body: AiIpAnalyzeRequest,
    request: Request,
    auth=Depends(require_perm_csrf("pakai_ai", "Only administrators and analysts can use the AI Assistant.")),
    db=Depends(get_db),
    db_det=Depends(get_deteksi_db),
    cfg=Depends(get_cfg),
):
    p, _ = auth
    ip_norm = ip_valid(ip)
    if db_det is None or ip_norm is None:
        raise HTTPException(status_code=404, detail="IP address not found")
    try:
        hasil = asisten_ai.analisis_ip(
            cfg["AI_CONFIG_PATH"], db_det, ip_norm,
            profil_id=(body.profil_id or None), model_override=(body.model or None),
            diblokir=bool(blokir_ip(cfg, ip_norm)), paksa_baru=bool(body.paksa), **ai_transport_kw(cfg),
        )
    except (ValueError, RuntimeError) as e:
        catat_audit(db, "AI_GAGAL", aktor=p["username"], ip=client_ip(request), kode=400, ket="ip %s: %s" % (ip_norm, e))
        raise HTTPException(status_code=400, detail=str(e))
    catat_penggunaan_ai(db, "analisis_ip", p["username"], hasil)
    u = hasil.get("usage") or {}
    tok_ket = " · cache" if hasil.get("dari_cache") else (" · %d tokens" % int(u.get("total") or 0))
    catat_audit(
        db, "AI_ANALISIS_IP", aktor=p["username"], ip=client_ip(request), kode=200,
        ket="%s · %s (%s)%s" % (ip_norm, hasil["profil_nama"], hasil["model"], tok_ket),
    )
    return {"hasil": hasil}
