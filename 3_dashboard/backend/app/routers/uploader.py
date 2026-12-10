# -*- coding: utf-8 -*-
"""Router /api/v1/* — 100% wire-compatible dengan traffic-recorder (PUT upload) & Bearer token API."""
import hashlib
import os
import re
import shutil
import sqlite3
import tempfile
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse

from ..db import catat_audit, sekarang, tarik_audit_eksternal
from ..deps import client_ip, get_cfg, get_db
from ..lib import statistik
from ..lib.waktu import mulai_rekam
from ..security import token_bearer

router = APIRouter(prefix="/api/v1", tags=["Recorder & Data API (v1)"])

POLA_NAMA = re.compile(r"^cap_\d{8}_\d{6}\.hdr\.pcap\.gz$")
POLA_SHA = re.compile(r"^[0-9a-f]{64}$")
POLA_TANGGAL = re.compile(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?Z?)?$")
MiB = 1024 * 1024


def _info_berkas(b):
    return {"file": b["nama"], "size": b["ukuran"], "sha256": b["sha256"], "received_at": b["diterima_utc"]}


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def _baris_berkas(r):
    return {
        "id": r["id"],
        "installation": r["instalasi"],
        "file": r["nama"],
        "size": r["ukuran"],
        "sha256": r["sha256"],
        "recording_start": _iso(mulai_rekam(r["nama"])),
        "received_at": r["diterima_utc"],
        "sender_ip": r["ip_pengirim"],
    }


def _token_baca(request: Request, db):
    tok = token_bearer(db, request.headers.get("authorization", ""), "read")
    if tok is None:
        raise HTTPException(status_code=401, detail="token tidak valid")
    return tok


def _cek_tanggal(val: Optional[str], nama: str):
    if val is not None and not POLA_TANGGAL.match(val):
        raise HTTPException(status_code=400, detail="parameter %s harus berformat YYYY-MM-DD atau YYYY-MM-DDTHH:MM:SSZ" % nama)
    return val


@router.get("/health")
def health():
    return {"status": "ok", "time": sekarang()}


@router.put("/upload/{nama}")
async def upload(nama: str, request: Request, db=Depends(get_db), cfg=Depends(get_cfg)):
    ip = client_ip(request)
    nama_log = nama[:80]
    tok = token_bearer(db, request.headers.get("authorization", ""), "upload")
    if tok is None:
        catat_audit(db, "UPLOAD_DITOLAK", ip=ip, nama=nama_log, kode=401, ket="token tidak valid")
        return JSONResponse({"error": "token tidak valid"}, status_code=401)

    inst, inst_id = tok["instalasi_nama"], tok["instalasi_id"]

    def tolak(kode, pesan, **lain):
        catat_audit(db, "UPLOAD_DITOLAK", instalasi=inst, aktor=inst, ip=ip, nama=nama_log, kode=kode, ket=pesan, **lain)
        return JSONResponse({"error": pesan}, status_code=kode)

    if not POLA_NAMA.match(nama):
        return tolak(400, "nama berkas tidak valid")
    sha_klaim = (request.headers.get("x-content-sha256") or "").strip().lower()
    if not POLA_SHA.match(sha_klaim):
        return tolak(400, "header X-Content-SHA256 wajib berisi sha256 heksadesimal")
    cl_raw = request.headers.get("content-length")
    if cl_raw is None:
        return tolak(411, "header Content-Length wajib")
    try:
        panjang = int(cl_raw)
    except ValueError:
        return tolak(400, "header Content-Length tidak valid")
    if panjang == 0:
        return tolak(400, "berkas kosong")
    if panjang > cfg["MAX_UPLOAD_MB"] * MiB:
        return tolak(413, "berkas melebihi %d MB" % cfg["MAX_UPLOAD_MB"], ukuran=panjang)

    lama = db.execute("SELECT * FROM berkas WHERE instalasi_id = ? AND nama = ?", (inst_id, nama)).fetchone()
    if lama is not None:
        catat_audit(
            db, "UPLOAD_DUPLIKAT", instalasi=inst, aktor=inst, ip=ip, nama=nama,
            ukuran=lama["ukuran"], sha=lama["sha256"], kode=409,
            ket="sha sama" if lama["sha256"] == sha_klaim else "sha BERBEDA dari klaim " + sha_klaim[:16],
        )
        return JSONResponse({"keterangan": "sudah ada", **_info_berkas(lama)}, status_code=409)

    folder = os.path.join(cfg["BERKAS_DIR"], inst)
    os.makedirs(folder, mode=0o750, exist_ok=True)
    if shutil.disk_usage(folder).free - panjang < cfg["MIN_FREE_MB"] * MiB:
        return tolak(507, "ruang disk server penerima hampir penuh", ukuran=panjang)

    fd, tmp = tempfile.mkstemp(prefix=".unggah-", dir=folder)
    try:
        h, diterima, awal = hashlib.sha256(), 0, b""
        with os.fdopen(fd, "wb") as f:
            async for blok in request.stream():
                if not blok:
                    continue
                diterima += len(blok)
                if diterima > panjang:
                    break
                if len(awal) < 2:
                    awal += blok[: 2 - len(awal)]
                h.update(blok)
                f.write(blok)
            f.flush()
            os.fsync(f.fileno())
        if diterima != panjang:
            return tolak(400, "data tidak lengkap (%d dari %d byte)" % (diterima, panjang), ukuran=diterima)
        if awal != b"\x1f\x8b":
            return tolak(415, "isi bukan berkas gzip", ukuran=diterima)
        sha = h.hexdigest()
        if sha != sha_klaim:
            return tolak(422, "checksum tidak cocok", ukuran=diterima, sha=sha)

        waktu_now = sekarang()
        try:
            db.execute(
                "INSERT INTO berkas (instalasi_id, nama, ukuran, sha256, diterima_utc, ip_pengirim) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (inst_id, nama, diterima, sha, waktu_now, ip),
            )
        except sqlite3.IntegrityError:
            db.rollback()
            lama = db.execute("SELECT * FROM berkas WHERE instalasi_id = ? AND nama = ?", (inst_id, nama)).fetchone()
            return JSONResponse({"keterangan": "sudah ada", **_info_berkas(lama)}, status_code=409)
        os.chmod(tmp, 0o640)
        os.replace(tmp, os.path.join(folder, nama))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

    catat_audit(db, "UPLOAD_DITERIMA", instalasi=inst, aktor=inst, ip=ip, nama=nama, ukuran=diterima, sha=sha, kode=201)
    berkas_id = db.execute("SELECT id FROM berkas WHERE instalasi_id = ? AND nama = ?", (inst_id, nama)).fetchone()[0]
    statistik.simpan(db, berkas_id, os.path.join(folder, nama))
    return JSONResponse({"file": nama, "size": diterima, "sha256": sha, "received_at": waktu_now}, status_code=201)


@router.get("/files")
def daftar_berkas(
    request: Request,
    installation: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    limit: int = Query(default=100, ge=0, le=1000),
    offset: int = Query(default=0, ge=0),
    db=Depends(get_db),
):
    tok = _token_baca(request, db)
    _cek_tanggal(since, "since")
    _cek_tanggal(until, "until")
    syarat, nilai = [], []
    if tok["instalasi_id"] is not None:
        syarat.append("b.instalasi_id = ?")
        nilai.append(tok["instalasi_id"])
    elif installation:
        syarat.append("i.nama = ?")
        nilai.append(installation)
    if since:
        syarat.append("b.diterima_utc >= ?")
        nilai.append(since)
    if until:
        syarat.append("b.diterima_utc < ?")
        nilai.append(until)
    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""
    total = db.execute("SELECT COUNT(*) FROM berkas b JOIN instalasi i ON i.id = b.instalasi_id" + where, nilai).fetchone()[0]
    rows = db.execute(
        "SELECT b.*, i.nama AS instalasi FROM berkas b JOIN instalasi i ON i.id = b.instalasi_id"
        + where
        + " ORDER BY b.nama DESC, b.id DESC LIMIT ? OFFSET ?",
        nilai + [limit, offset],
    ).fetchall()
    return {"total": total, "limit": limit, "offset": offset, "items": [_baris_berkas(r) for r in rows]}


@router.get("/files/{berkas_id}/download")
def unduh_berkas(berkas_id: int, request: Request, db=Depends(get_db), cfg=Depends(get_cfg)):
    tok = _token_baca(request, db)
    r = db.execute(
        "SELECT b.*, i.nama AS instalasi FROM berkas b JOIN instalasi i ON i.id = b.instalasi_id WHERE b.id = ?",
        (berkas_id,),
    ).fetchone()
    if r is None or (tok["instalasi_id"] is not None and r["instalasi_id"] != tok["instalasi_id"]):
        raise HTTPException(status_code=404, detail="berkas tidak ditemukan")
    catat_audit(
        db, "UNDUH", instalasi=r["instalasi"], aktor="token:" + tok["label"], ip=client_ip(request),
        nama=r["nama"], ukuran=r["ukuran"], sha=r["sha256"], kode=200, ket="lewat API",
    )
    return FileResponse(
        os.path.join(cfg["BERKAS_DIR"], r["instalasi"], r["nama"]),
        media_type="application/gzip",
        filename=r["nama"],
    )


@router.get("/audit")
def daftar_audit_api(
    request: Request,
    installation: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    limit: int = Query(default=100, ge=0, le=1000),
    offset: int = Query(default=0, ge=0),
    db=Depends(get_db),
    cfg=Depends(get_cfg),
):
    tok = _token_baca(request, db)
    tarik_audit_eksternal(db, cfg.get("AUDIT_EKSTERNAL_PATH"))
    _cek_tanggal(since, "since")
    _cek_tanggal(until, "until")
    syarat, nilai = [], []
    if tok["instalasi_id"] is not None:
        syarat.append("instalasi = ?")
        nilai.append(tok["instalasi_nama"])
    elif installation:
        syarat.append("instalasi = ?")
        nilai.append(installation)
    if since:
        syarat.append("waktu_utc >= ?")
        nilai.append(since)
    if until:
        syarat.append("waktu_utc < ?")
        nilai.append(until)
    where = (" WHERE " + " AND ".join(syarat)) if syarat else ""
    rows = db.execute(
        "SELECT * FROM audit" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        nilai + [limit, offset],
    ).fetchall()
    return {
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "time": r["waktu_utc"], "event": r["jenis"], "installation": r["instalasi"], "actor": r["aktor"],
                "ip": r["ip"], "file": r["nama_berkas"], "size": r["ukuran"], "sha256": r["sha256"],
                "http_status": r["kode_http"], "note": r["keterangan"],
            }
            for r in rows
        ],
    }


@router.get("/summary")
def api_ringkasan(request: Request, db=Depends(get_db)):
    tok = _token_baca(request, db)
    where, nilai = ("WHERE i.id = ?", [tok["instalasi_id"]]) if tok["instalasi_id"] is not None else ("", [])
    rows = db.execute(
        "SELECT i.nama, i.keterangan, i.aktif, COUNT(b.id) AS jumlah, COALESCE(SUM(b.ukuran), 0) AS total, "
        "MIN(b.diterima_utc) AS pertama, MAX(b.diterima_utc) AS terakhir, MAX(b.nama) AS nama_terbaru, "
        "SUM(CASE WHEN b.diterima_utc >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 day') THEN 1 ELSE 0 END) AS sehari "
        "FROM instalasi i LEFT JOIN berkas b ON b.instalasi_id = i.id " + where + " GROUP BY i.id ORDER BY i.nama",
        nilai,
    ).fetchall()
    return {
        "generated_at": sekarang(),
        "installations": [
            {
                "installation": r["nama"], "active": bool(r["aktif"]), "files": r["jumlah"], "total_bytes": r["total"],
                "first_received": r["pertama"], "last_received": r["terakhir"], "files_last_24h": r["sehari"] or 0,
                "latest_recording_start": _iso(mulai_rekam(r["nama_terbaru"])),
            }
            for r in rows
        ],
    }
