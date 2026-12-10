# -*- coding: utf-8 -*-
"""Factory aplikasi FastAPI untuk Backend REST API ASUNA NIDS (+ Swagger /docs terproteksi Admin)."""
import hmac

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import muat_konfigurasi, pastikan_path_nids
from .db import buka, inisialisasi
from .security import BATAS_DIAM_DETIK, BATAS_SESI_DETIK, baca_cookie_sesi, kini_detik, sidik_sandi

_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect")


def create_app(uji=None) -> FastAPI:
    pastikan_path_nids()
    cfg = muat_konfigurasi(uji)
    inisialisasi(cfg["DB_PATH"])

    app = FastAPI(
        title="ASUNA NIDS REST API",
        description=(
            "Backend REST API (Python FastAPI) untuk sistem deteksi anomali jaringan ASUNA "
            "(Dual-Isolation Forest, adaptasi online, pemblokiran IP nftables, Multi-AI Assistant, "
            "dan notifikasi Telegram). Terpisah sepenuhnya dari Frontend SPA (React + TypeScript)."
        ),
        version="2.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    app.state.cfg = cfg

    if cfg.get("CORS_ORIGINS"):
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg["CORS_ORIGINS"],
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "X-CSRF-Token", "Authorization"],
        )

    @app.middleware("http")
    async def security_and_docs_guard(request: Request, call_next):
        path = request.url.path
        is_docs = path in _DOCS_PATHS

        # Lindungi Swagger /docs & /openapi.json di server publik: hanya Admin yang sedang login (kecuali DOCS_PUBLIC=1)
        if is_docs and not cfg.get("DOCS_PUBLIC"):
            raw = request.cookies.get(cfg["SESSION_COOKIE_NAME"])
            sesi = baca_cookie_sesi(cfg["SECRET_KEY"], raw)
            t = kini_detik()
            admin_ok = False
            if (
                sesi
                and "uid" in sesi
                and (t - int(sesi.get("aktif") or 0)) <= BATAS_DIAM_DETIK
                and (t - int(sesi.get("masuk") or 0)) <= BATAS_SESI_DETIK
            ):
                con = buka(cfg["DB_PATH"])
                try:
                    p = con.execute("SELECT peran, hash_sandi FROM pengguna WHERE id = ? AND aktif = 1", (sesi["uid"],)).fetchone()
                    if p and p["peran"] == "admin" and hmac.compare_digest(sesi.get("sv", ""), sidik_sandi(p["hash_sandi"])):
                        admin_ok = True
                finally:
                    con.close()
            if not admin_ok:
                code = 403 if sesi else 401
                return JSONResponse(
                    {"detail": "Administrator sign-in required to access API documentation (/docs)."},
                    status_code=code,
                )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if is_docs:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; frame-ancestors 'none'",
            )
        else:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
            )
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    from .routers import ai, audit, auth, blocks, detection, models, reviews, settings, traffic, uploader

    app.include_router(uploader.router)
    app.include_router(auth.router)
    app.include_router(detection.router)
    app.include_router(models.router)
    app.include_router(reviews.router)
    app.include_router(ai.router)
    app.include_router(blocks.router)
    app.include_router(traffic.router)
    app.include_router(audit.router)
    app.include_router(settings.router)

    return app
