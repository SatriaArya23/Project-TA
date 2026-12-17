# -*- coding: utf-8 -*-
"""Factory aplikasi FastAPI untuk Backend REST API ASUNA NIDS (+ Scalar API Docs terproteksi Admin)."""
import hmac

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from .config import muat_konfigurasi, pastikan_path_nids
from .db import buka, inisialisasi
from .security import BATAS_DIAM_DETIK, BATAS_SESI_DETIK, baca_cookie_sesi, kini_detik, sidik_sandi

_DOCS_PATHS = ("/docs", "/openapi.json")

_SCALAR_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>API Docs · ASUNA</title>
  <link rel="icon" type="image/png" href="/favicon.png?v=knight" />
  <style>
    :root { --asuna-bar-bg: #ffffff; --asuna-bar-bd: #d3dae6; --asuna-bar-fg: #1a1c21; --asuna-bar-muted: #5f6368; --asuna-btn-bg: #f1f3f4; --asuna-btn-bd: #dadce0; --asuna-accent: #006bb4; }
    html.dark-mode { --asuna-bar-bg: #28292c; --asuna-bar-bd: #3c4043; --asuna-bar-fg: #e8eaed; --asuna-bar-muted: #9aa0a6; --asuna-btn-bg: #303134; --asuna-btn-bd: #54585e; --asuna-accent: #8ab4f8; }
    body { margin: 0; font-family: "Plus Jakarta Sans", system-ui, -apple-system, sans-serif; }
    .asuna-docs-bar {
      position: sticky; top: 0; z-index: 1000; height: 48px; padding: 0 18px;
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      background: var(--asuna-bar-bg); border-bottom: 1px solid var(--asuna-bar-bd); color: var(--asuna-bar-fg);
    }
    .asuna-docs-brand { display: inline-flex; align-items: center; gap: 10px; font-weight: 700; font-size: 14px; letter-spacing: .04em; }
    .asuna-docs-brand img { width: 26px; height: 26px; image-rendering: pixelated; }
    .asuna-docs-badge { font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; background: rgba(0,107,180,.12); color: var(--asuna-accent); }
    .asuna-docs-actions { display: inline-flex; align-items: center; gap: 8px; }
    .asuna-docs-link {
      display: inline-flex; align-items: center; gap: 6px; padding: 5px 12px; border-radius: 5px;
      border: 1px solid var(--asuna-btn-bd); background: var(--asuna-btn-bg); color: var(--asuna-bar-fg);
      font-size: 12.5px; font-weight: 500; text-decoration: none;
    }
    .asuna-docs-link:hover { border-color: var(--asuna-accent); color: var(--asuna-accent); }
    .light-mode { --scalar-background-1: #ffffff; --scalar-background-2: #f5f7fa; --scalar-background-3: #eef1f6; --scalar-color-accent: #006bb4; }
    .dark-mode { --scalar-background-1: #202124; --scalar-background-2: #292a2d; --scalar-background-3: #303134; --scalar-border-color: #3c4043; --scalar-color-accent: #8ab4f8; }
  </style>
</head>
<body>
  <header class="asuna-docs-bar">
    <div class="asuna-docs-brand">
      <img src="/asuna-knight-logo.png" alt="ASUNA" />
      <span>ASUNA API Reference</span>
      <span class="asuna-docs-badge">OpenAPI 3.1</span>
    </div>
    <div class="asuna-docs-actions">
      <a class="asuna-docs-link" href="/openapi.json" target="_blank" rel="noopener noreferrer">OpenAPI JSON</a>
      <a class="asuna-docs-link" href="/">← Back to Dashboard</a>
    </div>
  </header>
  <script id="api-reference" data-url="/openapi.json"></script>
  <script>
    (function () {
      var saved = "";
      try { saved = localStorage.getItem("nids-tema") || ""; } catch (e) {}
      var isDark = saved === "dark" || (!saved && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
      if (isDark) document.documentElement.classList.add("dark-mode");
      var el = document.getElementById("api-reference");
      el.dataset.configuration = JSON.stringify({
        theme: "default",
        darkMode: isDark,
        forceDarkModeState: isDark ? "dark" : "light",
        layout: "modern",
        hideClientButton: true,
        showSidebar: true,
        showDeveloperTools: "never",
        agent: { disabled: true },
        defaultHttpClient: { targetKey: "shell", clientKey: "curl" }
      });
    })();
  </script>
  <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
</body>
</html>
"""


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
        docs_url=None,
        redoc_url=None,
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

    @app.get("/docs", include_in_schema=False)
    def scalar_docs():
        return HTMLResponse(_SCALAR_HTML)

    @app.middleware("http")
    async def security_and_docs_guard(request: Request, call_next):
        path = request.url.path
        is_docs = path in _DOCS_PATHS

        # Lindungi API Docs (/docs & /openapi.json) di server publik: hanya Admin yang sedang login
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
                "default-src 'self' https://cdn.jsdelivr.net https://fonts.scalar.com; "
                "img-src 'self' data: https:; "
                "font-src 'self' data: https://fonts.scalar.com https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.scalar.com; "
                "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net; "
                "connect-src 'self' https://cdn.jsdelivr.net; frame-ancestors 'none'",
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
