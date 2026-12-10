# -*- coding: utf-8 -*-
"""ASGI entrypoint untuk Uvicorn (produksi VPS Uji & pengembangan lokal)."""
from app import create_app

app = create_app()
