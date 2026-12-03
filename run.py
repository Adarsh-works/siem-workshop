"""Application entry point for local development (Uvicorn) and ASGI servers."""

from __future__ import annotations

import os

import uvicorn

from app import create_app

app = create_app()
application = app

if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    env_mode = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "development")).lower()
    debug = env_mode == "development"
    proxy_headers = os.getenv("PROXY_FIX_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
    uvicorn.run(
        "run:app",
        host=host,
        port=port,
        reload=debug,
        proxy_headers=proxy_headers,
        forwarded_allow_ips="*" if proxy_headers else "127.0.0.1",
    )
