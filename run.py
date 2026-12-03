"""Application entry point for local development and WSGI servers (Gunicorn)."""

from __future__ import annotations

import os

from app import create_app

application = create_app()
app = application

if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_ENV", "development").lower() == "development"
    app.run(host=host, port=port, debug=debug)
