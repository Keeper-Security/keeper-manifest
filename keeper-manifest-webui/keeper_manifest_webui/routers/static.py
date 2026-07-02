"""Static UI routes for the WebUI app."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from keeper_manifest_webui import server as srv


def register_static_routes(app: FastAPI) -> None:
    # ----- Static UI ----------------------------------------------------------
    if srv._STATIC_DIR.exists():
        app.mount(
            "/static",
            StaticFiles(directory=str(srv._STATIC_DIR)),
            name="static",
        )

        def _render_index(demo_mode: bool) -> HTMLResponse:
            html = (srv._STATIC_DIR / "index.html").read_text(encoding="utf-8")
            demo_snippet = (
                f"<script>window.__KEEPER_MANIFEST_WEBUI_DEMO={'true' if demo_mode else 'false'};</script>"
            )
            html = html.replace("</head>", demo_snippet + "\n</head>", 1)
            return HTMLResponse(html)

        @app.get("/")
        def index() -> Any:
            demo_mode = os.environ.get("KEEPER_MANIFEST_WEBUI_DEMO") == "1"
            return _render_index(demo_mode)

        @app.get("/demo")
        def demo() -> Any:
            return _render_index(True)
    else:  # pragma: no cover

        @app.get("/")
        def index_missing() -> JSONResponse:
            return JSONResponse(
                {"error": "static UI not bundled", "static_dir": str(srv._STATIC_DIR)},
                status_code=500,
            )
