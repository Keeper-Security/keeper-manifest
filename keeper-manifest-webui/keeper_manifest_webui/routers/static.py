"""Static UI routes for the WebUI app."""

from __future__ import annotations

import json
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

        @app.get("/")
        def index() -> Any:
            html = (srv._STATIC_DIR / "index.html").read_text(encoding="utf-8")
            demo_mode = os.environ.get("KEEPER_MANIFEST_WEBUI_DEMO") == "1"
            demo_snippet = f"<script>window.__KEEPER_MANIFEST_WEBUI_DEMO={'true' if demo_mode else 'false'};</script>"
            html = html.replace("</head>", demo_snippet + "\n</head>", 1)

            token_val = os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN", "")
            if token_val:
                safe_val = json.dumps(token_val).replace("</script>", "<\\/script>")
                snippet = f"<script>window.__WEBUI_PRESEEDED_TOKEN={safe_val};</script>"
                html = html.replace("</head>", snippet + "\n</head>", 1)
            return HTMLResponse(html)

        @app.get("/demo")
        def demo() -> Any:
            html = (srv._STATIC_DIR / "index.html").read_text(encoding="utf-8")
            demo_snippet = "<script>window.__KEEPER_MANIFEST_WEBUI_DEMO=true;</script>"
            html = html.replace("</head>", demo_snippet + "\n</head>", 1)

            token_val = os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN", "")
            if token_val:
                safe_val = json.dumps(token_val).replace("</script>", "<\\/script>")
                snippet = f"<script>window.__WEBUI_PRESEEDED_TOKEN={safe_val};</script>"
                html = html.replace("</head>", snippet + "\n</head>", 1)
            return HTMLResponse(html)
    else:  # pragma: no cover

        @app.get("/")
        def index_missing() -> JSONResponse:
            return JSONResponse(
                {"error": "static UI not bundled", "static_dir": str(srv._STATIC_DIR)},
                status_code=500,
            )
