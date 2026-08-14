
# Run Locally

## Install
From repo root:

```bash
pip install -e ".[dev]"
```

Minimal backend-only fallback:

```bash
pip install fastapi uvicorn
```

## Launch on a safe designer port
Use a non-default port so you do not collide with the lab dashboard on `8765`.

```bash
KEEPER_MANIFEST_WORKSPACE="$PWD" python3 -c "from keeper_manifest_webui.server import run; run(host='127.0.0.1', port=8799)"
```

Then open [http://127.0.0.1:8799](http://127.0.0.1:8799).

## Provider + creds note
- Default provider is `mock`.
- `mock` is offline and safe.
- A designer never needs Keeper creds for layout, theme, or copy work.

## Theme toggle
- Theme toggle lives in the topbar as `#themeToggle`.
- JS writes the choice to localStorage key `keeper-manifest.webui.theme`.
- CSS tokens switch under `[data-theme="dark"]`.

## Files you edit
Frontend assets live here:
- `keeper-manifest-webui/keeper_manifest_webui/static/index.html`
- `keeper-manifest-webui/keeper_manifest_webui/static/app.js`
- `keeper-manifest-webui/keeper_manifest_webui/static/styles.css`
- `keeper-manifest-webui/keeper_manifest_webui/static/demo-guide.html`

## Live-edit loop
1. Start the mock server on `127.0.0.1:8799`.
2. Edit `static/*.html`, `static/*.js`, or `static/*.css`.
3. Hard-refresh the browser.
4. Re-run `node --check .../app.js` if you touched JS.
