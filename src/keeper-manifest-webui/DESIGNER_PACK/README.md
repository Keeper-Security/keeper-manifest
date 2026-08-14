
# Designer Pack

Self-contained UI handoff for `keeper-manifest-webui` plus repo-level architecture context.
Built for a designer who needs safe visual freedom without touching Keeper credentials or live tenant state.
Everything here is source-derived from the current checkout; treat ids, view names, and endpoints as contracts.

## Safe loop
Run the WebUI in default `mock` provider -> edit HTML/CSS/copy -> hard-refresh browser -> repeat.
No Keeper backend, no tenant, no secrets required.

## Table of Contents
- [01_RUN_LOCALLY.md](01_RUN_LOCALLY.md)
- [02_UI_SURFACE_MAP.md](02_UI_SURFACE_MAP.md)
- [03_DESIGN_TOKENS.md](03_DESIGN_TOKENS.md)
- [04_COMPONENT_INVENTORY.md](04_COMPONENT_INVENTORY.md)
- [05_AI_ASSISTANT_SPEC.md](05_AI_ASSISTANT_SPEC.md)
- [06_EDIT_GUARDRAILS.md](06_EDIT_GUARDRAILS.md)
- [07_ARCHITECTURE.md](07_ARCHITECTURE.md)
- [assets/design-tokens.json](assets/design-tokens.json)
- [assets/architecture.svg](assets/architecture.svg)
- [assets/webui-view-map.svg](assets/webui-view-map.svg)

## Handoff-back checklist
- Return changed files plus 2-3 screenshots of the touched views.
- Keep the id/class contract intact; if a rename is unavoidable, update every sync point in `06_EDIT_GUARDRAILS.md`.
- Run these 2 sanity commands before handing back:
  - `node --check keeper-manifest-webui/keeper_manifest_webui/static/app.js`
  - `KEEPER_MANIFEST_WORKSPACE="$PWD" python3 -c "from keeper_manifest_webui.server import run; run(host='127.0.0.1', port=8799)"`
