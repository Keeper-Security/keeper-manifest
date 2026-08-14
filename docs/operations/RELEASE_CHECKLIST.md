# Release Checklist

> Version sync across the four distributions is now handled automatically by
> release-please (see [`RELEASING.md`](./RELEASING.md)) - the manual
> `for d in . src/keeper-manifest-mcp-server ...` build/version loop below is
> kept as a fallback verification list, not the primary release mechanism.

Verified on 2026-06-03 for the v0.1.0 handoff.

Commands used:

```bash
python3 -m pytest -q --cov=keeper_manifest --cov-report=term -k 'not live'
python3 scripts/coverage/capability_audit.py --fail-on-drift
python3 -m mkdocs build --strict
python3 -m ruff check .
python3 -m ruff format --check .
for d in . src/keeper-manifest-mcp-server src/keeper-manifest-webui src/keeper-manifest-drift-watch; do (cd "$d" && python3 -m build >/dev/null && python3 -m twine check dist/*); done
```

| Distribution | Build | Twine check | py.typed | License | Version | README |
|---|---|---|---|---|---|---|
| `keeper-manifest` (`.`) | PASS | PASS | PASS (`keeper_manifest/py.typed`) | PASS (`license = "MIT"`; root sdist includes `LICENSE`; project URL points to `LICENSE`) | PASS (`0.1.0`) | PASS (`README.md`) |
| `keeper-manifest-mcp-server` | PASS | PASS | PASS (`keeper_manifest_mcp_server/py.typed`) | PASS (`license = "MIT"`; project URL points to root `LICENSE`) | PASS (`0.1.0`) | PASS (`README.md`) |
| `keeper-manifest-webui` | PASS | PASS | PASS (`keeper_manifest_webui/py.typed`) | PASS (`license = "MIT"`; project URL points to root `LICENSE`) | PASS (`0.1.0`) | PASS (`README.md`) |
| `keeper-manifest-drift-watch` | PASS | PASS | PASS (`keeper_manifest_drift_watch/py.typed`) | PASS (`license = "MIT"`; project URL points to root `LICENSE`) | PASS (`0.1.0`) | PASS (`README.md`) |

Additional checks:

- `SECURITY.md` and `CHANGELOG.md` exist at the repository root.
- All four distributions expose `Security`, `Changelog`, and `License` project URLs.
- All four distributions declare version `0.1.0`; no version mismatch found.
- Capability audit, strict docs build, Ruff lint, and Ruff format check are part of the v0.1.0 release gate set.
