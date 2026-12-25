# Local merge gates

This folder ships the in-repo local merge gate. It is the single command that runs the same checks CI runs on every pull request.

| Artifact | Role |
|----------|------|
| [`run_local_gates.sh`](./run_local_gates.sh) | Canonical single-command gate: `ruff check .`, `ruff format --check .`, `mypy` across `keeper_manifest`, `keeper_manifest_mcp_server`, and `keeper_manifest_drift_watch`, isolated 3-process `pytest` suites (`81%` coverage floor via `--cov-fail-under=81` when `KEEPER_MANIFEST_COVERAGE=1`), `capability_audit.py --fail-on-drift`, and `mkdocs build --strict`. |
| [`bundle_unpushed_commits.sh`](./bundle_unpushed_commits.sh) | `git bundle` of `origin/main..main` for handoff when `git push` is not possible on the current host. See the script header. |

## Local merge stack

```bash
cd /path/to/keeper-manifest
KEEPER_MANIFEST_COVERAGE=1 bash scripts/local_gates/run_local_gates.sh
```

`run_local_gates.sh` executes every check through `uv run --all-packages` and runs `src/tests`, `src/keeper-manifest-mcp-server/tests`, and `src/keeper-manifest-drift-watch/tests` in separate Python processes so root Commander tests never contaminate the MCP process. Both `.github/workflows/ci.yml` and `.github/workflows/publish.yml` invoke this exact gate against the pinned `.commander-pin` SDK checkout, enforcing the unified `81%` coverage floor (`pyproject.toml`, `run_local_gates.sh`, and CI).
