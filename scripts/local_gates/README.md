# Local merge gates

This folder ships the in-repo local merge gate. It is the single command that runs the same checks CI runs on every pull request.

| Artifact | Role |
|----------|------|
| [`run_local_gates.sh`](./run_local_gates.sh) | Single command: `ruff check` plus `ruff format --check` plus `mypy keeper_manifest` plus `pytest`. |
| [`bundle_unpushed_commits.sh`](./bundle_unpushed_commits.sh) | `git bundle` of `origin/main..main` for handoff when `git push` is not possible on the current host. See the script header. |

## Local merge stack

```bash
cd /path/to/keeper-manifest
bash scripts/local_gates/run_local_gates.sh
```

Activate `.venv` first if you use one. The script sources `.venv/bin/activate` when present.
