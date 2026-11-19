# Coverage scripts

Offline, informational tooling for SDK coverage denominators.

## Commander command coverage

```bash
python3 scripts/coverage/commander_coverage.py > docs/capabilities/COMMANDER_COVERAGE.md
```

The extractor reads `docs/capabilities/COMMANDER.md`, the maintainer
capability snapshot when present, and
`keeper_manifest/providers/commander_cli.py`. It does not import Keeper Commander,
open a Commander session, or call the network.

`docs/capabilities/COMMANDER_COVERAGE.md` is a manual-refresh artifact, not a CI drift gate.
Refresh it when `docs/capabilities/COMMANDER.md`, the maintainer capability snapshot, or
`CommanderCliProvider` command wiring changes.

## Capability audit

```bash
python3 scripts/coverage/capability_audit.py --fail-on-drift
```

The audit parses canonical schema registry paths, deprecated schema aliases, YAML
example `schema:` fields, capability docs summary counts, and dispatch coverage
for every registered family. It is the schema-aware replacement for
filename-only example checks.

To inspect only the dispatch matrix:

```bash
python3 scripts/coverage/capability_audit.py --dispatch-coverage
```

## Release artifact and bundle audit

```bash
uv run python -B scripts/coverage/release_artifact_audit.py \
  --verify-completeness \
  --expected-version keeper-manifest-v0.2.0 \
  dist/*.whl dist/*.tar.gz
```

`scripts/coverage/release_artifact_audit.py` enforces release hygiene offline across all three workspace distributions (`keeper-manifest`, `keeper-manifest-mcp-server`, and `keeper-manifest-drift-watch`):

- Rejects leaked author-only paths, `.agents/`, `.cursor/`, `tests/`, `__pycache__/`, and `*.pyc` members in wheels and sdists.
- With `--verify-completeness` and `--expected-version`, verifies all six archives (`3` wheels + `3` sdists) share the exact normalized version, validates wheel `RECORD` SHA-256 digests and sizes, checks all 58 canonical `SCHEMA_RESOURCE_BY_FAMILY` schemas plus `py.typed` and `sample.yaml`, and verifies bounded sibling `Requires-Dist` (`keeper-manifest>=0.2.0,<0.3.0`).
- With `--smoke-python <venv>/bin/python --venv-root <venv>`, verifies installed wheel `__file__` origins resolve strictly inside an isolated virtualenv outside the repository checkout and runs offline CLI (`plan` / `apply --dry-run`), MCP (`17` tools, `APPLY_BLOCKED`, no `keepercommander`), and `drift-watch` envelope/state health smoke checks.
