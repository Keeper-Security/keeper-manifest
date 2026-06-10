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
