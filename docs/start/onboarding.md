# Onboarding for contributors

This page is for engineers who want to work on Keeper Manifest. If you want to use it, start with the [Quick Start](QUICK_START.md).

## Set up

```bash
git clone https://github.com/Keeper-Security/keeper-manifest
cd keeper-manifest
task install
source .venv/bin/activate
keeper-manifest doctor
keeper-manifest validate examples/pamMachine.yaml
```

`task install` syncs every package and installs the Git hooks. Read [CONTRIBUTING.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/CONTRIBUTING.md) for commit rules and the checks that must pass.

## Find your way around

| Path | What is there |
|---|---|
| `src/keeper_manifest/cli/` | Commands |
| `src/keeper_manifest/core/` | Models, schemas, dependency graph, diff, and planner |
| `src/keeper_manifest/providers/` | Mock, Commander, and Service Mode providers |
| `src/keeper_manifest/auth/` | Login helpers |
| `src/keeper-manifest-mcp-server/` | The MCP server package |
| `src/keeper-manifest-drift-watch/` | The drift-watch package |
| `src/tests/` | Tests and fixtures |
| `examples/` | Manifests, all validated in CI |
| `integrations/` | Terraform, Kubernetes, Pulumi, and Crossplane reference code |
| `docs/` | This site |

## How a change flows through the code

```text
manifest -> load -> validate -> graph -> diff -> plan -> apply
```

1. `core.manifest` reads the YAML and picks a typed model.
2. `core.schema` checks it against the packaged JSON Schema.
3. `core.graph` works out the dependency order.
4. `core.diff` and the family diff modules compare it with live state.
5. `core.planner` orders the changes.
6. A provider applies the plan or simulates it.

The plan is the contract between the core and the providers. Providers never read manifests directly.

## Rules that must not break

- **No marker, no edit.** Keeper Manifest changes only records it created or adopted. Anything ambiguous is a conflict.
- **Deletes are opt-in.** They need `--allow-delete`.
- **Secrets never reach output.** Every new output path needs a redaction test.
- **The MCP server never applies.** Do not weaken `assert_no_apply()`.
- **Exit codes are a public contract.** See [Validation stages](../reference/VALIDATION_STAGES.md).

## Test your change

```bash
uv run pytest -q src/tests/test_diff.py   # one file while you work
task gates                                # everything, before you open a pull request
```

- Use the mock provider unless you are testing Commander behavior.
- Live tests are opt-in and need a tenant you can safely change. See [Testing notes](../operations/testing.md).
- For a security fix, test both the exit code and the message.

## Releases

Packages are published to PyPI from GitHub releases that release-please prepares. Do not bump versions by hand. See [Releasing](../operations/RELEASING.md).

## Next

- [Architecture overview](../architecture/overview.md)
- [Agent runbook](AGENT_RUNBOOK.md)
- [Capability status](../capabilities/CAPABILITY_STATUS.md)
- [Threat model](../security/threat-model.md)
