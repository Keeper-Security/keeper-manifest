# Keeper Manifest Reviewer Guide

A short, offline review for anyone evaluating Keeper Manifest. You need Python, a clone of the repository, and about fifteen minutes. You do not need a Keeper account.

If you are still deciding whether it fits, read [Which Tool When](integrations/WHICH_TOOL_WHEN.md) first.

## Set up

```bash
git clone https://github.com/Keeper-Security/keeper-manifest
cd keeper-manifest
uv sync --all-packages --extra dev
source .venv/bin/activate
keeper-manifest doctor
```

Everything below uses the mock provider, which keeps a pretend tenant in memory.

## 1. The core loop

```bash
MANIFEST=examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest validate "$MANIFEST"
keeper-manifest plan "$MANIFEST" --provider mock --explain
keeper-manifest apply "$MANIFEST" --provider mock --dry-run
```

`plan` and `apply --dry-run` exit with code `2`, which means "there are changes to make". The mock tenant starts empty, so everything shows as new.

**Look for:** a readable list of changes, and no secret values.

## 2. CI and hygiene

```bash
keeper-manifest ci-check "$MANIFEST" --provider mock --message
keeper-manifest generate-workflow --platform github \
  --manifest "$MANIFEST" --output /tmp/keeper-manifest-ci.yml
keeper-manifest refusal "$MANIFEST"
keeper-manifest migrate scan examples/use-cases/pam-administrator/
```

**Look for:** exit codes that a pipeline can act on, and a workflow that keeps live credentials away from pull requests.

## 3. The MCP server

```bash
keeper-manifest-mcp-server --test-list-tools
```

**Look for:** no apply tool. The server refuses to load Keeper Commander in its own process, so it cannot change a tenant. See [`safety.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/safety.py).

## 4. MSP example

```bash
keeper-manifest validate examples/msp-demo/00-msp-universe.yaml
keeper-manifest plan examples/msp-demo/00-msp-universe.yaml --provider mock
```

## What to know before you go live

- Support varies by family. [Capability status](capabilities/CAPABILITY_STATUS.md) lists what is supported and what has been tested against a live tenant.
- You can export and adopt an existing tenant. Secret values are never exported, and `export-index.yaml` lists what was left out. See [Adopt an existing tenant](operations/adopt-existing-tenant.md).
- The apply lock works on one machine. If several hosts apply to the same tenant, coordinate them. See [File locking](operations/file-locking.md).
- Community support is described in [SUPPORT.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/SUPPORT.md).

## Where to look in the code

| Question | Start with |
|---|---|
| How is it put together? | [Architecture overview](architecture/overview.md) |
| What can go wrong, and what stops it? | [Threat model](security/threat-model.md) |
| How are secrets handled? | [Credential handling](security/credential-handling.md) |
| What is stable to build on? | [Versioning contract](reference/SEMVER.md) and [Library API](reference/LIBRARY_API.md) |
| Which Commander version is supported? | 18.2.1 for this release. See [Compatibility](capabilities/COMPATIBILITY.md) |
| What stops unsafe webhook URLs? | `src/keeper_manifest/core/url_guard.py` |
| How does the apply lock work? | `src/keeper_manifest/core/lock.py` |

## Run the tests

```bash
uv run pytest -q
```

Live-tenant tests are skipped unless you opt in. See [Testing notes](operations/testing.md).
