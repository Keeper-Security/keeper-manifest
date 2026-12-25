# Contributing

Keeper Manifest contributions should be small, reviewable pull requests with tests that show the user-visible behavior being changed.

## Development Setup

This is a [uv](https://docs.astral.sh/uv/) workspace, driven through
[Taskfile](https://taskfile.dev/) tasks.

### Prerequisites

Install these before running `task install`:

| Tool | Why | Install |
|---|---|---|
| [uv](https://docs.astral.sh/uv/) | Manages the Python workspace (root package + 2 sibling packages) | `brew install uv` or [astral.sh/uv install docs](https://docs.astral.sh/uv/getting-started/installation/) |
| [Task](https://taskfile.dev/) | Runs every dev command (`task install`, `task gates`, ...) | `brew install go-task` or [taskfile.dev install docs](https://taskfile.dev/installation/) |
| [Node.js](https://nodejs.org/) (npx) | Runs `rulesync` to generate AI agent rule files | `brew install node` or [nodejs.org downloads](https://nodejs.org/en/download) |

`prek` and `detect-secrets` do **not** need to be installed separately -
`task install` pulls them into the `uv` workspace automatically.

### Setup

```bash
git clone https://github.com/Keeper-Security/keeper-manifest.git
cd keeper-manifest
task install
```

`task install` is the one command that gets a fresh clone fully set up. It:

1. Runs `uv sync --all-packages --extra dev` - installs the root package plus the
   `keeper-manifest-mcp-server`, `keeper-manifest-drift-watch`, and
   `detect-secrets`.
2. Installs the [prek](https://github.com/j178/prek) git hooks (lint/format/mypy
   on commit, Conventional Commit format on the commit message).
3. Runs `task rulesync` to generate AI agent rule/config files
   (`.cursorrules`, `CLAUDE.md`, `copilot-instructions.md`, etc.) from
   `.rulesync/` - this is the easiest way to get AI coding assistants aligned
   with this project's conventions from the first commit. You can re-run
   `task rulesync` manually at any time after editing `.rulesync/`.

Run `task --list` (or just `task`) to see every available task.

## Local Checks

**The only accepted pre-commit gate is:**

```bash
task gates
```

This runs ruff (lint + format), mypy, the full pytest suite (root config - all
sibling suites in separate processes), the capability drift audit, and a strict mkdocs build. MCP tests
must run separately because the server rejects processes that import Commander.
The gate installs all workspace packages so sibling dependencies are available. It must
exit 0 before a change is considered safe to land.

> **Narrow selectors are for debugging only, never for landing.**
> Running `pytest src/tests/ -k "not live"` or any other ad-hoc selector is fine
> while iterating, but it does not constitute a gate pass - a narrower selector
> hid two regressions on 2026-06-11.

While iterating you can run individual checks:

```bash
task check
task typecheck
uv run pytest -q src/tests/path/to/specific_test.py
```

- `uv run detect-secrets audit .secrets.baseline` - no unaudited high-confidence findings

Live tenant tests are opt-in. Do not run them unless you have Keeper-approved credentials for the target tenant and have read [`docs/operations/testing.md`](docs/operations/testing.md).

## Supported families for community PRs

Keeper Manifest has three tiers of family support. When opening a PR that touches a manifest family:

| Tier | Description | PR scope |
|------|-------------|----------|
| **Live** | Full Commander-backed apply path | Bug fixes, test coverage, behaviour improvements |
| **Partial** | Apply path with field limits | Bug fixes; new fields require Commander API availability |
| **Schema-only** | Validate and mock-plan only | Schema additions require a linked Commander PR or Commander changelog entry confirming the API |

Run `python3 scripts/coverage/capability_audit.py` to see the current tier for each family.

For a **new family PR**: open a Family Coverage Request issue first (see `.github/ISSUE_TEMPLATE/`)
so the team can confirm Commander API readiness before implementation begins.

## Pull Requests

1. External contributors submit PRs from a personal fork targeting `main`; Keeper organization contributors may use a repository branch.
2. Make one coherent change with tests and documentation updates when behavior changes.
3. Keep generated files, local credentials, and run artifacts out of the PR.
4. Open the PR against `main` with a concise summary and the exact validation commands you ran.
5. Wait for CI gates to pass before requesting merge.

Reviews are handled by `@Keeper-Security/keeper-manifest-maintainers`
(`@msawczynk`, `@jeremy-london`), targeting an initial response within **5 business days**.

Fork PRs execute offline verification gates only: `run_local_gates.sh` against
`MockProvider` and pinned Commander source contracts. Fork PRs never receive
Keeper tenant secrets and cannot trigger live-tenant workflows (`live-smoke.yml`).
First-time fork contributors require maintainer approval before GitHub Actions workflows run.

## Developer Certificate of Origin (DCO)

Every commit must carry a `Signed-off-by: Real Name <email@example.com>` trailer
(use `git commit -s`), certifying compliance with [DCO 1.1](https://developercertificate.org/).
No separate CLA is required.

## Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```text
feat: add a manifest family
fix: correct ownership marker handling
docs: update the live test runbook
chore: refresh packaging metadata
```

This is enforced, not just documented: `task install` sets up a prek
commit-msg hook that rejects non-conforming messages, and release-please
uses these prefixes to compute the next version and generate the changelog
on every release.

## Branching & Release

`main` is trunk - land normal PRs there directly. Cutting a release follows
[ReleaseFlow](http://releaseflow.org/): a `release/vX.Y.Z` branch is cut from
`main`, stabilized with `-rcN` tags, and merged back via a single PR. GA
tagging, changelog generation, and the PyPI publish are automated by
release-please once that PR lands on `main`. See
[`docs/operations/RELEASING.md`](./docs/operations/RELEASING.md) for the full
runbook and `task release:cut`, `task release:bump-rc`, `task
release:finalize` for the release-branch tooling.

## Security Issues

Do not open public issues for vulnerabilities. Follow [`SECURITY.md`](./SECURITY.md).

## Code of Conduct

Participation is governed by [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).

The full canonical gate type-checks the root, MCP server, and drift-watch packages and runs their test suites in separate processes. MCP intentionally rejects any process that has imported Commander, so a single combined pytest invocation is not equivalent. Plain root pytest covers root tests only.
