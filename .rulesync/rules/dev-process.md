---
root: false
targets: ["*"]
description: "keeper-manifest development workflow: setup, gates, commits, PRs"
globs: ["**/*"]
---

# Development process

Run `task --list` to see the current, authoritative set of dev tasks - don't
assume a task name from this doc still exists or still does what its name
implies; task names below can drift as the Taskfile evolves.

## Setup is not optional

Every contributor - human or agent - runs this once per clone, before
touching code:

```bash
task install
```

This runs `uv sync --all-extras --dev` (installs the root package plus the
`keeper-manifest-mcp-server`, `keeper-manifest-drift-watch`, and
`keeper-manifest-webui` workspace members, editable) **and** installs the
[prek](https://github.com/j178/prek) git hooks: lint/format/mypy on commit,
Conventional Commit format on the commit message. Skipping this means your
commits won't be checked locally and will only fail in CI - always run it
first in a fresh clone or worktree.

## The only accepted gate

```bash
task gates
```

Ruff (lint + format) -> mypy -> full root pytest config (all sibling
suites, not just `tests/`) -> capability drift audit -> strict mkdocs
build. All four must exit 0. Narrow selectors
(`pytest tests/ -k "not live"`, running only one suite) are fine while
iterating but never constitute a landing decision - a narrower selector hid
two regressions on 2026-06-11.

## Commit conventions (enforced, not just documented)

[Conventional Commits](https://www.conventionalcommits.org/):

```text
feat: add a manifest family
fix: correct ownership marker handling
docs: update the live test runbook
chore: refresh packaging metadata
```

- Enforced by the `prek` commit-msg hook `task install` sets up - a
  non-conforming message is rejected at commit time, not review time.
- release-please parses this history to compute the next version and
  generate `CHANGELOG.md` on every release - a wrong prefix produces a
  wrong version bump. `fix:` -> patch, `feat:` -> minor,
  `feat!:`/`BREAKING CHANGE:` footer -> major.
- Do not skip the hook (`--no-verify`) to force through a bad message; fix
  the message instead.

## Pre-commit rules

The `prek` hooks installed by `task install` run ruff (lint + format) and
mypy on staged files, plus the commit-msg Conventional Commit check. These
mirror a subset of `task gates` for fast local feedback - they do not
replace `task gates` before opening a PR, since `prek` only sees staged
files and the full gate runs the complete root suite.

Do not bypass pre-commit hooks with `--no-verify` unless the user
explicitly asks for it in that exact case. If a hook fails, fix the
underlying issue.

## Pull requests

1. One coherent change, with tests and doc updates when behavior changes.
2. Keep generated files, local credentials, and run artifacts out of the
   diff.
3. Open against `main` with a concise summary and the exact validation
   commands run (`task gates` output, not a narrower selector).
4. Wait for CI gates to pass before requesting merge.
5. `main` is trunk - land normal PRs there directly. Release branches
   (`release/vX.Y.Z`) are a separate flow - see the release-manifest skill.

## Supported families for community PRs

Three tiers - check before scoping a family-touching PR:

| Tier | Description | PR scope |
|---|---|---|
| Live | Full Commander-backed apply path | Bug fixes, test coverage, behaviour improvements |
| Partial | Apply path with field limits | Bug fixes; new fields require confirmed Commander API availability |
| Schema-only | Validate + mock-plan only | Schema additions require a linked Commander PR or changelog entry confirming the API |

Run `python3 scripts/coverage/capability_audit.py` to see current tiers. A
brand-new family needs a Family Coverage Request issue first, confirming
Commander API readiness before implementation begins.
