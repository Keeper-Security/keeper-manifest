---
name: release-manifest
description: >-
  Cut, stabilize, finalize, and publish a keeper-manifest release following
  the ReleaseFlow model. Use whenever bumping a version, cutting a
  release/rc branch, preparing a changelog, or publishing to PyPI.
targets: ["*"]
---

# Releasing keeper-manifest

Run `task --list` to confirm the current `release:*` task names before
following this runbook - they're the authoritative source, not this doc.

`main` is trunk. All three distributions in this repo (`keeper-manifest`,
`keeper-manifest-mcp-server`, `keeper-manifest-drift-watch`) release together
under one version number, following
[ReleaseFlow](http://releaseflow.org/). Full runbook:
[`docs/operations/RELEASING.md`](../../../docs/operations/RELEASING.md).

```text
main ──●──●──●──────────────────────────────●── (release-please PR merges)
        \                                   ↑
         release/v0.2.0 ──●──●──●──●────────┘  (single PR back to main)
         v0.2.0-rc1  rc2  rc3  finalize
```

## Steps

1. **Cut** from `main`:
   ```bash
   task release:cut -- 0.2.0
   ```
   Creates `release/v0.2.0`, sets every package's version to `0.2.0rc1`, and
   pushes a `v0.2.0-rc1` tag. Only ever rewrites the top-level
   `version = "..."` line in each of the three `pyproject.toml` files - never
   the pinned `keepercommander==X.Y.Z` runtime dependency (that pin moves
   separately via `scripts/sync_upstream.py`).
2. **Stabilize** on `release/v0.2.0`: cherry-pick fixes, then bump the rc:
   ```bash
   task release:bump-rc
   ```
   Pushes `v0.2.0-rc2`, `v0.2.0-rc3`, etc.
3. **Finalize** once ready:
   ```bash
   task release:finalize
   ```
   Strips the `rcN` suffix back to `0.2.0` and pushes the commit.
4. **Merge**: open exactly **one PR**, `release/v0.2.0` -> `main`. This is the
   only PR in the flow that carries release-branch commits into `main`.
5. **GA (automatic)**: release-please watches `main`, reads Conventional
   Commit history since the last release, and opens a
   `chore(main): release X.Y.Z` PR with the computed bump and generated
   `CHANGELOG.md`. Merging *that* PR creates the `vX.Y.Z` tag and GitHub
   Release.
6. **Publish (automatic)**: release-please uses `GITHUB_TOKEN` and explicitly
   dispatches publication after creating a GA release; it does not rely on
   token-created `release: published` events cascading. The workflows are
   `.github/workflows/publish.yml` (sdist + wheels for all three
   distributions, `twine check --strict`, PyPI via OIDC Trusted Publisher)
   and `.github/workflows/keeper-manifest-sbom-pipeline.yml` (shared actions
   generate and publish the SBOM, then link it to `KeeperManifest/PROD`).
   The SBOM pipeline also runs on pushes to `main`, linking to
   `KeeperManifest/NEXT`, and supports manual dispatch (an explicit tag
   selects PROD; otherwise NEXT). Unattended merge still requires an
   organization review-policy exception; the bot cannot self-approve and
   never overrides required CI or verified signatures.

## Rules

- rc tags are internal only - plain `git tag` pushes, no GitHub Release
  object, so tag pushes alone do not trigger `publish.yml` or
  `keeper-manifest-sbom-pipeline.yml`. Use them for
  `uv pip install git+...@v0.2.0-rc1` style testing before the merge PR.
- Never hand-edit a `pyproject.toml` version outside `cut_release.sh` /
  `task release:*` - release-please tracks the authoritative version in
  `.release-please-manifest.json` from Conventional Commits on `main`,
  independent of the release branch.
- **Hotfix for an already-released version**: branch from the GA tag, not
  `main`: `git checkout -b release/vX.Y.Z+1 vX.Y.Z`, apply the fix, then run
  the same cut/stabilize/finalize/merge flow.
- Commit messages must be Conventional Commits (`feat:`, `fix:`, `docs:`,
  `chore:`) - release-please's version bump and changelog depend on them.

## Verifying a publish

```bash
uv pip install keeper-manifest
keeper-manifest --version
```

## One-time trust setup (reference only, do not repeat blindly)

One PyPI Trusted Publisher per project, registered at
<https://pypi.org/manage/organization/keeper-security/publishing/>: Owner
`Keeper-Security`, Repository `keeper-manifest`, workflow `publish.yml`, and a
per-project environment - `keeper-manifest` -> `pypi`,
`keeper-manifest-mcp-server` -> `pypi-mcp-server`,
`keeper-manifest-drift-watch` -> `pypi-drift-watch` (each must also exist
under repo Settings > Environments). See `docs/operations/RELEASING.md`.
