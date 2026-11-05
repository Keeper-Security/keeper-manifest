# Releasing

Keeper Manifest follows a [ReleaseFlow](http://releaseflow.org/)-style model.
`main` is trunk. All four distributions in this repo (`keeper-manifest`,
`keeper-manifest-mcp-server`, `keeper-manifest-drift-watch`,

## The flow

```text
main ──●──●──●──────────────────────────────●── (release-please PR merges)
        \                                   ↑
         release/vX.Y.Z ──●──●──●──●────────┘  (single PR back to main)
         vX.Y.Z-rc1  rc2  rc3  finalize
```

1. **Cut**: from `main`, run `task release:cut -- X.Y.Z` (or
   `scripts/release/cut_release.sh X.Y.Z`). This creates `release/vX.Y.Z`,
   sets every package's version to `X.Y.Zrc1`, and pushes a `vX.Y.Z-rc1` tag.
2. **Stabilize**: cherry-pick fixes onto `release/vX.Y.Z` as needed. Bump the
   rc with `task release:bump-rc` after each fix - this pushes `vX.Y.Z-rc2`,
   `vX.Y.Z-rc3`, etc.
3. **Finalize**: once the branch is ready, run `task release:finalize`. This
   strips the `rcN` suffix back to `X.Y.Z` and pushes the commit.
4. **Merge**: open **one PR**, `release/vX.Y.Z` → `main`, and merge it.
   That's the only PR in this flow that carries release-branch commits into
   `main`.
5. **GA release (automatic)**: [release-please](https://github.com/googleapis/release-please)
   watches pushes to `main`. It reads the Conventional Commit history since
   the last release, opens (or updates) a `chore(main): release X.Y.Z` PR
   with the computed version bump and generated `CHANGELOG.md` entry. When a
   maintainer merges *that* PR, release-please creates the `keeper-manifest-vX.Y.Z`
   git tag (the package-name-prefixed tag format release-please uses for this
   single-package config, not a bare `vX.Y.Z`) and a GitHub Release.
6. **Publish (automatic, requires `RELEASE_PLEASE_TOKEN`)**: that GitHub
   Release's `published` event triggers `.github/workflows/publish.yml`,
   which builds sdist + wheels for all four distributions, runs `twine check
   --strict`, attaches the artifacts to the Release, and publishes
   `keeper-manifest` to PyPI via the existing OIDC Trusted Publisher.
   `.github/workflows/sbom.yml` also fires on the same event and attaches a
   CycloneDX SBOM.

   This cascade only fires if `release-please.yml` authenticates with a real
   PAT via the `RELEASE_PLEASE_TOKEN` repo/org secret. GitHub Actions never
   lets an event created by the ambient `GITHUB_TOKEN` trigger *other*
   workflows (an anti-recursion rule) - without that secret, release-please
   still tags and creates the GA Release correctly, but `publish.yml` and
   `sbom.yml` never run automatically. Set `RELEASE_PLEASE_TOKEN` to a PAT
   (classic: `repo` scope; fine-grained: Contents + Pull requests
   read/write) from an account with write access to unblock the automatic
   path. Until then, or if a release ever gets created without triggering
   the build, run both manually:

   ```bash
   gh workflow run publish.yml -f tag=keeper-manifest-vX.Y.Z
   gh workflow run sbom.yml -f tag=keeper-manifest-vX.Y.Z
   ```

## RC tags are internal only

`vX.Y.Z-rcN` tags pushed by `cut_release.sh` are plain git tags - no GitHub
Release object is created for them. `publish.yml` and `sbom.yml` only trigger
on `release: published`, so an rc tag never reaches PyPI or the SBOM
pipeline. Use rc tags for internal testing (`uv pip install git+...@vX.Y.Z-rc1`
style installs, or checking out the tag directly) before the single PR into
`main`.

## What `cut_release.sh` touches

The script only ever rewrites the top-level `version = "..."` line in each of
the four `pyproject.toml` files. It never touches the pinned
the `keepercommander` runtime dependency in `pyproject.toml` - that pin is bumped separately,
on its own schedule, via `scripts/sync_upstream.py`.

The version written to the release branch during rc/finalize is a
convenience for anyone testing that branch directly; it is not the
authoritative source release-please uses. release-please tracks the released
version itself in `.release-please-manifest.json` and computes the next
version from Conventional Commits on `main`, independent of what happens to
land in `pyproject.toml` on the release branch.

## Hotfixes

For an urgent fix to an already-released version, branch from the GA tag
(`vX.Y.Z`), not from `main`: `git checkout -b release/vX.Y.Z+1 vX.Y.Z`, apply
the fix, then follow the same cut/stabilize/finalize/merge flow above.

## Trust setup (one-time)

The PyPI Trusted Publisher must be configured at
<https://pypi.org/manage/account/publishing/> with these exact values:

| Field | Value |
| --- | --- |
| PyPI Project Name | `keeper-manifest` |
| Owner | `Keeper-Security` |
| Repository name | `keeper-manifest` |
| Workflow filename | `publish.yml` |
| Environment name | `pypi` |

A matching environment named `pypi` must exist at
<https://github.com/Keeper-Security/keeper-manifest/settings/environments>.

## First-time publish (pre-1.x of the publish pipeline)

For the first publish before the PyPI project exists, add the Trusted
Publisher as a **pending publisher** via the PyPI publishing page above.
After the first successful publish, PyPI creates the project automatically
and transitions the publisher from pending to active.

## Verifying

After the workflow finishes:

```bash
uv pip install keeper-manifest
keeper-manifest --version
```
