# Releasing

Keeper Manifest follows a [ReleaseFlow](http://releaseflow.org/)-style model.
`main` is trunk. All three distributions in this repository (`keeper-manifest`, `keeper-manifest-mcp-server`, and `keeper-manifest-drift-watch`) share a single version number and ship together.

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
   which resolves and records the exact selected tag commit SHA, verifies
   tag-to-manifest version lockstep across all three `pyproject.toml` files,
   runs canonical source QA (`scripts/local_gates/run_local_gates.sh`) with the
   pinned `.commander-pin` checkout on that frozen commit, builds sdist + wheels
   for all three distributions (`uv build --all-packages`), audits the complete
   bundle with `scripts/coverage/release_artifact_audit.py --verify-completeness --expected-version`,
   runs `twine check --strict`, executes clean-venv three-wheel installed smoke
   outside the repository checkout, generates `SHA256SUMS.txt`, attaches the
   archives and checksums to the GitHub Release, and publishes the package
   archives to PyPI via the OIDC Trusted Publisher, with PEP 740 attestations
   (`attestations: true`). The clean-wheel smoke explicitly runs `keeper-manifest doctor`.
   `.github/workflows/keeper-manifest-sbom-pipeline.yml` also fires on the same event.
   It generates an SBOM using the shared `generate-sbom` action in an unprivileged
   job, then publishes it to Manifest Cyber and links it to `KeeperManifest/PROD`
   or `KeeperManifest/NEXT`. The version job checks out the release commit
   without secrets; privileged publish and link jobs never check out repository
   code. The pipeline requires the `MANIFEST_TOKEN` secret;
   SBOM runs are triggered only by published GitHub Releases or explicit
   workflow dispatch with a required release `tag`, never by pushes to `main`.
   RC tags `vX.Y.Z-rcN`, `vX.Y.ZrcN`, `keeper-manifest-vX.Y.Z-rcN`, and
   `keeper-manifest-vX.Y.ZrcN` use the `next` track (`KeeperManifest/NEXT`);
   stable release tags use `prod` (`KeeperManifest/PROD`). The SBOM version is
   `v<pyproject version>-<checked-out release commit SHA first 7>`, with the
   `pyproject.toml` version verified against the selected tag. The SHA comes
   from the checked-out release commit, not the dispatch workflow's commit.

   Release automation uses only `github-actions[bot]` and the per-run
   `GITHUB_TOKEN`; no PAT or custom GitHub App is required. Because token-created
   releases and merges do not trigger downstream workflows automatically,
   `release-please.yml` explicitly dispatches CI and secret scanning on the
   release branch, finalization on `main` after merge, and publication plus SBOM
   with the exact GA tag after release creation. The dispatch token has
   `actions: write`; validation workflows remain read-only.

   The merge helper runs from the trusted `main` workflow revision, never from
   the release PR. Dependency resolution runs in a separate read-only job;
   its artifact is treated as untrusted data and semantically validated before
   a GitHub-signed, expected-head commit. The helper validates the bot author, same-repository release branch,
   allowed release-only edits, verified signatures, and the exact head/base.
   Both explicitly dispatched validation runs must succeed for that head.
   It rechecks the head/base before squash merging, never self-approves and
   never uses an administrator merge override. Unexpected changes, failed CI,
   missing secret-scan baseline, or review-policy rejection stop the release.

### Organization policy prerequisite

`main` inherits Keeper-Security organization ruleset **199895** requiring one
approval. The bot cannot approve its own PR. Repository administration cannot
weaken an inherited organization rule, and GitHub rejected adding its built-in
Actions integration as a repository ruleset bypass actor. An organization
administrator must exempt this repository from that review rule or change its
applicable review policy before unattended merges can work. This also removes
the enforced review requirement for human PRs in this repository; the workflow's
release-only validation is not a replacement for human review on other PRs.

The separate organization signature ruleset **226535** remains unchanged.
Repository ruleset **28000318** requires the aggregate CI build and
`detect-secrets` checks from GitHub Actions on an up-to-date head, with no bypass
actors. Do not remove or bypass those validation requirements to make a release
merge. Until the organization review policy is changed, automation fails closed
at merge and a human approval is still required.

If a dispatch fails after release creation, retry only the missing workflow:

```bash
gh workflow run publish.yml --ref keeper-manifest-vX.Y.Z -f tag=keeper-manifest-vX.Y.Z
gh workflow run keeper-manifest-sbom-pipeline.yml --ref main -f tag=keeper-manifest-vX.Y.Z
```

Publication runs on the selected tag, never in the default branch's cache scope.
It authorizes a published canonical GA tag on `main` history before checking out
the matching `github.sha`. A mismatched workflow ref or moved tag fails closed.
Publication and SBOM runs serialize per tag instead
of cancelling an earlier in-flight release.

## RC tags are internal only

For release-please RC releases, use a `Release-As: 1.0.0-rc3` commit footer
and set the package's `prerelease` option in `release-please-config.json` to
`true`. Restore that option to `false` before requesting a stable release.
RC releases dispatch only the SBOM workflow (NEXT), not production PyPI.

`vX.Y.Z-rcN` tags pushed by `cut_release.sh` are plain git tags - no GitHub
Release object is created for them. Plain RC tag pushes trigger neither
`publish.yml` nor `keeper-manifest-sbom-pipeline.yml`. The SBOM pipeline responds
only to `release: published` or explicit dispatch with a required release tag;
publishing an RC GitHub Release or dispatching its tag routes its SBOM to
`KeeperManifest/NEXT`. An RC tag alone never publishes packages. Use rc tags
for internal testing (`uv pip install git+...@vX.Y.Z-rc1`
style installs, or checking out the tag directly) before the single PR into
`main`.

## What `cut_release.sh` touches

The script updates the top-level `version = "..."` line in each of
the three `pyproject.toml` files (`pyproject.toml`,
`src/keeper-manifest-mcp-server/pyproject.toml`, and
`src/keeper-manifest-drift-watch/pyproject.toml`). It never touches the pinned
`keepercommander` runtime dependency in `pyproject.toml` - that pin is bumped separately,
on its own schedule. The script also synchronizes the sibling dependency ranges
(`>=X.Y.Z,<X.(Y+1).0`, with RC lower bounds when applicable), source fallback
versions, and `uv.lock`; all are included in the RC/finalize commit.
`release-please.yml` performs the same sibling-range and lockfile synchronization
on `release-please--branches--main` after creating or updating its PR.
For the GA cut, `Release-As: 1.0.0` produces `>=1.0.0,<1.1.0` sibling constraints
and a matching lockfile automatically.

The version written to the release branch during rc/finalize is a
convenience for anyone testing that branch directly; it is not the
authoritative source release-please uses. release-please tracks the released
version itself in `.release-please-manifest.json` and computes the next
version from Conventional Commits on `main`, independent of what happens to
land in `pyproject.toml` on the release branch.

## Pre-release security & external pentest gate

Before finalizing or publishing any **minor or major (`X.Y.0`)** release (for example `1.1.0` or `2.0.0`), maintainers must complete and record:

1. **Internal security review** against the threat model in [threat-model.md](../security/threat-model.md), including the **Adversarial same-tenant user** STRIDE matrix and the **5-point invariant checklist for LLM security scans**.
2. **External penetration test sign-off** covering new or modified mutation surfaces, same-tenant isolation boundaries, KSM/MCP credential handling, and any bumped Commander pin contracts — with all Critical and High findings remediated and re-tested prior to GA tag creation.
3. **Live two-account adversarial smoke evidence** from `.github/workflows/live-adversarial-smoke.yml` on protected `main` (green run against dedicated victim/attacker KSM records with zero leftover objects).

> **Patch release exemption (`1.0.x`):** Maintenance patch releases in the `1.0.x` line (including `1.0.1`) are **explicitly exempt** from the external pentest sign-off gate so security fixes and regression repairs are not blocked. Standard CI gates, `detect-secrets`, the offline two-user adversarial contract suite, and PR review still apply to every patch release.

## Hotfixes

For an urgent fix to an already-released version, branch from the GA tag
(`vX.Y.Z`), not from `main`: `git checkout -b release/vX.Y.Z+1 vX.Y.Z`, apply
the fix, then follow the same cut/stabilize/finalize/merge flow above.

## Trust setup (one-time)

Each project needs its own PyPI Trusted Publisher, registered from the
`keeper_security` organization at
<https://pypi.org/manage/organization/keeper-security/publishing/> so new
projects are created inside the organization. Every distribution publishes from
its own GitHub environment: PyPI accepts only one pending publisher per
owner/repository/workflow/environment, so three new projects cannot share one.

| PyPI project | Production environment | TestPyPI environment |
| --- | --- | --- |
| `keeper-manifest` | `pypi` | `testpypi` |
| `keeper-manifest-mcp-server` | `pypi-mcp-server` | `testpypi-mcp-server` |
| `keeper-manifest-drift-watch` | `pypi-drift-watch` | `testpypi-drift-watch` |

All other publisher fields are identical:

| Field | Value |
| --- | --- |
| GitHub owner | `Keeper-Security` |
| Repository name | `keeper-manifest` |
| Workflow filename | `publish.yml` |
| Production OIDC environments | `pypi`, `pypi-mcp-server`, `pypi-drift-watch`; each protects `keeper-manifest-v*` tags and requires maintainer approval |
| TestPyPI OIDC environments | `testpypi`, `testpypi-mcp-server`, `testpypi-drift-watch`; same protections, plus `main` |
| Release automation | `RELEASE_PLEASE_TOKEN`, with Contents and Pull requests read/write; required for automatic downstream workflow triggers |
| Manifest Cyber | Organization secret `MANIFEST_TOKEN`, accessible to this repository |
| Manifest Cyber tracks | Product IDs resolved by name: `KeeperManifest/PROD` and `KeeperManifest/NEXT` |

Create the matching protected environments in the repository settings.
Publication requires those external entries and environment approval; a release
asks for approval of all three environments, which reviewers can grant in one
dialog. For a project that does not yet exist, register a pending publisher in
the appropriate PyPI service first.

## TestPyPI dry-run

```bash
gh workflow run publish.yml -f tag=keeper-manifest-v1.0.0 -f testpypi=true
```

This runs the same frozen-tag build, canonical source QA, bundle audit, strict
Twine check, installed-wheel smoke and checksum verification. Only the
`publish-testpypi` matrix (one job per distribution) publishes, with
attestations, to TestPyPI; production
publication and GitHub Release attachment are skipped.

## Scheduled Commander pin review

`.github/workflows/commander-bump.yml` checks the latest upstream release each
Monday at 13:00 UTC and on manual dispatch. It verifies PyPI availability,
resolves the exact tag commit, updates pin metadata and lockfile, runs
`scripts/sync_upstream.py`, and opens a DCO-signed bump PR for owner review.
Before merge, maintainers author the release delta, update pin contract tests,
and run canonical gates under the **5-business-day** SLA in
[MAINTAINERS.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/MAINTAINERS.md).

## Verifying

After the workflow finishes:

```bash
uv pip install keeper-manifest
keeper-manifest --version
```

## Distribution and publisher checks

The release workflow runs canonical source QA on the frozen tag commit, builds all three distributions (`keeper-manifest`, `keeper-manifest-mcp-server`, and `keeper-manifest-drift-watch`), enforces bundle completeness (`--verify-completeness --expected-version`), runs strict Twine metadata checks, executes clean-venv three-wheel smoke (`--smoke-python`), and records `SHA256SUMS.txt` before attaching assets or publishing to PyPI. Artifact paths use an explicit absolute output directory, and both sibling builds emit core metadata 2.4 for compatibility with the release metadata checker.

Trusted Publisher configuration is external to this repository: each of the three PyPI projects must authorize this repository, `publish.yml`, and the `pypi` environment. Repository changes do not establish that those publisher entries exist. Local offline builds verify artifacts; they do not publish a release.
