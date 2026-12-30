# Installation

Keeper Manifest uses `uv` for every supported install and contributor workflow. Install `uv` first, then run `keeper-manifest doctor`. If that prints a clean health summary, you're ready for the [Quick Start](QUICK_START.md).

## Requirements

- **Python** 3.11 or newer (3.12 and 3.13 are routinely tested).
- **uv** for environment management, editable installs, and tool installs.
- **keepercommander** from the dependency window in `pyproject.toml` (`keepercommander==18.2.2` on `1.2.0`) when using the live `commander` provider; install time wins over older docs. Do not install `keeper` inside temporary directories (`/tmp`, `/var/tmp`, `/private/tmp`) or symlinked temp roots; executable-trust checks refuse them.

Optional extras (defined in `pyproject.toml`): `[dev]` (contributor tooling), `[hcl]` (HCL validation / export), `[ksm]` (KSM client libraries for bridges), `[spiffe]`, `[slack]`, `[langchain]`, `[service]` (HTTPS service-provider client), `[integrations]`, `[mcp]`, and `[full]` (everything). The MCP server and drift-watch ship as sibling distributions.

---

## Source checkout

From a clone of this repository:

```bash
cd keeper-manifest
uv sync --extra dev
```

Use this for contributor work and local validation before the public package is published.

---

## Consumer install

Once published, install the standalone CLI with `uv tool`, `pip`, or `pipx` (`--include-deps` exposes `keeper` on `PATH`):

```bash
uv tool install --with-executables-from keepercommander keeper-manifest
# Or:
pip install keeper-manifest
# Or:
pipx install --include-deps keeper-manifest
```

For an existing or standalone project virtual environment (`.venv`), install into that environment instead:

```bash
python3 -m venv .venv
source .venv/bin/activate
uv pip install keeper-manifest
```

With optional extras:

```bash
uv pip install "keeper-manifest[hcl]"
uv pip install "keeper-manifest[ksm]"
uv pip install "keeper-manifest[full]"
```

### Supported install layouts and executable resolution

The subprocess resolver (`src/keeper_manifest/core/safe_subprocess.py`) supports:

- **macOS Homebrew:** `/opt/homebrew` and `/usr/local` (including `0775` owned by `wheel` gid `0` or `admin` gid `80`; world-writable paths are always rejected).
- **macOS python.org framework:** `/Library/Frameworks/Python.framework` (`0775` with `wheel`/`admin` group).
- **Isolated CLI managers:** `uv tool` and `pipx` virtual environments.
- **Standalone or project virtualenvs:** `.venv` / `venv` layouts.
- **Explicit operator pin:** set `KEEPER_BIN=/abs/path/to/keeper` to pin a specific Keeper Commander executable instead of relying on `PATH` search.
- **Off-`PATH` sibling resolution (`drift-watch`):** when `keeper` or `keeper-manifest` is installed beside the active virtualenv's interpreter (for example, in `uv tool` / `pipx` / `.venv/bin` without that directory on `PATH`), sibling lookup resolves it from the active venv when trust checks pass.

> **Windows note:** On Windows, executable trust uses an `icacls.exe` DACL check that fails closed if broad write/modify/full-control permissions are detected or if the check cannot run. Normal Windows Server install-layout validation against real Windows Server hosts is still pending; verify `keeper-manifest doctor` on target Windows environments before unattended rollout.
>
> **RHEL / Rocky / Fedora Linux note:** Default `umask 0002` creates `.venv/bin` or `~/.keeper` with `0775` (group-writable), which executable-trust and `drift-watch` state checks refuse (`doctor` / `drift-watch`). Tighten permissions with `chmod go-w .venv/bin` and `chmod 0700 ~/.keeper` (or set `umask 0022` before creating the virtualenv). Also avoid running from `$HOME` when `KEEPER_BIN` is under `~/.local/bin` (`cd` into a project directory first).

---

## Git source

Pin to an immutable release tag (or full 40-char commit SHA) and compile a hash-locked requirements file for CI/automation; avoid mutable branch refs such as `@main`:

```bash
uv pip install "git+https://github.com/Keeper-Security/keeper-manifest.git@keeper-manifest-v1.2.0"
```

## Runtime split: Python `1.2.0` vs Rust `v0.2.0`

- **Python CLI (`keeper-manifest` `1.2.0`, `keepercommander==18.2.2`):** Full Commander-backed lifecycle including whole-tenant `export --tenant` and 6-family ownership-only `import` (vault, PAM, sharing, KSM, enterprise, MSP), which are **Python-only in this release**.
- **Rust CLI (`keeper-manifest-rs` `v0.2.0`):** Includes `mcp serve` (17 read/propose tools), case-insensitive `ots_re` `(?i)` share-link redaction, and `holds_secret()` export/value checks; whole-tenant `export --tenant` and 6-family `import` are not yet implemented in Rust.

For a controlled fork or mirror, point `uv pip install` at your internal URL and ref:

```bash
uv pip install "git+https://oauth2:<TOKEN>@git.example.com/org/keeper-manifest.git@keeper-manifest-vX.Y.Z"
```

Use a read-only credential, short-lived token, or SSH URL your CI already trusts. Never commit tokens into manifests or wheels.

---

## Upgrading from 1.1.3

Key user-visible changes when moving from `1.1.3` to the latest release line (see `CHANGELOG.md` at the repository root for the full list):

- **Non-mock `apply --auto-approve` & `migrate apply --no-dry-run`:** pass `--plan <file> --expected-plan-sha256 <64-hex>` (canonical `plan_sha256` from `plan --json --out <file>`) for live `apply`, and `--expected-plan-sha256 <64-hex>` for non-dry-run `migrate apply`.
- **Disabled / fail-closed commands:** `panic-revoke` exits `1` without editing manifests; `secret_scanner_bridge` `auto_rotate` fails closed with `rotation_unsupported` in both live and dry-run modes.
- **Structural SCIM:** `scim_node`, `scim_role`, `scim_team`, and `scim_user` now converge cleanly on replan via content-verified enterprise sidecar binding. Unbound pre-existing live objects still refuse silent adoption.
- **Executable trust & env exports:** set `KEEPER_BIN=/abs/path/to/keeper` to pin a trusted executable; macOS Homebrew and `/Library/Frameworks/Python.framework` (`0775` `wheel`/`admin`) are supported, while world-writable paths and control env vars (`GIT_*`, `DOCKER_*`, `LD_*`, `DYLD_*`, `PYTHON*`, `PATH`, `KUBECONFIG`, pagers) remain refused.
- **Windows:** real Windows Server normal-install validation of the `icacls.exe` DACL check is still pending.

### Kubernetes ESO `ExternalSecret` bridge names (`1.1.3` → `8-hex` → `24-hex`)

Generated `ExternalSecret` names now append a 24-hex (96-bit) SHA-256 suffix to eliminate collisions such as `app.db` vs `app-db`:

| Secret input | `1.1.3` | `8-hex` | Current `24-hex` (96-bit) |
|---|---|---|---|
| `app.db` | `app-db-ksm` | `app-db-e8574e2e-ksm` | `app-db-e8574e2e580bdf6458d46c94-ksm` |
| `app-db` | `app-db-ksm` (**collision**) | `app-db-5b424a2d-ksm` | `app-db-5b424a2d48e8e9043ea203b8-ksm` |
| `my-secret` | `my-secret-ksm` | `my-secret-186ef76e-ksm` | `my-secret-186ef76e9d6a723ecb570d4d-ksm` |
| `"a"*70` | `a*59-ksm` (63) | `a*48-6bd5e503-ksm` (61) | `a*34-6bd5e5034855a11241f0dee8-ksm` (63) |

**Upgrade impact:** Nothing is auto-deleted or silently renamed. Re-running `plan`, `_verify_pre_apply_state`, or `apply` (immediately before `kubectl create`) scans all live `ExternalSecret`s in the target namespace for the same effective `spec.target.name` (defaulting empty to `metadata.name`) and **fails closed with the conflicting native UID/name** even when the target `Secret` is absent. If the target `Secret` already exists without a matching `ExternalSecret`, `apply` fails closed unless `adopt_existing_secret: true` is explicitly set (provider precheck only — pair with cluster RBAC/admission policy for concurrent Kubernetes multi-writer races). To upgrade existing `1.1.3` deployments in place with zero churn, pin the legacy name under `external_secrets[].name` in your manifest.

---

## Verify the install

```bash
keeper-manifest --version
keeper-manifest doctor
```

`keeper-manifest doctor` prints Python, `keepercommander`, package version, and a non-secret snapshot of relevant environment hints. If `keeper-manifest` is not found, ensure the install target's `bin` directory is on `PATH`.

For first-time live login, run `keeper shell` → `this-device persistent-login on` → `mkdir -uf my-first-project` → `ls -l -f` → `quit`, then set `KEEPER_DECLARATIVE_FOLDER` to the 22-character folder UID (and `KEEPER_CONFIG` with a leading `/` on POSIX or drive letter on Windows if `config.json` is outside `~/.keeper/config.json`). See [Quick Start](QUICK_START.md).

---

## Documentation site

Maintainers building the MkDocs Material site can use the dev environment:

```bash
uv sync --extra dev
uv run mkdocs serve
```

Strict build:

```bash
uv run mkdocs build --strict
```
