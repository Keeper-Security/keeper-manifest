# Installation

Install once, then run `keeper-manifest doctor`. If that prints a clean health summary, you're ready for the [Quick Start](QUICK_START.md). The requirements below are only relevant if `doctor` complains.

## Requirements

- **Python** 3.11 or newer (3.12 and 3.13 are routinely tested).
- **keepercommander** `>=18.0.0,<19` when using the live `commander` provider (pinned in `pyproject.toml`; install time wins over older docs).

Optional extras (defined in `pyproject.toml`): `[dev]` (contributor tooling), `[hcl]` (HCL validation / export), `[ksm]` (KSM client libraries for bridges), `[spiffe]`, `[slack]`, `[langchain]`, `[service]` (HTTPS service-provider client), `[integrations]`, `[full]` (everything). The MCP server, WebUI, and drift-watch ship as sibling distributions; install them from their sibling source directories, not as extras of `keeper-manifest`.

---

## pip (source checkout)

```bash
pip install -e ".[dev]"  # from git clone
```

Install from source before the v0.1.0 GA release. PyPI publication is part of that release step.

---

## pip (editable / contributor)

From a clone of this repository:

```bash
cd keeper-manifest
pip install -e ".[dev]"
```

---

## pip (Git — public GitHub)

```bash
pip install "git+https://github.com/Keeper-Security/keeper-manifest.git@main"
```

With optional extras:

```bash
pip install "keeper-manifest[hcl] @ git+https://github.com/Keeper-Security/keeper-manifest.git@main"
pip install "keeper-manifest[ksm] @ git+https://github.com/Keeper-Security/keeper-manifest.git@main"
pip install "keeper-manifest[full] @ git+https://github.com/Keeper-Security/keeper-manifest.git@main"
```

---

## pip (Git — controlled fork or mirror)

Point `pip` at your internal URL and ref (branch or tag). Example pattern:

```bash
pip install "git+https://oauth2:<TOKEN>@git.example.com/org/keeper-manifest.git@v0.1.0"
```

Use a read-only credential, short-lived token, or SSH URL your CI already trusts. Never commit tokens into manifests or wheels.

---

## Verify the install

```bash
keeper-manifest --version
keeper-manifest doctor
```

`keeper-manifest doctor` prints Python, `keepercommander`, package version, and a non-secret snapshot of relevant environment hints. If `keeper-manifest` is not found, ensure the install target’s `bin` directory is on `PATH`.

---

## Documentation site (local preview)

Maintainers building the MkDocs Material site:

```bash
pip install mkdocs-material
mkdocs serve
```

Strict build (used in CI-style checks):

```bash
mkdocs build --strict
```
