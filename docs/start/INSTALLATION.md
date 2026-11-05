# Installation

Keeper Manifest uses `uv` for every supported install and contributor workflow. Install `uv` first, then run `keeper-manifest doctor`. If that prints a clean health summary, you're ready for the [Quick Start](QUICK_START.md).

## Requirements

- **Python** 3.11 or newer (3.12 and 3.13 are routinely tested).
- **uv** for environment management, editable installs, and tool installs.
- **keepercommander** from the dependency window in `pyproject.toml` when using the live `commander` provider; install time wins over older docs.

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

Once published, install the standalone CLI as a uv tool:

```bash
uv tool install keeper-manifest
```

For an existing project environment, install into that environment instead:

```bash
uv pip install keeper-manifest
```

With optional extras:

```bash
uv pip install "keeper-manifest[hcl]"
uv pip install "keeper-manifest[ksm]"
uv pip install "keeper-manifest[full]"
```

---

## Git source

For a public GitHub ref:

```bash
uv pip install "git+https://github.com/Keeper-Security/keeper-manifest.git@main"
```

For a controlled fork or mirror, point `uv pip install` at your internal URL and ref:

```bash
uv pip install "git+https://oauth2:<TOKEN>@git.example.com/org/keeper-manifest.git@keeper-manifest-vX.Y.Z"
```

Use a read-only credential, short-lived token, or SSH URL your CI already trusts. Never commit tokens into manifests or wheels.

---

## Verify the install

```bash
keeper-manifest --version
keeper-manifest doctor
```

`keeper-manifest doctor` prints Python, `keepercommander`, package version, and a non-secret snapshot of relevant environment hints. If `keeper-manifest` is not found, ensure the install target's `bin` directory is on `PATH`.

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
