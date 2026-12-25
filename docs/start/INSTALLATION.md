# Installation

Install with `uv` or `pip`, then run `keeper-manifest doctor`. If the Python, `keepercommander`, and version rows say **ok**, you're ready for the [Quick Start](QUICK_START.md).

## Requirements

- **Python** 3.11 or newer (3.12 and 3.13 are routinely tested).
- **uv** or **pip**. The examples use `uv`.
- **Keeper Commander** is installed for you, at the version this release supports.

Optional extras (defined in `pyproject.toml`): `[dev]` (contributor tooling), `[hcl]` (HCL validation / export), `[ksm]` (KSM client libraries for bridges), `[spiffe]`, `[slack]`, `[langchain]`, `[service]` (HTTPS service-provider client), `[integrations]`, `[mcp]`, and `[full]` (everything). The MCP server and drift-watch ship as sibling distributions.

---

## Install the CLI

As an isolated tool, including the `keeper` command you need to log in:

```bash
uv tool install --with-executables-from keepercommander keeper-manifest
```

Or into an existing virtual environment:

```bash
pip install keeper-manifest
```

With optional extras:

```bash
uv pip install "keeper-manifest[hcl]"
uv pip install "keeper-manifest[ksm]"
uv pip install "keeper-manifest[full]"
```

### Companion packages

The MCP server and drift watch are separate packages. Install them into the same environment as the CLI:

```bash
uv tool install --with-executables-from keepercommander \
  --with keeper-manifest-mcp-server \
  --with keeper-manifest-drift-watch \
  keeper-manifest
```

---

## Source checkout

For contributors, from a clone of this repository:

```bash
cd keeper-manifest
uv sync --all-packages --extra dev
uv run keeper-manifest doctor
```

`uv sync` installs into `.venv`. Prefix commands with `uv run`, or activate the environment with `source .venv/bin/activate`.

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
