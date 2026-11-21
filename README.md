![Keeper Manifest](https://raw.githubusercontent.com/Keeper-Security/keeper-manifest/main/docs/assets/keeper-manifest-banner.png)

### About Keeper Manifest

Keeper Manifest is a declarative validate / plan / apply control plane for Keeper tenants, driven by reviewable YAML manifests and backed by Keeper Commander; it is not a Terraform replacement.

### Installation

Install the published packages from PyPI with `pip`, or use `uv tool` for an isolated CLI:

```bash
pip install keeper-manifest
# Or install an isolated CLI:
uv tool install keeper-manifest

# Optional companion packages:
pip install keeper-manifest-mcp-server keeper-manifest-drift-watch
```

Verify the install:

```bash
keeper-manifest --version
keeper-manifest doctor
```

### Running from source

From a clone of this repository:

```bash
cd keeper-manifest
uv sync --all-packages --extra dev
```

Use this path for contributor work and local validation.

### Getting started

Run the mock-provider loop against the PAM administrator example:

```bash
keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan    examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
keeper-manifest --provider mock apply   examples/use-cases/pam-administrator/acme-pam-baseline.yaml --dry-run
keeper-manifest doctor
```

This validates the manifest, previews changes, exercises a dry-run apply, and checks the local environment without touching a live Keeper tenant.

### Documentation

- [Quick Start](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/start/QUICK_START.md)
- [Capability Status](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/capabilities/CAPABILITY_STATUS.md)
- [Credential Handling](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/security/credential-handling.md)
- [Modes](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/start/MODES.md)
- [CLI Reference](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/reference/CLI_REFERENCE.md)
- [Examples](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/reference/EXAMPLES.md)
- [Contributing](https://github.com/Keeper-Security/keeper-manifest/blob/main/CONTRIBUTING.md)
- [Security](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md)

Full product documentation is at <https://docs.keeper.io/keeperpam/keeper-manifest/>.

Community OSS support: [Support](https://github.com/Keeper-Security/keeper-manifest/blob/main/SUPPORT.md).
Project governance: [Maintainers](https://github.com/Keeper-Security/keeper-manifest/blob/main/MAINTAINERS.md).

### Security

Credentials never live in manifests. See [SECURITY.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md) and [credential handling](https://github.com/Keeper-Security/keeper-manifest/blob/main/docs/security/credential-handling.md) for reporting guidance and supported credential-reference patterns.

### License

Keeper Manifest is licensed under the [MIT License](https://github.com/Keeper-Security/keeper-manifest/blob/main/LICENSE).

### About Keeper Security

Keeper Security is the creator of KeeperPAM - the zero-trust and zero-knowledge privileged access management ("PAM") platform for securing and managing access to your critical infrastructure.
