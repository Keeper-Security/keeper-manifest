![Keeper Manifest](docs/assets/keeper-manifest-banner.png)

### About Keeper Manifest

Keeper Manifest is a declarative validate / plan / apply control plane for Keeper tenants, driven by reviewable YAML manifests and backed by Keeper Commander; it is not a Terraform replacement.

### Installation

Keeper Manifest uses `uv` for supported installs. Install the latest release from <https://github.com/Keeper-Security/keeper-manifest/releases>, or install current source from `main`:

```bash
uv pip install "git+https://github.com/Keeper-Security/keeper-manifest.git@main"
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
uv sync --extra dev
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

- [Quick Start](docs/start/QUICK_START.md)
- [Capability Status](docs/capabilities/CAPABILITY_STATUS.md)
- [Credential Handling](docs/security/credential-handling.md)
- [Modes](docs/start/MODES.md)
- [CLI Reference](docs/reference/CLI_REFERENCE.md)
- [Examples](docs/reference/EXAMPLES.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

Full product documentation is at <https://docs.keeper.io/keeperpam/keeper-manifest/>.

### Security

Credentials never live in manifests. See [SECURITY.md](SECURITY.md) and [credential handling](docs/security/credential-handling.md) for reporting guidance and supported credential-reference patterns.

### License

Keeper Manifest is licensed under the [MIT License](LICENSE).

### About Keeper Security

Keeper Security is the creator of KeeperPAM - the zero-trust and zero-knowledge privileged access management ("PAM") platform for securing and managing access to your critical infrastructure.
