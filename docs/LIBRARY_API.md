# Keeper Manifest Library API

This file defines the Python API stability contract for Keeper Manifest 0.x.

Keeper Manifest exposes a narrow stable surface (Tier 1) for downstream
tooling, a wider best-effort surface (Tier 2) for power users, and an
unrestricted internal surface (Tier 3). Anything outside those tiers is
internal.

## Stability Tiers

| Tier | What |
| --- | --- |
| Tier 1 (Stable) | SEMVER per `SEMVER.md`. No breaking changes within `1.x` without a deprecation cycle. Recommended surface for downstream tooling and the `shim` wrappers. |
| Tier 2 (Best-effort) | Importable Keeper Manifest modules outside `__all__` and the shim. May change between minor releases; `CHANGELOG.md` documents material changes. |
| Tier 3 (Internal) | No stability guarantees. Maintainer reference names, providers, MCP implementation modules, tests, and helpers. |
## Top-Level Stable Exports

`keeper_manifest.__all__` is intentionally narrow:
```python
[
    "shim",
    "VaultManifestV1",
    "SharingManifestV1",
    "KsmManifestV1",
    "PolicyManifestV1",
    "__version__",
]
```
Other modules remain importable by module path, for example
`from keeper_manifest.core import load_manifest`, but they are not Tier 1
unless listed below.
## Tier 1 - Stable API
### `keeper_manifest.__version__`

Signature: `__version__: str`
Parameters: none.
Returns: installed Keeper Manifest package version; source-tree fallback for this release is
`"0.1.0"`.
Raises: none during normal import.
Stability tier: Tier 1 (Stable).
Example:
```python
import keeper_manifest
assert keeper_manifest.__version__.startswith("0.")
```
Mapped Commander subcommand: shim discovery and compatibility checks.
### `keeper_manifest.shim`

Import from `keeper_manifest.api` (preferred) or `keeper_manifest.shim`
(backward-compatible alias).

Signature: `from keeper_manifest import shim`
Parameters: none at import time.
Returns: the stable shim module containing CLI-equivalent Python wrappers.
Raises: import errors if required runtime dependencies are missing.
Stability tier: Tier 1 for the wrappers documented in this section.
Example:
```python
from keeper_manifest import shim
info = shim.shim_info()
```
Mapped Commander subcommand: utility module exposing CLI-equivalent
wrappers (`adopt`, `plan`, `apply`, `diff`, `audit_explain`, `drift_watch`,
`rehearse_report`, `bundle`).
### `keeper_manifest.shim.adopt`

Signature:
```python
def adopt(
    run_dir: str | Path,
    *,
    output: str | Path | None = None,
    dry_run: bool = True,
    auto_approve: bool = False,
    skip_audit_verify: bool = False,
    skip_sha256: bool = False,
    suspect_threshold: int = 0,
    verbose: bool = False,
    require_output_signature: bool = False,
    signature_pubkey: str | Path | None = None,
    signature_pubkey_keeper_record: str | None = None,
    commander_config: str | Path | None = None,
) -> ImportResult: ...
```
Parameters: `run_dir` is a legacy migration output run directory. Other keyword
arguments map directly to `keeper-manifest adopt`.
Returns: `ImportResult` with `exit_code`, `stdout`, `stderr`, `args`, `run_dir`,
`output`, and optional `manifest_yaml`.
Raises: invalid argument, artifact, audit, checksum, signature, and
resource-limit exceptions. Command failures otherwise appear in `exit_code`.
Stability tier: Tier 1 (Stable).
Example:
```python
from pathlib import Path
from keeper_manifest import shim
result = shim.adopt(Path("run"), output=Path("adopted.yaml"))
```

*Legacy aliases were removed in v0.1.0 to unify the core CLI commands under the `adopt` naming.*

### `keeper_manifest.shim.plan`

Signature:
```python
def plan(
    target_state: str | Path,
    *,
    allow_delete: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
) -> Plan: ...
```
Parameters: `target_state` is a Keeper Manifest manifest path. `allow_delete`, `provider`,
and `folder_uid` map to the existing plan path.
Returns: a Keeper Manifest `Plan` object from the core planner.
Raises: schema, reference, provider, capability, and Click context exceptions
raised by the underlying planner.
Stability tier: Tier 1 (Stable).
Example:
```python
from pathlib import Path
from keeper_manifest import shim
plan = shim.plan(Path("target.yaml"), provider="mock")
```
### `keeper_manifest.shim.apply`

Signature:
```python
def apply(
    plan: Plan | str | Path,
    *,
    manifest_path: str | Path | None = None,
    dry_run: bool = True,
    allow_delete: bool = False,
    auto_approve: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
) -> ApplyResult: ...
```
Parameters: `plan` may be a manifest path, or a plan object paired with
`manifest_path`. Keyword arguments map to `keeper-manifest apply`.
Returns: `ApplyResult` with command output, resolved manifest path, and dry-run
status.
Raises: `ValueError` when no manifest path can be resolved. Other command
failures normally appear in `exit_code`.
Stability tier: Tier 1 (Stable).
Example:
```python
from pathlib import Path
from keeper_manifest import shim
result = shim.apply(Path("target.yaml"), dry_run=True, provider="mock")
```
### `keeper_manifest.shim.diff`

Signature:
```python
def diff(
    manifest_path: str | Path,
    *,
    allow_delete: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
) -> ShimCommandResult: ...
```
Parameters: `manifest_path` is a Keeper Manifest manifest. Keyword arguments map to
`keeper-manifest diff` and the inherited provider options.
Returns: `ShimCommandResult` with captured output and exit code. Exit code `2`
means changes are present.
Raises: uncaught Click or command exceptions from the underlying invocation.
Stability tier: Tier 1 (Stable).
Example:
```python
from keeper_manifest import shim
result = shim.diff("target.yaml", allow_delete=True)
```
### `keeper_manifest.shim.audit_explain`

Signature:
```python
def audit_explain(audit_log: Path, *, summary: bool = True) -> AuditExplanation: ...
```
Parameters: `audit_log` is a legacy migration audit log path. `summary` controls
whether the time span is populated.
Returns: `AuditExplanation` with counts, suspicious patterns, and optional time
span.
Raises: audit parser exceptions for malformed, missing, or corrupt audit logs.
Stability tier: Tier 1 (Stable).
Example:
```python
from pathlib import Path
from keeper_manifest import shim
explanation = shim.audit_explain(Path("audit.log"))
```

Deprecated alias: `keeper_manifest.shim.audit(...)` calls `audit_explain(...)` and emits
`DeprecationWarning`. It is scheduled for removal in Keeper Manifest 1.0.
### `keeper_manifest.shim.drift_watch`

Signature:
```python
def drift_watch(
    manifest_paths: Sequence[str | Path],
    *,
    interval: int = 300,
    github_repo: str | None = None,
    github_token: str | None = None,
    pr_base: str = "main",
    dry_run: bool = True,
    slack_webhook: str | None = None,
    slack_channel: str | None = None,
    servicenow_instance: str | None = None,
    servicenow_api_key: str | None = None,
    verbose: bool = False,
) -> ShimCommandResult: ...
```
Parameters mirror `keeper-manifest drift-watch`. Runtime remains gated by
`KEEPER_MANIFEST_PREVIEW=drift-watch`.
Returns: `ShimCommandResult` with captured output and exit code.
Raises: uncaught Click or command exceptions from the underlying invocation.
Stability tier: Tier 1 (Stable).
Example:
```python
from keeper_manifest import shim
result = shim.drift_watch(["manifests/prod.yaml"], interval=300)
```
### `keeper_manifest.shim.rehearse_report`

Signature:
```python
def rehearse_report(
    run_dir: str | Path,
    *,
    output: str | Path | None = None,
    dry_run: bool = False,
    verbose: bool = False,
    output_format: str = "text",
) -> ShimCommandResult: ...
```
Parameters mirror `keeper-manifest rehearse-report`.
Returns: `ShimCommandResult` with text or JUnit output and exit code.
Raises: uncaught Click or command exceptions from the underlying invocation.
Stability tier: Tier 1 (Stable).
Example:
```python
from keeper_manifest import shim
result = shim.rehearse_report("adopt-rehearsal", output_format="junit")
```
### `keeper_manifest.shim.bundle`

Signature:
```python
def bundle(
    manifest_path: str | Path,
    *,
    output_dir: str | Path | None = None,
    dry_run: bool = False,
) -> Bundle: ...
```
Parameters: `manifest_path` is a compliance bundle manifest. `output_dir` and
`dry_run` map to bundle helper behavior.
Returns: `Bundle` with exit code, manifest path, output directory, optional
index path, dry-run flag, and rendered stdout.
Raises: `ValueError` for invalid manifest shapes, plus file and provider
exceptions from bundle helpers.
Stability tier: Tier 1 (Stable).
Example:
```python
from pathlib import Path
from keeper_manifest import shim
bundle = shim.bundle(Path("bundle.yaml"), dry_run=True)
```
### `keeper_manifest.shim.shim_info`

Signature:
```python
def shim_info(output_contract_version: str | None = None) -> dict[str, Any]: ...
```
Parameters: optional legacy migration output-contract version.
Returns: JSON-serializable descriptor with shim version, Keeper Manifest version, supported
verbs, verb descriptors, output contract versions, negotiated contract version,
and signature backends.
Raises: `ValueError` for unsupported output-contract versions.
Stability tier: Tier 1 utility for capability discovery. It is not one of the
eight CLI-equivalent shim wrappers.
Example:
```python
from keeper_manifest import shim
descriptor = shim.shim_info("1.0")
```
Mapped Commander subcommand: compatibility probing utility.
### `keeper_manifest.shim.verify`

Signature:
```python
def verify(
    run_dir: str | Path,
    *,
    strict: bool = False,
    require_output_signature: bool = False,
    signature_pubkey: str | Path | None = None,
    signature_pubkey_keeper_record: str | None = None,
) -> VerifyResult: ...
```
Parameters: `run_dir` plus verifier flags matching `keeper-manifest verify`.
Returns: `VerifyResult`.
Raises: verifier exceptions, with command-level failures normally represented by
`exit_code`.
Stability tier: Tier 1 utility; not one of the eight CLI-equivalent shim wrappers.
Example:
```python
from pathlib import Path
from keeper_manifest import shim
result = shim.verify(Path("adopt-run"), strict=True)
```
Mapped Commander subcommand: none in the eight CLI-equivalent wrappers.
### `keeper_manifest.shim.discover`

Signature:
```python
def discover(
    *,
    output: str | Path,
    provider: str | None = None,
    input_path: str | Path | None = None,
    name: str | None = None,
    folder_uid: str | None = None,
) -> ShimCommandResult: ...
```
Parameters mirror `keeper-manifest discover`.
Returns: `ShimCommandResult`.
Raises: uncaught Click or command exceptions from the underlying invocation.
Stability tier: Tier 1 utility; not one of the eight CLI-equivalent shim wrappers.
Example:
```python
from keeper_manifest import shim
result = shim.discover(output="discovered.yaml", provider="mock", input_path="project.json")
```
Mapped Commander subcommand: none in the eight CLI-equivalent wrappers.
## Tier 1 Manifest Schemas
### `keeper_manifest.VaultManifestV1`

Signature: `VaultManifestV1.model_validate(obj: Any) -> VaultManifestV1`
Parameters: `keeper-vault.v1` data with records, shared folders, record types,
attachments, and KeeperFill fields.
Returns: typed vault manifest model.
Raises: Pydantic validation errors and Keeper Manifest schema errors for invalid or
unsupported record shapes.
Stability tier: Tier 1 (Stable).
Example:
```python
import keeper_manifest
manifest = keeper_manifest.VaultManifestV1.model_validate({"schema": "keeper-vault.v1"})
```
Mapped Commander subcommand: adopt, plan, apply, and diff.
### `keeper_manifest.SharingManifestV1`

Signature: `SharingManifestV1.model_validate(obj: Any) -> SharingManifestV1`
Parameters: `keeper-vault-sharing.v1` data with folders, shared folders, record
shares, and folder shares.
Returns: typed sharing manifest model.
Raises: Pydantic validation errors and Keeper Manifest reference errors.
Stability tier: Tier 1 (Stable).
Example:
```python
import keeper_manifest
manifest = keeper_manifest.SharingManifestV1.model_validate({"schema": "keeper-vault-sharing.v1"})
```
Mapped Commander subcommand: adopt, plan, apply, and diff.
### `keeper_manifest.KsmManifestV1`

Signature: `KsmManifestV1.model_validate(obj: Any) -> KsmManifestV1`
Parameters: `keeper-ksm.v1` data with apps, tokens, clients, record shares, and
config outputs.
Returns: typed KSM manifest model.
Raises: Pydantic validation errors and Keeper Manifest validation errors for duplicate refs
or invalid KSM relationships.
Stability tier: Tier 1 (Stable).
Example:
```python
import keeper_manifest
manifest = keeper_manifest.KsmManifestV1.model_validate({"schema": "keeper-ksm.v1"})
```
Mapped Commander subcommand: applies when KSM state is represented declaratively
and exercised through `adopt`, `plan`, `apply`, or `diff`.
### `keeper_manifest.PolicyManifestV1`

Signature: `PolicyManifestV1(*, name: str, ...) -> PolicyManifestV1`
Parameters: `keeper-policy.v1` fields including `name`, manager, password
policies, sharing policies, two-factor policies, IP allowlist policies, session
timeout policies, and audit policies.
Returns: typed policy manifest dataclass.
Raises: dataclass construction errors and policy loader validation errors.
Stability tier: Tier 1 (Stable).
Example:
```python
import keeper_manifest
manifest = keeper_manifest.PolicyManifestV1(name="baseline")
```
Mapped Commander subcommand: applies when policy state is represented declaratively
and exercised through `adopt`, `plan`, `apply`, or `diff`.
## Tier 2 - Best-effort API

Tier 2 modules remain importable but are not Tier 1. Their public shape may
change between minor releases; downstream code that imports them should
consult `CHANGELOG.md` on upgrade and prefer Tier 1 wrappers when one exists.

Representative Tier 2 modules:

| Domain | Module |
| --- | --- |
| `terraform` | `keeper_manifest.core.models_terraform` |
| `k8s_eso` | `keeper_manifest.core.models_k8s_eso` |
| `epm` | `keeper_manifest.core.models_epm` |
| `pam`, `privileged_access`, `tunnel` | various under `keeper_manifest.core` |
| `msp` | `keeper_manifest.core.msp_models` |
| `cspm` | `keeper_manifest.core.models_cspm` |
| `cmmc` | `keeper_manifest.core.models_cmmc` |
| `siem` | `keeper_manifest.core.models_siem` |
| `scim` | `keeper_manifest.core.models_scim` |
| `enterprise` | `keeper_manifest.core.models_enterprise` |
| `pqc` | `keeper_manifest.core.models_pqc` |
| `ai_act`, `ai_policy`, `ai_agent`, `agent_kit` | various under `keeper_manifest.core` |
| `mcp_allowlist`, `mcp_secrets_binding` | `keeper_manifest.core.models_mcp_allowlist`, `keeper_manifest.core.models_mcp` |
| `nhi` | `keeper_manifest.core.models_nhi` |
| `dora` | `keeper_manifest.core.models_dora` |
| `spiffe` | `keeper_manifest.core.models_spiffe` |
| `slack_gate`, `itsm_gate`, `workflow_gate` | various under `keeper_manifest.core` |
| `evidence_stream`, `secret_scanner`, `trust_chain` | various under `keeper_manifest.core` |
| `keeper_drive`, `cloud_jit`, `pipeline_env`, `connection_profile`, `db_access`, `gateway_ha`, `saas_rotation` | various under `keeper_manifest.core` |

Example:
```python
from keeper_manifest.core import load_manifest
from keeper_manifest.core.models_terraform import TerraformIntegrationManifestV1
```

Production code that depends on Tier 2 modules should pin the Keeper Manifest
release exactly and exercise the imported symbols through tests.
## Tier 3 - Internal

The following surfaces are internal:

- Anything starting with `_`.
- `keeper_manifest._internal/*`, if present.
- All test code under `tests/`.
- Provider classes and modules under `keeper_manifest.providers.*`.
- CLI implementation helpers under `keeper_manifest.cli.*` unless wrapped by `keeper_manifest.shim`.
- The sibling [`keeper-manifest-mcp-server`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/README.md)
  distribution is governed by its own contract; the `mcp serve` launcher in
  this CLI is a thin handoff to that package.
- The sibling [`keeper-manifest-webui`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-webui/README.md)
  distribution owns the local inspector launched by `keeper-manifest webui`.
- The sibling
  [`keeper-manifest-drift-watch`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-drift-watch/README.md)
  distribution owns the drift-detection daemon launched by
  `keeper-manifest drift-watch`.
- Generated caches, local harness output, and build artifacts.

Provider classes are implementation details. Tier 1 consumers should call
shim wrappers instead of constructing providers directly.

## Sibling distributions

The optional sibling packages are distributed beside the main package:

- [`keeper-manifest-mcp-server`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/README.md)
- [`keeper-manifest-webui`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-webui/README.md)
- [`keeper-manifest-drift-watch`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-drift-watch/README.md)

Their public surfaces are governed by their own package contracts, not this
Keeper Manifest library API.
## Consumer Rules

Downstream code that depends on the Tier 1 surface should:

- Pin Keeper Manifest to a tagged release.
- Import only `keeper_manifest.__all__` names and documented `keeper_manifest.shim` wrappers.
- Use the eight CLI-equivalent wrappers when invoking the CLI surface from
  Python: `adopt`, `plan`, `apply`, `diff`, `audit_explain`, `drift_watch`,
  `rehearse_report`, and `bundle`.
- Treat `verify` and `discover` as Tier 1 utilities outside the eight
  CLI-equivalent wrappers.
- Probe with `shim_info()` before assuming optional output-contract support.
- Treat nonzero `ShimCommandResult.exit_code` as command result data.

Tier 2 consumers may continue importing wider modules under the
understanding that those APIs may change between minor releases.
## Change Policy

Tier 1 changes follow `SEMVER.md`:

- Patch releases do not add, remove, rename, or change Tier 1 signatures.
- Minor releases may add backward-compatible Tier 1 names or optional
  parameters.
- Breaking Tier 1 changes require deprecation in a prior minor release and a
  major release to remove or replace.

Tier 2 changes may happen in minor releases and should be documented in
`CHANGELOG.md`.

Tier 3 changes may happen at any time when Tier 1 behavior remains intact.

## Stability Guarantees

The Tier 1 API surface is locked behind
`tests/test_api_stability_tier1.py`. Any change that breaks the snapshot tests
requires:

1. Major version bump (per `SEMVER.md`).
2. Migration note in `CHANGELOG.md`.
3. Notification to upstream Keeper migration tooling and Commander downstream maintainers.

Tier 2 (standalone-only) symbols may evolve without major bumps.
