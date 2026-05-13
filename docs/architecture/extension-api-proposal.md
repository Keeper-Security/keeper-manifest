# Extension API Proposal

Status: design draft only. No implementation is authorized by this document.

## Goals

Let external packages extend Keeper Manifest without monkeypatching core modules, while
keeping default behavior deterministic, offline-friendly, semver-checkable, and
safe. The first useful target is custom read-only verification.

## Non-Goals

No live default provider switch, Library-provider promotion, plugin marketplace,
auto-install, arbitrary manifest code execution, network sandbox, or stable ABI
for controlled helper modules.

## Reference Systems

pytest:

- pytest discovers installed third-party plugins through package entry points
  under the `pytest11` group.
- pytest calls hook functions through a plugin manager and lets multiple
  plugins implement the same hook.
- Reference: https://docs.pytest.org/en/stable/how-to/writing_plugins.html

Sphinx:

- Sphinx extensions expose a `setup(app)` function.
- Extensions register behavior by calling methods such as `app.connect()` for
  event callbacks.
- Reference: https://www.sphinx-doc.org/en/master/extdev/event_callbacks.html

Keeper Manifest should borrow both patterns:

- entry points for discovery
- explicit hook specs for behavior
- a setup/registration object for declarative capabilities

## Proposed Package Entry Point

Entry point group:

```toml
[project.entry-points."keeper_manifest.plugins"]
acme_keeper = "acme_keeper_manifest_plugin"
```

Plugin module contract:

```python
def setup(registry: KeeperManifestPluginRegistry) -> KeeperManifestPluginMetadata:
    ...
```

Required metadata:

```python
@dataclass(frozen=True)
class KeeperManifestPluginMetadata:
    name: str
    version: str
    keeper_manifest_api: str
    capabilities: tuple[str, ...]
```

`keeper_manifest_api` uses a compatibility range:

```text
>=1,<2
```

The first public API generation should be `1`, independent of the package
version `2.20.0`.

## Discovery Modes

Default mode:

- no third-party plugins are loaded
- packaged Keeper Manifest behavior only

Explicit loading modes:

```bash
keeper-manifest --plugins auto validate manifest.yaml
keeper-manifest --plugin acme_keeper validate manifest.yaml
KEEPER_MANIFEST_PLUGINS=acme_keeper,custom_verifier keeper-manifest verify run-dir --strict
```

Recommended precedence:

1. CLI `--no-plugins`.
2. CLI `--plugin`.
3. CLI `--plugins auto`.
4. environment/config.
5. default disabled state.

## Plugin Registry

Registry responsibilities:

- register hook implementations
- register custom manifest families
- register custom verifiers
- register custom renderers
- expose plugin metadata
- enforce compatibility ranges
- reject unknown capabilities

Sketch:

```python
class KeeperManifestPluginRegistry:
    def register_manifest_family(self, spec: ManifestFamilySpec) -> None: ...
    def register_verifier(self, spec: VerifierSpec) -> None: ...
    def register_hook(self, hook_name: str, fn: Callable[..., Any]) -> None: ...
    def register_renderer(self, spec: RendererSpec) -> None: ...
```

The registry must be append-only after setup completes.

Runtime code should receive an immutable `PluginManager`.

## Hook Model

Hooks must be explicit.

No plugin should receive arbitrary access to internal objects unless a hook spec
declares that object type.

Hook categories:

- import hooks
- verification hooks
- manifest hooks
- render hooks
- policy hooks

Hook return style:

- hooks should return structured result objects
- hooks should not mutate inputs in place
- hooks may return replacement documents only where the hook name says so

## Hook: pre-import

Name:

```text
keepercmd.pre_import
```

Called before `keeper-manifest import-from-keepercmd` reads record-export rows.

Input:

```python
PreImportContext(
    run_dir: Path,
    contract_version: str,
    strict: bool,
    manifest_rows: tuple[Mapping[str, str], ...],
)
```

Policy:

- read-only; no marker writes, Commander login, or network by default
- returns `HookResult(warnings, errors, annotations)`

Use cases:

- detect vendor-specific artifact hints
- verify an out-of-band signature
- add warnings to the adoption report

## Hook: custom verifier

Name:

```text
verify.custom
```

Called by `keeper-manifest verify`.

Input:

```python
VerifierContext(
    run_dir: Path,
    strict: bool,
    known_artifacts: Mapping[str, Path],
)
```

Output:

```python
VerifierResult(
    name: str,
    passed: bool,
    severity: Literal["info", "warning", "error"],
    message: str,
    evidence: Mapping[str, JsonValue],
)
```

Use cases:

- minisign or Sigstore output-signature verification
- enterprise-local checksum manifests
- custom audit-log event policies

## Future Hooks

Later phases can add manifest-family registration, renderer registration, and
post-import report hooks. These are deliberately out of the first slice because
they can affect planning output or write files. If added, they should follow the
same pattern: typed context object, structured result object, no input mutation,
and explicit permissions.

## Permissions

Every plugin declares permissions:

```toml
[tool.keeper_manifest.plugin]
permissions = ["read_run_dir", "write_reports"]
```

Initial permission set:

- `read_manifest`
- `read_run_dir`
- `read_packaged_schema`
- `write_reports`
- `network`
- `commander_session`
- `write_keeper`

Default allowed permissions:

- `read_manifest`
- `read_run_dir`
- `read_packaged_schema`

Dangerous permissions:

- `network`
- `commander_session`
- `write_keeper`

Dangerous permissions require both:

- plugin config allowlist
- command-line confirmation or CI config opt-in

## Sandbox Model

Phase 1:

- policy checks only
- no process isolation
- no import-time sandbox

Phase 2:

- optional subprocess plugin runner
- JSON-RPC request/response boundary
- timeout per hook
- maximum response bytes
- no inherited environment except allowlisted variables

The initial API must be designed so Phase 2 can move hooks out of process
without changing hook payload schemas.

## Determinism Rules

Plugins must not affect default behavior unless loaded.

Loaded plugin ordering:

1. packaged Keeper Manifest hooks
2. config-listed plugins in order
3. CLI-listed plugins in order
4. auto-discovered plugins sorted by normalized name

When multiple plugins return errors:

- collect all errors
- render deterministic order
- exit with the highest severity

No hook should read wall-clock time unless the context provides it.

## Versioning Strategy

Separate versions:

- Keeper Manifest package version: `2.20.0`, etc.
- Keeper Manifest extension API version: `1`, `2`, etc.
- Plugin package version: plugin-owned

Compatibility rules:

- Keeper Manifest loads a plugin only when `plugin.keeper_manifest_api` matches the active API range.
- Additive hook context fields are minor-compatible.
- Removing or renaming hook fields requires a new extension API major.
- New hooks are additive.
- Changing default plugin loading behavior is breaking.

## Backward Compatibility Policy

Stable: entry point group name, `setup(registry)` call shape, metadata fields,
hook names, context fields, and result fields.

Not stable: controlled registry implementation, plugin loading internals, order of
same-severity diagnostics, and `experimental.*` hook names.

Deprecation:

- one minor release warning before removing a hook from an active API major
- no silent behavior changes in verifier severity
- document every deprecation in `docs/api/stability.md`

## Auditability

Add one inspection command:

```bash
keeper-manifest plugins list --json
```

The command should return plugin name, package version, API range, loaded state,
permissions, and entry point. `keeper-manifest verify` and `keeper-manifest import-from-keepercmd`
should include loaded plugin names in verbose output and structured logs.

## Error Handling

Plugin exceptions become structured plugin errors:

```python
PluginError(
    plugin="acme_keeper",
    hook="verify.custom",
    reason="RuntimeError: failed to parse policy",
)
```

Default:

- verifier hook error means verification fails
- render hook error means command fails unless an alternate renderer succeeds
- post-import report hook error is warning unless `--strict-plugins` is set

## Security Model

Threats:

- malicious plugin reads Keeper config
- plugin exfiltrates run-dir data
- plugin writes forged reports
- plugin changes import decisions
- plugin hides failed verification

Controls: default no plugin loading; explicit permissions; opt-in dangerous
permissions; structured loaded-plugin logs; additive verifier results; core
integrity checks always run; output size limits; hook timeouts.

## Rollout Plan

Phase A: define dataclasses and registry, with tests and no auto-discovery.

Phase B: add named plugin loading, `keeper-manifest plugins list`, and the custom verifier
hook to `keeper-manifest verify`.

Phase C: evaluate manifest-family/render hooks and subprocess sandboxing.

## Open Questions

1. Should plugin loading be allowed in `keeper-manifest apply` at all?
2. Should `write_keeper` exist, or should mutating extensions be separate
   provider packages only?
3. Should Keeper-owned plugins get reserved namespace privileges?
4. Should plugin metadata require a signed distribution digest?
5. Should CI mode default to `--no-plugins` even when config lists plugins?

## Recommendation

Start with custom verifiers only.

- `keeper-manifest verify` is read-only, signature backend work needs an extension point,
  verifier results are additive, the first sandbox can be minimal, and Library-provider
  provider promotion is unaffected.

Do not add mutating hooks until the verifier API has available and survived one
minor release.
