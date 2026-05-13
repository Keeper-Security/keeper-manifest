# keeper-migrate shim design

Status: design accepted, implementation available.
Owner: Keeper Manifest.

## 1. Background

Two integration models exist for the relationship between Keeper Manifest and a possible upstream Keeper migration tool. **Model A** would put Keeper Manifest functionality inside the migration tool itself. **Model B** keeps the two tools as separate executables joined by `OUTPUT_CONTRACT`. Earlier rounds of work produced Model B assets: importer code, verifier code, drift checks, signature design, and fixtures.

**Hybrid Option 3** is the chosen path. It:

- Keeps those Model B assets.
- Keeps Keeper Manifest in its own repository.
- Keeps Keeper Manifest on its own release cycle.
- Keeps the standalone `keeper-manifest` executable.
- Adds a shim layer for migration-tool discovery and invocation.

The migration-tool side publishes a Commander PR first if it ever ships. The Keeper Manifest side publishes its shim compatibility path independently. The shim is additive.

It must not break standalone Keeper Manifest.
It must not break OUTPUT_CONTRACT v1.0 or v1.1.
It must not invalidate v1.2 signed-output design.
It must not promote Library-provider to live default.
It must not require migration-tool repository edits in this Keeper Manifest-side round.

## 2. Goals

Expose Keeper Manifest capabilities in a form that an upstream `keeper-migrate` can embed.
Preserve the existing two-tool workflow.
Allow subprocess integration first.
Allow Python library integration second.
Make capability discovery machine-readable.
Make version compatibility explicit.
Preserve existing Keeper Manifest exit codes.
Preserve existing Keeper Manifest safety defaults.
Preserve dry-run paths for offline tests.
Preserve run-dir integrity checks before consumption.
Preserve signed-output compatibility when v1.2 is enabled.
Avoid a reverse dependency from Keeper Manifest to keeperCMD internals.
Avoid assuming a final `keeper-migrate` command spelling.
Avoid requiring Keeper credentials for descriptor discovery.

## 3. Non-goals

This design does not publish a Keeper Manifest release.
This design does not modify keeperCMD.
This design does not replace OUTPUT_CONTRACT.
This design does not delete `keeper-manifest import-from-keepercmd`.
This design does not promote Library-provider provider code.
This design does not decide a final UX for any upstream wrapper.
This design does not require the upstream side to rewrite earlier work.
This design does not make minisign mandatory by default.

## 4. Operator UX

Standalone Keeper Manifest users keep using `keeper-manifest`.
Standalone Keeper Manifest users keep `keeper-manifest import-from-keepercmd`.
Standalone Keeper Manifest users keep `keeper-manifest plan`.
Standalone Keeper Manifest users keep `keeper-manifest apply`.
Standalone Keeper Manifest users keep `keeper-manifest verify`.
Standalone Keeper Manifest users keep `keeper-manifest audit explain`.
An upstream `keeper-migrate` would expose Keeper-Manifest-backed subcommands.
Such users should not need to know the Keeper Manifest executable path.
Such users should get the same exit semantics as standalone Keeper Manifest.
The wrapper should not downgrade hard failures into warnings.
The wrapper should not write markers unless the operator chooses a mutating path.
The wrapper should not hide signature verification failures.
The wrapper should not skip integrity checks by default.

## 5. Verb mapping

A future upstream wrapper may pick its own command spellings (for example
`keeper-migrate adopt-via-keeper-manifest`, `keeper-migrate keeper-manifest-plan`,
or shorter names). The Keeper Manifest shim does not force spelling; it
describes verbs. An upstream tool maps its subcommands onto those verbs.

| Upstream subcommand example | Shim verb |
| --- | --- |
| `adopt-via-keeper-manifest` | `adopt` |
| `keeper-manifest-plan` | `plan` |
| `keeper-manifest-apply` | `apply` |
| `keeper-manifest-diff` | `diff` |
| `audit-explain` | `audit_explain` |
| `drift-watch` | `drift_watch` |
| `rehearse-report` | `rehearse_report` |
| `bundle` | `bundle` |
| `verify` | `verify` (standalone-only) |
| `discover` | `discover` (standalone-only) |

## 6. Discovery command

Keeper Manifest exposes `keeper-manifest shim-info`.
`keeper-manifest shim-info` prints JSON to stdout.
`keeper-manifest shim-info` does not require Keeper credentials.
`keeper-manifest shim-info` does not read a run-dir.
`keeper-manifest shim-info` does not mutate state.
`keeper-manifest shim-info` is safe during a downstream tool's startup.
`keeper-manifest shim-info` is safe during a downstream tool's help generation.
`keeper-manifest shim-info` is safe in CI.
The descriptor includes `shim_contract_version`.
The descriptor includes `keeper_manifest_version`.
The descriptor includes `supported_verbs`.
The descriptor includes a `verbs` object keyed by verb.
Each verb includes `cli_signature`.
Each verb includes `library_signature`.
Each verb includes `contract_inputs`.
Each verb includes `contract_outputs`.
Each verb includes `is_idempotent`.
Each verb includes `requires_keeper_session`.
Each verb may include `keeper_session_mode` for conditional cases.
Each verb includes `migrate_subset`.
Each verb includes `standalone_only`.
The descriptor includes `output_contract_versions_supported`.
The descriptor includes `negotiated_output_contract_version`.
The descriptor includes `signature_backends`.

## 7. Descriptor values

The current shim contract version is `1.0`.
The supported OUTPUT_CONTRACT versions are `1.0`, `1.1`, and `1.2-draft`.
The supported signature backend list is `minisign`.
The descriptor exposes ten verbs.
The eight `migrate_subset` verbs are `adopt`, `plan`, `apply`, `diff`, `audit_explain`, `drift_watch`, `rehearse_report`, and `bundle`.
The standalone-only verbs are `verify` and `discover`.
A downstream tool must ignore unknown descriptor fields.
A downstream tool must fail closed on unknown required verbs.
A downstream tool should prefer the descriptor over hard-coded assumptions.
A downstream tool should cache descriptor data only for one process lifetime.
A downstream tool should surface the Keeper Manifest version in diagnostics.
A downstream tool should log the negotiated OUTPUT_CONTRACT version in verbose mode.

## 8. Subprocess interface

The subprocess interface is the first compatibility layer.
It uses the existing Keeper Manifest CLI.
The wrapper calls `keeper-manifest import-from-keepercmd RUN_DIR`.
The wrapper calls `keeper-manifest plan MANIFEST`.
The wrapper calls `keeper-manifest apply MANIFEST`.
The wrapper calls `keeper-manifest diff MANIFEST`.
The wrapper calls `keeper-manifest audit explain AUDIT_LOG`.
The wrapper calls `keeper-manifest drift-watch MANIFEST...` when drift monitoring is needed.
The wrapper calls `keeper-manifest rehearse-report RUN_DIR`.
The wrapper calls `keeper-manifest bundle MANIFEST`.
The wrapper may call `keeper-manifest verify RUN_DIR` for standalone Keeper Manifest verification.
The wrapper may call `keeper-manifest discover` for standalone Keeper Manifest discovery.
The wrapper passes arguments explicitly.
The wrapper must not pass raw user-controlled text through a shell.
The wrapper must preserve stdout.
The wrapper must preserve stderr.
The wrapper must preserve exit code.
The wrapper should set cwd deliberately.
The wrapper should pass environment variables deliberately.
The wrapper should not inject Keeper secrets into command-line arguments.
The wrapper should keep dry-run as the first test path.
The wrapper should require explicit operator intent for mutation.

## 9. Library interface

The library interface is the second compatibility layer.
It is exposed as `from keeper_manifest import shim` or `import keeper_manifest.shim`.
The function `adopt` wraps `keeper-manifest import-from-keepercmd`.
The function `import_from_keepercmd` remains as a deprecated alias until Keeper Manifest 1.0.
The function `plan` wraps existing Keeper Manifest plan construction.
The function `apply` wraps existing Keeper Manifest apply behavior.
The function `diff` wraps `keeper-manifest diff`.
The function `audit_explain` wraps audit-chain parsing.
The function `audit` remains as a deprecated alias until Keeper Manifest 1.0.
The function `drift_watch` wraps `keeper-manifest drift-watch`.
The function `rehearse_report` wraps `keeper-manifest rehearse-report`.
The function `bundle` wraps compliance bundle generation.
The function `shim_info` returns the same descriptor as `keeper-manifest shim-info`.
The standalone-only function `verify` wraps `keeper-manifest verify`.
The standalone-only function `discover` wraps `keeper-manifest discover`.
The library returns typed dataclasses for command-capture paths.
The library returns the core `Plan` object for plan construction.
The library keeps docstrings and type hints on public functions.
The library avoids importing keeperCMD.
The library avoids assuming downstream-tool internals.
The library can be imported without Keeper credentials.

## 10. Verb contract table

`adopt` input is a keeperCMD run-dir.
`adopt` output is Keeper Manifest manifest YAML plus adoption report.
`plan` input is a Keeper Manifest manifest path.
`plan` output is a `keeper_manifest.core.planner.Plan`.
`apply` input is a Keeper Manifest manifest path or Plan plus manifest path.
`apply` output is captured apply output plus exit code.
`diff` input is a Keeper Manifest manifest path.
`diff` output is field-level diff text plus exit code.
`audit_explain` input is a keeperCMD `audit.log`.
`audit_explain` output is audit-chain summary data.
`drift_watch` input is one or more Keeper Manifest manifests.
`drift_watch` output is drift report text plus exit code.
`rehearse_report` input is a keeperCMD rehearsal run-dir.
`rehearse_report` output is a drift report or JUnit XML plus exit code.
`bundle` input is a `compliance-bundle.v1` manifest.
`bundle` output is preview text or `bundle-index.json`.
`verify` input is a keeperCMD run-dir; standalone-only.
`verify` output is integrity check output plus exit code.
`discover` input is provider-specific discovery options; standalone-only.
`discover` output is a discovered manifest skeleton.

## 11. Run-dir compatibility

The run-dir must include `inventory.json`.
The run-dir must include `manifest.csv`.
The run-dir should include `audit.log`.
The run-dir should include `SHA256SUMS.txt`.
The run-dir should include `manifest.csv.sha256` for v1.1.
The run-dir may include `SHA256SUMS.txt.minisig` for v1.2-draft.
The run-dir may use `records_export`.
The run-dir may use legacy `records-export`.
`records_export` remains canonical.
`records-export` remains a compatibility synonym.
The importer continues to verify contract version before consumption.
The importer continues to fail closed on unsupported contract versions.

## 12. Version compatibility

The shim contract version is independent of the Keeper Manifest package version.
Patch Keeper Manifest releases may add descriptor fields.
Patch Keeper Manifest releases must not remove existing descriptor fields.
Minor Keeper Manifest releases may add verbs.
Minor Keeper Manifest releases may add optional arguments.
Major Keeper Manifest releases may break shim contract compatibility.
Breaking shim changes require a new shim contract version.
Downstream consumers should accept tested `1.x` shim contracts.
Downstream consumers should reject unknown major shim versions.
OUTPUT_CONTRACT `1.0` remains supported.
OUTPUT_CONTRACT `1.1` remains supported.
OUTPUT_CONTRACT `1.2-draft` remains advertised but opt-in.
Unsupported requested versions fail with exit code 2 in CLI mode.
Unsupported requested versions raise `ValueError` in library mode.

## 13. Capability negotiation

The descriptor is the negotiation primitive.
Downstream callers read `supported_verbs`.
Downstream callers check whether a desired verb is present.
Downstream callers check `shim_contract_version`.
Downstream callers check `output_contract_versions_supported`.
Downstream callers check `signature_backends` before enabling strict signing.
Downstream callers check whether a verb requires a Keeper session.
Downstream callers choose subprocess mode or library mode.
Downstream callers may start with subprocess mode.
Downstream callers may move to library mode after dependency pinning is settled.
Downstream callers should not require both modes at once.
Keeper Manifest must keep both modes working.

## 14. Error handling

Keeper Manifest exit code 0 remains success.
Keeper Manifest exit code 1 remains unexpected error.
Keeper Manifest exit code 2 remains schema invalid or changes present depending on command.
Keeper Manifest exit code 3 remains reference error.
Keeper Manifest exit code 4 remains conflict.
Keeper Manifest exit code 5 remains provider or capability error.
The shim does not remap these numbers.
The shim does not downgrade verification failures.
The shim does not ignore audit-chain corruption.
The shim does not ignore signature failures.
The shim does not retry mutating operations automatically.
Downstream callers should print Keeper Manifest stderr when Keeper Manifest fails.
Downstream callers should keep Keeper Manifest stdout available in verbose logs.

## 15. Security posture

Descriptor discovery is read-only.
Descriptor discovery does not need Keeper credentials.
Import dry-run is read-only against run-dir artifacts.
Import mutation writes ownership markers and needs a Keeper session.
Plan with mock provider is offline.
Plan with commander provider needs a Keeper session.
Apply with mock provider is offline simulation.
Apply with commander provider is mutating.
Verify is offline unless Keeper public-key lookup is requested.
Audit explain is offline.
Bundle dry-run is offline.
Bundle report collection needs Commander.
Strict output signatures use minisign.
The signed-output design remains additive.
The shim must not pass secrets through argv.
The shim must not create shell-injection surfaces.

## 16. Test strategy

Unit tests cover descriptor shape.
Unit tests cover CLI JSON emission.
Unit tests cover unsupported negotiation failure.
Unit tests cover library import preview.
Unit tests cover library verify.
Unit tests cover library audit explain.
Unit tests cover library plan.
Unit tests cover library apply dry-run.
Unit tests cover bundle dry-run.
Integration tests cover subprocess `shim-info`.
Integration tests cover subprocess `import-from-keepercmd`.
Integration tests cover library `adopt`.
Integration tests compare subprocess and library manifest output.
Integration tests cover old OUTPUT_CONTRACT version negotiation.
Integration tests cover subprocess and library verify parity.

## 17. Decision summary

Hybrid Option 3 is the chosen answer.
Keeper Manifest remains separate.
Keeper Manifest remains releasable on its own cadence.
A future upstream wrapper would become the preferred operator surface for users who already use the migration tool.
Standalone Keeper Manifest remains supported.
OUTPUT_CONTRACT remains supported.
The shim is additive.
The descriptor is the compatibility handshake.
The subprocess surface is stable now.
The library surface is available now.

## 18. Implementation notes

The shim avoids `click.testing.CliRunner`. Library wrappers call Click command callbacks
or public planner helpers directly with typed Python parameters. The shim still captures
stdout, stderr, and exit code for command-shaped results, but it does not depend on
Click's test harness or synthetic argv parsing.

`keeper_manifest.cli.main.dispatch_main` and `keeper_manifest.cli.main.build_plan` are
public in-process helpers with signature tests. Maintainer reference aliases remain
for compatibility, but the shim does not depend on controlled `_dispatch_main` or
`_build_plan` names.

Descriptors include `migrate_subset` and `standalone_only`. `verify` and `discover`
set `migrate_subset=false` and `standalone_only=true`. The other eight verbs set
`migrate_subset=true` and `standalone_only=false`. Descriptors also carry
`click_params`; tests compare those values with the actual Click command objects to
catch signature drift.
