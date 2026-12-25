---
description: Plain-language definitions for Keeper Manifest terms.
---

# Glossary

* **Manifest** - a YAML or JSON file that declares the Keeper state you want.
* **Provider** - the backend Keeper Manifest runs against, such as `mock`, `commander`, or `service`.
* **Plan** - a preview of the exact changes Keeper Manifest would make.
* **Apply** - the step that executes the approved plan against a live target.
* **Ownership marker** - records which manifest owns an object: a custom field on records, or a private note for folders, shares, KSM applications, enterprise objects, and managed companies; it enforces **no marker, no edit**; `import` adds it to bring an existing object under management; removing management removes the marker.
* `uid_ref` - a stable manifest-side identifier used to connect resources across files and families.
* **Family / schema** - the manifest type named by `schema:`, such as `keeper-vault.v1` or `pam-environment.v1`.
* **KSM app** - a Keeper Secrets Manager application that reads shared records at runtime.
* **Commander** - Keeper's CLI and SDK backend that Keeper Manifest uses for live changes.
* **Service Mode** - a long-lived Commander daemon that Keeper Manifest reaches through the `service` provider.
* **Node** - a folder-like branch in the Keeper enterprise tree used to organize users and roles.
* **Sealed field** - a field that carries a one-time secret value and requires explicit acknowledgment before apply.
* **MSP / managed company** - a parent-provider model where one MSP tenant manages separate customer companies.

## Extended reference

The terms below are maintainer-oriented backup definitions.

## Audit log

- A newline-delimited JSON file named `audit.log`.
- In legacy migration run-dirs, each non-blank line is one event.
- Each event carries `prev_hash` and `signature` fields.
- `prev_hash` points to the SHA256 hash of the previous raw line.
- `signature` is currently the SHA256 digest of the event without `signature`.
- Keeper Manifest verifies this chain before adopting legacy migration artifacts.
- A corrupt chain raises `AuditChainCorrupt`.
- Operators can inspect a log with `keeper-manifest audit explain run-dir/audit.log`.
- Audit logs provide local tamper evidence.
- Audit logs do not prove producer identity by themselves.
- Whole-run-dir origin proof is planned through detached signatures.
- Related terms: sigchain, run-dir, fail-closed.

## Commander

- Keeper Commander is Keeper's CLI and Python automation toolkit.
- Keeper Manifest uses the Commander pin in `pyproject.toml`; run `keeper-manifest doctor` to inspect the installed runtime version.
- Some Keeper Manifest provider paths call Commander through subprocess wrappers.
- Some provider paths use Commander Python APIs where stable enough.
- Commander is the bridge from local Keeper Manifest intent to Keeper backend behavior.
- Keeper Manifest does not reimplement Keeper backend protocols.
- Commander subprocess calls must use structured argv.
- Commander subprocess calls must not use `shell=True`.
- Commander subprocess calls need bounded timeout and redaction.
- Library-provider is the effort to use more direct Commander library calls.
- Commander capability probes replace coarse version assumptions where possible.
- Related terms: Commander baseline, Library-provider, KSM.

## Custom record type

- A Keeper record type defined outside Keeper Manifest's built-in standard record set.
- Custom types can appear in legacy migration outputs.
- Keeper Manifest preserves custom type names instead of collapsing every unknown type.
- When connected to Commander, Keeper Manifest can resolve custom type field definitions.
- When offline, Keeper Manifest emits empty field definitions with clear comments.
- Custom types must not bypass PAM blocked-type rules.
- Custom type support is important for real tenant onboarding.
- Custom type fields are still subject to manifest validation.
- Unknown does not mean trusted.
- Unknown does not mean unsupported if the family allows custom names.
- Review generated manifests before applying custom-type changes.
- Related terms: record, vault, manifest.

## Drift

- Drift is the difference between desired manifest state and live Keeper state.
- `keeper-manifest plan` and `keeper-manifest diff` surface drift as change rows.
- Clean state means the selected provider sees no actionable difference.
- Drift can be benign, expected, or a policy violation.
- Keeper Manifest treats conflicts differently from ordinary create/update/delete rows.
- Drift-watch tooling is preview-gated.
- Rehearsal reports are planned to summarize migration drift over time.
- Drift detection depends on provider fidelity.
- Mock-provider drift is useful for CI but not live proof.
- Live drift should be reviewed before apply.
- Drift is not automatically repaired without explicit apply.
- Related terms: manifest, Commander baseline, run-dir.

## Fail-closed

- Fail-closed means ambiguous or corrupt input stops the workflow.
- It is the default posture for legacy migration adopt integrity checks.
- A bad audit chain fails before adoption.
- A bad `manifest.csv.sha256` sidecar fails before CSV parse.
- A bad `SHA256SUMS.txt` digest fails before record consume.
- A corrupt record export marker is treated as suspect.
- A suspect marker above threshold aborts by default.
- Fail-closed is intentionally less convenient than warn-and-continue.
- The goal is to prevent silent adoption of untrusted state.
- Skip flags exist for tests but are explicit and not defaults.
- Fail-closed behavior is documented in ADR-0005.
- Related terms: suspect marker, audit log, run-dir.

## KSM

- KSM means Keeper Secrets Manager.
- Keeper Manifest uses KSM as the preferred place for secrets and tokens.
- KSM records can hold Keeper credentials, GitHub tokens, and MCP tokens.
- Secrets must not be committed to Git.
- `ksm-config.json`, `.env`, and token/key files are forbidden in commits.
- KSM access is separate from manifest validation.
- Offline mock-provider tests should not require KSM.
- Live apply and selected Commander flows require KSM-backed credentials.
- KSM lookup failures should produce explicit errors.
- KSM records should be least-privilege by purpose.
- Rotation should be captured in operational handoffs.
- Related terms: MCP, Commander, vault.

## Manifest

- A manifest is a YAML or JSON file describing desired Keeper state.
- It starts with a schema or family identifier such as `keeper-vault.v1`.
- Keeper Manifest loads manifests into typed models.
- Keeper Manifest validates manifests before planning.
- Manifests are intended to be reviewed in Git.
- Manifests should not contain raw secrets.
- Manifests can describe PAM, vault, MSP, KSM, policy, and integration state.
- Generated manifests from legacy migration adopt should be reviewed before apply.
- The manifest is desired state, not proof that live state already matches.
- `keeper-manifest plan` compares a manifest to provider-visible live state.
- `keeper-manifest apply` mutates only after validation, planning, and approval.
- Related terms: record, vault, drift.

## MCP

- MCP means Model Context Protocol.
- Keeper Manifest has a trusted MCP surface inside the main `keeper-manifest` repo.
- `keeper-manifest-mcp-server` is a separate untrusted read/propose tier.
- Untrusted MCP tools must not mutate Keeper state.
- Proposal tools return plans or receipts for human review.
- Apply-capable MCP belongs only in trusted automation contexts.
- Agent collaboration tools should use scoped MCP access and auditable task records.
- MCP bearer tokens should be per agent.
- MCP outputs must redact secrets.
- MCP tool placement follows tier guidance from ADR-0003.
- Generic argv passthrough is not acceptable for untrusted tools.
- Related terms: tier, KSM, Commander.

## Record

- A record is a Keeper vault item such as login, note, SSH key, or passport.
- Records can have standard or custom record types.
- Records can include fields, custom fields, file refs, and sharing metadata.
- Keeper Manifest models records as typed manifest resources.
- Keeper Manifest ownership is represented by a custom marker field.
- Keeper Manifest should mutate only records it can prove it owns.
- Legacy migration adopt maps paired source records to target records.
- Record exports in a run-dir are protected by `SHA256SUMS.txt`.
- Record type aliases normalize legacy migration and Keeper naming differences.
- PAM record types are blocked from generic vault handling when the dedicated PAM provider owns them.
- Record-level tests cover aliases and custom type behavior.
- Related terms: vault, custom record type, suspect marker.

## Run-dir

- A run-dir is a directory produced by legacy migration tooling.
- It contains `audit.log`, `manifest.csv`, `inventory.json`, and hash sidecars.
- It can contain `records_export/` or legacy `records-export/`.
- Keeper Manifest consumes run-dirs with `keeper-manifest adopt`.
- Keeper Manifest treats run-dir contents as untrusted until checks pass.
- Run-dirs are evidence and should be preserved carefully.
- Real run-dirs contain sensitive vault data.
- Demo run-dirs are synthetic or anonymized.
- Retained run-dirs stay immutable except under explicit remediation.
- Strict signed run-dirs are planned for OUTPUT_CONTRACT v1.2.
- CI examples use run-dirs to exercise migration compatibility.
- Related terms: audit log, manifest, sigchain.

## Sigchain

- Sigchain is shorthand for the audit log's chained signature structure.
- In the current run-dir contract, it is SHA256-based local tamper evidence.
- Each line signs its event payload excluding the `signature` field.
- Each next line links to the SHA256 hash of the previous raw line.
- A mutated entry produces a signature mismatch.
- A reordered or edited previous line produces a `prev_hash` mismatch.
- A truncated line produces malformed JSON or a signature failure.
- Sigchain is not the same as a detached origin signature.
- Minisign is the v1.2 external trust anchor.
- `keeper-manifest audit explain` visualizes the chain.
- Keep terminology precise in reviews: chain integrity is not producer identity.
- Related terms: audit log, run-dir, fail-closed.

## Suspect marker

- A suspect marker is evidence that a record already carries Keeper Manifest ownership signals.
- The marker field is named `keeper_declarative_manager`.
- Legacy migration adopt checks exported record custom fields for that marker.
- A marker on a paired source record makes the row suspect.
- Corrupt marker evidence is treated as suspect.
- The default suspect threshold is zero.
- Exceeding the threshold aborts import.
- Operators can raise the threshold only with explicit intent.
- Suspect marker logic prevents silent ownership takeover.
- This behavior was added for red-team Scenario 03.
- It is documented by ADR-0005.
- Related terms: record, fail-closed, vault.

## MCP tier

- Tier describes the trust level of an MCP server exposed by Keeper Manifest.
- The untrusted read/propose tier inspects manifests and emits proposals; it must not mutate live Keeper state.
- The trusted automation tier performs mutations only when explicitly configured.
- `keeper-manifest-mcp-server` is the untrusted read/propose tier.
- Main `src/keeper_manifest/mcp` can host trusted automation tools.
- Tier placement depends on capability, not just repo name.
- Read-only tools can live in the untrusted tier.
- Mutating tools belong in trusted tier only.
- Dry-run-only tools need forced flags and invariant tests.
- When unsure, place the tool in the trusted tier or do not expose it.
- Related terms: MCP, Commander, Library-provider.

## Vault

- Vault means Keeper's collection of records and sharing state.
- Keeper Manifest's vault family models records, folders, shared folders, and shares.
- Vault manifests are validated before diff and apply.
- Vault record types can be standard or custom.
- Vault state contains secrets and must be redacted in outputs.
- Keeper Manifest uses ownership markers to avoid taking over unrelated records.
- Vault import can adopt existing records after checks.
- Vault exports from the migration tool are untrusted until integrity verification passes.
- Vault model behavior is covered by Pydantic and schema tests.
- Vault changes should be previewed with `keeper-manifest plan` or `keeper-manifest diff`.
- Live vault operations require Commander credentials.
- Related terms: record, custom record type, manifest.

## Commander baseline

- Commander baseline is the current production-safe Commander integration posture.
- It uses existing Commander CLI/service paths where they are stable.
- It keeps subprocess wrappers for surfaces owned by Commander or migration tooling.
- It emphasizes compatibility, redaction, tests, and explicit capability errors.
- Commander baseline is the default live posture.
- Commander baseline is not a lack of progress; it is the safe baseline.
- Commander baseline supports legacy migration adopt, reports, and provider-backed plans.
- Commander baseline remains active while Library-provider matures.
- External review should assume Commander baseline unless told otherwise.
- Commander baseline docs include migration and output-contract runbooks.
- Do not remove Commander baseline paths during Library-provider scaffolding.
- Related terms: Commander, Library-provider, tier.

## Library-provider

- Library-provider is the direct Commander library provider effort.
- It aims to reduce subprocess dependence where direct APIs are stable.
- It is gated behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1`.
- It must not become the default without explicit operator approval.
- Library-provider scaffolding can land before production promotion.
- Library-provider interface tests lock parity with service provider methods.
- Library-provider helps long-term performance and error handling.
- Library-provider also increases live-provider responsibility.
- Promotion needs real fixture evidence and operator sign-off.
- Docs must not imply Library-provider is live by default.
- The gate is documented by ADR-0004.
- Related terms: Commander, Commander baseline, tier.

## See also

- [Architecture overview](architecture/overview.md) for the main runtime topology.
- ADR index for accepted design decisions behind key terms.
- [Threat model](security/threat-model.md) for security-specific vocabulary in context.
