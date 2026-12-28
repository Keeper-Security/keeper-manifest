# Keeper Manifest Threat Model

If you're about to expose `keeper-manifest apply` in CI - or in front of an LLM agent - read what can go wrong first. Organized as STRIDE (Spoofing / Tampering / Repudiation / Information disclosure / Denial of service / Elevation of privilege); written for operators, not auditors.

Methodology: STRIDE.

Status: draft for external review.

Primary scope:

- `keeper-manifest` CLI.
- legacy migration run-dir import.
- Keeper Manifest trusted MCP surface.
- `keeper-manifest-mcp-server` untrusted read/propose surface.

Primary audience:

- Keeper engineers reviewing Keeper Manifest.
- Maintainers deciding whether a new command is safe.
- Operators deciding how to run Keeper Manifest in CI.
- Agents that need a concise security map before making changes.

## System Assets

| Asset | Description | Security properties |
|---|---|---|
| Vault data | Keeper records, folders, shared folders, custom fields, file refs, and ownership markers. | Confidentiality, integrity, ownership provenance. |
| Declarative manifests | YAML/JSON files describing desired Keeper state. | Integrity, reviewability, stable schema. |
| legacy migration run-dirs | Migration output directories consumed by `keeper-manifest adopt`. | Integrity, provenance, replayability. |
| Audit logs | `audit.log` JSONL files with SHA256 line chain. | Tamper evidence, forensic traceability. |
| Hash sidecars | `manifest.csv.sha256` and `SHA256SUMS.txt`. | Artifact integrity before parsing. |
| MCP tokens | Per-agent bearer tokens for Keeper Manifest MCP access. | Authentication, least privilege, rotation. |
| KSM secrets | Keeper credentials, GitHub tokens, MCP tokens, and signing materials. | Confidentiality, non-commitment to Git. |
| Run directories | Local temp/output dirs containing reports, manifests, JUnit XML, and adoption artifacts. | Integrity, path safety, bounded reads. |
| CI evidence | Test logs, SBOMs, benchmark artifacts, GitHub workflow results. | Reproducibility, non-repudiation, supply-chain traceability. |

## Trust Boundaries

Boundary A: operator workstation to `keeper-manifest`.

- Operator shells run local commands.
- Shell environment contains Keeper config paths.
- Local filesystem contains untrusted run-dir artifacts.
- The operator is trusted to authorize live applies.
- The files supplied by the operator are not automatically trusted.

Boundary B: `keeper-manifest` to Keeper Commander.

- Keeper Manifest invokes Commander as a subprocess or through provider abstractions.
- Commander subprocesses must run from a private temporary working directory, not the manifest's working tree, because Commander can interpret local files as commands or config; relative `KEEPER_CONFIG_FILE`, `KEEPER_CONFIG`, and `KEEPER_COMMANDER_CONFIG` environment paths are anchored against the caller's cwd via `child_env_for_private_cwd()` before switching directories.
- Python child processes that run modules (including `bundle` reports, webhook rotation, MCP CLI wrappers, shipped MCP templates, and bootstrap examples) must use safe-path mode (`-P`) and execute inside a private temporary working directory (`private_child_cwd()`). `child_env_for_private_cwd()` strips empty, `.`, and relative `PYTHONPATH` entries while preserving valid absolute paths.
- Custom Python login helpers are code execution and must be selected by an absolute operator-controlled path outside the current Git worktree. Known limits: this check relies on detecting a `.git` worktree above the current directory (so non-Git unpacked archives and manifests run from outside another checkout are not automatically detected; always keep helper files in an operator-owned location outside untrusted checkouts).
- Terraform workspace code is executable input; CLI `plan`, `apply`, `diff`, and `ci-check` require an explicit `--allow-terraform-execution` opt-in, `shim.plan()`, `shim.apply()`, and `shim.diff()` require keyword-only `allow_terraform_execution=True`, and the `TerraformProvider` API requires `allow_execution=True`. `drift-watch` and the MCP `plan` tool intentionally invoke `plan` without this flag and therefore refuse initialized Terraform workspaces.
- Kubernetes kubeconfigs are executable configuration: a live `kubectl` call can invoke a configured `exec` authentication plugin even during read-only planning. Kubeconfigs and plugin executables must be operator-controlled, not sourced from an unreviewed checkout.
- The Terraform `keeper_pam_environment` bridge invokes its configured Python interpreter and Keeper Manifest executable during `terraform plan`; those selectors and the Terraform workspace must be trusted. The separate `--allow-terraform-execution` gate does not cover this Terraform-first bridge.
- The AST execution-sink inventory at [`execution-surface.md`](execution-surface.md) is a CI review tripwire, not a claim that every execution path or vulnerability has been found.
- Commander owns live Keeper protocol details.
- Keeper Manifest must bound argv, timeouts, and parsed output.
- Keeper Manifest must not assume controlled Commander internals are stable.

Boundary C: Commander to Keeper backend.

- Commander authenticates to Keeper.
- Keeper backend is authoritative for live tenant state.
- Keeper Manifest sees only exported or queried views.
- Live operations must preserve Keeper permission boundaries.

Boundary D: `keeper-manifest` to KSM.

- KSM stores secrets and tokens.
- Keeper Manifest must read secrets only through configured helpers.
- Secrets must not be written into manifests, run-dirs, or docs.
- KSM lookup failures should be explicit.

Boundary E: agent to MCP.

- Agents are untrusted or semi-trusted.
- The untrusted tier must inspect and propose only.
- The trusted tier applies only in approved environments.
- Bearer token identity must be per agent.
- MCP subprocess wrappers (`run_cli_bounded()`) execute in a private temporary working directory with a minimal allowlisted environment (dropping `PYTHONPATH` by default, and anchoring any live-mode config paths via `child_env_for_private_cwd()`) so the server's working directory cannot alter imported CLI code.

Boundary F: repository to CI runner.

- Git content enters GitHub-hosted runners.
- Runners have ephemeral toolchains and caches.
- Workflows must not pass broad secrets unnecessarily.
- A local validation harness (`scripts/local_gates/run_local_gates.sh`) reproduces the same gates without remote CI.

Boundary G: Legacy Migration to Keeper Manifest.

- Keeper Migration Tool emits run-dir artifacts.
- Keeper Manifest consumes those artifacts as untrusted input until checks pass.
- OUTPUT_CONTRACT versions must be checked before behavior changes.
- Live adoption requires a detached signature over the migration output; unsigned
  run-directories are suitable only for explicit dry-run or test workflows.

Boundary H: outbound HTTP, migration sources, and external integrations.

- Outbound HTTP requests handled by `keeper_manifest.core.boundaries.net.safe_urlopen()` block non-HTTP(S) schemes, cloud metadata / link-local endpoints, redirects, and ambient proxy variables, and pin resolved addresses at connect time.
- Migration inputs and archives (including 1Password `.1pux` exports and Secrets Scanner SARIF/JSON reports) are treated as untrusted data and validated against schema contracts before generating manifests.
- Optional policy and execution integrations (OPA, Cedar, Terraform workspaces, kubeconfig `exec` plugins, custom login helpers) should remain opt-in, run with minimal environments in private temporary directories, and source executables and configuration only from operator-controlled paths.
- Approval gates (Slack, ticketing) require explicit authorized approver lists and quorum configuration; avoid configuring unattended timeout auto-approval for production applies.

## STRIDE Matrix: Vault Data

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | A record pretends to be Keeper Manifest-owned by carrying a forged marker. | Keeper Manifest adopts or mutates the wrong record if suspect-marker checks are bypassed. | Suspect marker checks fail closed; live mutation additionally requires fresh native owner evidence rather than a marker alone. See ADR-0005. | Offline imports cannot prove live record history without later live checks; missing native proof prevents mutation. |
| Tampering | Record export JSON is modified before import. | Generated manifest misrepresents the migration. | Detached signature plus `SHA256SUMS.txt` and per-record digest checks. | Operators must provision the signing public key. |
| Repudiation | Operator cannot prove which tool adopted a record. | Incident review becomes ambiguous. | Ownership marker and audit event trails. | Live Keeper audit integration varies by operation. |
| Information disclosure | Secret fields appear in logs or MCP responses. | Credential exposure. | Redactors and read/propose-only MCP tier. | New tools need redaction tests. |
| Denial of service | Oversized record exports consume memory. | CLI or CI failure. | `KEEPER_MANIFEST_MAX_ARTIFACT_BYTES` bounded reads in importer. | Some older code paths still need manual size review. |
| Elevation of privilege | Agent tool gains apply capability in untrusted tier. | Untrusted LLM mutates Keeper state. | `assert_no_apply()` and tier guidance; see ADR-0003. | Future tool additions must preserve tests. |

## STRIDE Matrix: Declarative Manifests

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | Manifest or tenant text contains terminal control sequences, bidirectional formatting, or markup that misleads human reviewers. | Operator approves a misleading plan or PR summary. | Shared text sanitization (`keeper_manifest.core.safe_text`) strips control/escape/bidi sequences and escapes Markdown/HTML delimiters across terminal, log, drift-watch, and MCP redaction paths. | Human review remains necessary for semantic intent and business context. |
| Tampering | Manifest, state, or live tenant state changes between review and apply. | Applied mutations diverge from the reviewed plan. | Git workflow, PR review, CI validation, and `.gitignore` coverage for local state sidecars (`*.keeper-manifest-state`). The Python API supports prebuilt plan execution; operators running unattended applies should enforce immutable review-to-apply pipelines. | Local ad hoc applies can still bypass PR controls unless gated in CI. |
| Repudiation | No record of who approved a manifest. | Audit trail gap. | Git commits, PR review history. | Human approval outside Git must be captured manually. |
| Information disclosure | Manifest contains secrets directly. | Secret leakage through Git. | Docs direct secrets to KSM; scanner guidance. | Not all manifest families can prevent opaque string secrets. |
| Denial of service | Huge manifest causes slow parse. | CI slowdown or memory pressure. | Manifest size guard. | Family-specific loaders need more granular limits where schemas require deeper validation. |
| Elevation of privilege | Manifest uses an unsupported family to reach apply path. | Unexpected live mutation. | Schema registry and provider capability errors. | New families must define provider boundaries. |

## STRIDE Matrix: Legacy Migration Run-dirs

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | Attacker supplies a fake run-dir. | Keeper Manifest imports attacker-controlled state. | Contract version checks and artifact verification. | No external origin proof until v1.2 signature. |
| Tampering | CSV or record export is edited. | Wrong records are adopted. | `manifest.csv.sha256`, `SHA256SUMS.txt`, audit chain. | Consistent whole-dir rewrite still possible. |
| Repudiation | Producer denies emitting a run-dir. | Handoff accountability gap. | Audit chain, detached signature, and Git handoff records. | Key custody remains an operational responsibility. |
| Information disclosure | Run-dir contains sensitive record content. | Local or CI exposure. | Do not commit real run-dirs; use anonymized fixtures. | Operator mistakes remain possible. |
| Denial of service | Deep or large run-dir overwhelms import. | CI or local failure. | Safe artifact reads and source UID path validation. | Directory-wide quotas are not fully centralized. |
| Elevation of privilege | Path traversal source UID reads outside run-dir. | Arbitrary file read. | Source UID regex and safe open. | Future filename conventions must stay constrained. |

## STRIDE Matrix: Audit Logs

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | Attacker fabricates a valid-looking first event. | Log looks legitimate. | Chain verifies internal consistency. | SHA256 chain is not an identity signature. |
| Tampering | Event content is edited. | Forensic record is false. | Signature mismatch detected; see [ADR-0007](../architecture/audit-chain.md). | Complete replacement remains possible until external signature. |
| Repudiation | Operator disputes event sequence. | Harder incident reconstruction. | `keeper-manifest audit explain` prints line-by-line chain context. | Requires preserved original file. |
| Information disclosure | Audit log contains secrets in event bodies. | Sensitive data leak. | Producer should avoid secret event payloads. | Keeper Manifest cannot redact before verifying exact bytes. |
| Denial of service | Very large log or malformed line slows parse. | CLI failure. | Bounded read and fail-closed malformed JSON handling. | Long valid logs can still be noisy to inspect. |
| Elevation of privilege | Skip flag bypasses audit verification. | Import proceeds on bad log in testing mode. | `--skip-audit-verify` is explicit and not default. | Operators can misuse skip flags outside tests. |

## STRIDE Matrix: MCP Tokens

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | One agent uses another agent's token. | Attribution and access confusion. | Per-agent token records; see ADR-0006. | Token custody is still local-client dependent. |
| Tampering | Token env is changed on server. | Unauthorized access or lockout. | KSM-backed rotation and deploy checks. | Server config drift needs monitoring. |
| Repudiation | Request source cannot be attributed. | Weak audit record. | Distinct tokens identify each operator. | Shared machines can still blur human/operator identity. |
| Information disclosure | Token is exposed in logs or Git. | MCP compromise. | Do not commit secrets; KSM storage. | Local shell history and debug logs need care. |
| Denial of service | Token rotation misconfig blocks agents. | Collaboration outage. | Health checks after deploy. | Recovery depends on KSM access. |
| Elevation of privilege | Legacy token remains accepted. | Broader blast radius. | Legacy token was blanked during rotation. | Future fallback config must not re-enable it. |

## STRIDE Matrix: KSM Secrets

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | Wrong KSM record is referenced. | Keeper Manifest uses wrong credential. | Bootstrap reuses only a uniquely identified, natively owned app/record; auto-match suggestions require a unique exact title and a dry-run, with explicit UID pairs for writes. | Explicit UIDs still require operator review; human selection errors remain possible. |
| Tampering | KSM secret is changed without notice. | Applies or MCP auth fail. | Keeper audit and operator-controlled rotation. | Keeper Manifest does not independently attest secret history. |
| Repudiation | Secret user denies changing credential. | Audit gap. | Keeper audit is authoritative. | Keeper Manifest local logs do not capture every KSM actor path. |
| Information disclosure | Secrets are written to manifests or run-dirs. | Credential leak. | AGENTS rule forbids committing secrets. | Scanners are advisory unless enforced everywhere. |
| Denial of service | KSM unavailable. | Keeper Manifest live operations fail. | Offline mock provider and explicit errors. | Live apply cannot proceed without credentials. |
| Elevation of privilege | Broad KSM app grants too much. | Compromise blast radius grows. | Least-privilege KSM records by purpose. | Needs periodic access review. |

## STRIDE Matrix: Run Directories and Local Artifacts

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | Artifact path points to unexpected directory. | Operator verifies wrong evidence. | CLI path echoes and explicit command arguments. | Symlink handling varies outside importer. |
| Tampering | Local temp output is changed between verify and apply. | TOCTOU bug. | Migrate tools avoid generic apply and force dry-run. | Atomic temp handling remains the follow-up control. |
| Repudiation | Generated report lacks source path. | Evidence loses context. | Rehearsal docs and JUnit names include run-dir context. | Human archiving still matters. |
| Information disclosure | Temp dirs persist sensitive generated manifests. | Local data leak. | Demo fixtures are synthetic; real fixtures anonymized. | Local cleanup policies vary. |
| Denial of service | Artifact tree has too many files. | Slow scans. | Focused importer reads known filenames. | General tools need directory limits when they enumerate arbitrary trees. |
| Elevation of privilege | World-writable artifacts are consumed. | Local attacker can race edits. | Importer warns on group/world-writable inputs. | Warning is not a hard failure today. |

## STRIDE Matrix: CI Evidence

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | Fake badge or stale workflow status misleads reviewer. | External reviewer trusts bad signal. | README avoids adding new broken badges. | Existing badges can be yellow while billing blocked. |
| Tampering | Test artifact is edited after run. | Evidence no longer matches code. | GitHub artifact retention and local logs. | Local-only validation needs clear reporting. |
| Repudiation | No record of which validation ran. | Hard to reproduce release state. | Handoff summaries include commands and counts. | Exact env still differs across machines. |
| Information disclosure | CI uploads secrets or run-dir content. | Sensitive data exposure. | No real run-dirs committed; KSM secrets not in Git. | Workflow secret hygiene remains operational. |
| Denial of service | Hosted Actions runner outage or quota exhaustion. | Remote CI unavailable. | All workflows pinned to `ubuntu-latest`; failures surface via standard GitHub Actions visibility. | Quota / outage handling is operational. |
| Elevation of privilege | Runner labels run untrusted jobs with secrets. | Secret compromise. | Repo-scoped runners and explicit labels. | Runner hardening remains operational. |

## STRIDE Matrix: Adversarial Same-Tenant User

Threat actor: an authenticated, non-admin user inside the same Keeper tenant who can share folders or records into a victim operator's vault (for example, naming a shared folder `keeper-manifest`, embedding a forged `keeper_declarative_manager` marker on a shared record, or creating duplicate resource titles).

| STRIDE | Threat | Impact | Current mitigation | Residual risk |
|---|---|---|---|---|
| Spoofing | Attacker shares a folder named `keeper-manifest` (or duplicate folder/app/record title) or plants a forged `keeper_declarative_manager` marker on a foreign-owned record. | Victim's `plan` or `apply` adopts, reads from, or writes into attacker-controlled vault space. | Name-to-UID lookups reject ambiguous matches and inbound shared folders; live `apply` refuses unpinned working folder names; mutations require fresh native owner evidence rather than a marker alone. Covered by offline contract tests and `.github/workflows/live-adversarial-smoke.yml`. | Pre-existing explicit UID pins remain the operator's responsibility to verify; offline-only flows cannot prove live ownership until online execution. |
| Tampering | Attacker modifies a shared record's fields or custom marker after the victim's `plan` or before `apply`. | Victim overwrites or trusts attacker-altered state, or triggers unintended side effects. | Plan/apply paths re-check native ownership and target UIDs before mutation; dry-run/plan paths avoid mutating tenant state. | Concurrent backend mutations between final readback and write remain bounded by Commander API semantics. |
| Repudiation | Attacker claims no involvement after polluting a victim's folder namespace or shared record. | Slower root-cause investigation during incident triage. | Keeper backend audit logs remain authoritative for cross-user share events; Keeper Manifest logs record resolved UIDs and refusal reasons. | Local CLI logs only capture the victim operator's view. |
| Information disclosure | Victim's `plan`, `apply`, redactor, or error output leaks victim secrets or generated passwords back into logs/CI artifacts where another user can read them. | Credential exposure across tenant or public CI artifacts. | Structured secret redaction, `generate: true` readback checks without printing values, and belt-and-braces regex scans on live-smoke artifacts (1-day retention). | New fields or provider output shapes require redaction regression tests. |
| Denial of service | Attacker creates colliding `keeper-manifest` or duplicate resource names to halt victim automation. | Victim `plan`/`apply` fails closed until resolved or explicitly pinned by UID. | Fail-closed refusal with actionable guidance to pin explicit UIDs (`KEEPER_DECLARATIVE_FOLDER=<uid>` / `--folder-uid`). | Operators must switch to pinned UIDs or remove the colliding share to recover availability. |
| Elevation of privilege | Attacker tricks victim's privileged session or KSM sidecar into mutating resources, binding a KSM app, or executing actions outside victim-owned scope. | Cross-user data tampering or unauthorized credential binding. | Native ownership checks across vault, spec, KSM, sidecar, and PAM paths; mandatory minor/major (`X.Y.0`) external pentest gate per [RELEASING.md](../operations/RELEASING.md). | New provider handlers and Commander pin bumps require re-running the two-account adversarial checklist below. |

## Mitigations and Controls

Implemented controls:

- Pydantic models validate manifest and vault shapes.
- JSON Schema files define external manifest contracts.
- Provider interfaces isolate live mutation from parsing.
- Mock provider enables offline CI without Keeper credentials.
- Commander subprocess wrappers use structured argv, no shell, and timeouts.
- Drift-watch Git subprocesses disable pager output, repository hooks (empty `0700` `core.hooksPath` directory), and `core.fsmonitor`, add `--no-verify` on `commit`/`push`, and scope `GITHUB_TOKEN`/`GH_TOKEN` strictly to `git push` and `gh pr create`.
- Importer validates `audit.log` before consuming migration rows.
- Importer validates `manifest.csv.sha256` before CSV parse.
- Importer validates `SHA256SUMS.txt` before record export consume.
- Importer bounds artifact reads with `KEEPER_MANIFEST_MAX_ARTIFACT_BYTES`.
- Importer rejects source UID path traversal.
- Importer treats suspect ownership marker evidence as fail-closed.
- `K8sEsoProvider` stamps ownership labels/annotations (including a deterministic manifest identity) on rendered ESO resources, fails closed on existing resources without matching ownership proof, binds non-dry-run `UPDATE` applies to reviewed `uid` and `resourceVersion` preconditions, re-reads live state before apply to detect concurrent drift or `CREATE` collisions, and applies only approved `CREATE`/`UPDATE` changes.
- Custom record type resolution degrades safely when Commander is unavailable.
- Library-provider direct library path is gated behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE`.
- Untrusted MCP tier blocks apply operations.
- Per-agent MCP bearer tokens reduce shared-token blast radius.
- A local validation harness reproduces the CI gate without remote runners.
- SBOM generation exists for Keeper Manifest and keeper-manifest-mcp-server releases.
- `keeper-manifest audit explain` prints line-level audit-chain failures.
- Shared text sanitization (`keeper_manifest.core.safe_text`) neutralizes terminal escape sequences, bidirectional override/isolate characters, control characters, and Markdown/HTML breakout characters in wired display and notification paths (including `external-roles`, `nhi-audit`, `ksm-usage`, and `discover`).
- Local report and discovery file outputs write atomically with `0o600` permissions while refusing symlinks, junctions, and non-regular file paths.
- Bounded input readers (`core/resource_limits.py` and `migrate/`) reject symlinks, junctions, and non-regular files (including FIFOs via `lstat` + `O_NONBLOCK` + `fstat`), and `yaml_loads_limited` rejects duplicate YAML mapping keys.
- Policy engine evaluation validates regular non-symlink/non-junction `.rego`/`.json`/`.cedar` paths, strips `null` values for Cedar 4.x JSON entities, invokes `cedar authorize` with `--request-json` and `--error-format json` (handling `rc=2` as `DENY`), and evaluates under minimal environment allowlists and private temporary directories.
- `TerraformProvider` scrubs `KEEPER_*` and `TF_CLI_ARGS*` variables and resolves `terraform` from absolute `PATH` entries excluding CWD and the workspace directory.
- `K8sEsoProvider` scrubs `KEEPER_*` variables from `kubectl` child environments (preserving `KUBECONFIG`) and rejects empty, leading-dash, symlink/junction, or non-regular `KEEPER_MANIFEST_KUBECONFIG` paths.
- `keeper-manifest discover` filters live Commander discovery to supported PAM resource types and constructs starter stubs from a non-secret field allowlist before validation and output.
- Local apply-state sidecars (`*.keeper-manifest-state`) are excluded from Git by default via `.gitignore` and persisted with `O_NOFOLLOW`, single-link verification, `0o600` permissions, and atomic rename.
- Apply locks enforce `O_NOFOLLOW`, single-link regular-file checks, `0o600` permissions, and inode verification after lock acquisition; v2 apply journals bind operations to full SHA-256 source digests with bounded event budgets.
- Vault attachment uploads confine relative paths to the manifest directory, reject symlinks and directory traversal, enforce canonical 22-character UIDs, reject ambiguous lookups, and verify native record ownership before upload.
- Legacy migration `SHA256SUMS.txt` verification supports pure-Python Ed25519 minisign signatures with strict length, key-ID, and trusted-comment signature verification.
- The External Secrets bridge binds to loopback (`127.0.0.1`) by default, requires a minimum 32-character bearer token, and refuses non-loopback binds without explicit opt-in.
- Release and CI workflows pin GitHub Actions to exact commit SHAs, set `persist-credentials: false` on checkouts, avoid direct expression interpolation in `run:` scripts, gate builds on `windows-unit`, bound artifact retention, verify full 40-character commit SHAs in SBOM publication, verify workspace version lockstep against `.commander-pin`, and publish to PyPI via OIDC Trusted Publishers using protected GitHub Environments.

Cross-links:

- Pydantic model decision: ADR-0001.
- Commander subprocess decision: ADR-0002.
- MCP tier placement: ADR-0003.
- Library-provider gate: ADR-0004.
- Suspect marker fail-closed behavior: ADR-0005.
- Per-agent MCP tokens: ADR-0006.
- Audit chain and signature plan: [ADR-0007](../architecture/audit-chain.md).
- Signature runbook: [Require output signature](./require-output-signature.md).
- OUTPUT_CONTRACT rollout: [v1.2 runbook](../operations/output-contract-runbook.md).
- Library-provider runbook: Library-provider gating is tracked in the current implementation notes.

Implemented opt-in mitigation:

- Detached minisign verification for `SHA256SUMS.txt` via `--require-output-signature`.
- Operator-supplied anonymized migration fixture verification when available.
- Full `_build_drift_report` implementation for rehearsal reports.
- Additional resource-limit pass over legacy JSON/file reads.
- CI enforcement for Library-provider non-promotion if bypass risk rises.
- Periodic KSM access review.
- Runner hardening review if self-hosted Actions runners are adopted.

## Out-of-Scope Items

Out of scope for this document:

- Keeper backend internal security architecture.
- Keeper Commander internal implementation beyond consumed command contracts.
- Keeper Migration Tool implementation internals, except the run-dir contract Keeper Manifest consumes.
- Legal compliance certification claims.
- Production incident response for Keeper tenants.
- Corporate endpoint management policy.
- Physical access to operator laptops.
- Social engineering outside repository and MCP workflows.
- Browser UI threat modeling beyond CLI-generated artifacts.
- Long-term cryptographic key ceremony for OUTPUT_CONTRACT v1.2.
- Compliance evidence bundles generated by `keeper-manifest bundle` and governance proposal receipts (`signed_by_server: false`) are currently unsigned integrity records, not cryptographically attested signatures.
- Availability and behavior of third-party binaries (`opa`, `cedar`, `kubectl`, `terraform`, Windows system utilities) outside Keeper Manifest's pinned test matrix.

## Security Review Process

Security review should happen when:

- A command can mutate live Keeper state.
- A command consumes external artifacts.
- A command reads or emits secrets.
- A new MCP tool is added.
- A provider changes how it talks to Commander.
- A manifest family introduces apply behavior.
- A CI workflow gains new secrets.
- A run-dir contract version changes.

Required questions:

- What is the trust boundary?
- What is the untrusted input?
- What is the first parser that touches it?
- Is there a size limit before parsing?
- Is there a symlink/path traversal risk?
- Can a dry-run flag be bypassed?
- Can an agent reach this path?
- Does the path expose secrets in stdout, logs, artifacts, or errors?
- Does failure stop closed or continue?
- Does the test suite include the failure mode?

### 5-Point Invariant Checklist for LLM Security Scans

Every LLM-assisted security review (and manual audit of vault, spec, KSM, sidecar, PAM, or Commander-pin diffs) must explicitly check these five invariants:

1. **Name → UID ambiguity**: Can duplicate folder, shared-folder, KSM app, or record names cause silent selection of the wrong target? Confirm lookups fail closed on ambiguity and refuse inbound shared folders where a user-owned target is expected.
2. **Native ownership proof**: Does every mutation verify fresh native backend ownership (not solely a `keeper_declarative_manager` marker field that another same-tenant user can forge)?
3. **Default / fallback targets**: Are there any implicit defaults (such as falling back to `keeper-manifest`, root vault, first match, or an ambient env/config path) that can route a write or secret read to an unintended target?
4. **Dry-run / plan side effects**: Are `plan`, `--dry-run`, discovery, and read-only helpers strictly free of tenant mutations, folder creation, token minting, or secret materialization?
5. **Readback parity with Commander source**: Do record/folder/ACL/password readbacks match the pinned `keepercommander` source contract (including field shapes, `generate: true` behavior, and owner cache semantics) rather than assumptions or stale mocks?

Review artifacts:

- Code diff.
- Tests added or updated.
- Docs or ADR update.
- Local validation command output.
- CI link or explicit remote-CI blocker.

## Update Cadence

Cadence:

- Review this threat model after every contract-version change.
- Review after any MCP tool family addition.
- Review after Library-provider promotion is proposed.
- Review before a release tagged for Keeper internal review.
- Review quarterly if none of the above happens.

Process:

- File findings as normal issues unless they involve secrets or exploitable
  vulnerabilities.
- For vulnerabilities, follow the root [SECURITY.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md).
- Record architectural changes as new ADRs.
- Keep this page aligned with `docs/compliance/control-mapping.md`.
- Do not mark alignment controls as certification claims.

## Review Checklist

- [ ] Pull latest `main`.
- [ ] Read `AGENTS.md`.
- [ ] Confirm Library-provider is not default.
- [ ] Confirm no legacy migration tool edits are part of a Keeper Manifest-only change.
- [ ] Confirm no `Co-Authored-By` tool trailers.
- [ ] Confirm no secrets in diff.
- [ ] Confirm no `.env` or KSM config committed.
- [ ] Confirm README status is not overstated.
- [ ] Confirm docs avoid certification claims.
- [ ] Confirm imported artifacts are treated as untrusted.
- [ ] Confirm size limits before parse.
- [ ] Confirm symlink behavior where local files are read.
- [ ] Confirm path components are constrained.
- [ ] Confirm JSON parsing failures fail closed.
- [ ] Confirm CSV parsing failures fail closed.
- [ ] Confirm hash sidecars are verified before consuming protected files.
- [ ] Confirm audit chain is verified before import.
- [ ] Confirm `--skip-*` flags are explicit and documented.
- [ ] Confirm strict signature mode, when implemented, precedes all parsing.
- [ ] Confirm MCP untrusted tier cannot apply.
- [ ] Confirm dry-run-only tools force dry-run in argv.
- [ ] Confirm no arbitrary argv passthrough.
- [ ] Confirm subprocess calls have timeouts.
- [ ] Confirm subprocess output is bounded or truncated.
- [ ] Confirm stdout/stderr redaction applies before agent return.
- [ ] Confirm provider capability errors are explicit.
- [ ] Confirm KSM lookups do not print secrets.
- [ ] Confirm temp files are not persisted unexpectedly.
- [ ] Confirm generated artifacts are ignored or safe to commit.
- [ ] Confirm tests cover happy path.
- [ ] Confirm tests cover malformed input.
- [ ] Confirm tests cover tampering.
- [ ] Confirm tests cover missing file.
- [ ] Confirm tests cover oversized file where relevant.
- [ ] Confirm tests cover agent-facing refusals.
- [ ] Confirm docs link relevant ADRs.
- [ ] Confirm compliance mapping evidence paths are current.
- [ ] Confirm handoff names remaining blockers.
- [ ] Confirm local validation is recorded.
- [ ] Confirm remote CI status is recorded as green, yellow, or blocked.
- [ ] Confirm next reviewer can reproduce the result.

## Abuse Cases to Re-test

These scenarios should remain cheap regression targets.

Run-dir replacement:

- Build a clean run-dir.
- Rewrite every file consistently.
- Keep internal SHA256 checks valid.
- Confirm unsigned default can detect only local inconsistencies.
- Confirm strict signature mode, once implemented, rejects the replacement.

CSV tamper:

- Modify `manifest.csv`.
- Leave `manifest.csv.sha256` stale.
- Confirm import fails before row parsing.
- Confirm failure message names the sidecar.
- Confirm no output manifest is written.

Audit line mutation:

- Modify an audit event.
- Leave its signature stale.
- Confirm `keeper-manifest audit explain` reports signature mismatch.
- Confirm `keeper-manifest adopt` exits non-zero.
- Confirm the first failing line is visible.

Audit chain relink failure:

- Modify and re-sign line 1.
- Leave line 2 `prev_hash` unchanged.
- Confirm `keeper-manifest audit explain` reports `prev_hash mismatch`.
- Confirm the command exits `5`.
- Confirm summary mode still prints operation counts.

Marker hiding:

- Add an ownership marker to an exported record.
- Corrupt the JSON so normal parsing fails.
- Confirm importer treats the row as suspect.
- Confirm default threshold aborts.
- Confirm raising threshold is explicit in command history.

MCP apply bypass:

- Add a new untrusted tool.
- Try to route mutating argv through it.
- Confirm `assert_no_apply()` and tests block it.
- Confirm README tier guidance is still accurate.
- Confirm trusted-tier placement is documented if mutation is required.

Library-provider accidental promotion:

- Search provider factories for default library-provider wiring.
- Confirm `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE` is still required.
- Confirm docs do not call Library-provider the production default.
- Confirm any promotion proposal links an operator approval.
- Confirm CI/local checks include the provider interface tests.
- [ ] Confirm untrusted tenant, manifest, and error text passes through `safe_text()` for the target surface (terminal, Markdown, HTML, CSV, log, or MCP).
- [ ] Confirm outbound HTTP calls use `core.boundaries.net.safe_urlopen()` (with DNS pinning, redirects disabled, and explicit localhost/private opt-in policy).
- [ ] Confirm local state, lock, and checkpoint writes remain atomic, symlink-safe (`O_NOFOLLOW`), and excluded from Git where local-only.
- [ ] Confirm release pipeline changes preserve SHA-pinned Actions, version lockstep, and protected environment gates.
