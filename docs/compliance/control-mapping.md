# Control Mapping Draft

If your auditor asks "do you do continuous control monitoring for secrets and PAM access?", this page is your starting answer. Keeper Manifest control → SOC 2 / NIST 800-53 / CMMC reference pointers, with the honest caveats.

Status: alignment draft, not a certification claim.

Purpose: give Keeper reviewers a fast trace from Keeper Manifest controls to implementation
and evidence. This page maps Keeper Manifest security controls to selected SOC 2 Common
Criteria and NIST SP 800-53 families. It does not claim Keeper Manifest is certified,
audited, or compliant with any framework.

## How to Read This

- **Framework reference** is a rough alignment pointer.
- **Keeper Manifest implementation** names the control behavior.
- **Evidence** points to code, docs, workflows, or tests.
- **Gap** names what a reviewer should not assume yet.

## Summary

| Control area | SOC 2 alignment | NIST 800-53 alignment | Status |
|---|---|---|---|
| Access control | CC6.1, CC6.2 | AC, IA | Implemented for MCP tokens; Keeper live access depends on Commander/KSM. |
| Change management | CC8.1 | CM, SI | Implemented through Git, tests, ADRs, and CI gates. |
| Auditability | CC7.2, CC7.4 | AU | Implemented for run-dir chain checks; detached signatures pending. |
| Confidentiality | CC6.6, CC6.7 | SC, AC | Implemented through redaction and KSM guidance; scanner enforcement can improve. |
| Integrity | CC7.1 | SI | Implemented for artifact hashes and fail-closed parsing. |
| Availability | CC7.3 | CP, SI | GitHub-hosted CI plus committed local validation harness. |

## Detailed Mapping

| Control | Framework reference | Keeper Manifest implementation | Evidence | Gaps |
|---|---|---|---|---|
| Per-agent MCP authentication | SOC 2 CC6.1; NIST IA-2, AC-2 | Keeper Manifest MCP servers use per-agent bearer tokens instead of one shared token. | [ADR-0006](../adr/ADR-0006-per-agent-mcp-tokens.md). | OAuth integration tracks the MCP auth roadmap. |
| Secret storage outside Git | SOC 2 CC6.1, CC6.7; NIST AC-6, SC-28 | KSM holds Keeper credentials, MCP tokens, and GitHub tokens; AGENTS forbids committing secrets. | `AGENTS.md`; [Threat model](../security/threat-model.md). | Scanner enforcement is not universal across all local workflows. |
| Manifest schema validation | SOC 2 CC7.1; NIST SI-10 | Pydantic models and JSON Schema validate desired state before plan/apply. | [ADR-0001](../adr/ADR-0001-pydantic-vault-models.md); `tests/test_vault_models.py`; `tests/test_manifest_schema_errors.py`. | Reviewer must inspect family-specific apply maturity. |
| Provider capability boundaries | SOC 2 CC6.3, CC8.1; NIST AC-3, CM-3 | Providers return capability errors for unsupported live operations. | `keeper_manifest/providers/`; `tests/test_commander_capability_probes.py`. | New providers need the same pattern. |
| Commander subprocess hardening | SOC 2 CC7.1; NIST SI-10, SC-7 | Structured argv, timeouts, no shell=True, and redacted outputs for subprocess paths. | [ADR-0002](../adr/ADR-0002-subprocess-commander-operations.md); `tests/test_security_hardening.py`. | Pentest baseline found remaining resource-limit review items. |
| Library-provider gating | SOC 2 CC8.1; NIST CM-3 | Direct library provider remains behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE`; no implicit live promotion without operator approval. | [ADR-0004](../adr/ADR-0004-library-provider-gate.md); `tests/test_commander_library_provider.py`. | CI grep gate for non-promotion is optional future hardening. |
| Untrusted MCP read/propose tier | SOC 2 CC6.3; NIST AC-3, AC-6 | `keeper-manifest-mcp-server` exposes read/propose tools and blocks apply. | [ADR-0003](../adr/ADR-0003-tier-placement-guidance.md); keeper-manifest-mcp-server `tests/test_*_tools.py`. | Trust-tier tests must be kept current as tools are added. |
| Run-dir audit chain verification | SOC 2 CC7.2; NIST AU-9, SI-7 | `audit.log` JSONL chain is verified before import; `keeper-manifest audit explain` provides forensics. | [ADR-0007](../adr/ADR-0007-audit-log-sha256-chain.md); `tests/test_audit_explain.py`; `tests/test_adopt.py`. | SHA256 chain is not external identity proof. |
| Hash sidecar verification | SOC 2 CC7.1; NIST SI-7 | `manifest.csv.sha256` and `SHA256SUMS.txt` are verified before consuming protected artifacts. | `keeper_manifest/cli/cmd_adopt.py`; `tests/test_adopt.py`; `tests/integration/test_e2e_synthetic.py`. | Whole-run-dir replacement remains until detached signature. |
| Suspect marker fail-closed import | SOC 2 CC7.1; NIST SI-10 | Corrupt or marker-bearing record exports are treated as suspect and abort by default. | [ADR-0005](../adr/ADR-0005-fail-closed-suspect-markers.md); `tests/test_red_team_run_dir.py`. | Offline-only evidence cannot prove complete live history. |
| Artifact size guards | SOC 2 CC7.3; NIST SI-10, SC-5 | Importer bounds reads with `KEEPER_MANIFEST_MAX_ARTIFACT_BYTES`. | `keeper_manifest/cli/cmd_adopt.py`; `tests/integration/test_e2e_synthetic.py`. | Broader resource-limit pass remains open for legacy readers. |
| Path traversal prevention | SOC 2 CC7.1; NIST SI-10 | Source UID validation constrains record export filenames. | `keeper_manifest/cli/cmd_adopt.py`; `tests/test_adopt.py`. | New artifact conventions need explicit validation. |
| Redaction of sensitive output | SOC 2 CC6.6; NIST SC-28 | CLI/report/MCP outputs redact secrets before display or agent return. | `keeper_manifest/core/redact.py`; `tests/test_redact.py`; keeper-manifest-mcp-server tool tests. | Each new output surface needs regression tests. |
| Mock-provider CI | SOC 2 CC8.1; NIST CM-3, SI-2 | Offline provider lets CI validate plans without Keeper credentials. | `tests/`; [Testing](../operations/testing.md). | Mock tests do not prove Keeper backend behavior. |
| SBOM generation | SOC 2 CC8.1; NIST SI-7, SA-10 | CycloneDX SBOM generation exists for release artifacts. | `Taskfile.yml`; release workflows; README supply-chain sections. | SBOM snapshots are generated per environment, not committed. |
| ADR documentation | SOC 2 CC8.1; NIST CM-3 | Architectural choices are documented in ADRs. | [ADR index](../adr/README.md). | ADRs need superseding records when decisions change. |
| Threat model | SOC 2 CC7.1; NIST RA-3, SI-4 | STRIDE model documents assets, boundaries, threats, mitigations. | [Threat model](../security/threat-model.md). | Draft should be reviewed after signature backend lands. |
| Security reporting | SOC 2 CC7.2; NIST IR-6 | Root security policy directs controlled vulnerability reporting. | [SECURITY.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/SECURITY.md). | No formal SLA beyond documented policy. |
| Change evidence handoff | SOC 2 CC8.1; NIST AU-3, CM-3 | Pull-request review history and CI logs capture work summaries and blockers. | GitHub PR history; CI workflow logs. | Out-of-band approvals must be captured manually. |

## Reviewer Path

1. Read [Architecture overview](../architecture/overview.md).
2. Read [Threat model](../security/threat-model.md).
3. Review ADRs 0001-0007.
4. Inspect importer tests:
   - `tests/test_adopt.py`
   - `tests/test_red_team_run_dir.py`
   - `tests/test_audit_explain.py`
   - `tests/integration/test_e2e_synthetic.py`
5. Inspect MCP trust-tier tests in `keeper-manifest-mcp-server`.
6. Confirm remote CI status or local validation status in the latest handoff.

## Known Gaps

- OUTPUT_CONTRACT v1.2 detached minisign verification is opt-in via
  `--require-output-signature`; legacy migration signed fixture emission is still
  pending.
- D1 real anonymized fixture is still operator-gated on c3po output.
- GitHub-hosted Actions billing is blocked; local validation and self-hosted
  runners are the current signal.
- Some older file/JSON read paths need explicit byte ceiling review.
- Keeper Manifest has alignment evidence, not SOC 2 or NIST certification.
