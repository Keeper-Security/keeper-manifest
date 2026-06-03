> **This file is the at-a-glance tour for new readers. For the full capability matrix tied to specific commands, see [`docs/capabilities/TOUR.md`](docs/capabilities/TOUR.md).**

# Keeper Manifest — 10-Minute Engineering Tour

Ten minutes from now you'll know exactly which YAML families are real today versus roadmap — and you'll have run one mock `plan` that prints a JSON diff you could paste into a PR comment.

If you only have one minute, jump to [§3 First apply: empty vault to PAM gateway](#3-first-apply-empty-vault-to-pam-gateway). Otherwise keep reading top-to-bottom.

## 1. What Keeper Manifest Does

Keeper Manifest manages Keeper tenant state as code. The CLI loads a manifest, validates the schema and cross-references, compares desired state with live Keeper state, then applies the safe delta through one provider:

| Provider | Role |
|---|---|
| **mock** | Offline validation, tests, examples, and rehearsals. |
| **commander** | Live Keeper writes through Keeper Commander. |
| **service** | Remote daemon mode for orchestrated environments. |

## 2. Key Concepts

| Concept | Meaning |
|---|---|
| **Manifest** | YAML or JSON desired state for one resource family, such as `pam-environment.v1` or `keeper-ksm.v1`. |
| **Provider** | Execution backend: mock, Commander, service, REST/env provider, or external CLI shim. |
| **Plan** | Field-level delta between desired state and live state. Exit `0` means clean; exit `2` means changes pending. |
| **Apply** | Executes the plan and writes ownership markers where the family supports them. |
| **Ownership marker** | Keeper Manifest's guardrail: unmanaged records stay untouched. |

## 3. First Apply: Empty Vault To PAM Gateway

1. Install from the repo:

   ```bash
   pip install -e ".[dev]"
   ```

2. Validate and preview a PAM baseline offline:

   ```bash
   keeper-manifest --provider mock validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
   keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
   ```

3. Apply with Commander after login context is correct:

   ```bash
   keeper-manifest --provider commander apply examples/use-cases/pam-administrator/acme-pam-baseline.yaml
   ```

## 4. Resource Families

Keeper Manifest registers **55** schema families. The table mirrors the support contract in `docs/capabilities/` and keeps delivery class separate from product maturity.

| Status | Families |
|---|---|
| **20 Commander-backed apply paths** | `pam-environment.v1`, `keeper-vault.v1`, `keeper-vault-sharing.v1`, `keeper-ksm.v1`, `msp-environment.v1`, `msp-target-admin-bootstrap.v1`, `keeper-enterprise.v1`, `keeper-enterprise-api-key.v1`, `keeper-scim.v1`, `keeper-policy.v1`, `rotation-policy.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`, `workflow-gate.v1`, `keeper-siem.v1`, `keeper-tunnel.v1`, `device-approval.v1`, `keeper-automator.v1`, `keeper-manifest-spec.v1`, `epm-policy.v1` |
| **15 Partial Commander apply paths** | `pam-connection-profile.v1`, `keeper-drive.v1`, `keeper-epm.v1`, `keeper-privileged-access.v1`, `keeper-pam-extended.v1`, `jit-access.v1`, `gateway-ha.v1`, `keeper-integrations-events.v1`, `keeper-integrations-identity.v1`, `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1`, `cspm-remediation.v1`, `secret-scanner-bridge.v1` |
| **2 REST / env providers** | `ai-token.v1`, `keeper-ai-policy.v1` |
| **2 External CLI shims** | `keeper-k8s-eso.v1`, `keeper-terraform.v1` |
| **16 Upstream gaps** | `nhi-agent.v1`, `ai-agent.v1`, `cloud-jit.v1`, `db-access-policy.v1`, `agent-memory-policy.v1`, `agentic-skill-policy.v1`, `mcp-server-allowlist.v1`, `mcp-secrets-binding.v1`, `ai-act-profile.v1`, `ai-agent-trust-chain.v1`, `keeper-agent-kit.v1`, `pipeline-ephemeral-environment.v1`, `itsm-approval-gate.v1`, `slack-approval-gate.v1`, `spiffe-binding.v1`, `pqc-policy.v1` |

Authoritative status lives in [CAPABILITY_STATUS.md](./docs/capabilities/CAPABILITY_STATUS.md). Row-level staging lives in [KEEPER_MANIFEST_CAPABILITY_MATRIX.md](./docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

## 5. Common Patterns

| Pattern | Current implementation |
|---|---|
| **Rotation** | `rotation-policy.v1` writes through `PAMCreateRecordRotationCommand`; SaaS rotation uses `pam saas config/set/update`. |
| **JIT** | Native Vendor PAM lifecycle is pending; today the operational pattern is workflow-gated PAM access plus explicit rotation on release. |
| **SIEM** | `keeper-siem.v1` routes Keeper audit events to webhooks through Commander audit-alert rules. |
| **Compliance evidence** | `compliance-bundle.v1` generates report-backed JSON evidence files; attestation records remain manual. |
| **KSM refs** | Secret values stay out of YAML via KSM/env references and `keeper-manifest ksm-ref`. |

## 6. Contributing A New Family

1. Add or update the schema under `keeper_manifest/core/schemas/`.
2. Add a Pydantic model and loader in `keeper_manifest/core/`.
3. Add a diff builder that emits deterministic `Change` rows.
4. Wire plan/apply dispatch in `keeper_manifest/cli/main.py`.
5. Add a mock-provider apply path first, then a Commander/REST/CLI provider path.
6. Add regression tests for validate, diff, mock apply, and live-provider command mapping.
7. Run `python3 scripts/coverage/capability_audit.py --fail-on-drift` so registry, matrix, gap analysis, and examples stay aligned.
8. Update `CAPABILITY_STATUS.md`, `KEEPER_MANIFEST_CAPABILITY_MATRIX.md`, and `GAP_ANALYSIS.md` with verified claims only.
