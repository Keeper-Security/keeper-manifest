# EU AI Act profile (`ai-act-profile.v1`)

!!! warning "Draft - schema only"
    `ai-act-profile.v1` ships as a **schema-only** family at the current release line: `validate` and mock-plan work, but live evidence collection, oversight-gate enforcement, and audit-package output are **not** part of this release. This document orients the manifest's intent. It is **not** an EU AI Act compliance attestation or risk-management assessment. Do not cite in regulatory filings.

**Annex III** high-risk AI systems face an EU enforcement readiness date of **August 2, 2026**. Operators must evidence **Article 9** (risk management), **Article 12** (automatic logging), and **Article 14** (human oversight).

## What `ai-act-profile.v1` does

The manifest declares how **Keeper Manifest governance families** line up with those obligations, in particular:

- `ai-token.v1` - scoped agent capability bundles and lifecycle alignment with risk controls.
- `mcp-secrets-binding.v1` - credential access governance for MCP / agent tool surfaces.
- `ai-agent-trust-chain.v1` - delegated trust and chaining rules between agents.

**Logging (`logging_requirements`):** Targets Art. 12. Teams typically plan **365-730 day** retention; models capture whether **inputs**, **outputs**, **credential access**, and **human overrides** are logged (minimum retention is modeled with `retain_days`).

**Oversight (`oversight_gates`):** Targets Art. 14. Declare gates that tie an AI system `uid_ref` to `slack-approval-gate.v1` or `itsm-approval-gate.v1` via `approval_gate_ref`. The `stop_button` flag documents that operators can interrupt or stop the system.

## Audience and positioning

Designed for **EU enterprises** deploying AI agents where **Keeper** governs credentials and access. Declaratively binding **Art. 12** logging expectations and **Art. 14** human gates to manifests is differentiated: few PAM vendors ship a declarative, versionable mapping from infrastructure intent to AI Act obligations.

See `examples/ai-act/acme-ai-act-profile.yaml` and `src/tests/test_ai_act_profile.py`.
