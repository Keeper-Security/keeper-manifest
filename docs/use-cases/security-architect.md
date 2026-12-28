# Security Architect / CISO - policy spine across every Keeper plane

**Who this is for:** Leaders who reconcile blast radius against vault + PAM + enterprise directories, insist on deterministic refusal envelopes, orchestrate audits, drive emergency revocation, and wire AI assistants via MCP tooling without sacrificing human approval.

## Current operating surface

Security architects rarely own a single family - they supervise **every** row in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

Operator workflows that ship today:

- `keeper-manifest refusal` - offline policy refusal checks with strict exit semantics.
- `KEEPER_MANIFEST_PREVIEW=drift-watch keeper-manifest drift-watch manifests/*.yaml` - preview daemon for unattended drift signalling (polling + optional PR integrations).
- `keeper-manifest audit explain <run-dir>/audit.log` - legacy migration audit-chain forensics (`audit` subgroup).
- `keeper-manifest panic-revoke` - **disabled** (exits `1` without editing manifests, because YAML comments do not revoke live credentials). Use `keeper pam action rotate -r <UID>` or `keeper enterprise-user --lock <email>`.

MCP layering:

- The in-repo [`../mcp/MCP_SERVER.md`](../mcp/MCP_SERVER.md) documents lifecycle tools surfaced through `python3 -P -m keeper_manifest.cli mcp serve`.
- The companion `keeper-manifest-mcp-server` package README enumerates broader governance verbs (for example `keeper-manifest.blast_radius`, `keeper-manifest.policy_check`, `keeper-manifest.propose_revoke`, `keeper-manifest.propose_offboard`) with explicit read versus propose classifications - cite that README when onboarding security reviewers.

Use `python3 -P -m keeper_manifest.cli audit explain <path-to-audit.log> --summary` alongside `refusal` whenever investigating migration-collected evidence, and `python3 -P -m keeper_manifest.cli orient` when you need an operator digest before opening incident bridges.

Governance payloads such as `agent-memory-policy.v1`, `agentic-skill-policy.v1`, and `mcp-server-allowlist.v1` remain Commander-upstream-gap for live enforcement even though manifests validate cleanly.

## Snapshot your existing tenant

Practice refusal checks against [`examples/use-cases/security-architect/acme-refusal-pack.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/security-architect/acme-refusal-pack.yaml); transcripts live in [`evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/security-architect/evidence/) (`refusal-eval.txt`, `validate.txt`, `plan.json`, `apply-dry-run.txt`).

Security reviews pair **declared YAML** with **live posture queries**:

```
python3 -P -m keeper_manifest.cli scan nhi-drift --manifests ./manifests --live
python3 -P -m keeper_manifest.cli report security-audit-report --sanitize-uids --quiet
```

Treat PAM baselines lifted from Commander JSON (`keeper-manifest export`) as the authoritative graph for IAM adjacency discussions.

## A first apply

Architects scrutinize manifests authored by teammates:

```
python3 -P -m keeper_manifest.cli refusal corp/platform.yaml --json
python3 -P -m keeper_manifest.cli --provider commander validate corp/platform.yaml --online
python3 -P -m keeper_manifest.cli --provider commander plan corp/platform.yaml --json
```

Refusal emits exit code `2` when ERROR-class violations remain - integrate that signal into CI the same way you gate other quality thresholds.

Approve apply only once refusal + MCP policy checks satisfy your control matrix.

## Combining families

**Cross-family blast radius.** Model dependencies by reusing canonical `uid_ref` handles (`gw.prod`, `cfg.prod`, teams, MSP codes) consistent with [`examples/templates/minimal-lab.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/minimal-lab.yaml). Even when AI families cannot apply, their schema presence forces teams to document intended scope.

**Emergency revocation.** Do not rely on `panic-revoke` (disabled; exits `1`). Rotate compromised credentials immediately with `keeper pam action rotate -r <UID>` and lock affected accounts with `keeper enterprise-user --lock <email>`.

## Where to go next

- [`../security/threat-model.md`](../security/threat-model.md)
- [`../security/POLICY_AS_CODE.md`](../security/POLICY_AS_CODE.md)
- [`../families/DRIFT_WATCH.md`](../families/DRIFT_WATCH.md)
- [`src/keeper-manifest-mcp-server/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/README.md)

## Verification status

[`examples/use-cases/security-architect/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/security-architect/evidence/)
