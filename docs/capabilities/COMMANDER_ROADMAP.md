# Commander API Roadmap for Keeper Manifest

This document tracks the Commander API availability needed to promote upstream-gap
families from validate-only to full Commander-backed apply paths.

Each row maps a family to the Commander class/command it needs and the known or expected
Commander version that will provide it.

## How to use this

When a new keepercommander release ships:
1. Run `python3 scripts/coverage/capability_audit.py` to see current family status.
2. Check this table against the Commander changelog.
3. For each family that now has a Commander API: open a PR implementing the apply path.
4. The PR must include: `apply_*_plan` method, `_APPLY_DISPATCH` entry, live-smoke test.

## Upstream-gap families

| Family | Commander API needed | Known/expected Commander version | Notes |
|--------|---------------------|----------------------------------|-------|
| `keeper-ksm.v1` record-share | `KSMRecordShareCommand` stable readback | >18.0.0 (TBD) | Mock covers NOOP with `_noop_if_applied` |
| `keeper-drive.v1` | `DriveListCommand` stable with folder/file keys | >18.0.0 (TBD) | Safe to re-apply; no data loss |
| `nhi-agent.v1` | `NHIAgentCommand` or product API lifecycle writer | Roadmap-aligned; not yet in Commander 18.0.3 | Schema-first leadership; keep fields aligned with Keeper NHI inventory/governance work |
| `ai-agent.v1` | `AIAgentCommand` or product API lifecycle writer | Roadmap-aligned; not yet in Commander 18.0.3 | Schema-first leadership; keep fields aligned with Keeper AI governance work |
| `cloud-jit.v1` | `CloudJITCommand` | Not yet in Commander | Schema-first leadership |
| `db-access-policy.v1` | `DBAccessPolicyCommand` | Not yet in Commander | Schema-first leadership |
| `mcp-server-allowlist.v1` | `MCPAllowlistCommand` | Not yet in Commander | Schema-first leadership |
| `mcp-secrets-binding.v1` | `MCPSecretsBindingCommand` | Not yet in Commander | Schema-first leadership |
| `pqc-policy.v1` | `PQCPolicyCommand` | Not yet in Commander | Schema-first leadership |
| `keeper-siem.v1` | `SIEMConfigCommand` + syslog sink routing | Not yet in Commander | KSM syslog dump workaround available |
| `keeper-cspm.v1` | `CSPMReportCommand` | Not yet in Commander | Schema-first leadership |
| `keeper-epm.v1` full apply | `EPMPolicyApplyCommand` | Commander 18.x | Schema + read partial; apply pending |
| `keeper-automator.v1` | `AutomatorApplyCommand` | Not yet in Commander | Schema and discover wired |
| `secret-scanner-bridge.v1` | `SecretScannerConfigCommand` | Not yet in Commander | Schema-first leadership |
| `cspm-remediation.v1` | `CSPMRemediationCommand` | Not yet in Commander | Schema-first leadership |
| `keeper-bridge.v1` | `BridgeSyncCommand` | Not yet in Commander | Schema-first leadership |

## Partial families pending Commander stabilisation

| Family | Blocked on | Notes |
|--------|-----------|-------|
| `keeper-ksm.v1` app-scope readback | Stable KSM app inventory | Re-plan creates until readback lands |
| `keeper-drive.v1` | Stable folder/file keys | Re-apply safe, no data loss |

## Commander version pin

`pyproject.toml` pins `keepercommander>=18.0,<19`. When a new Commander 18.x minor or patch ships:
1. Verify the upstream-gap families above against the changelog and the imported package probes.
2. Lift the minimum pin only when Keeper Manifest requires a newly-shipped lifecycle surface.
3. Run the full test suite against the new Commander version.
4. Open waves for each newly-available family.
