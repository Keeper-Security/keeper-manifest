# SCAFFOLD — `keeper_manifest/providers/_commander_mixins/`

## Purpose

Mixin classes that compose `CommanderCliProvider`. Each mixin owns a coherent slice of provider behaviour (transport, vault, sharing, KSM, rotation, MSP, enterprise, workflow/EPM, PAM core, SIEM, SaaS rotation) so the concrete provider class stays a thin assembly.

The leading underscore signals this is internal; only `commander_cli.py` should subclass these mixins.

## Files

| File | Mixin |
|---|---|
| `transport.py` | Subprocess transport (`keeper` invocation, env propagation, retry/backoff). |
| `transport_service_mode.py` | Service-mode transport variant (long-lived `keeper` shell). |
| `pam_core.py` | Core PAM verbs (project import, gateway, resources). |
| `vault.py` | Vault record CRUD. |
| `sharing.py` | Shared-folder + record-sharing operations. |
| `ksm.py` | KSM app + secret management. |
| `msp.py` | Managed Service Provider operations. |
| `enterprise.py` | Enterprise admin verbs (teams, roles, enforcement). |
| `rotation.py` | Rotation-policy verbs. |
| `siem.py` | SIEM audit-alert CRUD via Commander `AuditAlert*` commands. |
| `workflow_epm.py` | Workflow + EPM verbs (grouped because of upstream coupling). |
| `workflow_epm_command.py` | Shared lazy Commander command runner and error normalization for workflow/EPM helpers. |
| `workflow_epm_epm.py` | EPM/PEDM discovery row parsing and manifest-shape normalization helpers. |
| `workflow_epm_jit.py` | JIT workaround payload/Commander-kwargs helpers. |
| `workflow_epm_privileged.py` | Privileged-access discovery and apply helper functions. |
| `workflow_epm_saas.py` | SaaS rotation discovery and apply helper functions. |
| `workflow_epm_workflow.py` | Workflow-gate and connection-profile normalization helpers. |
| `compliance.py` | Compliance evidence export + mapping-report-only stubs. |

## Composition

`CommanderCliProvider(<mixins...>)` orders mixins so the transport mixin is leftmost (rightmost in MRO is the resolution-default), then domain mixins. Adding a new mixin requires updating `commander_cli.py` and considering MRO impact.

## Where to land new work

| Change | Land here |
|---|---|
| New Commander verb in an existing family | matching `<family>.py` mixin. |
| New family that requires shared helpers | new `<family>.py` mixin + add to `commander_cli.py` MRO. |
| Transport-level retry / quota change | `transport.py`; mirror in `transport_service_mode.py` if relevant. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Mixins do not call `super()` cooperatively (single-inheritance call sites only) | available | mixin definitions delegate via explicit attribute access. |
| No mixin owns CLI argument parsing | available | mixins receive parsed inputs from `CommanderCliProvider`. |
| Transport timeouts honour `KEEPER_MANIFEST_COMMANDER_TIMEOUT` | available | `transport.py` env handling. |

## Sibling pointers

- Parent providers scaffold: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Helper subpackage: [`../_commander/SCAFFOLD.md`](../_commander/SCAFFOLD.md)
- Mixin tests: `tests/test_commander_*.py`

## Reasoning notes

The mixin split lets each family evolve independently while keeping `CommanderCliProvider` reviewable. Tests can subclass with a minimal mixin set when they only need one family's behaviour, which keeps the test surface small.
