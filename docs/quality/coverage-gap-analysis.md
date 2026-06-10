# Coverage Gap Analysis

Measured on 2026-06-10.

```bash
python3 -m pytest -q --cov=keeper_manifest --cov-report=term -k 'not live'
```

Result: **80.14% line coverage** (`39,646` statements, `7,872` misses).
The latest non-live gate run reported **4,610 passed, 37 skipped, 202 deselected**.
The CI floor is **80%**, rounded down from the measured total.

## T28 Delta

T28 changed the risk profile from **Commander mixin gaps** to **CLI, migrate,
shim, and bootstrap gaps**.

| Measure | Before T28 | After T28 |
|---|---|---|
| Commander mixins below 70% | `enterprise.py` 63%, `ksm.py` 68%, `sharing.py` 62%, `workflow_epm.py` 65% | None below 70%; `msp.py` is exactly 70%. |
| Added test functions in wave commit `41abd9f` | n/a | 253 new `test_*` functions. |
| Added test files in wave commit `41abd9f` | n/a | 18 new test files; T28 target coverage spans 17 Commander apply/readback modules. |
| Total collected tests | 3,912 at `086fe5f` commit evidence | 4,194 collected locally on 2026-05-17. |

T28 covered these Commander apply/readback modules:

| Module | Current coverage | Test focus |
|---|---:|---|
| `_commander_mixins/compliance.py` | 98% | Evidence bundle, CMMC, DORA, scheduler/export fail-closed paths. |
| `_commander_mixins/gateway_ha.py` | 98% | `max_instances`, unsupported HA topology, bad gateway selectors. |
| `_commander_mixins/integrations.py` | 100% | Events, identity, API keys, domain/SCIM/automator paths. |
| `_commander_mixins/siem.py` | 100% | Audit-alert CRUD, recipients, malformed readback. |
| `_commander_mixins/keeper_drive.py` | 81% | Folder/file create, root fallback, share/permission errors. |
| `_commander_mixins/tunnel.py` | 75% | Tunnel config readback and plan snapshot use. |
| `_commander_mixins/workflow_epm.py` | 73% | Workflow, policy, EPM, privileged access, SaaS rotation, connection profiles. |
| `_commander_mixins/enterprise.py` | 71% | SCIM, enterprise writes, enforcement readback boundaries. |
| `_commander_mixins/msp.py` | 70% | Managed company context and CRUD edges. |
| `_commander_mixins/ksm.py` | 75% | KSM app/share/client readback and drift ignores. |
| `_commander_mixins/sharing.py` | 77% | Record share, folder ACL, sidecar, KSM-share error filtering. |
| `_commander_mixins/vault.py` | 79% | Marker records, typed vault rows, folders, attachments. |
| `_commander_mixins/rotation.py` | 73% | Rotation policy readback and PAM extended upstream-gap guards. |
| `_commander_mixins/enterprise_api_key.py` | 80% | Generate/revoke/readback and bad token IDs. |
| `_commander_mixins/pam_core.py` | 81% | PAM dispatch, discover paths, provider state. |
| `_commander_mixins/msp_target_admin_bootstrap.py` | 80% | Admin bootstrap, TOTP storage, role attach paths. |
| `_commander_mixins/transport.py` | 76% | Commander subprocess/session failure handling. |

## Files Below 70%

| File | Coverage | Gap nature | Priority |
|---|---:|---|---|
| `keeper_manifest/cli/cmd_rehearse_report.py` | 0% | Rehearsal report command has no current unit harness. | P1 |
| `keeper_manifest/cli/cmd_ksm_ref.py` | 18% | KSM ref scan/show/inject CLI branch matrix. | P1 |
| `keeper_manifest/cli/discover.py` | 23% | Legacy discover CLI adapter and serialization paths. | P1 |
| `keeper_manifest/core/spiffe_runtime.py` | 23% | JWT-SVID parsing and trust-domain failure paths. | P1 |
| `keeper_manifest/migrate/transformers/*` | 29-43% | Format-specific rewrite branches for Docker Compose, Terraform, GitHub Actions, Kubernetes, YAML, and base helpers. | P2 |
| `keeper_manifest/cli/cmd_scan.py` | 36% | Scanner command branches and report rendering. | P2 |
| `keeper_manifest/shim/_bundle.py` | 44% | Bundle shim command branches. | P2 |
| `keeper_manifest/cli/cmd_migrate.py` | 46% | Migration CLI branch matrix. | P1 |
| `keeper_manifest/cli/cmd_pull.py` | 47% | Pull/import-from-vault CLI paths. | P2 |
| `keeper_manifest/core/__init__.py` | 47% | Public re-export surface. | P3 |
| `keeper_manifest/cli/cmd_misc.py` | 52% | Large command group with many help/error branches. | P2 |
| `keeper_manifest/governance/blast_radius.py` | 53% | Proposal impact classification branches. | P2 |
| `keeper_manifest/core/manifest.py` | 56% | Multi-family loader and parser edge cases. | P1 |
| `keeper_manifest/secrets/bootstrap.py` | 62% | KSM bootstrap cache and Commander record parsing. | P1 |
| `keeper_manifest/cli/cmd_validate.py` | 64% | Online validation and renderer branches. | P2 |
| `keeper_manifest/governance/refusal.py` | 67% | Refusal receipt edges. | P3 |
| `keeper_manifest/shim/_commands.py` | 68% | Shim command facade edge paths. | P3 |

## Highest-Yield Next Work

1. Add tests around `cmd_ksm_ref.py`, `cmd_migrate.py`, and `cmd_pull.py`; these
   are user-facing CLI surfaces with low coverage and high operator value.
2. Cover `core/manifest.py` parse/narrowing branches; this improves every
   manifest family.
3. Add KSM bootstrap cache/readback tests before tightening broad defensive
   parsing in `secrets/bootstrap.py`.
4. Keep Commander mixin coverage above 70% while closing the remaining active
   mypy regressions listed in [Typing Gate](typing.md).

## See Also

- [Testing](../operations/testing.md) for pytest, coverage, and performance commands.
- [Fuzz coverage](fuzz-coverage.md) for property-based parser coverage.
