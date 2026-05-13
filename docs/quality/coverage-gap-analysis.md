# Coverage Gap Analysis

Command:

```bash
python3 -m pytest --cov=keeper_manifest --cov-report=term-missing --cov-report=html \
  --ignore=tests/live --ignore=tests/integration --ignore=tests/perf
```

Current line coverage: **86%**.

## Files below 70% line coverage

| File | Current % | Target % | Gap nature | Priority |
|---|---:|---:|---|---|
| `keeper_manifest/cli/main.py` | 68 | 72 | Large Click router with many command branches and option-error paths. | P1 |
| `keeper_manifest/providers/_commander/pam_extended.py` | 67 | 75 | PAM extended Commander adapter edge/error paths. | P1 |
| `keeper_manifest/providers/_commander_mixins/enterprise.py` | 63 | 72 | Enterprise read/write helpers and fallback branches. | P1 |
| `keeper_manifest/providers/_commander_mixins/ksm.py` | 68 | 75 | KSM app lifecycle edges and Commander result parsing. | P1 |
| `keeper_manifest/providers/_commander_mixins/sharing.py` | 62 | 70 | Sharing orchestration, invitation/permission failures, folder branches. | P1 |
| `keeper_manifest/providers/_commander_mixins/workflow_epm.py` | 65 | 72 | Workflow/EPM command builders and unsupported capability branches. | P2 |
| `keeper_manifest/providers/commander_library_provider.py` | 37 | 70 | Library-provider scaffold is intentionally stub-heavy and operator-gated. | P3 |
| `keeper_manifest/providers/pam_workflow_argv.py` | 46 | 75 | Argv builder option matrices and validation branches. | P1 |

## Top 10 critical uncovered paths

1. `keeper_manifest/cli/main.py` API token / JWT and MCP-adjacent command branches.
2. `keeper_manifest/cli/main.py` import / config parse error branches around large local JSON / YAML inputs.
3. `keeper_manifest/providers/_commander_mixins/sharing.py` share-folder / share-record failure handling and accepted-invite edge cases.
4. `keeper_manifest/providers/_commander_mixins/enterprise.py` enterprise write rejection and partial-data readback branches.
5. `keeper_manifest/providers/_commander_mixins/ksm.py` KSM create / update / delete error branches.
6. `keeper_manifest/providers/pam_workflow_argv.py` unsupported or malformed workflow argv combinations.
7. `keeper_manifest/providers/_commander/pam_extended.py` Commander output parse failures and unsupported PAM extended resources.
8. `keeper_manifest/core/spiffe_runtime.py` JWT / SVID error branches and trust-domain mismatch handling.
9. `keeper-manifest-mcp-server` JSON-RPC parse / error branches and oversized-input guard follow-up.
10. `keeper_manifest/providers/commander_library_provider.py` Library-provider implementation paths once operator approval moves it beyond scaffold.

## Largest absolute misses

| File | Missed lines | Coverage | Notes |
|---|---:|---:|---|
| `keeper_manifest/cli/main.py` | ~720 | 68% | Very large Click router; needs decomposition before high-yield tests. |
| `keeper_manifest/providers/mock.py` | ~160 | 85% | Many provider-family branches; broad but lower-risk offline code. |
| `keeper_manifest/providers/_commander_mixins/vault.py` | ~155 | 78% | Live / Commander branch matrix; requires careful mocks. |
| `keeper_manifest/providers/_commander_mixins/enterprise.py` | ~145 | 63% | Enterprise live read/write branches. |
| `keeper_manifest/providers/_commander_mixins/sharing.py` | ~130 | 62% | Invitation / permission / folder edge paths. |

To reach 90% line coverage with the current denominator (~24,100 statements),
misses must drop by ~1,000 lines. This is not a single focused patch; it
requires either decomposing `keeper_manifest/cli/main.py` or building substantial
Commander-provider mock matrices.

## Queued higher-yield work

- Add table-driven tests for `pam_workflow_argv.py` option matrices.
- Split `keeper_manifest/cli/main.py` high-risk command callbacks into smaller
  tested modules before chasing branch coverage.
- Add sharing-mixin tests for invitation pending, accepted, declined, and
  permission downgrade paths.
- Keep `commander_library_provider.py` below target until Library-provider is
  explicitly approved for live promotion.

## Recently fixed

| Test | Path covered |
|---|---|
| `test_opa_engine_timeout_returns_error` | OPA subprocess timeout handling. |
| `test_terraform_plan_timeout_raises_capability_error` | Terraform plan timeout to `CapabilityError`. |
| `test_resolve_via_commander_timeout_returns_none` | ESO bridge Commander fallback timeout. |
| `test_request_json_rejects_oversized_response` | Commander Service Mode response-size cap. |
| `test_apply_timeout_raises_capability_error` | Kubernetes `kubectl apply` timeout. |
| `tests/test_obs.py` | `JSONFormatter` output, env levels, correlation propagation, secret-field redaction. |
| `tests/security/test_log_redaction.py` | Bearer / API-key / password / controlled-key adversarial log redaction. |
| `tests/test_resource_limits.py` | Keeper Manifest MCP frame/argument caps, CSV row caps, JSON/YAML depth caps. |
| `tests/properties/test_manifest_parsing.py` | Additional parser fuzz properties for edge CSV, malformed audit logs, vault shape failures, Commander config parse failures. |

## See also

- [Testing](../operations/testing.md) — main pytest, coverage, and performance commands.
- [Fuzz coverage](fuzz-coverage.md) — property-based parser coverage.
