# `scripts/smoke/` — live-smoke harness

End-to-end create -> verify → clean re-plan → destroy against a real Keeper tenant. The only sanctioned path for live mutation. No ad-hoc CLI.

---

## Architecture (Modular Refactoring)

To support high readability, security auditing, and long-term maintainability, the monolithic `smoke.py` script has been modularized into a cohesive package structure. The main `smoke.py` acts as a backward-compatible facade, delegating to focused internal modules:

```
                          smoke.py (Facade Entrypoint)
                                     │
         ┌──────────────┬────────────┴───┬───────────────┬──────────────┐
         ▼              ▼                ▼               ▼              ▼
     _runner.py     _scenarios.py   _manifests.py   _live_ops.py   _smoke_types.py
         │              │                │               │              │
         └──────────────┴────────────┬───┴───────────────┴──────────────┘
                                     ▼
                                 _state.py (Centralized State with property-routing)
```

### Modular File Matrix

| File | Role |
|:---|:---|
| `smoke.py` | **Facade Entrypoint**. Exposes CLI arguments, maps parameters to the state engine, and boots the sequential or parallel runner. Features dynamic Python class properties (`SmokeModule`) for transparent, backward-compatible access to global state. |
| `_state.py` | **Centralized State Hub**. Encapsulates active scenarios, vault contexts, and config attributes. Implements PEP 562-like dynamic property getters and setters with circular-import-free thread safety. |
| `_smoke_types.py` | **Leaf Type Definitions**. Houses exception classes (`SmokeError`, `PreflightError`, `TenantConstraintError`, `SdkCommandError`), logging instances, output-tail decorators, and string/command-line formatters. |
| `_runner.py` | **Harness Orchestrator**. Implements `run_smoke()` (live cycle) and `run_offline_smoke()` (mock cycle). Executes the chronological pipeline: pre-flight, validation, plan (expect changes), apply, live-discovery verification, re-plan (expect clean), and teardown. |
| `_scenarios.py` | **Scenario Dispatcher**. Connects scenarios (`pamMachine`, `pamDatabase`, `pamDirectory`, etc.) to active resources, expected record schemas, description queries, and family resolvers. |
| `_manifests.py` | **Declarative Manifest Generator**. Writes YAML manifest variants (baseline, empty/destroy, companion, custom context nodes) to secure temp paths and runs pre-flight integrity audits. |
| `_live_ops.py` | **Live Executable Bridge**. Coordinates direct execution of the SDK subprocess (`keeper-manifest`), logs live stdout/stderr tails, manages administrative credentials, and implements the `destroy-by-marker` sweep contract. |
| `identity.py` | **Tenant Identity Probes**. Login bootstrap, KSM configuration checks, and target-user credential provisioning. |
| `sandbox.py` | **Tenant Sandbox Scaffolder**. Handles resource groups, shared folders, and Gateway/PAM integrations for isolated testing. |
| `scenarios.py` | **Scenario Spec Registry**. The definitive catalog of resources and post-apply assertions. |

---

## Registered scenarios (see `scenarios.py`)

| Name | Resource type | Status | Notes |
|---|---|---|---|
| `pamMachine` | `pamMachine` | live-verified | Reference live-smoke scenario. |
| `pamDatabase` | `pamDatabase` | scenario available + offline-tested | Live cmd: `--scenario pamDatabase`. |
| `pamDirectory` | `pamDirectory` | scenario available + offline-tested | Live cmd: `--scenario pamDirectory`. |
| `pamRemoteBrowser` | `pamRemoteBrowser` | bucketed support (P3) | Supported rows are in `docs/capabilities/COMMANDER.md` P3.1; dirty/list/audio fields stay gated. |
| `pamUserNested` | `pamMachine` w/ nested `users[]` | available offline | Proves nested-user shape through schema/model/planner/normalize. |
| `pamUserNestedRotation` | nested `pamUser` w/ `rotation_settings` | supported on Commander 18.0.0+ | `resources[].users[]` rotation only; top-level/resource rotation stays blocked. |

---

## Where to land new work

| Change | File | Sibling to copy |
|---|---|---|
| New scenario (resource type) | `scenarios.py` (new `ScenarioSpec`) + `tests/test_smoke_scenarios.py` (offline shape check) | `pamDirectory` scenario in both files |
| New invariant verifier | `scenarios.py` (per-spec `verify`) | pamDatabase `database_type` check |
| New tenant-identity probe | `identity.py` | gateway resolution helper |
| New sandbox folder | `sandbox.py` | resources/users folder helpers |
| New runner CLI flag | `smoke.py` + `tests/test_smoke_args.py` | `--keep` |

---

## Hard rules

- **Live mutation only via this harness.** Never script ad-hoc `keeper` mutations from agents.
- **No secrets in stdout/stderr/log artifacts.** Honour redaction patterns; `SMOKE_NO_CLEANUP=1` for failure-case inspection only.
- **Cleanup is destroy-by-marker.** Never delete records the SDK doesn't own.
- **One scenario per `--scenario` invocation.** Bulk matrix runners (sequential or parallel) live outside this repo.
- Login helper defaults to `profile`; `env` is the GA login proof via the in-tree `EnvLoginHelper`. Override via `--login-helper`.

---

## Reconciliation vs design

| Requirement | Status | Evidence |
|---|---|---|
| `pamMachine` create -> verify -> destroy | available + live-green | `scenarios.py` |
| `pamDatabase` / `pamDirectory` / `pamRemoteBrowser` cycles registered | available | `scenarios.py`, `tests/test_smoke_scenarios.py` |
| Nested `pamUser` shape covered offline | available | `pamUserNested` scenario |
| Nested-`pamUser` rotation clean re-plan | open (CAPABILITY_STATUS.md P2.1) | apply OK; re-plan still drifts pre-fix |
| `pamRemoteBrowser` clean re-plan | open (CAPABILITY_STATUS.md P3) | DAG merge available; tenant verification pending |
| Adoption / field-drift / two-writer smokes | DEFERRED — needs second-account tenant proof |
