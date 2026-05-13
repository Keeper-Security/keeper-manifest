# SCAFFOLD — `keeper_manifest/policy/`

## Purpose

Policy-as-Code engine that validates manifests against external policy languages (OPA Rego, Cedar) before apply. Optional surface; the CLI only invokes it when a `--policy-file` (or equivalent) is supplied.

## Files

| File | Role |
|---|---|
| `__init__.py` | Public re-exports. |
| `engine.py` | `PolicyEngine` enum, `PolicyViolation` / `PolicyResult` dataclasses, subprocess-based OPA / Cedar evaluators with a hard `POLICY_EVAL_TIMEOUT_SECONDS = 30`. |

## Where to land new work

| Change | Land here |
|---|---|
| New policy backend | extend `PolicyEngine` enum and add an evaluator function in `engine.py`. |
| Stricter timeout / sandboxing | `engine.py`; mirror constants in `docs/security/threat-model.md`. |
| New violation severity or fields | `PolicyViolation` dataclass + serialization helpers; update tests. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Policy eval bounded by 30s | available | `POLICY_EVAL_TIMEOUT_SECONDS` in `engine.py`. |
| Stub backends report `evaluated=False` | available | `PolicyResult.evaluated` flag. |
| No silent passes when binary missing | available | `PolicyResult.error` populated when OPA/Cedar binary not on PATH. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- CLI entrypoint: [`../cli/main.py`](../cli/main.py)
- Threat model: [`../../docs/security/threat-model.md`](../../docs/security/threat-model.md)
- Tests: `tests/test_policy_*.py`

## Reasoning notes

Policy evaluation is deliberately external (subprocess to `opa` / `cedar`) so Keeper Manifest does not embed a policy DSL. Failures must be loud: a missing binary or a timeout returns `passed=False` with a populated `error`, never a quiet pass.
