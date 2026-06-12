# [upstream] Service Mode worker: `whoami` returns HTTP 500 "NoneType object is not iterable"

**Component:** Commander Service Mode worker (HTTP API layer)
**Tested version:** 18.0.7
**Severity:** Medium — diagnostic command broken; may indicate uninitialised worker state

---

## Summary

Submitting `whoami` through the Service Mode API returns HTTP 500 with the error
`'NoneType' object is not iterable`. The command is expected to return the currently
authenticated account details.

## Repro

```bash
# Service Mode daemon running with queue mode, standard allowlist including "whoami".
POST /api/v2/executecommand-async
{
  "command": "whoami"
}
# Poll /api/v2/status/<id> → DONE
# GET /api/v2/result/<id>
```

**Actual response body:**

```
HTTP 500
'NoneType' object is not iterable
```

## Expected behaviour

`whoami` should return the authenticated enterprise account details, e.g.:

```json
{
  "user": "admin@example.com",
  "enterprise": "Example Corp",
  ...
}
```

## Evidence

- Live lab session 2026-06-11, same Rocky host and daemon as issue #001.
- Session evidence in `docs/live-proof/2026-06-11-service-mode-transport-smoke.md`.
- Auth, policy enforcement, and async pipeline all function correctly for other commands
  in the same session, so this is not a connectivity or authentication issue.

## Hypothesis

The `NoneType` error suggests the worker is attempting to iterate over a field that is
`None` at the point `whoami` runs. This could be a missing enterprise-state warmup
(`params.enterprise` is `None` until `api.query_enterprise(params)` is called), or a
worker that does not fully initialise the session state before handling commands.

## Impact

`whoami` is a standard diagnostic command. If it fails with a 500, it undermines
confidence in the worker state for other commands and makes session debugging difficult.
