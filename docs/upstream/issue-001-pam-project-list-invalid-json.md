# [upstream] Service Mode worker: `pam project list --format=json` returns "Invalid JSON response"

**Component:** Commander Service Mode worker (HTTP API layer)
**Tested version:** 18.0.7
**Severity:** High - blocks keeper-manifest `--provider service plan` for any PAM family

---

## Summary

When a Service Mode worker receives `pam project list --format=json`, it returns HTTP 400
with `{"error":"Invalid JSON response"}` instead of the expected JSON record list. The same
command succeeds with exit 0 when run directly via the Commander CLI subprocess, confirming
the defect is in the worker's output-capture or JSON-serialisation path, not in the
underlying command logic.

## Repro

```bash
# Start the Service Mode daemon with queue mode and PAM in the allowlist.
# Then, using the lab service API key, submit:
POST /api/v2/executecommand-async
{
  "command": "pam project list --format=json",
  "format": "json"
}
# Poll /api/v2/status/<id> → DONE
# GET /api/v2/result/<id>
```

**Actual response body:**

```json
{"error": "Invalid JSON response"}
```

**HTTP status:** 400

## Expected behaviour

The result endpoint should return the same JSON that the CLI emits:

```json
[{"uid": "...", "name": "...", ...}, ...]
```

## Evidence

- Live lab session 2026-06-11 on a Rocky host running `commander-service` (port 23100),
  Commander 18.0.7, queue mode (`-q y`). Session evidence in
  `docs/live-proof/2026-06-11-service-mode-transport-smoke.md`.
- The underlying verb works: `pam project list --format=json` run via
  `CommanderCliProvider` (subprocess) returns well-formed JSON (smoke 2026-05-26).
- Other commands (`ls`, `tree`, `sync-down`) return correct results through the same
  worker, so the issue is specific to PAM command output serialisation.

## Impact

`CommanderServiceProvider.discover()` calls `pam project list`; the 400 response causes
`CapabilityError` and blocks all `--provider service plan` flows for `pam-environment.v1`
and related PAM families.

## Additional note - `service_config.json` writer/reader key divergence

Observed in the same session: the daemon re-saves `service_config.json` encrypted under its
in-memory (post-login-rotation) device key, causing `InvalidTag` on the next external read
**and on the daemon's own next restart**. This is a separate reliability issue. The config
file should either be re-saved under the on-disk device key, or the daemon should regenerate
its own key from the on-disk config rather than holding an in-memory rotated copy.
