# [upstream] Service Mode policy matching is first-token-only

**Component:** Commander Service Mode - `service/decorators/auth.py::policy_check`
**Tested version:** 18.0.7
**Severity:** Medium - limits least-privilege allowlists; forces operators to grant
broader access than intended

---

## Summary

The Service Mode policy check (`policy_check` in `auth.py`) matches the incoming command
against the allowlist by comparing only `command.split(" ")[0]` - the first space-delimited
token. This means it is impossible to allowlist a specific sub-command (e.g.
`pam project list`) without also granting access to all sibling sub-commands under the same
top-level verb (e.g. all of `pam`).

## Repro

Configure the daemon allowlist with `pam project list` as the sole permitted command.
Then submit:

```
pam project list --format=json   # intended: allowed
pam project delete <uid>         # not intended: still allowed (same first token: "pam")
```

Both requests pass policy_check because the check evaluates only `"pam"`, not the full
command string.

## Expected behaviour

Policy matching should support prefix-path semantics, e.g.:

- `pam` - allows any `pam …` command (current behaviour, but should be explicit)
- `pam project list` - allows only the specific sub-command

This enables operators to configure read-only allowlists without inadvertently granting
write access to destructive sub-commands under the same top-level verb.

## Evidence

Code path: `auth.py::policy_check` in the Service Mode decorator (Commander 18.0.7 source,
read during lab session 2026-06-11). Confirmed by constructing an allowlist with only
`pam project list` and observing that `pam` write-verb requests also pass policy.

Session evidence: `docs/live-proof/2026-06-11-service-mode-transport-smoke.md`.

## Impact

Operators who need read-only PAM access via Service Mode (e.g. keeper-manifest
`--provider service` for discover-only flows) must allowlist all of `pam`, which includes
destructive mutations. This undermines the least-privilege intent of Service Mode policy.

## Proposed resolution

Extend `policy_check` to compare the allowlist entry against the full command prefix
(split on whitespace), so that `"pam project list"` matches `pam project list …` but not
`pam project delete …`. Keep single-token entries (`"pam"`) as wildcard prefixes for
backwards compatibility.
