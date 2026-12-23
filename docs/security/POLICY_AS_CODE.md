# Keeper Manifest - Policy-as-Code (OPA / Cedar)

Status: Preview design. OPA evaluation is wired through `opa eval`. Cedar is
roadmap-only: `validate_policy(..., engine=CEDAR)` returns `evaluated=false`
and must not be treated as a policy pass.

## Subprocess isolation and breaking change

Both policy engine subprocesses (`opa` and `cedar`) run from a private temporary
working directory (`0700`) with a minimal allowlisted environment containing
only basic runtime variables (`PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `LANG`,
`SYSTEMROOT`, `WINDIR`, `PATHEXT`). No `KEEPER_*`, `KSM_*`, or other caller
environment variables are passed to the child process.

**Breaking change (OPA, no opt-out):** Before running `opa eval`, Keeper
Manifest queries `opa capabilities --current`, removes the `http.send`,
`opa.runtime`, and `net.lookup_ip_addr` built-in functions, sets `allow_net` to
`[]`, and passes the resulting file with `--capabilities`. Existing Rego
policies that depend on `http.send`, `opa.runtime`, or `net.lookup_ip_addr`
will fail to compile and return `decision="error"`. There is no opt-out flag.

If querying or restricting capabilities fails (non-zero exit, invalid JSON,
unexpected schema, timeout, or OS error other than a missing `opa` binary),
evaluation fails closed with `decision="error"`, `passed=false`, and
`evaluated=false` without falling back to unrestricted execution. A missing
`opa` binary continues to return `decision="unavailable"`.

When `opa eval` exits non-zero with an empty `stderr`, Keeper Manifest extracts
and scrubs structured error messages from OPA's JSON `stdout` (or falls back to
scrubbed plain `stdout`, then the exit code) so error results are never blank.

## What it enables

```bash
keeper-manifest validate manifest.yaml --policy policies/baseline.rego
# Validates: schema yes | references yes | policy: 2 violations no
#
# POLICY VIOLATION: pamMachine 'res.db-prod' has no rotation_settings - rotation required
# POLICY VIOLATION: pamConfiguration 'cfg.prod' missing required tag 'cost_center'
```

PAM access decisions become version-controlled, peer-reviewed policy code -
not clicked in a UI and forgotten.

## Competitive landscape

| Vendor | Policy-as-Code for PAM | OPA integration | Cedar support |
|---|---|---|---|
| **Keeper + Keeper Manifest** | yes | yes opa eval bridge | roadmap (`evaluated=false` stub only) |
| Idira (formerly CyberArk) | Partial (Conjur RBAC) | no | no |
| BeyondTrust | no | no | no |
| HashiCorp Vault | yes (Sentinel) | Partial | no |
| AWS | yes (IAM + Cedar) | N/A | yes native |

## The pitch

> "Your PAM access decisions are as important as your IAM policies.
> IAM has been policy-as-code for years (OPA, Cedar, Sentinel).
> PAM hasn't - until now. Keeper Manifest adds OPA validation to every `keeper-manifest validate`
> run, turning your PAM manifest CI pipeline into a compliance gate.
> No PAM vendor outside HashiCorp has available this."
