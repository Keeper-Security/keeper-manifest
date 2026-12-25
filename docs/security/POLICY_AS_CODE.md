# Keeper Manifest - Policy-as-Code (OPA / Cedar)

> **Preview.** You can check a manifest against your own [Open Policy Agent](https://www.openpolicyagent.org/) (OPA) or Cedar policy through the MCP server or the Python API. There is no `--policy` flag on `keeper-manifest validate`.

## Use your own policy

Install the `opa` or `cedar` command, then point the MCP server at your policy:

```bash
export KEEPER_MANIFEST_POLICY_PATH=/path/to/baseline.rego
export KEEPER_MANIFEST_POLICY_ENGINE=opa
keeper-manifest-mcp-server
```

The `policy_check` tool then runs your policy as well as the built-in rules. If the engine is missing or fails, the result is `unavailable` or `error`. Never treat either as a pass. See [Policy check states](../mcp/MCP_SERVER.md#policy-check-states-and-provenance).

To run only the built-in rules from the command line:

```bash
keeper-manifest refusal manifest.yaml
```

## Isolation and OPA restrictions

Both policy engine subprocesses (`opa` and `cedar`) run from a private temporary
working directory (`0700`) with a minimal allowlisted environment containing
only basic runtime variables (`PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `LANG`,
`SYSTEMROOT`, `WINDIR`, `PATHEXT`). No `KEEPER_*`, `KSM_*`, or other caller
environment variables are passed to the child process.

**OPA restrictions (no opt-out):** Before running `opa eval`, Keeper
Manifest queries `opa capabilities --current`, removes the `http.send`,
`opa.runtime`, and `net.lookup_ip_addr` built-in functions, sets `allow_net` to
`[]`, and passes the resulting file with `--capabilities`. Rego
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

## See also

- [MCP server reference](../mcp/MCP_SERVER.md)
- [Execution-surface review](execution-surface.md)
