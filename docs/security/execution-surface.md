# Execution-surface review

Keeper Manifest invokes local programs and imports optional integrations. Those
operations are safe only when the executable, module search path, working
directory, environment, and input files come from the intended trust domain.
Treat manifests and repository checkouts as untrusted until reviewed; do not
infer safety from structured argv, `shell=False`, or a read-only command label.

## Automated tripwire

The source inventory at
`scripts/security/execution-sinks.json` records direct AST-visible execution
and dynamic-import call sites across
`src/keeper_manifest`, the MCP and drift-watch packages, integrations, and
scripts. The CI check is:

```bash
uv run python scripts/security/execution_surface.py --check
uv run python scripts/security/execution_surface.py --report
```

The check also rejects literal `sys.executable -m ...` launches that omit
Python's `-P` safe-path flag. If the inventory changes, inspect the complete
report, review the new or removed call sites against the trust boundaries
below, and update the baseline only after that review:

```bash
uv run python scripts/security/execution_surface.py --update
```

This is a **review tripwire, not a proof of safety**. Static inventory cannot
fully resolve indirect calls, executable lookup through `PATH`, external tools'
own plugin behavior, or every dynamic import assembled at runtime. An unchanged
inventory does not mean a changed call site is safe.

## Execution boundaries

| Surface | Trust rule and regression coverage |
|---|---|
| Keeper Commander subprocesses | Run in a fresh private working directory so checkout files cannot act as Commander commands or config. Keep argv structured and bounded. |
| Python module children | Use `-P` before `-m`; exercise the real CLI/MCP entry points with a poisoned `click.py` in the checkout. |
| Custom login helpers | They are executable Python code. Require an absolute, operator-controlled path outside the current Git worktree. |
| MCP child processes | Dispatch typed tools only, use safe-path Python launches, and pass a minimal environment. Live-provider credentials are deliberately added only under the explicit live-provider opt-in. |
| Kubernetes `kubectl` | A kubeconfig is executable configuration: an `exec` authentication plugin can run during live planning, including `kubectl get`. The manifest does not select the kubeconfig; only run live operations with operator-controlled kubeconfig files and plugin executables. Mock PR checks must not use `kubectl` or live credentials. |
| Terraform `keeper_pam_environment` module | Terraform's external data source runs the configured `python_executable` bridge during `terraform plan`; the bridge then launches `keeper_manifest_bin`. These selectors are executable-code inputs, and a basename allowlist is not executable provenance. Only run Terraform plans against reviewed configuration with trusted absolute executables and a controlled `PATH`; never run a privileged plan on an untrusted PR checkout. |
| Terraform through Keeper Manifest | Workspace execution is separate from the bridge module and requires the documented explicit CLI/API opt-in. Keep it disabled for untrusted workspace code. |

The kubeconfig and Terraform observations above are conditional trust risks, not
manifest-only RCEs in the reviewed paths. A downstream privileged workflow that
loads PR-controlled kubeconfig, plugin binaries, Terraform configuration,
variable files, or executable selectors would cross that boundary and must be
audited separately. The repository's documented PR manifest validation uses
the mock provider and should remain credential-free.

## Change-review checklist

For every new or changed process, dynamic import, plugin, executable selector,
or integration call:

1. Trace which inputs control the executable/module, argv, cwd, environment,
   config path, and files read.
2. Identify whether an untrusted manifest, pull request, or run-dir can control
   any of those inputs, directly or through an environment variable or `PATH`.
3. Determine whether credentials or a live Keeper/Kubernetes/Terraform session
   are available to the process before any approval boundary.
4. Add an adversarial regression test that plants or substitutes the relevant
   file/executable and exercises the real entry point without real credentials.
5. Update the inventory after review, explain the trust decision in the PR, and
   run the full repository gates.

No scan can certify that every issue has been found. For high-impact changes,
combine this inventory with an independent code review and a focused external
penetration test; report the exact entry points exercised and the remaining
untested trust assumptions.
