# Drift watch - periodic plan loop for Git-reviewable PAM drift

**Family schema:** _(daemon CLI; plans `pam-environment.v1` and other families in the watched file)_
**Support classification:** preview-gated daemon mode - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (`keeper-manifest drift-watch`: set `KEEPER_MANIFEST_PREVIEW` env to a value containing the substring `drift-watch`).

## What this gives you

`keeper-manifest drift-watch` runs a timed loop: plan a manifest, interpret exit codes, and optionally open pull requests when drift is detected. It turns "declarative intent vs tenant reality" into a continuous signal suitable for the same review mechanics you use for code.

## When you'd reach for it

Reach for this when you already trust `plan --json` output and want unattended detection of PAM drift across a long horizon - without claiming GA automation until preview gates are removed from status.

Security architects often pair this with refusal packs and capability-honest examples: drift-watch does not invent apply safety; it surfaces differences for humans or downstream automation.

Run it only on hosts with tightly scoped GitHub tokens or SCM credentials: the loop's power is opening automation that can propose broad changes. Combine organization-level branch protection, mandatory reviews, and separate apply workflows so drift-watch never merges its own patches unchecked.

## Shape

Drift watch consumes the same manifest files as ordinary plan/apply. Example watched path for lab verification:

```yaml
schema: pam-environment.v1
version: "1"
name: acme-pam-baseline

gateways:
  - uid_ref: gw.acme-prod
    name: "ACME Production PAM Gateway"
    mode: reference_existing
# ... resources and configurations ...
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists `keeper-manifest drift-watch` under **Supported** as a **preview daemon mode** gated on `KEEPER_MANIFEST_PREVIEW` containing `drift-watch`. Tests such as `src/tests/test_drift_watch_preview_gate.py` pin the gate.

Until the preview gate is lifted in status text, treat automation as experimental: enable explicitly, read stderr/next_action, and keep humans in the merge path.

## What's still upstream

Productization (default-on operator UX, managed service packaging, vendor-neutral PR integrations) is outside this brief. The preview env gate must remain documented wherever drift-watch is mentioned for customers.

## How it combines

- Runs against `pam-environment.v1` baselines that encode gateways, configs, and resources (for example [`examples/use-cases/pam-administrator/acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml)).
- Consumes the same exit-code contract as `plan` (`2` when changes exist per [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md)).
- Complements **security-architect** refusal annotations: watch for drift, refuse unsafe apply scopes separately.

## Try it

```
export KEEPER_MANIFEST_PREVIEW=drift-watch
keeper-manifest --provider mock drift-watch examples/use-cases/security-architect/acme-refusal-pack.yaml --interval 300 --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Example folder:** [`examples/use-cases/security-architect/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/security-architect/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

Drift watch builds on the plan engine's deterministic exit codes and JSON summaries - without those, autonomous loops would be unsafe. Keep `KEEPER_MANIFEST_PREVIEW` semantics stable: substring match on `drift-watch` is the current tripwire. Operators should scope `KEEPER_MANIFEST_GITHUB_REPO` and tokens only on hosts that already run privileged automation; the command does not replace IAM review.

Expect transient **5** exits when Commander sessions expire mid-loop - teach supervisors to restart auth instead of mutating manifests to silence errors. Logging includes manifest path, interval, and last plan hash (if available) so operators can correlate PRs with daemon cycles without leaking secrets from plan JSON.

Add health checks that fail closed when preview env vars disappear mid-run - otherwise production hosts can silently downgrade to unsupported modes while still executing the binary.

Prefer systemd/launchd units with explicit `Environment=KEEPER_MANIFEST_PREVIEW=drift-watch` so operators can `systemctl cat` the guardrail instead of hunting shell profiles.

Document an on-call playbook for "plan flip-flops" caused by legitimate emergency console edits - sometimes the correct outcome is merging a hotfix manifest, not silencing the daemon.

Require service accounts running drift-watch to use short-lived machine identities rotated faster than the drift interval - long-lived personal tokens undo the security story.

Document backoff schedules when SCM rate-limits PR creation - hammering APIs triggers org-wide bans that are painful to undo.

If drift-watch shares credentials with other automations, isolate filesystem ACLs - shared `.netrc` files have leaked tokens across teams.

Rotate GitHub PATs used for PR creation on the same cadence as PAM admin passwords - parity reduces forgotten automation blast radius.
