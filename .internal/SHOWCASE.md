# Keeper Manifest internal review showcase

Audience: one-pass review by Keeper engineering and product. Skim sections.
Click through commands only if you want to run them. Estimated reading time:
5 to 7 minutes.

Companion documents: [`PITCH.md`](../docs/PITCH.md) for the external pitch,
[`CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md) for the per-family support
classification, [`onboarding.md`](../docs/onboarding.md) for the 30-minute engineer
onboarding.

## TL;DR (90 seconds)

Ten demo identities work easily by hand. Past that you need a declarative
layer. Every identity vendor that scaled built one. PAM has not had this yet
because PAM has historically sold to security teams while declarative tooling
has sold to platform teams. The agent era is pushing those teams together.
Whoever gets there first owns the lane.

Keeper Manifest (`keeper-manifest`) is that lane for Keeper. It gives the
tenant a `validate`, `plan`, `apply`, `diff` lifecycle across vault, sharing,
KSM, policy, MSP, and PAM-adjacent migration state. It is the missing IaC
layer that Commander's imperative model and the Terraform provider's narrower
coverage do not deliver today. KeeperAI Guardian watches behaviour at runtime;
Keeper Manifest adds planned, granular control before runtime. The two are
complementary.

| Today's state | Evidence |
|---|---|
| Public repo, MIT licensed | `LICENSE`, `NOTICE`, `CONTRIBUTING.md` |
| PyPI publish wired through OIDC Trusted Publisher | `.github/workflows/publish.yml`, `docs/RELEASING.md` |
| Pentest sweep cleared | 16-finding sweep closed; both Keeper Manifest HIGH blockers patched |
| Commander-backed wrapper ready for review | Enterprise-gated wrapper + redaction tests |
| MSP target-admin pattern documented | Bind + promote + subprocess pattern with worked example (`docs/msp/target-admin-provisioning.md`) |

## What changes for a Keeper customer (3 minutes)

### Today, without Keeper Manifest

A Keeper enterprise admin who wants to provision 50 users, assign roles, share
folders, enforce policy, and then prove what changed runs a sequence of
imperative commands or clicks through the Web Vault. There is no native
tenant-wide plan, no field-level diff, no drift check, and no Git-reviewed
change record.

### Tomorrow, with Keeper Manifest in the loop

```yaml
# enterprise-state.yaml
schema: keeper-enterprise.v1
version: "1"
metadata:
  tenant: acme
spec:
  users:
    - email: alice@acme.com
      roles: [eng-admin]
      node: Engineering
    # ... 49 more ...
  sharing:
    - folder: "Engineering Secrets"
      share_with: [eng-admin]
      permission: edit
  policy:
    enforce_2fa: required
    min_password_length: 16
```

```bash
$ keeper-manifest plan enterprise-state.yaml
+ create_user(alice@acme.com)
+ assign_role(alice, eng-admin)
+ share_folder("Engineering Secrets", eng-admin, edit)
~ enforce_policy(2fa, required)  # changed from optional

$ keeper-manifest apply enterprise-state.yaml
OK 50 users created
OK 50 role assignments
OK 1 folder shared
OK 1 policy enforced
```

PR review of access changes. Drift detection. Reproducible audits. The GitOps
operating model enterprises already use for cloud infrastructure, applied to
their identity and secrets layer.

## Live demo, runnable in about 4 minutes

> The commands below run today from a clean Keeper Manifest checkout and use a
> sanitised migration run-dir fixture. Step 4 can swap `--provider mock` for
> `--provider commander` once credentials are loaded.

### Step 1: verify run-dir output and render a Keeper Manifest manifest

```bash
keeper-manifest import-from-keepercmd \
  examples/01-verify-existing-rundir/fixtures/demo-run-dir \
  --dry-run \
  --verbose \
  --output /tmp/keeper-manifest-showcase-import.yaml
# Expected: audit.log chain verified; 3 paired adoption candidates
```

### Step 2: validate the generated manifest

```bash
keeper-manifest validate /tmp/keeper-manifest-showcase-import.yaml
# ok: vault (3 uid_refs)
```

### Step 3: plan the tenant delta

```bash
keeper-manifest --provider mock plan /tmp/keeper-manifest-showcase-import.yaml --json
# Exit 2 is expected here: changes are present, no conflicts
```

### Step 4: apply boundary, dry-run first

```bash
keeper-manifest --provider mock apply /tmp/keeper-manifest-showcase-import.yaml --dry-run
# Exit 2 is expected here too: the dry-run has creates to show
# Live apply after review:
# keeper-manifest --provider commander apply /tmp/keeper-manifest-showcase-import.yaml --auto-approve
```

### Step 5: audit explain

```bash
keeper-manifest audit explain \
  examples/01-verify-existing-rundir/fixtures/demo-run-dir/audit.log \
  --summary
```

### Step 6: MSP target-admin bootstrap

For MSP workflows where Keeper Manifest needs to provision an admin on a child
Managed Company, Keeper Manifest uses the bind, promote, subprocess pattern
documented at [`docs/msp/target-admin-provisioning.md`](../docs/msp/target-admin-provisioning.md)
and exercised in `examples/05-msp-target-admin-bootstrap/`. The pattern avoids
the device-approval gate that naive automation hits by capturing the MSP
admin's `device_token` at user-create time, promoting through
`enterprise-role --add-admin`, and validating with a separate Commander
subprocess.

That pattern is worth review because it discharges a common blocker for any
MSP automation product Keeper may ship.

## How Keeper Manifest fits Keeper's product surface (60 seconds)

Keeper Manifest does not duplicate Commander or the Terraform provider. It
sits on top of Commander, exposes a declarative loop, and uses Commander
itself for every mutation. Roughly one third of the modeled families are
live-proven against a real Keeper tenant today; the rest are schema-only or
preview-gated and labelled honestly in [`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md).
Family count is a vanity metric. Live-proven family count is the real one.

## What integration looks like operationally (60 seconds)

| Asset | Transfer mechanism | Effort |
|---|---|---:|
| `github.com/Keeper-Security/keeper-manifest` | Repo transfer to Keeper-Security org | 30 min |
| `pypi.org/project/keeper-manifest` | PyPI ownership transfer | 30 min |
| Trusted Publisher OIDC | Reconfigure for new repo path | 15 min |
| Documentation source | Plain markdown in `docs/`. No hosted docs site today. Re-host after transfer. | 15 min |
| Sandbox tenant references | Out of scope for the repository | n/a |

Total: about two hours of Keeper engineer time to receive.

## Risk and mitigation snapshot

| Risk | Mitigation |
|---|---|
| Python 3.11+ floor vs Commander's broader floor | Make Keeper Manifest opt-in through `keepercommander[migrate]` if Commander ever wraps it. Base Commander stays as-is. |
| Surface area too wide | Honest support classification per family in [`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md). Preview-gated families fail loud at apply, not silent. |
| Upstream packaging hook for `keeper migrate` | Disclosed; the Keeper Manifest CLI demo path runs without it. Only a hypothetical wrapped `keeper migrate ...` UX would depend on it. |
| Security posture | Symlink-safe artifact reads, redacted shim args, and pentest sweep closure are in place. See `docs/security/`. |
| Maintenance burden | One stable narrow library API for the Tier 1 surface (`LIBRARY_API.md`). Standalone Keeper Manifest modules remain for everything outside that contract. |

## Three asks (decision points for internal review)

1. **Decide ownership.** Confirm whether Keeper takes over the repository and
   PyPI account, leaves them external, or closes Keeper Manifest as a Keeper
   concern. `HANDOVER.md` documents the receiving steps either way.
2. **Decide timeline.** Confirm whether 2026 Q3 is realistic for a first
   Keeper-published release of `keeper-manifest`.
3. **Designate review owners.** Name the Keeper PM and EM who own the review.

## Where to dig deeper

- [Hands-on demo walkthrough](../docs/DEMO.md), 10-minute self-guided demo.
- [`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md), per-family support classification.
- [`PITCH.md`](../docs/PITCH.md) and [`PITCH_EXEC_SUMMARY.md`](../docs/PITCH_EXEC_SUMMARY.md), shorter framings for different audiences.
- [`onboarding.md`](../docs/onboarding.md), 30-minute engineer onboarding.
