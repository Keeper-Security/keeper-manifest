# Example 05 - MSP target-admin bootstrap

This example shows how to provision a child-MC admin user using the
bind+promote+subprocess pattern, then run `keeper-manifest plan` against that MC
authenticated as the new admin.

This is a worked example, not a Keeper Manifest runtime extension. Production workflows
should prefer a Keeper-approved provisioning helper when one is available.

## Prerequisites

- An MSP admin Commander config that has access to at least one child MC
- `keepercommander` >= 18 installed in the same Python environment as Keeper Manifest
- A reserved-domain email address for the new admin (for example,
  `*@example.com` in the lab tenant; replace with your reserved domain)

## Files

| File | Purpose |
|---|---|
| `bootstrap.py` | Provisions the target-admin user (bind+promote+subprocess) |
| `manifest.yaml` | Minimal target-MC Keeper Manifest manifest used to prove credentials |
| `README.md` | This file |

## Step 1 - Provision

```bash
python3 bootstrap.py \
  --msp-config ~/.keeper/msp-admin.config.json \
  --target-mc-uid <child-mc-uid> \
  --new-email new-admin-001@your-reserved-domain.com \
  --out-config ~/.keeper/target-admin-001.config.json
```

`bootstrap.py` does:

1. Loads MSP session, captures `device_token` + `private_key`
2. Switches MSP session into the target MC context
3. Runs `CreateEnterpriseUserCommand` for `new-email`
4. Captures the temporary master password record
5. Runs `EnterpriseRoleCommand` to promote new user to admin
6. Writes target-admin config with bound `device_token` + `private_key`
7. Validates with `subprocess.run([sys.executable, "-m", "keepercommander",
   "--config", out_config, "--batch-mode", "whoami"])`

## Step 2 - Plan

```bash
KEEPER_CONFIG=~/.keeper/target-admin-001.config.json \
  keeper-manifest plan --provider commander manifest.yaml
```

The plan runs as the new target-admin. Apply with `keeper-manifest apply` when ready.

## Keeper Manifest workflow integration

Keep the bootstrap as a pre-apply subprocess boundary:

```bash
python3 bootstrap.py --msp-config "$MSP_CONFIG" \
  --target-mc-uid "$TARGET_MC_UID" \
  --new-email "$TARGET_ADMIN_EMAIL" \
  --out-config "$TARGET_ADMIN_CONFIG"

KEEPER_CONFIG="$TARGET_ADMIN_CONFIG" keeper-manifest plan --provider commander manifest.yaml
```

If a production helper becomes available for this pattern, replace the `python3 bootstrap.py ...` command with that helper invocation. Do not add a Keeper Manifest CLI verb for this bootstrap.

## Caveats

- Reserved domain required - Commander rejects auto-create on
  non-reserved domains
- The MSP session must currently have an active device that's been
  approved (the binding only transfers an already-approved device to the
  new user; it doesn't approve a new one)
- The new admin's first interactive login (for example, via Vault web UI)
  may still trigger device-approval - the pattern only guarantees the
  programmatic Commander login works
