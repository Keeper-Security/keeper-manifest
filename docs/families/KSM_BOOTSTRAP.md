# Bootstrap KSM - first application, share, and client config

**Family schema:** _(CLI workflow; steady state uses `keeper-ksm.v1`)_  
**Support classification:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists **KSM bootstrap and application lifecycle through `keeper-ksm.v1`** as Supported for app lifecycle, share, helper bootstrap, and usage reporting, with declarative app-marker re-plan still documented as a readback limit. This document covers the `keeper-manifest bootstrap-ksm` operator entrypoint that prepares `KsmLoginHelper`.

## What this gives you

Provision or reuse a Keeper Secrets Manager application, share the Commander admin login record into it, mint and redeem a client configuration, and verify the client sees the record. After bootstrap, flip `KEEPER_MANIFEST_LOGIN_HELPER=ksm` and point env vars at the new config for non-interactive sessions.

## When you'd reach for it

Reach for this once per automation estate (or per environment) before running declarative `keeper-ksm.v1` applies, so Commander sessions and CI jobs stop depending on long-lived passwords in shell history.

Teams that rotate admin passwords frequently should script bootstrap reruns with `--overwrite` only after verifying the output path is correct - accidental clobbering of unrelated configs is a common operator mistake. Document which Keeper record UID backs the helper in your internal inventory so offboarding can revoke it deliberately.

## Shape

Bootstrap is flag-driven; declarative app graphs use `keeper-ksm.v1`:

```yaml
schema: keeper-ksm.v1

apps:
  - uid_ref: ksm.app.acme-automation
    name: "ACME Platform Automation - KSM App"
    scopes:
      - CONFIGURATION
      - RECORD
    allowed_ips:
      - 203.0.113.10/32

record_shares:
  - record_uid_ref: keeper-vault:records:rec.acme.ci.deploy-key
    app_uid_ref: keeper-ksm:apps:ksm.app.acme-automation
    editable: false
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) documents `keeper-ksm.v1` Commander apply scope (create/delete/share updates). [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) shows `keeper-ksm.v1` **`apply(commander)` yes**.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) treats `keeper-ksm.v1` as Supported for app lifecycle, client rows, shares, helper bootstrap, and KSM usage reporting, with declarative ApplicationRecord marker re-plan still documented as a readback limit. Config outputs and future token-shaping rows stay outside the Commander-backed contract until a concrete Commander surface lands.

## What's still upstream

Full declarative config-output lifecycle waits on Commander support. Bootstrap CLI prepares automation credentials; it is not a substitute for future steady-state token operations.

## How it combines

- After bootstrap, run [`examples/use-cases/ksm-owner/acme-ksm-apps.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/acme-ksm-apps.yaml) through the standard CLI loop.
- Inter-agent coordination can use `KsmBus` APIs from [`KSM_INTEGRATION.md`](KSM_INTEGRATION.md) once the bus record exists (`--with-bus`).

## Try it

```
pip install 'keeper-manifest[ksm]'
keeper login
keeper-manifest bootstrap-ksm \
  --app-name acme-keeper-manifest-admin \
  --admin-record-uid <ADMIN_RECORD_UID> \
  --config-out ~/.keeper/acme-ksm-config.json
keeper-manifest validate examples/use-cases/ksm-owner/acme-ksm-apps.yaml
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md)
- **Example folder:** [`examples/use-cases/ksm-owner/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#preview)

## Design notes

Flags: `--create-admin-record`, `--overwrite`, `--first-access-minutes`, `--unlock-ip`, `--with-bus`. Re-bootstrap reuses apps by title, regenerates clients, and refuses to clobber config files without `--overwrite`. Cleanup requires Commander `secrets-manager app remove` plus record deletion only for disposable rows. Bus creation provisions `keeper-manifest-agent-bus-directory` with a `topics` custom field when enabled.

Bootstrap touches multiple sensitive APIs (record share, app create, client redeem); enable Web UI auditing before running in regulated tenants so security teams can trace each step. If `--create-admin-record` is used, populate TOTP before relying on `KsmLoginHelper` - bootstrap intentionally does not enroll OTP on your behalf.

Store `--config-out` paths in restricted directories (`chmod 600`) - KSM configs are bearer artifacts; loose permissions have triggered real incidents.

If bootstrap fails halfway, collect partial artifacts (app UID, client id) before cleanup so support can reconcile orphaned resources.

Never reuse bootstrap scripts from ticketing systems verbatim - pin versions (`keeper-manifest --version`) in runbooks to avoid surprise flag changes.
