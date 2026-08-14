# Database access policy - session rules for KeeperDB-backed database paths

**Family schema:** `db-access-policy.v1` (version as declared in each manifest)  
**Support classification:** planned Commander apply / upstream-gap on live enforcement - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) and [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) (`apply(commander)` is **planned** for this family; tunnel proxy toggles on `pam-environment.v1` resources remain manually mediated where the provider raises `CapabilityError`).
**Recheck trigger:** Commander exposes database access-policy writer and readback for DB session/RBAC grants.

## What this gives you

Declare who is allowed to open database sessions, how long those sessions last, whether SQL assist runs, and how DDL or large reads are audited. The family models policy rows keyed to PAM database resources (`uid_ref`) so the same manifest can express JIT ephemeral versus standing modes and optional local proxy ports for client-style connectivity.

## When you'd reach for it

Reach for this when you are standardizing KeeperDB Proxy and database session behavior alongside `pam-environment.v1` database resources. Use it when security wants TTLs, concurrent session caps, and audit posture expressed next to the resources teams already name in YAML, instead of only in runbooks.

Bring database architects in early: account modes (`jit_ephemeral`, `jit_checkout`, `standing`) imply different risk stories - declaring them in data avoids “surprise standing access” debates during incidents.

## Shape

```yaml
schema: db-access-policy.v1
version: "1"
name: acme-db-access-policy
manager: keeper-manifest

rules:
  - uid_ref: res.db-prod-mysql
    db_engine: mysql
    account_mode: jit_ephemeral
    jit_ttl_minutes: 60
    allowed_users:
      - alice@acme.com
      - bob@acme.com
    sql_assist: read_only_assist
    db_proxy_enabled: true
    db_proxy_local_port: 3307
    idle_timeout_minutes: 30
    max_session_duration_minutes: 120
```

## What's supported today

Per [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md), `db-access-policy.v1`: `validate` **yes**, `plan` **yes**, `apply(mock)` **yes**, `apply(commander)` **planned** (upstream-gap class for Commander-backed convergence). Treat public claims as bounded by that row: offline schema and mock rehearsal are solid; live Commander apply is not a supported contract in the matrix sense.

No additional narrative in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) names this family verbatim; do not claim GA Commander enforcement beyond the matrix warning without new status text there.

## What's still upstream

Commander-complete apply and readback for every nested audit and proxy field remain dependent on product surfaces. Recheck when Commander exposes database access-policy writer/readback for DB session and RBAC grants. On `pam-environment.v1`, `tunnel_settings` that imply KeeperDB Proxy mutation require a manual `pam tunnel edit` step when apply raises `CapabilityError` (see original provider note retained in Design notes).

## How it combines

- Pairs with `pam-environment.v1` manifests that declare matching `pamDatabase` `uid_ref` values (for example `res.db-prod-mysql` alongside gateway and configuration rows).
- Pairs with `rotation-policy.v1` when database credentials are rotation-managed outside the session policy file.
- Pairs with **JIT access** patterns on related resources for consistent time boxing across SSH and database paths (separate families; plan together in one invocation when refs overlap).

## Try it

```
keeper-manifest validate examples/db_access/acme-db-access-policy.yaml
keeper-manifest --provider mock plan examples/db_access/acme-db-access-policy.yaml --json
keeper-manifest --provider mock apply examples/db_access/acme-db-access-policy.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Example folder:** [`examples/db_access/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/db_access/) (canonical `acme-db-access-policy.yaml`)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#upstream-gaps) - alignment with upstream-gap language for guarded behaviors

## Design notes

KeeperDB Proxy ships with newer gateway and vault combinations; this family captures declarative intent for proxy ports, idle limits, and session maximums on policy rows. `pam-environment.v1` carries related optional `tunnel_settings` (`db_proxy_enabled`, `db_proxy_uid_ref`, `db_proxy_local_port`); those fields are not claimed as carried by `pam project import` JSON. They exist for validation and ref resolution ahead of operator-driven tunnel edits. Commander applies proxy changes on tunnel records via `pam tunnel edit` with a database tunnel selector on supported builds; `CommanderCliProvider.apply_plan` raises `CapabilityError` when `tunnel_settings.db_proxy_enabled` is true in the batch, with `next_action` text pointing at the manual tunnel command. SQL assist modes, audit alert flags, and account mode enums must stay aligned with the packaged JSON Schema; unknown category strings or engines fail validation early.

When proxy ports collide with local developer defaults, resolve at the manifest layer - never silently pick alternate ports in apply code without updating YAML, or drift detection will disagree with human intent.

Database handles (`res.db-prod-mysql`) must exist in the paired `pam-environment.v1` graph before policy rows reference them, or stage 3 reference validation fails fast.

For standing access rows, require separate risk approvals in change tooling - this manifest family cannot encode your entire governance stack, only the technical knobs Keeper understands.

Cross-link to JWT/SAML session policies only when those systems consume exported summaries - otherwise keep YAML focused on database knobs.

Treat `sql_assist: full_assist` as privileged - pair manifests with AI usage policies from compliance stakeholders.
