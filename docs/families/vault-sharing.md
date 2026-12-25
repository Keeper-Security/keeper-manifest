# Vault Sharing

**Schema:** `keeper-vault-sharing.v1`, **Status:** Live; Partial (expiration changes fail closed)

Controls who can access which secrets, without going through the Admin Console for every change.

Applying sharing changes requires a live Keeper session (`--provider commander`). The mock provider can preview the plan but cannot validate ACL resolution.

## Example

```yaml
schema: keeper-vault-sharing.v1

shared_folders:
  - uid_ref: sf.engineering
    path: /Shared/Engineering
    defaults:
      manage_users: true
      manage_records: true
      can_edit: true
      can_share: false

share_folders:
  - kind: grantee
    uid_ref: sf.engineering.alice
    shared_folder_uid_ref: keeper-vault-sharing:shared_folders:sf.engineering
    grantee:
      kind: user
      user_email: alice@example.com
    permissions:
      manage_records: true
      manage_users: false
```

## Notes

* Users must already exist in the Keeper Enterprise before grants can be applied.
* Records referenced here must be defined in a `keeper-vault.v1` manifest.
* **Share expiration:** the schema accepts `expires_at` (ISO-8601 UTC), but
  live expiration changes and expiration clears now fail closed. The pinned
  Commander grant command syncs again after native ownership validation, so
  this provider cannot prove that the same owned folder is still targeted.
  Apply those changes manually until a UID-bound, same-session SDK route exists.

## Existing folders and shares

Export and adopt them with [`export --tenant` and `import`](../operations/adopt-existing-tenant.md). Pass `--folder-uid` with a private folder: ownership notes for folders and shares are kept there. Import never changes who has access.

## Design Notes

* **One-hop sharing topology:** `keeper-vault-sharing.v1` models shared-folder and record grants as explicit edges between a declared folder/record (`shared_folder_uid_ref` / `record_uid_ref`) and a principal (`user_email`, `team_uid_ref`, or `team_name`).
* **Deterministic convergence:** On `plan`, live ACLs returned by Commander (`tree --format json` when supported, or per-folder `share-folder` / `share-record` readback) are normalized against declared grantee rows; unmanaged principals (those without a matching `keeper-pam-declarative` ownership marker for the active manifest) are never removed even when `--allow-delete` is set (`--allow-delete` only removes manifest-owned principals omitted from the desired spec).
* **Batch execution:** only compatible, safely bound mutations may use batch
  execution; folder deletion and supported ACL changes revalidate native
  ownership on the same session and do not replay uncertain writes.

