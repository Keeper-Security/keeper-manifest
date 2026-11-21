# Vault Sharing

**Schema:** `keeper-vault-sharing.v1`, **Status:** Live; Supported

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
* **Share expiration:** set `expires_at` (ISO-8601 UTC) on a `share_folders` grantee row to time-limit access. Omitting `expires_at` on an UPDATE clears expiration (`--expire-at never` on apply).

## Design Notes

* **One-hop sharing topology:** `keeper-vault-sharing.v1` models shared-folder and record grants as explicit edges between a declared folder/record (`shared_folder_uid_ref` / `record_uid_ref`) and a principal (`user_email`, `team_uid_ref`, or `team_name`).
* **Deterministic convergence:** On `plan`, live ACLs returned by Commander (`tree --format json` when supported, or per-folder `share-folder` / `share-record` readback) are normalized against declared grantee rows; unmanaged principals (those without a matching `keeper-pam-declarative` ownership marker for the active manifest) are never removed even when `--allow-delete` is set (`--allow-delete` only removes manifest-owned principals omitted from the desired spec).
* **Batch execution:** Compatible `share-folder` and `share-record` mutations are coalesced into a bounded `keeper --batch-mode` stream with cooperative rate-limit pacing.

