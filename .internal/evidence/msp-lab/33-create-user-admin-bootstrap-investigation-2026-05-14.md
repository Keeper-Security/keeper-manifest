# Admin-Bootstrapped Create-User Path — Investigation

**Date:** 2026-05-14 14:02–14:10 UTC+1  
**Dispatch IDs:** Subagent E (86c5be71, primary), Subagent H (c62bf0a5, gap-filler)  
**Phase:** Strategic pivot from email-invite path  
**Status:** Investigation complete. Decision LOCKED: Option B.

---

## §1 Operator directive (verbatim quote)

> "no invite accept email links...... if you want to create MC users, the path is somewhere documented via create user and using the existing device token or so from the admin that created them. you get the credentials into the vault of the admin and do not need approval, can set up totp and access all the credentials.... the password setting during the initial login, sins the create user credential only works one time and then requires password change....."

---

## §2 Hypothesis under test

> The workspace does not support the simple story "`enterprise-user` with `--password` and without `--invite`." The synced Commander CLI capability material lists `EnterpriseUserCommand` flags (`--add`/`--invite`, roles, teams, lock, expire, `--extend` for vault-transfer consent, etc.) but no `--password` for `enterprise-user`. Instead, local documentation aligns the operator's "create user + device token + credentials in admin vault + no email approval" with `CreateEnterpriseUserCommand` (`keepercommander.commands.enterprise_create_user`), which binds the MSP admin's device identity into the new user's provisioning request (`encryptedDeviceToken`), creates a stashed vault record with the initial master password that the scripting admin reads from cache, then typically promotes the user with `EnterpriseRoleCommand`.

---

## §3 Evidence — In-repo references (from subagent E)

### Reference implementation

- **File:** `examples/05-msp-target-admin-bootstrap/bootstrap.py`
- **Pattern:** bind `device_token` + `private_key` → switch into MC params → `CreateEnterpriseUserCommand().execute(mc_params, email=..., name=...)` → returns `record_uid` → `api.sync_down(mc_params)` → read password field from record → optional `EnterpriseRoleCommand` promote (add_user + add_admin)
- **Key lines:** 131-148 (create + sync + read), 191-206 (params bind), 27-41 (top of file imports/structure)

### Canonical doc

- **File:** `docs/msp/target-admin-provisioning.md`
- **Quote:** "the only known-working sequence is the bind + promote + subprocess pattern."
- **Quote:** "`CreateEnterpriseUserCommand` ... sets: `user_rq.encryptedDeviceToken = LoginV3API.get_device_id(params)`"
- **Quote:** "Capture `params.device_token` ... AND `params.device_private_key` from the MSP session before invoking `CreateEnterpriseUserCommand`."

### DSK duplicate

- **File:** `/Users/martin/Downloads/Cursor tests/declarative-sdk-for-k/docs/msp/target-admin-provisioning.md` (canonical upstream version)
- **File:** `/Users/martin/Downloads/Cursor tests/declarative-sdk-for-k/docs/KEEPER_SHOWCASE.md` (cites the pattern)

### Current keeper-manifest `enterprise_user` CREATE wire (the email-invite branch we're pivoting away from)

- **File:** `keeper_manifest/providers/_commander_mixins/enterprise.py` lines 885-924
- **Current call shape:** `EnterpriseUserCommand(add=True, invite=True, email=[email], force=True)`

---

## §4 Evidence — Commander source wire-level mechanics (from subagent H)

### `CreateEnterpriseUserCommand.execute()` signature

- **File:** `/Users/martin/Downloads/Cursor tests/Commander/keepercommander/commands/enterprise_create_user.py:54`
- **Signature:** `def execute(self, params, **kwargs):` — kwargs from parser: `email`, `node`, `name`, `folder`, `verbose`

### Protobuf message

- **Outer:** `enterprise_pb2.EnterpriseUsersProvisionRequest` (carries `clientVersion` + `users[]`)
- **Inner:** `enterprise_pb2.EnterpriseUsersProvision`
- **Schema** (from `enterprise_pb2.pyi:1950-1984`):

  ```
  __slots__ = ("enterpriseUserId", "username", "nodeId", "encryptedData",
               "keyType", "fullName", "jobTitle", "enterpriseUsersDataKey",
               "authVerifier", "encryptionParams", "rsaPublicKey",
               "rsaEncryptedPrivateKey", "eccPublicKey", "eccEncryptedPrivateKey",
               "encryptedDeviceToken", "encryptedClientKey")
  ```

### Field-by-field population

| Field | Source in code |
|-------|----------------|
| `enterpriseUserId` | `EnterpriseCommand.get_enterprise_id(params)` |
| `username` | `email` from kwargs |
| `nodeId` | resolved node id |
| `encryptedData` | AES-v1 JSON `{"displayname": ...}` under enterprise tree key |
| `keyType` | `enterprise_pb2.ENCRYPTED_BY_DATA_KEY` |
| `enterpriseUsersDataKey` | EC-encrypted per-user data key to enterprise public key |
| `authVerifier` | from generated `user_password` + random salt + PBKDF2 iterations |
| `encryptionParams` | from same `user_password` + random salt + iterations + `user_data_key` |
| `rsaPublicKey`, `rsaEncryptedPrivateKey` | if not `params.forbid_rsa` |
| `eccPublicKey`, `eccEncryptedPrivateKey` | always |
| `encryptedDeviceToken` | `LoginV3API.get_device_id(params)` — admin session's device token |
| `encryptedClientKey` | random AES key encrypted under `user_data_key` |

**Note:** `fullName` and `jobTitle` are NOT populated by this command — display name is inside `encryptedData` JSON only.

### REST endpoint

`'enterprise/enterprise_user_provision'` (not `user/add` or `/api/v3/...`)

### `LoginV3API.get_device_id()` — what "device token from the admin" means

- **File:** `/Users/martin/Downloads/Cursor tests/Commander/keepercommander/loginv3.py:850-885`
- Returns raw bytes of the **admin Commander session's** device token (creating/registering one via `authentication/register_device` if missing).
- NOT the new user's device. The admin's session identity is what authorizes the provisioning.

### Return value

- On success (verbose=False): returns `record.record_uid` (string UID of the stashed credential record).
- On success (verbose=True): prints details, falls off end → returns `None`.
- On early validation failure: returns `None`.
- **File:** `/Users/martin/Downloads/Cursor tests/Commander/keepercommander/commands/enterprise_create_user.py:161-177`

### What mutates `params` / sync semantics

- `api.query_enterprise(params)` after provision.
- `record_management.add_record_to_folder` → sets `params.environment_variables[LAST_RECORD_UID]` and performs `vault/records_add`.
- `api.sync_down(params)` twice (after add and after optional OTS update).
- `get_device_id` may persist `params.device_token` / config if a new device was registered.

### Force-password-change RPC field — **DOES NOT EXIST**

- The protobuf `EnterpriseUsersProvision` has no `password_change_required` / `force_password_change` / similar slot.
- The only mention of forced change is a **client-side note string** on the stashed record:

  ```
  enterprise_create_user.py:152
  login_facade.notes = 'The user is required to change their Master Password upon login.'
  ```

- Server-side enforcement is **not derivable from the source tree**. Operator asserted it; could be implicit server policy. Treat as unverified.

### Stashed credential record details

- **Type:** `TypedRecord` with `type_name='login'` (default when type_name empty).
- **Fields** (via `LoginFacade`):
  - `title`: `"Keeper Account: {email}"`
  - `login`: email
  - `password`: generated 20-char master password (`user_password = generator.generate(20)`)
  - `url`: constructed `https://{server}/vault?...` with `email/{email}` path
  - `notes`: forced-change text (see above)
  - Optional `custom` field `"One-Time Share"` if OTS succeeds
- **Vault location:** admin's **personal user folder** by default (`record_pb2.user_folder`).
- If `--folder` kwarg is provided and resolves to a shared folder, lands there instead.
- The password is the user's **actual master password** for first login (NOT a one-time token).

---

## §5 Evidence — public scrape contradictions (from subagent H)

### Enterprise Guide notes both paths exist

**File:** `/Users/martin/Downloads/Cursor tests/keeper_public_scrape/output/notebooklm/docs-enterprise-guide.md:18867-18884`

> "Commander has hundreds of features. Specifically with regards to User and Team provisioning, the following commands are relevant:
> * create-user
> * enterprise-info
> ...
> There are two methods for creating user accounts with Commander:
> * Invite users to an enterprise with the `enterprise-user --add` command
> * Create new user accounts and vaults with the `create-user` command"

### Keeperpam doc DISAGREES with code

**File:** `/Users/martin/Downloads/Cursor tests/keeper_public_scrape/output/notebooklm/docs-keeperpam-part2.md:28-54`

> "When the `create-user` command is used Commander will create a new user account, and set the enterprise data key required for the account to share records with other accounts in the enterprise. To do this Commander must login to the new account once when it is created."
> "create-user requires Commander to login to the new account"

**This is stale.** `enterprise_create_user.py` (current code) does NOT log into the new account — it provisions remotely via REST + stashes credentials. The public doc reflects an older flow. **Trust the code.**

### Email Auto-Provisioning (different concept, mentioned for completeness)

**File:** `docs-enterprise-guide.md:19028-19032`

> "To facilitate the onboarding of Keeper to users based on their email address domain and a Master Password, use the Email Provisioning method."

This is **user self-signup** with reserved domain (e.g. augenblik.eu) — a separate gating mechanism that lets admin-bootstrap work without per-user email approval. Same policy gate, different flow.

### Release-notes confirmation

**File:** `keeper_public_scrape/output/notebooklm/github-Commander.md` ~line 2540

> "`create-user` command uses Provisioning API"

---

## §6 Evidence — Promote pattern (from subagent H)

### `enterprise-role` flag mutual exclusivity

**File:** `/Users/martin/Downloads/Cursor tests/Commander/keepercommander/commands/enterprise.py:200-202`

```
enterprise_role_parser.add_argument('-au', '--add-user', action='append', metavar='EMAIL', help='add user to role')
enterprise_role_parser.add_argument('-aa', '--add-admin', action='append', metavar='NODE', help='add managed node to role')
```

### Elif chain — `add_user` checked first

**File:** `enterprise.py:2351-2362`

```
elif add_team or remove_team or add_user or remove_user:
    if add_user or remove_user:
        request_batch += self.get_role_users_change_batch(...)

elif kwargs.get('enforcements'):
    ...

elif kwargs.get('add_admin') or kwargs.get('remove_admin'):
    ...
```

**Implication:** Calling enterprise-role with BOTH `--add-user` and `--add-admin` in the same invocation only runs the `--add-user` branch. To promote a user to an admin role with managed nodes, two separate invocations are needed.

### What `add_admin` actually does

**File:** `enterprise.py:2331-2340` — issues `role_managed_node_add` RPC. **Assigns which nodes a role administrates.** Does NOT flip a user to admin by itself.

### Fresh bootstrap user public key availability

Note: `get_role_users_change_batch` for managed roles may require `load_user_public_keys` to succeed. Whether newly-provisioned users have keys server-side before first login is **not proven** from source — could result in warn + skip on admin assignment. Verify live.

---

## §7 Reconciled documented procedure (Option B)

### Step-by-step

1. **MSP admin authenticated** in Commander session (KSM-backed via `with-msp-auth.sh`; device must already be approved).
2. **Bind:** Capture `params.device_token` + `params.device_private_key` from MSP session. Copy them onto `mc_params` after switching into the target MC session.
3. **Switch into MC context:** `login_and_get_mc_params_login_v3` or equivalent → `mc_params`.
4. **Provision:** `CreateEnterpriseUserCommand().execute(mc_params, email=<user_email>, node=<node_name_or_id>, name=<displayname>?)` — returns `record_uid`.
5. **Sync + read:** `api.sync_down(mc_params)`, locate the TypedRecord by `record_uid`, extract `password` field. The password is the user's master password.
6. **Persist handoff:** Record is already in admin's personal user folder. Optionally write a target Commander JSON for downstream tooling: `{user, password, server, device_token, private_key}`.
7. **Validate (optional):** Subprocess `python -m keepercommander --config <target-config> --batch-mode whoami`.
8. **Promote (optional, separate manifest):** Existing `keeper-enterprise.v1` 02-* manifests with role_uid_refs adopting "Keeper Administrator" — Phase F's email-secondary-key match handles the identity resolution against the newly-created user.

---

## §8 Architecture decision — Option B locked

| Option | Decision |
|--------|----------|
| A — `enterprise_user.provisioning_mode` field | REJECTED — conflates two unrelated Commander stacks in one apply branch; idempotency rules differ sharply between invite vs bootstrap |
| **B — New resource type `msp_target_admin_bootstrap`** | **LOCKED** — clean separation matching existing docs + example 05; smaller blast radius for `enterprise_user`; composable with keeper-enterprise.v1 for role attach |
| C — Envelope flag on target_mc | REJECTED — implicit magic; ambiguous when mixing flows |

---

## §9 keeper-manifest delta — required changes

### New family: `msp-target-admin-bootstrap.v1`

- New schema: `keeper_manifest/core/schemas/msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json`
- New Pydantic model: `keeper_manifest/core/models_msp_target_admin_bootstrap.py` (or similar)
- New diff module: `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` (or extend an existing diff)
- Registry wiring: family loader, validate CLI, resource_type registry

### New resource_type: `msp_target_admin_bootstrap`

**Proposed fields:**

- `uid_ref` (string, required) — symbolic identifier
- `target_mc` (int \| `"msp"` string, required) — scope MC enterprise_id
- `email` (string, required) — must be in a reserved-domain (e.g. augenblik.eu)
- `name` (string, optional) — display name
- `node` (string, optional) — node name or uid_ref; defaults to MC root
- `folder` (string, optional) — vault folder for the stashed record; defaults to admin's personal user folder
- `verbose` (bool, optional) — Commander verbose flag for create-user
- After-apply observable state (post-bootstrap): `keeper_uid` (from tenant), `stashed_record_uid` (from admin vault)

**Identity match strategy for diff:** email-key match against tenant user list (reuse Phase F semantics). NOOP if user with email exists. CREATE if not. CONFLICT if email collision detected.

### New provider wire (G2 scope, not G1)

- `_commander_mixins/msp_target_admin_bootstrap.py` or extension to existing msp.py
- Replicate `examples/05-msp-target-admin-bootstrap/bootstrap.py` pattern in-tree as a provider method
- Redact `password` from plan/apply JSON output
- Discover method to enumerate existing bootstrapped users (or just reuse `discover_enterprise_for_target_mc` and check user list)

---

## §10 Risk register

1. **Secret leakage:** Temp master password (or any password) must be redacted in plan/apply JSON output and any logs. Reuse `tests/test_security_hardening_regressions.py` argv-redaction precedents.
2. **Admin promote post-bootstrap:** "Keeper Administrator" attachment via 02-* role-attach manifests must work against the newly-created user. Phase F's email-secondary-key handles identity match. Public-key availability for managed roles is unverified — confirm live.
3. **Stashed record idempotency:** Re-apply must NOT create a second record. Diff engine checks tenant user list (Phase F email match) — if user exists, NOOP regardless of record_uid state.
4. **Server-side force-password-change:** Operator-asserted but RPC-unverified. Implementation should NOT depend on server enforcement; the credential is the user's master password and works for first login regardless.
5. **Teardown:** Current `99-teardown.yaml` tears down MCs transitively. Bootstrap users embedded in MCs go with their MC. Standalone bootstrap users (not currently planned) would need explicit `enterprise-user --delete` flow.

---

## §11 GO/HOLD

**GO** on dispatching G1 (schema + model + registry) with TDD discipline.

**HOLD on the following until live smoke:**

1. Server-side force-password-change semantics — defensive code only; verify post-apply by logging in with temp creds.
2. Admin promote race against fresh user public keys — verify by running 02-* role-attach manifest against bootstrapped user.

---

## §12 Subagent dispatch trail

- **E (86c5be71)** — primary investigation, scope `keeper-manifest-staging/` only. ~3 min.
- **H (c62bf0a5)** — gap-filler readonly, scoped to `Commander/` + `keeper_public_scrape/` siblings. ~3 min.
