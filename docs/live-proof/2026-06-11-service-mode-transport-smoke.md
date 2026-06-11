# 2026-06-11 — Commander Service Mode transport smoke (Rocky, lab tenant)

Sanitized live evidence. Tenant: `+lab` sandbox. Host: Rocky (`10.16.9.34`), daemons
`commander-service` (:23100) and `commander-service-msp` (:23101), reached from the
operator workstation through the pre-established PAM tunnel ControlMaster socket.

## What was proven live

| Step | Result |
|---|---|
| `keepercommander` upgraded 18.0.2 → **18.0.7** in both Rocky venvs and on the operator workstation | both daemons active under systemd after restart |
| `service-create -p 23100 -c "tree,ls,search,get,pam,sync-down,whoami" -f json -rm foreground -q y` | non-interactive create OK; **queue mode on** enables `/api/v2` async endpoints (without `-q y` the daemon serves `/api/v1` only — earlier 404s on v2 were this, not an outage) |
| Auth + policy enforcement | no key → 401; key + non-allowlisted verb → 403; key + allowlisted verb → 202 |
| Async pipeline `POST /api/v2/executecommand-async` → `GET /status/<id>` → `GET /result/<id>` | works end-to-end |
| Live tenant reads through the seam | `sync-down` → 200 "Vault synchronized successfully"; `ls <folder-uid> --format json` and `tree` → real folder/record JSON |
| `keeper-manifest --provider service plan` (transport layer) | submits, polls, and surfaces results correctly; fails only on the upstream worker bug below (exit 5, `CapabilityError`) |

## Root cause of the historical `Failed to decrypt configuration file` blocker

`service_config.json` is AES-GCM-encrypted under the **device `private_key` read from the
adjacent `config.json`** (`ConfigFormatHandler._resolve_private_key`). The blocker class is
key divergence between writer and reader:

- **2026-06-05 (operator laptop):** an approved-device Commander config was staged as
  `~/.keeper/config.json` *after* `service-create` had encrypted `service_config.json`
  under the previous device key → decrypt failed. Mechanism confirmed.
- **2026-06-11 (Rocky):** observed live — fresh `service_config.json` decrypted fine
  until the daemon began handling requests, after which the on-disk file failed
  `InvalidTag` against **both** on-disk configs (`.keeper/config.json` and
  `commander-config.json`). Best-supported explanation: the running daemon re-saves
  `service_config.json` encrypted under its in-memory session device key, which had
  rotated at login and no longer matches any on-disk `config.json`. Consequence: the
  file is unreadable for external tools **and for the daemon's own next restart** (a
  restart time bomb). Not directly observed: the exact daemon code path that triggers
  the re-save.

Mitigations applied on Rocky: `.keeper/config.json` symlinked to the daemon's
`commander-config.json` (one config file, no copy drift), and the service config
regenerated with the allowlist baked in at create time so post-create offline edits
(another divergence trigger) are unnecessary.

## Upstream Commander 18.0.7 issues found (Service Mode worker)

1. **`pam project list --format=json` → `{"error":"Invalid JSON response"}` (HTTP 400).**
   The same verb is live-proven via `--provider commander` subprocess (2026-05-26 smoke),
   so this is the service worker's output capture/JSON path, not the command itself.
   Blocks `CommanderServiceProvider.discover()` → blocks the full
   `--provider service plan` smoke for `pam-environment.v1`.
2. **`whoami` → HTTP 500 `'NoneType' object is not iterable`** in the worker.
3. **Policy matching is first-token-only** (`auth.py::policy_check` compares
   `command.split(" ")[0]`), so allowing `pam project list` requires allowlisting all of
   `pam` — no way to express read-only PAM verbs. Upstream improvement: prefix-path
   matching.
4. **`service_config.json` writer/reader key divergence** (see root cause above) —
   the daemon should re-resolve the on-disk key when saving, or persist the rotated key
   before re-encrypting.

## Residual state

- Both Rocky daemons: active, 18.0.7, systemd-managed. New lab service API key is held
  by the operator (filesystem, 0600); the API key exposed on stdout during the
  2026-06-05 session no longer authenticates — that service config was replaced.
- `commander-service-msp` (:23101): upgraded and active; its `service_config` has an
  empty `records` list (pre-existing; separate cleanup).
- `keeper-manifest --provider service` end-to-end plan: **blocked solely by upstream
  issue #1**. When a Commander build fixes the worker JSON path, the existing smoke
  recipe should go green with no keeper-manifest changes.
