# Bulk-toggle RDP redirection on PAM Machine records

Three small tools to keep you from clicking through 300 PAM Machine records.

| File | Use when |
| --- | --- |
| `set_rdp_redirection.py` | You want to flip **drive / device redirection**, or any other setting that lives in `pamSettings.connection`. `pam connection edit` does not cover these. |
| `build_kcl_from_search.py` | You want to bulk-apply a `pam connection edit` invocation (recording, override port, launch user, key events, etc.) and you'd rather hand a `.kcl` to `run-batch` than run Python. |
| `set_rdp_redirection.kcl` | A hand-edit template for `run-batch`. Replace the UID lines and you're off. |

## Why two paths

`PAMConnectionEditCommand` (the class behind `pam connection edit`, in `keepercommander.commands.tunnel_and_connections`) only exposes:

```
--protocol --connections --connections-recording --typescript-recording
--connections-override-port --admin --launch-user --key-events
```

Drive redirection is not in that list. It's stored inside the record's typed `pamSettings` field, which is a JSON blob shaped like:

```json
{
  "type": "pamSettings",
  "value": [
    {"connection": {"protocol": "rdp", "port": "3389", "<key>": "<value>"}}
  ]
}
```

`set_rdp_redirection.py` reads the record, mutates that map, and writes it back via `record_management.update_record` - the same path Commander uses.

## Prereqs

```bash
uv pip install keepercommander
keeper shell        # once, to register a persistent device token in ~/.keeper/config.json
```

## Workflow

### Step 1 - find out what key your tenant uses

The exact field name inside `pamSettings.connection` is not documented in the Commander CLI surface and has shifted between releases. **Inspect a sample first**:

```bash
python set_rdp_redirection.py --inspect | head -60
```

You'll see something like:

```
=== abc123-xyz :: prod-bastion-01
{
  "protocol": "rdp",
  "port": "3389",
  "enable_drive_redirection": false,
  ...
}
```

Note the key name. That's the one you'll set.

### Step 2 - dry-run

```bash
python set_rdp_redirection.py \
    --folder-uid <SHARED_FOLDER_UID> \
    --field enable_drive_redirection=true \
    --dry-run
```

Output shows record UID, title, and `key: before -> after` for each change. No writes happen.

### Step 3 - apply

Drop the `--dry-run`:

```bash
python set_rdp_redirection.py \
    --folder-uid <SHARED_FOLDER_UID> \
    --field enable_drive_redirection=true
```

Swap `--folder-uid <UID>` for `--all` once you trust the diff.

## Flags

```
--field KEY=VALUE     Repeatable. Booleans/ints/strings auto-detected.
--folder-uid UID      Limit to records under this shared folder (recursive).
--all                 Operate on every pamMachine the logged-in user can see.
--protocol rdp        Only touch records whose connection.protocol matches (default rdp; '*' for any).
--inspect             Dump the current connection map of every match. No writes.
--dry-run             Print the diff but do not write.
--config path         Path to a Commander config.json (default ~/.keeper/config.json).
-v / --verbose        Debug logging.
```

## Examples

Enable drive redirection on every RDP PAM Machine under one folder:

```bash
python set_rdp_redirection.py \
    --folder-uid Tg7p... \
    --field enable_drive_redirection=true \
    --dry-run
```

Flip the full RDP redirection bundle:

```bash
python set_rdp_redirection.py \
    --all \
    --field enable_drive_redirection=true \
    --field enable_printing=true \
    --field disable_audio=false \
    --dry-run
```

Force recording on across every pamMachine via `pam connection edit` (bulk):

```bash
python build_kcl_from_search.py \
    --flags "--connections on --connections-recording high --typescript-recording on" \
    > apply.kcl

keeper shell
My Vault> run-batch apply.kcl
```

## Safety notes

- Always start with `--inspect` so you confirm the actual field name in your tenant. Setting a key that doesn't exist will look like it worked and will silently no-op.
- Always run `--dry-run` against a folder scope before going `--all`. 300 records is plenty of blast radius.
- The script touches one record at a time and re-syncs after each write. Expect ~1 second per record.
- If you're an MSP operator, log into the **managed company** (`switch-to-mc <node>`) before running. The script doesn't traverse MCs for you.
- DELETE is not implemented - values are only ever set, never removed. If you need to clear a key, set it to `null`.
