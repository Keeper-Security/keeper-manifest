Slack thread: https://keepersecurity.slack.com/archives/C050KC44CF3/p1778772996526319

---

Todd - here you go. Two scripts plus a README in `scripts/pam-rdp-redirection/`:

• `set_rdp_redirection.py` - the one you actually want for drive redirection. `pam connection edit` doesn't expose that knob (its only flags are protocol / connections / recording / typescript / override-port / admin / launch-user / key-events), so this loads each `pamMachine` record via the Commander SDK, mutates the `pamSettings.connection` JSON, and writes it back through `record_management.update_record`.

• `build_kcl_from_search.py` - for the cases where `pam connection edit` *is* enough (recording, override port, etc.) - it emits a `run-batch` script with one line per pamMachine.

Workflow:

```
uv pip install keepercommander
uv run python scripts/pam-rdp-redirection/set_rdp_redirection.py --inspect | head -60
# note the exact key name your tenant uses (release-dependent), then:
uv run python scripts/pam-rdp-redirection/set_rdp_redirection.py \
    --folder-uid <YOUR_SHARED_FOLDER_UID> \
    --field enable_drive_redirection=true \
    --dry-run
# happy? drop --dry-run.
```

Built in: `--inspect`, `--dry-run`, folder scope vs. `--all`, multi-field updates, protocol filter. Idempotent re-runs.

One caveat I confirmed while writing this: the actual JSON key for drive redirection inside `pamSettings.connection` isn't part of the Commander CLI surface and has moved between releases. That's why I made you `--inspect` first instead of hard-coding a guess. If 300 records all use the same key (they should), you set it once and `--all` afterward.

Sergey K probably has a cleaner path if a first-class `pam connection edit --enable-drive-redirection` flag is in flight - worth a ping. In the meantime, this unblocks you.
