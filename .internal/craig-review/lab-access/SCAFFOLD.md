# SCAFFOLD — lab-access

**Created:** 2026-05-15  
**Updated:** 2026-05-15 (WebUI container updated to keeper-manifest webui 0.1.0)  
**Author context:** Deliverable from session where Craig demo failures were reviewed and a separate `+lab` access folder was wired up. Manifests were corrected after successfully tunnelling to Rocky and inspecting the live environment.

## What is this folder

`lab-access/` is a **separate folder** (distinct from `../craig-review/` MSP-admin manifests) that provisions access to the DSK WebUI and Rocky CLI terminal for the **`msawczyn+lab@acme-demo.com`** user and optionally for Craig.

Two manifests, two tiers:

| File | Schema | Tier | Requires |
|---|---|---|---|
| `manifests/01-lab-vault-records.yaml` | `keeper-vault.v1` | Any Keeper user | Personal vault + Commander auth |
| `manifests/02-lab-pam-environment.yaml` | `pam-environment.v1` | PAM enterprise | Keeper enterprise with PAM enabled |

## Rocky live state (verified 2026-05-15)

- **WebUI**: `http://127.0.0.1:8765/` (loopback-only). Container `dsk-demo-20260507-webui` (python:3.11). Now runs **`keeper-manifest webui 0.1.0`** (updated 2026-05-15 from old `dsk webui`). SDK source at `/opt/dsk-demo/sdk-src`. Commander profile: `msawczyn+msplab@acme-demo.com` (MSP scope).
- **Only one WebUI instance** — there is no separate MC-scope instance.
- **Port 8080** = keeper-webhook (PAM RBI grants page). **Port 8081** = Acme Internal Portal Docker container (RBI demo target). Neither is the WebUI.
- **keeper-manifest CLI** installed inside container at `/usr/local/bin/keeper-manifest`.
- **dsk CLI v2.5.0** at `/home/ec2-user/.local/bin/dsk` for `ec2-user` (host only, legacy).
- **keeper-demo user does NOT exist**. Admin user is `ec2-user`.
- **PAM tunnel** to Rocky confirmed working on 2026-05-15 after user fixed gateway config. Record `CzYUVX3cW3YOkEu2Jt4bQA`, gateway `4Gkl3M9nSU-gR5N7sSg9TQ` ("Do not touch").
- **RBI URL for WebUI** must be `http://webui:8765/` (Docker DNS on gateway-net), NOT `http://127.0.0.1:8765/`.
- **install-in-container.sh**: strips the `file:./keeper-manifest-mcp-server` local dep before `pip install`, so the container build stays hermetic. Lives at `/sdk/install-in-container.sh` (bind-mounted from `/opt/dsk-demo/sdk-src/`).

## One-line per resource

| uid_ref | Type | What |
|---|---|---|
| `rec.lab.webui-msp-link` | `login` vault record | DSK WebUI bookmark (port 8765, loopback-only; access via RBI or SSH tunnel) |
| `rec.lab.rocky-cli-note` | `login` vault record | Rocky SSH info + CLI paths cheatsheet (ec2-user@10.16.9.34) |
| `gw.lab.rocky` | PAM gateway | **reference_existing** → "Do not touch" gateway (UID `4Gkl3M9nSU-gR5N7sSg9TQ`) |
| `cfg.lab.rocky` | PAM config | connections + RBI + tunneling on; no rotation; CIDR 10.16.9.0/24 |
| `res.lab.webui-msp` | `pamRemoteBrowser` | RBI proxy to `http://webui:8765/` via Docker DNS |
| `res.lab.rocky-cli` | `pamMachine` | SSH to `10.16.9.34:22`, user `ec2-user`, dsk CLI available |
| `pamuser.lab.webui-token` | `pamUser login` | DSK WebUI bearer token autofill (input#bearerTokenDrawer) |
| `pamuser.lab.rocky-ec2-user` | `pamUser` | `ec2-user` credential record on Rocky |

## Key cross-references

- `../CAPSTONE.md` — full Craig demo state; what's live, what's blocked, what's gated on operator
- `../POST-PATCH-BLOCKERS.md` — 4-step live-apply runbook for manifests 02 + 08 (operator action required)
- `/opt/dsk-demo/RUNBOOK.md` on Rocky — master operator runbook for the DSK demo
- `/opt/dsk-demo/compose/webui.yml` on Rocky — DSK WebUI Docker compose (confirms `http://webui:8765/` and bearer token setup)

## What an agent arriving here should do

1. Read `README.md` for the complete setup context.
2. Run `keeper-manifest validate manifests/01-lab-vault-records.yaml` — should exit 0.
3. Run `keeper-manifest validate manifests/02-lab-pam-environment.yaml` — should exit 0 (2 expected password warnings for placeholder values).
4. Apply 01 first (no PAM dependencies); then 02 once PAM enterprise is confirmed.
5. After 02 lands: set `pamuser.lab.webui-token` password to `DSK_WEBUI_TOKEN` from `/opt/dsk-demo/.env.local` on Rocky.
6. Confirm one RBI entry + one SSH entry visible in +lab vault under `sf.lab.pam-resources`.

## Known gaps for this folder

- `+lab` must be in a Keeper enterprise with PAM to use manifest 02. Standalone personal vault = manifest 01 only.
- `pamRemoteBrowser` rows omit `text_session_recording` (upstream PAM RBI gap — same as craig-review `02` manifests).
- `res.lab.rocky-cli` uses `allow_supply_user: true` — Craig must supply `ec2-user` at connect time, or the SSH key must be stored in `pamuser.lab.rocky-ec2-user`. The SSH private key is in KSM as "Lab Rocky — SSH Key".
- Bearer token for `pamuser.lab.webui-token` must be filled in manually after apply. Token value is in `/opt/dsk-demo/.env.local` on Rocky (env var `DSK_WEBUI_TOKEN`).
