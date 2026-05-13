# lab-access — MSP Web UI + Rocky SSH for `msawczyn+lab@acme-demo.com`

**Separate from** `../ craig-review/` manifests (those are MSP-admin-authored, target MC `craig-review`).  
**Tenant / user:** `msawczyn+lab@acme-demo.com` on `keepersecurity.com`.  
**Purpose:** Give the operator's `+lab` account (and optionally Craig) two launch points:

1. **MSP Web UI via Keeper RBI** — remote-browser-isolated session to `http://127.0.0.1:8080/` on the Rocky gateway host.
2. **Rocky SSH CLI terminal** — PAM-tunneled SSH to the Rocky gateway box where `keeper-manifest` CLI is installed for the `keeper-demo` user.

Craig uses these through his Keeper Web Vault after operator apply; the `+lab` user applies/owns the resources directly.

---

## Folder layout

```
lab-access/
├── README.md                     ← this file
├── SCAFFOLD.md                   ← agent quick-reference
└── manifests/
    ├── 01-lab-vault-records.yaml ← keeper-vault.v1; no PAM required; works for any Keeper user
    └── 02-lab-pam-environment.yaml ← pam-environment.v1; RBI + SSH pamMachine; requires PAM enterprise
```

---

## Prerequisites

### Rocky gateway box

The Rocky gateway host must be prepared per  
`.internal/craig-review/ROCKY-GATEWAY-EXTENSION.md` before Craig can connect:

1. Python 3.11 + `pip install -e /opt/keeper-manifest`
2. System user `keeper-demo` created (SSH key–only login)
3. MOTD / bashrc / demo-readme templates installed
4. Demo material populated from `examples/use-cases/`
5. KSM isolation: separate KSM app `craig-demo-runner-ksm` (distinct from the gateway daemon's KSM app)
6. Gateway health: `bash scripts/rocky/rocky_gw_health.sh` must return green after install

### Web UI process

The keeper-manifest webUI must be running on the Rocky gateway host:

```bash
# MSP scope (manifests 01+02 target this port):
keeper-manifest webui --port 8080 --bind 127.0.0.1

# MC scope (optional; referenced in 02-pam-environment.yaml as a second RBI resource):
KEEPER_MANIFEST_TARGET_MC=craig-review keeper-manifest webui --port 8081 --bind 127.0.0.1
```

---

## Authentication — `+lab` user

These manifests are applied as `msawczyn+lab@acme-demo.com`. Auth options:

**Option A — Commander config (interactive TTY):**
```bash
export KEEPER_CONFIG=~/.keeper/lab-commander-config.json
keeper-manifest --provider commander plan manifests/02-lab-pam-environment.yaml
keeper-manifest --provider commander apply manifests/02-lab-pam-environment.yaml --auto-approve
```

**Option B — KSM headless (if a +lab KSM record exists):**
```bash
export KEEPER_MANIFEST_LOGIN_HELPER=ksm
export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<YOUR_LAB_KSM_RECORD_UID>
export KEEPER_MANIFEST_KSM_CONFIG=~/.keeper/ksm-config.json
keeper-manifest --provider commander apply manifests/02-lab-pam-environment.yaml --auto-approve
```

The `+lab` KSM record UID is **operator-specific** — it is not stored in this repo.  
For the MSP admin relay pattern (same as `demoview_login_helper.py`), see `../scripts/demoview_login_helper.py` as a reference if needed.

---

## Manifest 01 — vault records (no PAM)

`manifests/01-lab-vault-records.yaml` (`keeper-vault.v1`) deposits three records into the `+lab` vault:

| `uid_ref` | Type | Title |
|---|---|---|
| `rec.lab.webui-msp-link` | `login` | Keeper Manifest Web UI — MSP scope |
| `rec.lab.webui-mc-link` | `login` | Keeper Manifest Web UI — craig-review MC scope |
| `rec.lab.rocky-cli-note` | `login` | Rocky CLI Terminal — keeper-demo SSH info |

These are **bookmarks** — URL records + notes. Craig can open them from his vault and click through to the RBI session or the SSH resource. No gateway or PAM required for the records themselves.

Apply:
```bash
keeper-manifest validate manifests/01-lab-vault-records.yaml
keeper-manifest --provider commander apply manifests/01-lab-vault-records.yaml --auto-approve
```

---

## Manifest 02 — PAM environment (requires Keeper enterprise with PAM)

`manifests/02-lab-pam-environment.yaml` (`pam-environment.v1`) creates under the `+lab` enterprise:

| `uid_ref` | Type | Description |
|---|---|---|
| `gw.lab.rocky` | gateway | Reuses the existing Rocky gateway; `ksm_application_name: craig-demo-runner-ksm` |
| `cfg.lab.rocky` | pam_configuration | PAM config — connections + RBI + tunneling on; text_session_recording on |
| `res.lab.webui-msp` | `pamRemoteBrowser` | RBI to `http://127.0.0.1:8080/` — MSP Web UI |
| `res.lab.webui-mc` | `pamRemoteBrowser` | RBI to `http://127.0.0.1:8081/` — craig-review MC Web UI |
| `res.lab.rocky-cli` | `pamMachine` | SSH to Rocky gateway (loopback 127.0.0.1:22) — `keeper-demo` user, keeper-manifest CLI ready |
| `pamuser.lab.webui-autofill` | pamUser login | Autofill credential for RBI sessions |

**"if he wants to" note:** `res.lab.rocky-cli` is the optional SSH terminal for Craig. If Craig only needs the Web UI, the RBI resources alone are sufficient; the pamMachine can be omitted from the plan if the Rocky install hasn't been completed yet.

Apply:
```bash
keeper-manifest validate manifests/02-lab-pam-environment.yaml
keeper-manifest --provider commander plan   manifests/02-lab-pam-environment.yaml
keeper-manifest --provider commander apply  manifests/02-lab-pam-environment.yaml --auto-approve
```

---

## Relationship to craig-review manifests

| Aspect | craig-review (00–08) | lab-access (01–02) |
|---|---|---|
| Applying user | `msawczyn+msplab@acme-demo.com` (MSP admin) | `msawczyn+lab@acme-demo.com` (+lab user) |
| Vault ownership | Operator's MSP vault → shared with demoview | +lab vault directly |
| Gateway | `gw.craig-prod` (new, MSP-admin-created) | `gw.lab.rocky` (references same Rocky host) |
| RBI targets | `:8080` (MSP) + `:8081` (MC) via craig-review | `:8080` + `:8081` via lab enterprise |
| SSH target | `res.craig.demo-runner` (Craig Demo Terminal) | `res.lab.rocky-cli` (keeper-demo user, same host) |
| PAM users shared folder | `sf.craig.pam-users` | `sf.lab.pam-users` (new) |

Both gateway + PAM resource rows target the same Rocky gateway host. The two PAM environments coexist — they use distinct `gw.*`, `cfg.*`, `res.*`, and `sf.*` uid_refs. No collision risk.

---

## Known gaps / operator watch-outs

1. **`+lab` must be in a Keeper enterprise with PAM enabled** for manifest 02 to apply. If `+lab` is a standalone personal vault, only manifest 01 (vault records) applies.
2. **`text_session_recording` on `pamRemoteBrowser`** rows is omitted (same upstream gap as the craig-review `02` manifests; see `POST-PATCH-BLOCKERS.md` §B). Field is present on `pamMachine` (`res.lab.rocky-cli`) which has a confirmed writer path.
3. **Gateway UID collision guard:** if `gw.lab.rocky` should REUSE the already-provisioned craig-review gateway (`gw.craig-prod`), change `gw.lab.rocky` in `02-lab-pam-environment.yaml` to reference `gw.craig-prod` and set `mode: external`. The current YAML creates a NEW gateway entry under the `+lab` enterprise, which is the correct default when the lab and craig-review enterprises are distinct.
4. **Rocky-install gating:** `res.lab.rocky-cli` is only usable once `ROCKY-GATEWAY-EXTENSION.md` install steps are complete and `keeper-demo` user exists on the Rocky host. Apply succeeds (records land in vault) regardless; the session will fail at connection time if the host is not ready.
