# Keeper Manifest — Craig review lab

The managed company **`craig-review`** sits on lab tenant **`msplab`** with this **craig-review** package. You sign in as **`demoview@augenblik.eu`**. All objects and relationships are declared under **`.internal/craig-review/`** (numbered YAML in **`manifests/`**); Commander applies those declarations when operators run an intentional apply.

## How the demo is wired

```mermaid
flowchart LR
  Craig[👤 demoview@augenblik.eu] --> Vault[Keeper Vault]
  Vault -->|click "Connect"| RBIa[RBI · MSP scope]
  Vault -->|click "Connect"| RBIb[RBI · MC scope]
  Vault -->|click "Connect"| Pam[PAM Tunnel · Craig Demo Terminal]
  RBIa --> WebMSP[Web UI :8080 · MSP-wide]
  RBIb --> WebMC[Web UI :8081 · craig-review only]
  Pam --> Rocky[Rocky Demo Terminal · pre-loaded]
  Rocky --> KMcli[keeper-manifest CLI]
  KMcli --> Cmd[Keeper Commander]
  WebMSP --> Cmd
  WebMC --> Cmd
  Cmd --> Cloud[Keeper Cloud · msplab tenant]
```

You drive the demo entirely from inside Keeper. The Vault opens RBI **Connect** actions for two local web UIs (MSP-wide and craig-review-scoped) and a PAM tunnel into a pre-loaded Rocky demo terminal. Nothing is installed on your laptop.

## What's provisioned

- **MC**: `craig-review` on `msplab`.
- **Admin**: `demoview@augenblik.eu`. TOTP is enrolled server-side at creation via the bootstrap provider (auth-as-user + 2fa_add). The stash record `bKJ3p5UdopFeVT7w54qaVw` carries `login` + `password` (permanent) + `oneTimeCode` (server-generated otpauth URI) for `KsmLoginHelper` compatibility — exactly the shape downstream automation expects. *NB*: TOTP-server-side is the standard for **future bootstraps** produced by `msp-target-admin-bootstrap.v1`. Demoview's existing record carries the legacy seed-stash-only state until the operator runs the post-fix remediation; see evidence transcripts under `evidence/live-fixitall-*` for the rotation history.
- **Vault records**: orientation, bastion/DB credential rows, rotation-demo target paired with workflow approval.
- **PAM**: gateway, two Linux machines, one Windows host, one MySQL instance, two RBI web UI sessions, **Craig Demo Terminal** (the SSH entry point — overlays the Rocky gateway box; see `ROCKY-GATEWAY-EXTENSION.md`).
- **KSM**: one application for the gateway plus a separate `craig-demo-runner-ksm` application for the demo terminal (scopes are isolated).
- **Policy**: rotation policy plus paired workflow approval manifests.
- **Eight numbered YAML files** in **`manifests/`** describing everything above (MC bootstrap through broker identities).

## Three faces of the demo

### Vault + RBI

Log in as **`demoview@augenblik.eu`**, open **Read this first**, use **Connect** on either RBI session. Both UIs share one backend; the MC-scoped session narrows inventory to **`craig-review`**.

### PAM tunnel — Craig Demo Terminal (main flow)

In the Vault, hit **Connect** on the **Craig Demo Terminal** record. Keeper opens an SSH session into a pre-loaded Rocky terminal — `keeper-manifest`, Commander, the repo, a scoped KSM config, and a guided MOTD are all in place. Every keystroke is captured by Keeper's text session recording.

### Advanced lane — MCP

If you have Cursor or Claude Desktop installed locally, you can also point it at the MCP server we run from the same repo. Setup pointers in `docs/start/MODES.md`. The MCP path is read-only (proposes manifests; never applies). For the main demo flow stay in the Vault → Rocky terminal path above.

## Reach Martin

**Martin Sawczyn** — Slack **`@msawczyn`** — **`msawczyn+msplab@acme-demo.com`** (subject: **"Craig-review lab bundle"**).

## What to try on the Rocky terminal

Land in the Craig Demo Terminal (Vault → Connect → SSH session). Five aliases are pre-wired in `~/.bashrc`; each is short on purpose so the captured session recording stays readable:

```bash
tour          # one-screen capability tour of keeper-manifest
families      # list all 51 families that ship in this build
apply-demo    # run plan + apply --dry-run against the sample manifest
lock-demo     # walk through the lock-guard negative demo (offline)
mcp-demo      # explain the MCP read-only proposal flow
```

Read `~/keeper-manifest-demo/README.md` for the full walkthrough.

## Try a change

In the Craig Demo Terminal:

```bash
# Edit the sample manifest in your sandbox folder, then:
keeper-manifest validate ~/keeper-manifest-demo/use-cases/sample-vault.yaml
keeper-manifest plan     ~/keeper-manifest-demo/use-cases/sample-vault.yaml --provider commander --json
keeper-manifest apply    ~/keeper-manifest-demo/use-cases/sample-vault.yaml --provider commander --dry-run
```

Plan JSON shows create/update counts and per-resource deltas. Drop `--dry-run` once the diff looks right. The hosted **Diff** tab in the Web UI mirrors the same deltas.

## Try the agent broker

Open the **Craig Demo Terminal** in Vault → Connect → in the SSH session, run:

```bash
bash /opt/keeper-manifest/.internal/craig-review/launchers/run/ssh-bastion.run.sh
```

The broker resolves **`ai-token.v1`** identity **`craig-review-ssh-bastion`** from **`manifests/06-ai-token-broker.yaml`**, appends a pre-exec audit line to the configured sink, injects scoped credentials, and runs SSH. The non-broker comparison launcher is `launchers/bash/ssh-bastion.sh`.

## Try the lock guard

Declarative immutability via a `lock:` field on any manifest (top-level default) and any resource item (per-resource override). The planner refuses UPDATE/DELETE on resources with `lock.mode=enforce` before any provider call. CREATE remains permitted (additive-only posture).

```yaml
schema: keeper-vault.v1
lock:
  mode: enforce
  unlock: gitops
records:
  - uid_ref: rec.prod.db-master
    title: "Prod DB credentials (sealed)"
    type: login
    fields:
      - type: login
        value: ["prod-db"]
```

Open the **Craig Demo Terminal** in Vault → Connect → in the SSH session, run:

```bash
keeper-manifest validate ~/keeper-manifest-demo/use-cases/locked-records-demo.yaml
keeper-manifest plan ~/keeper-manifest-demo/use-cases/locked-records-demo.yaml --provider mock

# Negative demo — the lock gate refuses before any provider call
keeper-manifest plan \
  ~/keeper-manifest-demo/use-cases/locked-records-attempt-delete.yaml \
  --state-from ~/keeper-manifest-demo/use-cases/locked-records-demo.yaml \
  --allow-delete \
  --provider mock
```

The first two commands validate and plan the sealed manifest. The third runs the negative demo offline: `--state-from` seeds the mock provider as though `locked-records-demo.yaml` had already been applied, then plans `locked-records-attempt-delete.yaml`'s omissions as DELETE rows against that state. The lock gate fires immediately with `lock error:` / `LockedResourceError`, listing each `uid_ref` and its unlock path, and exits with code 5 (`EXIT_CAPABILITY`).

`locked-records-demo.yaml` declares three records: a manifest-level sealed credential, a per-record `env_flag`-unlock signing key, and an explicitly mutable token (`mode: "off"`). `locked-records-attempt-delete.yaml` is the negative companion: it declares a manifest-level default lock so omitted sealed records classify as guarded DELETE intents, locks the omission plate, then omits those two sealed records so the planner must refuse.

Unlock paths (Phase 1):

- `gitops` (default): edit `lock.mode` to `off` in the YAML and commit. The version-control review IS the protection.
- `env_flag`: `KEEPER_MANIFEST_UNLOCK=<manifest-path>` for emergency break-glass; per-manifest scope, multiple paths via `:` separation.
- `workflow_approval`: declared in the schema fragment but raises `NotImplementedError` until Gap #2 (uid_ref in-flight resolver) lands.

`KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1` downgrades enforcement to a warn log on the `plan`/`diff` paths only — `apply` always stays strict.

Design memo: `.internal/proposals/locked-manifests.md`.

## What's in the rest of the repo

- **`docs/capabilities/TOUR.md`**
- **`docs/capabilities/CAPABILITY_STATUS.md`**
- **`docs/use-cases/README.md`**
- **`docs/start/MODES.md`**
- **`keeper-manifest-webui/README.md`**
- **`keeper-manifest-mcp-server/README.md`**
- **`.internal/craig-review/ROCKY-GATEWAY-EXTENSION.md`** — operator runbook for adding the demo-runner overlay onto an existing Rocky gateway box.
