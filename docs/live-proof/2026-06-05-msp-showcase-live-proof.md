# MSP Showcase Live Proof — 2026-06-05 (direct exec)

Authorized direct execution (Codex wrappers bypassed per operator approval). Evidence is sanitized: no UIDs, emails, IPs, or secrets.

## Item 1 — Keeper RBI wiring

- PAM config list succeeded via approved-device Commander session.
- RBI record created/updated:
  - Record name: `Keeper Manifest Showcase (RBI)`
  - Launch URL: `http://<rocky-host>:8780/static/showcase-demo/index.html`
  - PAM configuration: `SaaS & Retail — Core PAM Configuration` (name only)
  - RBI enabled via `pam rbi edit`.
- Verification: `keeper get` confirmed record exists; `pam rbi edit --silent` returned rc=0.

## Item 2 — Commander Service Mode live proof

Goal: `keeper-manifest --provider service plan <per-mc file>` using the service API key non-interactively.

Status: **BLOCKED after 3 attempts**

- `systemctl status commander-service` shows service active on port 23100.
- `keeper service-status` required `HOME=/home/ec2-user/commander-service` + venv keeper to detect the running service.
- API key retrieval blocked:
  - `service_config.json` under `/home/ec2-user/commander-service/.keeper/` is binary; non-interactive key extraction not available without printing secrets.
  - `service-create -p 23100` fails (port in use).
  - `service-create -p 23101` fails (port in use).
  - `service-create -p 23102` prompts for a command list; wildcard `*` rejected (invalid commands). No safe, non-interactive command list established.

**Blocker:** no safe, non-interactive method to extract or mint the service API key without exposing secrets; command allowlist requirements need a documented minimal command set for keeper-manifest plan.

## Item 3 — Ephemeral demo loop (runbook + execution)

### Runbook (safe path)

1. Create throwaway MC via `msp-environment.v1` manifest.
2. Verify MC exists (plan shows no create; or update if addons drift).
3. Remove MC via manifest omission + `--allow-delete` (only ownership-marked MCs should be deleted).
4. Confirm tenant back to baseline (plan shows no delete).
5. Negative guard: run `plan` against `lock.mode: enforce` manifest and expect exit 5.

### Execution evidence (sanitized)

**Create manifest** `/tmp/msp-ephemeral-create.yaml` (one MC: “Showcase Ephemeral MC 2026-06-05”)

- Plan (rc=2): summary `create:1`.
- Apply create (rc=0): created the MC.
- Re-plan (rc=2): summary `update:1` (addon seats drifted); applied update.
- Apply update (rc=0): update applied.

**Delete manifest** `/tmp/msp-ephemeral-delete.yaml` (empty managed_companies) with `--allow-delete`

- Plan (rc=0): summary `delete:0`.
- Apply delete (rc=0): **no changes**.

**Delete blocker:** the created MC appears without a `manager` ownership marker, so it is treated as unowned and is never eligible for deletion, even with `--allow-delete`.

**Lock-mode negative** (manifest: `examples/showcase/per-mc/fintech/vault.yaml`)

- Commander provider plan (rc=2): changes are **create** rows only, so lock enforcement does not trigger.
- Expected exit 5 (LockedResourceError) not observed because no UPDATE/DELETE candidates exist.

**Net:** Runbook executed up through create/update. Deletion and lock-mode exit 5 are blocked by missing ownership marker + lack of update/delete candidates.


## 2026-06-08 — authorized run (tunnel recovery attempt)

- Operator auth: Martin explicit direct run (no codex wrappers).
- Tunnel state: DOWN. `~/.ssh/williams-rocky.sock` absent; `lab ssh-rocky -- 'echo ok'` -> "state=starting: loading creds".
- Recovery attempts (3-patch stop):
  - `install-tunnel-agent.sh --restart` -> exit 2; repeated "PAM tunnel listening on :2222" then "controlmaster failed: ControlMaster socket never appeared".
  - `install-tunnel-agent.sh --uninstall && --restart` -> exit 3; same "controlmaster failed" loop; status file ended in `state=starting` "loading creds".
  - Manual probe: `ssh -p 2222 ... 127.0.0.1 'echo ok'` -> "Connection reset by peer".
- Local listener: port 2222 listening (tunnel agent pid), but ControlMaster socket never appears; ssh to 127.0.0.1:2222 resets.
- Result: tunnel NOT recovered. No evidence of interactive device approval prompts; login reported OK, but PAM tunnel not bridging.
- Steps 1+ (Rocky commands) not executed due to tunnel down.

## 2026-06-08 live ops (operator-authorized direct exec)

Authorized direct execution (Codex wrappers bypassed per operator approval). Evidence sanitized: no UIDs, emails, IPs, secrets, or key material.

### Ephemeral MC lifecycle — end-to-end proven

- **Create** (2026-06-05): throwaway MC `Showcase Ephemeral MC 2026-06-05` created via `msp-environment.v1` manifest (see Item 3 above).
- **Remove** (2026-06-08): leftover MC cleaned up via direct MSP removal (not manifest omission — prior delete path blocked by missing ownership marker).
- Pre-removal MC count: **31** → post-removal: **30**.
- Tenant clean: only the exact-named throwaway MC removed; no collateral deletes observed.

### Rocky port survey

| Port  | State   | Holder                          |
|-------|---------|---------------------------------|
| 23100 | in use  | existing `commander-service` (python) |
| 4020  | free    | chosen for new service daemon   |

### Commander Service Mode — PARTIAL / BLOCKED (3-patch stop)

**Succeeded:**

- `keeper service-create` completed non-interactively on port **4020**.
- Command allowlist: read/plan verbs only (minimal set for keeper-manifest `plan`; exact list redacted).
- Service API key written to disk with mode **0600** (key value redacted).

**Blocked:**

- `keeper service-start` failed with `Failed to decrypt configuration file`.
- Reproduced after staging the approved-device Commander config as `~/.keeper/config.json`.
- Because the daemon never started, `keeper-manifest --provider service plan` was **not** run.

**Repeatable recipe (sanitized):**

```text
# Port selection: 4020 (23100 occupied by existing commander-service)
keeper service-create -p 4020 --commands <read/plan-verb-allowlist>
# Config path: ~/.keeper/config.json (approved-device session config staged)
keeper service-start
# Expected next step (not reached):
keeper-manifest --provider service plan <per-mc-manifest>
```

**Honest gaps:**

1. **service-start config-decrypt blocker** — Commander cannot decrypt the staged config in this environment; root cause not resolved within three attempts.
2. **Single api-key scoping** — Service Mode authenticates with one api-key against one Commander session; per-MC / per-persona credential scoping is not available today (roadmap: MCP front-door). See `docs/capabilities/COMMANDER_SERVICE_MODE.md`.

### Lock-guard — mock-level exit 5 proven

- `keeper-manifest plan --state-from <state-file> --provider mock` with `lock.mode: enforce` in manifest → **exit 5** (LockedResourceError).
- Commander has **no** record-lock primitive; Keeper Manifest lock-guard is a KM-side, provider-independent enforcement layer — no live Commander record-lock test is applicable.

### Security note — transient API key exposure

- During `keeper service-create`, Commander printed the service API key to **stdout** once (visible in transient session logs).
- **Mitigation applied:** service stopped; old key file and `service_config` deleted (key now inert — no running daemon).
- **No CLI revoke path found** for service API keys → operator should rotate the key to be safe.

