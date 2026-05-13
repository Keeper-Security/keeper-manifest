# Rocky gateway overlay — Craig Demo Terminal install

**Status**: operator runbook. **Mode**: overlay on an existing Rocky Linux gateway box, NOT a fresh VM provisioning.

Operator constraint (2026-05-15): no new VM. The Craig Demo Terminal SSH target shares the Rocky host that already runs the Keeper PAM gateway daemon — the same box `scripts/rocky/` deploys gateway self-heal onto.

## Prerequisite

A Rocky Linux gateway box already running the Keeper PAM gateway daemon (the operator's lab has this). The deployment surface lives at `scripts/rocky/` (`keeper-gw-selfheal.sh` / `keeper-gw-selfheal.service` / `keeper-gw-selfheal.timer`, plus `rocky_gw_health.sh` for health checks). This document describes adding a second persona (the demo-runner) to that same host.

The host's relevant invariants:

- Rocky Linux 9.x (gateway baseline).
- Keeper PAM gateway daemon already installed, running, and healthy (`scripts/rocky/rocky_gw_health.sh` returns green).
- `python3` available (Rocky 9 default is Python 3.9; we'll add 3.11 for the demo-runner).
- Network access to the Keeper Cloud `msplab` tenant endpoint (the gateway already needs this; demo-runner reuses the same path).
- Inbound SSH from the Keeper PAM gateway tunnel only — see "Demo user setup" below for the loopback restriction.

## Trade-offs (honest disclosure)

Demo workload now shares the gateway host. The trade-offs:

- **Resource contention** is negligible for a single Craig session (the keeper-manifest CLI is light; the demo material is read-only YAML). It is real when multiple concurrent demo sessions run, or when the operator runs Phase C live remediation simultaneously with a Craig demo session. **Do not run Phase C live remediation while Craig is in a demo session** — pick a window when Craig isn't active.
- **Blast radius**: a misbehaving demo command running as the `keeper-demo` user cannot affect the gateway daemon (which runs as a different system user under systemd) but COULD compete for CPU / memory on the box. Set systemd resource limits on the demo user's session if you want hard isolation.
- **Auditability**: every keystroke in the Craig Demo Terminal is captured by Keeper's text session recording (already on in manifest 02). The gateway's own audit logs are independent.

The demo-runner overlay is reversible — `Teardown` below removes it cleanly without touching the gateway daemon.

## Install steps

Run all commands as root (or via `sudo`) on the Rocky gateway host.

### 1. Python 3.11 (if not already present)

```bash
# Rocky 9 base image typically ships Python 3.9. We add 3.11 for the
# keeper-manifest CLI's typing requirements.
dnf install -y python3.11 python3.11-pip python3.11-devel git openssh-server

# Verify
python3.11 --version    # expect >= 3.11.0
```

If a newer Python (3.12, 3.13) is already installed and `keeper-manifest` is happy on it, skip this step.

### 2. Repo clone

```bash
# Clone keeper-manifest into a fixed path. The path is referenced by the
# demo-runner's bashrc and the operator runbooks below.
install -d -m 0755 /opt
git clone <repo-url> /opt/keeper-manifest

# Make ownership match the install user; the demo user reads only.
chown -R root:root /opt/keeper-manifest
chmod -R u=rwX,go=rX /opt/keeper-manifest
```

Pin to a stable tag if you want a reproducible demo:

```bash
cd /opt/keeper-manifest
git fetch --tags
git checkout v<latest-tag>
```

### 3. pip install -e

```bash
python3.11 -m pip install -e /opt/keeper-manifest
# Verify
keeper-manifest version
```

Pin Python 3.11 if multiple Pythons are available:

```bash
alternatives --set python3 /usr/bin/python3.11    # if dnf alternatives is configured
```

### 4. KSM isolation (separate KSM application)

Create a SEPARATE KSM application called `craig-demo-runner-ksm` via Commander (not the gateway's existing KSM app — the two MUST NOT share scopes).

```bash
# In an MSP admin Commander session (NOT on the gateway box):
keeper sm app create --name "craig-demo-runner-ksm"
keeper sm device add --app craig-demo-runner-ksm    # grab the config JSON
```

Drop the resulting KSM config onto the gateway host:

```bash
# As root on the gateway box, AFTER you've created the keeper-demo user (step 5 below):
install -d -m 0700 -o keeper-demo -g keeper-demo /etc/keeper-manifest
install -m 0600 -o keeper-demo -g keeper-demo /tmp/ksm-config.json /etc/keeper-manifest/demo-ksm-config.json

# Verify
sudo -u keeper-demo cat /etc/keeper-manifest/demo-ksm-config.json | jq '.hostname'
```

The demo's `bashrc` exports `KSM_CONFIG=/etc/keeper-manifest/demo-ksm-config.json` so the keeper-manifest CLI uses the demo KSM app, not whatever KSM bus the gateway daemon uses.

### 5. Demo user setup

```bash
# System user — login shell, home, no password (SSH key only).
useradd --create-home --shell /bin/bash --groups wheel keeper-demo
passwd -l keeper-demo    # lock password auth — SSH key only
install -d -m 0700 -o keeper-demo -g keeper-demo /home/keeper-demo/.ssh
```

Drop Craig's SSH public key (the one bound to the PAM gateway tunnel — Keeper rotates this server-side):

```bash
# The Keeper PAM gateway provisions this key automatically when Craig hits
# Connect on the demo-runner record. For the manual install path, insert
# the public key from the pamuser.craig.demo-runner-admin record:
sudo -u keeper-demo tee /home/keeper-demo/.ssh/authorized_keys < /tmp/craig-demo-public-key.pub
chmod 0600 /home/keeper-demo/.ssh/authorized_keys
```

**Optional hardening** — restrict SSH to loopback only (so direct SSH from outside the gateway box is refused; only the PAM gateway tunnel can reach the demo-runner). Drop in `/etc/ssh/sshd_config.d/50-keeper-demo.conf`:

```
Match User keeper-demo
    AllowUsers keeper-demo
    PasswordAuthentication no
    PermitRootLogin no
# If your gateway hardening requires loopback-only:
Match User keeper-demo Address 127.0.0.1
    AllowUsers keeper-demo
```

If your gateway hardening doesn't already restrict the SSH listener, the standard listener is fine — the PAM tunnel terminates on this box and forwards via loopback regardless.

Reload sshd: `systemctl reload sshd`.

### 6. MOTD + bashrc

Drop the curated MOTD and bashrc from the templates folder onto the host:

```bash
# From the cloned repo on the gateway box:
install -m 0644 \
  /opt/keeper-manifest/.internal/craig-review/gateway-overlay/motd.template \
  /etc/motd

install -m 0644 \
  /opt/keeper-manifest/.internal/craig-review/gateway-overlay/bashrc.template \
  /home/keeper-demo/.bashrc

chown keeper-demo:keeper-demo /home/keeper-demo/.bashrc
```

Also drop the demo-readme into the demo user's working directory:

```bash
sudo -u keeper-demo install -d -m 0755 /home/keeper-demo/keeper-manifest-demo
sudo -u keeper-demo install -m 0644 \
  /opt/keeper-manifest/.internal/craig-review/gateway-overlay/demo-readme.template \
  /home/keeper-demo/keeper-manifest-demo/README.md
```

### 7. Demo material

Populate `/home/keeper-demo/keeper-manifest-demo/` from the canonical examples + use-cases docs:

```bash
sudo -u keeper-demo cp -r /opt/keeper-manifest/examples/use-cases /home/keeper-demo/keeper-manifest-demo/
sudo -u keeper-demo cp /opt/keeper-manifest/docs/use-cases/README.md /home/keeper-demo/keeper-manifest-demo/use-cases-overview.md
```

The MOTD points at `~/keeper-manifest-demo/README.md` as the entry point. Aliases `tour`, `families`, `apply-demo`, `lock-demo`, `mcp-demo` (defined in the bashrc) wrap the corresponding `keeper-manifest` CLI invocations.

## Verification

After install, verify both the demo overlay AND the gateway daemon are healthy:

```bash
# Demo-runner pieces:
sudo -u keeper-demo keeper-manifest version
sudo -u keeper-demo keeper-manifest families list | wc -l    # expect 51
sudo -u keeper-demo keeper-manifest validate \
  /home/keeper-demo/keeper-manifest-demo/use-cases/sample-vault.yaml

# Gateway daemon health (CRUCIAL — confirms we didn't break it):
bash /opt/keeper-manifest/scripts/rocky/rocky_gw_health.sh
# expect: "OK" / exit code 0
```

If the gateway health check returns non-green AFTER the demo install, ROLL BACK: remove the demo user and the demo packages (see Teardown), then re-run the gateway self-heal (`scripts/rocky/keeper-gw-selfheal.sh`). The gateway daemon's health is the priority — Craig's demo can wait.

## Teardown

Removes the demo overlay, leaves the gateway daemon untouched:

```bash
# 1. Remove the demo user (also removes home).
userdel -r keeper-demo

# 2. Remove the demo-runner KSM config and the keeper-manifest install.
rm -rf /etc/keeper-manifest/demo-ksm-config.json
rm -rf /opt/keeper-manifest    # only if no other process uses this clone

# 3. Remove the SSH config snippet (if you added one).
rm -f /etc/ssh/sshd_config.d/50-keeper-demo.conf
systemctl reload sshd

# 4. From an MSP admin Commander session, remove the demo KSM app:
keeper sm app remove --name "craig-demo-runner-ksm"

# 5. Remove the manifest entry — edit
#    .internal/craig-review/manifests/02-pam-environment.yaml and delete
#    the res.craig.demo-runner block + pamuser.craig.demo-runner-admin user.
#    Then re-apply manifest 02 to remove the resource from the MC.
```

The `craig-review` MC, the gateway daemon, the gateway's own KSM app, and the Keeper Cloud tenant state stay untouched.

## Trade-off summary (re-stated)

| Aspect | Trade-off |
|---|---|
| Host count | Single Rocky box (no new VM). |
| Resource contention | Negligible for one demo session; real for multiple concurrent or for Phase-C-during-demo. Operator MUST NOT run Phase C remediation while Craig is in a demo session. |
| Blast radius | systemd-isolated user; no shared filesystems with the gateway daemon's runtime; KSM app isolation enforces credential separation. |
| Auditability | Every demo command captured by Keeper text session recording (manifest 02 default). |
| Reversibility | Teardown above is a clean removal. Gateway daemon stays running throughout. |

## Cross-references

- Manifest entry: `.internal/craig-review/manifests/02-pam-environment.yaml` → `res.craig.demo-runner` (host: `127.0.0.1`, loopback) + `pamuser.craig.demo-runner-admin`.
- Templates: `.internal/craig-review/gateway-overlay/{motd,bashrc,demo-readme}.template`.
- Gateway health check: `scripts/rocky/rocky_gw_health.sh`.
- Phase A (provider closures) is host-independent and already landed; see commit message of `e524248` for details.
