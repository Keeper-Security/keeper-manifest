# rocky_gw_health.sh - Rocky gateway health check + auto-fix

Checks and optionally repairs the Keeper gateway running on the Rocky EC2 instance.

## Prerequisites

- PAM tunnel active (or SSH key direct access to Rocky)
- `keeper` CLI authenticated in current shell

## Usage

```bash
# Check only (no changes)
bash scripts/rocky/rocky_gw_health.sh

# Check + auto-fix all issues
bash scripts/rocky/rocky_gw_health.sh --fix

# Custom host/user
bash scripts/rocky/rocky_gw_health.sh --fix --ssh-host REPLACE_WITH_ROCKY_HOST --ssh-user ec2-user
```

## What it checks

| # | Check | Auto-fix (`--fix`) |
|---|-------|--------------------|
| 1 | SSH reachable via PAM tunnel | Reports tunnel start command |
| 2 | Docker daemon running | `systemctl start docker` |
| 3 | `/etc/docker/daemon.json` has DNS `REPLACE_WITH_VPC_DNS, 1.1.1.1` | Writes correct daemon.json + restarts Docker |
| 4 | Docker can resolve `connect.keepersecurity.com` | Re-applies DNS fix |
| 5 | Gateway container is `running` | `docker start <name>` if exited; prints token instructions if missing |
| 6 | Gateway container recent logs | Display only |
| 7 | Keeper reports gateway online | Display only |

## DNS fix (root cause of April 2026 outage)

Docker's default bridge network uses `127.0.0.11` for DNS, which can't resolve
external hostnames on some AWS VPC configurations. Fix:

```bash
sudo mkdir -p /etc/docker
echo '{"dns": ["REPLACE_WITH_VPC_DNS", "1.1.1.1"]}' | sudo tee /etc/docker/daemon.json
sudo systemctl restart docker
```

The VPC DNS (`REPLACE_WITH_VPC_DNS`) is always the first entry; `1.1.1.1` is the fallback.

## Protected KSM UIDs

These must never be deleted by any script or live worker:

| UID | Purpose |
|-----|---------|
| `<lab-gw-app-uid>` | Lab GW KSM application |
| `<lab-gw-config-uid>` | LW Gateway Configuration record |

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | All checks passed |
| 1+ | Number of issues found |
| 2 | SSH unreachable (tunnel down) |
