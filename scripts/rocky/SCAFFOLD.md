# SCAFFOLD — `scripts/rocky/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Rocky Linux gateway self-heal and health-check scripts for Docker-based Keeper Gateway hosts.

## Files
| File | Role |
|---|---|
| `deploy-selfheal.sh` | Installs/enables the self-heal systemd assets. |
| `keeper-gw-selfheal.service` | Systemd service unit for gateway self-heal. |
| `keeper-gw-selfheal.sh` | Self-heal implementation script. |
| `keeper-gw-selfheal.timer` | Systemd timer unit for scheduled self-heal. |
| `rocky_gw_health.README.md` | Health-check usage notes. |
| `rocky_gw_health.sh` | Gateway health-check and auto-fix script. |

## Where new work lands
| Change | Land here |
|---|---|
| Health check | `rocky_gw_health.sh`; keep destructive steps explicit. |
| Self-heal install | `deploy-selfheal.sh` and systemd units. |
| Docs | `rocky_gw_health.README.md`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../smoke/SCAFFOLD.md`](../smoke/SCAFFOLD.md), the other `scripts/*/SCAFFOLD.md` peers
