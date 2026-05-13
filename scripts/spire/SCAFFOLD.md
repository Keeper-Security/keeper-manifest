# SCAFFOLD — `scripts/spire/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
SPIRE stack helper used by SPIFFE binding runtime validation and demos.

## Files
| File | Role |
|---|---|
| `README.md` | SPIRE demo/bootstrap notes. |
| `agent.conf` | SPIRE agent configuration. |
| `bootstrap.sh` | Bootstrap script for local SPIRE stack. |
| `docker-compose.yml` | Local SPIRE server/agent stack. |
| `server.conf` | SPIRE server configuration. |

## Where new work lands
| Change | Land here |
|---|---|
| SPIRE runtime config | `server.conf` or `agent.conf`. |
| Local stack | `docker-compose.yml` and `bootstrap.sh`; keep generated certs/secrets out of repo. |
| Docs | `README.md`. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../smoke/SCAFFOLD.md`](../smoke/SCAFFOLD.md), the other `scripts/*/SCAFFOLD.md` peers
