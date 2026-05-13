# SCAFFOLD — `keeper_manifest/integrations/`

This scaffold explains what this directory contains, how it is used, and where related work should land.
## Purpose
Offline bridge helpers for approval gates, GitOps/ESO delivery, scanners, CSPM remediation, and LangChain-facing Keeper Manifest calls.

## Files
| File | Role |
|---|---|
| `__init__.py` | Package marker; keep imports lazy so optional integrations do not load at SDK import time. |
| `slack_gate.py` | Slack approval-gate helper for request, reaction, and status flows. |
| `ticket_gate.py` | Jira/ServiceNow-style ticket gate client and decision helper. |
| `eso_bridge.py` | External Secrets Operator bridge that resolves Keeper values and renders ESO payloads. |
| `cspm_bridge.py` | CSPM remediation bridge for cspm-remediation manifests. |
| `secret_scanner_bridge.py` | Secret scanner to rotation/Keeper Manifest bridge helpers. |
| `langchain.py` | LangChain tool wrapper around safe Keeper Manifest inspect/plan operations. |
| `k8s/` | Kubernetes-specific renderers; see `k8s/SCAFFOLD.md`. |

## Where new work lands
| Change | Land here |
|---|---|
| New bridge helper | `<name>.py` with no import-time network call. |
| New Kubernetes renderer | `k8s/` if it emits Kubernetes resource YAML. |
| Provider-backed apply | `keeper_manifest/providers/` first; this package stays helper/renderer oriented. |

## Sibling pointers
- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Adjacent: [`../core/SCAFFOLD.md`](../core/SCAFFOLD.md), [`../providers/SCAFFOLD.md`](../providers/SCAFFOLD.md)
- Child: [`k8s/SCAFFOLD.md`](./k8s/SCAFFOLD.md)
