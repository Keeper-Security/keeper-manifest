---
description: Get a quick orientation to Keeper Manifest commands and flow.
---

# Orient

## orient - your first five minutes

New to a tenant or just installed Keeper Manifest? `orient` prints a one-screen orientation: the flow, the core commands with examples, and the provider modes.

```bash
keeper-manifest orient
```

You see, at a glance:

* **The flow:** `manifest → validate → plan → apply`.
* **Core commands** with one-line examples.
* **Provider modes:** `mock`, `commander`, and `service`.

### Core commands

| Command    | Purpose                                   | Example                                         |
| ---------- | ----------------------------------------- | ----------------------------------------------- |
| `validate` | Schema, graph, and optional online checks | `keeper-manifest validate env.yaml`             |
| `plan`     | Delta vs the provider                     | `keeper-manifest --provider mock plan env.yaml` |
| `apply`    | Run the plan                              | `keeper-manifest --provider commander apply env.yaml` |
| `diff`     | Field-level view                          | `keeper-manifest diff env.yaml`                 |
| `import`   | Take ownership of existing objects        | `keeper-manifest import env.yaml --dry-run`     |
| `doctor`   | Dependency and env snapshot               | `keeper-manifest doctor`                        |

### Pair it with `doctor`

`orient` tells you what to do. `doctor` tells you whether your machine is ready:

```bash
keeper-manifest doctor
```

The Python, `keepercommander`, and version rows should read **ok**. Rows marked `unset`, `off`, or `optional` are fine.

### When to use it

* First install.
* Teammate onboarding.
* As safe context for an AI agent at session start.
