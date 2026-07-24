---
description: Launch a local browser interface for Keeper Manifest.
---

# Web UI

## Web UI — a browser front-end for Keeper Manifest

Prefer a browser to a terminal? `keeper-manifest webui` launches a local web interface.

```bash
keeper-manifest webui
```

By default it binds to `127.0.0.1:8765`.

### Options

| Option            | Default     | Meaning                                                        |
| ----------------- | ----------- | -------------------------------------------------------------- |
| `--host`          | `127.0.0.1` | Bind address                                                   |
| `--port`          | `8765`      | Bind port                                                      |
| `--insecure-bind` | off         | Allow non-loopback binding. **Must** pair with `--token`.      |
| `--token`         | none        | Bearer token (required with `--insecure-bind`)                 |
| `--reload`        | off         | Auto-reload for development                                    |

### Safety defaults

* Loopback by default.
* Host-header allowlisting protects against DNS rebinding.
* If you expose it for a demo, set `--token`.

### Install

The web UI ships as a sibling package. If it is missing:

```bash
pip install keeper-manifest-webui
```

### Gotchas

* Do not expose the development token publicly.
* The UI uses the same `plan` and `apply` engine as the CLI.
