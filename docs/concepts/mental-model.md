# Mental Model

## Mental model

Read this once.

Everything else in the docs builds on these five ideas.

![Manifest, validate, plan, apply mental model](../assets/keeper-manifest-mental-model-flow.svg)

### The one-sentence version

> You write a file that describes how you want your Keeper setup to look. Keeper Manifest compares that file to your live account, shows you the difference, and only after you approve makes the change.

No more clicking through the Admin Console and hoping you remember what you did.

The file is the record.

### 1. The manifest is the source of truth

A **manifest** is a YAML or JSON file describing desired state.

That can include records, folders, PAM gateways, teams, policies, [KSM apps](../glossary.md) (apps that read shared secrets at runtime), enterprise [nodes](../glossary.md) (branches in the enterprise tree), or [sealed fields](../glossary.md) (one-time secret values you acknowledge explicitly).

Each resource gets a [`uid_ref`](../glossary.md) - a stable manifest-side name other resources can point at.

```yaml
schema: keeper-vault.v1
records:
  - uid_ref: rec.db-admin
    type: login
    title: "Database Admin"
    fields:
      - type: login
        value: ["admin@example.com"]
      - type: password
        generate: true
```

Keep this file in Git.

You get code review and history, and you can go back to an earlier version.

### 2. A plan is the delta

`plan` compares your manifest to the live tenant and prints exactly what would change.

Nothing is touched.

```bash
keeper-manifest plan my-first-setup.yaml --provider mock
```

```
Action  Type   uid_ref       Title
create  login  rec.db-admin  Database Admin

+1 create, ~0 update, -0 delete, !0 conflict, ·0 noop
```

With `mock`, the comparison is against a simulated in-memory tenant, not your live tenant.

If every count except `noop` is zero, the live tenant already matches the file.

### 3. Apply executes the plan

`apply` runs the plan and then writes ownership markers.

It is idempotent.

Run it twice and the second run is a no-op.

```bash
keeper-manifest apply my-first-setup.yaml --provider commander
```

Review the plan and type `yes`.

In automation, pass `--auto-approve`.

### 4. Ownership markers are the safety rule

An [ownership marker](../glossary.md) records which manifest owns an object. It is a custom field on records, and a private note for objects that have no fields of their own.

> **No marker means no edit.**

Keeper Manifest never modifies or deletes a record it does not own.

You can point a manifest at an account full of hand-made records.

It only manages what it creates, plus the objects you bring under management with `import`.

Everything else stays untouched.

### 5. Providers decide where the plan runs

The same manifest can run against different backends.

Pick one with `--provider`.

| Provider    | What it does                                                | Use it for                          |
| ----------- | ----------------------------------------------------------- | ----------------------------------- |
| `mock`      | Simulates a tenant in memory. No network.                   | Learning, CI, and zero-risk testing |
| `commander` | Talks to your real Keeper tenant through Keeper Commander.  | Real changes                        |
| `service`   | Talks to a running Commander Service Mode daemon over HTTP. | Existing Service Mode setups        |

See [Provider Modes](provider-modes.md).

### The lifecycle at a glance

```
        write            validate           plan              apply
manifest ─────► YAML ──────────────► delta ──────► approve ──────► live tenant
                                       │                              │
                                       └── diff (field-level view)    └── ownership markers
```

Extra verbs plug into the same flow:

* `export --tenant` writes a live tenant as manifests.
* `import` records ownership of live objects that match your manifests. It changes nothing else.
* `drift-watch` alerts when the live tenant stops matching Git.

### Exit codes for scripts and CI

Every command returns a meaningful exit code for automation.

Use `2` to detect schema errors in `validate` and pending changes in `plan` or `diff`.

See [GitHub Actions integration](../integrations/GITHUB_ACTIONS.md) and [Platform / DevOps](../use-cases/platform-devops-cicd.md).
