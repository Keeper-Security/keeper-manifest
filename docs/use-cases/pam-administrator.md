---
description: Declare PAM gateways, resources, and rotation as code.
---

# PAM Administrator

## PAM administrator - gateways, resources, and rotation as code

**Who this is for:** admins who run Keeper Privileged Access Manager.

**What you get:** your whole PAM topology in one reviewable file, applied the same way every time.

### 30-second example

```yaml
schema: pam-environment.v1
version: "1"
name: acme-pam

shared_folders:
  resources:
    uid_ref: sf.acme.pam.resources
    manage_records: true
    can_edit: true

gateways:
  - uid_ref: gw.primary
    name: "Acme Primary Gateway"
    mode: reference_existing

pam_configurations:
  - uid_ref: cfg.prod
    environment: local
    title: "Acme Production PAM Configuration"
    gateway_uid_ref: gw.primary

resources:
  - uid_ref: res.db-prod
    type: pamDatabase
    title: "Prod PostgreSQL"
    pam_configuration_uid_ref: cfg.prod
    shared_folder: resources
    database_type: postgresql
    host: 10.50.20.20
    port: "5432"
    pam_settings:
      connection:
        protocol: postgresql
        port: "5432"
```

```bash
keeper-manifest plan  acme-pam.yaml --provider mock
keeper-manifest --provider commander plan --json --out plan.json acme-pam.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve acme-pam.yaml
```

### What you can declare

* **Gateways** - create, edit, remove, or point at an existing gateway.
* **PAM configurations** - the config records resources attach to.
* **Machines, databases, directories, users, and remote browsers** - full lifecycle management.
* **Connection settings** - protocol, port, scrollback, file transfer, persistence, and RBI options.
* **Rotation** - per-record rotation blocks and generated PAM user rotation settings.
* **Workflows** - approval settings through the `workflow` alias.

### The full workflow

```bash
keeper-manifest validate acme-pam.yaml
keeper-manifest --provider commander plan acme-pam.yaml
keeper-manifest --provider commander diff acme-pam.yaml
keeper-manifest --provider commander plan --json --out plan.json acme-pam.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve acme-pam.yaml
keeper-manifest --provider commander plan acme-pam.yaml
```

### Rotation example

```yaml
resources:
  - uid_ref: res.db-prod
    type: pamDatabase
    title: "Prod PostgreSQL"
    gateway_uid_ref: gw.primary
    rotation:
      enabled: true
      schedule: "0 3 * * 0"
```

### Gotchas

* Some write-only fields do not drift on re-plan.
* Some connection subtrees are documented gaps.
* `pam-connection-profile.v1` apply is supported, but delete and list readback are partial.
* Live Commander import/extend refuses nested `subfolder_path` values until
  Commander supports UID-bound nested destinations. Preview the plan, then
  remove nested paths or manage those records outside this apply route; do not
  rely on a same-named shared folder as a destination.
* Privileged-access group membership writes require exact group/user IDs and
  an unambiguous PAM configuration scope. Live user provision/deprovision
  refuses until Commander provides authoritative user inventory and a
  UID-bound deletion route.
* Always run `plan` before `apply`.
