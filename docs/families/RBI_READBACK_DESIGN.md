# Remote browser isolation (RBI) - field-honest support inside `pam-environment.v1`

**Family schema:** `pam-environment.v1` (`resources[type=pamRemoteBrowser]`)  
**Support classification:** mixed by field - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (**RBI list-shaped fields** on remote browser resources: diff / argv mapping round-trip) plus overall **PAM lifecycle through `pam-environment.v1`** support. Detailed per-field truth lives in this document’s design table (retained below).

## What this gives you

Model remote browser resources beside machines and databases in the same manifest: URLs, isolation toggles, session recording options, clipboard policy, certificate checks, and allowlists where list-shaped argv and schema agree. Plan/apply/readback fidelity is **per-field**, not blanket “RBI is done.”

## When you'd reach for it

Reach for this when teams adopt RBI for vendor SaaS access and need declarative parity with Commander `pam rbi edit` where documented - while accepting that audio chains, some list-shaped URL guards, and text recording remain gaps until argv + readback evidence lands.

Interactive RBI sessions often involve credential injection and recording toggles together - declare those intents even when only one half is apply-safe today, so reviewers see future risk clearly in Git diffs.

## Shape

```yaml
schema: pam-environment.v1
version: "1"
name: acme-pam-rbi

resources:
  - uid_ref: res.acme.vendor-portal
    type: pamRemoteBrowser
    title: "ACME Vendor Portal RBI"
    pam_configuration_uid_ref: cfg.acme-prod
    shared_folder: resources
    url: "https://vendor.acme.com/console"
    pam_settings:
      options:
        remote_browser_isolation: "on"
        graphical_session_recording: "on"
      connection:
        protocol: http
        allow_url_manipulation: false
        disable_copy: true
        disable_paste: true
        ignore_server_cert: false
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Supported** lists **RBI list-shaped fields** (autofill targets, URL allowlists) with **diff / argv mapping round-trip** language and references tests. It also enumerates **PAM lifecycle through `pam-environment.v1`**, which is the umbrella family for RBI nodes.

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) shows `pam-environment.v1` **`apply(commander)` yes**.

## What's still upstream

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not planned (upstream gap)** lists items that RBI touches tangentially (`pamRemoteBrowser.url` post-create mutation lacks argv; copy/paste toggles on non-RBI connections differ; list-shaped fields remain field-specific when schema/scalar mismatches exist, so mirror the **per-field** table instead of summarizing here).

## How it combines

- Shares gateway/configuration anchors with [`examples/use-cases/pam-administrator/acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml) patterns.
- Remote browser rows often pair with **rotation** and **JIT** memos when sessions gate vendor access to secrets.

## Try it

```
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Live-proof artifact:** `docs/live-proof/keeper-pam-environment.v1.89047920.rbi.sanitized.json`
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

**Commander surfaces:** `pam rbi edit` exposes `--configuration`, `--remote-browser-isolation`, `--connections-recording`, `--autofill-credentials`, `--autofill-targets`, `--allow-url-navigation`, `--allowed-urls`, `--allowed-resource-urls`, `--key-events`, clipboard inversions, cert ignore, and audio knobs - but Keeper Manifest only wires subsets with proof. **URL** imports via `pam project import/extend` and reads via `rbiUrl` map to manifest `url`; post-import URL mutation lacks `--url` argv on the pinned matrix (upstream gap). **Table (abridged):** `remote_browser_isolation`, `graphical_session_recording`, `protocol`, `allow_url_manipulation`, `disable_copy`, `disable_paste`, `ignore_server_cert` reached supported/live-smoke status in the 2026-04 pass; `text_session_recording`, many audio keys, and several list fields stay upstream/preview until schema+argv+readback align. Tests: `tests/test_rbi_readback.py`, `tests/test_commander_cli.py`, `tests/test_rbi_list_fields.py`. Use per-field classifications when triaging customer bugs - never blanket “RBI broken/fixed”.

For escalations, paste the manifest path, Commander pin, and redacted `plan --json` argv rows - generic “RBI drift” reports are not actionable without those anchors.

Audio gaps often confuse testers - if headphones are mandatory for validation, say so in test plans to avoid false defect spam on `disable_audio` fields that are upstream-gap by design.

Browser zoom/DPI differences can affect RBI allowlist testing - capture viewport metadata when filing UI parity bugs.

When customers paste HAR files, scrub tokens before attaching - RBI sessions include sensitive cookies even in “broken” repros.
