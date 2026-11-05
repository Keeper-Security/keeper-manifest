# DORA compliance profile (`dora-profile.v1`)

!!! warning "Draft - schema only"
    `dora-profile.v1` ships as a **schema-only** family at the current release line: `validate` and mock-plan work, but live evidence collection, audit-bundle output, and regulator-ready reporting are **not** part of this release. This document orients the manifest's intent and current boundary. It is **not** a DORA compliance attestation or regulatory submission artifact.

The EU **Digital Operational Resilience Act (DORA)** applies from **January 17, 2025**. **[Article 9(4)](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32022R2554)** is explicit about ICT tools for risk management, including capabilities relevant to **privileged access management (PAM)**.

## Who cares

Affected organisations include EU **credit institutions**, **investment firms**, **insurers**, **payment institutions**, and qualifying **critical ICT third-party service providers**. They need repeatable evidence that ICT risk controls - including privileged access - are designed, operated, and overseen consistently.

## What `dora-profile.v1` is

The `dora-profile.v1` manifest is a declarative declaration of **which DORA-relevant ICT risk controls** your Keeper PAM deployment is intended to satisfy, with:

- `controls`: mappings from DORA **articles** (and optional **paragraph** labels) to Keeper Manifest `keeper_resources` (uid_refs) plus planned **evidence types** (session recording, MFA enforcement, JIT records, rotation logs, etc.).
- `lei_code`: optional **Legal Entity Identifier (LEI)** for the regulated entity, supporting regulatory and counterparty identification in audit packs.

Status values include `satisfied`, `partial`, `not_applicable`, and `gap`. For `partial` and `gap`, orgs should document `remediation_note` so auditors see owned gaps and timelines (the JSON Schema intentionally stays loose; tightening validation can be layered in tooling).

## Evidence and bundles

Operational evidence (logs, rotations, snapshots) is collected per `reporting` settings (output directory, session vs rotation inclusion, `audit_period_days`). Tie this manifest into `keeper-manifest bundle` workflows so auditors receive **structured, reproducible artefacts** aligned to the declared control rows.

## Why declarative matters

Declarative PAM/IaC lets you version the **same manifest** used for enforcement as the **compliance posture statement** - a practical differentiator for EU financial-sector buyers who must show **design intent**, **scope**, and **traceability from regulation to deployed resources**.
