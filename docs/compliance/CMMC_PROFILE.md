# CMMC compliance profile (`cmmc-profile.v1`)

!!! warning "Draft - schema only"
    `cmmc-profile.v1` ships as a **schema-only** family at the current release line: `validate` and mock-plan work end-to-end, but live apply, evidence collection, and C3PAO-ready output are **not** part of this release. This document orients the manifest's intent and current boundary. It is **not** a CMMC compliance attestation, control mapping, or assessment artifact. Do not cite this document in a C3PAO submission.

## Regulatory context

- **CMMC 2.0 Phase 2**: mandatory **C3PAO** assessment deadline **November 10, 2026** for many DoD contractors handling CUI.
- **48 CFR** CMMC program rule effective **November 10, 2025**: self-assessment alone is not sufficient where CMMC certification is required for CUI flows.

## What this manifest does

The `cmmc-profile.v1` manifest declares **NIST SP 800-171** practice coverage (CMMC Level 2 focus) for **PAM-relevant** families - especially **Access Control (AC)**, **Identification & Authentication (IA)**, and **Audit & Accountability (AU)** - with Keeper Manifest `uid_refs` and evidence artifact types C3PAOs expect.

- `cage_code`: optional DoD **CAGE** code for contractor identification in assessment packages.
- `c3pao_notes`: assessor-facing notes; use for `partially_met` and `not_met` controls so gaps and remediation are explicit.

## Ecosystem placement

Structurally parallel to `dora-profile.v1` (EU financial entities) and complementary to `compliance-bundle.v1` (e.g. FedRAMP / SOC2 style bundles). Pitch for **US defense contractors**: declarative, versioned CMMC L2 PAM mapping tied to live Keeper resources and evidence outputs (`evidence_output_dir`).
