
# Edit Guardrails

This is the functional contract. Break it and the UI wiring breaks.

| SAFE to change | DO NOT BREAK |
| --- | --- |
| Visual CSS, token values, spacing, typography, icon shapes/SVG paths, button chrome, card chrome, copy/labels, intra-view layout refinements, adding extra classes. | Existing `id` hooks, existing `data-view` values, existing section ids, endpoint path strings, literal ack text, or any JS-bound selector contract. |
| Reordering blocks **inside** a view if ids stay attached to the same functional control. | Removing or renaming the node that JS expects for state updates, hidden toggles, streaming, or command launch. |
| Adding helper wrappers or decorative spans with new classes. | Replacing hash-routed nav items, deleting `rel="noopener"`, deleting `target="_self"` on the demo-guide link, or introducing inline event handlers. |

## 1) Three-way view sync
Every nav item, view section, and title entry must stay in sync.

Current source-backed values:
`dashboard`, `manifests`, `assistant`, `validate`, `plan`, `diff`, `apply`, `import`, `reports`, `migrate`, `timeline`, `cli`

For each value `X`, all three must exist:
1. nav item with `data-view="X"`
2. section with `id="view-X"`
3. `VIEW_TITLES["X"]` entry in `app.js`

Current nav views confirm `vault` and `keeperdb` are gone.

## 2) JS hook ids that must keep existing
Counts extracted from source:
- `$("#...")` id hooks: **98**
- `getElementById(...)` hooks: **18**
- combined unique id hooks: **114**
- non-id selectors also used by JS: **4**

Non-id selectors JS also binds to:
```text
#migrateFileList .vault-item
.manifest-row
.nav-item
.view
```

Id hooks:
```text
activeManifestChip
activeManifestClear
activeManifestPath
applyAck
applyAckInput
applyAllowDelete
applyDryRun
applyResult
applyStream
assistantConfigBanner
assistantConfigBannerText
assistantConfiguredPill
assistantInput
assistantManifestHint
assistantManifestStatus
assistantMcpConfig
assistantMcpPill
assistantMcpSummary
assistantMessages
assistantToolCalls
assistantToolList
bearerTokenDrawer
btnApply
btnApplyCancel
btnAssistantCopyConfig
btnAssistantSend
btnCliClear
btnDiff
btnDiffCancel
btnDoctor
btnImport
btnImportCancel
btnListManifests
btnMigrateApply
btnMigrateInject
btnMigratePlan
btnMigrateScan
btnPlan
btnPlanCancel
btnRefreshHealth
btnReport
btnSendToDiff
btnSendToPlan
btnSendToValidate
btnTimelineRefresh
btnValidate
btnValidateCancel
cliSelectedProvider
cliTerminalBody
cliTerminalInput
cliTerminalLines
cliTerminalPrompt
diffAllowDelete
diffResult
diffStream
doctorBody
folderUid
folderUidDrawer
healthBody
importAck
importAckInput
importDryRun
importResult
importStream
manifestCount
manifestFilter
manifestPreview
manifestPreviewCard
manifestPreviewTitle
manifestRoot
manifestsList
menuToggle
migrateApplyBackup
migrateApplyDryRun
migrateEmptyState
migrateFileList
migrateFindingDetailCard
migrateFindingsCard
migrateIgnore
migrateInjectLanguage
migrateMinConf
migratePlanAppName
migratePlanCard
migratePlanOutput
migratePlanResult
migratePlanResultCard
migrateScanPath
migrateSummary
migrateVaultFolder
planAllowDelete
planResult
planStream
providerPill
providerSelect
providerSelectDrawer
reportKind
reportNode
reportQuiet
reportSanitize
reportsPrecondition
reportsPreconditionDetail
reportsResult
settingsDrawer
themeToggle
timelineDays
timelineManifest
timelineResult
toastHost
topbarSubtitle
topbarTitle
validateCanonical
validateOnline
validateResult
validateStream
```

## 3) API paths `app.js` calls
Renaming any of these breaks the frontend contract.

Count: **22**

```text
/api/apply
/api/assistant/chat
/api/assistant/status
/api/cli/execute
/api/diff
/api/doctor
/api/health
/api/history?{query}
/api/import
/api/manifest?path={path}
/api/manifests?root={root}
/api/migrate/apply
/api/migrate/inject-sdk
/api/migrate/plan
/api/migrate/scan
/api/plan
/api/providers
/api/report
/api/run
/api/run/{run_id}/cancel
/api/run/{run_id}/stream?stream_token={stream_token}
/api/validate
```

## 4) Apply/import acknowledgement gate
- Frontend checks the literal string `"I understand"` before live apply/import.
- Backend constant is `_APPLY_ACK_TEXT = "I understand"` in `server.py`.
- Live apply/import only flips to `--auto-approve` when the literal matches.
- Dry-run remains the default path.

## 5) Security-relevant markup rules
- Do **not** add new third-party CDNs or inline event handlers like `onclick=`.
- Keep `rel="noopener"` on external links.
- Keep `target="_self"` on `/static/demo-guide.html` nav link.
- Do not hardcode non-loopback hosts into UI copy or links. Host-header allow-list, loopback bind, bearer token, and CORS behavior are server-side controls.

## 6) Rename rule
If you must rename an id/view, update all 3 sync points + the app.js `$()` hook + tests.
