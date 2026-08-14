
# UI Surface Map

Current SPA views are source-backed by nav `data-view` values and `VIEW_TITLES` in `app.js`.
Current count: **12**.
`vault` and `keeperdb` do **not** exist in current nav or section markup.

| View name | nav `data-view` id | section DOM id | `VIEW_TITLES` key | purpose | key states | notable components / ids used |
| --- | --- | --- | --- | --- | --- | --- |
| Dashboard | dashboard | #view-dashboard | dashboard | Boot health, Doctor, quick actions, exit-code reference. | Initial health auto-fetch / Doctor loading / structured health-success / toast error. | `#btnDoctor`, `#doctorBody`, `#btnRefreshHealth`, `#healthBody`, `#exitCodesCard`. |
| Manifests | manifests | #view-manifests | manifests | Scan workspace, filter manifests, preview file, pin active manifest. | Unscanned / scanning / preview-selected / toast error. | `#manifestRoot`, `#manifestFilter`, `#manifestsList`, `#manifestPreview`, `#manifestPreviewCard`. |
| Validate | validate | #view-validate | validate | Run `validate` with optional online/canonical flags. | Empty CTA / streaming run / structured result / error. | `#validateOnline`, `#validateCanonical`, `#validateStream`, `#validateResult`. |
| Plan | plan | #view-plan | plan | Run `plan` against current provider. | Empty CTA / streaming run / summary+changes / error. | `#planAllowDelete`, `#planStream`, `#planResult`. |
| Diff | diff | #view-diff | diff | Run field-level diff view. | Empty CTA / streaming run / diff-success / error. | `#diffAllowDelete`, `#diffStream`, `#diffResult`. |
| Apply | apply | #view-apply | apply | Run dry-run apply by default; live apply only after ack gate. | Dry-run default / live-ack banner / streaming run / result or error. | `#applyDryRun`, `#applyAck`, `#applyAckInput`, `#btnApply`, `#applyResult`. |
| Import | import | #view-import | import | Adopt unmanaged records; dry-run by default. | Dry-run default / live-ack banner / streaming run / result or error. | `#importDryRun`, `#importAck`, `#importAckInput`, `#btnImport`, `#importResult`. |
| Reports | reports | #view-reports | reports | Run report verbs that require commander provider. | Precondition banner / loading / result envelope / error. | `#reportsPrecondition`, `#reportsPreconditionDetail`, `#reportKind`, `#reportsResult`. |
| Migrate | migrate | #view-migrate | migrate | Secret scanner + plan/apply/inject pipeline. | Empty scanner / scanning / finding-selected / plan-output / apply-or-inject result / error. | `#migrateScanPath`, `#migrateFindingsCard`, `#migrateFileList`, `#migratePlanCard`, `#migratePlanResult`. |
| Timeline | timeline | #view-timeline | timeline | Show audit history over days + optional manifest filter. | Empty default / loading / timeline-success / error. | `#timelineDays`, `#timelineManifest`, `#btnTimelineRefresh`, `#timelineResult`. |
| CLI | cli | #view-cli | cli | Interactive CLI console for direct `keeper-manifest` / `keeper` commands. | Idle terminal / command running / output success / output error. | `#cliSelectedProvider`, `#cliTerminalBody`, `#cliTerminalLines`, `#cliTerminalInput`. |
| AI Assistant | assistant | #view-assistant | assistant | Mode A in-app chat + Mode B external MCP client handoff. | Mode A disabled banner or ready pill / idle chat / sending / tool-call history / error. | `#assistantConfigBanner`, `#assistantMessages`, `#assistantToolCalls`, `#assistantMcpConfig`, `#assistantToolList`. |

## Shell chrome
The surrounding shell is shared across all views.
- Sidebar nav: `.sidebar__nav`, `.nav-item`, `.nav-item.is-active`, `.nav-item__icon`
- Topbar: `.topbar`, `#topbarTitle`, `#topbarSubtitle`
- Active manifest chip: `#activeManifestChip`, `#activeManifestPath`, `#activeManifestClear`
- Provider summary pill: `#providerPill`
- Settings drawer / inline controls: `#settingsDrawer`, `#providerSelect`, `#providerSelectDrawer`, `#folderUid`, `#folderUidDrawer`
- Toasts: `#toastHost` renders `.toast` blocks
