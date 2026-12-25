//! Whole-tenant export and import on a live Keeper tenant.
//!
//! Reading never writes. Import records ownership only: a marker field on records, an ownership
//! index for the enterprise, and marker records for companies, folders and shares.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use km_core::tenant::{
    self, declared_records, export_enterprise, export_ksm, export_msp, export_records,
    exported_record_refs, match_named, match_records, ImportPlan, TenantExport, ENTERPRISE, KSM,
    MSP, PAM, SHARING, VAULT,
};
use km_core::LiveRecord;
use km_schema::KmError;
use serde_json::{json, Value};

use crate::kpr::KprProvider;
use crate::{kpr_enterprise_msp as enterprise, kpr_vault_sharing_drive as sharing};

fn sdk(err: keeper_sdk::Error) -> KmError {
    KmError::capability(km_core::redact_str(&err.to_string()), None)
}

fn is_ownership_note(row: &LiveRecord) -> bool {
    let kind = |m: &serde_json::Map<String, Value>| {
        m.get("resource_type").and_then(Value::as_str).unwrap_or("").to_string()
    };
    row.marker.as_ref().map(kind).is_some_and(|k| {
        k == "km_sidecar_index"
            || k == "msp_mc_ownership"
            || k == "gateway_marker"
            || k.starts_with("sharing_")
    })
}

impl KprProvider {
    /// Read everything the signed-in account can see and return it as manifests.
    ///
    /// # Errors
    /// Fails when the vault cannot be read. A family that cannot be read is listed as skipped.
    pub async fn export_tenant(
        &self,
        families: &HashSet<String>,
        notes: bool,
    ) -> Result<TenantExport, KmError> {
        let mut export = TenantExport::default();
        let all = self.with_folder_uid(None);
        let wants = |f: &str| families.contains(f);
        let here = Path::new(".");

        if wants(ENTERPRISE) {
            // Ask for memberships; they are only read when the manifest declares them.
            match enterprise::discover_enterprise_full(self.keeper()).await {
                Ok(live) => {
                    let owners = enterprise::enterprise_owners(self.keeper(), "").await?;
                    export_enterprise(&mut export, &live, &owners);
                }
                Err(err) => export.skip(ENTERPRISE, "(all)", &format!("could not be read: {err}"), ""),
            }
        }
        if wants(MSP) {
            match self.discover_any_family(MSP, &json!({"schema": MSP}), "", here).await {
                Ok(live) => export_msp(&mut export, &live),
                Err(err) => export.skip(MSP, "(all)", &format!("could not be read: {err}"), ""),
            }
        }
        if families.iter().any(|f| [VAULT, PAM, SHARING, KSM].contains(&f.as_str())) {
            // Shares and applications refer to records, so the records are always worked out.
            let (_, folders, _) = self.keeper().vault().sync().await.map_err(sdk)?;
            let paths: BTreeMap<String, String> = sharing::folder_paths(&folders);
            let mut records = TenantExport::default();
            let vault: Vec<LiveRecord> = all
                .discover_vault_records()
                .await?
                .into_iter()
                .filter(|r| !is_ownership_note(r))
                .collect();
            export_records(&mut records, VAULT, &vault, &paths, notes);
            let doc = json!({"version": "1", "schema": PAM, "name": "tenant-export"});
            match all.discover_any_family(PAM, &doc, "tenant-export", here).await {
                Ok(live) => {
                    let live: Vec<LiveRecord> = serde_json::from_value(live)
                        .map_err(|e| KmError::manifest(e.to_string()))?;
                    let live: Vec<_> = live
                        .into_iter()
                        .filter(|r| !is_ownership_note(r) && r.resource_type.starts_with("pam"))
                        .collect();
                    export_records(&mut records, PAM, &live, &paths, notes);
                }
                Err(err) => records.skip(PAM, "(all)", &format!("could not be read: {err}"), ""),
            }
            let refs = exported_record_refs(&records);
            export.files.extend(records.files.into_iter().filter(|f| wants(&f.family)));
            export.skipped.extend(
                records.skipped.into_iter().filter(|s| wants(s["family"].as_str().unwrap_or(""))),
            );
            if wants(SHARING) {
                sharing::export_sharing(self.keeper(), &refs, &mut export).await?;
            }
            if wants(KSM) {
                match all.discover_any_family(KSM, &json!({"schema": KSM, "apps": []}), "", here).await {
                    Ok(live) => export_ksm(&mut export, &live, &refs),
                    Err(err) => export.skip(KSM, "(all)", &format!("could not be read: {err}"), ""),
                }
            }
        }
        Ok(export)
    }

    /// Work out which live objects a manifest would claim. Reads only.
    ///
    /// # Errors
    /// Fails when the family cannot be read, or cannot be claimed at all.
    pub async fn plan_import(
        &self,
        family: &str,
        doc: &Value,
        manifest_name: &str,
    ) -> Result<ImportPlan, KmError> {
        let here = Path::new(".");
        match family {
            VAULT => {
                let live = self.discover_vault_records().await?;
                Ok(match_records(&declared_records(doc), &live, manifest_name))
            }
            PAM => {
                let live = self.discover_any_family(PAM, doc, manifest_name, here).await?;
                let live: Vec<LiveRecord> = serde_json::from_value(live)
                    .map_err(|e| KmError::manifest(e.to_string()))?;
                Ok(match_records(&declared_records(doc), &live, manifest_name))
            }
            ENTERPRISE => {
                let live = self.discover_any_family(family, doc, manifest_name, here).await?;
                let owners = enterprise::enterprise_owners(self.keeper(), manifest_name).await?;
                Ok(match_named(family, doc, &live, manifest_name, &owners))
            }
            MSP => {
                let live = self.discover_any_family(family, doc, manifest_name, here).await?;
                let owners =
                    enterprise::company_owners(self.keeper(), self.folder_uid(), manifest_name).await?;
                Ok(match_named(family, doc, &live, manifest_name, &owners))
            }
            SHARING => {
                sharing::import_sharing(self.keeper(), self.folder_uid(), doc, manifest_name, false).await
            }
            KSM => {
                let live = self.discover_any_family(family, doc, manifest_name, here).await?;
                let mut plan =
                    match_named(family, doc, &live, manifest_name, &BTreeMap::new());
                // Applications are matched by name on every run and keep no marker.
                plan.references += plan.claims.len();
                plan.claims.clear();
                Ok(plan)
            }
            other => Err(KmError::capability(
                format!("import does not cover {other}"),
                Some(format!("use plan and apply; import covers {}", tenant::TENANT_FAMILIES.join(", "))),
            )),
        }
    }

    /// Record ownership of the claims in `plan`. Changes nothing else.
    ///
    /// # Errors
    /// Fails when a marker cannot be written.
    pub async fn write_claims(
        &self,
        family: &str,
        doc: &Value,
        manifest_name: &str,
        plan: &ImportPlan,
    ) -> Result<usize, KmError> {
        if plan.claims.is_empty() {
            return Ok(0);
        }
        match family {
            VAULT | PAM => {
                let targets: Vec<_> = plan
                    .claims
                    .iter()
                    .map(|c| (c.keeper_uid.clone(), c.uid_ref.clone(), c.resource_type.clone()))
                    .collect();
                self.adopt_records_live(&targets, manifest_name).await?;
            }
            ENTERPRISE => {
                enterprise::claim_enterprise(self.keeper(), doc, manifest_name, &plan.claims).await?;
            }
            MSP => {
                enterprise::claim_companies(self.keeper(), self.folder_uid(), manifest_name, &plan.claims)
                    .await?;
            }
            SHARING => {
                sharing::import_sharing(self.keeper(), self.folder_uid(), doc, manifest_name, true).await?;
            }
            _ => {}
        }
        Ok(plan.claims.len())
    }
}
