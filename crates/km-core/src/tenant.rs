//! Whole-tenant export and import: the parts that need no network.
//!
//! Export turns live objects into manifests without secret values. Import matches a manifest to
//! live objects that nothing manages yet, so the provider can record ownership and nothing else.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{json, Map, Value};

use crate::{
    is_preserved_field_type, is_supported_marker_manager_name, redact_value, LiveRecord,
    MARKER_FIELD_LABEL,
};

pub const INDEX_NAME: &str = "export-index.yaml";
pub const VAULT: &str = "keeper-vault.v1";
pub const PAM: &str = "pam-environment.v1";
pub const SHARING: &str = "keeper-vault-sharing.v1";
pub const KSM: &str = "keeper-ksm.v1";
pub const ENTERPRISE: &str = "keeper-enterprise.v1";
pub const MSP: &str = "msp-environment.v1";
/// Families that `export --tenant` writes and `import` claims, in import order: records come
/// before the shares and applications that refer to them.
pub const TENANT_FAMILIES: [&str; 6] = [ENTERPRISE, MSP, VAULT, PAM, SHARING, KSM];
/// The folder UID that stands for records in no folder.
pub const NO_FOLDER: &str = "/";
const UNLIMITED_SEATS: i64 = 1_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub resource_type: String,
    pub uid_ref: String,
    pub title: String,
    pub keeper_uid: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportPlan {
    pub claims: Vec<Claim>,
    /// Rows this manifest already owns.
    pub owned: usize,
    /// Rows that only name an object, such as the root node.
    pub references: usize,
    pub missing: Vec<String>,
    /// `(uid_ref, reason)`
    pub conflicts: Vec<(String, String)>,
}

impl ImportPlan {
    pub fn conflict(&mut self, uid_ref: &str, reason: impl Into<String>) {
        self.conflicts.push((uid_ref.to_string(), reason.into()));
    }
}

fn text<'a>(row: &'a Map<String, Value>, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("").trim()
}

fn rows<'a>(doc: &'a Value, block: &str) -> impl Iterator<Item = &'a Map<String, Value>> {
    doc.get(block).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_object)
}

fn slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let cut: String = out.trim_matches('-').chars().take(48).collect();
    let cut = cut.trim_matches('-');
    if cut.is_empty() { "item".to_string() } else { cut.to_string() }
}

/// A readable handle that stays unique, because it ends with the full Keeper UID.
pub fn handle(prefix: &str, title: &str, keeper_uid: &str) -> String {
    format!("{prefix}.{}.{keeper_uid}", slug(title))
}

/// The Keeper UID at the end of a handle made by [`handle`].
pub fn uid_in_handle(uid_ref: &str) -> Option<&str> {
    let tail = uid_ref.rsplit(['.', ':']).next()?;
    let ok = tail.len() == 22
        && tail.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then_some(tail)
}

/// Who a marker belongs to: `Ok(true)` this manifest, `Ok(false)` nobody, `Err` somebody else.
pub fn marker_owner(
    marker: Option<&Map<String, Value>>,
    manifest_name: &str,
) -> Result<bool, String> {
    let Some(marker) = marker.filter(|m| !m.is_empty()) else {
        return Ok(false);
    };
    let manager = text(marker, "manager");
    if !manager.is_empty() && !is_supported_marker_manager_name(manager) {
        return Err(format!("managed by '{manager}'"));
    }
    match text(marker, "manifest") {
        "" => Ok(false),
        owner if owner == manifest_name => Ok(true),
        owner => Err(format!("already managed by manifest '{owner}'")),
    }
}

/// Match declared records to live ones: by marker, then Keeper UID, then a unique title.
pub fn match_records(
    desired: &[(String, String, String, Option<String>)],
    live: &[LiveRecord],
    manifest_name: &str,
) -> ImportPlan {
    let mut plan = ImportPlan::default();
    let mut taken: HashMap<&str, &str> = HashMap::new();
    for (uid_ref, resource_type, title, keeper_uid) in desired {
        let same_kind = |r: &&LiveRecord| r.resource_type.eq_ignore_ascii_case(resource_type);
        let marked = live.iter().find(|r| {
            marker_owner(r.marker.as_ref(), manifest_name) == Ok(true)
                && r.marker.as_ref().is_some_and(|m| text(m, "uid_ref") == uid_ref)
        });
        let pinned = keeper_uid.as_deref().or_else(|| uid_in_handle(uid_ref));
        let by_uid = pinned.and_then(|u| live.iter().find(|r| r.keeper_uid == u));
        let named: Vec<&LiveRecord> =
            live.iter().filter(same_kind).filter(|r| r.title == *title).collect();
        let row = match (marked.or(by_uid), named.as_slice()) {
            (Some(row), _) => row,
            (None, [only]) => *only,
            (None, []) => {
                plan.missing.push(title.clone());
                continue;
            }
            (None, many) => {
                let reason = format!("{} live records have the title '{title}'", many.len());
                plan.conflict(uid_ref, reason);
                continue;
            }
        };
        if let Some(other) = taken.insert(&row.keeper_uid, uid_ref) {
            plan.conflict(uid_ref, format!("matches the same live record as {other}"));
            continue;
        }
        if !row.resource_type.eq_ignore_ascii_case(resource_type) {
            plan.conflict(uid_ref, format!("the live record has type {}", row.resource_type));
            continue;
        }
        match marker_owner(row.marker.as_ref(), manifest_name) {
            Err(reason) => plan.conflict(uid_ref, reason),
            Ok(true) => plan.owned += 1,
            Ok(false) if !row.owned => plan.conflict(uid_ref, "owned by another account"),
            Ok(false) => plan.claims.push(Claim {
                resource_type: row.resource_type.clone(),
                uid_ref: uid_ref.clone(),
                title: row.title.clone(),
                keeper_uid: row.keeper_uid.clone(),
            }),
        }
    }
    plan
}

/// The records a vault or PAM manifest declares, ready for [`match_records`].
pub fn declared_records(doc: &Value) -> Vec<(String, String, String, Option<String>)> {
    let mut out = Vec::new();
    for block in ["records", "resources", "users"] {
        for row in rows(doc, block) {
            let pin = text(row, "keeper_uid");
            out.push((
                text(row, "uid_ref").to_string(),
                if block == "records" {
                    km_schema::normalize_vault_record_type(text(row, "type"))
                } else {
                    text(row, "type").to_string()
                },
                text(row, "title").to_string(),
                (!pin.is_empty()).then(|| pin.to_string()),
            ));
            for user in row.get("users").and_then(Value::as_array).into_iter().flatten() {
                if let Some(user) = user.as_object() {
                    out.push((
                        text(user, "uid_ref").to_string(),
                        text(user, "type").to_string(),
                        text(user, "title").to_string(),
                        None,
                    ));
                }
            }
        }
    }
    out
}

const NAMED_BLOCKS: &[(&str, &str, &str, &str, &str)] = &[
    // family, block, row key, id key, resource type
    (ENTERPRISE, "nodes", "name", "keeper_uid", "node"),
    (ENTERPRISE, "roles", "name", "keeper_uid", "role"),
    (ENTERPRISE, "teams", "name", "keeper_uid", "team"),
    (ENTERPRISE, "users", "email", "keeper_uid", "user"),
    (MSP, "managed_companies", "name", "mc_enterprise_id", "managed_company"),
    (KSM, "apps", "name", "keeper_uid", "ksm_app"),
];

fn id_text(row: &Map<String, Value>, key: &str) -> String {
    match row.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// Match objects that Keeper identifies by name: enterprise rows, companies, applications.
/// `elsewhere` maps `resource_type:keeper_uid` to the other manifest that owns it.
pub fn match_named(
    family: &str,
    doc: &Value,
    live: &Value,
    manifest_name: &str,
    elsewhere: &BTreeMap<String, String>,
) -> ImportPlan {
    let mut plan = ImportPlan::default();
    for (_, block, name_key, id_key, resource_type) in
        NAMED_BLOCKS.iter().filter(|b| b.0 == family)
    {
        for want in rows(doc, block) {
            let name = text(want, name_key);
            let uid_ref = match text(want, "uid_ref") {
                "" => name,
                uref => uref,
            };
            let external = want.get("external").and_then(Value::as_bool).unwrap_or(false);
            let found: Vec<_> = rows(live, block)
                .filter(|r| text(r, name_key).eq_ignore_ascii_case(name))
                .collect();
            let row = match found.as_slice() {
                [] => {
                    plan.missing.push(name.to_string());
                    continue;
                }
                [only] => *only,
                many => {
                    plan.conflict(
                        uid_ref,
                        format!("{} live objects are named '{name}'", many.len()),
                    );
                    continue;
                }
            };
            let flag = |k: &str| row.get(k).and_then(Value::as_bool).unwrap_or(false);
            if external || flag("is_root") || flag("is_system_role") {
                plan.references += 1;
                continue;
            }
            let id = id_text(row, id_key);
            if let Some(owner) = elsewhere.get(&format!("{resource_type}:{id}")) {
                plan.conflict(uid_ref, format!("already managed by manifest '{owner}'"));
                continue;
            }
            match marker_owner(row.get("marker").and_then(Value::as_object), manifest_name) {
                Err(reason) => plan.conflict(uid_ref, reason),
                Ok(true) => plan.owned += 1,
                Ok(false) => plan.claims.push(Claim {
                    resource_type: (*resource_type).to_string(),
                    uid_ref: uid_ref.to_string(),
                    title: name.to_string(),
                    keeper_uid: id,
                }),
            }
        }
    }
    plan
}

// ---------------------------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ExportFile {
    pub path: String,
    pub family: String,
    pub document: Value,
    pub objects: usize,
    pub folder_uid: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TenantExport {
    pub files: Vec<ExportFile>,
    pub skipped: Vec<Value>,
}

impl TenantExport {
    pub fn skip(&mut self, family: &str, title: &str, reason: &str, keeper_uid: &str) {
        let mut row = json!({"family": family, "title": title, "reason": reason});
        if !keeper_uid.is_empty() {
            row["keeper_uid"] = json!(keeper_uid);
        }
        self.skipped.push(row);
    }

    /// Add a manifest, or list it as skipped when the live data does not fit the schema.
    pub fn add(&mut self, path: String, family: &str, document: Value, folder_uid: Option<String>) {
        let objects = document
            .as_object()
            .map(|o| o.values().filter_map(Value::as_array).map(Vec::len).sum())
            .unwrap_or(0);
        if objects == 0 {
            return;
        }
        if let Err(err) = km_schema::validate_manifest_document(&document) {
            let reason = format!("the live data does not form a valid manifest: {err}");
            self.skip(family, &path, &reason, "");
            return;
        }
        self.files.push(ExportFile {
            path,
            family: family.to_string(),
            document,
            objects,
            folder_uid,
        });
    }

    pub fn index(&self) -> Value {
        let manifests: Vec<Value> = self
            .files
            .iter()
            .map(|f| {
                let mut row = json!({"file": f.path, "schema": f.family, "objects": f.objects});
                if let Some(uid) = &f.folder_uid {
                    row["folder_uid"] = json!(uid);
                }
                row
            })
            .collect();
        json!({"manifests": manifests, "not_exported": self.skipped})
    }
}

/// Copy a value without anything that looks like a secret.
fn without_secrets(value: &Value) -> Option<Value> {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, inner) in map {
                let probe = json!({ key.as_str(): inner });
                let hidden = !inner.is_object()
                    && !inner.is_array()
                    && redact_value(&probe) != probe;
                if hidden || crate::is_secret_key_name(key) {
                    continue;
                }
                if let Some(clean) = without_secrets(inner) {
                    out.insert(key.clone(), clean);
                }
            }
            Some(Value::Object(out))
        }
        Value::Array(items) => {
            Some(Value::Array(items.iter().filter_map(without_secrets).collect()))
        }
        Value::Null => None,
        other => Some(other.clone()),
    }
}

/// Plain fields as they are. Secret custom fields by name only, so the live value stands.
fn export_fields(entries: Option<&Value>, custom: bool) -> Vec<Value> {
    let mut out = Vec::new();
    for entry in entries.and_then(Value::as_array).into_iter().flatten() {
        let Some(row) = entry.as_object() else { continue };
        let kind = text(row, "type");
        let blank = row.get("value").and_then(Value::as_array).is_none_or(|v| {
            v.iter().all(|x| x.is_null() || x.as_str() == Some(""))
        });
        let label = text(row, "label");
        // Updates keep a custom type that no manifest can express, so it needs no row.
        let hidden = label.eq_ignore_ascii_case(MARKER_FIELD_LABEL)
            || (custom && !crate::is_manifest_field_type(kind));
        if hidden || (blank && !custom) {
            continue;
        }
        let mut item = Map::new();
        item.insert("type".into(), json!(kind));
        if !label.is_empty() {
            item.insert("label".into(), json!(label));
        }
        if is_preserved_field_type(kind) || redact_value(entry) != *entry {
            if !custom {
                continue;
            }
            item.insert("value".into(), json!([]));
        } else {
            item.insert("value".into(), row["value"].clone());
        }
        out.push(Value::Object(item));
    }
    out
}

fn owner_of(row: &LiveRecord) -> Option<String> {
    let marker = row.marker.as_ref()?;
    let owner = text(marker, "manifest");
    Some(if owner.is_empty() { text(marker, "manager").to_string() } else { owner.to_string() })
}

/// A marker that makes `row` look claimed, to check that the exported form matches it.
fn as_claimed(row: &LiveRecord, uid_ref: &str, manifest: &str) -> LiveRecord {
    let mut copy = row.clone();
    copy.marker =
        Some(crate::encode_marker(uid_ref, manifest, &row.resource_type, None));
    copy
}

fn vault_drift(item: &Value, row: &LiveRecord, manifest: &str) -> Result<Vec<String>, String> {
    let doc = json!({"schema": VAULT, "records": [item]});
    km_schema::validate_manifest_document(&doc).map_err(|e| e.to_string())?;
    let typed = km_schema::VaultManifestV1::from_document(&doc).map_err(|e| e.to_string())?;
    let live = [as_claimed(row, item["uid_ref"].as_str().unwrap_or(""), manifest)];
    let changes = crate::compute_vault_diff(&typed, &live, manifest, false, false)
        .map_err(|e| e.to_string())?;
    Ok(changes.iter().flat_map(|c| c.after.keys().cloned()).collect())
}

/// One vault or PAM manifest for each folder that directly holds records.
/// `folders` maps a folder UID to its path.
pub fn export_records(
    export: &mut TenantExport,
    family: &str,
    live: &[LiveRecord],
    folders: &BTreeMap<String, String>,
    notes: bool,
) {
    let mut by_folder: BTreeMap<String, Vec<&LiveRecord>> = BTreeMap::new();
    for row in live {
        let reason = if let Some(owner) = owner_of(row) {
            if matches!(row.resource_type.as_str(), "km_sidecar_index" | "gateway") {
                continue;
            }
            format!("already managed by {owner}")
        } else if !row.owned {
            "owned by another account; export it from that account".to_string()
        } else if row.title.trim().is_empty() {
            "the record has no title".to_string()
        } else if row.resource_type == "pam_configuration" {
            "PAM configurations are referenced by UID, not exported".to_string()
        } else if row.folder_uid.is_none() && family == PAM {
            "PAM records must be in a folder; move it, then export again".to_string()
        } else {
            let home = row.folder_uid.clone().unwrap_or_else(|| NO_FOLDER.to_string());
            by_folder.entry(home).or_default().push(row);
            continue;
        };
        export.skip(family, &row.title, &reason, &row.keeper_uid);
    }
    for (folder_uid, group) in by_folder {
        let path = folders.get(&folder_uid).map_or("no-folder", String::as_str);
        let kind = if family == VAULT { "vault" } else { "pam" };
        let tail: String = folder_uid.chars().filter(char::is_ascii_alphanumeric).take(6).collect();
        let name = format!("{kind}-{}-{}", slug(path), tail.to_lowercase());
        let name = name.trim_end_matches('-').to_string();
        let mut titles: HashMap<(&str, &str), usize> = HashMap::new();
        for row in &group {
            *titles.entry((row.resource_type.as_str(), row.title.as_str())).or_default() += 1;
        }
        let document = if family == VAULT {
            let items: Vec<Value> = group
                .iter()
                .filter_map(|row| export_vault_row(export, row, &name, notes))
                .collect();
            json!({"schema": VAULT, "records": items})
        } else {
            let (mut resources, mut users) = (Vec::new(), Vec::new());
            for row in &group {
                if titles[&(row.resource_type.as_str(), row.title.as_str())] > 1 {
                    let reason = "another PAM record in this folder has the same title";
                    export.skip(PAM, &row.title, reason, &row.keeper_uid);
                } else if let Some(item) = export_pam_row(export, row) {
                    let user = row.resource_type == "pamUser";
                    (if user { &mut users } else { &mut resources }).push(item);
                }
            }
            json!({"version": "1", "schema": PAM, "name": name, "resources": resources, "users": users})
        };
        export.add(format!("{name}.yaml"), family, document, Some(folder_uid));
    }
}

fn export_vault_row(
    export: &mut TenantExport,
    row: &LiveRecord,
    manifest: &str,
    notes: bool,
) -> Option<Value> {
    let uid_ref = handle("rec", &row.title, &row.keeper_uid);
    let mut item = json!({
        "uid_ref": uid_ref, "type": row.resource_type, "title": row.title,
        "keeper_uid": row.keeper_uid,
    });
    if notes {
        if let Some(text) = row.payload.get("notes").filter(|n| n.as_str() != Some("")) {
            item["notes"] = text.clone();
        }
    }
    let custom = export_fields(row.payload.get("custom"), true);
    if !custom.is_empty() {
        item["custom"] = Value::Array(custom);
    }
    let fields = export_fields(row.payload.get("fields"), false);
    let mut full = item.clone();
    if !fields.is_empty() {
        full["fields"] = Value::Array(fields);
    }
    // Leaving `fields` out is always safe: an undeclared list is never compared or written.
    let mut why = String::new();
    for candidate in [full, item] {
        match vault_drift(&candidate, row, manifest) {
            Ok(drift) if drift.is_empty() => return Some(candidate),
            Ok(drift) => why = drift.join(", "),
            Err(reason) => why = reason,
        }
    }
    let reason = format!("the exported form would not match the live record ({why})");
    export.skip(VAULT, &row.title, &reason, &row.keeper_uid);
    None
}

fn export_pam_row(export: &mut TenantExport, row: &LiveRecord) -> Option<Value> {
    let user = row.resource_type == "pamUser";
    let block = if user { "users" } else { "resources" };
    let mut item = without_secrets(&Value::Object(row.payload.clone()))?;
    let map = item.as_object_mut()?;
    for key in ["custom_fields", "notes", "marker", "custom", "fields"] {
        map.remove(key);
    }
    map.insert("uid_ref".into(), json!(handle(if user { "usr" } else { "res" }, &row.title, &row.keeper_uid)));
    map.insert("type".into(), json!(row.resource_type));
    map.insert("title".into(), json!(row.title));
    let valid = |candidate: &Value| {
        km_schema::validate_manifest_document(
            &json!({"version": "1", "schema": PAM, "name": "check", block: [candidate]}),
        )
        .is_ok()
    };
    // Drop only the settings that the schema does not accept as they are.
    let mut dropped = Vec::new();
    if !valid(&item) {
        let keys: Vec<String> = item.as_object()?.keys().cloned().collect();
        let required = ["uid_ref", "type", "title", "database_type", "directory_type", "url"];
        let mut kept = Map::new();
        for key in keys.iter().filter(|k| required.contains(&k.as_str())) {
            kept.insert(key.clone(), item[key].clone());
        }
        if !valid(&Value::Object(kept.clone())) {
            export.skip(PAM, &row.title, "required settings are missing live", &row.keeper_uid);
            return None;
        }
        for key in keys.iter().filter(|k| !required.contains(&k.as_str())) {
            kept.insert(key.clone(), item[key].clone());
            if !valid(&Value::Object(kept.clone())) {
                kept.remove(key);
                dropped.push(key.clone());
            }
        }
        item = Value::Object(kept);
    }
    if !dropped.is_empty() {
        let reason = format!("exported without {}, which does not fit the schema", dropped.join(", "));
        export.skip(PAM, &row.title, &reason, &row.keeper_uid);
    }
    Some(item)
}

/// Enterprise objects are named, so objects that share a name cannot be told apart.
pub fn export_enterprise(
    export: &mut TenantExport,
    live: &Value,
    elsewhere: &BTreeMap<String, String>,
) {
    const KEEP: &[(&str, &str, &str, &[&str])] = &[
        ("nodes", "node", "name", &["uid_ref", "name", "parent_uid_ref"]),
        (
            "roles",
            "role",
            "name",
            &["uid_ref", "name", "node_uid_ref", "user_uid_refs", "team_uid_refs",
              "managed_node_uid_refs", "privileges", "visible_below", "new_user_inherit"],
        ),
        (
            "teams",
            "team",
            "name",
            &["uid_ref", "name", "node_uid_ref", "user_uid_refs", "restrict_edit",
              "restrict_share", "restrict_view"],
        ),
        ("users", "user", "email", &["uid_ref", "email", "node_uid_ref", "job_title"]),
    ];
    let mut document = Map::new();
    document.insert("schema".into(), json!(ENTERPRISE));
    document.insert("name".into(), json!("enterprise"));
    for (block, kind, name_key, keep) in KEEP {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for row in rows(live, block) {
            *counts.entry(text(row, name_key).to_lowercase()).or_default() += 1;
        }
        let mut out = Vec::new();
        for row in rows(live, block) {
            let name = text(row, name_key);
            let id = id_text(row, "keeper_uid");
            if let Some(owner) = elsewhere.get(&format!("{kind}:{id}")) {
                export.skip(ENTERPRISE, name, &format!("already managed by {owner}"), &id);
                continue;
            }
            if counts[&name.to_lowercase()] > 1 {
                export.skip(ENTERPRISE, name, &format!("another {kind} has the same name"), &id);
                continue;
            }
            let mut item: Map<String, Value> = keep
                .iter()
                .filter_map(|k| row.get(*k).map(|v| ((*k).to_string(), v.clone())))
                .filter(|(_, v)| !v.is_null())
                .collect();
            let flag = |k: &str| row.get(k).and_then(Value::as_bool).unwrap_or(false);
            if flag("is_root") || flag("is_system_role") {
                item.insert("external".into(), json!(true));
            }
            out.push(Value::Object(item));
        }
        if !out.is_empty() {
            document.insert((*block).into(), Value::Array(out));
        }
    }
    export.add("enterprise.yaml".into(), ENTERPRISE, Value::Object(document), None);
}

pub fn export_msp(export: &mut TenantExport, live: &Value) {
    let seats = |v: Option<&Value>| match v.and_then(Value::as_i64) {
        Some(n) if n < 0 => UNLIMITED_SEATS,
        Some(n) => n,
        None => 0,
    };
    let mut out = Vec::new();
    for row in rows(live, "managed_companies") {
        let name = text(row, "name");
        if let Some(marker) = row.get("marker").and_then(Value::as_object) {
            let reason = format!("already managed by {}", text(marker, "manifest"));
            export.skip(MSP, name, &reason, &id_text(row, "mc_enterprise_id"));
            continue;
        }
        let mut item = json!({"name": name, "plan": row.get("plan"), "seats": seats(row.get("seats"))});
        if let Some(plan) = row.get("file_plan").filter(|v| !v.is_null()) {
            item["file_plan"] = plan.clone();
        }
        let addons: Vec<Value> = rows(&Value::Object(row.clone()), "addons")
            .map(|a| json!({"name": a.get("name"), "seats": seats(a.get("seats"))}))
            .collect();
        if !addons.is_empty() {
            item["addons"] = Value::Array(addons);
        }
        out.push(item);
    }
    let document = json!({"schema": MSP, "name": "msp", "managed_companies": out});
    export.add("msp.yaml".into(), MSP, document, None);
}

/// `record_refs` maps a record UID to the handle its own manifest uses.
pub fn export_ksm(export: &mut TenantExport, live: &Value, record_refs: &BTreeMap<String, String>) {
    let mut names: HashMap<String, usize> = HashMap::new();
    for row in rows(live, "apps") {
        *names.entry(text(row, "name").to_lowercase()).or_default() += 1;
    }
    let (mut apps, mut app_refs) = (Vec::new(), HashMap::new());
    for row in rows(live, "apps") {
        let (name, uid) = (text(row, "name"), text(row, "keeper_uid"));
        if names[&name.to_lowercase()] > 1 {
            export.skip(KSM, name, "another application has the same name", uid);
            continue;
        }
        let uid_ref = handle("app", name, uid);
        app_refs.insert(
            format!("keeper-ksm:apps:{}", text(row, "uid_ref")),
            format!("keeper-ksm:apps:{uid_ref}"),
        );
        apps.push(json!({"uid_ref": uid_ref, "name": name}));
    }
    let mut shares = Vec::new();
    let mut seen = BTreeSet::new();
    for row in rows(live, "record_shares") {
        let Some(app_ref) = app_refs.get(text(row, "app_uid_ref")) else { continue };
        let mut item = json!({
            "app_uid_ref": app_ref,
            "editable": row.get("editable").and_then(Value::as_bool).unwrap_or(false),
        });
        let folder = text(row, "shared_folder_uid_ref");
        if folder.is_empty() {
            let full = text(row, "record_uid_ref");
            let leaf = full.rsplit(':').next().unwrap_or(full);
            let target = record_refs.get(leaf).map_or(leaf, String::as_str);
            item["record_uid_ref"] = json!(format!("keeper-vault:records:{target}"));
        } else {
            item["shared_folder_uid_ref"] = json!(folder);
        }
        if seen.insert(item.to_string()) {
            shares.push(item);
        }
    }
    let mut document = json!({"schema": KSM, "apps": apps});
    if !shares.is_empty() {
        document["record_shares"] = Value::Array(shares);
    }
    export.add("ksm.yaml".into(), KSM, document, None);
}

/// Record UID to handle, for every record that the vault files contain.
pub fn exported_record_refs(export: &TenantExport) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for file in &export.files {
        for block in ["records", "resources", "users"] {
            for row in rows(&file.document, block) {
                let uid_ref = text(row, "uid_ref");
                if let Some(uid) = uid_in_handle(uid_ref) {
                    out.insert(uid.to_string(), uid_ref.to_string());
                }
            }
        }
    }
    out
}

/// Reject families that the tenant export does not cover.
pub fn check_families(asked: &[String]) -> Result<HashSet<String>, String> {
    if let Some(bad) = asked.iter().find(|f| !TENANT_FAMILIES.contains(&f.as_str())) {
        return Err(format!(
            "--family {bad} cannot be exported; choose from: {}",
            TENANT_FAMILIES.join(", ")
        ));
    }
    Ok(if asked.is_empty() {
        TENANT_FAMILIES.iter().map(ToString::to_string).collect()
    } else {
        asked.iter().cloned().collect()
    })
}
