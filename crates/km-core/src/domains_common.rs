//! Exact duplicate pure helpers shared across `km-core` domain diff modules.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::ChangeKind;

pub(crate) fn non_empty_str(val: Option<&Value>) -> Option<&str> {
    val.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn effective_stem<'a>(file_stem: &'a str, doc: &'a Value, fallback: &'a str) -> &'a str {
    let trimmed = file_stem.trim();
    if !trimmed.is_empty() {
        return trimmed;
    }
    non_empty_str(doc.get("name")).unwrap_or(fallback)
}

pub(crate) fn manifest_name_or_stem(doc: &Value, file_stem: &str, fallback: &str) -> String {
    non_empty_str(doc.get("name"))
        .unwrap_or_else(|| {
            let s = file_stem.trim();
            if s.is_empty() {
                fallback
            } else {
                s
            }
        })
        .to_string()
}

pub(crate) fn is_empty_live(live_state: &Value) -> bool {
    match live_state {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        _ => false,
    }
}

pub(crate) fn strip_nulls_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => Value::Object(strip_nulls_map(map)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .filter(|v| !v.is_null())
                .map(strip_nulls_value)
                .collect(),
        ),
        other => other.clone(),
    }
}

pub(crate) fn strip_nulls_map(map: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in map {
        if !v.is_null() {
            out.insert(k.clone(), strip_nulls_value(v));
        }
    }
    out
}

pub(crate) fn canonical_json_str(val: &Value) -> String {
    fn sort_val(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let sorted: BTreeMap<String, Value> =
                    m.iter().map(|(k, child)| (k.clone(), sort_val(child))).collect();
                let mut out = Map::new();
                for (k, child) in sorted {
                    out.insert(k, child);
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort_val).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort_val(val)).unwrap_or_default()
}

pub(crate) fn scalar_sort_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::Null => "None".to_string(),
        other => canonical_json_str(other),
    }
}

pub(crate) fn normalise_value(val: &Value) -> Value {
    match val {
        Value::Array(items) => {
            let mut norm: Vec<Value> = items.iter().map(normalise_value).collect();
            let all_scalars = norm.iter().all(|v| !v.is_object() && !v.is_array());
            if all_scalars {
                norm.sort_by_key(scalar_sort_string);
            } else {
                norm.sort_by_key(canonical_json_str);
            }
            Value::Array(norm)
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), normalise_value(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(crate) fn field_delta(
    live_payload: &Map<String, Value>,
    desired_payload: &Map<String, Value>,
    key_field: &str,
) -> (Map<String, Value>, Map<String, Value>) {
    let mut keys: BTreeSet<&String> = BTreeSet::new();
    keys.extend(live_payload.keys());
    keys.extend(desired_payload.keys());
    let mut before = Map::new();
    let mut after = Map::new();
    for key in keys {
        if key == key_field || matches!(key.as_str(), "marker" | "_marker" | "_ownership") {
            continue;
        }
        let lv = live_payload.get(key);
        let dv = desired_payload.get(key);
        if lv == dv {
            continue;
        }
        before.insert(key.clone(), lv.cloned().unwrap_or(Value::Null));
        after.insert(key.clone(), dv.cloned().unwrap_or(Value::Null));
    }
    (before, after)
}

pub(crate) fn value_as_string_id(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(crate) fn kind_sort_rank(kind: ChangeKind) -> usize {
    match kind {
        ChangeKind::Create => 0,
        ChangeKind::Update => 1,
        ChangeKind::Noop => 2,
        ChangeKind::Delete | ChangeKind::Skip => 3,
        ChangeKind::Conflict => 4,
    }
}
