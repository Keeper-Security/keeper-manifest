//! Shared fail-closed unique-key lookup and indexing helpers.
//!
//! Mirrors Python `core/boundaries/identity.py` (`select_unique_by_key`,
//! `index_unique_by_key`): never picks first or last when multiple items match
//! a key so list ordering cannot silently redirect an operation.

use std::collections::HashMap;

use km_schema::KmError;
use thiserror::Error;

/// Fail-closed error returned when unique-key resolution finds duplicates or no match.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    #[error("{entity_label} '{key}' is ambiguous (duplicate key); {hint}")]
    DuplicateKey {
        entity_label: String,
        key: String,
        hint: String,
    },
    #[error("{entity_label} '{key}' is ambiguous ({match_count} matches; multiple rows); {hint}")]
    AmbiguousMatch {
        entity_label: String,
        key: String,
        match_count: usize,
        hint: String,
    },
    #[error("{entity_label} '{key}' not found; {hint}")]
    MissingKey {
        entity_label: String,
        key: String,
        hint: String,
    },
}

impl From<IdentityError> for KmError {
    fn from(err: IdentityError) -> Self {
        KmError::schema(err.to_string())
    }
}

fn normalize_key(raw: &str, casefold: bool) -> String {
    let trimmed = raw.trim();
    if casefold {
        trimmed.to_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Return the unique item whose `key_fn(item)` matches `target`, or `Ok(None)`.
///
/// Empty/whitespace-only targets return `Ok(None)` and empty keys are skipped.
/// Returns [`IdentityError::AmbiguousMatch`] when more than one item matches so
/// list ordering cannot silently pick the first or last row.
pub fn select_unique_by_key<'a, T, K>(
    items: &'a [T],
    key_fn: K,
    target: &str,
    entity_label: &str,
    hint: &str,
    casefold: bool,
) -> Result<Option<&'a T>, IdentityError>
where
    K: Fn(&T) -> &str,
{
    let needle = target.trim();
    if needle.is_empty() {
        return Ok(None);
    }
    let norm_needle = normalize_key(needle, casefold);
    let mut matched: Option<&'a T> = None;
    let mut match_count = 0usize;
    for item in items {
        let raw_val = key_fn(item).trim();
        if raw_val.is_empty() {
            continue;
        }
        let matches = if casefold {
            raw_val.to_lowercase() == norm_needle
        } else {
            raw_val == norm_needle
        };
        if matches {
            match_count += 1;
            if matched.is_none() {
                matched = Some(item);
            }
        }
    }
    if match_count > 1 {
        return Err(IdentityError::AmbiguousMatch {
            entity_label: entity_label.to_string(),
            key: needle.to_string(),
            match_count,
            hint: hint.to_string(),
        });
    }
    Ok(matched)
}

/// Like [`select_unique_by_key`], but returns [`IdentityError::MissingKey`] when
/// no item matches.
pub fn require_unique_by_key<'a, T, K>(
    items: &'a [T],
    key_fn: K,
    target: &str,
    entity_label: &str,
    hint: &str,
    casefold: bool,
) -> Result<&'a T, IdentityError>
where
    K: Fn(&T) -> &str,
{
    match select_unique_by_key(items, key_fn, target, entity_label, hint, casefold)? {
        Some(item) => Ok(item),
        None => Err(IdentityError::MissingKey {
            entity_label: entity_label.to_string(),
            key: target.trim().to_string(),
            hint: hint.to_string(),
        }),
    }
}

/// Build a map keyed by `key_fn(item)`, failing closed on duplicate keys.
///
/// Empty/whitespace-only keys are skipped. Never overwrites existing entries.
pub fn index_unique_by_key<'a, T, K>(
    items: &'a [T],
    key_fn: K,
    entity_label: &str,
    hint: &str,
    casefold: bool,
) -> Result<HashMap<String, &'a T>, IdentityError>
where
    K: Fn(&T) -> &str,
{
    let mut out: HashMap<String, &'a T> = HashMap::new();
    for item in items {
        let raw_val = key_fn(item).trim();
        if raw_val.is_empty() {
            continue;
        }
        let norm_key = normalize_key(raw_val, casefold);
        if out.contains_key(&norm_key) {
            return Err(IdentityError::DuplicateKey {
                entity_label: entity_label.to_string(),
                key: raw_val.to_string(),
                hint: hint.to_string(),
            });
        }
        out.insert(norm_key, item);
    }
    Ok(out)
}

/// Return the unique item matching `predicate`, or `Ok(None)`.
///
/// Fails closed with [`IdentityError::AmbiguousMatch`] when more than one item
/// satisfies `predicate` (never picks first or last).
pub fn select_unique_matching<'a, T, P>(
    items: &'a [T],
    predicate: P,
    entity_label: &str,
    target: &str,
    hint: &str,
) -> Result<Option<&'a T>, IdentityError>
where
    P: Fn(&T) -> bool,
{
    let mut matched: Option<&'a T> = None;
    let mut match_count = 0usize;
    for item in items {
        if predicate(item) {
            match_count += 1;
            if matched.is_none() {
                matched = Some(item);
            }
        }
    }
    if match_count > 1 {
        return Err(IdentityError::AmbiguousMatch {
            entity_label: entity_label.to_string(),
            key: target.trim().to_string(),
            match_count,
            hint: hint.to_string(),
        });
    }
    Ok(matched)
}
