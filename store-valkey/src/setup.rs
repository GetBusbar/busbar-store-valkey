// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SETUP SIBLING of the request-path modules: work that runs once, outside the request-path
//! marker: ordering while a migration prepares or finishes its source, and splitting the settings
//! and drawing the identities while a backend opens.

use busbar_contract::secure::SecureVec;
use std::cmp::Ordering;

/// Stable sort of rows a migration gathered, by a derived key, once.
pub(crate) fn sort_by_key<T, K: Ord>(items: &mut [T], key: impl FnMut(&T) -> K) {
    items.sort_by_key(key);
}

/// Stable sort of rows a migration gathered, by a comparison, once.
pub(crate) fn sort_by<T>(items: &mut [T], compare: impl FnMut(&T, &T) -> Ordering) {
    items.sort_by(compare);
}

/// One fresh 16-byte identity from the OS, drawn while a backend opens (three per open).
pub(crate) fn identity() -> Result<[u8; 16], String> {
    let mut value = [0; 16];
    getrandom::fill(&mut value).map_err(|_| "OS identity allocation failed")?;
    if value == [0; 16] {
        return Err("OS identity allocation returned zero".into());
    }
    Ok(value)
}

/// The v4 settings split once, at open: the input budget and durability are taken out and the rest
/// is the transport's settings, held in a wiping buffer. The JSON tree is wiped before it is freed.
pub(crate) fn v4_settings(bytes: &[u8]) -> Result<(SecureVec, usize, bool), String> {
    use zeroize::Zeroize;
    let mut value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "invalid valkey v4 settings")?;
    let split = match value.as_object_mut() {
        None => Err("valkey v4 settings must be an object"),
        Some(object) => {
            let budget = object
                .remove("input_budget")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .filter(|v| *v > 0 && *v <= isize::MAX as usize);
            let local = match budget {
                None => None,
                Some(_) => match object
                    .remove("durability")
                    .as_ref()
                    .and_then(|v| v.as_str())
                {
                    Some("local") => Some(true),
                    Some("ephemeral") => Some(false),
                    _ => None,
                },
            };
            match (budget, local) {
                (None, _) => Err("input_budget must be a positive allocation budget"),
                (Some(_), None) => Err("durability must be local or ephemeral"),
                (Some(budget), Some(local)) => {
                    let transport = serde_json::to_vec(&*object);
                    transport
                        .map(|transport| (SecureVec::from(transport), budget, local))
                        .map_err(|_| "invalid valkey v4 settings")
                }
            }
        }
    };
    let mut open = vec![&mut value];
    while let Some(node) = open.pop() {
        match node {
            serde_json::Value::String(text) => text.zeroize(),
            serde_json::Value::Array(items) => open.extend(items.iter_mut()),
            serde_json::Value::Object(fields) => open.extend(fields.values_mut()),
            _ => {}
        }
    }
    Ok(split?)
}
