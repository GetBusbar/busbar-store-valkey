// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SETTINGS BAG, and its conversion (ABI-MIN3-INTERFACE §7.2 round 31; MIGRATE-ON-BOOT r41 §A4 valkey).
//! Called from `open` and `check` on every load path. 1.6 reads `url`, `durability` (`local`, the only one)
//! and `input_budget`; a 1.5.x bag held `url` and maybe `connect_timeout_ms` and ignored every other key.
//!
//! The conversion: `url` is kept as written (core maps it back to the operator's reference); `connect_timeout_ms`
//! leaves the bag for core's limits (`CORE_CFG(LIMITS, "", {"connect_timeout_ms": n})`) only when it reads as a
//! positive integer, else it is dropped (1.5.5 used its default); a bag without `input_budget` is a 1.5.x bag,
//! whose `durability` (1.5.5 ignored it and used the store as durable) is replaced by `local`; `input_budget`
//! gains 67108864; every other key is dropped, one report line each naming the key and never its value. A bag
//! that already is canonical answers nothing (`canonical` is `None`), so a second `open` of the returned CONFIG
//! is a fixed point.
//!
//! Off the request path: it runs once per `check` or `open`.

use crate::target::{parse_target, Target};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::records::core_cfg;
use serde_json::{Map, Value};

/// The JSON Schema of the settings bag: every shape `open` accepts (round 31).
pub(crate) const SCHEMA: &str = include_str!("v4/settings.schema.json");

/// The budget a bag without one is given.
pub(crate) const DEFAULT_BUDGET: u64 = 67_108_864;

const BAD: &str = "invalid valkey plugin config";

/// What `open` learned from the bag.
#[derive(Debug)]
pub(crate) struct Settled {
    /// What the store dials.
    pub(crate) target: Target,
    /// The most request or reply bytes one entry holds.
    pub(crate) budget: usize,
    /// The canonical bag, when the bag held anything the store converts; `None` = the bag was canonical.
    pub(crate) canonical: Option<Vec<u8>>,
    /// The core config fragments the older bag held: (section, name, value JSON).
    pub(crate) core_cfg: Vec<(u32, &'static str, Vec<u8>)>,
    /// One line per converted or dropped key (its name, never its value).
    pub(crate) removed: Vec<String>,
}

fn config(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

/// Reads the bag.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a value that is not an object, a missing or unusable `url`, a URL the store
/// refuses, or a `durability` or `input_budget` that is not one of the accepted forms.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    let value: Value = if bytes.trim_ascii().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice(bytes).map_err(|_| config(format!("{BAD}: not valid JSON")))?
    };
    let Value::Object(object) = value else {
        return Err(config(format!(
            "{BAD}: expected a JSON object, got {}",
            kind_of(&value)
        )));
    };
    let url = match object.get("url") {
        None | Some(Value::Null) => {
            return Err(config(format!(
                "{BAD}: `url` is required (a redis:// connection string)"
            )))
        }
        Some(Value::String(url)) if !url.trim().is_empty() => url.clone(),
        Some(Value::String(_)) => {
            return Err(config(format!("{BAD}: `url` must be a non-empty string")))
        }
        Some(other) => {
            return Err(config(format!(
                "{BAD}: `url` must be a non-empty string, got {}",
                kind_of(other)
            )))
        }
    };
    let target = parse_target(&url).map_err(|e| config(format!("{BAD}: url: {e}")))?;

    let mut removed = Vec::new();
    let mut core = Vec::new();
    let mut changed = false;
    // `connect_timeout_ms` is core's now.
    if let Some(timeout) = object.get("connect_timeout_ms") {
        changed = true;
        match timeout.as_u64().filter(|ms| *ms > 0) {
            Some(ms) => {
                removed
                    .push("moved settings.connect_timeout_ms to this instance's limits".to_owned());
                core.push((
                    core_cfg::LIMITS,
                    "",
                    format!("{{\"connect_timeout_ms\":{ms}}}").into_bytes(),
                ));
            }
            None => removed.push(
                "removed settings.connect_timeout_ms: not a positive integer, so 1.5.5 used its \
                 default"
                    .to_owned(),
            ),
        }
    }
    // A bag with `input_budget` is a 1.6 bag: its durability and budget are read as written.
    let current = object.contains_key("input_budget");
    let budget = match object.get("input_budget") {
        None => {
            changed = true;
            DEFAULT_BUDGET
        }
        Some(v) => v
            .as_u64()
            .filter(|n| *n > 0 && usize::try_from(*n).is_ok_and(|n| n <= isize::MAX as usize))
            .ok_or_else(|| {
                config(format!(
                    "{BAD}: `input_budget` must be a positive integer (bytes)"
                ))
            })?,
    };
    let durability = match (current, object.get("durability")) {
        (true, Some(Value::String(d))) if d == "local" => d.clone(),
        // The store is durable only: its static describe facts never carry FB_EPHEMERAL (an FB_EPHEMERAL image is
        // core's absent-store default), so an instance answering DUR_EPHEMERAL could never open.
        (true, Some(Value::String(d))) if d == "ephemeral" => {
            return Err(config(format!(
                "{BAD}: durability `ephemeral` is not supported: the valkey store is durable (`local`); \
                 for state lost on restart use the memory store (`store: {{module: memory}}`)"
            )))
        }
        (true, Some(Value::String(d))) if d == "quorum" => {
            return Err(config(format!(
                "{BAD}: durability `quorum` is not supported (accepted: local)"
            )))
        }
        (true, Some(other)) => {
            return Err(config(format!(
                "{BAD}: `durability` must be local, got {}",
                kind_of(other)
            )))
        }
        (true, None) => {
            changed = true;
            "local".to_owned()
        }
        (false, Some(_)) => {
            changed = true;
            removed.push(
                "replaced settings.durability with local: 1.5.5 ignored it and used the store as \
                 durable"
                    .to_owned(),
            );
            "local".to_owned()
        }
        (false, None) => {
            changed = true;
            "local".to_owned()
        }
    };
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "url" | "durability" | "input_budget" | "connect_timeout_ms"
        ) {
            changed = true;
            removed.push(format!(
                "removed settings.{}: the valkey store never used this setting",
                key.escape_debug()
            ));
        }
    }
    let canonical = if changed {
        let mut kept = Map::new();
        kept.insert("url".to_owned(), Value::String(url));
        kept.insert("durability".to_owned(), Value::String(durability.clone()));
        kept.insert("input_budget".to_owned(), Value::from(budget));
        Some(
            serde_json::to_vec(&Value::Object(kept))
                .map_err(|_| config(format!("{BAD}: the converted bag does not encode")))?,
        )
    } else {
        None
    };
    Ok(Settled {
        target,
        budget: usize::try_from(budget).unwrap_or(usize::MAX),
        canonical,
        core_cfg: core,
        removed,
    })
}

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod tests;
