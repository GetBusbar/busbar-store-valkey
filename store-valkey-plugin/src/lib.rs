// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Valkey store as a droppable `kind: store` plugin: the logic crate re-exported whole, and its header
//! (`busbar_store_valkey::PLUGIN`) exported as this image's ONE symbol, `busbar_plugin` (`export!`). The logic
//! crate forbids `unsafe` and exports nothing, so a build that links it carries no symbol.
//!
//! This crate holds no `unsafe` and no lint escape: the one reviewed `unsafe` token a plugin's cdylib cannot
//! avoid, `export!`'s `#[unsafe(no_mangle)]` (UNSAFE-MIN r3.1 §4.2), is written inside the SDK's macro.

#![deny(unsafe_code)]

pub use busbar_store_valkey::{ValkeyStore, PLUGIN};

// The exported header, behind `dropped-in` (the cdylib build only).
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_store_valkey::PLUGIN);
