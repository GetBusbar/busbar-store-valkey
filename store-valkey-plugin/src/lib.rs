// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable `kind: store` plugin exporting `busbar_store_valkey::PLUGIN` via `export!`.

#![deny(unsafe_code)]

pub use busbar_store_valkey::{ValkeyStore, PLUGIN};

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_store_valkey::PLUGIN);
