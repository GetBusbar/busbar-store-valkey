// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **Valkey store as a droppable busbar plugin** — the `cdylib` a signed tarball of the store
//! carries (`kind: store`, alias `valkey`). Drop it in the engine's plugins folder and set
//! `store: { module: valkey, settings: { url: "redis://..." } }`; the engine loads it in-process at
//! boot. One Valkey instance behind a fleet of busbar nodes means shared virtual keys, credentials,
//! usage ledgers, metering, and audit across the cluster.
//!
//! All the store lives in the `busbar-store-valkey` crate, including its door
//! (`busbar_store_valkey::door`, `store_door!`). This crate re-exports the logic crate and exports
//! that door as the image's ONE symbol, `busbar_plugin_door` (`export_door!`, unconditionally),
//! so the library carries exactly the code a busbar build that links the store runs
//! — one source, both doors (DECISIONS #2 rule (1)).
//!
//! This crate is `deny`, not `forbid`: the export macro's `#[unsafe(no_mangle)]` is the one
//! reviewed exemption (a `forbid` cannot be lifted for it). No other `unsafe` exists here.

#![deny(unsafe_code)]

pub use busbar_store_valkey::{door, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol is the one exemption.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[expect(
    unsafe_code,
    reason = "the macro's #[unsafe(no_mangle)] symbol is the one exemption"
)]
mod exported {
    busbar_contract::export_door!(busbar_store_valkey::door);
}
