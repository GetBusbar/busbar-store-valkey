// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE VALKEY STORE for busbar's `kind: store` plugin family: neutral
//! read, scan and commit primitives over a Valkey server the host dials. This crate is the LOGIC and its header
//! ([`PLUGIN`], from `plugin!`); the dropped-in `cdylib` is the sibling `busbar-store-valkey-plugin` crate, which
//! exports the same header as `busbar_plugin` (`export!`).
//!
//! The store holds no socket and no TLS stack: every op is one connection the host dials, secures, pools and
//! times out, and one script that is one atomic native transaction. `open` is the store's own upgrade: its
//! settings (`settings`) and a 1.5.5 keyspace (`migrate`) are converted on every load path.

#![forbid(unsafe_code)]

// Off the request path: the settings URL is parsed once, at check and open, so these modules carry no
// request-path marker.
mod settings;
mod target;
// Off the request path: the 1.5.5 conversion's rows, the marker and the server fit run once per open, before
// the first op.
mod cells;
mod fit;
mod meta;
mod migrate;
// Off the request path: owned reply trees are built only for connect-time and migration queries (every per-op
// script reply is read in place), so this module carries no request-path marker.
mod reply;
// Failure text and the byte plumbing under the request path.
mod cold;
mod wire;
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
mod resp;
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
mod store;
// Off the request path: `check`, `describe` and `open` (the store's own upgrade) run once per load path.
mod door;

pub use door::PLUGIN;
pub use store::ValkeyStore;

/// The crash cuts the native conformance subject arms, per dataset (tests only; see `store::Cut`).
#[cfg(test)]
pub(crate) mod cut {
    use std::sync::{Mutex, PoisonError};

    static ARMED: Mutex<Vec<([u8; 16], usize)>> = Mutex::new(Vec::new());

    /// Arms `dataset`'s next commit to be cut after `writes` of its native writes.
    pub(crate) fn arm(dataset: [u8; 16], writes: usize) {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        armed.retain(|(at, _)| *at != dataset);
        armed.push((dataset, writes));
    }

    pub(crate) fn take(dataset: [u8; 16]) -> Option<usize> {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        let at = armed.iter().position(|(at, _)| *at == dataset)?;
        Some(armed.swap_remove(at).1)
    }
}

/// The store's package name: the name its stamp and its signed tarball carry.
pub const NAME: &str = "busbar-store-valkey";

/// Lower-case hex of `bytes` as it displays: the collision-free spelling of a caller-supplied
/// component inside a key or field name (hex contains no separator character), written where it
/// is used through the `hex` crate, never formatted into a String first.
#[derive(Clone, Copy)]
pub(crate) struct Hex<'a>(pub(crate) &'a [u8]);

impl std::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut digits = [0_u8; 64];
        for chunk in self.0.chunks(32) {
            let out = &mut digits[..chunk.len() * 2];
            hex::encode_to_slice(chunk, out).map_err(|_| std::fmt::Error)?;
            f.write_str(std::str::from_utf8(out).map_err(|_| std::fmt::Error)?)?;
        }
        Ok(())
    }
}

/// The canary allocation watch (the SDK's, feature `test-support`) is this test binary's allocator: the wipe tests
/// (`busbar#463`) arm it around code that holds a password and read what each freed block still held.
#[cfg(test)]
#[global_allocator]
pub(crate) static WATCH: busbar_plugin_sdk::ffi::test_watch::Watch =
    busbar_plugin_sdk::ffi::test_watch::Watch::new();

/// A password-shaped canary the wipe tests plant in a wiping buffer and look for in freed blocks.
#[cfg(test)]
pub(crate) const CANARY: &[u8] = b"Zk9canaryPassword0123456789abcdef";
