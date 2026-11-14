// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SETUP SIBLING of the request-path modules: ordering that runs once, while a migration
//! prepares or finishes its source, outside the request-path marker where a plain sort is legal.

use std::cmp::Ordering;

/// Stable sort of rows a migration gathered, by a derived key, once.
pub(crate) fn sort_by_key<T, K: Ord>(items: &mut [T], key: impl FnMut(&T) -> K) {
    items.sort_by_key(key);
}

/// Stable sort of rows a migration gathered, by a comparison, once.
pub(crate) fn sort_by<T>(items: &mut [T], compare: impl FnMut(&T, &T) -> Ordering) {
    items.sort_by(compare);
}
