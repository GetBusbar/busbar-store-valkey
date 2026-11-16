// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NATIVE MARKER: `busbar:v4:metadata`, 64 fixed bytes naming the dataset this keyspace holds and its
//! physical format. Present means current (the current path's one read). The marker always persists as
//! `ephemeral`: durability is the open's own claim (its `durability` setting and the server's fit), never
//! a fact of the data.
//!
//! Layout: `BSP4` 01 00 00 00, dataset (16), atomic domain (16), clock authority (16), physical version (u32
//! LE), durability byte (0 ephemeral, 1 local, 2 quorum), three zero bytes.

use busbar_plugin_abi::store::{InfoRec, DUR_EPHEMERAL, DUR_LOCAL, DUR_QUORUM};

/// STORE-TRANSACTIONS r39 §2.6: every store writes physical format 3 (the slot era with epoch rows). Formats 1
/// (receipt era) and 2 (slot era without epoch rows) are refused at open.
pub(crate) const PHYSICAL_VERSION: u32 = 3;
/// Fixed encoded size; no trailing bytes.
pub(crate) const ENCODED_SIZE: usize = 64;
const PREFIX: [u8; 8] = [b'B', b'S', b'P', b'4', 1, 0, 0, 0];

fn valid(info: &InfoRec) -> bool {
    info.dataset != [0; 16]
        && info.atomic_domain != [0; 16]
        && info.clock_authority != [0; 16]
        && info.physical_version != 0
}

/// The marker as it persists: always written `ephemeral`. `None` for an incomplete record.
pub(crate) fn persisted(info: &InfoRec) -> Option<[u8; ENCODED_SIZE]> {
    if !valid(info) {
        return None;
    }
    let mut bytes = [0; ENCODED_SIZE];
    bytes[..8].copy_from_slice(&PREFIX);
    bytes[8..24].copy_from_slice(&info.dataset);
    bytes[24..40].copy_from_slice(&info.atomic_domain);
    bytes[40..56].copy_from_slice(&info.clock_authority);
    bytes[56..60].copy_from_slice(&info.physical_version.to_le_bytes());
    bytes[60] = 0;
    Some(bytes)
}

/// Strict decode: missing, newer, partial and ambiguous formats are `None`.
pub(crate) fn decode(bytes: &[u8]) -> Option<InfoRec> {
    let bytes: &[u8; ENCODED_SIZE] = bytes.try_into().ok()?;
    if bytes[..8] != PREFIX || bytes[61..] != [0; 3] {
        return None;
    }
    let info = InfoRec {
        dataset: bytes[8..24].try_into().ok()?,
        atomic_domain: bytes[24..40].try_into().ok()?,
        clock_authority: bytes[40..56].try_into().ok()?,
        physical_version: u32::from_le_bytes(bytes[56..60].try_into().ok()?),
        durability: match bytes[60] {
            0 => DUR_EPHEMERAL,
            1 => DUR_LOCAL,
            2 => DUR_QUORUM,
            _ => return None,
        },
    };
    valid(&info).then_some(info)
}

#[cfg(test)]
#[path = "tests/meta_tests.rs"]
mod tests;
