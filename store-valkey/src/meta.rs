// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 64-byte `busbar:v4:metadata` marker: `BSP4`, format (u32 LE: 1 unindexed, 2 indexed),
//! dataset/atomic_domain/clock_authority (16B each), physical_version (u32 LE), durability (1B, stored 0), 3 zero bytes.
//! Formats 1 and 2 both decode so `connect.lua` can upgrade 1 -> 2 at open; only format 2 is served.

use busbar_plugin_sdk::store::{InfoRec, DUR_EPHEMERAL, DUR_LOCAL, DUR_QUORUM};

// Physical format 3 (slot era with epoch rows); formats 1 and 2 are refused at open.
pub(crate) const PHYSICAL_VERSION: u32 = 3;
pub(crate) const ENCODED_SIZE: usize = 64;
const PREFIX: [u8; 8] = [b'B', b'S', b'P', b'4', 2, 0, 0, 0];
const UNINDEXED: [u8; 8] = [b'B', b'S', b'P', b'4', 1, 0, 0, 0];

fn valid(info: &InfoRec) -> bool {
    info.dataset != [0; 16]
        && info.atomic_domain != [0; 16]
        && info.clock_authority != [0; 16]
        && info.physical_version != 0
}

// Persisted with durability=0 (ephemeral); actual durability is claimed at open.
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

pub(crate) fn indexed(bytes: &[u8]) -> bool {
    bytes.get(..8) == Some(&PREFIX[..])
}

pub(crate) fn decode(bytes: &[u8]) -> Option<InfoRec> {
    let bytes: &[u8; ENCODED_SIZE] = bytes.try_into().ok()?;
    if (bytes[..8] != PREFIX && bytes[..8] != UNINDEXED) || bytes[61..] != [0; 3] {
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
