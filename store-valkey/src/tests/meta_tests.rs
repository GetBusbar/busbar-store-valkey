// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn info() -> InfoRec {
    InfoRec {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: PHYSICAL_VERSION,
        durability: DUR_LOCAL,
    }
}

#[test]
fn the_marker_round_trips_and_always_persists_ephemeral() {
    let bytes = persisted(&info()).unwrap();
    assert_eq!(bytes.len(), ENCODED_SIZE);
    let back = decode(&bytes).unwrap();
    assert_eq!(back.dataset, [1; 16]);
    assert_eq!(back.physical_version, 3);
    assert_eq!(back.durability, DUR_EPHEMERAL);
}

#[test]
fn an_incomplete_or_foreign_marker_does_not_decode() {
    let mut zero = info();
    zero.dataset = [0; 16];
    assert!(persisted(&zero).is_none());
    let mut bytes = persisted(&info()).unwrap();
    assert!(decode(&bytes[..63]).is_none());
    bytes[63] = 1;
    assert!(decode(&bytes).is_none());
    let mut bytes = persisted(&info()).unwrap();
    bytes[0] = b'X';
    assert!(decode(&bytes).is_none());
    let mut bytes = persisted(&info()).unwrap();
    bytes[60] = 9;
    assert!(decode(&bytes).is_none());
}

/// V-RANGE: the store writes marker format 2 (indexed). Format 1, the same dataset before the namespace index,
/// still decodes so `connect.lua` can upgrade it at open, but is not the indexed format.
#[test]
fn the_marker_names_the_indexed_format_and_format_one_still_decodes() {
    let bytes = persisted(&info()).unwrap();
    assert_eq!(&bytes[..8], b"BSP4\x02\0\0\0");
    assert!(indexed(&bytes));
    let mut legacy = bytes;
    legacy[4] = 1;
    assert!(!indexed(&legacy));
    assert_eq!(decode(&legacy).unwrap().dataset, [1; 16]);
    legacy[4] = 3;
    assert!(decode(&legacy).is_none());
}

/// Every identity and the physical version must be set, whether written or read, every trailing byte must be
/// zero, and the durability byte decodes to exactly its three values.
#[test]
fn every_validity_clause_and_durability_byte_is_checked() {
    let fields: [fn(&mut InfoRec); 4] = [
        |i| i.dataset = [0; 16],
        |i| i.atomic_domain = [0; 16],
        |i| i.clock_authority = [0; 16],
        |i| i.physical_version = 0,
    ];
    let good = persisted(&info()).unwrap();
    for (n, clear) in fields.iter().enumerate() {
        let mut incomplete = info();
        clear(&mut incomplete);
        assert!(persisted(&incomplete).is_none(), "field {n} written");
    }
    for range in [8..24, 24..40, 40..56, 56..60] {
        let mut bytes = good;
        bytes[range.clone()].fill(0);
        assert!(decode(&bytes).is_none(), "{range:?} zero decoded");
    }
    for at in 61..64 {
        let mut bytes = good;
        bytes[at] = 1;
        assert!(decode(&bytes).is_none(), "trailing byte {at} decoded");
    }
    for (byte, durability) in [(0, DUR_EPHEMERAL), (1, DUR_LOCAL), (2, DUR_QUORUM)] {
        let mut bytes = good;
        bytes[60] = byte;
        assert_eq!(decode(&bytes).unwrap().durability, durability);
    }
    let mut bytes = good;
    bytes[60] = 3;
    assert!(decode(&bytes).is_none());
}
