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
