// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn every_cell_is_one_eight_byte_aligned_record() {
    let value = value(&[
        Cell::Null,
        Cell::Int(-2),
        Cell::Text("abc"),
        Cell::Blob(&[1, 2, 3, 4, 5, 6, 7, 8, 9]),
    ]);
    assert_eq!(value.len() % 8, 0);
    // NULL: head 8 + CellRec 8; INT: 8 + 8 + 8; TEXT "abc": 8 + 8 + 3 padded to 8; BLOB of 9 pads to 16.
    assert_eq!(value.len(), 16 + 24 + 24 + 32);
    assert_eq!(&value[..2], &store::CELL_RECORD.to_le_bytes());
    assert_eq!(&value[4..8], &8u32.to_le_bytes());
    assert_eq!(&value[8..12], &CELL_NULL.to_le_bytes());
}

#[test]
fn a_key_is_its_table_tag_then_its_primary_cells() {
    let key = key(table::KEY, &[Cell::Text("id")]);
    assert_eq!(key[0], table::KEY);
    assert_eq!(&key[1..3], &store::CELL_RECORD.to_le_bytes());
    assert_eq!((key.len() - 1) % 8, 0);
}

#[test]
fn a_cell_never_prints_its_value() {
    let shown = format!("{:?}", [Cell::Text("sk-secret"), Cell::Blob(b"sk-secret")]);
    assert!(!shown.contains("sk-secret"), "{shown}");
}

#[test]
fn every_cell_reads_back_as_it_was_written() {
    let row = [
        Cell::Null,
        Cell::Int(i64::MIN),
        Cell::Text("abc"),
        Cell::Blob(&[1, 2, 3, 4, 5, 6, 7, 8, 9]),
    ];
    assert_eq!(decode(&value(&row)).unwrap(), row);
    assert_eq!(decode(&[1, 2, 3]), Err(Malformed));
}
