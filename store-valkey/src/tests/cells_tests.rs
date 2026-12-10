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

#[test]
fn decode_rejects_every_malformed_cell_encoding() {
    let mut wrong_tag = value(&[Cell::Null]);
    wrong_tag[0] ^= 1;
    assert_eq!(decode(&wrong_tag), Err(Malformed));

    let mut bad_reserved = value(&[Cell::Null]);
    bad_reserved[2] = 1;
    assert_eq!(decode(&bad_reserved), Err(Malformed));

    let mut short_len = value(&[Cell::Null]);
    short_len[4..8].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(decode(&short_len), Err(Malformed));

    let full = value(&[Cell::Text("abcd")]);
    assert_eq!(decode(&full[..full.len() - 1]), Err(Malformed));

    let mut non_zero_pad = value(&[Cell::Text("a")]);
    let last = non_zero_pad.len() - 1;
    non_zero_pad[last] = 1;
    assert_eq!(decode(&non_zero_pad), Err(Malformed));

    let mut bad_cell_reserved = value(&[Cell::Null]);
    bad_cell_reserved[12] = 1;
    assert_eq!(decode(&bad_cell_reserved), Err(Malformed));

    let mut bad_kind = value(&[Cell::Null]);
    bad_kind[8..12].copy_from_slice(&999u32.to_le_bytes());
    assert_eq!(decode(&bad_kind), Err(Malformed));

    let mut null_with_tail = Vec::new();
    null_with_tail.extend_from_slice(&store::CELL_RECORD.to_le_bytes());
    null_with_tail.extend_from_slice(&0u16.to_le_bytes());
    null_with_tail.extend_from_slice(&9u32.to_le_bytes());
    null_with_tail.extend_from_slice(&CELL_NULL.to_le_bytes());
    null_with_tail.extend_from_slice(&0u32.to_le_bytes());
    null_with_tail.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(decode(&null_with_tail), Err(Malformed));

    let mut bad_int_len = Vec::new();
    bad_int_len.extend_from_slice(&store::CELL_RECORD.to_le_bytes());
    bad_int_len.extend_from_slice(&0u16.to_le_bytes());
    bad_int_len.extend_from_slice(&12u32.to_le_bytes());
    bad_int_len.extend_from_slice(&CELL_INT.to_le_bytes());
    bad_int_len.extend_from_slice(&0u32.to_le_bytes());
    bad_int_len.extend_from_slice(&[1, 2, 3, 4, 0, 0, 0, 0]);
    assert_eq!(decode(&bad_int_len), Err(Malformed));

    let mut bad_utf8 = value(&[Cell::Blob(b"\xff\xfe")]);
    bad_utf8[8..12].copy_from_slice(&CELL_TEXT.to_le_bytes());
    assert_eq!(decode(&bad_utf8), Err(Malformed));
}
