// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Byte-for-byte wire regression test against `wire_golden.txt` (offline crossings only).

mod golden;

use busbar_plugin_sdk::need::{need_status, op};

const BAGS: [&[u8]; 9] = [
    b"{}",
    br#"{"url":5}"#,
    br#"{"url":"   "}"#,
    br#"{"url":"http://127.0.0.1:6379"}"#,
    br#"{"url":"redis://127.0.0.1:6379","durability":"ephemeral"}"#,
    br#"{"url":"redis://127.0.0.1:6379","input_budget":5}"#,
    br#"{"url":"redis://127.0.0.1:6379","durability":"local","input_budget":67108864}"#,
    br#"{"url":"rediss://cache.internal:6380/2","durability":"local"}"#,
    br#"{"url":"redis://127.0.0.1:6379","connect_timeout_ms":250,"junk":1}"#,
];

#[test]
fn the_wire_is_the_recorded_golden() {
    let mut wire = String::new();
    for bag in BAGS {
        let scripted = bag == BAGS[4] || bag == BAGS[8];
        wire += &golden::store(&busbar_store_valkey::PLUGIN, bag, |need| {
            answer(need, scripted)
        });
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

// Unscripted bags fail OPEN with UNAVAILABLE; scripted bags yield a synthetic connection whose reads return -ERR.
fn answer(need: &[u8], scripted: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (need_op, args) in golden::needs(need) {
        out.extend_from_slice(&match need_op {
            op::OPEN if scripted => golden::need_res_raw(op::OPEN, 0, 1, b"", &1u64.to_le_bytes()),
            op::OPEN => golden::need_res_raw(op::OPEN, need_status::UNAVAILABLE, 0, b"", &[]),
            op::WRITE => golden::need_res_raw(op::WRITE, 0, args[0].len() as u64, b"", &[]),
            op::READ => {
                let line = b"-ERR scripted\r\n";
                golden::need_res_raw(op::READ, 0, line.len() as u64, line, &[])
            }
            other => golden::need_res_raw(other, 0, 0, b"", &[]),
        });
    }
    out
}
