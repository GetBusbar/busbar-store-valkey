// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image with no server behind it (describe, check and open of every refused bag, and of good bags, whose open asks
//! the host for its connection and is answered nothing) was recorded from baseline pipeline 67362, job 282516,
//! against engine-green 64b59aaf after the typed port. Job 562400 updated only the describe schema for local
//! durability. The transcript is a regression record, not a byte match to 1.5.5.
//! The ops need a live server; the conformance store suite runs them.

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

/// The host's answer to one step's NEED records, in order, every one a well-formed NEED_RES. `scripted` false: the
/// dial is refused (UNAVAILABLE), the store's own "destination unavailable" refusal. True: the dial succeeds (pooled
/// connection id 1), every write is taken whole, every read answers one fixed RESP error line, every close is OK;
/// the store's next steps (its upgrade and bind over that connection) then run against a server that only errors.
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
