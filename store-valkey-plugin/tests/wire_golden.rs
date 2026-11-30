// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image with no server behind it (describe, check and open of every refused bag, and of good bags, whose open asks
//! the host for its connection and is answered nothing) was recorded from the image before its port to the typed
//! interface, and the image must answer exactly it. The ops need a live server; the conformance store suite runs them.

mod golden;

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
        wire += &golden::store(&busbar_store_valkey::PLUGIN, bag, &[], |_| Vec::new());
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
