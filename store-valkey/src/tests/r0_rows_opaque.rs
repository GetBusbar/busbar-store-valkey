// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OP-S1..S3 (ARCH X08) for valkey: the 1.5.5 keys, usage and metering records are copied as opaque legacy rows
//! (`R0_ROW`) under one `R0_HEAD` per legacy table (DESIGN-REFINE R2), named by the 1.5.5 reference names (the
//! sqlite `keys`, `usage_windows` and `usage_metering` columns; valkey keeps no `updated_at`, so its keys head
//! has none). The store gives no count a meaning: nothing is clamped, folded or dropped, so every count arrives
//! exactly as the 1.5.5 keyspace holds it, and core's migrate (with the plane's legacy map) is the one reader of
//! what a column means. The rows run through the scripted server of `migrate_tests`.

use super::*;
use busbar_plugin_abi::store::{R0_HEAD, R0_KEY, R0_METERING, R0_ROW, R0_USAGE};

/// The 1.5.5 reference names of the keys table, in row order (sqlite v1.0.6 `keys` without `updated_at`).
const KEY_NAMES: [&str; 11] = [
    "id",
    "name",
    "key_group",
    "allowed_pools",
    "labels",
    "enabled",
    "generation_hash",
    "created_at",
    "expires_at",
    "deleted_at",
    "revision",
];
/// The 1.5.5 reference names of the usage table, in row order (sqlite v1.0.6 `usage_windows`).
const USAGE_NAMES: [&str; 9] = [
    "window_start",
    "bucket_id",
    "model",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];
/// The 1.5.5 reference names of the metering table, in row order (sqlite v1.0.6 `usage_metering`).
const METERING_NAMES: [&str; 12] = [
    "bucket",
    "key_id",
    "provider",
    "model",
    "key_group_at_use",
    "pricing_version",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];

/// Every IMPORT row the fake holds: its R0 key and its value.
fn import_rows(fake: &Fake) -> Vec<(Vec<u8>, Vec<u8>)> {
    let prefix = plan(true).import.into_bytes();
    let mut out = Vec::new();
    for physical in fake.import() {
        let key = hex::decode(&physical[prefix.len()..]).expect("an IMPORT key is hex");
        let Some(Item::Str(v)) = fake.keys.get(physical) else {
            panic!("an IMPORT row is a string");
        };
        assert_eq!(v[0], 1, "a live record");
        out.push((key, v[1..].to_vec()));
    }
    out
}

/// One legacy table as IMPORT holds it: its heads (role, key-cell count, names) and its rows, each as the key
/// cells after the table id and the value cells after the table id.
#[derive(Default)]
struct Copied<'a> {
    heads: Vec<(i64, i64, Vec<&'a str>)>,
    rows: Vec<(Vec<Cell<'a>>, Vec<Cell<'a>>)>,
}

/// The legacy rows and heads in IMPORT, by table id.
fn legacy_tables(rows: &[(Vec<u8>, Vec<u8>)]) -> BTreeMap<&str, Copied<'_>> {
    let mut out: BTreeMap<&str, Copied<'_>> = BTreeMap::new();
    for (key, value) in rows {
        let tag = key[0];
        if tag != R0_ROW && tag != R0_HEAD {
            continue;
        }
        let key_cells = cells::decode(&key[1..]).expect("a legacy key decodes");
        let value_cells = cells::decode(value).expect("a legacy value decodes");
        let Some(Cell::Text(name)) = value_cells.first().copied() else {
            panic!("a legacy row or head starts with its TEXT table id");
        };
        assert!(
            key_cells.first() == Some(&Cell::Text(name)),
            "the key leads with the table id"
        );
        let table = out.entry(name).or_default();
        if tag == R0_HEAD {
            assert_eq!(
                key_cells.len(),
                1,
                "a head's key is the tag and the table id"
            );
            let (Some(Cell::Int(role)), Some(Cell::Int(pk))) =
                (value_cells.get(1).copied(), value_cells.get(2).copied())
            else {
                panic!("a head is TEXT table id, INT role, INT pk_cells");
            };
            let names = value_cells[3..]
                .iter()
                .map(|c| match c {
                    Cell::Text(t) => *t,
                    other => panic!("a column name is TEXT: {other:?}"),
                })
                .collect();
            table.heads.push((role, pk, names));
        } else {
            table
                .rows
                .push((key_cells[1..].to_vec(), value_cells[1..].to_vec()));
        }
    }
    out
}

/// A row's cells as comparable text, values included (the cell's own Debug never shows a value).
fn shown(cells: &[Cell<'_>]) -> Vec<String> {
    cells
        .iter()
        .map(|c| match c {
            Cell::Null => "N".to_owned(),
            Cell::Int(v) => format!("I{v}"),
            Cell::Text(t) => format!("T{t}"),
            Cell::Blob(b) => format!("B{}", hex::encode(b)),
        })
        .collect()
}

/// A table's rows (value cells after the table id), sorted.
fn values(table: &Copied<'_>) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = table.rows.iter().map(|(_, v)| shown(v)).collect();
    rows.sort();
    rows
}

fn want(rows: &[&[&str]]) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| (*c).to_owned()).collect())
        .collect();
    rows.sort();
    rows
}

/// Every legacy record arrives as one legacy row, cell for cell as the 1.5.5 keyspace holds it: no row is written
/// under the retired tags whose fixed layout carried plane meaning, a negative counter stays negative, and a usage
/// bucket with no request fields has no head row (finding it headless is core's).
#[test]
fn r0_rows_copy_every_legacy_record_cell_for_cell() {
    let mut fake = Fake::fixture();
    let (arm, _) = block(run(&mut fake, &plan(true), &mut admits)).expect("migrated");
    assert_eq!(arm, Arm::Migrate);
    let rows = import_rows(&fake);
    for retired in [R0_KEY, R0_USAGE, R0_METERING] {
        assert!(
            rows.iter().all(|(key, _)| key[0] != retired),
            "no IMPORT row under the retired R0 tag {retired}"
        );
    }
    let copied = legacy_tables(&rows);
    assert_eq!(
        copied.keys().copied().collect::<Vec<_>>(),
        ["keys", "usage_metering", "usage_windows"],
        "only the legacy records are legacy rows"
    );
    assert_eq!(
        values(&copied["keys"]),
        want(&[
            &[
                "Tvk_a",
                "Tkey vk_a",
                "Tteam",
                "T[\"default\"]",
                "T{\"team\":\"growth\"}",
                "I1",
                "Tbinding:vk_a:1",
                "I1700000000",
                "N",
                "N",
                "I3",
            ],
            &[
                "Tvk_b",
                "Tkey vk_b",
                "Tteam",
                "T[\"default\"]",
                "T{\"team\":\"growth\"}",
                "I1",
                "Tbinding:vk_b:1",
                "I1700000000",
                "N",
                "I1700000500",
                "I3",
            ],
        ]),
        "`keys` copied cell for cell"
    );
    assert_eq!(
        values(&copied["usage_windows"]),
        want(&[
            &["I1700000000", "Tvk_a", "T", "I5", "I4", "I0", "I0", "I0", "I0"],
            &["I1700000000", "Tvk_a", "Tclaude", "I0", "I0", "I0", "I0", "I-3", "I0"],
            &["I1700000000", "Tvk_a", "Tgpt-4o", "I0", "I0", "I100", "I20", "I0", "I0"],
            &["I1700000060", "Tgrp:team", "Tgpt-4o", "I0", "I0", "I7", "I0", "I0", "I0"],
        ]),
        "`usage_windows`: the head row, one row per model, the negative counter as stored, no head for grp:team"
    );
    assert_eq!(
        values(&copied["usage_metering"]),
        want(&[&[
            "T1700000000",
            "Tvk_a",
            "Topenai",
            "Tgpt-4o",
            "Tteam",
            "Tv1",
            "I5",
            "I4",
            "I100",
            "I20",
            "I0",
            "I0",
        ]]),
        "`usage_metering`: the one metering row in a set, cell for cell"
    );
}

/// The counter columns of the usage and metering tables.
const COUNTERS: [&str; 6] = [
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];

/// Per counter column, the total over a table's legacy rows (read by the head's names), exactly.
fn copied_totals(table: &Copied<'_>) -> BTreeMap<&'static str, i128> {
    let (_, _, names) = &table.heads[0];
    let mut out: BTreeMap<&'static str, i128> = COUNTERS.iter().map(|c| (*c, 0)).collect();
    for (_, row) in &table.rows {
        for (name, cell) in names.iter().zip(row) {
            if let Some(total) = out.get_mut(*name) {
                let Cell::Int(v) = cell else {
                    panic!("counter `{name}` is an INT cell");
                };
                *total += i128::from(*v);
            }
        }
    }
    out
}

/// Money: every count arrives exactly as stored, with no clamp and no grouping. Per table, the legacy rows are
/// exactly as many as the 1.5.5 records (keys, a usage hash's head plus its models, metering rows in a set), every
/// counter column's total over the legacy rows equals the total over the 1.5.5 fields it holds (counted from the
/// source keyspace, not by the converter), the largest counter stays whole and a negative one stays negative; and
/// SUMMARY counts the legacy rows under `R0_ROW`, none under the retired tags, no headless cell.
#[test]
fn r0_rows_round_trip_totals_exact() {
    let mut fake = Fake::fixture();
    fake.put(
        "busbar:usage:vk_x08:1700000180",
        hash(&[
            ("requests", "-5"),
            ("billable_requests", "3"),
            ("m:m-x08:input", "9223372036854775807"),
            ("m:m-x08:output", "7"),
            ("m:m-x08:cache_write", "-1"),
        ]),
    );
    fake.put(
        "busbar:metering:1700000180",
        Item::Set(
            [s("busbar:metering:1700000180:k-x08|m-x08|p-x08")]
                .into_iter()
                .collect(),
        ),
    );
    fake.put(
        "busbar:metering:1700000180:k-x08|m-x08|p-x08",
        hash(&[
            ("key_id", "k-x08"),
            ("model", "m-x08"),
            ("provider", "p-x08"),
            ("requests", "-2"),
            ("billable_requests", "1"),
            ("tokens_input", "9223372036854775807"),
            ("tokens_output", "11"),
            ("tokens_cache_read", "13"),
            ("tokens_cache_write", "-17"),
        ]),
    );
    let source = fake.keys.clone();
    block(run(&mut fake, &plan(true), &mut admits)).expect("migrated");
    let rows = import_rows(&fake);
    let copied = legacy_tables(&rows);

    // The source, read field by field from the 1.5.5 keyspace.
    fn text(b: &[u8]) -> String {
        std::str::from_utf8(b).expect("text").to_owned()
    }
    let mut usage: BTreeMap<&'static str, i128> = COUNTERS.iter().map(|c| (*c, 0)).collect();
    let mut usage_rows = 0;
    let mut metering: BTreeMap<&'static str, i128> = COUNTERS.iter().map(|c| (*c, 0)).collect();
    let mut metering_rows = 0;
    let mut key_rows = 0;
    for (key, item) in &source {
        let name = text(key);
        if name.starts_with("busbar:usage:") {
            let Item::Hash(fields) = item else {
                panic!("a usage cell is a hash")
            };
            let (mut head, mut models) = (false, BTreeSet::new());
            for (field, value) in fields {
                let (field, v) = (
                    text(field),
                    text(value).parse::<i128>().expect("an integer"),
                );
                let column = if field == "requests" || field == "billable_requests" {
                    head = true;
                    field
                } else {
                    let (model, tier) = field
                        .strip_prefix("m:")
                        .and_then(|r| r.rsplit_once(':'))
                        .expect("a model field");
                    models.insert(model.to_owned());
                    format!("tokens_{tier}")
                };
                *usage.get_mut(column.as_str()).expect("a counter column") += v;
            }
            usage_rows += usize::from(head) + models.len();
        } else if let Some(bucket) = name.strip_prefix("busbar:metering:") {
            if bucket.contains(':') {
                continue;
            }
            let Item::Set(members) = item else {
                panic!("a metering bucket is a set")
            };
            for member in members {
                let Some(Item::Hash(fields)) = source.get(member) else {
                    continue;
                };
                metering_rows += 1;
                for (field, value) in fields {
                    if let Some(total) = metering.get_mut(text(field).as_str()) {
                        *total += text(value).parse::<i128>().expect("an integer");
                    }
                }
            }
        } else if name == "busbar:keys:byrev" {
            let Item::Zset(members) = item else {
                panic!("the key index is a sorted set")
            };
            key_rows = members
                .iter()
                .filter(|m| {
                    source.contains_key(&[b"busbar:key:".as_slice(), m.as_slice()].concat())
                })
                .count();
        }
    }

    assert_eq!(
        copied["keys"].rows.len(),
        key_rows,
        "`keys`: one row per key"
    );
    assert_eq!(
        copied["usage_windows"].rows.len(),
        usage_rows,
        "`usage_windows`: a head row per hash with request fields, one row per model"
    );
    assert_eq!(
        copied["usage_metering"].rows.len(),
        metering_rows,
        "`usage_metering`: one row per metering row in a set"
    );
    assert_eq!(
        copied_totals(&copied["usage_windows"]),
        usage,
        "usage totals, exactly"
    );
    assert_eq!(
        copied_totals(&copied["usage_metering"]),
        metering,
        "metering totals, exactly"
    );
    let planted = |table: &str, marker: &str| -> Vec<String> {
        let rows: Vec<Vec<String>> = copied[table]
            .rows
            .iter()
            .map(|(_, v)| shown(v))
            .filter(|v| v.iter().any(|c| c == marker))
            .collect();
        assert_eq!(
            rows.len(),
            1,
            "`{table}`: the planted row is one legacy row"
        );
        rows.into_iter().next().unwrap_or_default()
    };
    assert_eq!(
        planted("usage_windows", "Tm-x08"),
        [
            "I1700000180",
            "Tvk_x08",
            "Tm-x08",
            "I0",
            "I0",
            "I9223372036854775807",
            "I7",
            "I0",
            "I-1"
        ],
        "the largest counter stays whole, a negative one is not clamped"
    );
    let head = copied["usage_windows"]
        .rows
        .iter()
        .map(|(_, v)| shown(v))
        .find(|v| v[1] == "Tvk_x08" && v[2] == "T")
        .expect("the planted head row");
    assert_eq!(
        head[3..5],
        ["I-5", "I3"],
        "a negative request count stays negative"
    );
    assert_eq!(
        planted("usage_metering", "Tk-x08")[6..],
        ["I-2", "I1", "I9223372036854775807", "I11", "I13", "I-17"]
    );

    let summary = rows
        .iter()
        .find(|(key, _)| key[..] == cells::key(table::SUMMARY, &[])[..])
        .map(|(_, v)| v)
        .expect("SUMMARY");
    let summary = cells::decode(summary).expect("SUMMARY decodes");
    assert_eq!(summary.len(), 2 + 3 * 8 + 3, "SUMMARY counts tags 1..=8");
    let legacy_rows = i64::try_from(key_rows + usage_rows + metering_rows).expect("fits");
    let at = |tag: usize| summary[2 + 3 * (tag - 1)..2 + 3 * tag].to_vec();
    for tag in [R0_KEY, R0_USAGE, R0_METERING] {
        assert!(
            at(usize::from(tag)) == [Cell::Int(0), Cell::Int(0), Cell::Int(0)],
            "SUMMARY tag {tag}: no rows"
        );
    }
    assert!(
        at(usize::from(R0_ROW)) == [Cell::Int(legacy_rows), Cell::Int(legacy_rows), Cell::Int(0)],
        "SUMMARY R0_ROW: {legacy_rows} source rows, {legacy_rows} written, 0 consumed"
    );
    assert!(
        summary[2 + 3 * 8] == Cell::Int(0),
        "no headless cell: the store groups nothing"
    );
}

/// DESIGN-REFINE R2: one `R0_HEAD` per legacy table: key = the tag and the TEXT table id; value = the TEXT table id,
/// INT role (the retired tag its records held in 1.5.5), INT `pk_cells`, then the 1.5.5 reference name of every cell
/// that follows the table id in its rows. Every row has exactly as many cells after its table id as its head
/// names, and exactly `pk_cells` key cells after its table id: the row's leading cells.
#[test]
fn r0_rows_head_names_every_cell() {
    let mut fake = Fake::fixture();
    block(run(&mut fake, &plan(true), &mut admits)).expect("migrated");
    let rows = import_rows(&fake);
    let copied = legacy_tables(&rows);
    let tables: [(&str, u8, i64, &[&str]); 3] = [
        ("keys", R0_KEY, 1, &KEY_NAMES),
        ("usage_windows", R0_USAGE, 3, &USAGE_NAMES),
        ("usage_metering", R0_METERING, 4, &METERING_NAMES),
    ];
    for (name, role, pk, names) in tables {
        let table = copied
            .get(name)
            .unwrap_or_else(|| panic!("`{name}` is copied"));
        assert_eq!(
            table.heads,
            [(i64::from(role), pk, names.to_vec())],
            "`{name}`: one head, its role, its key-cell count and the 1.5.5 reference names"
        );
        assert!(!table.rows.is_empty(), "`{name}` has rows");
        for (key, value) in &table.rows {
            assert_eq!(
                value.len(),
                names.len(),
                "`{name}`: the head names every cell"
            );
            assert_eq!(
                key.len(),
                usize::try_from(pk).expect("a count"),
                "`{name}` key cells"
            );
            assert!(
                key[..] == value[..key.len()],
                "`{name}`: the key cells are the row's leading cells"
            );
        }
    }
}
