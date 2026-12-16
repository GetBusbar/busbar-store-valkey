// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PROM-b0feca837eafe4ea: the Valkey store "points Busbar's cluster-shared governance state at the Valkey you run".
//! Two nodes are two `ValkeyStore` instances (each with its own writer) built from the same server URL, over a
//! disposable `valkey-server` like every live test of this crate (they run in the `ci-valkey` job, which provides
//! `BUSBAR_VALKEY_SERVER`). The store is neutral: core names each kind of governance record by its own namespace.

use super::*;

const KEYS_NS: [u8; 16] = *b"gov.virtual.keys";
const BUDGETS_NS: [u8; 16] = *b"gov.budgets.....";
const USAGE_NS: [u8; 16] = *b"gov.usage.counts";

fn usage(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

/// `cand` committed through `node`, a store instance of its own, against the server on `port`.
fn commit_on(node: &ValkeyStore, port: u16, cand: &Cand) -> wire::Committed {
    let bytes = cand.encode();
    let fp: [u8; 32] = crate::test_sha256::digest(bytes.as_bytes());
    let mut args = node.commit_args_bytes(bytes.as_bytes(), &fp).unwrap();
    let rows = run_at(port, &EVAL_COMMIT, &mut args).unwrap();
    let rows: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
    let mut out = Reply::new();
    node.commit_answer_bytes(&rows, &mut out).unwrap();
    Records::new(out.as_bytes())
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::Committed>()
        .unwrap()
}

/// The values at `addresses` as `node`, a store instance of its own, reads them from the server on `port`.
fn read_on(node: &ValkeyStore, port: u16, addresses: &[([u8; 16], &[u8])]) -> Vec<Option<Vec<u8>>> {
    let request = read_request(addresses, NO_GUARD);
    let (mut args, count) = node.read_args_bytes(request.as_bytes()).unwrap();
    let rows = run_at(port, &EVAL_READ, &mut args).unwrap();
    let rows: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
    let mut out = Reply::new();
    node.read_answer_bytes(&rows, count, &mut out).unwrap();
    let (done, got) = values(&out);
    assert_eq!(done.code, wire::READ_VALUES);
    got
}

fn first_node_commit<'a>() -> Cand<'a> {
    Cand::new(0, 1)
        .put(KEYS_NS, b"vk-1", b"virtual key record")
        .put(BUDGETS_NS, b"vk-1", b"budget 500")
}

#[test]
fn promise_valkey_shared_governance_state_what_one_node_commits_the_other_node_reads_from_the_same_valkey(
) {
    let mut live = live();
    let port = live.server.port;
    let usage_7 = usage(7);
    let mut first = first_node_commit();
    first = first.put(USAGE_NS, b"vk-1", &usage_7);
    assert_eq!(live.commit(&first).code, wire::COMMIT_APPLIED);
    // The state is in the Valkey the node was pointed at, read independently of any store.
    assert_eq!(
        live.raw(KEYS_NS, b"vk-1").as_deref(),
        Some(&b"virtual key record"[..])
    );
    assert_eq!(
        live.raw(BUDGETS_NS, b"vk-1").as_deref(),
        Some(&b"budget 500"[..])
    );
    assert_eq!(live.raw(USAGE_NS, b"vk-1"), Some(usage(7)));
    // A second node, a store instance of its own built from the same URL, sees all of it.
    let second = store(port, 64 << 20);
    let got = read_on(
        &second,
        port,
        &[
            (KEYS_NS, b"vk-1"),
            (BUDGETS_NS, b"vk-1"),
            (USAGE_NS, b"vk-1"),
            (USAGE_NS, b"vk-9"),
        ],
    );
    assert_eq!(
        got,
        vec![
            Some(b"virtual key record".to_vec()),
            Some(b"budget 500".to_vec()),
            Some(usage(7)),
            None
        ]
    );
}

#[test]
fn promise_valkey_shared_governance_state_two_nodes_share_one_usage_counter_and_a_stale_node_cannot_overwrite_it(
) {
    let live = live();
    let port = live.server.port;
    let node_a = &live.store;
    let node_b = store(port, 64 << 20);
    let (seven, eight, nine) = (usage(7), usage(8), usage(9));
    let mut seed = Cand::new(0, 1).put(USAGE_NS, b"vk-1", &seven);
    seed.predicates.push((USAGE_NS, b"vk-1", None));
    assert_eq!(commit_on(node_a, port, &seed).code, wire::COMMIT_APPLIED);
    // Node B (its own writer) advances the counter that node A wrote.
    let mut bump_b = Cand::new(0, 1).put(USAGE_NS, b"vk-1", &eight);
    bump_b.writer = OTHER_WRITER;
    bump_b
        .predicates
        .push((USAGE_NS, b"vk-1", Some(seven.clone())));
    assert_eq!(commit_on(&node_b, port, &bump_b).code, wire::COMMIT_APPLIED);
    // Node A, still holding 7, loses its stale update: the one shared counter was moved by the other node.
    let mut stale_a = Cand::new(0, 2).put(USAGE_NS, b"vk-1", &nine);
    stale_a
        .predicates
        .push((USAGE_NS, b"vk-1", Some(seven.clone())));
    assert_eq!(
        commit_on(node_a, port, &stale_a).code,
        wire::COMMIT_CONDITION_CONFLICT
    );
    // Both nodes read the same value.
    for node in [node_a, &node_b] {
        assert_eq!(
            read_on(node, port, &[(USAGE_NS, b"vk-1")]),
            vec![Some(eight.clone())]
        );
    }
}
