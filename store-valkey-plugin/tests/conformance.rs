// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Valkey store over the IF §14 conformance suites (`busbar-plugin-test`): the store suite runs the generic
//! cases and the kind's contract cases (C-STORE-COMMIT, STORE-TRANSACTIONS §8 item 18; C-STORE-INFO), and
//! `suites::migrate` holds the round-31 shape: a 1.5.5 bag converts on `open` and states its canonical form back,
//! the canonical form is a fixed point.
//!
//! A Valkey store NEEDs a connection, so every case dials a disposable `valkey-server` of its own
//! (`test-support/server.rs`: `BUSBAR_VALKEY_SERVER`, else `valkey-server` on `PATH`) through the safe test host's
//! loopback socket targets (`FakeNeeds::with_sockets`), the same real host I/O the store's own native tests use.
//! The store suite needs one empty dataset per case, so each case gets its own server.

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::records::core_cfg;
use busbar_plugin_test::sockets::{Limits, Security, SocketTargets};
use busbar_plugin_test::store::{run_suite, OpenError, StoreCase, StoreHarness};
use busbar_plugin_test::suites::harness::{Accept, InstanceLimits, OpenPurpose};
use busbar_plugin_test::suites::{self, MigrateCase, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_store_valkey_plugin::PLUGIN;
use std::net::SocketAddr;
use std::time::Duration;

#[path = "../../test-support/server.rs"]
mod server;
use server::Server;

impl Server {
    /// Conformance only needs a ready durable process; the safe host owns its connections.
    fn durable() -> Self {
        Self::configured(true).0
    }
}

/// The store suite's cases, each on its own empty dataset (`busbar_plugin_test::store::run_suite`);
/// `atomic` is M17's FB_ATOMIC_COMMIT proof.
const CASES: [&str; 11] = [
    "check", "info", "8.1", "8.2", "8.2b", "8.2c", "8.3", "8.4", "c13", "c20", "atomic",
];

fn targets() -> SocketTargets {
    SocketTargets::new(Limits {
        connect: Duration::from_secs(5),
        io: Duration::from_secs(10),
        live: 8,
        idle: 8,
        idle_lifetime: Duration::from_secs(5),
        read: 64 * 1024,
    })
    .expect("loopback socket limits")
}

fn address(server: &Server) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], server.port))
}

/// A current bag over a durable server (the AOF `durability: local` requires). The store is durable only: its
/// static describe facts never carry FB_EPHEMERAL, so an ephemeral bag is refused by the store itself
/// (`an_ephemeral_bag_is_refused_by_the_store_with_its_own_reason`).
fn current(server: &Server) -> String {
    format!(
        r#"{{"url":"redis://127.0.0.1:{}","durability":"local","input_budget":67108864}}"#,
        server.port
    )
}

#[test]
fn the_store_suite_holds_for_this_plugin() {
    let servers: Vec<Server> = CASES.iter().map(|_| Server::durable()).collect();
    let mut sockets = targets();
    for (case, server) in CASES.iter().zip(&servers) {
        // The disposable servers are explicitly plaintext; this is no TLS fallback.
        sockets
            .allow(
                &format!("native-{case}"),
                address(server),
                Security::Plaintext,
            )
            .expect("the disposable server is a loopback target");
    }
    let needs = FakeNeeds::new()
        .with_sockets(sockets)
        .expect("the sockets overlap no scripted connection");
    let host = StoreHarness::admit(&PLUGIN, needs).expect("the Store image admits");
    run_suite(&host, |case| {
        let index = CASES
            .iter()
            .position(|c| *c == case)
            .expect("the suite names only the cases it declares");
        let mut store_case = StoreCase::new(
            format!("native-{case}"),
            current(&servers[index]).into_bytes(),
        );
        // 1.6 refuses a connection without TLS, loopback included (BUSBAR-3160), unless the instance accepts the
        // risk in its block; the disposable server speaks plaintext, so each case carries that acceptance.
        store_case.limits.accept = Accept(Accept::PLAINTEXT);
        store_case
    });
}

/// `suites::migrate_case` over a disposable server (plaintext accepted, as above): the instances the suite opens are `migrate` and `migrate-again`
/// (and `migrate-newer` when the settings carry a version key).
fn migrate_on(server: &Server, bag: &[u8], expect: MigrateExpect<'_>) {
    let mut sockets = targets();
    for instance in ["migrate", "migrate-again", "migrate-newer"] {
        sockets
            .allow(instance, address(server), Security::Plaintext)
            .expect("the disposable server is a loopback target");
    }
    let needs = FakeNeeds::new()
        .with_sockets(sockets)
        .expect("the sockets overlap no scripted connection");
    let limits = InstanceLimits {
        accept: Accept(Accept::PLAINTEXT),
        ..InstanceLimits::default()
    };
    let case = MigrateCase {
        bag,
        purpose: OpenPurpose::ConvertUnstamped,
        limits,
    };
    suites::migrate_case(&PLUGIN, case, needs, expect);
}

#[test]
fn a_canonical_bag_is_a_fixed_point() {
    let server = Server::durable();
    migrate_on(
        &server,
        current(&server).as_bytes(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_1_5_5_bag_gains_durability_and_loses_the_connect_timeout_to_core() {
    // `durability: local` (what a 1.5.5 bag converts to) requires the server's AOF (DES-R-39 P1).
    let server = Server::durable();
    let bag = format!(
        r#"{{"url":"redis://127.0.0.1:{}","connect_timeout_ms":250,"junk":1}}"#,
        server.port
    );
    let settled = format!(
        r#"{{"durability":"local","input_budget":67108864,"url":"redis://127.0.0.1:{}"}}"#,
        server.port
    );
    migrate_on(
        &server,
        bag.as_bytes(),
        MigrateExpect::Settled {
            config: Some(settled.as_bytes()),
            core_cfg: &[(core_cfg::LIMITS, "", br#"{"connect_timeout_ms":250}"#)],
        },
    );
}

/// The store's own refusal of a bag (`check` or `open`): REFUSED CONFIG carrying the store's text.
fn refused_config(result: Result<(), OpenError>, step: &str) -> String {
    match result {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => text,
        Err(other) => {
            panic!("{step}: an ephemeral bag must be refused CONFIG by the store, got {other:?}")
        }
        Ok(()) => {
            panic!("{step}: an ephemeral bag was accepted by a store that is never ephemeral")
        }
    }
}

/// NO-SKIP-VALKEY-EPHEMERAL (C-STORE-INFO, round 12): the store's static describe facts never carry
/// FB_EPHEMERAL (it is a durable store, and an FB_EPHEMERAL image is core's absent-store default), so a current
/// bag asking for `durability: ephemeral` is refused by the store itself at `check` and at `open`, with its own
/// reason and the store to use instead, never opened into core's "info durability disagrees with its describe
/// facts". The server is the durable one, so no server-fit refusal can stand in for it.
#[test]
fn an_ephemeral_bag_is_refused_by_the_store_with_its_own_reason() {
    let server = Server::durable();
    let mut sockets = targets();
    sockets
        .allow("ephemeral", address(&server), Security::Plaintext)
        .expect("the disposable server is a loopback target");
    let needs = FakeNeeds::new()
        .with_sockets(sockets)
        .expect("the sockets overlap no scripted connection");
    let host = StoreHarness::admit(&PLUGIN, needs).expect("the Store image admits");
    let bag = format!(
        r#"{{"url":"redis://127.0.0.1:{}","durability":"ephemeral","input_budget":67108864}}"#,
        server.port
    );
    let mut case = StoreCase::new("ephemeral", bag.into_bytes());
    case.limits.accept = Accept(Accept::PLAINTEXT);
    for (step, result) in [
        ("check", host.check(&case)),
        ("open", host.open(&case).map(drop)),
    ] {
        let text = refused_config(result, step);
        assert!(
            text.contains("durability `ephemeral` is not supported"),
            "{step}: {text}"
        );
        assert!(text.contains("module: memory"), "{step}: {text}");
        assert!(
            !text.contains("disagrees with its describe facts"),
            "{step}: {text}"
        );
    }
}

/// B1 (STORE-ATOMIC, lane 1A): `open` refuses an instance input budget below the store's declared `max_out`
/// (16 MiB, the one commit bound core sizes a commit by), REFUSED R_CONFIG naming both numbers. The server is a
/// durable one the bag could open, so nothing but the budget refuses it.
#[test]
fn open_refuses_an_input_budget_below_max_out() {
    let server = Server::durable();
    let mut sockets = targets();
    sockets
        .allow("floor", address(&server), Security::Plaintext)
        .expect("the disposable server is a loopback target");
    let needs = FakeNeeds::new()
        .with_sockets(sockets)
        .expect("the sockets overlap no scripted connection");
    let host = StoreHarness::admit(&PLUGIN, needs).expect("the Store image admits");
    let bag = format!(
        r#"{{"url":"redis://127.0.0.1:{}","durability":"local","input_budget":16777215}}"#,
        server.port
    );
    let mut case = StoreCase::new("floor", bag.into_bytes());
    case.limits.accept = Accept(Accept::PLAINTEXT);
    let text = match host.open(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "open refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
}

/// k1 (designer 1, STORE-ATOMIC-POINTS 21:44): `check` calls the same `budget_floor` `open` does, so `--validate`
/// refuses the budget `open` refuses, REFUSED R_CONFIG naming both numbers. `check` dials nothing, so no server.
#[test]
fn check_refuses_an_input_budget_below_max_out() {
    let host = StoreHarness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let mut case = StoreCase::new(
        "floor",
        br#"{"url":"redis://127.0.0.1:6379","durability":"local","input_budget":16777215}"#
            .to_vec(),
    );
    case.limits.accept = Accept(Accept::PLAINTEXT);
    let text = match host.check(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "check refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
}
