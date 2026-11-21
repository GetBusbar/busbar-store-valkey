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

use busbar_plugin_abi::records::core_cfg;
use busbar_plugin_test::sockets::{Limits, Security, SocketTargets};
use busbar_plugin_test::store::{run_suite, StoreCase, StoreHarness};
use busbar_plugin_test::suites::harness::{Accept, InstanceLimits, OpenPurpose};
use busbar_plugin_test::suites::{self, MigrateCase, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_store_valkey_plugin::PLUGIN;
use std::net::SocketAddr;
use std::time::Duration;

// The disposable server's crash_restart() is the store's own tests'; this binary only starts servers.
#[allow(dead_code)]
#[path = "../../test-support/server.rs"]
mod server;
use server::Server;

/// The store suite's cases, each on its own empty dataset (`busbar_plugin_test::store::run_suite`).
const CASES: [&str; 10] = [
    "check", "info", "8.1", "8.2", "8.2b", "8.2c", "8.3", "8.4", "c13", "c20",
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

/// A current bag over a durable server (the AOF `durability: local` requires). `durability: ephemeral` cannot be
/// suite-tested: core refuses an instance whose `info` answers ephemeral when the static describe facts do not
/// carry FB_EPHEMERAL, which this store's do not.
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
