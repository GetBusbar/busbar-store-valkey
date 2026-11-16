// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Valkey store over the IF §14 conformance suites (`busbar-plugin-test`): the store suite runs the generic
//! cases and the kind's contract cases (C-STORE-COMMIT, STORE-TRANSACTIONS §8 item 18; C-STORE-INFO; C-ALIAS for
//! the `valkey` and `busbar-store-valkey-plugin` words; the policy §8 valkey P arm: every fixture Need is held
//! against the ENDPOINT `check` declared; C-UNIX-DEST; C-LIMITS' valkey connect timeout) against this plugin's own
//! static (linked) and, when CI sets `BUSBAR_PLUGIN_CDYLIB` to the release cdylib it built in its own step, that
//! image through admit. `suites::migrate` holds the round-31 shape: a 1.5.5 bag converts on `open` and states its
//! canonical form back, the canonical form is a fixed point, and data newer than the plugin is refused
//! R_VERSION NEWER.
//!
//! A Valkey store NEEDs a connection, so every arm hands the suite a server to dial. At the pinned core the suites
//! are `todo!()` (W1-L2, W1-L3) and `FakeNeeds` only plays byte scripts, so each arm is ignored with the piece it
//! waits for; the store's own logic (scripts, codecs, settings, the 1.5.5 conversion) is covered in `store-valkey`'s
//! unit tests, host-free, against a scripted fake and a disposable `valkey-server`.

use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_store_valkey_plugin::PLUGIN;

/// A current bag over an ephemeral dataset (no data step, no AOF requirement).
const CURRENT: &[u8] =
    br#"{"url":"redis://127.0.0.1:6379","durability":"ephemeral","input_budget":67108864}"#;

#[test]
#[ignore = "waits for suites::store (W1-L3) and a Valkey conn the facade can dial"]
fn the_store_suite_holds_for_this_plugin() {
    suites::store(&PLUGIN, CURRENT, FakeNeeds::new());
}

#[test]
#[ignore = "waits for suites::migrate (W1-L3) and a Valkey conn the facade can dial"]
fn a_canonical_bag_is_a_fixed_point() {
    suites::migrate(
        &PLUGIN,
        CURRENT,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
#[ignore = "waits for suites::migrate (W1-L3) and a Valkey conn the facade can dial"]
fn a_1_5_5_bag_gains_durability_and_loses_the_connect_timeout_to_core() {
    suites::migrate(
        &PLUGIN,
        br#"{"url":"redis://127.0.0.1:6379","connect_timeout_ms":250,"junk":1}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"durability":"local","input_budget":67108864,"url":"redis://127.0.0.1:6379"}"#,
            ),
            core_cfg: &[(
                busbar_plugin_abi::records::core_cfg::LIMITS,
                "",
                br#"{"connect_timeout_ms":250}"#,
            )],
        },
    );
}
