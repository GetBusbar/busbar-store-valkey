// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A config naming the 1.5.5 module resolves through the loader's matcher: the linked row answers
//! to the names its door declares (its former names, then its alias), so `module:
//! busbar-store-valkey-plugin` finds this plugin.

use busbar_plugin_loader::registry::{supported_abi, LinkedPlugin, PluginRegistry};
use busbar_plugin_loader::sign::{Manifest, FIRST_PARTY_PUBLISHER};

/// The 1.5.5 module name (design MIGRATE-ON-BOOT §A5 "Former names").
const FORMER_1_5_5: &str = "busbar-store-valkey-plugin";

#[test]
fn a_config_naming_the_1_5_5_module_resolves_through_the_loader() {
    let manifest = Manifest {
        name: busbar_store_valkey::NAME.into(),
        alias: "valkey".into(),
        kind: "store".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        publisher: FIRST_PARTY_PUBLISHER.into(),
        abi_version: supported_abi("store").unwrap_or_default(),
        ..Manifest::default()
    };
    let door = busbar_store_valkey::MACRO_DOOR;
    let registry = PluginRegistry::empty()
        .link(vec![
            LinkedPlugin::of_macro(manifest, door).with_former_names(door.former_names())
        ])
        .expect("the linked store row links");
    let answered = registry
        .resolve(FORMER_1_5_5)
        .map(|plugin| plugin.manifest.name.clone());
    assert_eq!(answered.as_deref(), Some(busbar_store_valkey::NAME));
}
