// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual Valkey store:
//! Startup conformance from the pinned core, run against this store through its linked door.
//! Each case needs an empty dataset no other test or case can see, so each case starts its own
//! disposable server; a shared database index is not enough.
pub mod support;
use busbar_contract::persistence::PersistenceBackend;
use busbar_kernel::persistence::store_kit::{self, Fixture};
use busbar_plugin_loader::store_v4::LoadedPersistence;
use std::sync::{Arc, Mutex};
use support::server::Server;

/// One case's own server, stopped with the dataset.
struct Dataset {
    url: String,
    _server: Mutex<Server>,
}

/// Every case gets a new server; every handle is a new store instance with its own connection
/// host on that server.
struct Valkey;

#[async_trait::async_trait]
impl Fixture for Valkey {
    type Dataset = Dataset;
    async fn fresh(&self) -> Dataset {
        let server = tokio::task::spawn_blocking(Server::start)
            .await
            .expect("start the case's Valkey server");
        Dataset {
            url: format!("redis://127.0.0.1:{}", server.port),
            _server: Mutex::new(server),
        }
    }
    async fn open(&self, dataset: &Dataset) -> Arc<dyn PersistenceBackend> {
        let dispatcher = support::dispatcher();
        let plugin = support::plugin(false, support::bind(&dispatcher));
        Arc::new(
            LoadedPersistence::open(
                plugin,
                dispatcher,
                &support::settings(&dataset.url),
                support::limits(),
            )
            .await
            .expect("the Valkey store opens the case's server"),
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kernel_startup_kit() {
    if std::env::var_os("BUSBAR_V4_TEST_TMP").is_none() && std::env::var_os("CI").is_none() {
        eprintln!(
            "skip: set BUSBAR_V4_TEST_TMP (and BUSBAR_VALKEY_SERVER) to run the kernel store kit"
        );
        return;
    }
    store_kit::run(&Valkey).await
}
