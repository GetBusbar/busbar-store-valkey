// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked Valkey store, on a
//! private database.
//!
//! The growth case makes `EXACT_COMMITS` (10 000) slotted commits over `PEAK` slots and asserts
//! the writer holds at most `PEAK` slot rows: one row per commit would show as thousands more.
pub mod support;
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;
use busbar_plugin_loader::store_v4::LoadedPersistence;
use support::*;

/// A private database of its own: the other binaries' tests use database 14.
const DB: u32 = 13;

struct Valkey {
    store: LoadedPersistence,
    database: database::Database,
}

impl Subject for Valkey {
    fn backend(&self) -> &dyn PersistenceBackend {
        &self.store
    }
    /// The writer's slot rows, read natively: the fields of its slot hash
    /// (`busbar:v4:{<dataset hex>}:s:<writer hex>`) in the private database.
    fn slot_rows(&self, writer: [u8; 16]) -> usize {
        let mut conn = self.database.connection().unwrap();
        let mut pattern = String::from("busbar:v4:*:s:");
        for byte in writer {
            pattern.push_str(&format!("{byte:02x}"));
        }
        let keys: Vec<Vec<u8>> = redis::cmd("KEYS").arg(&pattern).query(&mut conn).unwrap();
        let mut rows = 0_usize;
        for key in keys {
            let n: usize = redis::cmd("HLEN").arg(&key).query(&mut conn).unwrap();
            rows += n;
        }
        rows
    }
    /// This store's code reads no host clock; the server's `TIME` is the store's clock and out of
    /// a test's reach.
    fn jump_clock(&self, _: u64) -> bool {
        false
    }
}

/// Opened inside the case's own runtime: the store's connections live on it.
async fn fresh(url: &str) -> Valkey {
    let database = database::Database::take(url);
    let store = open(false, url).await;
    Valkey { store, database }
}

const EXACT_COMMITS: usize = 10_000;
const PEAK: u32 = 8;

#[test]
fn valkey_store_slot_rows_do_not_grow_over_commits() {
    let Some(base) = valkey_url() else { return };
    let url = db_url(&base, DB);
    block(async {
        conformance::no_growth(&fresh(&url).await, EXACT_COMMITS, PEAK).await;
    });
}

#[test]
fn valkey_store_clean_exit_leaves_no_rows_and_a_crash_keeps_its_peak() {
    let Some(base) = valkey_url() else { return };
    let url = db_url(&base, DB);
    block(async {
        conformance::clean_exit_and_crash(&fresh(&url).await).await;
    });
}
