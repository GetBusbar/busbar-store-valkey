// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked Valkey store, on a
//! private database. Red until STORE-TRANSACTIONS N8 deletes the 24 h receipts.
//!
//! The count is exact (every entry of every key, noise 0), so the growth case makes
//! `EXACT_COMMITS` (10 000) commits and asserts zero growth: one entry per commit would show as
//! exactly 9 000 more, so this is as strict as 1M commits.
mod support;
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;
use std::sync::Arc;
use support::*;

/// A private database of its own: the other binaries' tests use database 14.
const DB: u32 = 13;

struct Valkey {
    store: Arc<dyn PersistenceBackend>,
    database: database::Database,
}

impl Subject for Valkey {
    fn store(&self) -> Arc<dyn PersistenceBackend> {
        self.store.clone()
    }
    /// Every entry of every key in the private database (a hash's fields, a set's members, a
    /// list's or a stream's items; one for a string), so state held inside one key still counts.
    fn retained(&self) -> u64 {
        let mut conn = self.database.connection().unwrap();
        let keys: Vec<Vec<u8>> = redis::cmd("KEYS").arg("*").query(&mut conn).unwrap();
        let mut entries = 0_u64;
        for key in keys {
            let kind: String = redis::cmd("TYPE").arg(&key).query(&mut conn).unwrap();
            let size = match kind.as_str() {
                "hash" => "HLEN",
                "set" => "SCARD",
                "zset" => "ZCARD",
                "list" => "LLEN",
                "stream" => "XLEN",
                _ => {
                    entries += 1;
                    continue;
                }
            };
            let n: u64 = redis::cmd(size).arg(&key).query(&mut conn).unwrap();
            entries += n;
        }
        entries
    }
    /// After STORE-TRANSACTIONS N8 this store's code reads no host clock; the server's `TIME` and
    /// key expiry are out of reach.
    fn jump(&self, _: std::time::Duration) {}
}

/// Opened inside the case's own runtime: the store's connections live on it.
async fn fresh(url: &str) -> Valkey {
    let database = database::Database::take(url);
    let store = open(false, url).await;
    Valkey {
        store: Arc::new(store),
        database,
    }
}

#[test]
fn valkey_store_state_does_not_grow_over_commits() {
    let Some(base) = valkey_url() else { return };
    let url = db_url(&base, DB);
    block(async {
        conformance::state_does_not_grow_over_commits(&fresh(&url).await).await;
    });
}

#[test]
fn valkey_store_nothing_changes_after_clock_jump() {
    let Some(base) = valkey_url() else { return };
    let url = db_url(&base, DB);
    block(async {
        conformance::nothing_changes_after_clock_jump(&fresh(&url).await).await;
    });
}
