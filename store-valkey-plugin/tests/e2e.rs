// SPDX-License-Identifier: Apache-2.0
//! Dropped/linked primitive persistence across reopen. The published-busbar boot proof is the QA suite's (GetBusbar/busbar #217).
pub mod support;
use busbar_contract::persistence::PersistenceBackend;
use busbar_contract::{persistence as p, Secret};
use std::sync::Arc;
use support::*;

#[test]
fn load_and_exercise_valkey_plugin_persists_to_real_valkey_across_reopen() {
    let Some(base) = valkey_url() else { return };
    let url = db_url(&base, 14);
    let _db = database::Database::take(&url);
    block(async {
        let backend = open(true, &url).await;
        bootstrap(&backend).await;
        let info = backend.info();
        let address = p::Address {
            namespace: [9; 16],
            key: b"real-cdylib".to_vec(),
        };
        let candidate = prepared(
            info,
            2,
            vec![],
            vec![p::Mutation::Put {
                address: address.clone(),
                value: Secret::new(vec![0, 255, 7]),
            }],
        );
        assert!(matches!(
            commit(&backend, candidate.clone()).await.unwrap(),
            p::Decision::Applied(_)
        ));
        drop(backend);
        let linked = open(false, &url).await;
        assert_eq!(linked.info(), info);
        assert!(
            matches!(linked.read(Arc::new(p::Read{dataset:info.dataset,addresses:vec![address.clone()],time:None})).await.unwrap(),p::ReadResult::Values{values,..} if values==vec![Some(Secret::new(vec![0,255,7]))])
        );
        assert!(matches!(
            commit(&linked, candidate).await.unwrap(),
            p::Decision::Applied(_)
        ));
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let physical = format!(
            "busbar:v4:{{{}}}:r:{}:{}",
            hex(&info.dataset.0),
            hex(&address.namespace),
            hex(&address.key)
        );
        let bytes: Vec<u8> = redis::cmd("GET")
            .arg(physical)
            .query(&mut _db.connection().unwrap())
            .unwrap();
        assert_eq!(bytes, vec![1, 0, 255, 7]);
    });
}
