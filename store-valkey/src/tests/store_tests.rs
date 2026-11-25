// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's scripts and its request and answer codecs against a disposable `valkey-server`
//! (`BUSBAR_VALKEY_SERVER`, else `valkey-server` on `PATH`): STORE-TRANSACTIONS §2.5 M1 end to end on the real
//! engine. The scripts run through the store's own argument builders and answer decoders over a socket (the
//! shared `SocketSession` test wire); what landed in the server is read back independently with the upstream client.
//! The host's connection steps (`need::open`, pooling) are the SDK suites' (`busbar-plugin-test`).

use super::*;
use crate::meta::PHYSICAL_VERSION;
use busbar_plugin_abi::fail::refused as codes;
use busbar_plugin_test::sockets::{
    InstanceLimits, KindCode, Limits, OpenNeed, Security, SocketCaller, SocketSession,
    SocketTargets, TlsMode,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[path = "../../../test-support/native_server.rs"]
mod server;
use server::Server;

/// Populated migrate and redo paths execute MOVE155 on Valkey, then serve the converted row by scan.
#[test]
fn legacy_revision_migrates_and_redoes_through_the_real_lua() {
    use crate::cells::{self, table, Cell};
    use crate::migrate::{self, Arm, Plan};

    for poison_first in [false, true] {
        let mut server = Server::durable();
        redis::pipe()
            .cmd("CLIENT")
            .arg("SETNAME")
            .arg("busbar-1.6")
            .ignore()
            .cmd("SET")
            .arg("busbar:schema")
            .arg("6")
            .ignore()
            .cmd("SET")
            .arg("busbar:revision")
            .arg("7")
            .ignore()
            .query::<()>(&mut server.conn)
            .unwrap();
        let store = store(server.port, 64 << 20);
        let plan = Plan {
            local: true,
            db: 0,
            meta: store.marker.to_vec(),
            import: format!("{}r:{}:", Prefix(DATASET), Hex(&wire::IMPORT_NS)),
            token: [71; 16],
        };
        if poison_first {
            // Simulate death after the real poison instruction and expiration of that process's lease.
            redis::cmd("SET")
                .arg(migrate::LOCK)
                .arg("old-lease")
                .query::<()>(&mut server.conn)
                .unwrap();
            assert_eq!(
                redis::cmd("EVAL")
                    .arg(migrate::MOVE155)
                    .arg(1)
                    .arg(migrate::LOCK)
                    .arg("old-lease")
                    .arg("P")
                    .query::<String>(&mut server.conn)
                    .unwrap(),
                "OK"
            );
            redis::cmd("DEL")
                .arg(migrate::LOCK)
                .query::<()>(&mut server.conn)
                .unwrap();
        }
        on_native(server.port, async |conn| {
            let (arm, _) = migrate::run(conn, &plan, &mut |_| panic!("no recoverable credentials"))
                .await
                .expect("real legacy migration completes");
            assert_eq!(
                arm,
                if poison_first {
                    Arm::Redo
                } else {
                    Arm::Migrate
                }
            );
        });
        let saved: String = redis::cmd("GET")
            .arg("busbar155:revision")
            .query(&mut server.conn)
            .unwrap();
        assert_eq!(saved, "7");
        let live = Live { server, store };
        let (done, rows, _) =
            page(&live.scan(&scan_request(wire::IMPORT_NS, b"", None, 100, None, false)));
        assert_eq!(done.code, wire::SCAN_PAGE);
        let revision = cells::key(table::REVISION, &[]);
        let value = rows
            .iter()
            .find(|(key, _)| *key == revision)
            .map(|(_, value)| value)
            .expect("the converted revision is scan-visible");
        assert_eq!(cells::decode(value).unwrap(), [Cell::Int(7)]);
        assert!(rows
            .iter()
            .any(|(key, _)| *key == cells::key(table::SUMMARY, &[])));
    }
}

const DATASET: [u8; 16] = [1; 16];
const WRITER: [u8; 16] = [7; 16];
const OTHER_WRITER: [u8; 16] = [8; 16];
const NS: [u8; 16] = *b"test.records.one";
const NS2: [u8; 16] = *b"test.records.two";
const NO_GUARD: wire::TimeGuard = wire::TimeGuard {
    flags: 0,
    _r: 0,
    not_before: 0,
    before: 0,
};

fn store(port: u16, budget: usize) -> ValkeyStore {
    let info = wire::InfoRec {
        dataset: DATASET,
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version: PHYSICAL_VERSION,
        durability: wire::DUR_LOCAL,
    };
    ValkeyStore {
        target: crate::target::parse_target(&format!("redis://127.0.0.1:{port}")).unwrap(),
        budget,
        info,
        marker: meta::persisted(&info).unwrap(),
        canonical: None,
        core_cfg: Vec::new(),
        ready: Mutex::new(BTreeSet::new()),
    }
}

struct Live {
    server: Server,
    store: ValkeyStore,
}

/// A disposable server with the store's marker initialized (`connect.lua` on a fresh keyspace).
fn live() -> Live {
    initialized(Server::start())
}

fn initialized(server: Server) -> Live {
    let store = store(server.port, 64 << 20);
    let live = Live { server, store };
    let mut args = Args::new();
    args.bulk(&live.store.marker);
    let answer = live.run(&EVAL_CONNECT, &mut args);
    assert_eq!(answer[0], b"metadata");
    live
}

impl Live {
    fn run(&self, script: &Script, args: &mut Args) -> Vec<Vec<u8>> {
        self.try_run(script, args).unwrap()
    }

    fn try_run(&self, script: &Script, args: &mut Args) -> Result<Vec<Vec<u8>>, RedisError> {
        run_at(self.server.port, script, args)
    }
}

fn run_at(port: u16, script: &Script, args: &mut Args) -> Result<Vec<Vec<u8>>, RedisError> {
    on_native(port, async |c| {
        run_script(c, script, args, |rows| {
            rows.iter().map(|r| r.to_vec()).collect::<Vec<_>>()
        })
        .await
    })
}

/// `f` on one store connection over the shared socket test wire to the plaintext server on `port`; the
/// session must close without leaks.
fn on_native<R>(port: u16, f: impl AsyncFnOnce(&mut Conn) -> R) -> R {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut targets = SocketTargets::new(Limits {
            connect: Duration::from_secs(5),
            io: Duration::from_secs(10),
            live: 1,
            idle: 1,
            idle_lifetime: Duration::from_secs(1),
            read: 64 * 1024,
        })
        .unwrap();
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        // The disposable server is explicitly plaintext; this is no TLS fallback.
        targets
            .allow("native", address, Security::Plaintext)
            .unwrap();
        let session = SocketSession::open(
            targets,
            SocketCaller {
                plugin: crate::NAME.into(),
                kind: KindCode::Store,
                name: "native".into(),
                limits: InstanceLimits::default(),
            },
            Instant::now() + Duration::from_secs(30),
            OpenNeed {
                dest: &address.to_string(),
                tls: TlsMode::None,
                egress: 2,
            },
        )
        .await
        .unwrap();
        let report = session.report();
        let mut c = Conn::new(Wire::socket(session));
        let answer = f(&mut c).await;
        drop(c);
        report
            .finish()
            .expect("the native session closes without leaks");
        answer
    })
}

impl Live {
    fn read(&self, request: &Reply) -> Reply {
        let (mut args, count) = self.store.read_args(request.as_bytes()).unwrap();
        let rows = self.run(&EVAL_READ, &mut args);
        let rows: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
        let mut out = Reply::new();
        self.store.read_answer(&rows, count, &mut out).unwrap();
        out
    }

    fn scan(&self, request: &Reply) -> Reply {
        let mut args = self.store.scan_args(request.as_bytes()).unwrap();
        let rows = self.run(&EVAL_SCAN, &mut args);
        let rows: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
        let mut out = Reply::new();
        self.store.scan_answer(&rows, &mut out).unwrap();
        out
    }

    fn commit(&self, cand: &Cand) -> wire::Committed {
        let bytes = cand.encode();
        let fp: [u8; 32] = Sha256::digest(bytes.as_bytes()).into();
        let mut args = self.store.commit_args(bytes.as_bytes(), &fp).unwrap();
        let rows = self.run(&EVAL_COMMIT, &mut args);
        let rows: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
        let mut out = Reply::new();
        self.store.commit_answer(&rows, &mut out).unwrap();
        Records::new(out.as_bytes())
            .next_rec()
            .unwrap()
            .unwrap()
            .pod::<wire::Committed>()
            .unwrap()
    }

    fn clock(&self) -> wire::ClockRec {
        let mut args = self.store.clock_args(&DATASET).unwrap();
        let rows = self.run(&EVAL_READ, &mut args);
        let rows: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
        let mut out = Reply::new();
        self.store.clock_answer(&rows, &mut out).unwrap();
        Records::new(out.as_bytes())
            .next_rec()
            .unwrap()
            .unwrap()
            .pod::<wire::ClockRec>()
            .unwrap()
    }

    /// The live value at `key` in `ns`, read natively (the tag byte stripped).
    fn raw(&mut self, ns: [u8; 16], key: &[u8]) -> Option<Vec<u8>> {
        let name = format!("{}r:{}:{}", Prefix(DATASET), Hex(&ns), Hex(key));
        let stored: Option<Vec<u8>> = redis::cmd("GET")
            .arg(name)
            .query(&mut self.server.conn)
            .unwrap();
        stored.and_then(|v| (v.first() == Some(&1)).then(|| v[1..].to_vec()))
    }

    /// The fields of `writer`'s slot hash.
    fn slot_rows(&mut self, writer: [u8; 16]) -> usize {
        let name = format!("{}s:{}", Prefix(DATASET), Hex(&writer));
        redis::cmd("HLEN")
            .arg(name)
            .query(&mut self.server.conn)
            .unwrap()
    }
}

/// One mutation of a candidate.
enum M<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
    Range(&'a [u8], u64),
}

/// One condition of a candidate: its writer, the key it reads and the value it expects (None = absent).
type Condition<'a> = ([u8; 16], &'a [u8], Option<Vec<u8>>);

/// One candidate: slot, sequence, the three condition and mutation lists.
struct Cand<'a> {
    writer: [u8; 16],
    operation: u8,
    slot: u32,
    seq: u64,
    guard: wire::TimeGuard,
    fences: Vec<Condition<'a>>,
    predicates: Vec<Condition<'a>>,
    mutations: Vec<([u8; 16], M<'a>)>,
    /// A G1 closure of this writer's slot rows.
    closes: Option<[u8; 16]>,
}

impl<'a> Cand<'a> {
    fn new(slot: u32, seq: u64) -> Self {
        Self {
            writer: WRITER,
            operation: 1,
            slot,
            seq,
            guard: NO_GUARD,
            fences: Vec::new(),
            predicates: Vec::new(),
            mutations: Vec::new(),
            closes: None,
        }
    }

    fn put(mut self, ns: [u8; 16], key: &'a [u8], value: &'a [u8]) -> Self {
        self.mutations.push((ns, M::Put(key, value)));
        self
    }

    fn encode(&self) -> Reply {
        let mut r = Reply::new();
        r.put_pod(
            wire::tag::CAND_HEAD,
            &wire::CandHead {
                id: wire::AttemptId {
                    dataset: DATASET,
                    writer: self.writer,
                    operation: [self.operation; 16],
                    writer_epoch: 1,
                    execution_epoch: 1,
                },
                codec: wire::CODEC_VERSION,
                slot: self.slot,
                seq: self.seq,
                guard: self.guard,
            },
        )
        .unwrap();
        let cond =
            |r: &mut Reply, tag, (ns, key, expected): &([u8; 16], &[u8], Option<Vec<u8>>)| {
                let head = wire::PredicateRec {
                    namespace: *ns,
                    tag: if expected.is_some() {
                        wire::PREDICATE_EXACT
                    } else {
                        wire::PREDICATE_ABSENT
                    },
                    key_len: key.len() as u32,
                };
                let tail = [*key, expected.as_deref().unwrap_or(&[])].concat();
                r.put_pod_tail(tag, &head, &tail).unwrap();
            };
        for f in &self.fences {
            cond(&mut r, wire::tag::FENCE, f);
        }
        for p in &self.predicates {
            cond(&mut r, wire::tag::PREDICATE, p);
        }
        let mutation = |r: &mut Reply, ns: [u8; 16], tag, key: &[u8], value: &[u8], exact| {
            let head = wire::MutationRec {
                namespace: ns,
                tag,
                key_len: key.len() as u32,
                exact_length: exact,
            };
            r.put_pod_tail(wire::tag::MUTATION, &head, &[key, value].concat())
                .unwrap();
        };
        for (ns, m) in &self.mutations {
            match m {
                M::Put(k, v) => mutation(&mut r, *ns, wire::MUTATION_PUT, k, v, 0),
                M::Delete(k) => mutation(&mut r, *ns, wire::MUTATION_DELETE, k, &[], 0),
                M::Range(p, n) => mutation(&mut r, *ns, wire::MUTATION_DELETE_RANGE, p, &[], *n),
            }
        }
        if let Some(writer) = self.closes {
            mutation(
                &mut r,
                wire::SLOT_NS,
                wire::MUTATION_DELETE_RANGE,
                &writer,
                &[],
                20,
            );
        }
        r.put(wire::tag::RESULT, b"").unwrap();
        r
    }
}

fn read_request(addresses: &[([u8; 16], &[u8])], guard: wire::TimeGuard) -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard,
        },
    )
    .unwrap();
    for (ns, key) in addresses {
        r.put_pod_tail(
            wire::tag::ADDRESS,
            &wire::AddressRec { namespace: *ns },
            key,
        )
        .unwrap();
    }
    r
}

fn scan_request(
    ns: [u8; 16],
    prefix: &[u8],
    after: Option<&[u8]>,
    rows: u32,
    generation: Option<u64>,
    allow_change: bool,
) -> Reply {
    let mut flags = 0;
    if after.is_some() {
        flags |= wire::SCAN_FLAG_AFTER;
    }
    if generation.is_some() {
        flags |= wire::SCAN_FLAG_GENERATION;
    }
    if allow_change {
        flags |= wire::SCAN_FLAG_ALLOW_CHANGE;
    }
    let mut r = Reply::new();
    r.put_pod(
        wire::tag::SCAN_HEAD,
        &wire::ScanHead {
            dataset: DATASET,
            namespace: ns,
            flags,
            max_rows: rows,
            generation: generation.unwrap_or(0),
            max_bytes: 1 << 20,
        },
    )
    .unwrap();
    r.put(wire::tag::SCAN_PREFIX, prefix).unwrap();
    if let Some(after) = after {
        r.put(wire::tag::SCAN_AFTER, after).unwrap();
    }
    r
}

/// The (key, value) rows of a scan page.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// A scan page: its SCAN_DONE, its (key, value) rows and its NEXT.
fn page(reply: &Reply) -> (wire::ScanDone, Rows, Option<Vec<u8>>) {
    let mut recs = Records::new(reply.as_bytes());
    let done = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::ScanDone>()
        .unwrap();
    let (mut rows, mut next) = (Vec::new(), None);
    while let Some(rec) = recs.next_rec() {
        let rec = rec.unwrap();
        if rec.tag == wire::tag::ROW {
            let (head, tail) = rec.pod_tail::<wire::RowRec>().unwrap();
            let (key, value) = tail.split_at(head.key_len as usize);
            rows.push((key.to_vec(), value.to_vec()));
        } else {
            assert_eq!(rec.tag, wire::tag::NEXT);
            next = Some(rec.body.to_vec());
        }
    }
    (done, rows, next)
}

/// A read answer: its READ_DONE and one `Option` per address.
fn values(reply: &Reply) -> (wire::ReadDone, Vec<Option<Vec<u8>>>) {
    let mut recs = Records::new(reply.as_bytes());
    let done = recs
        .next_rec()
        .unwrap()
        .unwrap()
        .pod::<wire::ReadDone>()
        .unwrap();
    let mut out = Vec::new();
    while let Some(rec) = recs.next_rec() {
        let (head, tail) = rec.unwrap().pod_tail::<wire::ValueRec>().unwrap();
        out.push((head.found == 1).then(|| tail.to_vec()));
    }
    (done, out)
}

#[test]
fn a_fresh_keyspace_is_initialized_and_a_foreign_key_is_refused() {
    let mut live = live();
    let marker: Vec<u8> = redis::cmd("GET")
        .arg(META)
        .query(&mut live.server.conn)
        .unwrap();
    assert_eq!(marker, live.store.marker);
    // A second bind to the same marker is the current path: nothing changes.
    let mut args = Args::new();
    args.bulk(&live.store.marker);
    assert_eq!(
        live.run(&EVAL_CONNECT, &mut args),
        vec![b"bound".to_vec(), live.store.marker.to_vec()],
        "a dataset in service is bound without the script walking its keyspace"
    );

    // A keyspace holding keys no store of this format wrote is never silently adopted.
    let mut foreign = Server::start();
    let _: () = redis::cmd("SET")
        .arg("busbar:other")
        .arg("x")
        .query(&mut foreign.conn)
        .unwrap();
    let other = Live {
        store: store(foreign.port, 64 << 20),
        server: foreign,
    };
    assert_eq!(other.run(&EVAL_CONNECT, &mut args)[0], b"refused");
}

#[test]
fn a_dataset_in_service_is_walked_for_foreign_keys_a_page_at_a_time() {
    let mut live = live();
    let applied = live.commit(&Cand::new(0, 1).put(NS, b"k1", b"v1"));
    assert_eq!(applied.code, wire::COMMIT_APPLIED);
    let prefix = Prefix(DATASET).to_string();
    let port = live.server.port;
    let walk = || {
        on_native(port, async |c| {
            crate::migrate::foreign(c, prefix.as_bytes()).await.ok()
        })
    };
    let set = |conn: &mut redis::Connection, key: &str, value: &str| {
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .query::<()>(conn)
            .unwrap();
    };
    // More of the dataset's own keys than one page holds, and the poison's stubs.
    for n in 0..2500_u16 {
        let key = format!("{prefix}r:{}:{}", Hex(&NS2), Hex(&n.to_le_bytes()));
        set(&mut live.server.conn, &key, "\u{1}v");
    }
    set(&mut live.server.conn, &format!("{prefix}o:receipt"), "x");
    set(&mut live.server.conn, "busbar:schema", "busbar-1.6");
    // A peer booting beside this node holds the migration lease for a moment.
    set(&mut live.server.conn, "busbar:migrate:lock", "peer-token");
    assert_eq!(
        walk(),
        Some(false),
        "the marker, the lease, records, indexes, slot rows, receipts and stubs are the store's own"
    );
    // Another dataset's record, a stub that does not hold the sentinel, a stub of another type, any other name.
    let other = format!("{}r:{}:00", Prefix([2; 16]), Hex(&NS));
    for (key, value) in [
        (other.as_str(), "\u{1}v"),
        ("busbar:audit", "busbar-1.5"),
        ("busbar:other", "x"),
    ] {
        set(&mut live.server.conn, key, value);
        assert_eq!(walk(), Some(true), "{key}");
        redis::cmd("DEL")
            .arg(key)
            .query::<()>(&mut live.server.conn)
            .unwrap();
        assert_eq!(walk(), Some(false), "{key} removed");
    }
    redis::cmd("RPUSH")
        .arg("busbar:denylist")
        .arg("busbar-1.6")
        .query::<()>(&mut live.server.conn)
        .unwrap();
    assert_eq!(walk(), Some(true), "a stub that is not a string");
    // Keys outside `busbar:*` are not the store's concern, as before.
    redis::cmd("DEL")
        .arg("busbar:denylist")
        .query::<()>(&mut live.server.conn)
        .unwrap();
    set(&mut live.server.conn, "someone:else", "x");
    assert_eq!(walk(), Some(false));
}

#[test]
fn a_full_set_of_known_connections_forgets_one_only_to_admit_a_new_one() {
    let mut known: BTreeSet<u64> = (0..KNOWN_CONNECTIONS as u64).collect();
    // An op on a connection already known ends clean: nothing is forgotten.
    remember(&mut known, 5, true);
    assert_eq!(known.len(), KNOWN_CONNECTIONS);
    assert!(known.contains(&0), "connection 0 is still set up");
    // A new connection takes the oldest one's place.
    remember(&mut known, 1000, true);
    assert_eq!(known.len(), KNOWN_CONNECTIONS);
    assert!(known.contains(&1000) && !known.contains(&0));
    // One that did not end clean is forgotten.
    remember(&mut known, 1000, false);
    assert!(!known.contains(&1000));
}

#[test]
fn a_commit_applies_and_a_read_returns_its_values_and_none_for_the_absent() {
    let mut live = live();
    let applied = live.commit(&Cand::new(0, 1).put(NS, b"k1", b"v1").put(NS, b"k2", b"v2"));
    assert_eq!(applied.code, wire::COMMIT_APPLIED);
    assert_eq!(applied.authority, [3; 16]);
    let (done, got) = values(&live.read(&read_request(
        &[(NS, b"k1"), (NS, b"k2"), (NS, b"k3")],
        NO_GUARD,
    )));
    assert_eq!(done.code, wire::READ_VALUES);
    assert_eq!(got, vec![Some(b"v1".to_vec()), Some(b"v2".to_vec()), None]);
    assert_eq!(live.raw(NS, b"k1").as_deref(), Some(&b"v1"[..]));
}

#[test]
fn a_replay_answers_the_recorded_verdict_and_a_different_candidate_at_the_same_sequence_conflicts()
{
    let mut live = live();
    let first = Cand::new(3, 5).put(NS, b"k", b"one");
    let applied = live.commit(&first);
    assert_eq!(applied.code, wire::COMMIT_APPLIED);
    // The key is removed behind the store's back: a replay must answer the record, not apply again.
    let name = format!("{}r:{}:{}", Prefix(DATASET), Hex(&NS), Hex(b"k"));
    let _: () = redis::cmd("DEL")
        .arg(name)
        .query(&mut live.server.conn)
        .unwrap();
    let replay = live.commit(&first);
    assert_eq!(
        (replay.code, replay.observed_at),
        (wire::COMMIT_APPLIED, applied.observed_at)
    );
    assert_eq!(live.raw(NS, b"k"), None, "a replay writes nothing");
    // Same slot and sequence, other bytes.
    let other = Cand::new(3, 5).put(NS, b"k", b"two");
    assert_eq!(live.commit(&other).code, wire::COMMIT_OPID_CONFLICT);
    // A lower sequence on the slot is stale and never applies.
    let stale = Cand::new(3, 4).put(NS, b"s", b"x");
    assert_eq!(live.commit(&stale).code, wire::COMMIT_STALE);
    assert_eq!(live.raw(NS, b"s"), None);
    assert_eq!(live.slot_rows(WRITER), 1);
}

#[test]
fn a_failed_predicate_is_recorded_and_replays() {
    let mut live = live();
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"v"));
    let mut conflicted = Cand::new(0, 2).put(NS, b"never", b"x");
    conflicted.predicates.push((NS, b"k", None));
    let verdict = live.commit(&conflicted);
    assert_eq!(verdict.code, wire::COMMIT_CONDITION_CONFLICT);
    assert_eq!(live.raw(NS, b"never"), None);
    // The condition would hold now, but the evaluated verdict is what a retry of that send gets.
    let name = format!("{}r:{}:{}", Prefix(DATASET), Hex(&NS), Hex(b"k"));
    let _: () = redis::cmd("DEL")
        .arg(name)
        .query(&mut live.server.conn)
        .unwrap();
    assert_eq!(
        live.commit(&conflicted).code,
        wire::COMMIT_CONDITION_CONFLICT
    );
    assert_eq!(live.raw(NS, b"never"), None);
}

#[test]
fn a_failed_fence_is_fenced_and_leaves_no_slot_row() {
    let mut live = live();
    let mut cand = Cand::new(0, 1).put(NS, b"k", b"v");
    cand.fences.push((NS, b"epoch", Some(b"BSE1".to_vec())));
    assert_eq!(live.commit(&cand).code, wire::COMMIT_FENCED);
    assert_eq!(live.raw(NS, b"k"), None);
    assert_eq!(live.slot_rows(WRITER), 0, "a fenced send is not recorded");
    // The fence holds once the epoch row exists, and the same send then applies.
    live.commit(&Cand::new(1, 1).put(NS, b"epoch", b"BSE1"));
    assert_eq!(live.commit(&cand).code, wire::COMMIT_APPLIED);
}

#[test]
fn the_time_guard_is_the_verdict_before_the_predicates_and_a_read_reports_it() {
    let mut live = live();
    let mut early = Cand::new(0, 1).put(NS, b"k", b"v");
    early.guard = wire::TimeGuard {
        flags: wire::TIME_BEFORE,
        _r: 0,
        not_before: 0,
        before: 1,
    };
    early
        .predicates
        .push((NS, b"absent", Some(b"never held".to_vec())));
    assert_eq!(live.commit(&early).code, wire::COMMIT_TIME_GUARD_FAILED);
    assert_eq!(live.raw(NS, b"k"), None);
    let late = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE,
        _r: 0,
        not_before: u64::MAX,
        before: 0,
    };
    let (done, got) = values(&live.read(&read_request(&[(NS, b"k")], late)));
    assert_eq!(done.code, wire::READ_TIME_GUARD_FAILED);
    assert!(got.is_empty());
}

#[test]
fn scan_pages_in_key_order_and_stales_a_pinned_generation() {
    let live = live();
    for (i, k) in [b"a", b"b", b"c", b"d", b"e"].into_iter().enumerate() {
        live.commit(&Cand::new(0, i as u64 + 1).put(NS, k, k));
    }
    let (first, rows, next) = page(&live.scan(&scan_request(NS, b"", None, 2, None, false)));
    assert_eq!(first.code, wire::SCAN_PAGE);
    assert_eq!(first.continuation, wire::SCAN_CONTINUE);
    assert_eq!(
        rows.iter().map(|r| r.0.clone()).collect::<Vec<_>>(),
        vec![b"a".to_vec(), b"b".to_vec()]
    );
    assert_eq!(next.as_deref(), Some(&b"b"[..]));
    let pinned = first.generation;
    let (second, rows, next) = page(&live.scan(&scan_request(
        NS,
        b"",
        next.as_deref(),
        2,
        Some(pinned),
        false,
    )));
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, b"c");
    assert_eq!(next.as_deref(), Some(&b"d"[..]));
    assert_eq!(second.generation, pinned);
    let (last, rows, next) =
        page(&live.scan(&scan_request(NS, b"", Some(b"d"), 2, Some(pinned), false)));
    assert_eq!(
        (rows.len(), next, last.continuation),
        (1, None, wire::SCAN_EXHAUSTED)
    );
    // The namespace changes: the old generation is stale, unless the scan allows change.
    live.commit(&Cand::new(0, 6).put(NS, b"f", b"f"));
    let (stale, rows, _) =
        page(&live.scan(&scan_request(NS, b"", Some(b"b"), 2, Some(pinned), false)));
    assert_eq!(stale.code, wire::SCAN_STALE);
    assert!(rows.is_empty());
    assert!(stale.generation > pinned);
    let (ok, rows, _) = page(&live.scan(&scan_request(NS, b"", Some(b"b"), 2, Some(pinned), true)));
    assert_eq!((ok.code, rows.len()), (wire::SCAN_PAGE, 2));
    // A prefix narrows the page.
    let (_, rows, _) = page(&live.scan(&scan_request(NS, b"e", None, 10, None, false)));
    assert_eq!(rows.len(), 1);
}

#[test]
fn an_exact_length_range_delete_removes_only_keys_of_that_length() {
    let mut live = live();
    live.commit(
        &Cand::new(0, 1)
            .put(NS, b"ab", b"1")
            .put(NS, b"abc", b"2")
            .put(NS, b"abd", b"3")
            .put(NS2, b"abc", b"other namespace"),
    );
    let mut ranged = Cand::new(0, 2);
    ranged.mutations.push((NS, M::Range(b"ab", 3)));
    assert_eq!(live.commit(&ranged).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"ab").as_deref(), Some(&b"1"[..]));
    assert_eq!(live.raw(NS, b"abc"), None);
    assert_eq!(live.raw(NS, b"abd"), None);
    assert!(
        live.raw(NS2, b"abc").is_some(),
        "another namespace is untouched"
    );
    // A plain delete removes one key.
    let mut deleted = Cand::new(0, 3);
    deleted.mutations.push((NS, M::Delete(b"ab")));
    assert_eq!(live.commit(&deleted).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"ab"), None);
}

#[test]
fn closing_a_writer_deletes_its_slot_rows_and_no_one_elses() {
    let mut live = live();
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"v"));
    let mut other = Cand::new(0, 1).put(NS, b"o", b"v");
    other.writer = OTHER_WRITER;
    other.operation = 2;
    live.commit(&other);
    assert_eq!(
        (live.slot_rows(WRITER), live.slot_rows(OTHER_WRITER)),
        (1, 1)
    );
    let mut close = Cand::new(1, 1);
    close.closes = Some(WRITER);
    assert_eq!(live.commit(&close).code, wire::COMMIT_APPLIED);
    assert_eq!(
        (live.slot_rows(WRITER), live.slot_rows(OTHER_WRITER)),
        (0, 1)
    );
    // The slot namespace's generation moved like any mutated namespace's (M1 step 5).
    let gen = live.raw(wire::GENERATION_NS, &wire::SLOT_NS);
    assert_eq!(gen.as_deref(), Some(&1u64.to_le_bytes()[..]));
}

#[test]
fn a_generation_condition_reads_the_namespaces_counter() {
    let live = live();
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"v"));
    let mut exact = Cand::new(0, 2).put(NS, b"k2", b"v");
    exact
        .predicates
        .push((wire::GENERATION_NS, &NS, Some(1u64.to_le_bytes().to_vec())));
    assert_eq!(live.commit(&exact).code, wire::COMMIT_APPLIED);
    // NS has been mutated twice now.
    let mut stale = Cand::new(0, 3).put(NS, b"k3", b"v");
    stale
        .predicates
        .push((wire::GENERATION_NS, &NS, Some(1u64.to_le_bytes().to_vec())));
    assert_eq!(live.commit(&stale).code, wire::COMMIT_CONDITION_CONFLICT);
    // A namespace never mutated has no generation record: ABSENT holds.
    let mut never = Cand::new(0, 4).put(NS, b"k4", b"v");
    never.predicates.push((wire::GENERATION_NS, &NS2, None));
    assert_eq!(live.commit(&never).code, wire::COMMIT_APPLIED);
}

#[test]
fn lua_generation_targets_match_the_shared_mutation_only_plan() {
    const CONDITION_ONLY: [u8; 16] = [77; 16];
    let empty = Cand::new(0, 1);
    let mut mixed = Cand::new(0, 1)
        .put(NS2, b"other", b"v")
        .put(NS, b"first", b"v")
        .put(NS2, b"again", b"v");
    mixed.fences.push((CONDITION_ONLY, b"fence", None));
    mixed
        .predicates
        .push((wire::GENERATION_NS, &CONDITION_ONLY, None));
    let mut close = Cand::new(0, 1);
    close.closes = Some(OTHER_WRITER);
    for candidate in [empty, mixed, close] {
        let mut live = live();
        let request = candidate.encode();
        let decoded = slot::decode_commit(Records::new(request.as_bytes())).unwrap();
        let plan = slot::prelude_order(
            decoded
                .head
                .fences
                .iter()
                .chain(&decoded.predicates)
                .map(|c| (&c.namespace, c.key, slot::Use::Condition))
                .chain(
                    decoded
                        .mutations
                        .iter()
                        .map(|m| (&m.namespace, m.key, slot::Use::Mutation)),
                ),
        );
        assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
        for ns in [NS, NS2, CONDITION_ONLY, wire::SLOT_NS] {
            let mutated = plan
                .iter()
                .any(|(planned, exclusive)| *planned == ns && *exclusive);
            let expected = mutated.then(|| 1u64.to_le_bytes().to_vec());
            assert_eq!(
                live.raw(wire::GENERATION_NS, &ns),
                expected,
                "namespace {ns:?}"
            );
        }
    }
}

#[test]
fn a_self_fenced_send_holds_no_slot_row() {
    let mut live = live();
    let cand = Cand::new(wire::SLOT_SELF_FENCED, 0).put(NS, b"k", b"v");
    assert_eq!(live.commit(&cand).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(&b"v"[..]));
    assert_eq!(live.slot_rows(WRITER), 0);
}

#[test]
fn the_clock_answers_the_servers_utc_with_the_instances_authority() {
    let live = live();
    let clock = live.clock();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        clock.observed_at.abs_diff(now) < 5,
        "{} vs {now}",
        clock.observed_at
    );
    assert_eq!(clock.authority, [3; 16]);
}

#[test]
fn a_request_for_another_dataset_or_over_the_budget_is_refused_before_any_script() {
    let server_less = store(1, 64);
    let foreign = {
        let mut r = Reply::new();
        r.put_pod(
            wire::tag::READ_HEAD,
            &wire::ReadHead {
                dataset: [9; 16],
                guard: NO_GUARD,
            },
        )
        .unwrap();
        r
    };
    assert_eq!(
        server_less
            .read_args(foreign.as_bytes())
            .unwrap_err()
            .code(),
        codes::R_INVALID
    );
    let big = Cand::new(0, 1).put(NS, b"k", &[0; 128]).encode();
    assert_eq!(
        server_less
            .commit_args(big.as_bytes(), &[0; 32])
            .unwrap_err()
            .code(),
        codes::R_INVALID
    );
    assert_eq!(
        server_less.clock_args(&[9; 16]).unwrap_err().code(),
        codes::R_INVALID
    );
}

#[test]
fn a_bad_slot_or_sequence_is_refused_untouched() {
    let s = store(1, 1 << 20);
    for (slot, seq) in [(0, 0), (70_000, 1), (wire::SLOT_SELF_FENCED, 1)] {
        let bytes = Cand::new(slot, seq).put(NS, b"k", b"v").encode();
        let e = s.commit_args(bytes.as_bytes(), &[0; 32]).unwrap_err();
        assert_eq!(e.code(), codes::R_INVALID, "slot {slot} seq {seq}");
    }
}

#[test]
fn a_commit_names_the_writers_slot_hash_and_a_closure_is_a_close_mutation() {
    let s = store(1, 1 << 20);
    let mut cand = Cand::new(2, 9);
    cand.closes = Some(WRITER);
    let bytes = cand.encode();
    let args = s.commit_args(bytes.as_bytes(), &[5; 32]).unwrap();
    let bulks = args.bulks();
    let base = Prefix(DATASET).to_string();
    assert_eq!(bulks[0], s.marker);
    assert_eq!(bulks[1], base.as_bytes());
    assert_eq!(bulks[2], format!("{base}s:{}", Hex(&WRITER)).as_bytes());
    assert_eq!(bulks[3], [5; 32]);
    assert_eq!(bulks[4], b"2");
    assert_eq!(bulks[5], 9u64.to_le_bytes());
    assert!(bulks.iter().any(|b| b == b"close"));
}

/// The data commands the server ran since the last `CONFIG RESETSTAT`, by name, with their call counts (the
/// commands a script calls are counted like any client's). The connection's and the script's own plumbing
/// (EVALSHA, SCRIPT, CONFIG, INFO, CLIENT, HELLO, AUTH, SELECT) is not data access and is left out.
fn data_commands(live: &mut Live) -> BTreeMap<String, u64> {
    let info: String = redis::cmd("INFO")
        .arg("commandstats")
        .query(&mut live.server.conn)
        .unwrap();
    let plumbing = [
        "evalsha", "eval", "script", "config", "info", "client", "hello", "auth", "select",
    ];
    info.lines()
        .filter_map(|line| {
            let (name, stats) = line.strip_prefix("cmdstat_")?.split_once(':')?;
            let calls = stats
                .strip_prefix("calls=")?
                .split(',')
                .next()?
                .parse()
                .ok()?;
            let family = name.split('|').next()?;
            (!plumbing.contains(&family)).then(|| (name.to_owned(), calls))
        })
        .collect()
}

/// The commands one exact-length range delete over `matched` keys runs, in a dataset that also holds
/// `unrelated` other keys (half in the same namespace under another prefix, half in another namespace).
fn range_delete_profile(matched: usize, unrelated: usize) -> BTreeMap<String, u64> {
    let mut live = live();
    let hits: Vec<Vec<u8>> = (0..matched)
        .map(|i| format!("m{i:04}").into_bytes())
        .collect();
    let others: Vec<Vec<u8>> = (0..unrelated)
        .map(|i| format!("u{i:04}").into_bytes())
        .collect();
    let mut seq = 0;
    let mut next = || {
        seq += 1;
        seq
    };
    let mut cand = Cand::new(0, next());
    for k in &hits {
        cand = cand.put(NS, k, b"v");
    }
    assert_eq!(live.commit(&cand).code, wire::COMMIT_APPLIED);
    for (half, ns) in others.chunks(unrelated.div_ceil(2).max(1)).zip([NS, NS2]) {
        for page in half.chunks(500) {
            let mut cand = Cand::new(0, next());
            for k in page {
                cand = cand.put(ns, k, b"v");
            }
            assert_eq!(live.commit(&cand).code, wire::COMMIT_APPLIED);
        }
    }
    let _: () = redis::cmd("CONFIG")
        .arg("RESETSTAT")
        .query(&mut live.server.conn)
        .unwrap();
    let mut ranged = Cand::new(0, next());
    ranged.mutations.push((NS, M::Range(b"m", 5)));
    assert_eq!(live.commit(&ranged).code, wire::COMMIT_APPLIED);
    let profile = data_commands(&mut live);
    for k in &hits {
        assert_eq!(live.raw(NS, k), None, "every matched key is deleted");
    }
    for (i, k) in others.iter().enumerate() {
        let ns = if i < unrelated.div_ceil(2) { NS } else { NS2 };
        assert!(live.raw(ns, k).is_some(), "no unrelated key is touched");
    }
    profile
}

/// V-RANGE (DES-264 r3 §3.4 backend obligation): a range delete costs O(matched keys). The server runs the
/// same commands, the same number of times, whether the dataset holds 8 or 4,008 keys; no keyspace SCAN runs;
/// and the work grows with the matched keys only.
#[test]
fn a_range_delete_touches_only_the_keys_it_matches() {
    let small = range_delete_profile(8, 0);
    let large = range_delete_profile(8, 4000);
    assert!(
        !large.contains_key("scan") && !large.contains_key("keys"),
        "a range delete never walks the keyspace: {large:?}"
    );
    assert_eq!(
        small, large,
        "4,000 unrelated keys change nothing a range delete over 8 keys does"
    );
    let wider = range_delete_profile(16, 0);
    let calls = |p: &BTreeMap<String, u64>| p.values().sum::<u64>();
    assert!(
        calls(&wider) - calls(&small) <= 8 * 8,
        "each further matched key costs a bounded number of commands: {small:?} {wider:?}"
    );
}

/// V-RANGE: a decided delete removes the key itself, and its index entry. No tombstone, no per-key residue,
/// whether the key went by a plain delete or by a range delete.
#[test]
fn a_deleted_key_leaves_no_residue() {
    let mut live = live();
    live.commit(
        &Cand::new(0, 1)
            .put(NS, b"gone", b"1")
            .put(NS, b"r1", b"2")
            .put(NS, b"r2", b"3")
            .put(NS, b"kept", b"4"),
    );
    let mut deleted = Cand::new(0, 2);
    deleted.mutations.push((NS, M::Delete(b"gone")));
    deleted.mutations.push((NS, M::Range(b"r", 2)));
    assert_eq!(live.commit(&deleted).code, wire::COMMIT_APPLIED);
    let base = Prefix(DATASET).to_string();
    let index = format!("{base}i:{}", Hex(&NS));
    for key in [&b"gone"[..], &b"r1"[..], &b"r2"[..]] {
        let name = format!("{base}r:{}:{}", Hex(&NS), Hex(key));
        let exists: u64 = redis::cmd("EXISTS")
            .arg(&name)
            .query(&mut live.server.conn)
            .unwrap();
        assert_eq!(exists, 0, "{name} is removed, not tombstoned");
        let member: Option<f64> = redis::cmd("ZSCORE")
            .arg(&index)
            .arg(Hex(key).to_string())
            .query(&mut live.server.conn)
            .unwrap();
        assert_eq!(member, None, "{name} has no index entry left");
    }
    // What is left of the namespace is exactly its one live record.
    let rows: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{base}r:{}:*", Hex(&NS)))
        .query(&mut live.server.conn)
        .unwrap();
    assert_eq!(rows, vec![format!("{base}r:{}:{}", Hex(&NS), Hex(b"kept"))]);
    // Deleting a key that is already gone writes nothing for it either.
    let mut again = Cand::new(0, 3);
    again.mutations.push((NS, M::Delete(b"gone")));
    assert_eq!(live.commit(&again).code, wire::COMMIT_APPLIED);
    let name = format!("{base}r:{}:{}", Hex(&NS), Hex(b"gone"));
    let exists: u64 = redis::cmd("EXISTS")
        .arg(&name)
        .query(&mut live.server.conn)
        .unwrap();
    assert_eq!(exists, 0);
}

/// ARC-5 self-migration: a dataset written before the namespace index (marker format 1, tombstones, no index)
/// is brought to format 2 by its first open, in one atomic step: every tombstone removed, every live record
/// indexed, the marker rewritten. A second open changes nothing, and the store serves the upgraded dataset.
#[test]
fn a_dataset_without_the_index_is_indexed_once_at_open() {
    let server = Server::start();
    let mut live = Live {
        store: store(server.port, 64 << 20),
        server,
    };
    let mut legacy = live.store.marker;
    legacy[4] = 1;
    let mut indexed = live.store.marker;
    indexed[4] = 2;
    let base = Prefix(DATASET).to_string();
    let row = |ns: &[u8], key: &[u8]| format!("{base}r:{}:{}", Hex(ns), Hex(key));
    let mut seed = |name: String, value: &[u8]| {
        let _: () = redis::cmd("SET")
            .arg(name)
            .arg(value)
            .query(&mut live.server.conn)
            .unwrap();
    };
    seed(META.to_owned(), &legacy);
    seed(row(&NS, b"ka"), &b"\x01one"[..]);
    seed(row(&NS, b"kb"), &b"\0"[..]);
    seed(row(&NS, b"kc"), &b"\x01three"[..]);
    seed(row(&NS2, b"ka"), &b"\0"[..]);
    seed(
        row(&wire::GENERATION_NS, &NS),
        &[&[1u8][..], &4u64.to_le_bytes()[..]].concat(),
    );

    let mut args = Args::new();
    args.bulk(&live.store.marker);
    let answer = live.run(&EVAL_CONNECT, &mut args);
    assert_eq!(answer, vec![b"metadata".to_vec(), indexed.to_vec()]);
    let marker: Vec<u8> = redis::cmd("GET")
        .arg(META)
        .query(&mut live.server.conn)
        .unwrap();
    assert_eq!(marker, indexed, "the marker names the indexed format");
    let mut all: Vec<String> = redis::cmd("KEYS")
        .arg("busbar:*")
        .query(&mut live.server.conn)
        .unwrap();
    all.sort();
    let mut expected = vec![
        META.to_owned(),
        row(&NS, b"ka"),
        row(&NS, b"kc"),
        row(&wire::GENERATION_NS, &NS),
        format!("{base}i:{}", Hex(&NS)),
        format!("{base}i:{}", Hex(&wire::GENERATION_NS)),
    ];
    expected.sort();
    assert_eq!(
        all, expected,
        "every tombstone is gone; one index per namespace"
    );
    let members: Vec<String> = redis::cmd("ZRANGE")
        .arg(format!("{base}i:{}", Hex(&NS)))
        .arg(0)
        .arg(-1)
        .query(&mut live.server.conn)
        .unwrap();
    assert_eq!(
        members,
        vec![Hex(b"ka").to_string(), Hex(b"kc").to_string()]
    );

    // Idempotent: a second open binds to the upgraded marker and writes nothing.
    let before: u64 = redis::cmd("DBSIZE").query(&mut live.server.conn).unwrap();
    assert_eq!(
        live.run(&EVAL_CONNECT, &mut args),
        vec![b"bound".to_vec(), indexed.to_vec()]
    );
    let after: u64 = redis::cmd("DBSIZE").query(&mut live.server.conn).unwrap();
    assert_eq!(before, after);

    // The store serves it: a scan finds the indexed rows, a range delete removes them.
    live.store.marker = indexed;
    let (_, rows, _) = page(&live.scan(&scan_request(NS, b"", None, 10, None, false)));
    assert_eq!(
        rows,
        vec![
            (b"ka".to_vec(), b"one".to_vec()),
            (b"kc".to_vec(), b"three".to_vec())
        ]
    );
    let mut ranged = Cand::new(0, 1);
    ranged.mutations.push((NS, M::Range(b"k", 2)));
    assert_eq!(live.commit(&ranged).code, wire::COMMIT_APPLIED);
    assert_eq!((live.raw(NS, b"ka"), live.raw(NS, b"kc")), (None, None));
}

/// The format-1 upgrade checks every record before its first write: a malformed record name or a record of
/// another type is corruption, refused with the keyspace exactly as it was (a script that errors keeps what it
/// wrote, so no index is deleted and no tombstone removed first).
#[test]
fn a_format_1_dataset_with_a_malformed_record_is_refused_untouched() {
    for bad in ["zz", "wrongtype"] {
        let server = Server::start();
        let mut live = Live {
            store: store(server.port, 64 << 20),
            server,
        };
        let mut legacy = live.store.marker;
        legacy[4] = 1;
        let base = Prefix(DATASET).to_string();
        let conn = &mut live.server.conn;
        let set = |conn: &mut redis::Connection, name: String, value: &[u8]| {
            redis::cmd("SET")
                .arg(name)
                .arg(value)
                .query::<()>(conn)
                .unwrap();
        };
        set(conn, META.to_owned(), &legacy);
        set(
            conn,
            format!("{base}r:{}:{}", Hex(&NS), Hex(b"ka")),
            b"\x01one",
        );
        set(conn, format!("{base}r:{}:{}", Hex(&NS), Hex(b"kb")), b"\0");
        redis::cmd("ZADD")
            .arg(format!("{base}i:{}", Hex(&NS)))
            .arg(0)
            .arg("stale")
            .query::<()>(conn)
            .unwrap();
        if bad == "zz" {
            set(conn, format!("{base}r:zz"), b"\x01x");
        } else {
            redis::cmd("RPUSH")
                .arg(format!("{base}r:{}:{}", Hex(&NS), Hex(b"kz")))
                .arg("x")
                .query::<()>(conn)
                .unwrap();
        }
        let dump = |conn: &mut redis::Connection| {
            let mut all: Vec<String> = redis::cmd("KEYS").arg("busbar:*").query(conn).unwrap();
            all.sort();
            all
        };
        let before = dump(conn);
        let mut args = Args::new();
        args.bulk(&live.store.marker);
        let err = live.try_run(&EVAL_CONNECT, &mut args).unwrap_err();
        assert!(err.mentions("V4_CORRUPT"), "{bad}: {err}");
        assert_eq!(
            dump(&mut live.server.conn),
            before,
            "{bad}: nothing written"
        );
        let marker: Vec<u8> = redis::cmd("GET")
            .arg(META)
            .query(&mut live.server.conn)
            .unwrap();
        assert_eq!(marker, legacy, "{bad}: the marker still names format 1");
    }
}

/// Deny one command on this test's isolated server, run the production commit script, then restore access
/// before inspecting the answer or state. The admin connection retains ACL permission throughout.
fn commit_with_command_denied(live: &mut Live, cand: &Cand, command: &str) {
    commit_with_acl(
        live,
        cand,
        &[format!("-{command}")],
        &[format!("+{command}")],
        command,
        false,
    );
}

fn acl_probe(conn: &mut redis::Connection, command: &str, args: &[String], allowed: bool) {
    let answer = redis::cmd("ACL")
        .arg(&["DRYRUN", "default", command])
        .arg(args)
        .query::<String>(conn);
    if allowed {
        assert_eq!(
            answer.unwrap(),
            "OK",
            "prerequisite {command} must be permitted"
        );
    } else {
        // `ACL DRYRUN` states a denial as a text reply (Valkey, Redis 7: "User default has no permissions to
        // run the 'del' command"); a server that raises it instead answers an error. Either is the denial;
        // "OK" is not.
        let denial = match answer {
            Ok(text) => text,
            Err(error) => error.to_string(),
        };
        assert_ne!(denial, "OK", "the intended native write must be denied");
        assert!(
            denial.contains("permission"),
            "expected ACL denial for {command}: {denial}"
        );
    }
}

fn candidate_acl_probes(conn: &mut redis::Connection, cand: &Cand, denied: &str, last_close: bool) {
    let record_key =
        |ns: &[u8; 16], key: &[u8]| format!("{}r:{}:{}", Prefix(DATASET), Hex(ns), Hex(key));
    let slot_key = |writer: &[u8; 16]| format!("{}s:{}", Prefix(DATASET), Hex(writer));
    let mut read_keys = vec![META.to_string()];
    let mut writes = Vec::new();
    let mut namespaces = BTreeSet::new();
    let mut closed = Vec::new();
    for (ns, mutation) in &cand.mutations {
        namespaces.insert(*ns);
        match mutation {
            M::Put(key, _) => {
                let key = record_key(ns, key);
                read_keys.push(key.clone());
                // ACL key/command rules do not inspect the value bytes.
                writes.extend([key, "value".into()]);
            }
            M::Range(writer, 20) if *ns == wire::SLOT_NS => {
                closed.push(slot_key(&(*writer).try_into().unwrap()));
            }
            _ => panic!("this ACL fixture has an unexpected mutation"),
        }
    }
    if let Some(writer) = cand.closes {
        namespaces.insert(wire::SLOT_NS);
        closed.push(slot_key(&writer));
    }
    for ns in namespaces {
        let key = record_key(&wire::GENERATION_NS, &ns);
        read_keys.push(key.clone());
        writes.extend([key, "generation".into()]);
    }
    for key in read_keys {
        acl_probe(conn, "TYPE", std::slice::from_ref(&key), true);
        acl_probe(conn, "GET", &[key], true);
    }
    acl_probe(conn, "TIME", &[], true);
    if cand.slot != wire::SLOT_SELF_FENCED {
        let key = slot_key(&cand.writer);
        acl_probe(conn, "TYPE", std::slice::from_ref(&key), true);
        acl_probe(conn, "HGET", &[key.clone(), cand.slot.to_string()], true);
        acl_probe(
            conn,
            "HSET",
            &[key, cand.slot.to_string(), "slot".into()],
            denied != "hset",
        );
    }
    if !writes.is_empty() {
        acl_probe(conn, "MSET", &writes, denied != "mset");
    }
    for (index, key) in closed.iter().enumerate() {
        acl_probe(
            conn,
            "DEL",
            std::slice::from_ref(key),
            denied != "del" || (last_close && index + 1 < closed.len()),
        );
    }
}

fn commit_with_acl(
    live: &mut Live,
    cand: &Cand,
    deny: &[String],
    restore: &[String],
    denied: &str,
    last_close: bool,
) {
    let bytes = cand.encode();
    let fp: [u8; 32] = Sha256::digest(bytes.as_bytes()).into();
    let mut args = live.store.commit_args(bytes.as_bytes(), &fp).unwrap();
    redis::cmd("ACL")
        .arg("SETUSER")
        .arg("default")
        .arg(deny)
        .query::<()>(&mut live.server.conn)
        .unwrap();
    // A refusal at EVAL admission would not exercise any publication boundary.
    let admission: String = redis::cmd("ACL")
        .arg("DRYRUN")
        .arg("default")
        .arg("EVALSHA")
        .arg("0000000000000000000000000000000000000000")
        .arg(1)
        .arg(META)
        .query(&mut live.server.conn)
        .unwrap();
    assert_eq!(admission, "OK");
    candidate_acl_probes(&mut live.server.conn, cand, denied, last_close);
    let answer = live.try_run(&EVAL_COMMIT, &mut args);
    redis::cmd("ACL")
        .arg("SETUSER")
        .arg("default")
        .arg(restore)
        .query::<()>(&mut live.server.conn)
        .unwrap();
    let error = answer.expect_err("a denied native command cannot apply a commit");
    let text = error.to_string();
    assert!(
        text.contains("NOPERM") || text.contains("permission") || text.contains("can't run"),
        "the production script must fail at the configured command permission boundary: {text}"
    );
}

#[test]
fn denied_hset_leaves_no_success_slot_or_effects_before_retry() {
    let mut live = live();
    let candidate = Cand::new(0, 1).put(NS, b"k", b"after");
    commit_with_command_denied(&mut live, &candidate, "hset");
    assert_eq!(live.raw(NS, b"k"), None);
    assert_eq!(live.raw(wire::GENERATION_NS, &NS), None);
    assert_eq!(live.slot_rows(WRITER), 0);
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"after".as_slice()));
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
}

#[test]
fn denied_mset_key_leaves_slot_and_data_unpublished() {
    let mut live = live();
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"before"));
    let candidate = Cand::new(1, 1).put(NS, b"k", b"after");
    let rules = [
        "resetkeys".to_string(),
        "%R~*".to_string(),
        format!("%RW~{META}"),
        format!("%W~{}s:*", Prefix(DATASET)),
        format!("%W~{}r:{}:*", Prefix(DATASET), Hex(&wire::GENERATION_NS)),
    ];
    commit_with_acl(
        &mut live,
        &candidate,
        &rules,
        &["resetkeys".into(), "~*".into()],
        "mset",
        false,
    );
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"before".as_slice()));
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
    assert_eq!(live.slot_rows(WRITER), 1);
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"after".as_slice()));
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&2u64.to_le_bytes()[..])
    );
}

#[test]
fn denied_later_closure_key_leaves_both_closed_writers_and_effects_unchanged() {
    const THIRD_WRITER: [u8; 16] = [9; 16];
    let mut live = live();
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"before"));
    for writer in [OTHER_WRITER, THIRD_WRITER] {
        let mut target = Cand::new(0, 1);
        target.writer = writer;
        live.commit(&target);
    }
    let mut candidate = Cand::new(1, 1).put(NS, b"k", b"after");
    candidate
        .mutations
        .push((wire::SLOT_NS, M::Range(&OTHER_WRITER, 20)));
    candidate.closes = Some(THIRD_WRITER);
    let rules = [
        "resetkeys".to_string(),
        "%R~*".to_string(),
        format!("%RW~{META}"),
        format!("%W~{}r:*", Prefix(DATASET)),
        // The namespace indexes are the record family's own writes (V-RANGE): granted with it, so the closure
        // DEL stays the boundary this test denies.
        format!("%W~{}i:*", Prefix(DATASET)),
        format!("%W~{}s:{}", Prefix(DATASET), Hex(&WRITER)),
        format!("%W~{}s:{}", Prefix(DATASET), Hex(&OTHER_WRITER)),
    ];
    commit_with_acl(
        &mut live,
        &candidate,
        &rules,
        &["resetkeys".into(), "~*".into()],
        "del",
        true,
    );
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"before".as_slice()));
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
    assert_eq!(live.raw(wire::GENERATION_NS, &wire::SLOT_NS), None);
    assert_eq!(
        (
            live.slot_rows(WRITER),
            live.slot_rows(OTHER_WRITER),
            live.slot_rows(THIRD_WRITER)
        ),
        (1, 1, 1)
    );
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(
        (
            live.slot_rows(WRITER),
            live.slot_rows(OTHER_WRITER),
            live.slot_rows(THIRD_WRITER)
        ),
        (2, 0, 0)
    );
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"after".as_slice()));
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&2u64.to_le_bytes()[..])
    );
    assert_eq!(
        live.raw(wire::GENERATION_NS, &wire::SLOT_NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
}

#[test]
fn publication_at_emit_boundaries_applies_once_and_keeps_duplicate_order() {
    for count in [62, 63, 64] {
        let mut live = live();
        // One namespace adds one generation pair: 126, 128 and 130 MSET arguments.
        let keys: Vec<_> = (0u32..count).map(u32::to_le_bytes).collect();
        let mut candidate = Cand::new(0, 1);
        for key in &keys {
            candidate = candidate.put(NS, key, b"value");
        }
        assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
        for key in &keys {
            assert_eq!(live.raw(NS, key).as_deref(), Some(b"value".as_slice()));
        }
        assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
        assert_eq!(
            live.raw(wire::GENERATION_NS, &NS).as_deref(),
            Some(&1u64.to_le_bytes()[..])
        );
        assert_eq!(live.slot_rows(WRITER), 1);
        let repeated = Cand::new(1, 1)
            .put(NS, b"same", b"first")
            .put(NS, b"same", b"last");
        assert_eq!(live.commit(&repeated).code, wire::COMMIT_APPLIED);
        assert_eq!(live.raw(NS, b"same").as_deref(), Some(b"last".as_slice()));
        assert_eq!(
            live.raw(wire::GENERATION_NS, &NS).as_deref(),
            Some(&2u64.to_le_bytes()[..])
        );
    }
}

#[test]
fn empty_and_self_fenced_candidates_preserve_slot_behavior() {
    let mut live = live();
    let empty = Cand::new(0, 1);
    assert_eq!(live.commit(&empty).code, wire::COMMIT_APPLIED);
    assert_eq!(live.commit(&empty).code, wire::COMMIT_APPLIED);
    assert_eq!(live.slot_rows(WRITER), 1);
    assert_eq!(live.raw(wire::GENERATION_NS, &NS), None);
    let mut once = Cand::new(u32::MAX, 0).put(NS, b"k", b"once");
    once.predicates.push((NS, b"k", None));
    commit_with_command_denied(&mut live, &once, "mset");
    assert_eq!(live.raw(NS, b"k"), None);
    assert_eq!(live.raw(wire::GENERATION_NS, &NS), None);
    assert_eq!(live.slot_rows(WRITER), 1);
    assert_eq!(live.commit(&once).code, wire::COMMIT_APPLIED);
    assert_eq!(live.commit(&once).code, wire::COMMIT_CONDITION_CONFLICT);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
    assert_eq!(live.slot_rows(WRITER), 1);
}

#[test]
fn native_memory_pressure_refuses_before_any_authoritative_write() {
    let mut live = live();
    // Warm the production script before putting the isolated server over maxmemory.
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"before"));
    let candidate = Cand::new(1, 1).put(NS, b"k", b"after");
    let bytes = candidate.encode();
    let fp: [u8; 32] = Sha256::digest(bytes.as_bytes()).into();
    let mut args = live.store.commit_args(bytes.as_bytes(), &fp).unwrap();
    redis::cmd("CONFIG")
        .arg(&["SET", "maxmemory-policy", "noeviction", "maxmemory", "1"])
        .query::<()>(&mut live.server.conn)
        .unwrap();
    let answer = live.try_run(&EVAL_COMMIT, &mut args);
    redis::cmd("CONFIG")
        .arg(&["SET", "maxmemory", "0"])
        .query::<()>(&mut live.server.conn)
        .unwrap();
    let error = answer.expect_err("native memory pressure must refuse the allocating write");
    assert!(
        error.to_string().contains("OOM"),
        "expected the native memory refusal: {error}"
    );
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"before".as_slice()));
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
    assert_eq!(live.slot_rows(WRITER), 1);
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"after".as_slice()));
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&2u64.to_le_bytes()[..])
    );
}

#[test]
fn replay_and_nonapplied_verdicts_do_not_require_effect_write_permission() {
    let mut live = live();
    let applied = Cand::new(0, 1).put(NS, b"k", b"before");
    assert_eq!(live.commit(&applied).code, wire::COMMIT_APPLIED);
    redis::cmd("ACL")
        .arg(&["SETUSER", "default", "-mset", "-del"])
        .query::<()>(&mut live.server.conn)
        .unwrap();
    assert_eq!(live.commit(&applied).code, wire::COMMIT_APPLIED);
    let mut conflict = Cand::new(1, 1).put(NS, b"k", b"after");
    conflict.predicates.push((NS, b"k", None));
    assert_eq!(live.commit(&conflict).code, wire::COMMIT_CONDITION_CONFLICT);
    let mut early = Cand::new(2, 1).put(NS, b"k", b"after");
    early.guard.flags = wire::TIME_NOT_BEFORE;
    early.guard.not_before = u64::MAX;
    assert_eq!(live.commit(&early).code, wire::COMMIT_TIME_GUARD_FAILED);
    let mut fenced = Cand::new(3, 1).put(NS, b"k", b"after");
    fenced
        .fences
        .push((NS, b"missing", Some(b"required".to_vec())));
    assert_eq!(live.commit(&fenced).code, wire::COMMIT_FENCED);
    assert_eq!(live.slot_rows(WRITER), 3);
    assert_eq!(live.commit(&Cand::new(3, 1)).code, wire::COMMIT_APPLIED);
    redis::cmd("ACL")
        .arg(&["SETUSER", "default", "+mset", "+del"])
        .query::<()>(&mut live.server.conn)
        .unwrap();
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"before".as_slice()));
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
    assert_eq!(live.slot_rows(WRITER), 4);
}

#[test]
fn denied_mset_leaves_no_success_slot_or_effects_before_retry() {
    let mut live = live();
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"before"));
    let generation = live.raw(wire::GENERATION_NS, &NS);
    let candidate = Cand::new(1, 1).put(NS, b"k", b"after");
    commit_with_command_denied(&mut live, &candidate, "mset");
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"before".as_slice()));
    assert_eq!(live.raw(wire::GENERATION_NS, &NS), generation);
    assert_eq!(
        live.slot_rows(WRITER),
        1,
        "failed effects cannot publish an Applied slot"
    );
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"after".as_slice()));
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&2u64.to_le_bytes()[..])
    );
    assert_eq!(live.slot_rows(WRITER), 2);
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&2u64.to_le_bytes()[..])
    );
}

#[test]
fn denied_closure_delete_leaves_all_candidate_effects_unpublished() {
    let mut live = live();
    live.commit(&Cand::new(0, 1).put(NS, b"k", b"before"));
    let mut target = Cand::new(0, 1).put(NS2, b"target", b"v");
    target.writer = OTHER_WRITER;
    target.operation = 2;
    live.commit(&target);
    let generation = live.raw(wire::GENERATION_NS, &NS);
    let slot_generation = live.raw(wire::GENERATION_NS, &wire::SLOT_NS);
    let mut candidate = Cand::new(1, 1).put(NS, b"k", b"after");
    candidate.closes = Some(OTHER_WRITER);
    commit_with_command_denied(&mut live, &candidate, "del");
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"before".as_slice()));
    assert_eq!(live.raw(wire::GENERATION_NS, &NS), generation);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &wire::SLOT_NS),
        slot_generation
    );
    assert_eq!(
        (live.slot_rows(WRITER), live.slot_rows(OTHER_WRITER)),
        (1, 1)
    );
    assert_eq!(live.commit(&candidate).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"k").as_deref(), Some(b"after".as_slice()));
    assert_eq!(
        (live.slot_rows(WRITER), live.slot_rows(OTHER_WRITER)),
        (2, 0)
    );
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS).as_deref(),
        Some(&2u64.to_le_bytes()[..])
    );
    assert_eq!(
        live.raw(wire::GENERATION_NS, &wire::SLOT_NS).as_deref(),
        Some(&1u64.to_le_bytes()[..])
    );
}

/// Snapshot authoritative receipt bytes independently of the Store decoder.
fn receipt(live: &mut Live, writer: [u8; 16]) -> Vec<Vec<u8>> {
    redis::cmd("HGETALL")
        .arg(format!("{}s:{}", Prefix(DATASET), Hex(&writer)))
        .query(&mut live.server.conn)
        .unwrap()
}

#[test]
fn aof_crash_restart_preserves_records_receipt_and_original_replay() {
    let mut live = initialized(Server::durable());
    let candidate = Cand::new(9, 17).put(NS, b"durable", b"original");
    let applied = live.commit(&candidate);
    assert_eq!(applied.code, wire::COMMIT_APPLIED);
    let before = receipt(&mut live, WRITER);
    let generation = live.raw(wire::GENERATION_NS, &NS);
    assert!(!before.is_empty());
    live.server.crash_restart();
    assert_eq!(live.raw(NS, b"durable").as_deref(), Some(&b"original"[..]));
    assert_eq!(receipt(&mut live, WRITER), before);
    let replay = live.commit(&candidate);
    assert_eq!(
        (replay.code, replay.observed_at),
        (applied.code, applied.observed_at)
    );
    assert_eq!(receipt(&mut live, WRITER), before);
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS),
        generation,
        "replay must not advance generations"
    );
    let conflict = Cand::new(9, 17).put(NS, b"durable", b"replacement");
    assert_eq!(live.commit(&conflict).code, wire::COMMIT_OPID_CONFLICT);
    assert_eq!(live.raw(NS, b"durable").as_deref(), Some(&b"original"[..]));
}

#[test]
fn concurrent_native_writers_serialize_absent_predicates() {
    let mut live = initialized(Server::durable());
    let port = live.server.port;
    let barrier = std::sync::Barrier::new(2);
    let run = |writer, value: &'static [u8]| {
        let local = store(port, 64 << 20);
        let mut candidate = Cand::new(0, 1).put(NS, b"winner", value);
        candidate.writer = writer;
        candidate.predicates.push((NS, b"winner", None));
        let bytes = candidate.encode();
        let fp: [u8; 32] = Sha256::digest(bytes.as_bytes()).into();
        let mut args = local.commit_args(bytes.as_bytes(), &fp).unwrap();
        barrier.wait();
        let rows = run_at(port, &EVAL_COMMIT, &mut args).unwrap();
        let rows: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
        let mut out = Reply::new();
        local.commit_answer(&rows, &mut out).unwrap();
        Records::new(out.as_bytes())
            .next_rec()
            .unwrap()
            .unwrap()
            .pod::<wire::Committed>()
            .unwrap()
            .code
    };
    let outcomes = std::thread::scope(|scope| {
        let first = scope.spawn(|| run(WRITER, b"first"));
        let second = scope.spawn(|| run(OTHER_WRITER, b"second"));
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_eq!(
        usize::from(outcomes.0 == wire::COMMIT_APPLIED)
            + usize::from(outcomes.1 == wire::COMMIT_APPLIED),
        1
    );
    let loser = if outcomes.0 == wire::COMMIT_APPLIED {
        outcomes.1
    } else {
        outcomes.0
    };
    assert_eq!(loser, wire::COMMIT_CONDITION_CONFLICT);
    assert_eq!(live.slot_rows(WRITER), 1);
    assert_eq!(live.slot_rows(OTHER_WRITER), 1);
    let expected: &[u8] = if outcomes.0 == wire::COMMIT_APPLIED {
        b"first"
    } else {
        b"second"
    };
    assert_eq!(live.raw(NS, b"winner").as_deref(), Some(expected));
    live.server.crash_restart();
    assert_eq!(live.raw(NS, b"winner").as_deref(), Some(expected));
}

#[test]
fn lost_native_commit_response_recovers_original_receipt_after_aof_restart() {
    use std::io::Read;
    use std::net::{Shutdown, TcpListener, TcpStream};
    let mut live = initialized(Server::durable());
    // Prime this process's script SHA against this server before installing the one-command fault.
    let _ = live.commit(&Cand::new(2, 1).put(NS, b"prime", b"ready"));
    let candidate = Cand::new(3, 1).put(NS, b"unknown", b"original");
    let bytes = candidate.encode();
    let fp: [u8; 32] = Sha256::digest(bytes.as_bytes()).into();
    let mut args = live.store.commit_args(bytes.as_bytes(), &fp).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fault_port = listener.local_addr().unwrap().port();
    let server_port = live.server.port;
    let fault = std::thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let upstream = TcpStream::connect(("127.0.0.1", server_port)).unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut input = client.try_clone().unwrap();
        let mut output = upstream.try_clone().unwrap();
        let forward = std::thread::spawn(move || std::io::copy(&mut input, &mut output));
        let mut upstream = upstream;
        let mut discarded = [0; 1];
        // No RESP parser: the first reply byte proves the server executed the only submitted command.
        upstream.read_exact(&mut discarded).unwrap();
        client.shutdown(Shutdown::Both).unwrap();
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = forward.join().unwrap();
    });
    assert!(
        run_at(fault_port, &EVAL_COMMIT, &mut args).is_err(),
        "the caller must not see Applied"
    );
    fault.join().unwrap();
    assert_eq!(live.raw(NS, b"unknown").as_deref(), Some(&b"original"[..]));
    let before = receipt(&mut live, WRITER);
    let generation = live.raw(wire::GENERATION_NS, &NS);
    live.server.crash_restart();
    assert_eq!(receipt(&mut live, WRITER), before);
    let replay = live.commit(&candidate);
    assert_eq!(replay.code, wire::COMMIT_APPLIED);
    assert_eq!(
        receipt(&mut live, WRITER),
        before,
        "recovery must not mint another receipt"
    );
    assert_eq!(live.raw(NS, b"unknown").as_deref(), Some(&b"original"[..]));
    assert_eq!(
        live.raw(wire::GENERATION_NS, &NS),
        generation,
        "unknown-outcome replay must not reapply effects"
    );
}

/// `server_fit` against the real server over the store's own connection, for `durability: local`
/// (`local`) or `ephemeral`.
fn fit_at(port: u16, local: bool) -> Result<(), crate::fit::Unfit> {
    on_native(port, async |c| crate::fit::server_fit(c, local).await)
}

/// DES-R-39 P1: `durability: local` is accepted on `Server::durable()` (AOF, appendfsync always), also
/// after a kill -9 restart, and refused with the durability refusal on the ephemeral `Server::start()`,
/// which still fits `ephemeral`.
#[test]
fn local_durability_fits_the_durable_server_and_is_refused_on_the_ephemeral_one() {
    let mut durable = Server::durable();
    assert_eq!(fit_at(durable.port, true), Ok(()));
    durable.crash_restart();
    assert_eq!(fit_at(durable.port, true), Ok(()));
    let ephemeral = Server::start();
    assert_eq!(
        fit_at(ephemeral.port, true),
        Err(crate::fit::Unfit::Durability)
    );
    assert_eq!(fit_at(ephemeral.port, false), Ok(()));
}

/// A damaged native index must be detected before any candidate effect or Applied slot row is published.
#[test]
fn inconsistent_index_leaves_the_candidate_untouched() {
    for case in 0..3 {
        let mut live = live();
        live.commit(&Cand::new(0, 1).put(NS, b"old", b"original"));
        let indexed_ns = if case == 2 { wire::GENERATION_NS } else { NS };
        let index = format!("{}i:{}", Prefix(DATASET), Hex(&indexed_ns));
        redis::cmd("SET")
            .arg(&index)
            .arg("inconsistent index fixture")
            .query::<()>(&mut live.server.conn)
            .unwrap();
        let snapshot = |live: &mut Live| -> BTreeMap<Vec<u8>, Vec<u8>> {
            let keys: Vec<Vec<u8>> = redis::cmd("KEYS")
                .arg("busbar:*")
                .query(&mut live.server.conn)
                .unwrap();
            keys.into_iter()
                .map(|key| {
                    let dump = redis::cmd("DUMP")
                        .arg(&key)
                        .query(&mut live.server.conn)
                        .unwrap();
                    (key, dump)
                })
                .collect()
        };
        let before = snapshot(&mut live);
        let mut cand = Cand::new(0, 2);
        match case {
            0 => cand.mutations.push((NS, M::Put(b"new", b"new value"))),
            1 => cand.mutations.push((NS, M::Delete(b"old"))),
            _ => cand.mutations.push((NS2, M::Put(b"new", b"new value"))),
        }
        let bytes = cand.encode();
        let fp: [u8; 32] = Sha256::digest(bytes.as_bytes()).into();
        let mut args = live.store.commit_args(bytes.as_bytes(), &fp).unwrap();
        let answer = live.try_run(&EVAL_COMMIT, &mut args);
        assert_eq!(
            snapshot(&mut live),
            before,
            "case {case} published a partial commit"
        );
        assert!(
            match answer {
                Err(error) => error.mentions("V4_CORRUPT"),
                Ok(rows) => rows == vec![b"corrupt".to_vec()],
            },
            "an inconsistent native index must report corruption"
        );
    }
}

fn bounded_scan_request(
    prefix: &[u8],
    after: Option<&[u8]>,
    max_rows: u32,
    max_bytes: u64,
) -> Reply {
    let mut request = Reply::new();
    request
        .put_pod(
            wire::tag::SCAN_HEAD,
            &wire::ScanHead {
                dataset: DATASET,
                namespace: NS,
                flags: wire::SCAN_FLAG_ALLOW_CHANGE
                    | if after.is_some() {
                        wire::SCAN_FLAG_AFTER
                    } else {
                        0
                    },
                max_rows,
                generation: 0,
                max_bytes,
            },
        )
        .unwrap();
    request.put(wire::tag::SCAN_PREFIX, prefix).unwrap();
    if let Some(after) = after {
        request.put(wire::tag::SCAN_AFTER, after).unwrap();
    }
    request
}

#[test]
fn lex_scan_fetches_bounded_batches_and_preserves_row_and_cursor_boundaries() {
    let mut live = live();
    let keys: Vec<Vec<u8>> = (0..1025).map(|i| format!("p{i:04}").into_bytes()).collect();
    let mut cand = Cand::new(0, 1);
    for key in &keys {
        cand.mutations.push((NS, M::Put(key, b"v")));
    }
    cand.mutations
        .push((NS, M::Put(b"q0000", b"outside prefix")));
    live.commit(&cand);
    redis::cmd("CONFIG")
        .arg("RESETSTAT")
        .query::<()>(&mut live.server.conn)
        .unwrap();
    let (done, rows, next) = page(&live.scan(&bounded_scan_request(b"p", None, 1025, 1 << 20)));
    assert_eq!(
        rows.iter().map(|row| &row.0).collect::<Vec<_>>(),
        keys.iter().collect::<Vec<_>>()
    );
    assert_eq!((done.continuation, next), (wire::SCAN_EXHAUSTED, None));
    let commands = data_commands(&mut live);
    assert!(
        commands.get("zrangebylex").copied().unwrap_or(0) >= 5,
        "1025 matches must be fetched in batches of at most 256: {commands:?}"
    );

    let (done, rows, next) = page(&live.scan(&bounded_scan_request(b"p", None, 256, 1 << 20)));
    assert_eq!(rows.len(), 256);
    assert_eq!(next.as_deref(), Some(keys[255].as_slice()));
    assert_eq!(done.continuation, wire::SCAN_CONTINUE);
    let (_, rows, next) =
        page(&live.scan(&bounded_scan_request(b"p", next.as_deref(), 769, 1 << 20)));
    assert_eq!(
        rows.iter().map(|row| &row.0).collect::<Vec<_>>(),
        keys[256..].iter().collect::<Vec<_>>()
    );
    assert_eq!(next, None);
    let (_, rows, next) = page(&live.scan(&bounded_scan_request(b"p", Some(b"q"), 10, 1024)));
    assert!(rows.is_empty());
    assert_eq!(next, None);
}

#[test]
fn lex_scan_byte_limit_is_exact_and_continuation_does_not_skip_the_next_row() {
    let live = live();
    live.commit(
        &Cand::new(0, 1)
            .put(NS, b"pa", b"12")
            .put(NS, b"pb", b"34")
            .put(NS, b"pc", b"56"),
    );
    // Each row costs its two key bytes plus its two value bytes, without native framing.
    let (done, rows, next) = page(&live.scan(&bounded_scan_request(b"p", None, u32::MAX, 8)));
    assert_eq!(
        rows,
        vec![
            (b"pa".to_vec(), b"12".to_vec()),
            (b"pb".to_vec(), b"34".to_vec())
        ]
    );
    assert_eq!(done.continuation, wire::SCAN_CONTINUE);
    assert_eq!(next.as_deref(), Some(&b"pb"[..]));
    let (done, rows, next) =
        page(&live.scan(&bounded_scan_request(b"p", next.as_deref(), u32::MAX, 4)));
    assert_eq!(rows, vec![(b"pc".to_vec(), b"56".to_vec())]);
    assert_eq!((done.continuation, next), (wire::SCAN_EXHAUSTED, None));
    let (_, rows, next) = page(&live.scan(&bounded_scan_request(b"p", None, 10, 7)));
    assert_eq!(rows.len(), 1);
    assert_eq!(next.as_deref(), Some(&b"pa"[..]));
    let mut args = live
        .store
        .scan_args(bounded_scan_request(b"p", None, 10, 3).as_bytes())
        .unwrap();
    assert_eq!(live.run(&EVAL_SCAN, &mut args), vec![b"refused".to_vec()]);
}

/// Normal final publication releases the owned migration lease before writing the last marker.
#[test]
fn migration_publication_notifies_lease_release_before_metadata_set() {
    let mut server = Server::start();
    let marker = store(server.port, 64 << 20).marker;
    let token = "publication-order-owned-lease";
    redis::cmd("SET")
        .arg(crate::migrate::LOCK)
        .arg(token)
        .arg("PX")
        .arg(30_000)
        .query::<()>(&mut server.conn)
        .unwrap();
    redis::cmd("CONFIG")
        .arg("SET")
        .arg("notify-keyspace-events")
        .arg("Kg$")
        .query::<()>(&mut server.conn)
        .unwrap();
    let client = redis::Client::open(format!("redis://127.0.0.1:{}/0", server.port)).unwrap();
    let mut subscriber = client
        .get_connection_with_timeout(Duration::from_secs(2))
        .unwrap();
    let mut pubsub = subscriber.as_pubsub();
    pubsub
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let lock_channel = "__keyspace@0__:busbar:migrate:lock";
    let marker_channel = "__keyspace@0__:busbar:v4:metadata";
    pubsub.subscribe(lock_channel).unwrap();
    pubsub.subscribe(marker_channel).unwrap();

    let answer: String = redis::cmd("EVAL")
        .arg(crate::migrate::MOVE155)
        .arg(1)
        .arg(crate::migrate::LOCK)
        .arg(token)
        .arg("C")
        .arg(marker.as_slice())
        .query(&mut server.conn)
        .unwrap();
    assert_eq!(answer, "OK");
    let mut publication = Vec::new();
    // PEXPIRE renews the owned lease first and may emit `expire`. Ignore that event;
    // at most three messages are expected, each read has a finite timeout.
    for _ in 0..3 {
        let message = pubsub
            .get_message()
            .expect("bounded publication notification read");
        let event: String = message.get_payload().unwrap();
        if event == "expire" && message.get_channel_name() == lock_channel {
            continue;
        }
        publication.push((message.get_channel_name().to_owned(), event));
        if publication.len() == 2 {
            break;
        }
    }
    assert_eq!(
        publication,
        vec![
            (lock_channel.to_owned(), "del".to_owned()),
            (marker_channel.to_owned(), "set".to_owned()),
        ],
        "the metadata marker must be the final observable mutation"
    );
    let held: Option<Vec<u8>> = redis::cmd("GET")
        .arg(crate::migrate::LOCK)
        .query(&mut server.conn)
        .unwrap();
    assert_eq!(held, None);
    let held: Vec<u8> = redis::cmd("GET").arg(META).query(&mut server.conn).unwrap();
    assert_eq!(held, marker);
}

/// Ordinary records exercise exact RESP envelope admission before packed concatenation.
#[test]
fn read_and_scan_reply_budgets_accept_exact_frames_and_reject_one_byte_short() {
    let mut live = live();
    let value = [b'x'; 96];
    live.commit(
        &Cand::new(0, 1)
            .put(NS, b"pa", &value)
            .put(NS, b"pb", &value)
            .put(NS, b"pc", &value),
    );
    let read = read_request(&[(NS, b"pa"), (NS, b"pb"), (NS, b"pc")], NO_GUARD);
    // Packed values: 3 * (LE32 length + presence tag + 96 bytes) = 303.
    // RESP: array header 4, values tag 12, time 14, packed bulk 311 = 341.
    live.store.budget = 341;
    let (_, got) = values(&live.read(&read));
    assert_eq!(got, vec![Some(value.to_vec()); 3]);
    live.store.budget -= 1;
    let (mut args, _) = live.store.read_args(read.as_bytes()).unwrap();
    let err = live.try_run(&EVAL_READ, &mut args).unwrap_err();
    assert!(err.mentions("V4_REPLY_BUDGET"));
    assert_eq!(fault(&err, "read").code(), failed::F_LIMIT);

    let scan = bounded_scan_request(b"p", None, 3, 1024);
    // Packed rows: 3 * (two LE32 lengths + key 2 + tagged value 97) = 321.
    // RESP array/tag/generation/packed/empty-next/more = 4+10+14+329+6+7.
    live.store.budget = 370;
    let (done, rows, next) = page(&live.scan(&scan));
    assert_eq!(rows.len(), 3);
    assert_eq!((done.continuation, next), (wire::SCAN_EXHAUSTED, None));
    assert!(rows.iter().all(|(_, v)| v.as_slice() == value.as_slice()));
    // One byte short, the page ends before the third row and continues after "pb" (2 rows, a 2-byte
    // cursor: 4+10+14+222+8+7 = 265), instead of failing the scan.
    live.store.budget -= 1;
    let (done, rows, next) = page(&live.scan(&scan));
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (done.continuation, next.as_deref()),
        (wire::SCAN_CONTINUE, Some(&b"pb"[..]))
    );
    let (_, rows, next) = page(&live.scan(&bounded_scan_request(b"p", next.as_deref(), 3, 1024)));
    assert_eq!(
        (
            rows.iter().map(|r| r.0.as_slice()).collect::<Vec<_>>(),
            next
        ),
        (vec![&b"pc"[..]], None)
    );

    // A continued page includes its final cursor bulk in the exact frame budget: one byte short of the two-row
    // page with its cursor (265), the second row is given back so that the cursor fits (1 row, 158).
    let scan = bounded_scan_request(b"p", None, 2, 1024);
    live.store.budget = 265;
    let (_, rows, next) = page(&live.scan(&scan));
    assert_eq!(rows.len(), 2);
    assert_eq!(next.as_deref(), Some(&b"pb"[..]));
    live.store.budget -= 1;
    let (_, rows, next) = page(&live.scan(&scan));
    assert_eq!(rows.len(), 1);
    assert_eq!(next.as_deref(), Some(&b"pa"[..]));

    // The early payload bound also refuses before retaining a third ordinary row; a scan pages there.
    live.store.budget = 300;
    let (mut args, _) = live.store.read_args(read.as_bytes()).unwrap();
    assert!(live
        .try_run(&EVAL_READ, &mut args)
        .unwrap_err()
        .mentions("V4_REPLY_BUDGET"));
    let (_, rows, next) = page(&live.scan(&bounded_scan_request(b"p", None, 3, 1024)));
    assert_eq!(rows.len(), 2);
    assert_eq!(next.as_deref(), Some(&b"pb"[..]));

    // Only a row that no page can hold with its cursor fails: "pa" alone is 156, with its cursor 158.
    live.store.budget = 157;
    let mut args = live
        .store
        .scan_args(bounded_scan_request(b"p", None, 1, 1024).as_bytes())
        .unwrap();
    let err = live.try_run(&EVAL_SCAN, &mut args).unwrap_err();
    assert!(err.mentions("V4_REPLY_BUDGET"));
    assert_eq!(fault(&err, "scan").code(), failed::F_LIMIT);
}

/// Core asks for pages larger than the store's 16 MiB answer (`max_out`): a page ends where the answer is full,
/// with the continuation after its last row, and the store writes it without overflowing its reply. Three 6 MiB
/// records under a 32 MiB page: two fit one answer, the third is the next page.
#[test]
fn a_scan_page_ends_at_the_answer_limit_and_continues() {
    let live = live();
    let big = vec![b'v'; 6 << 20];
    // One record per candidate: a candidate is itself one 16 MiB record buffer.
    for (seq, key) in [(1, b"pa"), (2, b"pb"), (3, b"pc")] {
        let applied = live.commit(&Cand::new(0, seq).put(NS, key, &big));
        assert_eq!(applied.code, wire::COMMIT_APPLIED);
    }
    let (done, rows, next) = page(&live.scan(&bounded_scan_request(b"p", None, 1000, 32 << 20)));
    assert_eq!(
        rows.iter().map(|r| r.0.as_slice()).collect::<Vec<_>>(),
        [&b"pa"[..], &b"pb"[..]]
    );
    assert!(rows.iter().all(|(_, v)| v.as_slice() == big.as_slice()));
    assert_eq!(
        (done.continuation, next.as_deref()),
        (wire::SCAN_CONTINUE, Some(&b"pb"[..]))
    );
    let (done, rows, next) =
        page(&live.scan(&bounded_scan_request(b"p", next.as_deref(), 1000, 32 << 20)));
    assert_eq!(
        rows.iter().map(|r| r.0.as_slice()).collect::<Vec<_>>(),
        [&b"pc"[..]]
    );
    assert_eq!((done.continuation, next), (wire::SCAN_EXHAUSTED, None));
}

/// Mutations apply in order: a range deletes a key an earlier mutation of the same commit put, whether or not the
/// key existed before, and a later put under the range survives it (as the memory store applies them).
#[test]
fn a_range_deletes_a_key_put_earlier_in_the_same_commit() {
    let live = live();
    assert_eq!(
        live.commit(&Cand::new(0, 1).put(NS, b"ab0", b"old")).code,
        wire::COMMIT_APPLIED
    );
    let mut cand = Cand::new(0, 2)
        .put(NS, b"ab0", b"new")
        .put(NS, b"ab1", b"fresh")
        .put(NS, b"abcd", b"other length");
    cand.mutations.push((NS, M::Range(b"ab", 3)));
    cand.mutations.push((NS, M::Put(b"ab2", b"after")));
    assert_eq!(live.commit(&cand).code, wire::COMMIT_APPLIED);
    let mut live = live;
    assert_eq!(live.raw(NS, b"ab0"), None, "existed before");
    assert_eq!(live.raw(NS, b"ab1"), None, "put by this commit");
    assert_eq!(live.raw(NS, b"abcd"), Some(b"other length".to_vec()));
    assert_eq!(live.raw(NS, b"ab2"), Some(b"after".to_vec()));
    let (_, rows, _) = page(&live.scan(&scan_request(NS, b"ab", None, 10, None, false)));
    assert_eq!(
        rows.iter().map(|r| r.0.as_slice()).collect::<Vec<_>>(),
        [&b"ab2"[..], &b"abcd"[..]],
        "the index holds exactly the surviving keys"
    );
}

/// A key deleted and then put again by one commit, absent before it, is still found by a later range of the same
/// commit.
#[test]
fn a_range_deletes_a_key_deleted_then_put_earlier_in_the_same_commit() {
    let mut live = live();
    let mut cand = Cand::new(0, 1);
    cand.mutations.push((NS, M::Delete(b"ab3")));
    cand.mutations.push((NS, M::Put(b"ab3", b"again")));
    cand.mutations.push((NS, M::Range(b"ab", 3)));
    assert_eq!(live.commit(&cand).code, wire::COMMIT_APPLIED);
    assert_eq!(live.raw(NS, b"ab3"), None);
    let (_, rows, _) = page(&live.scan(&scan_request(NS, b"ab", None, 10, None, false)));
    assert!(rows.is_empty());
}

/// M17's crash case (`conformance::interrupted_commit_is_all_or_nothing`, designer M17-ATOMIC-FACT binding 1) through
/// this store's native subject: the admitted store over a durable disposable server of its own, opened through core's
/// real store adapter, with the commit path's own cut armed for the next commit. `FB_ATOMIC_COMMIT` is stated only
/// because this case is green.
///
/// What a cut of the Valkey store is: one commit is one `EVALSHA` of `commit.lua`, which judges, stages and
/// type-checks before its first write and runs to its end on the server's one thread; the script is the store's one
/// native write. The cut points are before it (nothing sent) and after it (all applied, the answer lost).
mod crash {
    use super::*;
    use busbar_plugin_test::store::conformance::{self as sdk, Subject};
    use busbar_plugin_test::store::{
        Accept, PersistenceBackend, StoreCase, StoreHandle, StoreHarness,
    };
    use busbar_plugin_test::FakeNeeds;

    /// The opened store as the crash case's subject.
    struct Native(StoreHandle);

    impl Subject for Native {
        fn backend(&self) -> &dyn PersistenceBackend {
            &*self.0.backend
        }
        fn slot_rows(&self, _writer: [u8; 16]) -> usize {
            unreachable!("the crash case counts no slot rows")
        }
        fn counts_slot_rows(&self) -> bool {
            false
        }
        fn jump_clock(&self, _seconds: u64) -> bool {
            false
        }
        /// Arms the commit path's own cut for this dataset's next commit; the same instance then serves the server
        /// the cut left.
        fn interrupt_next_commit(&self, writes: usize) -> bool {
            crate::cut::arm(self.0.backend.info().dataset.0, writes);
            true
        }
    }

    /// Every cut point of one commit is tried: before its one script and after it, then the commit that runs whole.
    /// A subject that cannot cut answers 0 cut points, which a store released with the bit must not.
    #[test]
    fn a_commit_cut_at_its_native_write_leaves_all_of_it_or_none() {
        let server = Server::durable();
        let mut sockets = SocketTargets::new(Limits {
            connect: Duration::from_secs(5),
            io: Duration::from_secs(10),
            live: 8,
            idle: 8,
            idle_lifetime: Duration::from_secs(5),
            read: 64 * 1024,
        })
        .expect("loopback socket limits");
        // The disposable server is explicitly plaintext; this is no TLS fallback.
        sockets
            .allow(
                "native-crash",
                std::net::SocketAddr::from(([127, 0, 0, 1], server.port)),
                Security::Plaintext,
            )
            .expect("the disposable server is a loopback target");
        let needs = FakeNeeds::new()
            .with_sockets(sockets)
            .expect("the sockets overlap no scripted connection");
        let host = StoreHarness::admit(&crate::PLUGIN, needs).expect("the store image admits");
        let mut case = StoreCase::new(
            "native-crash",
            format!(
                r#"{{"url":"redis://127.0.0.1:{}","durability":"local","input_budget":67108864}}"#,
                server.port
            )
            .into_bytes(),
        );
        case.limits.accept = Accept(Accept::PLAINTEXT);
        let subject = Native(host.open(&case).expect("the store opens"));
        let cuts = host.block_on(sdk::interrupted_commit_is_all_or_nothing(&subject));
        assert_eq!(
            cuts, 3,
            "the crash case cut the commit before and after its one script, then let it finish (cut points + 1)"
        );
    }
}
