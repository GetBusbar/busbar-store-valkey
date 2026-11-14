// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::*;
use busbar_contract::abi::sdk::store::v4::backend::CommitSlot;
use busbar_contract::abi::sdk::store::v4::conformance as cases;
use busbar_contract::abi::sdk::store::v4::slot::{SlotRow, Verdict};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

struct Server {
    child: Child,
    path: PathBuf,
    socket: PathBuf,
    _socket_directory: std::fs::File,
    conn: redis::Connection,
    port: u16,
}

fn server_socket_path(directory: &std::path::Path) -> (PathBuf, std::fs::File) {
    // Keep the socket in the assigned fixture directory while avoiding Linux's
    // 108-byte sockaddr_un limit under long CI roots. The parent retains this
    // close-on-exec directory fd across server restarts; children do not inherit it.
    let handle = std::fs::File::open(directory).unwrap();
    #[cfg(target_os = "linux")]
    let socket = {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!(
            "/proc/{}/fd/{}/v.sock",
            std::process::id(),
            handle.as_raw_fd()
        ))
    };
    #[cfg(not(target_os = "linux"))]
    let socket = directory.join("v.sock");
    (socket, handle)
}

#[cfg(unix)]
#[test]
fn server_socket_alias_preserves_assigned_directory_and_rebinds() {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let mut random = [0; 8];
    getrandom::fill(&mut random).unwrap();
    let root = std::env::temp_dir().join(format!("vs-{}", hex(&random)));
    #[cfg(target_os = "linux")]
    let directory = root.join("long-ci-root-".repeat(12));
    #[cfg(not(target_os = "linux"))]
    let directory = root.clone();
    std::fs::create_dir_all(&directory).unwrap();
    let (socket, handle) = server_socket_path(&directory);
    #[cfg(target_os = "linux")]
    assert!(directory.join("v.sock").as_os_str().len() >= 108);
    for _ in 0..2 {
        let listener = UnixListener::bind(&socket).unwrap();
        assert!(directory.join("v.sock").exists());
        let mut client = UnixStream::connect(&socket).unwrap();
        client.write_all(b"ping").unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        let mut received = [0; 4];
        accepted.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ping");
        drop(listener);
        std::fs::remove_file(directory.join("v.sock")).unwrap();
    }
    drop(handle);
    std::fs::remove_dir_all(root).unwrap();
}

impl Server {
    fn start() -> Self {
        let root = std::env::var_os("BUSBAR_V4_TEST_TMP")
            .expect("set BUSBAR_V4_TEST_TMP to a disposable task directory");
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let path = PathBuf::from(root).join(format!("server-{}", hex(&random)));
        std::fs::create_dir_all(&path).unwrap();
        let configuration = path.join("valkey.conf");
        std::fs::write(&configuration, b"enable-debug-command yes\n").unwrap();
        let (socket, socket_directory) = server_socket_path(&path);
        let binary =
            std::env::var_os("BUSBAR_VALKEY_SERVER").unwrap_or_else(|| "valkey-server".into());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut child = Command::new(binary)
            .arg(&configuration)
            .args([
                "--port",
                &port.to_string(),
                "--save",
                "",
                "--appendonly",
                "no",
                "--unixsocket",
            ])
            .arg(&socket)
            .arg("--dir")
            .arg(&path)
            .stdout(Stdio::from(
                std::fs::File::create(path.join("server.log")).unwrap(),
            ))
            .stderr(Stdio::from(
                std::fs::File::options()
                    .append(true)
                    .open(path.join("server.log"))
                    .unwrap(),
            ))
            .spawn()
            .expect("disposable Valkey server");
        let client = redis::Client::open(format!("redis+unix://{}", socket.display())).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let conn = loop {
            match client.get_connection() {
                Ok(c) => break c,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_dir_all(&path);
                    panic!("disposable server: {e}");
                }
            }
        };
        Self {
            child,
            path,
            socket,
            _socket_directory: socket_directory,
            conn,
            port,
        }
    }
    fn disconnect_admin(&mut self) {
        let id: u64 = redis::cmd("CLIENT")
            .arg("ID")
            .query(&mut self.conn)
            .unwrap();
        let _: redis::RedisResult<()> = redis::cmd("CLIENT")
            .arg("KILL")
            .arg("ID")
            .arg(id)
            .arg("SKIPME")
            .arg("no")
            .query(&mut self.conn);
    }
    fn restart_from_config(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        let binary =
            std::env::var_os("BUSBAR_VALKEY_SERVER").unwrap_or_else(|| "valkey-server".into());
        self.child = Command::new(binary)
            .arg(self.path.join("valkey.conf"))
            .stdout(Stdio::from(
                std::fs::File::options()
                    .append(true)
                    .open(self.path.join("server.log"))
                    .unwrap(),
            ))
            .stderr(Stdio::from(
                std::fs::File::options()
                    .append(true)
                    .open(self.path.join("server.log"))
                    .unwrap(),
            ))
            .spawn()
            .unwrap();
        let client =
            redis::Client::open(format!("redis+unix://{}", self.socket.display())).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        self.conn = loop {
            match client.get_connection() {
                Ok(conn) => break conn,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                Err(error) => panic!("restarted native fixture: {error}"),
            }
        };
    }
    fn eval(&mut self, script: &str, args: &[Vec<u8>]) -> Vec<Vec<u8>> {
        redis::cmd("EVAL")
            .arg(format!("{COMMON}\n{script}"))
            .arg(1)
            .arg(META)
            .arg(args)
            .query(&mut self.conn)
            .unwrap()
    }
    fn get(&mut self, key: &str) -> Option<Vec<u8>> {
        redis::cmd("GET").arg(key).query(&mut self.conn).unwrap()
    }
    fn set(&mut self, key: &str, value: &[u8]) {
        let _: () = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .query(&mut self.conn)
            .unwrap();
    }
    fn del(&mut self, key: &str) {
        let _: () = redis::cmd("DEL").arg(key).query(&mut self.conn).unwrap();
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "failed native server evidence retained: {}",
                self.path.display()
            );
        } else {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
fn backend() -> OwnBackend {
    let value = OwnBackend::open(
        br#"{"url":"redis://127.0.0.1:1","input_budget":67108864,"durability":"ephemeral"}"#,
        &[],
        None,
    )
    .unwrap();
    value.0.info.set(value.0.proposed).unwrap();
    value
}
fn candidate(backend: &OwnBackend, op: u8, mutations: Vec<Mutation<Own>>) -> Candidate<Own> {
    Candidate {
        id: AttemptId {
            dataset: backend.info().dataset,
            writer: [2; 16],
            operation: [op; 16],
            writer_epoch: 1,
            execution_epoch: 1,
        },
        codec: p::CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations,
        time: None,
        result: Secret::held(vec![op]),
    }
}
fn prepare(c: Candidate<Own>) -> PreparedCandidate<Own> {
    PreparedCandidate::new(c).unwrap()
}
fn bootstrap(backend: &OwnBackend) -> PreparedCandidate<Own> {
    let addresses = [
        Address {
            namespace: control::NAMESPACE.0,
            key: control::DATASET_KEY.to_vec(),
        },
        Address {
            namespace: control::NAMESPACE.0,
            key: control::writer_key([2; 16]).to_vec(),
        },
    ];
    let values = [
        control::Dataset {
            id: backend.info().dataset,
            writer_epoch: 1,
        }
        .encode()
        .unwrap()
        .to_vec(),
        control::Writer {
            retired_through: 0,
            admitted_through: 1,
        }
        .encode()
        .unwrap()
        .to_vec(),
    ];
    let mut c = candidate(
        backend,
        1,
        addresses
            .iter()
            .zip(values)
            .map(|(address, value)| Mutation::Put {
                address: address.clone(),
                value: Secret::held(value),
            })
            .collect(),
    );
    c.predicates = addresses
        .into_iter()
        .map(|address| Predicate {
            address,
            expected: ExpectedValue::Absent,
        })
        .collect();
    c.result = Secret::held(Vec::new());
    prepare(c)
}
/// The slot a test operation travels on, as core would send it: an initialization is
/// self-fenced; every other op keys its own slot at seq 1, so a resend of the same op
/// replays and another body at that op is OPID_CONFLICT.
fn slot_for(backend: &OwnBackend, c: &PreparedCandidate<Own>) -> CommitSlot {
    if control::initialization(c.candidate(), backend.info().dataset) {
        CommitSlot::decode(p::SLOT_SELF_FENCED, 0)
    } else {
        let op = c.candidate().id.operation;
        CommitSlot::decode(u32::from(u16::from_le_bytes([op[0], op[1]])), 1)
    }
    .unwrap()
}
fn apply(server: &mut Server, backend: &OwnBackend, c: &PreparedCandidate<Own>) -> Vec<Vec<u8>> {
    apply_at(server, backend, c, slot_for(backend, c))
}
fn apply_at(
    server: &mut Server,
    backend: &OwnBackend,
    c: &PreparedCandidate<Own>,
    slot: CommitSlot,
) -> Vec<Vec<u8>> {
    server.eval(
        COMMIT,
        &backend.commit_args(c, backend.info(), slot).unwrap(),
    )
}
/// The writer's slot-row hash (STORE-TRANSACTIONS §2.6 valkey).
fn slot_hash(base: &str, writer: [u8; 16]) -> String {
    format!("{base}s:{}", hex(&writer))
}
/// The key a host-side caller sends: self-fenced when the candidate proves it,
/// otherwise the op's own slot at seq 1 (the same rule as [`slot_for`]).
fn host_key(c: &p::PreparedCandidate) -> p::CommitKey {
    match p::SelfFenced::check(c) {
        Ok(proof) => p::CommitKey::self_fenced(&proof),
        Err(_) => {
            let op = c.candidate().id.operation;
            cases::slot(u32::from(u16::from_le_bytes([op[0], op[1]])), 1)
        }
    }
}
fn at(key: &[u8]) -> Address {
    Address {
        namespace: [7; 16],
        key: key.to_vec(),
    }
}
fn put(key: &[u8], value: &[u8]) -> Mutation<Own> {
    Mutation::Put {
        address: at(key),
        value: Secret::held(value.to_vec()),
    }
}

#[test]
fn v4_settings_require_explicit_resource_and_durability_admission() {
    assert!(OwnBackend::validate(br#"{"url":"redis://localhost"}"#).is_err());
    assert!(OwnBackend::validate(
        br#"{"url":"redis://localhost","input_budget":16777216,"durability":"ephemeral"}"#
    )
    .is_ok());
    assert!(OwnBackend::validate(
        br#"{"url":"redis://localhost","input_budget":16777216,"durability":"quorum"}"#
    )
    .is_err());
    assert!(OwnBackend::validate(
        br#"{"url":"redis://localhost","input_budget":0,"durability":"local"}"#
    )
    .is_err());
}
#[test]
fn v4_physical_addresses_are_binary_injective_and_same_slot() {
    let info = backend().info();
    let base = prefix(info);
    assert!(base.contains(&format!("{{{}}}", hex(&info.dataset.0))));
    assert_ne!(
        record(&base, [1; 16], b"a:b"),
        record(&base, [2; 16], b"a:b")
    );
    assert!(record(&base, [1; 16], b"\0\xff").ends_with(":00ff"));
    assert_eq!(u64bytes(&u64::MAX.to_le_bytes()), Ok(u64::MAX));
    let mut invalid = &b"\x04\0\0\0ab"[..];
    assert_eq!(framed(&mut invalid), Err(Failure::Corrupt));
}

#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_atomic_slot_rows_fences_ranges_scans_and_bootstrap() {
    let mut s = Server::start();
    let b = backend();
    let info = b.info();
    let base = prefix(info);
    // Legacy data, including an old schema marker, forbids initializing metadata.
    s.set("busbar:schema", b"9");
    assert_eq!(
        s.eval(CONNECT, &[persistent(info), base.as_bytes().to_vec()])[0],
        b"refused"
    );
    assert_eq!(s.get(META), None);
    s.del("busbar:schema");
    let first = s.eval(CONNECT, &[persistent(info), base.as_bytes().to_vec()]);
    assert_eq!(first[1], persistent(info));
    let different = backend().info();
    assert_eq!(
        s.eval(
            CONNECT,
            &[persistent(different), prefix(different).into_bytes()]
        )[1],
        persistent(info)
    );
    let initial = bootstrap(&b);
    let saved = apply(&mut s, &b, &initial);
    assert_eq!(saved[0], b"applied");
    let nsgen = record(&base, control::GENERATION_NAMESPACE.0, &[7; 16]);
    let c = prepare(candidate(
        &b,
        3,
        vec![
            put(b"a\0", b"secret"),
            put(b"a\xff", b""),
            put(b"abc", b"other"),
        ],
    ));
    let answer = apply(&mut s, &b, &c);
    assert_eq!(answer[0], b"applied");
    assert_eq!(
        s.get(&record(&base, [7; 16], b"a\0")),
        Some(b"\x01secret".to_vec())
    );
    assert_eq!(
        s.get(&nsgen),
        Some([vec![1], 1_u64.to_le_bytes().to_vec()].concat())
    );
    // The slot row is 'BVS1' || seq LE8 || fp32 || verdict u8 || observed LE8, in the
    // writer's hash under the dataset tag; no per-request key and no result echo.
    assert_eq!(answer.len(), 2);
    let row = |s: &mut Server, op: u8| -> Option<Vec<u8>> {
        redis::cmd("HGET")
            .arg(slot_hash(&base, [2; 16]))
            .arg(u16::from_le_bytes([op, op]).to_string())
            .query(&mut s.conn)
            .unwrap()
    };
    assert_eq!(
        row(&mut s, 3),
        Some(
            [
                &b"BVS1"[..],
                &1_u64.to_le_bytes()[..],
                &c.fingerprint()[..],
                &[1_u8][..],
                &answer[1][..],
            ]
            .concat()
        )
    );
    // The Lua-built bytes are exactly the SDK's packed slot row.
    let packed = row(&mut s, 3).unwrap();
    let decoded = SlotRow::decode_packed(&packed).unwrap();
    assert_eq!(
        decoded,
        SlotRow {
            seq: 1,
            fp: c.fingerprint(),
            verdict: Verdict::Applied,
            observed: u64bytes(&answer[1]).unwrap(),
        }
    );
    assert_eq!(packed, decoded.encode_packed());
    assert_eq!(
        s.get(&format!("{base}o:{}:{}", hex(&[2; 16]), hex(&[3; 16]))),
        None
    );
    // Exact replay returns the original observation and never advances generation.
    assert_eq!(apply(&mut s, &b, &c), answer);
    let conflicting = prepare(candidate(&b, 3, vec![put(b"x", b"different")]));
    assert_eq!(apply(&mut s, &b, &conflicting)[0], b"opconflict");
    assert_eq!(s.get(&record(&base, [7; 16], b"x")), None);
    // A lower sequence on the same slot is STALE and writes nothing.
    assert_eq!(
        apply_at(&mut s, &b, &c, CommitSlot::decode(771, 2).unwrap())[0],
        b"applied"
    );
    assert_eq!(
        apply_at(&mut s, &b, &c, CommitSlot::decode(771, 1).unwrap())[0],
        b"stale"
    );
    let scanargs = vec![
        persistent(info),
        base.as_bytes().to_vec(),
        nsgen.as_bytes().to_vec(),
        Vec::new(),
        b"0".to_vec(),
        Vec::new(),
        b"1".to_vec(),
        b"100".to_vec(),
        record_prefix(&base, [7; 16]).into_bytes(),
        hex(b"a").into_bytes(),
        b"0".to_vec(),
    ];
    let page = s.eval(SCAN, &scanargs);
    assert_eq!(page[0], b"page");
    assert_eq!(page[3], b"a\0");
    assert_eq!(page[4], b"1");
    let mut next = scanargs.clone();
    next[3] = page[1].clone();
    next[5] = hex(&page[3]).into_bytes();
    next[10] = b"1".to_vec();
    let second = s.eval(SCAN, &next);
    assert_eq!(second[3], b"abc");
    let mut fail = candidate(&b, 4, vec![put(b"z", b"must not publish")]);
    fail.predicates.push(Predicate {
        address: at(b"a\0"),
        expected: ExpectedValue::Exact(Secret::held(b"wrong".to_vec())),
    });
    let fail = prepare(fail);
    let conflict = apply(&mut s, &b, &fail);
    assert_eq!(conflict[0], b"condition");
    assert_eq!(s.get(&record(&base, [7; 16], b"z")), None);
    // Conflicts are recorded and replay their original observation.
    let recorded = SlotRow::decode_packed(&row(&mut s, 4).unwrap()).unwrap();
    assert_eq!(recorded.verdict, Verdict::Conflict);
    assert_eq!(row(&mut s, 4).unwrap(), recorded.encode_packed());
    assert_eq!(apply(&mut s, &b, &fail), conflict);
    let mut timed = candidate(&b, 5, vec![put(b"time", b"no")]);
    timed.time = Some(TimeGuard {
        not_before: None,
        before: Some(1),
    });
    let timed = prepare(timed);
    let late = apply(&mut s, &b, &timed);
    assert_eq!(late[0], b"time");
    let recorded = SlotRow::decode_packed(&row(&mut s, 5).unwrap()).unwrap();
    assert_eq!(recorded.verdict, Verdict::TimeGuard);
    assert_eq!(row(&mut s, 5).unwrap(), recorded.encode_packed());
    assert_eq!(apply(&mut s, &b, &timed), late);
    // Range matching uses exact raw length, is atomic, and scrubs the old secret at the same address.
    let deleted = prepare(candidate(
        &b,
        6,
        vec![Mutation::DeleteRange {
            namespace: NamespaceId([7; 16]),
            prefix: b"a".to_vec(),
            exact_key_length: 2,
        }],
    ));
    assert_eq!(apply(&mut s, &b, &deleted)[0], b"applied");
    assert_eq!(s.get(&record(&base, [7; 16], b"a\0")), Some(vec![0]));
    assert_eq!(
        s.get(&record(&base, [7; 16], b"abc")),
        Some(b"\x01other".to_vec())
    );
    assert_eq!(s.eval(SCAN, &next)[0], b"stale");
    // Generation arithmetic preserves all u64 bits and refuses overflow before effects.
    s.set(
        &nsgen,
        &[vec![1], (u64::MAX - 1).to_le_bytes().to_vec()].concat(),
    );
    assert_eq!(
        apply(
            &mut s,
            &b,
            &prepare(candidate(&b, 7, vec![put(b"max", b"yes")]))
        )[0],
        b"applied"
    );
    assert_eq!(
        s.get(&nsgen),
        Some([vec![1], u64::MAX.to_le_bytes().to_vec()].concat())
    );
    assert_eq!(
        apply(
            &mut s,
            &b,
            &prepare(candidate(&b, 8, vec![put(b"overflow", b"no")]))
        )[0],
        b"refused"
    );
    assert_eq!(s.get(&record(&base, [7; 16], b"overflow")), None);
    // Stored malformed authority never degrades into a missing grant.
    let writer = record(&base, control::NAMESPACE.0, &control::writer_key([2; 16]));
    s.set(&writer, b"\x01bad");
    assert_eq!(
        apply(
            &mut s,
            &b,
            &prepare(candidate(&b, 9, vec![put(b"bad", b"no")]))
        )[0],
        b"corrupt"
    );
    let closed = control::Writer {
        retired_through: 1,
        admitted_through: 1,
    }
    .encode()
    .unwrap();
    s.set(&writer, &[vec![1], closed.to_vec()].concat());
    assert_eq!(
        apply_at(&mut s, &b, &c, CommitSlot::decode(771, 2).unwrap()),
        answer_at(&mut s, &b, &c)
    ); // the slot row precedes retirement
    assert_eq!(
        apply(
            &mut s,
            &b,
            &prepare(candidate(&b, 10, vec![put(b"closed", b"no")]))
        )[0],
        b"fenced"
    );
    assert_eq!(row(&mut s, 10), None, "a FENCED send records nothing");
    s.del(&record(&base, control::NAMESPACE.0, control::DATASET_KEY));
    // Slot rows alone keep the dataset non-empty: a re-initialization is FENCED.
    assert_eq!(apply(&mut s, &b, &bootstrap(&b))[0], b"fenced");
}
/// The recorded answer of `c`'s latest send on slot 771 (its seq-2 row).
fn answer_at(s: &mut Server, b: &OwnBackend, c: &PreparedCandidate<Own>) -> Vec<Vec<u8>> {
    let raw: Vec<u8> = redis::cmd("HGET")
        .arg(slot_hash(&prefix(b.info()), c.candidate().id.writer))
        .arg("771")
        .query(&mut s.conn)
        .unwrap();
    let row = SlotRow::decode_packed(&raw).unwrap();
    assert_eq!(row.verdict, Verdict::Applied);
    vec![b"applied".to_vec(), row.observed.to_le_bytes().to_vec()]
}

#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_decodes_exact_control_formats_and_closure_deletes_slot_rows() {
    let mut s = Server::start();
    let b = backend();
    let info = b.info();
    let base = prefix(info);
    s.eval(CONNECT, &[persistent(info), base.as_bytes().to_vec()]);
    let dataset = control::Dataset {
        id: info.dataset,
        writer_epoch: u64::MAX,
    }
    .encode()
    .unwrap();
    let writer = control::Writer {
        retired_through: u64::MAX - 1,
        admitted_through: u64::MAX,
    }
    .encode()
    .unwrap();
    let check =
        "return {(dataset(ARGV[1],ARGV[2]) and 'yes' or 'no'),(writer(ARGV[3]) and 'yes' or 'no')}";
    assert_eq!(
        s.eval(
            check,
            &[dataset.to_vec(), info.dataset.0.to_vec(), writer.to_vec()]
        ),
        vec![b"yes".to_vec(), b"yes".to_vec()]
    );
    for length in 0..32 {
        assert_eq!(
            s.eval(
                check,
                &[
                    dataset[..length].to_vec(),
                    info.dataset.0.to_vec(),
                    writer[..length.min(23)].to_vec()
                ]
            ),
            vec![b"no".to_vec(), b"no".to_vec()]
        );
    }
    for index in 4..8 {
        let mut bad = dataset;
        bad[index] = 1;
        let mut badwriter = writer;
        badwriter[index] = 1;
        assert_eq!(
            s.eval(
                check,
                &[bad.to_vec(), info.dataset.0.to_vec(), badwriter.to_vec()]
            ),
            vec![b"no".to_vec(), b"no".to_vec()]
        );
    }
    let high = 9007199254740993_u64.to_le_bytes();
    let low = 9007199254740992_u64.to_le_bytes();
    assert_eq!(
        s.eval(
            "return {tostring(cmp(ARGV[1],ARGV[2])),inc(ARGV[2]),dec64('18446744073709551615')}",
            &[high.to_vec(), low.to_vec()]
        ),
        vec![
            b"1".to_vec(),
            high.to_vec(),
            u64::MAX.to_le_bytes().to_vec()
        ]
    );
    assert_eq!(apply(&mut s, &b, &bootstrap(&b))[0], b"applied");
    let root = record(&base, control::NAMESPACE.0, control::DATASET_KEY);
    let writerkey = record(&base, control::NAMESPACE.0, &control::writer_key([2; 16]));
    let w = control::Writer {
        retired_through: 1,
        admitted_through: 2,
    }
    .encode()
    .unwrap();
    s.set(&writerkey, &[vec![1], w.to_vec()].concat());
    let original = prepare(candidate(&b, 30, vec![put(b"old", b"no")]));
    assert_eq!(apply(&mut s, &b, &original)[0], b"fenced");
    let hlen = |s: &mut Server, writer: [u8; 16]| -> usize {
        redis::cmd("HLEN")
            .arg(slot_hash(&base, writer))
            .query(&mut s.conn)
            .unwrap()
    };
    // The self-fenced bootstrap and the FENCED send hold no row; an epoch-2 op does.
    assert_eq!(hlen(&mut s, [2; 16]), 0);
    let mut c = candidate(&b, 31, vec![put(b"active", b"yes")]);
    c.id.execution_epoch = 2;
    let c = prepare(c);
    assert_eq!(apply(&mut s, &b, &c)[0], b"applied");
    assert_eq!(hlen(&mut s, [2; 16]), 1);
    // A partial epoch roll keeps the rows (the active op still replays).
    let roll = control::Writer {
        retired_through: 1,
        admitted_through: 3,
    }
    .encode()
    .unwrap();
    let transition = |op: u8, old: &[u8], next: &[u8]| {
        let mut t = candidate(
            &b,
            op,
            vec![Mutation::Put {
                address: Address {
                    namespace: control::NAMESPACE.0,
                    key: control::writer_key([2; 16]).to_vec(),
                },
                value: Secret::held(next.to_vec()),
            }],
        );
        t.id.execution_epoch = 2;
        t.predicates.push(Predicate {
            address: Address {
                namespace: control::NAMESPACE.0,
                key: control::writer_key([2; 16]).to_vec(),
            },
            expected: ExpectedValue::Exact(Secret::held(old.to_vec())),
        });
        prepare(t)
    };
    let rolled = transition(32, &w, &roll);
    assert_eq!(
        apply_at(
            &mut s,
            &b,
            &rolled,
            CommitSlot::decode(p::SLOT_SELF_FENCED, 0).unwrap()
        )[0],
        b"applied"
    );
    assert_eq!(hlen(&mut s, [2; 16]), 1);
    assert_eq!(apply(&mut s, &b, &c)[0], b"applied");
    // A closing writer row deletes every slot row of that writer in the same script.
    let closed = control::Writer {
        retired_through: 3,
        admitted_through: 3,
    }
    .encode()
    .unwrap();
    // The closing commit is itself slotted by the writer: its own row goes too.
    let close = transition(33, &roll, &closed);
    assert_eq!(apply(&mut s, &b, &close)[0], b"applied");
    assert_eq!(hlen(&mut s, [2; 16]), 0);
    assert_eq!(
        redis::cmd("EXISTS")
            .arg(slot_hash(&base, [2; 16]))
            .query::<u64>(&mut s.conn)
            .unwrap(),
        0
    );
    // The late copy of the active op is FENCED and applies nothing.
    assert_eq!(apply(&mut s, &b, &c)[0], b"fenced");
    // A re-initialization stays fenced; a missing root never reinitializes.
    assert_eq!(apply(&mut s, &b, &bootstrap(&b))[0], b"fenced");
    s.del(&root);
    assert_eq!(apply(&mut s, &b, &original)[0], b"fenced");
}

use crate::tests::valkey_io;

#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_door_uses_host_connections_and_returns_persistent_metadata() {
    use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
    use busbar_plugin_loader::dispatch::{
        load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
    };
    use busbar_plugin_loader::store_v4::{Limits, LoadedPersistence};
    let mut server = Server::start();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dispatcher=Arc::new(Dispatcher::new(DispatchConfig::default(), busbar_contract::services::test_caller_binding()));
        let conns=valkey_io::host(dispatcher.conn_waker(),busbar_contract::transport::EgressTrust::default());
        let open=||{
            let row=LinkedRow::of_kind::<StoreV4>(super::door as busbar_contract::abi::mechanism::door::DoorFn).unwrap();
            load_linked::<StoreV4>(&row,Bind{instance:Arc::from("valkey-v4-disposable"),max_inflight_cap:64,sink:Arc::new(NoSink),dispatcher:dispatcher.adopter(),conns:ConnTable::Host(busbar_contract::conn::admissions::AdmissionAuthority::issue(&busbar_contract::caps::KernelSeal::acquire_for_kernel(), conns.clone(), busbar_contract::secret_ref::Sugars::default()))}).unwrap()
        };
        let bytes=serde_json::to_vec(&serde_json::json!({"url":format!("redis://127.0.0.1:{}",server.port),"input_budget":67108864,"durability":"ephemeral"})).unwrap();
        let limits=||Limits{descriptor_bytes:1<<20,output_items:1<<20,output_bytes:1<<24,decode_bytes:1<<25};
        let local_bytes=serde_json::to_vec(&serde_json::json!({"url":format!("redis://127.0.0.1:{}",server.port),"input_budget":67108864,"durability":"local"})).unwrap();
        assert!(LoadedPersistence::open(open(),dispatcher.clone(),&local_bytes,limits()).await.is_err());
        assert_eq!(server.get(META),None); // Failed durability admission writes nothing.
        let store=LoadedPersistence::open(open(),dispatcher.clone(),&bytes,limits()).await.unwrap();
        let info=store.info();let clock=store.clock(info.dataset).await.unwrap();assert_eq!(clock.authority,info.clock_authority);
        let again=LoadedPersistence::open(open(),dispatcher.clone(),&bytes,limits()).await.unwrap();assert_eq!(again.info(),info);
        let addresses=[Address{namespace:control::NAMESPACE.0,key:control::DATASET_KEY.to_vec()},Address{namespace:control::NAMESPACE.0,key:control::writer_key([2;16]).to_vec()}];
        let values=[control::Dataset{id:info.dataset,writer_epoch:1}.encode().unwrap().to_vec(),control::Writer{retired_through:0,admitted_through:1}.encode().unwrap().to_vec()];
        let id=AttemptId{dataset:info.dataset,writer:[2;16],operation:[1;16],writer_epoch:1,execution_epoch:1};
        let initial=p::Candidate{id,codec:p::CANDIDATE_VERSION,predicates:addresses.iter().map(|a|Predicate{address:a.clone(),expected:ExpectedValue::Absent}).collect(),mutations:addresses.into_iter().zip(values).map(|(address,value)|Mutation::Put{address,value:Secret::new(value)}).collect(),time:None,result:Secret::new(Vec::new())};
        let initial=PreparedCandidate::new(initial).unwrap();let key=host_key(&initial);
        assert!(key.is_self_fenced());
        assert!(matches!(store.commit(initial,key).await.unwrap(),Decision::Applied(_)));
        let c=p::Candidate{id:AttemptId{operation:[3;16],..id},codec:p::CANDIDATE_VERSION,predicates:Vec::new(),mutations:vec![Mutation::Put{address:at(b"host"),value:Secret::new(b"through connector".to_vec())}],time:None,result:Secret::new(b"result".to_vec())};
        let c=PreparedCandidate::new(c).unwrap();
        assert!(matches!(store.commit(c.clone(),host_key(&c)).await.unwrap(),Decision::Applied(_)));
        assert!(matches!(store.commit(c.clone(),host_key(&c)).await.unwrap(),Decision::Applied(_)));
        let read=store.read(Arc::new(p::Read{dataset:info.dataset,addresses:vec![at(b"host"),at(b"absent")],time:None})).await.unwrap();
        assert!(matches!(read,ReadResult::Values{values,..} if values.len()==2 && values[0].is_some() && values[1].is_none()));
        let scan=store.scan(Arc::new(p::Scan{dataset:info.dataset,namespace:NamespaceId([7;16]),prefix:Vec::new(),after:None,generation:None,allow_change:false,max_items:10,max_bytes:1024})).await.unwrap();
        assert_eq!(scan.rows.len(),1);assert_eq!(scan.rows[0].0.key,b"host");assert_eq!(scan.generation,1);assert!(scan.next.is_none());
        assert_eq!(server.get(&record(&prefix(info),[7;16],b"host")),Some(b"\x01through connector".to_vec()));
        let timed=store.read(Arc::new(p::Read{dataset:info.dataset,addresses:Vec::new(),time:Some(TimeGuard{not_before:None,before:Some(1)})})).await.unwrap();
        assert!(matches!(timed,ReadResult::TimeGuardFailed{..}));
        for (key,value) in [("appendfsync","always"),("no-appendfsync-on-rewrite","no"),("appendonly","yes")] {
            let _:()=redis::cmd("CONFIG").arg("SET").arg(key).arg(value).query(&mut server.conn).unwrap();
        }
        let local=LoadedPersistence::open(open(),dispatcher.clone(),&local_bytes,limits()).await.unwrap();
        assert_eq!(local.info().durability,Durability::Local);
        assert_eq!(local.info().dataset,info.dataset);

    });
}

/// `calls=` of one `INFO commandstats` row (0 when the command has not run yet).
fn command_calls(server: &mut Server, command: &str) -> u64 {
    let info: String = redis::cmd("INFO")
        .arg("commandstats")
        .query(&mut server.conn)
        .unwrap();
    let row = format!("cmdstat_{command}:");
    info.lines()
        .find_map(|line| line.strip_prefix(row.as_str()))
        .and_then(|fields| fields.split(',').next())
        .and_then(|calls| calls.strip_prefix("calls="))
        .map_or(0, |n| n.parse().unwrap())
}

/// WASTE-STORES W17 (test 8): every op sends `EVALSHA` of a script loaded once per process, never
/// the 3.5-9.3 KB script body with `EVAL`. After `SCRIPT FLUSH` one `SCRIPT LOAD` restores it.
#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_ops_send_script_hashes_not_script_bodies() {
    use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
    use busbar_plugin_loader::dispatch::{
        load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
    };
    use busbar_plugin_loader::store_v4::{Limits, LoadedPersistence};
    let mut server = Server::start();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dispatcher = Arc::new(Dispatcher::new(
            DispatchConfig::default(),
            busbar_contract::services::test_caller_binding(),
        ));
        let conns = valkey_io::host(
            dispatcher.conn_waker(),
            busbar_contract::transport::EgressTrust::default(),
        );
        let row = LinkedRow::of_kind::<StoreV4>(
            super::door as busbar_contract::abi::mechanism::door::DoorFn,
        )
        .unwrap();
        let loaded = load_linked::<StoreV4>(
            &row,
            Bind {
                instance: Arc::from("valkey-v4-script-hashes"),
                max_inflight_cap: 64,
                sink: Arc::new(NoSink),
                dispatcher: dispatcher.adopter(),
                conns: ConnTable::Host(
                    busbar_contract::conn::admissions::AdmissionAuthority::issue(
                        &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
                        conns.clone(),
                        busbar_contract::secret_ref::Sugars::default(),
                    ),
                ),
            },
        )
        .unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "url": format!("redis://127.0.0.1:{}", server.port),
            "input_budget": 67108864,
            "durability": "ephemeral"
        }))
        .unwrap();
        let limits = Limits {
            descriptor_bytes: 1 << 20,
            output_items: 1 << 20,
            output_bytes: 1 << 24,
            decode_bytes: 1 << 25,
        };
        let store = LoadedPersistence::open(loaded, dispatcher.clone(), &bytes, limits)
            .await
            .unwrap();
        let info = store.info();
        let addresses = [
            Address {
                namespace: control::NAMESPACE.0,
                key: control::DATASET_KEY.to_vec(),
            },
            Address {
                namespace: control::NAMESPACE.0,
                key: control::writer_key([2; 16]).to_vec(),
            },
        ];
        let values = [
            control::Dataset {
                id: info.dataset,
                writer_epoch: 1,
            }
            .encode()
            .unwrap()
            .to_vec(),
            control::Writer {
                retired_through: 0,
                admitted_through: 1,
            }
            .encode()
            .unwrap()
            .to_vec(),
        ];
        let id = AttemptId {
            dataset: info.dataset,
            writer: [2; 16],
            operation: [1; 16],
            writer_epoch: 1,
            execution_epoch: 1,
        };
        let initial = p::Candidate {
            id,
            codec: p::CANDIDATE_VERSION,
            predicates: addresses
                .iter()
                .map(|a| Predicate {
                    address: a.clone(),
                    expected: ExpectedValue::Absent,
                })
                .collect(),
            mutations: addresses
                .into_iter()
                .zip(values)
                .map(|(address, value)| Mutation::Put {
                    address,
                    value: Secret::new(value),
                })
                .collect(),
            time: None,
            result: Secret::new(Vec::new()),
        };
        assert!(matches!(
            store
                .commit(PreparedCandidate::new(initial).unwrap())
                .await
                .unwrap(),
            Decision::Applied(_)
        ));
        let commit = |op: u8| {
            PreparedCandidate::new(p::Candidate {
                id: AttemptId {
                    operation: [op; 16],
                    ..id
                },
                codec: p::CANDIDATE_VERSION,
                predicates: Vec::new(),
                mutations: vec![Mutation::Put {
                    address: at(&[op]),
                    value: Secret::new(b"v".to_vec()),
                }],
                time: None,
                result: Secret::new(Vec::new()),
            })
            .unwrap()
        };
        let read = || {
            Arc::new(p::Read {
                dataset: info.dataset,
                addresses: vec![at(&[3])],
                time: None,
            })
        };
        let scan = || {
            Arc::new(p::Scan {
                dataset: info.dataset,
                namespace: NamespaceId([7; 16]),
                prefix: Vec::new(),
                after: None,
                generation: None,
                allow_change: false,
                max_items: 10,
                max_bytes: 1024,
            })
        };
        // Warm every op's script once.
        assert!(matches!(
            store.commit(commit(2)).await.unwrap(),
            Decision::Applied(_)
        ));
        store.read(read()).await.unwrap();
        store.scan(scan()).await.unwrap();
        let (eval, evalsha) = (
            command_calls(&mut server, "eval"),
            command_calls(&mut server, "evalsha"),
        );
        for op in 3..13 {
            assert!(matches!(
                store.commit(commit(op)).await.unwrap(),
                Decision::Applied(_)
            ));
            store.read(read()).await.unwrap();
            store.scan(scan()).await.unwrap();
        }
        assert_eq!(
            command_calls(&mut server, "eval") - eval,
            0,
            "no op may send a script body"
        );
        assert_eq!(
            command_calls(&mut server, "evalsha") - evalsha,
            30,
            "each of 10 commits, reads and scans is exactly one EVALSHA"
        );
        let _: () = redis::cmd("SCRIPT")
            .arg("FLUSH")
            .query(&mut server.conn)
            .unwrap();
        let load = command_calls(&mut server, "script|load");
        assert!(matches!(
            store.commit(commit(13)).await.unwrap(),
            Decision::Applied(_)
        ));
        assert_eq!(
            command_calls(&mut server, "script|load") - load,
            1,
            "a flushed script is loaded again once"
        );
        assert_eq!(command_calls(&mut server, "eval") - eval, 0);
    });
}

#[test]
#[ignore = "large admitted-range witness; isolated Valkey and explicit task tmp required"]
fn v4_real_server_legacy_ceiling_range_uses_one_native_mset() {
    let mut s = Server::start();
    let b = backend();
    let info = b.info();
    let base = prefix(info);
    s.eval(CONNECT, &[persistent(info), base.as_bytes().to_vec()]);
    assert_eq!(apply(&mut s, &b, &bootstrap(&b))[0], b"applied");
    // The exact legacy 16-MiB transaction admits 838856 four-byte deletion keys.
    // Exercise this implementation's entire discovery/validation/publication path,
    // including generation and receipt metadata, without a new cardinality cap.
    const COUNT: u32 = 838856;
    for first in (0..COUNT).step_by(10000) {
        let mut batch = redis::pipe();
        for key in first..(first + 10000).min(COUNT) {
            batch
                .cmd("SET")
                .arg(record(&base, [7; 16], &key.to_be_bytes()))
                .arg(b"\x01old secret")
                .ignore();
        }
        let _: () = batch.query(&mut s.conn).unwrap();
    }
    let c = prepare(candidate(
        &b,
        40,
        vec![Mutation::DeleteRange {
            namespace: NamespaceId([7; 16]),
            prefix: Vec::new(),
            exact_key_length: 4,
        }],
    ));
    let applied = apply(&mut s, &b, &c);
    assert_eq!(applied[0], b"applied");
    assert_eq!(
        s.get(&record(&base, [7; 16], &0_u32.to_be_bytes())),
        Some(vec![0])
    );
    assert_eq!(
        s.get(&record(&base, [7; 16], &(COUNT - 1).to_be_bytes())),
        Some(vec![0])
    );
    assert_eq!(apply(&mut s, &b, &c), applied);
    assert_eq!(
        s.get(&record(&base, control::GENERATION_NAMESPACE.0, &[7; 16])),
        Some([vec![1], 1_u64.to_le_bytes().to_vec()].concat())
    );
}

#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_lost_reply_replays_slot_row_after_expiry_and_preparation_error_publishes_nothing()
{
    let mut s = Server::start();
    let b = backend();
    let info = b.info();
    let base = prefix(info);
    s.eval(CONNECT, &[persistent(info), base.as_bytes().to_vec()]);
    apply(&mut s, &b, &bootstrap(&b));
    let (seconds, _): (u64, u64) = redis::cmd("TIME").query(&mut s.conn).unwrap();
    let mut c = candidate(&b, 50, vec![put(b"lost reply", b"once")]);
    c.time = Some(TimeGuard {
        not_before: None,
        before: Some(seconds + 2),
    });
    let c = prepare(c);
    let args = b.commit_args(&c, info, slot_for(&b, &c)).unwrap();
    let mut command = redis::cmd("EVAL");
    command
        .arg(format!("{COMMON}\n{COMMIT}"))
        .arg(1)
        .arg(META)
        .arg(&*args);
    let client = redis::Client::open(format!("redis://127.0.0.1:{}", s.port)).unwrap();
    let mut dropped = client.get_connection().unwrap();
    dropped
        .send_packed_command(&command.get_packed_command())
        .unwrap();
    drop(dropped); // The caller has relinquished its reply; no rollback is inferred.
    let rows = slot_hash(&base, [2; 16]);
    let field = u16::from_le_bytes([50, 50]).to_string();
    let deadline = Instant::now() + std::time::Duration::from_secs(1);
    let original = loop {
        let row: Option<Vec<u8>> = redis::cmd("HGET")
            .arg(&rows)
            .arg(&field)
            .query(&mut s.conn)
            .unwrap();
        if let Some(r) = row {
            break r;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    loop {
        let (now, _): (u64, u64) = redis::cmd("TIME").query(&mut s.conn).unwrap();
        if now >= seconds + 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let replay = apply(&mut s, &b, &c);
    assert_eq!(replay[0], b"applied");
    assert_eq!(
        u64bytes(&replay[1]).unwrap(),
        SlotRow::decode_packed(&original).unwrap().observed
    );
    assert_eq!(replay.len(), 2, "results are never echoed");
    assert_eq!(
        s.get(&record(&base, control::GENERATION_NAMESPACE.0, &[7; 16])),
        Some([vec![1], 1_u64.to_le_bytes().to_vec()].concat())
    );
    let bad = record(&base, [7; 16], b"wrong type");
    let _: () = redis::cmd("LPUSH")
        .arg(&bad)
        .arg("list")
        .query(&mut s.conn)
        .unwrap();
    let request = prepare(candidate(
        &b,
        51,
        vec![
            put(b"first prepared", b"never"),
            put(b"wrong type", b"never"),
        ],
    ));
    let args = b
        .commit_args(&request, info, slot_for(&b, &request))
        .unwrap();
    let refused: redis::RedisResult<redis::Value> = redis::cmd("EVAL")
        .arg(format!("{COMMON}\n{COMMIT}"))
        .arg(1)
        .arg(META)
        .arg(&*args)
        .query(&mut s.conn);
    assert!(refused.unwrap_err().to_string().contains("V4_CORRUPT"));
    assert_eq!(s.get(&record(&base, [7; 16], b"first prepared")), None);
    let row: Option<Vec<u8>> = redis::cmd("HGET")
        .arg(std::str::from_utf8(&args[3]).unwrap())
        .arg(u16::from_le_bytes([51, 51]).to_string())
        .query(&mut s.conn)
        .unwrap();
    assert_eq!(row, None);
}

#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_control_changes_require_predicates_and_monotonic_fences() {
    let mut s = Server::start();
    let b = backend();
    let info = b.info();
    let base = prefix(info);
    s.eval(CONNECT, &[persistent(info), base.as_bytes().to_vec()]);
    apply(&mut s, &b, &bootstrap(&b));
    let target = Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key([4; 16]).to_vec(),
    };
    let initial = control::Writer {
        retired_through: 0,
        admitted_through: 1,
    }
    .encode()
    .unwrap();
    let change = |op: u8, old: Option<&[u8]>, next: &[u8]| {
        let mut c = candidate(
            &b,
            op,
            vec![Mutation::Put {
                address: target.clone(),
                value: Secret::held(next.to_vec()),
            }],
        );
        c.predicates.push(Predicate {
            address: target.clone(),
            expected: match old {
                Some(v) => ExpectedValue::Exact(Secret::held(v.to_vec())),
                None => ExpectedValue::Absent,
            },
        });
        prepare(c)
    };
    let unguarded = prepare(candidate(
        &b,
        60,
        vec![Mutation::Put {
            address: target.clone(),
            value: Secret::held(initial.to_vec()),
        }],
    ));
    assert_eq!(apply(&mut s, &b, &unguarded)[0], b"refused");
    assert_eq!(
        apply(&mut s, &b, &change(61, None, &initial))[0],
        b"applied"
    );
    let high = control::Writer {
        retired_through: 9007199254740993,
        admitted_through: u64::MAX,
    }
    .encode()
    .unwrap();
    assert_eq!(
        apply(&mut s, &b, &change(62, Some(&initial), &high))[0],
        b"applied"
    );
    let backwards = control::Writer {
        retired_through: 9007199254740992,
        admitted_through: u64::MAX,
    }
    .encode()
    .unwrap();
    assert_eq!(
        apply(&mut s, &b, &change(63, Some(&high), &backwards))[0],
        b"refused"
    );
    assert_eq!(
        apply(&mut s, &b, &change(64, Some(&high), b"bad"))[0],
        b"refused"
    );
    for (op, mutation) in [
        (65, Mutation::Delete(target.clone())),
        (
            66,
            Mutation::DeleteRange {
                namespace: control::NAMESPACE,
                prefix: Vec::new(),
                exact_key_length: 17,
            },
        ),
        (
            67,
            Mutation::Put {
                address: Address {
                    namespace: control::GENERATION_NAMESPACE.0,
                    key: [7; 16].to_vec(),
                },
                value: Secret::held(1_u64.to_le_bytes().to_vec()),
            },
        ),
    ] {
        assert_eq!(
            apply(&mut s, &b, &prepare(candidate(&b, op, vec![mutation])))[0],
            b"refused"
        );
    }
    assert_eq!(
        s.get(&record(&base, control::NAMESPACE.0, &target.key)),
        Some([vec![1], high.to_vec()].concat())
    );
}

#[test]
#[ignore = "isolated native automatic bootstrap; explicit task tmp/server required"]
fn native_bootstrap_scoped_account_captures_pages_and_denies_old_reconnect() {
    native_bootstrap_lifecycle(false, false, false);
}

#[test]
#[ignore = "isolated native crash-resume lifecycle; explicit task tmp/server required"]
fn native_bootstrap_crash_resume_retains_snapshot_target_and_activation() {
    native_bootstrap_lifecycle(true, false, false);
}

#[test]
#[ignore = "isolated native source larger than live allocation budget; explicit task tmp/server required"]
fn native_bootstrap_source_larger_than_live_budget() {
    native_bootstrap_lifecycle(false, true, false);
}

#[test]
#[ignore = "isolated broad native fence and actual config restart; explicit task tmp/server required"]
fn native_bootstrap_broad_default_preserves_unrelated_keys_and_persistent_fence() {
    native_bootstrap_lifecycle(true, false, true);
}

fn native_bootstrap_lifecycle(resume: bool, large: bool, broad: bool) {
    use busbar_contract::persistence::lifecycle::{self as l, PreparedStore};
    let mut server = Server::start();
    server.set("busbar:schema", b"9");
    server.set("busbar:key:binary", &[0, 255, b'x']);
    if large {
        let _: () = redis::cmd("CONFIG")
            .arg("SET")
            .arg("rdbcompression")
            .arg("no")
            .query(&mut server.conn)
            .unwrap();
        for index in 0..2048 {
            server.set(
                &format!("busbar:key:large:{index}"),
                &vec![((index % 251) + 1) as u8; 4096],
            );
        }
    }
    let _: () = redis::cmd("HSET")
        .arg("busbar:meter:binary")
        .arg(&[0, 255])
        .arg(&[255, 0])
        .query(&mut server.conn)
        .unwrap();
    if broad {
        server.set("application:seed", b"unrelated original");
    }
    let original_acl = if broad {
        Some(native_acl_other_fields(&mut server.conn))
    } else {
        None
    };
    if !broad {
        let _: () = redis::cmd("ACL")
            .arg("SETUSER")
            .arg("busbar")
            .arg("on")
            .arg(">fixture")
            .arg("~busbar:*")
            .arg("+@all")
            .query(&mut server.conn)
            .unwrap();
        let _: () = redis::cmd("ACL")
            .arg("SETUSER")
            .arg("default")
            .arg("off")
            .query(&mut server.conn)
            .unwrap();
    }
    server.disconnect_admin();
    let url = if broad {
        format!("redis://127.0.0.1:{}", server.port)
    } else {
        format!("redis://busbar:fixture@127.0.0.1:{}", server.port)
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let budget=if large{2*1024*1024}else{64*1024*1024};
        let make_prepared=|| native_prepared(&url,budget);
        let mut prepared=make_prepared();
        let response=prepared.bootstrap(Arc::new(l::Request::Inspect{bounds:l::Bounds{items:1024,bytes:1<<20}})).await.unwrap();
        let l::Response::Inspected(inspected)=response.as_ref() else{panic!("inspection response")};
        assert!(matches!(inspected.state, l::InspectionState::Legacy(_)));
        assert!(inspected.capabilities.contains(&l::NativeCapability::PersistentFence));
        let response=prepared.bootstrap(Arc::new(l::Request::BeginOrResume{expected_source:inspected.source.clone().unwrap(),
            route_digest:[7;32],target_format:l::CORE_FORMAT,operation_id:[8;16]})).await.unwrap_or_else(|error|panic!("native Begin failed: {error:?}; forged={},latched={}",busbar_plugin_loader::dispatch::handle::forged(),busbar_plugin_loader::dispatch::handle::latched()));
        let l::Response::Begun(upgrade)=response.as_ref() else{panic!("begin response")};
        assert_eq!(upgrade.catalogue.len(),1);
        let mut upgrade=copy_native_upgrade(upgrade);
        drop(response);
        if resume {
            drop(prepared);
            if broad {
                let mut old=redis::Client::open(url.as_str()).unwrap().get_connection().unwrap();
                assert_native_old_writes_refused(&mut old);
                assert_native_unrelated_writes(&mut old);
                assert_eq!(native_acl_other_fields(&mut old),*original_acl.as_ref().unwrap());
                // SAVE retains fixture data; the fence itself must already have
                // persisted through the ordinary native CONFIG REWRITE path.
                let _:()=redis::cmd("SAVE").query(&mut old).unwrap();drop(old);
                server.restart_from_config();
                assert_native_old_writes_refused(&mut server.conn);
                assert_native_unrelated_writes(&mut server.conn);
                assert_eq!(native_acl_other_fields(&mut server.conn),*original_acl.as_ref().unwrap());
                assert_eq!(server.get("application:seed"),Some(b"unrelated original".to_vec()));
                server.disconnect_admin();
            }
            prepared=make_prepared();
            let response=prepared.bootstrap(Arc::new(l::Request::Inspect{bounds:l::Bounds{items:1024,bytes:1<<20}})).await.unwrap();
            let l::Response::Inspected(inspection)=response.as_ref() else{panic!("resumed inspection")};
            assert!(matches!(inspection.state, l::InspectionState::InProgress(_)));
            let response=prepared.bootstrap(Arc::new(l::Request::BeginOrResume{expected_source:inspection.source.clone().unwrap(),route_digest:[7;32],target_format:l::CORE_FORMAT,operation_id:[8;16]})).await.unwrap_or_else(|error|panic!("native Begin failed: {error:?}; forged={},latched={}",busbar_plugin_loader::dispatch::handle::forged(),busbar_plugin_loader::dispatch::handle::latched()));
            let l::Response::Begun(resumed)=response.as_ref() else{panic!("resumed upgrade")};
            assert_eq!(resumed.snapshot,upgrade.snapshot);
            assert_eq!(resumed.reference.id,upgrade.reference.id);
            assert_eq!(resumed.target,upgrade.target);
            upgrade=copy_native_upgrade(resumed);
        }
        assert_eq!(prepared.phase(),l::Phase::Upgrading);
        let expected=busbar_contract::persistence::legacy_row::encode::<Own>(&[
            busbar_contract::persistence::legacy_row::Cell::Integer(0),busbar_contract::persistence::legacy_row::Cell::Integer(1),busbar_contract::persistence::legacy_row::Cell::Integer(-1),
            busbar_contract::persistence::legacy_row::Cell::Blob(b"busbar:key:binary"),busbar_contract::persistence::legacy_row::Cell::Blob(b""),busbar_contract::persistence::legacy_row::Cell::Blob(&[0,255,b'x'])],4096).unwrap();
        let expected=Secret::new(expected.expose_own(&Own::here()).clone());
        let unrelated=busbar_contract::persistence::legacy_row::encode::<Own>(&[
            busbar_contract::persistence::legacy_row::Cell::Integer(0),busbar_contract::persistence::legacy_row::Cell::Integer(1),busbar_contract::persistence::legacy_row::Cell::Integer(-1),
            busbar_contract::persistence::legacy_row::Cell::Blob(b"application:seed"),busbar_contract::persistence::legacy_row::Cell::Blob(b""),busbar_contract::persistence::legacy_row::Cell::Blob(b"unrelated original")],4096).unwrap();
        let unrelated=Secret::new(unrelated.expose_own(&Own::here()).clone());
        let mut cursor=None;let mut binary=false;let mut seeded_unrelated=false;let mut rows=0;
        loop {
            let page=prepared.bootstrap(Arc::new(l::Request::SourcePage{upgrade:upgrade.reference.clone(),snapshot:upgrade.snapshot,
                family:[1;16],selector:l::SourceSelector::Scan{table:0},cursor,bounds:if large{l::Bounds{items:16,bytes:131072}}else{l::Bounds{items:2,bytes:4096}}})).await.unwrap();
            let l::Response::SourcePage(page)=page.as_ref() else{panic!("page response")};
            rows+=page.rows.len();
            for row in &page.rows{
                binary|=row.value==expected;seeded_unrelated|=row.value==unrelated;
            }
            cursor=page.next.clone();if cursor.is_none(){break};
        }
        assert!(binary);assert!(rows>=6);if broad{assert!(seeded_unrelated,"native inventory must retain unrelated physical rows");}
        let client=redis::Client::open(url.as_str()).unwrap();
        let mut old=client.get_connection().unwrap();
        if large {
            let raw:Vec<u8>=redis::cmd("GET").arg("busbar:v4:bootstrap").query(&mut old).unwrap();
            let control:serde_json::Value=serde_json::from_slice(&raw).unwrap();
            assert!(control["length"].as_u64().unwrap()>budget as u64);
            assert!(rows>=2054);
        }
        assert_native_old_writes_refused(&mut old);
        assert_eq!(redis::cmd("GET").arg("busbar:key:binary").query::<Vec<u8>>(&mut old).unwrap(),[0,255,b'x']);
        let installed_digest=if broad {
            assert_native_unrelated_writes(&mut old);
            assert_eq!(native_acl_other_fields(&mut old),*original_acl.as_ref().unwrap());
            assert_eq!(redis::cmd("GET").arg("application:seed").query::<Vec<u8>>(&mut old).unwrap(),b"unrelated original");
            Some(p::archive::digest(&native_acl_keys(&mut old)))
        }else{None};
        drop(old);
        let target=prepared.target(upgrade.reference.clone()).await.unwrap();
        assert_eq!(target.info(),upgrade.target);
        let checked=prepared.bootstrap(Arc::new(l::Request::CheckFence{upgrade:upgrade.reference.clone()})).await.unwrap();
        if let Some(expected)=installed_digest {
            let l::Response::Fence(fence)=checked.as_ref() else{panic!("native fence evidence")};
            assert_eq!(fence.enforcement_digest,expected,"reported Broad evidence must describe actual native grants");
        }
        let info=target.info();
        let root=Address{namespace:control::NAMESPACE.0,key:control::DATASET_KEY.to_vec()};
        let writer=Address{namespace:control::NAMESPACE.0,key:control::writer_key([2;16]).to_vec()};
        let initial=PreparedCandidate::new(Candidate{
            id:AttemptId{dataset:info.dataset,writer_epoch:1,writer:[2;16],execution_epoch:1,operation:[1;16]},codec:p::CANDIDATE_VERSION,
            predicates:vec![Predicate{address:root.clone(),expected:ExpectedValue::Absent},Predicate{address:writer.clone(),expected:ExpectedValue::Absent}],
            mutations:vec![Mutation::Put{address:root,value:Secret::new(control::Dataset{id:info.dataset,writer_epoch:1}.encode().unwrap().to_vec())},
                Mutation::Put{address:writer,value:Secret::new(control::Writer{retired_through:0,admitted_through:1}.encode().unwrap().to_vec())}],
            time:None,result:Secret::new(Vec::new()),
        }).unwrap();
        let key=host_key(&initial);
        let initial_result=target.commit(initial,key).await.unwrap();
        assert!(matches!(initial_result,Decision::Applied(_)),"native initialization decision: {initial_result:?}");
        // The store only compares and writes (decision 185): the host decided this
        // Finish. An undecodable marker whose digest matches still publishes.
        let mut admin=client.get_connection().unwrap();
        let journal=|admin:&mut redis::Connection|->Vec<u8>{redis::cmd("GET").arg("busbar:v4:bootstrap").query(admin).unwrap()};
        let slot=|bytes:&[u8],name:&str|->Vec<u8>{let v:serde_json::Value=serde_json::from_slice(bytes).unwrap();v[name].as_array().unwrap().iter().map(|b|b.as_u64().unwrap() as u8).collect()};
        let finish=|decision:l::FinishDecision|prepared.bootstrap(Arc::new(l::Request::Finish{upgrade:upgrade.reference.clone(),decision}));
        let activation=native_checkpoint(target.as_ref(),upgrade.reference.id,2,b"activated",b"not a decodable marker",l::CompletionPhase::Activation).await;
        let before=journal(&mut admin);
        for wrong in [
            l::FinishDecision{checkpoint_value_digest:[0xEE;32],..activation.clone()},
            l::FinishDecision{marker_value_digest:[0xEE;32],..activation.clone()},
            l::FinishDecision{phase:l::CompletionPhase::Complete,..activation.clone()},
        ] {
            assert!(matches!(finish(wrong).await,Err(l::Error::Refused)),"mismatched or premature Finish refused");
            assert_eq!(journal(&mut admin),before,"a refused Finish writes nothing");
        }
        let finished=finish(activation.clone()).await.unwrap();
        let l::Response::RecoveryReady(recovery)=finished.as_ref() else{panic!("recovery-only native selection")};
        let recovery=recovery.clone();
        drop(finished);
        assert_eq!(recovery.activation_receipt_digest,activation.phase_digest);
        let published=journal(&mut admin);
        assert_eq!(slot(&published,"recovery"),activation.phase_digest.to_vec(),"the host's digest, byte for byte");
        // Same digest: success, no write, no precondition. Another digest: Refused.
        let replayed=finish(l::FinishDecision{checkpoint_value_digest:[0xEE;32],..activation.clone()}).await.unwrap();
        assert!(matches!(replayed.as_ref(),l::Response::RecoveryReady(observed) if observed==&recovery));
        drop(replayed);
        assert_eq!(journal(&mut admin),published);
        assert!(matches!(finish(l::FinishDecision{phase_digest:[0xDD;32],..activation.clone()}).await,Err(l::Error::Refused)));
        assert_eq!(journal(&mut admin),published);
        drop(admin);
        assert!(prepared.serving().is_err());
        if resume {
            // An activation reply can be lost with the process. Reclaim native
            // custody, resolve the same activation receipt, then OPEN once.
            drop(target);
            drop(prepared);
            prepared=make_prepared();
            let response=prepared.bootstrap(Arc::new(l::Request::Inspect{bounds:l::Bounds{items:1024,bytes:1<<20}})).await.unwrap();
            let l::Response::Inspected(inspection)=response.as_ref() else{panic!("activation-resume inspection")};
            assert!(matches!(inspection.state, l::InspectionState::InProgress(_)));
            let response=prepared.bootstrap(Arc::new(l::Request::BeginOrResume{expected_source:inspection.source.clone().unwrap(),route_digest:[7;32],target_format:l::CORE_FORMAT,operation_id:[8;16]})).await.unwrap_or_else(|error|panic!("native Begin failed: {error:?}; forged={},latched={}",busbar_plugin_loader::dispatch::handle::forged(),busbar_plugin_loader::dispatch::handle::latched()));
            let l::Response::Begun(resumed)=response.as_ref() else{panic!("activation-resume upgrade")};
            assert_eq!(resumed.snapshot,upgrade.snapshot);
            assert_eq!(resumed.target,upgrade.target);
            upgrade=copy_native_upgrade(resumed);
            let finished=prepared.bootstrap(Arc::new(l::Request::Finish{upgrade:upgrade.reference.clone(),decision:activation.clone()})).await.unwrap();
            assert!(matches!(finished.as_ref(),l::Response::RecoveryReady(observed) if observed==&recovery));
        }
        let binding=l::OpenBinding::Recovery(recovery);
        let reopened=prepared.open(binding.clone()).await.unwrap();
        let same_open=prepared.open(binding).await.unwrap();
        assert!(Arc::ptr_eq(&reopened,&same_open),"recovery OPEN must retain the same backend");
        let observed=reopened.read(Arc::new(p::Read{dataset:info.dataset,addresses:vec![Address{namespace:[9;16],key:b"upgrade-checkpoint".to_vec()}],time:None})).await.unwrap();
        assert!(matches!(observed,ReadResult::Values{values,..} if values==vec![Some(Secret::new(b"activated".to_vec()))]));
        let marker=l::codec::encode_completion_marker(&l::CompletionMarker{version:l::VERSION,phase:l::CompletionPhase::Complete,upgrade:upgrade.reference.id,
            source:upgrade.source.dataset,target:info.dataset,checkpoint_address:Address{namespace:[9;16],key:b"upgrade-checkpoint".to_vec()},
            checkpoint_value_digest:p::archive::digest(b"complete")},l::Bounds{items:64,bytes:1<<20}).unwrap();
        let complete=native_checkpoint(reopened.as_ref(),upgrade.reference.id,3,b"complete",marker.expose(&busbar_contract::plugin::TestKernelSeal),l::CompletionPhase::Complete).await;
        let finished=prepared.bootstrap(Arc::new(l::Request::Finish{upgrade:upgrade.reference.clone(),decision:complete.clone()})).await.unwrap();
        // Complete leaves the Activation slot and RecoveryReady unchanged.
        assert!(matches!(finished.as_ref(),l::Response::ServingReady(ready) if ready.recovery==recovery && ready.completed_checkpoint_digest==complete.checkpoint_value_digest));
        drop(finished);
        let mut admin=redis::Client::open(url.as_str()).unwrap().get_connection().unwrap();
        let done:Vec<u8>=redis::cmd("GET").arg("busbar:v4:bootstrap").query(&mut admin).unwrap();
        let done:serde_json::Value=serde_json::from_slice(&done).unwrap();
        let field=|name:&str|->Vec<u8>{done[name].as_array().unwrap().iter().map(|b|b.as_u64().unwrap() as u8).collect()};
        assert_eq!(field("recovery"),activation.phase_digest.to_vec());
        assert_eq!(field("completed"),complete.phase_digest.to_vec());
        // An Activation replay after Complete is still the same published Finish.
        let again=prepared.bootstrap(Arc::new(l::Request::Finish{upgrade:upgrade.reference.clone(),decision:activation})).await.unwrap();
        assert!(matches!(again.as_ref(),l::Response::RecoveryReady(observed) if observed==&recovery));
        drop(again);
        let serving=prepared.serving().unwrap();assert_eq!(serving.info(),info);
        assert!(Arc::ptr_eq(&reopened,&serving),"Complete must adopt the same recovered backend");
        let observed=serving.read(Arc::new(p::Read{dataset:info.dataset,addresses:vec![Address{namespace:[9;16],key:b"upgrade-checkpoint".to_vec()}],time:None})).await.unwrap();
        assert!(matches!(observed,ReadResult::Values{values,..} if values==vec![Some(Secret::new(b"complete".to_vec()))]));
    });
}

use busbar_contract::services::{
    Caller, DiskDest, HookAsk, Later, NestAsk, Ran, RecordsList, Stored,
};

struct BootstrapClock(Instant);
impl busbar_contract::services::HostServices for BootstrapClock {
    fn now(&self) -> busbar_contract::services::Reading {
        busbar_contract::services::Reading {
            wall_ns: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                .try_into()
                .unwrap(),
            mono_ns: self.0.elapsed().as_nanos().try_into().unwrap(),
        }
    }
    fn dest_judge(&self, _dest: &str, _class: u32, _flags: u32, _later: Option<Later>) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn records_get(&self, _caller: &Caller, _kind: &str, _key: &[u8], _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn records_list(&self, _caller: &Caller, _list: RecordsList, _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn records_claim(
        &self,
        _caller: &Caller,
        _kind: &str,
        _key: &[u8],
        _ttl_ms: u64,
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn sign(&self, _caller: &Caller, _data: &[u8]) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_sight(
        &self,
        _caller: &Caller,
        _counterparty: &str,
        _hash: &str,
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_unreached(&self, _caller: &Caller, _counterparty: &str) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_sight_item(
        &self,
        _caller: &Caller,
        _counterparty: &str,
        _item: &str,
        _digest: &str,
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_decide(
        &self,
        _caller: &Caller,
        _ticket: busbar_contract::abi::mechanism::ticket::Ticket,
        _key: busbar_contract::services::TrustKeyRef<'_>,
        _expected: Option<&str>,
        _approve: bool,
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_state(&self, _caller: &Caller, _counterparty: &str) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_serves(
        &self,
        _caller: &Caller,
        _counterparty: &str,
        _item: Option<&str>,
        _digest: Option<&str>,
    ) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_due(&self, _caller: &Caller) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn trust_verify(
        &self,
        _caller: &Caller,
        _counterparty: &str,
        _payload: &[u8],
        _signatures: &[u8],
    ) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn entitlement_check(&self, _caller: &Caller, _unit: Option<u64>, _target: &str) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn session_emit(&self, _caller: &Caller, _session: u64, _bytes: &[u8]) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn ticket_mint(
        &self,
        _caller: &Caller,
        _unit: Option<u64>,
        _ttl_secs: u64,
        _record: &[u8],
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn ticket_take(&self, _caller: &Caller, _unit: Option<u64>) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn random_fill(&self, _len: u64) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn records_secret(&self, _kind: &str, _id: &str, _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn unit_nest(&self, _caller: &Caller, _unit: Option<u64>, _ask: NestAsk, _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn work_open(
        &self,
        _caller: &Caller,
        _unit: Option<u64>,
        _kind: &str,
        _record: &[u8],
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn work_find(
        &self,
        _caller: &Caller,
        _unit: Option<u64>,
        _reference: &[u8],
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn work_settle(
        &self,
        _caller: &Caller,
        _unit: Option<u64>,
        _handle: u64,
        _record: &[u8],
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn work_resume(
        &self,
        _caller: &Caller,
        _unit: Option<u64>,
        _handle: u64,
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn disk_append(&self, _dest: &DiskDest, _bytes: Vec<u8>, _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn verify_lookup(&self, _caller: &Caller, _key: &[u8], _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn verify_store(&self, _caller: &Caller, _key: &[u8], _entry: &[u8], _ttl_ms: u64) -> Stored {
        panic!("unexpected non-clock bootstrap service")
    }
    fn content_scan(
        &self,
        _caller: &Caller,
        _unit: Option<u64>,
        _content: &[u8],
        _later: Later,
    ) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn hook_call(&self, _caller: &Caller, _unit: Option<u64>, _ask: HookAsk, _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
    fn snapshot_read(&self, _caller: &Caller, _scope: u32, _later: Later) -> Ran {
        panic!("unexpected non-clock bootstrap service")
    }
}

/// Commit an activation checkpoint and its completion marker in one candidate, as the
/// coordinator does, and return the Finish the host would decide for it. The marker
/// bytes are opaque here: the store must never decode them.
async fn native_checkpoint(
    backend: &dyn p::PersistenceBackend,
    upgrade: p::lifecycle::Id,
    operation: u8,
    value: &[u8],
    marker: &[u8],
    phase: p::lifecycle::CompletionPhase,
) -> p::lifecycle::FinishDecision {
    let info = backend.info();
    let address = Address {
        namespace: [9; 16],
        key: b"upgrade-checkpoint".to_vec(),
    };
    let attempt = AttemptId {
        dataset: info.dataset,
        writer_epoch: 1,
        writer: [2; 16],
        execution_epoch: 1,
        operation: [operation; 16],
    };
    let candidate = PreparedCandidate::new(Candidate {
        id: attempt,
        codec: p::CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: vec![
            Mutation::Put {
                address: address.clone(),
                value: Secret::new(value.to_vec()),
            },
            Mutation::Put {
                address: p::lifecycle::completion_marker_address(upgrade),
                value: Secret::new(marker.to_vec()),
            },
        ],
        time: None,
        result: Secret::new(vec![operation]),
    })
    .unwrap();
    let fingerprint = candidate.fingerprint();
    let key = host_key(&candidate);
    assert!(matches!(
        backend.commit(candidate, key).await.unwrap(),
        Decision::Applied(_)
    ));
    p::lifecycle::FinishDecision {
        phase,
        phase_digest: p::archive::digest(&[&fingerprint[..], &[operation]].concat()),
        checkpoint_address: address,
        checkpoint_value_digest: p::archive::digest(value),
        marker_value_digest: p::archive::digest(marker),
    }
}

fn copy_native_upgrade(value: &p::lifecycle::Upgrade) -> p::lifecycle::Upgrade {
    p::lifecycle::Upgrade {
        reference: value.reference.clone(),
        source: value.source.clone(),
        snapshot: value.snapshot,
        target: value.target,
        native_step: value.native_step,
        catalogue: value.catalogue.clone(),
    }
}

struct NativePrepared {
    prepared: busbar_plugin_loader::store_v4::LoadedPrepared,
    dispatcher: Arc<busbar_plugin_loader::dispatch::Dispatcher>,
}
impl std::ops::Deref for NativePrepared {
    type Target = busbar_plugin_loader::store_v4::LoadedPrepared;
    fn deref(&self) -> &Self::Target {
        &self.prepared
    }
}
impl Drop for NativePrepared {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "native bootstrap dispatcher stats: {:?}",
                self.dispatcher.stats()
            );
        }
    }
}

fn native_prepared(url: &str, budget: usize) -> NativePrepared {
    use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
    use busbar_plugin_loader::dispatch::{
        load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
    };
    use busbar_plugin_loader::store_v4::{Limits, LoadedPrepared};
    let dispatcher = Arc::new(Dispatcher::with_services(
        DispatchConfig::default(),
        Arc::new(BootstrapClock(Instant::now())),
        busbar_contract::services::test_caller_binding(),
    ));
    let conns = valkey_io::host(
        dispatcher.conn_waker(),
        busbar_contract::transport::EgressTrust::default(),
    );
    let row =
        LinkedRow::of_kind::<StoreV4>(super::door as busbar_contract::abi::mechanism::door::DoorFn)
            .unwrap();
    let plugin = load_linked::<StoreV4>(
        &row,
        Bind {
            instance: Arc::from("valkey-bootstrap"),
            max_inflight_cap: 64,
            sink: Arc::new(NoSink),
            dispatcher: dispatcher.adopter(),
            conns: ConnTable::Host(
                busbar_contract::conn::admissions::AdmissionAuthority::issue(
                    &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
                    conns,
                    busbar_contract::secret_ref::Sugars::default(),
                ),
            ),
        },
    )
    .unwrap();
    let bytes = serde_json::to_vec(
        &serde_json::json!({"url":url,"input_budget":budget,"durability":"ephemeral"}),
    )
    .unwrap();
    let prepared = LoadedPrepared::new(
        plugin,
        dispatcher.clone(),
        &bytes,
        Limits {
            descriptor_bytes: 1 << 20,
            output_items: 4096,
            output_bytes: 1 << 20,
            decode_bytes: 1 << 24,
        },
    )
    .unwrap();
    NativePrepared {
        prepared,
        dispatcher,
    }
}

#[test]
#[ignore = "isolated native authority refusal; explicit task tmp/server required"]
fn native_bootstrap_missing_acl_authority_refuses_before_conversion() {
    use busbar_contract::persistence::lifecycle::{self as l, PreparedStore};
    let mut server = Server::start();
    server.set("busbar:schema", b"9");
    server.set("busbar:key:old", b"retained");
    let _: () = redis::cmd("ACL")
        .arg("SETUSER")
        .arg("default")
        .arg("-acl|setuser")
        .query(&mut server.conn)
        .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let prepared = native_prepared(
            &format!("redis://127.0.0.1:{}", server.port),
            64 * 1024 * 1024,
        );
        let response = prepared
            .bootstrap(Arc::new(l::Request::Inspect {
                bounds: l::Bounds {
                    items: 1024,
                    bytes: 1 << 20,
                },
            }))
            .await
            .unwrap();
        let l::Response::Inspected(inspection) = response.as_ref() else {
            panic!("missing ACL authority inspection")
        };
        assert!(matches!(inspection.state, l::InspectionState::Legacy(_)));
        assert!(!inspection
            .capabilities
            .contains(&l::NativeCapability::PersistentFence));
        let result = prepared
            .bootstrap(Arc::new(l::Request::BeginOrResume {
                expected_source: inspection.source.clone().unwrap(),
                route_digest: [7; 32],
                target_format: l::CORE_FORMAT,
                operation_id: [8; 16],
            }))
            .await;
        assert!(
            matches!(result, Err(l::Error::MissingCapability)),
            "missing ACL authority refusal: {result:?}"
        );
    });
    assert_eq!(server.get("busbar:key:old"), Some(b"retained".to_vec()));
    assert_eq!(server.get("busbar:v4:bootstrap"), None);
    assert_eq!(server.get(META), None);
    server.set("busbar:key:old", b"unconverted");
}

fn native_acl_fields(conn: &mut redis::Connection) -> Vec<(String, redis::Value)> {
    redis::cmd("ACL")
        .arg("GETUSER")
        .arg("default")
        .query(conn)
        .unwrap()
}
fn native_acl_keys(conn: &mut redis::Connection) -> Vec<u8> {
    let fields = native_acl_fields(conn);
    redis::from_redis_value(fields.into_iter().find(|(key, _)| key == "keys").unwrap().1).unwrap()
}
fn native_acl_other_fields(conn: &mut redis::Connection) -> Vec<(String, redis::Value)> {
    native_acl_fields(conn)
        .into_iter()
        .filter(|(key, _)| key != "keys")
        .collect()
}
fn assert_native_old_writes_refused(conn: &mut redis::Connection) {
    for key in [
        b"busbar:".as_slice(),
        b"busbar:key:old",
        b"busbar:\x00",
        b"busbar:\xff",
        b"busbar:v4",
        b"busbar:v4\x00",
        b"busbar:v4;",
        b"busbar:v40:",
    ] {
        assert!(
            redis::cmd("SET")
                .arg(key)
                .arg("must fail")
                .query::<()>(conn)
                .is_err(),
            "legacy SET allowed for {key:?}"
        );
        assert!(
            redis::cmd("EVAL")
                .arg("return redis.call('SET',KEYS[1],ARGV[1])")
                .arg(1)
                .arg(key)
                .arg("must fail")
                .query::<()>(conn)
                .is_err(),
            "legacy Lua write allowed for {key:?}"
        );
        let mut transaction = redis::pipe();
        transaction.atomic().cmd("SET").arg(key).arg("must fail");
        assert!(
            transaction.query::<Vec<redis::Value>>(conn).is_err(),
            "legacy EXEC write allowed for {key:?}"
        );
        assert_eq!(
            redis::cmd("GET")
                .arg(key)
                .query::<Option<Vec<u8>>>(conn)
                .unwrap(),
            None
        );
    }
    assert_eq!(
        redis::cmd("GET")
            .arg("busbar:schema")
            .query::<Vec<u8>>(conn)
            .unwrap(),
        b"9"
    );
}
fn assert_native_unrelated_writes(conn: &mut redis::Connection) {
    let keys: [&[u8]; 32] = [
        b"",
        b"b",
        b"bu",
        b"bus",
        b"busb",
        b"busba",
        b"busbar",
        b"application:other",
        b"\x00",
        b"\xff",
        b"a",
        b"c",
        b"b\x00",
        b"b\xff",
        b"bv",
        b"bu\x00",
        b"bu\xff",
        b"but",
        b"bus\x00",
        b"bus\xff",
        b"busc",
        b"busb\x00",
        b"busb\xff",
        b"busbb",
        b"busba\x00",
        b"busba\xff",
        b"busbas",
        b"busbar\x00",
        b"busbar\xff",
        b"busbar;",
        b"busbar[",
        b"busbar:v4:\x00probe",
    ];
    for (position, key) in keys.into_iter().enumerate() {
        let value = [position as u8, 0, 255];
        let _: () = redis::cmd("SET")
            .arg(key)
            .arg(value.as_slice())
            .query(conn)
            .unwrap_or_else(|error| panic!("unrelated write refused for {key:?}: {error}"));
        assert_eq!(
            redis::cmd("GET").arg(key).query::<Vec<u8>>(conn).unwrap(),
            value
        );
        let retained: Vec<u8> = redis::cmd("EVAL")
            .arg("local v=redis.call('GET',KEYS[1]);redis.call('SET',KEYS[1],v);return v")
            .arg(1)
            .arg(key)
            .query(conn)
            .unwrap_or_else(|error| {
                panic!("unrelated read/write script refused for {key:?}: {error}")
            });
        assert_eq!(retained, value);
    }
}

#[test]
fn v4_commit_args_name_the_writer_slot_hash_field_and_sequence() {
    let b = backend();
    let info = b.info();
    let base = prefix(info);
    let c = prepare(candidate(&b, 3, vec![put(b"k", b"v")]));
    let args = b
        .commit_args(&c, info, CommitSlot::decode(4095, 9).unwrap())
        .unwrap();
    // ARGV[4] is the writer's slot hash; ARGV[13] the decimal field; ARGV[16] seq LE8.
    assert_eq!(args[3], slot_hash(&base, [2; 16]).into_bytes());
    assert_eq!(args[12], b"4095");
    assert_eq!(args[15], 9_u64.to_le_bytes());
    assert_eq!(args[16], b"0", "predicate count follows the fixed header");
    let init = bootstrap(&b);
    let args = b
        .commit_args(
            &init,
            info,
            CommitSlot::decode(p::SLOT_SELF_FENCED, 0).unwrap(),
        )
        .unwrap();
    assert_eq!(args[12], p::SLOT_SELF_FENCED.to_string().into_bytes());
    assert_eq!(args[15], 0_u64.to_le_bytes());
    // Results are never echoed, so the result bytes never travel to the script.
    let c = prepare(candidate(&b, 0x7e, vec![put(b"k", b"v")]));
    let args = b.commit_args(&c, info, slot_for(&b, &c)).unwrap();
    assert!(!args.iter().any(|a| a.as_slice() == [0x7e]));
}

#[test]
fn v4_proposes_physical_version_two_with_no_receipt_scripts() {
    assert_eq!(
        backend().0.proposed.physical_version,
        busbar_contract::abi::sdk::store::v4::slot::PHYSICAL_VERSION
    );
    for script in [COMMIT, CONNECT, COMMON, READ, SCAN] {
        assert!(!script.contains("BVR1"), "no receipt format survives");
    }
}

/// 8.9 Slot fields outside the contract are Refused before any read, touching nothing.
#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_refuses_invalid_slot_fields_untouched() {
    let mut s = Server::start();
    let b = backend();
    let info = b.info();
    let base = prefix(info);
    s.eval(CONNECT, &[persistent(info), base.as_bytes().to_vec()]);
    assert_eq!(apply(&mut s, &b, &bootstrap(&b))[0], b"applied");
    let c = prepare(candidate(&b, 3, vec![put(b"k", b"v")]));
    let valid = b
        .commit_args(&c, info, CommitSlot::decode(1, 1).unwrap())
        .unwrap();
    let keys = |s: &mut Server| -> Vec<Vec<u8>> {
        let mut keys: Vec<Vec<u8>> = redis::cmd("KEYS").arg("*").query(&mut s.conn).unwrap();
        keys.sort();
        keys
    };
    let before = keys(&mut s);
    for (slot, seq) in [
        (p::MAX_SLOTS.to_string(), 1_u64),
        (p::SLOT_SELF_FENCED.to_string(), 1),
        ("0".to_string(), 0),
        ("01".to_string(), 1),
        ("".to_string(), 1),
        ("-1".to_string(), 1),
    ] {
        let mut args = valid.clone();
        args[12] = slot.clone().into_bytes();
        args[15] = seq.to_le_bytes().to_vec();
        assert_eq!(
            s.eval(COMMIT, &args),
            vec![b"refused".to_vec()],
            "{slot}/{seq}"
        );
    }
    assert_eq!(keys(&mut s), before);
    assert_eq!(s.get(&record(&base, [7; 16], b"k")), None);
}

/// Open a store through its door and the loader, as the host does.
async fn loaded(
    port: u16,
    durability: &str,
) -> (
    Result<busbar_plugin_loader::store_v4::LoadedPersistence, String>,
    Arc<busbar_plugin_loader::dispatch::Dispatcher>,
) {
    use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
    use busbar_plugin_loader::dispatch::{
        load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
    };
    use busbar_plugin_loader::store_v4::{Limits, LoadedPersistence};
    let dispatcher = Arc::new(Dispatcher::new(
        DispatchConfig::default(),
        busbar_contract::services::test_caller_binding(),
    ));
    let conns = valkey_io::host(
        dispatcher.conn_waker(),
        busbar_contract::transport::EgressTrust::default(),
    );
    let row =
        LinkedRow::of_kind::<StoreV4>(super::door as busbar_contract::abi::mechanism::door::DoorFn)
            .unwrap();
    let plugin = load_linked::<StoreV4>(
        &row,
        Bind {
            instance: Arc::from("valkey-v4-slots"),
            max_inflight_cap: 64,
            sink: Arc::new(NoSink),
            dispatcher: dispatcher.adopter(),
            conns: ConnTable::Host(
                busbar_contract::conn::admissions::AdmissionAuthority::issue(
                    &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
                    conns,
                    busbar_contract::secret_ref::Sugars::default(),
                ),
            ),
        },
    )
    .unwrap();
    let bytes = serde_json::to_vec(&serde_json::json!({
        "url": format!("redis://127.0.0.1:{port}"),
        "input_budget": 67108864,
        "durability": durability,
    }))
    .unwrap();
    let limits = Limits {
        descriptor_bytes: 1 << 20,
        output_items: 1 << 20,
        output_bytes: 1 << 24,
        decode_bytes: 1 << 25,
    };
    (
        LoadedPersistence::open(plugin, dispatcher.clone(), &bytes, limits).await,
        dispatcher,
    )
}
fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// 8.12 A receipt-era (physical_version 1) dataset is refused at open, explained.
#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_refuses_receipt_era_physical_version_one() {
    let mut s = Server::start();
    let old = BackendInfo {
        physical_version: 1,
        ..backend().info()
    };
    s.set(META, &persistent(old));
    let port = s.port;
    current_thread().block_on(async {
        let (opened, _dispatcher) = loaded(port, "ephemeral").await;
        let Err(error) = opened else {
            panic!("a physical_version 1 dataset must be refused")
        };
        assert!(
            error.contains(busbar_contract::abi::sdk::store::v4::slot::RECEIPT_ERA_REFUSAL),
            "{error}"
        );
    });
    assert_eq!(s.get(META), Some(persistent(old)), "refusal writes nothing");
}

fn host_candidate(
    info: BackendInfo,
    operation: u8,
    mutations: Vec<Mutation>,
) -> p::PreparedCandidate {
    PreparedCandidate::new(Candidate {
        id: AttemptId {
            dataset: info.dataset,
            writer: [2; 16],
            operation: [operation; 16],
            writer_epoch: 1,
            execution_epoch: 1,
        },
        codec: p::CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations,
        time: None,
        result: Secret::new(vec![operation]),
    })
    .unwrap()
}

/// 8.13 Hit path: one EVAL per commit holding the slot-row HGET and HSET and one MSET,
/// and no post-commit maintenance command, even under local durability.
#[test]
#[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
fn v4_real_server_hit_path_round_trips_per_commit() {
    let mut s = Server::start();
    for (key, value) in [
        ("appendfsync", "always"),
        ("no-appendfsync-on-rewrite", "no"),
        ("appendonly", "yes"),
    ] {
        let _: () = redis::cmd("CONFIG")
            .arg("SET")
            .arg(key)
            .arg(value)
            .query(&mut s.conn)
            .unwrap();
    }
    let port = s.port;
    const COMMITS: u32 = 8;
    let stats = current_thread().block_on(async {
        let (opened, _dispatcher) = loaded(port, "local").await;
        let store = opened.unwrap();
        let info = store.info();
        assert_eq!(info.durability, Durability::Local);
        let root = Address {
            namespace: control::NAMESPACE.0,
            key: control::DATASET_KEY.to_vec(),
        };
        let writer = Address {
            namespace: control::NAMESPACE.0,
            key: control::writer_key([2; 16]).to_vec(),
        };
        let init = Candidate {
            id: AttemptId {
                dataset: info.dataset,
                writer: [2; 16],
                operation: [1; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: p::CANDIDATE_VERSION,
            predicates: [root.clone(), writer.clone()]
                .into_iter()
                .map(|address| Predicate {
                    address,
                    expected: ExpectedValue::Absent,
                })
                .collect(),
            mutations: vec![
                Mutation::Put {
                    address: root,
                    value: Secret::new(
                        control::Dataset {
                            id: info.dataset,
                            writer_epoch: 1,
                        }
                        .encode()
                        .unwrap()
                        .to_vec(),
                    ),
                },
                Mutation::Put {
                    address: writer,
                    value: Secret::new(
                        control::Writer {
                            retired_through: 0,
                            admitted_through: 1,
                        }
                        .encode()
                        .unwrap()
                        .to_vec(),
                    ),
                },
            ],
            time: None,
            result: Secret::new(Vec::new()),
        };
        let init = PreparedCandidate::new(init).unwrap();
        let key = host_key(&init);
        assert!(matches!(
            store.commit(init, key).await.unwrap(),
            Decision::Applied(_)
        ));
        // Warm every slot, so the measured commits take the hit path.
        for n in 0..COMMITS {
            let c = host_candidate(
                info,
                10 + n as u8,
                vec![Mutation::Put {
                    address: at(b"hot"),
                    value: Secret::new(vec![n as u8]),
                }],
            );
            assert!(matches!(
                store.commit(c, cases::slot(n, 1)).await.unwrap(),
                Decision::Applied(_)
            ));
        }
        let mut admin = redis::Client::open(format!("redis://127.0.0.1:{port}"))
            .unwrap()
            .get_connection()
            .unwrap();
        let _: () = redis::cmd("CONFIG")
            .arg("RESETSTAT")
            .query(&mut admin)
            .unwrap();
        for n in 0..COMMITS {
            let c = host_candidate(
                info,
                40 + n as u8,
                vec![Mutation::Put {
                    address: at(b"hot"),
                    value: Secret::new(vec![n as u8]),
                }],
            );
            assert!(matches!(
                store.commit(c, cases::slot(n, 2)).await.unwrap(),
                Decision::Applied(_)
            ));
        }
        let info: String = redis::cmd("INFO")
            .arg("commandstats")
            .query(&mut admin)
            .unwrap();
        info
    });
    let calls = |command: &str| -> u64 {
        stats
            .lines()
            .find_map(|line| line.strip_prefix(&format!("cmdstat_{command}:calls=")))
            .map_or(0, |rest| rest.split(',').next().unwrap().parse().unwrap())
    };
    let commits = u64::from(COMMITS);
    assert_eq!(calls("eval"), commits, "no maintenance EVAL: {stats}");
    assert_eq!(calls("hget"), commits, "{stats}");
    assert_eq!(calls("hset"), commits, "{stats}");
    assert_eq!(calls("mset"), commits, "{stats}");
    assert_eq!(calls("scan"), 0, "no receipt sweep: {stats}");
    assert_eq!(calls("del"), 0, "{stats}");
}

/// The shared SDK store conformance cases (STORE-TRANSACTIONS §8), each on a fresh
/// isolated server, through the store's door and the loader as the host opens it.
mod conformance {
    use super::*;

    struct Subject {
        store: busbar_plugin_loader::store_v4::LoadedPersistence,
        admin: Mutex<redis::Connection>,
        _dispatcher: Arc<busbar_plugin_loader::dispatch::Dispatcher>,
    }
    impl cases::Subject for Subject {
        fn backend(&self) -> &dyn p::PersistenceBackend {
            &self.store
        }
        fn slot_rows(&self, writer: [u8; 16]) -> usize {
            redis::cmd("HLEN")
                .arg(slot_hash(&prefix(self.store.info()), writer))
                .query(&mut *self.admin.lock().unwrap())
                .unwrap()
        }
        fn jump_clock(&self, _: u64) -> bool {
            // The store clock is the server's TIME, which a test cannot move.
            false
        }
    }

    fn run<F>(case: impl FnOnce(Arc<Subject>) -> F)
    where
        F: std::future::Future<Output = ()>,
    {
        let server = Server::start();
        let port = server.port;
        current_thread().block_on(async move {
            let (opened, dispatcher) = loaded(port, "ephemeral").await;
            let admin = redis::Client::open(format!("redis://127.0.0.1:{port}"))
                .unwrap()
                .get_connection()
                .unwrap();
            let subject = Arc::new(Subject {
                store: opened.unwrap(),
                admin: Mutex::new(admin),
                _dispatcher: dispatcher,
            });
            case(subject).await;
        });
        drop(server);
    }

    macro_rules! case {
        ($name:ident) => {
            #[test]
            #[ignore = "launches an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
            fn $name() {
                run(|subject| async move { cases::$name(&*subject).await });
            }
        };
    }
    case!(detached_original_after_reuse);
    case!(initialize_lost_reply);
    case!(initialize_race_lost_reply);
    case!(register_race);
    case!(duplicate_and_conflict_replay);
    case!(zombie_fenced_in_doubt);
    case!(clean_exit_and_crash);

    /// 8.10: 1M commits leave at most peak rows. The server clock cannot jump.
    #[test]
    #[ignore = "1M commits on an isolated real Valkey; set BUSBAR_V4_TEST_TMP and BUSBAR_VALKEY_SERVER"]
    fn no_growth() {
        run(|subject| async move {
            assert!(!cases::no_growth(&*subject, cases::NO_GROWTH_COMMITS, 64).await);
            let keys: Vec<Vec<u8>> = redis::cmd("KEYS")
                .arg("*:o:*")
                .query(&mut *subject.admin.lock().unwrap())
                .unwrap();
            assert!(keys.is_empty(), "no per-request receipt keys");
        });
    }
}
