// SPDX-License-Identifier: Apache-2.0
//! The store's own upgrade over a scripted server (MIGRATE-ON-BOOT r41 §A9 item 6): the arm
//! order, `server_fit` on the arm (vk8, vk8b), the current path (8b), the marker verdicts, the
//! recoverable count and gate (rg2, rg4, rg5), the R0 rows and SUMMARY, the verify (20), the
//! reappearance rule (29), a kill at every step boundary converging (33), the live-writer check,
//! the lease and the audit report with its idle-client WARN (34). The fake answers what a Valkey 8
//! primary answers and carries out `MOVE155` by its mode, as the script does; it never pends, so
//! each run completes in one poll.
use super::*;
use crate::fit::{Fail, Reply, Server};
use crate::resp::Value;
use busbar_plugin_sdk::store::{InfoRec, DUR_EPHEMERAL, IMPORT_NS};
use std::collections::{BTreeMap, BTreeSet};

/// One key's value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Str(Vec<u8>),
    Set(BTreeSet<Vec<u8>>),
    Zset(Vec<Vec<u8>>),
    Hash(Vec<(Vec<u8>, Vec<u8>)>),
}

/// A scripted Valkey: its keyspace, the server facts `server_fit` reads, the client list, and a
/// log of every command it was sent.
#[derive(Clone)]
struct Fake {
    keys: BTreeMap<Vec<u8>, Item>,
    version: &'static str,
    cluster: bool,
    replica: bool,
    policy: &'static str,
    aof: bool,
    timeout: &'static str,
    clients: String,
    list_denied: bool,
    /// `SET … NX` answers nil this many times: a peer holds the lease.
    lease_busy: u32,
    log: Vec<Vec<Vec<u8>>>,
    pauses: u32,
    /// `MOVE155` calls answered so far.
    fenced: usize,
    /// The process dies at this `MOVE155` call, after carrying it out when `true`: that call and
    /// every later command fail.
    kill: Option<(usize, bool)>,
    dead: bool,
    /// Run once, right after the first IMPORT page is written.
    hook: Option<fn(&mut Fake)>,
    /// Run once, as the first `CLIENT LIST` is answered: a peer acting between detect and the list.
    on_list: Option<fn(&mut Fake)>,
}

/// This connection's `CLIENT ID`.
const OWN: i64 = 7;
const BUCKET: &str = "vk_a";
const WINDOW: i64 = 1_700_000_000;

fn s(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

fn str_item(text: &str) -> Item {
    Item::Str(s(text))
}

fn hash(fields: &[(&str, &str)]) -> Item {
    Item::Hash(fields.iter().map(|(f, v)| (s(f), s(v))).collect())
}

fn data(text: impl Into<String>) -> Value {
    Value::Data(text.into().into_bytes())
}

fn wrongtype() -> Fail {
    Fail {
        text: "WRONGTYPE Operation against a key holding the wrong kind of value".into(),
        ..Fail::default()
    }
}

/// The plan of an open whose proposed dataset is `[1; 16]`.
fn plan(local: bool) -> Plan<'static> {
    Plan {
        local,
        db: 0,
        meta: native(PHYSICAL_VERSION),
        import: format!("busbar:v4:{{{}}}:r:{}:", Hex(&[1; 16]), Hex(&IMPORT_NS)),
        token: [7; 16],
        sha256: HostSha(&|b| Ok(crate::test_sha256::digest(b))),
    }
}

impl Fake {
    /// A Valkey 8 single-node primary fit for a local store, with this connection alone on db 0.
    fn fit() -> Self {
        Self {
            keys: BTreeMap::new(),
            version: "valkey_version:8.1.1",
            cluster: false,
            replica: false,
            policy: "noeviction",
            aof: true,
            timeout: "0",
            clients: format!(
                "id={OWN} addr=127.0.0.1:50000 laddr=127.0.0.1:6379 fd=8 name=busbar-1.6 age=0 \
                 idle=0 flags=N db=0 sub=0 psub=0 cmd=client|list\n"
            ),
            list_denied: false,
            lease_busy: 0,
            log: Vec::new(),
            pauses: 0,
            fenced: 0,
            kill: None,
            dead: false,
            hook: None,
            on_list: None,
        }
    }
    /// 1.5.5's markers alone: `busbar:schema` 6, a revision and a key index.
    fn legacy(mut self) -> Self {
        self.put("busbar:schema", str_item("6"));
        self.put("busbar:revision", str_item("2"));
        self.put("busbar:keys", Item::Set(BTreeSet::new()));
        self
    }
    /// A 1.5.5 keyspace as store-valkey v1.0.7 writes it, with one row of every table and what
    /// 1.5.5 never returns: a dangling credential member, a dangling metering member, a metering
    /// row in no set, a headless usage cell and a negative counter.
    fn fixture() -> Self {
        let mut f = Self::fit();
        f.put("busbar:schema", str_item("6"));
        f.put("busbar:revision", str_item("7"));
        f.put(
            "busbar:keys",
            Item::Set([s("vk_a"), s("vk_b")].into_iter().collect()),
        );
        f.put("busbar:keys:byrev", Item::Zset(vec![s("vk_a"), s("vk_b")]));
        f.put("busbar:key:vk_a", str_item(&key_json("vk_a", "null")));
        f.put("busbar:key:vk_b", str_item(&key_json("vk_b", "1700000500")));
        f.put(
            "busbar:creds:byrev",
            Item::Zset(vec![
                s("vk_a:sigv4:0"),
                s("vk_a:sigv4:1"),
                s("vk_gone:sigv4:0"),
            ]),
        );
        f.put("busbar:cred:vk_a:sigv4:0", Item::Str(row("Recoverable")));
        f.put("busbar:cred:vk_a:sigv4:1", Item::Str(row("Digest")));
        f.put(
            "busbar:cred:ids:vk_a",
            Item::Set([s("sigv4:0"), s("sigv4:1")].into_iter().collect()),
        );
        f.put(
            "busbar:denylist",
            Item::Set([s("alice")].into_iter().collect()),
        );
        f.put("busbar:denylist:alice", str_item("left the company"));
        f.put(
            &format!("busbar:usage:{BUCKET}:{WINDOW}"),
            hash(&[
                ("requests", "5"),
                ("billable_requests", "4"),
                ("m:gpt-4o:input", "100"),
                ("m:gpt-4o:output", "20"),
                ("m:claude:cache_read", "-3"),
            ]),
        );
        f.put(
            "busbar:usage:grp:team:1700000060",
            hash(&[("m:gpt-4o:input", "7")]),
        );
        f.put(
            "busbar:metering:1700000000",
            Item::Set(
                [
                    s("busbar:metering:1700000000:vk_a|gpt-4o|openai"),
                    s("busbar:metering:1700000000:gone|x|y"),
                ]
                .into_iter()
                .collect(),
            ),
        );
        let metering = [
            ("key_id", "vk_a"),
            ("model", "gpt-4o"),
            ("provider", "openai"),
            ("tokens_input", "100"),
            ("tokens_output", "20"),
            ("tokens_cache_read", "0"),
            ("tokens_cache_write", "0"),
            ("requests", "5"),
            ("billable_requests", "4"),
            ("key_group_at_use", "team"),
            ("pricing_version", "v1"),
        ];
        f.put(
            "busbar:metering:1700000000:vk_a|gpt-4o|openai",
            hash(&metering),
        );
        f.put("busbar:metering:1700000000:orphan|m|p", hash(&metering));
        f.put(
            "busbar:audit",
            Item::Zset(vec![s(&audit_json(1, "")), s(&audit_json(2, "h1"))]),
        );
        f
    }
    fn put(&mut self, key: &str, item: Item) {
        self.keys.insert(s(key), item);
    }
    /// The commands sent whose name is `name`.
    fn sent(&self, name: &str) -> Vec<&Vec<Vec<u8>>> {
        self.log
            .iter()
            .filter(|c| c[0].eq_ignore_ascii_case(name.as_bytes()))
            .collect()
    }
    /// The commands only `server_fit` sends.
    fn fit_calls(&self) -> usize {
        self.sent("INFO").len() + self.sent("ROLE").len() + self.sent("CONFIG").len()
    }
    /// The keys under IMPORT's prefix.
    fn import(&self) -> Vec<&Vec<u8>> {
        let prefix = plan(true).import.into_bytes();
        self.keys
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .collect()
    }
    /// The next boot: the dead process's lease has expired.
    fn reboot(&mut self) {
        self.dead = false;
        self.kill = None;
        self.keys.remove(LOCK);
    }
    /// Interrupt after the first IMPORT page, independent of how often the preflight renews the lease.
    fn interrupt_after_import(&mut self) {
        self.hook = Some(|f| f.dead = true);
        block(run(self, &plan(true), &mut admits)).expect_err("interrupted during import");
        assert!(self.dead, "the first IMPORT page was written");
        self.reboot();
        assert_eq!(block(detect(self)), Ok(Arm::Redo));
    }
    fn matches(pattern: &[u8], key: &[u8]) -> bool {
        if pattern == b"busbar:[^v]*" {
            return key.len() > 7 && key.starts_with(b"busbar:") && key[7] != b'v';
        }
        key.starts_with(pattern.strip_suffix(b"*").expect("a prefix pattern"))
    }
    fn answer(&mut self, args: &[&[u8]]) -> Result<Value, Fail> {
        self.log.push(args.iter().map(|a| a.to_vec()).collect());
        if self.dead {
            return Err(Fail {
                text: "the connection was lost".into(),
                ..Fail::default()
            });
        }
        let up: Vec<String> = args
            .iter()
            .map(|a| String::from_utf8_lossy(a).to_ascii_uppercase())
            .collect();
        let ok = || Value::Status("OK".into());
        let count = |n: usize| Value::Int(i64::try_from(n).unwrap());
        Ok(match (up[0].as_str(), up.get(1).map(String::as_str)) {
            ("GET", _) => match self.keys.get(args[1]) {
                None => Value::Nil,
                Some(Item::Str(v)) => Value::Data(v.clone()),
                Some(_) => return Err(wrongtype()),
            },
            ("MGET", _) => {
                let mut out = Vec::with_capacity(args.len().saturating_sub(1));
                for key in &args[1..] {
                    match self.keys.get(*key) {
                        Some(Item::Str(v)) => out.push(Value::Data(v.clone())),
                        _ => out.push(Value::Nil),
                    }
                }
                Value::Array(out)
            }
            ("EXISTS", _) => count(
                args[1..]
                    .iter()
                    .filter(|k| self.keys.contains_key(**k))
                    .count(),
            ),
            ("SCAN", _) => {
                let keys = self
                    .keys
                    .keys()
                    .filter(|k| Self::matches(args[3], k))
                    .map(|k| Value::Data(k.clone()))
                    .collect();
                Value::Array(vec![data("0"), Value::Array(keys)])
            }
            ("SSCAN", _) => match self.keys.get(args[1]) {
                None => Value::Array(vec![data("0"), Value::Array(Vec::new())]),
                Some(Item::Set(m)) => Value::Array(vec![
                    data("0"),
                    Value::Array(m.iter().map(|m| Value::Data(m.clone())).collect()),
                ]),
                Some(_) => return Err(wrongtype()),
            },
            ("ZRANGE", _) => {
                let members = match self.keys.get(args[1]) {
                    None => Vec::new(),
                    Some(Item::Zset(m)) => m.clone(),
                    Some(_) => return Err(wrongtype()),
                };
                let start: usize = up[2].parse().unwrap();
                let stop: usize = up[3].parse().unwrap();
                Value::Array(
                    members
                        .iter()
                        .skip(start)
                        .take(stop + 1 - start)
                        .map(|m| Value::Data(m.clone()))
                        .collect(),
                )
            }
            ("TYPE", _) => Value::Status(
                match self.keys.get(args[1]) {
                    None => "none",
                    Some(Item::Str(_)) => "string",
                    Some(Item::Hash(_)) => "hash",
                    Some(Item::Set(_)) => "set",
                    Some(Item::Zset(_)) => "zset",
                }
                .into(),
            ),
            ("ZCARD", _) | ("SCARD", _) => count(match self.keys.get(args[1]) {
                None => 0,
                Some(Item::Zset(m)) => m.len(),
                Some(Item::Set(m)) => m.len(),
                Some(_) => return Err(wrongtype()),
            }),
            ("HGETALL", _) | ("HKEYS", _) => {
                let fields = match self.keys.get(args[1]) {
                    None => Vec::new(),
                    Some(Item::Hash(f)) => f.clone(),
                    Some(_) => return Err(wrongtype()),
                };
                let mut out = Vec::new();
                for (f, v) in fields {
                    out.push(Value::Data(f));
                    if up[0] == "HGETALL" {
                        out.push(Value::Data(v));
                    }
                }
                Value::Array(out)
            }
            ("INFO", Some("SERVER")) => data(format!("# Server\r\n{}\r\n", self.version)),
            ("INFO", Some("CLUSTER")) => data(format!(
                "# Cluster\r\ncluster_enabled:{}\r\n",
                u8::from(self.cluster)
            )),
            ("INFO", Some("PERSISTENCE")) => data(format!(
                "# Persistence\r\naof_enabled:{}\r\naof_last_write_status:ok\r\n",
                u8::from(self.aof)
            )),
            ("ROLE", _) => Value::Array(vec![data(if self.replica { "slave" } else { "master" })]),
            ("CONFIG", Some("GET")) => {
                let mut pairs = Vec::new();
                for name in &args[2..] {
                    let value = match *name {
                        b"maxmemory-policy" => self.policy,
                        b"appendonly" if self.aof => "yes",
                        b"appendonly" => "no",
                        b"appendfsync" => "always",
                        b"no-appendfsync-on-rewrite" => "no",
                        b"timeout" => self.timeout,
                        other => panic!("CONFIG GET {other:?}"),
                    };
                    pairs.push(Value::Data(name.to_vec()));
                    pairs.push(data(value));
                }
                Value::Array(pairs)
            }
            ("CLIENT", Some("SETNAME")) => ok(),
            ("CLIENT", Some("ID")) => Value::Int(OWN),
            ("CLIENT", Some("LIST")) if self.list_denied => {
                return Err(Fail {
                    denied: true,
                    text: "NOPERM User default has no permissions to run the 'client|list' \
                           command"
                        .into(),
                    ..Fail::default()
                });
            }
            ("CLIENT", Some("LIST")) => {
                if let Some(peer) = self.on_list.take() {
                    peer(self);
                }
                data(self.clients.clone())
            }
            ("SET", _) if self.lease_busy > 0 => {
                self.lease_busy -= 1;
                Value::Nil
            }
            ("SET", _) => {
                assert_eq!(
                    &up[3..],
                    ["NX", "PX", "30000"],
                    "the lease is SET NX PX 30000"
                );
                if self.keys.contains_key(args[1]) {
                    Value::Nil
                } else {
                    self.keys
                        .insert(args[1].to_vec(), Item::Str(args[2].to_vec()));
                    ok()
                }
            }
            ("EVAL", _) if args[1] == BATCH_GET => {
                let n: usize = up[2].parse().unwrap();
                let budget: usize = up[3 + n].parse().unwrap();
                let (mut out, mut held) = (Vec::new(), 0);
                for (i, key) in args[3..3 + n].iter().enumerate() {
                    match self.keys.get(*key) {
                        None => out.push(Value::Nil),
                        Some(Item::Str(v)) => {
                            if i > 0 && held + v.len() > budget {
                                break;
                            }
                            held += v.len();
                            out.push(Value::Data(v.clone()));
                        }
                        Some(_) => return Ok(count(i + 1)),
                    }
                }
                Value::Array(out)
            }
            ("EVAL", _) if args[1] == VERIFY => {
                let n: usize = up[2].parse().unwrap();
                let (rows, values) = args[3..].split_at(n);
                let bad = rows.iter().zip(values).position(|(key, value)| {
                    let held = self.keys.get(*key) == Some(&Item::Str(value.to_vec()));
                    let member = indexed(key).is_some_and(|(index, member)| {
                        matches!(self.keys.get(&index), Some(Item::Zset(m)) if m.contains(&member))
                    });
                    !(held && member)
                });
                count(bad.map_or(0, |at| at + 1))
            }
            ("EVAL", _) if args[1] == RELEASE => {
                if self.keys.get(args[3]) == Some(&Item::Str(args[4].to_vec())) {
                    self.keys.remove(args[3]);
                    Value::Int(1)
                } else {
                    Value::Int(0)
                }
            }
            ("EVAL", _) if args[1] == FOREIGN_SLICE => {
                let prefix = args[4];
                let meta = args[5];
                let lock = args[6];
                let stubs = &args[7..];
                let mut found = 0_i64;
                for (k, v) in &self.keys {
                    if !k.starts_with(b"busbar:") {
                        continue;
                    }
                    let fam = k.strip_prefix(prefix).and_then(|rest| rest.get(..2));
                    if matches!(fam, Some(b"r:" | b"i:" | b"s:" | b"o:"))
                        || k.as_slice() == meta
                        || k.as_slice() == lock
                    {
                        continue;
                    }
                    if stubs.contains(&k.as_slice())
                        && matches!(v, Item::Str(bytes) if bytes.as_slice() == SENTINEL)
                    {
                        continue;
                    }
                    found = 1;
                    break;
                }
                Value::Array(vec![data("0"), Value::Int(found), Value::Int(1)])
            }
            ("EVAL", _) if args[1] == BATCH_TYPES => {
                let mut out = Vec::with_capacity(args.len().saturating_sub(3));
                for key in &args[3..] {
                    let kind = match self.keys.get(*key) {
                        None => "none",
                        Some(Item::Str(_)) => "string",
                        Some(Item::Hash(_)) => "hash",
                        Some(Item::Set(_)) => "set",
                        Some(Item::Zset(_)) => "zset",
                    };
                    out.push(Value::Status(kind.into()));
                }
                Value::Array(out)
            }
            ("EVAL", _) if args[1] == BATCH_SETS => {
                let budget: usize = up[3].parse().unwrap();
                let mut held = 16;
                let mut groups = Vec::new();
                for key in &args[4..] {
                    let Some(Item::Set(members)) = self.keys.get(*key) else {
                        break;
                    };
                    held += 16 + members.iter().map(|m| 16 + m.len()).sum::<usize>();
                    if members.len() > 64 || held > budget {
                        break;
                    }
                    groups.push(Value::Array(
                        members.iter().rev().cloned().map(Value::Data).collect(),
                    ));
                }
                Value::Array(groups)
            }
            ("EVAL", _) if args[1] == BATCH_HASHES || args[1] == BATCH_HKEYS => {
                let budget: usize = up[3].parse().unwrap();
                let is_keys = args[1] == BATCH_HKEYS;
                let mut held = 16_usize;
                let mut out = Vec::new();
                let mut split = 0_i64;
                for key in &args[4..] {
                    match self.keys.get(*key) {
                        None => {
                            if held + 32 > budget {
                                split = 1;
                                break;
                            }
                            held += 32;
                            out.push(Value::Array(vec![Value::Int(1), Value::Array(Vec::new())]));
                        }
                        Some(Item::Hash(fields)) => {
                            let mut flat = Vec::with_capacity(if is_keys {
                                fields.len()
                            } else {
                                fields.len() * 2
                            });
                            let mut cost = 32_usize;
                            for (f, v) in fields {
                                cost += 16 + f.len();
                                flat.push(Value::Data(f.clone()));
                                if !is_keys {
                                    cost += 16 + v.len();
                                    flat.push(Value::Data(v.clone()));
                                }
                            }
                            if held + cost > budget {
                                split = 1;
                                break;
                            }
                            held += cost;
                            out.push(Value::Array(vec![Value::Int(1), Value::Array(flat)]));
                        }
                        Some(_) => {
                            if held + 32 > budget {
                                split = 1;
                                break;
                            }
                            held += 32;
                            out.push(Value::Array(vec![Value::Int(0), Value::Array(Vec::new())]));
                        }
                    }
                }
                Value::Array(vec![Value::Array(out), Value::Int(split)])
            }
            ("EVAL", _) => {
                assert_eq!(args[1], MOVE155, "every write is the fenced script");
                assert_eq!((args[2], args[3]), (b"1".as_slice(), LOCK));
                let call = self.fenced;
                self.fenced += 1;
                let dies = self.kill.filter(|(at, _)| *at == call);
                let answer = match dies {
                    Some((_, false)) => Value::Nil,
                    _ => self.move155(args[4], args[5], &args[6..]),
                };
                if dies.is_some() {
                    self.dead = true;
                    return Err(Fail {
                        text: "the connection was lost".into(),
                        ..Fail::default()
                    });
                }
                answer
            }
            _ => panic!("unexpected command {up:?}"),
        })
    }
    /// `MOVE155`, as the script carries it out.
    fn move155(&mut self, token: &[u8], mode: &[u8], rest: &[&[u8]]) -> Value {
        if self.keys.get(LOCK) != Some(&Item::Str(token.to_vec())) {
            return data("LEASE_LOST");
        }
        let saved = |k: &[u8]| [b"busbar155:".as_slice(), &k[7..]].concat();
        match mode {
            b"F" => {
                if self.keys.contains_key(META) {
                    return data(format!("INIT {}", String::from_utf8_lossy(META)));
                }
                for k in STUBS {
                    if self.keys.contains_key(k) {
                        return data(format!("INIT {}", String::from_utf8_lossy(k)));
                    }
                }
                for k in self.keys.keys() {
                    if scan_name(b"busbar:*", k) && k.as_slice() != LOCK {
                        return data(format!("INIT {}", String::from_utf8_lossy(k)));
                    }
                }
                for k in STUBS {
                    self.keys.insert(k.to_vec(), Item::Str(SENTINEL.to_vec()));
                }
                self.keys.remove(LOCK);
                self.keys.insert(META.to_vec(), Item::Str(rest[0].to_vec()));
            }
            b"P" => {
                if rest == [b"redo"] {
                    for k in STUBS {
                        if self.keys.get(k) != Some(&Item::Str(SENTINEL.to_vec())) {
                            return data(format!("SENTINEL {}", String::from_utf8_lossy(k)));
                        }
                    }
                    return data("OK");
                }
                let mut old = Vec::new();
                for k in STUBS {
                    let is_old = match self.keys.get(k) {
                        None => false,
                        Some(Item::Str(v)) => v.as_slice() != SENTINEL,
                        Some(_) => true,
                    };
                    if is_old && self.keys.contains_key(&saved(k)) {
                        return data(format!("DUPLICATE {}", String::from_utf8_lossy(k)));
                    }
                    old.push(is_old);
                }
                for (k, is_old) in STUBS.iter().zip(old) {
                    if is_old {
                        let v = self.keys.remove(*k).unwrap();
                        self.keys.insert(saved(k), v);
                    }
                    self.keys.insert(k.to_vec(), Item::Str(SENTINEL.to_vec()));
                }
            }
            b"M" => {
                for k in rest {
                    if self.keys.contains_key(*k) && self.keys.contains_key(&saved(k)) {
                        return data(format!("DUPLICATE {}", String::from_utf8_lossy(k)));
                    }
                }
                for k in rest {
                    if let Some(v) = self.keys.remove(*k) {
                        self.keys.insert(saved(k), v);
                    }
                }
            }
            b"I" => {
                let mut seen = BTreeSet::new();
                for pair in rest.chunks(2) {
                    if !seen.insert(pair[0]) || self.keys.contains_key(pair[0]) {
                        return data(format!("EXISTS {}", String::from_utf8_lossy(pair[0])));
                    }
                }
                for pair in rest.chunks(2) {
                    self.keys
                        .insert(pair[0].to_vec(), Item::Str(pair[1].to_vec()));
                    if let Some((index, member)) = indexed(pair[0]) {
                        let Item::Zset(members) =
                            self.keys.entry(index).or_insert(Item::Zset(Vec::new()))
                        else {
                            panic!("a namespace index is a sorted set")
                        };
                        if let Err(at) = members.binary_search(&member) {
                            members.insert(at, member);
                        }
                    }
                }
                if let Some(hook) = self.hook.take() {
                    hook(self);
                }
            }
            b"D" => {
                for k in rest {
                    if let Some((index, member)) = indexed(k) {
                        if let Some(Item::Zset(members)) = self.keys.get_mut(&index) {
                            members.retain(|m| *m != member);
                            if members.is_empty() {
                                self.keys.remove(&index);
                            }
                        }
                    }
                    self.keys.remove(*k);
                }
            }
            b"C" => {
                for k in STUBS {
                    if self.keys.get(k) != Some(&Item::Str(SENTINEL.to_vec())) {
                        return data(format!("SENTINEL {}", String::from_utf8_lossy(k)));
                    }
                }
                for k in self.keys.keys() {
                    if scan_name(OLD, k) && k.as_slice() != LOCK && !STUBS.contains(&k.as_slice()) {
                        return data(format!("LATE {}", String::from_utf8_lossy(k)));
                    }
                }
                self.keys.remove(LOCK);
                self.keys.insert(META.to_vec(), Item::Str(rest[0].to_vec()));
            }
            b"R" => {}
            other => panic!("MOVE155 mode {other:?}"),
        }
        data("OK")
    }
}

impl Server for Fake {
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
        let answer = self.answer(args);
        Box::pin(async move { answer })
    }
    fn pause(&mut self) -> Reply<'_, ()> {
        self.pauses += 1;
        Box::pin(async { Ok::<(), Fail>(()) })
    }
}

/// Run a future the fake answers at once.
fn block<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("the fake server never pends"),
    }
}

/// A gate that must not be asked.
fn never(n: u64) -> Result<(), String> {
    panic!("the recoverable gate was asked for {n}")
}

/// A gate that admits.
fn admits(_: u64) -> Result<(), String> {
    Ok(())
}

/// A 1.5.5 credential row as store-valkey v1.0.7 wrote it (serde of `CredentialSecret`, compact),
/// its secret a fixed test-only value.
fn row(form: &str) -> Vec<u8> {
    cred(form, "vk_a", u8::from(form != "Recoverable"))
}

/// The same for `key`'s `slot` (its id `cred_<key>_<slot>`).
fn cred(form: &str, key: &str, slot: u8) -> Vec<u8> {
    format!(
        "{{\"meta\":{{\"id\":\"cred_{key}_{slot}\",\"key_id\":\"{key}\",\"kind\":\"sigv4\",\"slot\":{slot},\
         \"public_id\":\"test-only-public-{slot}\",\"secret_form\":\"{form}\",\
         \"created_at\":1791956409,\"updated_at\":1791956409,\"expires_at\":null,\
         \"revoked_at\":null,\"revoke_reason\":null,\"revision\":3}},\
         \"secret\":\"v1:plain:test-only-secret-{slot}\"}}"
    )
    .into_bytes()
}

/// A 1.5.5 `VirtualKey` as v1.0.7 wrote it.
fn key_json(id: &str, deleted_at: &str) -> String {
    format!(
        "{{\"id\":\"{id}\",\"generation_hash\":\"binding:{id}:1\",\"name\":\"key {id}\",\
         \"allowed_pools\":[\"default\"],\"enabled\":true,\"created_at\":1700000000,\
         \"group\":\"team\",\"labels\":{{\"team\":\"growth\"}},\"expires_at\":null,\
         \"deleted_at\":{deleted_at},\"revision\":3}}"
    )
}

/// A 1.5.5 `AuditRecord` as v1.0.7 wrote it.
fn audit_json(seq: u64, prev: &str) -> String {
    format!(
        "{{\"seq\":{seq},\"ts\":1700000001,\"action\":\"key.create\",\"resource\":\"key:vk_a\",\
         \"outcome\":\"applied\",\"principal\":\"admin\",\"prev_hash\":\"{prev}\",\"hash\":\"h{seq}\"}}"
    )
}

fn native(physical_version: u32) -> Vec<u8> {
    crate::meta::persisted(&InfoRec {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        clock_authority: [3; 16],
        physical_version,
        durability: DUR_EPHEMERAL,
    })
    .unwrap()
    .to_vec()
}

/// The R0 row IMPORT holds under `key`, decoded.
fn imported(fake: &Fake, tag: u8, key: &[Cell<'_>]) -> Vec<u8> {
    let physical = format!("{}{}", plan(true).import, Hex(&cells::key(tag, key)));
    match fake.keys.get(physical.as_bytes()) {
        Some(Item::Str(v)) => {
            assert_eq!(v[0], 1, "a live record");
            v[1..].to_vec()
        }
        other => panic!("no IMPORT row {physical}: {other:?}"),
    }
}

fn assert_nothing_written(fake: &Fake) {
    for name in ["CLIENT", "SET", "EVAL", "DEL", "RENAME"] {
        assert!(
            fake.sent(name).is_empty(),
            "{name} was sent: {:?}",
            fake.log
        );
    }
}

/// Batched preflight reads may renew the lease, but must never change the data.
fn assert_no_fenced_writes(fake: &Fake) {
    for call in fake.sent("EVAL") {
        if call[1] == MOVE155 {
            assert_eq!(call[5].as_slice(), b"R", "only lease renewal is allowed");
        }
    }
}

/// One unfit server: how it is made unfit, the word its refusal carries and its text.
type UnfitCase = (fn(&mut Fake), Word, &'static str);

/// (vk8) On the migrate arm a Redis 7 server, a cluster endpoint, a replica, an eviction policy
/// other than `noeviction`, or AOF off with `durability: local` is refused by `server_fit` with
/// its arm's text, before `CLIENT SETNAME`: no lease key, nothing written, the keyspace as 1.5.5
/// left it.
#[test]
fn vk8_an_unfit_server_refuses_the_migrate_arm_before_client_setname() {
    let cases: [UnfitCase; 5] = [
        (
            |f| f.version = "redis_version:7.2.4",
            Word::Unsupported,
            "this 1.5.5 keyspace is on redis/valkey 7; busbar 1.6 needs a single-node server 8+: \
             upgrade the server (the data moves with it), then start 1.6.0; 1.5.5 still runs on \
             it meanwhile",
        ),
        (
            |f| f.cluster = true,
            Word::Unsupported,
            "this 1.5.5 keyspace is on a cluster endpoint; busbar 1.6 needs a single-node server 8+",
        ),
        (
            |f| f.replica = true,
            Word::Config,
            "v4 requires an authoritative writable primary; point `url` at the primary, then \
             start 1.6.0",
        ),
        (
            |f| f.policy = "allkeys-lru",
            Word::Config,
            "maxmemory-policy is 'allkeys-lru', not 'noeviction'",
        ),
        (
            |f| f.aof = false,
            Word::Config,
            "local durability requires healthy AOF with appendfsync always and no fsync \
             suppression; fix the server setting, then start 1.6.0",
        ),
    ];
    for (unfit, word, text) in cases {
        let mut fake = Fake::fixture();
        unfit(&mut fake);
        let before = fake.keys.clone();
        let refusal = block(run(&mut fake, &plan(true), &mut never)).expect_err("an unfit server");
        assert_eq!(refusal.word, Some(word), "{refusal:?}");
        assert!(refusal.text.contains(text), "{refusal:?}");
        assert_nothing_written(&fake);
        assert_eq!(fake.keys, before, "the keyspace is as 1.5.5 left it");
    }
}

/// (vk8b) A pre-1.5.5 keyspace (the text-E arm: `busbar:schema` below 6, or absent with
/// `busbar:*` keys) on Redis 7 or a cluster endpoint is refused with text E unchanged, and
/// `server_fit` is never called (call counter 0).
#[test]
fn vk8b_text_e_on_redis_7_or_a_cluster_never_calls_server_fit() {
    let servers: [fn(&mut Fake); 2] = [|f| f.version = "redis_version:7.2.4", |f| f.cluster = true];
    for unfit in servers {
        for found in ["5", "absent"] {
            let mut fake = Fake::fit();
            unfit(&mut fake);
            if found == "absent" {
                fake.put("busbar:keys", Item::Set(BTreeSet::new()));
            } else {
                fake.put("busbar:schema", str_item(found));
            }
            let refusal = block(run(&mut fake, &plan(true), &mut never)).expect_err("text E");
            assert_eq!(
                refusal.render(),
                format!(
                    "UNSUPPORTED: this valkey/redis keyspace has busbar:schema = {found}, from \
                     before busbar 1.5.5's format 6 (store-redis v1.0.0 wrote 5). busbar 1.5.5 \
                     deletes every busbar:* key when it opens it, so 'upgrade to 1.5.5 first' \
                     would erase this data, and 1.6.0 cannot read it. Back up the keyspace now \
                     (BGSAVE, or DUMP the busbar:* keys) and export what you need with your own \
                     tools; then start 1.6.0 on an empty db"
                )
            );
            assert_eq!(fake.fit_calls(), 0, "server_fit was called: {:?}", fake.log);
            assert_nothing_written(&fake);
        }
    }
}

/// (8b) The current arm is one `GET busbar:v4:metadata`: no 1.5.5 name is read, and `server_fit`
/// is not called from the migration (only `connected()` calls it).
#[test]
fn the_current_arm_is_one_get_of_the_native_marker() {
    let mut fake = Fake::fit().legacy();
    fake.put("busbar:v4:metadata", Item::Str(native(PHYSICAL_VERSION)));
    assert_eq!(
        block(run(&mut fake, &plan(true), &mut never)),
        Ok((Arm::Current, None))
    );
    assert_eq!(fake.log, vec![vec![b"GET".to_vec(), META.to_vec()]]);
}

/// (3)-(5) A marker above the store's physical format is NEWER, below it UNSUPPORTED (the
/// receipt era with its own text), and one that does not decode UNKNOWN naming it; each after the
/// one marker read, with nothing written.
#[test]
fn the_native_marker_verdicts_refuse_newer_older_and_unreadable_formats() {
    for (marker, word, text) in [
        (
            native(PHYSICAL_VERSION + 1),
            Word::Newer,
            "start the busbar release that wrote it",
        ),
        (
            native(RECEIPT_ERA_VERSION),
            Word::Unsupported,
            RECEIPT_ERA_REFUSAL,
        ),
        (
            b"not a marker".to_vec(),
            Word::Unknown,
            "busbar:v4:metadata",
        ),
    ] {
        let mut fake = Fake::fit();
        fake.put("busbar:v4:metadata", Item::Str(marker));
        let refusal = block(run(&mut fake, &plan(true), &mut never)).expect_err("refused");
        assert_eq!(refusal.word, Some(word), "{refusal:?}");
        assert!(refusal.text.contains(text), "{refusal:?}");
        assert_eq!(fake.log.len(), 1, "{:?}", fake.log);
    }
}

/// (rg5) The count is exact: over v1.0.7's rows, two `Recoverable` and one `Digest` member give
/// n0 = 2, and the gate is asked once with 2. A lowercase `recoverable` is not serde's variant.
#[test]
fn rg5_the_recoverable_count_is_exact() {
    assert_eq!(form(&row("Recoverable")), Form::Recoverable);
    assert_eq!(form(&row("Digest")), Form::Other);
    assert_eq!(form(&row("recoverable")), Form::Other);
    assert_eq!(form(b"{\"meta\":"), Form::Malformed);
    let mut fake = Fake::fixture();
    fake.put(
        "busbar:cred:vk_b:sigv4:0",
        Item::Str(cred("Recoverable", "vk_b", 0)),
    );
    let Some(Item::Zset(members)) = fake.keys.get_mut(b"busbar:creds:byrev".as_slice()) else {
        panic!("the fixture's credential index")
    };
    members.push(s("vk_b:sigv4:0"));
    assert!(String::from_utf8(row("Recoverable"))
        .unwrap()
        .contains("\"secret_form\":\"Recoverable\""));
    let mut asked = Vec::new();
    let (_, report) = block(run(&mut fake, &plan(true), &mut |n| {
        asked.push(n);
        Ok(())
    }))
    .expect("migrated");
    assert_eq!(asked, [2]);
    assert_eq!(report.expect("a report").tally.recoverable, 2);
}

/// (rg2, 18) Zero recoverable rows never ask the gate and the store migrates; a credential row
/// whose JSON does not read is UNKNOWN naming its key, refused in the preflight before any write.
#[test]
fn rg2_no_recoverable_row_never_asks_the_gate_and_an_unreadable_row_writes_nothing() {
    let mut fake = Fake::fixture();
    fake.put(
        "busbar:cred:vk_a:sigv4:0",
        Item::Str(cred("Digest", "vk_a", 0)),
    );
    let (arm, _) = block(run(&mut fake, &plan(true), &mut never)).expect("migrated");
    assert_eq!(arm, Arm::Migrate);

    let mut fake = Fake::fixture();
    fake.put("busbar:cred:vk_a:sigv4:1", str_item("{\"meta\":{"));
    let before = fake.keys.clone();
    let refusal = block(run(&mut fake, &plan(true), &mut never)).expect_err("malformed");
    assert_eq!(refusal.word, Some(Word::Unknown));
    assert!(
        refusal.text.contains("busbar:cred:vk_a:sigv4:1"),
        "{refusal:?}"
    );
    assert_eq!(fake.keys, before, "the lease came and went; nothing else");
    assert_no_fenced_writes(&fake);
}

/// (19, 22, 34) A full migration: every core-kind R0 row is what 1.5.5's own read returns and every
/// legacy record one legacy row as stored (OP-S1..S3, `r0_rows_opaque` holds the full proof), SUMMARY
/// carries the counts and the digest, the 1.5.5 names hold the sentinels or nothing, the saved
/// copies are byte-identical to the source, the native marker is written last and the lease is
/// gone; the report names the store, the arm and the counts, with the idle-client WARN.
#[test]
fn a_1_5_5_keyspace_migrates_into_import_with_its_summary_and_report() {
    let mut fake = Fake::fixture();
    fake.timeout = "300";
    let source = fake.keys.clone();
    let (arm, report) = block(run(&mut fake, &plan(true), &mut admits)).expect("migrated");
    assert_eq!(arm, Arm::Migrate);
    let report = report.expect("a report");
    assert_eq!(
        report.lines(),
        [
            "store busbar-store-valkey: arm migrate",
            "rows imported of source rows: KEY 0 of 0, CREDENTIAL 2 of 2, REVISION 1 of 1, \
             DENY 1 of 1, USAGE 0 of 0, METERING 0 of 0, AUDIT 2 of 2, ROW 7 of 7",
            "recoverable credentials 1, ignored 3",
            "WARN: this server closes clients idle for 300 s, so an idle 1.5.5 cannot be listed; \
             confirm every 1.5.5 instance is stopped",
        ]
    );
    let quiet = Report {
        idle_timeout: None,
        ..report
    };
    assert!(quiet.lines().iter().all(|line| !line.starts_with("WARN")));

    // The 1.5.5 names: the four stubs hold the sentinel, every other one moved.
    for (key, item) in &source {
        let saved = [b"busbar155:".as_slice(), &key[7..]].concat();
        assert_eq!(
            fake.keys.get(&saved),
            Some(item),
            "{}",
            String::from_utf8_lossy(key)
        );
        if STUBS.contains(&key.as_slice()) {
            assert_eq!(fake.keys.get(key), Some(&Item::Str(SENTINEL.to_vec())));
        } else {
            assert!(
                !fake.keys.contains_key(key),
                "{}",
                String::from_utf8_lossy(key)
            );
        }
    }
    assert_eq!(
        fake.keys.get(META),
        Some(&Item::Str(native(PHYSICAL_VERSION)))
    );
    assert!(!fake.keys.contains_key(LOCK));
    assert_eq!(
        fake.import().len(),
        2 + 1 + 1 + 2 + (2 + 4 + 1) + 3 + 1,
        "core-kind rows, legacy rows, three legacy heads and SUMMARY"
    );

    use crate::cells::{decode, SUMMARY_CELLS};
    let key = imported(&fake, table::ROW, &[Cell::Text("keys"), Cell::Text("vk_b")]);
    assert_eq!(
        decode(&key).unwrap(),
        [
            Cell::Text("keys"),
            Cell::Text("vk_b"),
            Cell::Text("key vk_b"),
            Cell::Text("team"),
            Cell::Text("[\"default\"]"),
            Cell::Text("{\"team\":\"growth\"}"),
            Cell::Int(1),
            Cell::Text("binding:vk_b:1"),
            Cell::Int(1_700_000_000),
            Cell::Null,
            Cell::Int(1_700_000_500),
            Cell::Int(3),
        ],
        "valkey keeps no updated_at: the keys head names none"
    );
    let cred = imported(&fake, table::CREDENTIAL, &[Cell::Text("cred_vk_a_0")]);
    let cred = decode(&cred).unwrap();
    assert_eq!(cred[5], Cell::Text("v1:plain:test-only-secret-0"));
    assert_eq!(cred[6], Cell::Text("recoverable"));
    let digest = imported(&fake, table::CREDENTIAL, &[Cell::Text("cred_vk_a_1")]);
    assert_eq!(decode(&digest).unwrap()[6], Cell::Text("digest"));
    let revision = imported(&fake, table::REVISION, &[]);
    assert_eq!(decode(&revision).unwrap(), [Cell::Int(7)]);
    let deny = imported(&fake, table::DENY, &[Cell::Text("alice")]);
    assert_eq!(
        decode(&deny).unwrap(),
        [
            Cell::Text("alice"),
            Cell::Text("left the company"),
            Cell::Int(0)
        ]
    );
    let usage = |model: &str| {
        imported(
            &fake,
            table::ROW,
            &[
                Cell::Text("usage_windows"),
                Cell::Int(WINDOW),
                Cell::Text(BUCKET),
                Cell::Text(model),
            ],
        )
    };
    assert_eq!(
        decode(&usage("")).unwrap()[4..],
        [
            Cell::Int(5),
            Cell::Int(4),
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(0),
        ],
        "the head row holds the request counts"
    );
    assert_eq!(
        decode(&usage("claude")).unwrap()[4..],
        [
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(-3),
            Cell::Int(0),
        ],
        "the negative counter is copied as stored (core reads it as 0)"
    );
    assert_eq!(
        decode(&usage("gpt-4o")).unwrap()[4..],
        [
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(100),
            Cell::Int(20),
            Cell::Int(0),
            Cell::Int(0),
        ]
    );
    let headless = |model: &str| {
        let key = cells::key(
            table::ROW,
            &[
                Cell::Text("usage_windows"),
                Cell::Int(1_700_000_060),
                Cell::Text("grp:team"),
                Cell::Text(model),
            ],
        );
        fake.keys
            .contains_key(format!("{}{}", plan(true).import, Hex(&key)).as_bytes())
    };
    assert!(
        headless("gpt-4o") && !headless(""),
        "a bucket with no request field has its model row and no head row"
    );
    let metering = imported(
        &fake,
        table::ROW,
        &[
            Cell::Text("usage_metering"),
            Cell::Text("1700000000"),
            Cell::Text("vk_a"),
            Cell::Text("openai"),
            Cell::Text("gpt-4o"),
        ],
    );
    assert_eq!(
        decode(&metering).unwrap()[5..],
        [
            Cell::Text("team"),
            Cell::Text("v1"),
            Cell::Int(5),
            Cell::Int(4),
            Cell::Int(100),
            Cell::Int(20),
            Cell::Int(0),
            Cell::Int(0),
        ]
    );
    let audit = imported(&fake, table::AUDIT, &[Cell::Int(2)]);
    assert_eq!(
        decode(&audit).unwrap()[6..],
        [Cell::Text("h1"), Cell::Text("h2")]
    );
    let summary = imported(&fake, table::SUMMARY, &[]);
    let summary = decode(&summary).unwrap();
    assert_eq!(summary.len(), SUMMARY_CELLS);
    assert_eq!(
        summary[..2],
        [Cell::Int(6), Cell::Int(i64::from(PHYSICAL_VERSION))]
    );
    for tag in [table::KEY, table::USAGE, table::METERING] {
        let at = 2 + 3 * (usize::from(tag) - 1);
        assert_eq!(
            summary[at..at + 3],
            [Cell::Int(0), Cell::Int(0), Cell::Int(0)],
            "no row under a retired tag"
        );
    }
    assert_eq!(
        summary[2 + 3 * 7..2 + 3 * 8],
        [Cell::Int(7), Cell::Int(7), Cell::Int(0)],
        "ROW: 7 source rows, 7 legacy rows, 0 consumed"
    );
    assert_eq!(
        summary[26..28],
        [Cell::Int(0), Cell::Int(3)],
        "no headless cell (the store groups nothing), 3 ignored"
    );
    assert!(matches!(summary[28], Cell::Blob(d) if d.len() == 32));
}

/// (33) A kill at every step boundary converges: whichever fenced call the process dies at, before
/// or after carrying it out, the next boot (migrate arm before the poison, redo after it, current
/// after the record) ends in exactly the keyspace an uninterrupted migration leaves.
#[test]
fn a_kill_at_each_step_boundary_converges_on_the_next_boot() {
    let mut whole = Fake::fixture();
    block(run(&mut whole, &plan(true), &mut admits)).expect("uninterrupted");
    let calls = whole.fenced;
    assert!(
        calls >= 5,
        "renew, poison, move, rows, SUMMARY and record: {calls}"
    );
    for at in 0..calls {
        for applied in [false, true] {
            let mut fake = Fake::fixture();
            fake.kill = Some((at, applied));
            let died = block(run(&mut fake, &plan(true), &mut admits));
            assert!(died.is_err() && fake.dead, "killed at {at} ({applied})");
            fake.reboot();
            let (arm, _) = block(run(&mut fake, &plan(true), &mut admits))
                .unwrap_or_else(|r| panic!("resumed after a kill at {at} ({applied}): {r:?}"));
            assert!(
                matches!(arm, Arm::Migrate | Arm::Redo | Arm::Current),
                "{arm:?}"
            );
            assert_eq!(
                fake.keys, whole.keys,
                "a kill at fenced call {at} ({applied}) converged"
            );
        }
    }
}

/// (rg4, 33) The redo arm: on an unfit server it refuses with the redo text and writes nothing; a
/// refusing gate comes back with core's text unchanged and leaves the store as the earlier
/// attempt left it; once the gate admits, the same store completes.
#[test]
fn rg4_the_redo_arm_refused_by_the_gate_is_unchanged_and_resumes_once_admitted() {
    let mut fake = Fake::fixture();
    fake.interrupt_after_import();
    let interrupted = fake.keys.clone();

    let mut unfit = fake.clone();
    unfit.version = "redis_version:7.0.15";
    unfit.log.clear();
    let refusal = block(run(&mut unfit, &plan(true), &mut never)).expect_err("unfit");
    assert_eq!(refusal.word, Some(Word::Unsupported));
    assert!(
        refusal
            .text
            .contains("this interrupted upgrade's keyspace is on redis/valkey 7"),
        "{refusal:?}"
    );
    assert_nothing_written(&unfit);

    let core = "CONFIG: add credentials.at_rest.key, then start 1.6.0 again";
    let refusal = block(run(&mut fake, &plan(true), &mut |_| Err(core.to_string())))
        .expect_err("the gate refused");
    assert_eq!(refusal.render(), core);
    assert_eq!(fake.keys, interrupted, "as the earlier attempt left it");

    let mut asked = Vec::new();
    let (arm, _) = block(run(&mut fake, &plan(true), &mut |n| {
        asked.push(n);
        Ok(())
    }))
    .expect("completed");
    assert_eq!((arm, asked), (Arm::Redo, vec![1]));
    assert!(fake.keys.contains_key(META));

    let mut fake = Fake::fit();
    fake.put("busbar:schema", Item::Str(SENTINEL.to_vec()));
    let refusal = block(detect(&mut fake)).expect_err("no saved schema");
    assert_eq!(refusal.word, Some(Word::Unknown));
}

/// (29) A 1.5.5 that writes after the move is caught at the point of no return: LIVE_WRITER
/// naming the key, IMPORT deleted, poison and move kept, the key kept, no marker. Once it is
/// handled, the next boot redoes and completes.
#[test]
fn a_1_5_5_write_after_the_move_is_refused_and_the_next_boot_redoes() {
    let mut fake = Fake::fixture();
    fake.hook = Some(|f| f.put("busbar:usage:vk_a:1700000120", hash(&[("requests", "1")])));
    let refusal = block(run(&mut fake, &plan(true), &mut admits)).expect_err("reappeared");
    assert_eq!(refusal.word, Some(Word::LiveWriter));
    assert!(
        refusal.text.contains("busbar:usage:vk_a:1700000120"),
        "{refusal:?}"
    );
    assert!(fake.import().is_empty(), "IMPORT deleted");
    assert!(fake
        .keys
        .contains_key(b"busbar:usage:vk_a:1700000120".as_slice()));
    assert!(fake.keys.contains_key(b"busbar155:schema".as_slice()));
    assert!(!fake.keys.contains_key(META) && !fake.keys.contains_key(LOCK));

    fake.keys.remove(b"busbar:usage:vk_a:1700000120".as_slice());
    let (arm, _) = block(run(&mut fake, &plan(true), &mut admits)).expect("redone");
    assert_eq!(arm, Arm::Redo);
    let mut whole = Fake::fixture();
    block(run(&mut whole, &plan(true), &mut admits)).expect("uninterrupted");
    assert_eq!(fake.keys, whole.keys);
}

/// (20) Nothing invented: an IMPORT row altered after it is written fails the verify, and every
/// IMPORT row is deleted; no marker is written.
#[test]
fn an_altered_import_row_fails_the_verify() {
    let mut fake = Fake::fixture();
    fake.hook = Some(|f| {
        let key = f.import()[0].clone();
        f.keys.insert(key, Item::Str(vec![1, 0, 0, 0]));
    });
    let refusal = block(run(&mut fake, &plan(true), &mut admits)).expect_err("verify");
    assert_eq!(refusal.word, Some(Word::Verify), "{refusal:?}");
    assert!(fake.import().is_empty(), "IMPORT deleted");
    assert!(!fake.keys.contains_key(META));
}

/// (14) An idle 1.5.5 client on the store's db is a live writer, retried every second for 10 s;
/// this connection, a `busbar-1.6` peer, a replica link and a client on another db are not.
/// `CLIENT LIST` denied fails closed with the grant text.
#[test]
fn live_writers_are_listed_and_refused_after_ten_seconds() {
    let list = format!(
        "id={OWN} addr=127.0.0.1:50000 name=busbar-1.6 flags=N db=0\n\
         id=8 addr=10.0.0.2:41000 name=busbar-1.6 flags=N db=0\n\
         id=9 addr=10.0.0.3:6379 name= flags=S db=0\n\
         id=10 addr=10.0.0.4:42000 name= flags=N db=1\n\
         id=12 addr=10.0.0.5:43000 name= idle=4 flags=N db=0\n"
    );
    assert_eq!(
        others(list.as_bytes(), 0, OWN),
        ["id=12 addr=10.0.0.5:43000 name="]
    );
    let mut fake = Fake::fixture();
    fake.clients = list;
    let before = fake.keys.clone();
    let refusal = block(run(&mut fake, &plan(true), &mut never)).expect_err("a live writer");
    assert_eq!(refusal.word, Some(Word::LiveWriter));
    assert!(
        refusal.text.contains("id=12 addr=10.0.0.5:43000"),
        "{refusal:?}"
    );
    assert_eq!(
        fake.sent("CLIENT").len(),
        1 + 1 + 10,
        "SETNAME, ID, then ten lists"
    );
    assert_eq!(fake.pauses, 9);
    assert_eq!(fake.keys, before, "no lease taken");

    let mut fake = Fake::fit();
    fake.list_denied = true;
    let refusal = block(live_writers(&mut fake, 0)).expect_err("denied");
    assert_eq!(refusal.word, Some(Word::LiveWriter));
    assert!(refusal.text.contains("grant +client|list"), "{refusal:?}");
}

/// (16) A peer's lease is waited on every second; once it is gone the store takes it.
#[test]
fn a_peer_lease_is_waited_on_then_taken() {
    let mut fake = Fake::fit();
    fake.lease_busy = 3;
    let token = block(take_lease(&mut fake, &[7; 16])).expect("taken");
    assert_eq!(fake.pauses, 3);
    assert_eq!(token.len(), 32);
    assert_eq!(fake.keys.get(LOCK), Some(&Item::Str(token.into_bytes())));
}

/// (9) and the fresh arm: 1.5.5 data under `durability: ephemeral` is CONFIG before any server
/// check; an empty ephemeral db is left to `connected()`; an empty local db on an unfit server
/// gets the fresh text, which makes no 1.5.5 claim; on a fit one it is one fenced call that
/// writes the four sentinels, drops the lease and writes the native marker last.
#[test]
fn ephemeral_guard_and_fresh_arm() {
    let mut fake = Fake::fit().legacy();
    let refusal = block(run(&mut fake, &plan(false), &mut never)).expect_err("guard");
    assert_eq!(
        refusal.render(),
        "CONFIG: 1.5.5 data found, but this store is configured ephemeral; set durability: local"
    );
    assert_eq!(fake.fit_calls(), 0);
    assert_nothing_written(&fake);

    let mut fake = Fake::fit();
    assert_eq!(
        block(run(&mut fake, &plan(false), &mut never)),
        Ok((Arm::Fresh, None))
    );
    assert_eq!(fake.fit_calls(), 0);
    assert!(fake.keys.is_empty());

    let mut fake = Fake::fit();
    fake.version = "redis_version:7.2.4";
    let refusal = block(run(&mut fake, &plan(true), &mut never)).expect_err("unfit");
    assert_eq!(
        refusal.render(),
        "UNSUPPORTED: this redis/valkey server is 7; busbar 1.6 needs a single-node server 8+: \
         point `url` at one, then start 1.6.0"
    );
    assert_nothing_written(&fake);

    let mut fake = Fake::fit();
    assert_eq!(
        block(run(&mut fake, &plan(true), &mut never)),
        Ok((Arm::Fresh, None))
    );
    let mut expected: BTreeMap<Vec<u8>, Item> = STUBS
        .iter()
        .map(|k| (k.to_vec(), Item::Str(SENTINEL.to_vec())))
        .collect();
    expected.insert(META.to_vec(), Item::Str(native(PHYSICAL_VERSION)));
    assert_eq!(fake.keys, expected);
    assert_eq!(fake.fenced, 1);
}

/// The gate fails closed: when core's gate refuses the recoverable rows, the store opens with
/// core's text unchanged, having written nothing.
#[test]
fn the_gate_refusing_recoverable_rows_refuses_config_and_writes_nothing() {
    let mut fake = Fake::fixture();
    fake.put(
        "busbar:cred:vk_b:sigv4:0",
        Item::Str(cred("Recoverable", "vk_b", 0)),
    );
    let Some(Item::Zset(members)) = fake.keys.get_mut(b"busbar:creds:byrev".as_slice()) else {
        panic!("the fixture's credential index")
    };
    members.push(s("vk_b:sigv4:0"));
    let before = fake.keys.clone();
    let core = "CONFIG: this store holds 2 recoverable credentials; add credentials.at_rest.key";
    let refused = block(run(&mut fake, &plan(true), &mut |n| {
        assert_eq!(n, 2);
        Err(core.to_string())
    }))
    .expect_err("the gate refused");
    assert_eq!(refused.word, None);
    assert_eq!(refused.render(), core);
    assert_eq!(fake.keys, before, "nothing written");
}

/// `MOVE155`'s `indexed`, as the script matches it: a record key's namespace index and member.
fn indexed(key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let key = std::str::from_utf8(key).ok()?;
    let (dataset, rest) = key.strip_prefix("busbar:v4:{")?.split_once("}:r:")?;
    let (ns, member) = rest.split_once(':')?;
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    (!dataset.is_empty() && hex(dataset) && !ns.is_empty() && hex(ns) && hex(member)).then(|| {
        (
            format!("busbar:v4:{{{dataset}}}:i:{ns}").into_bytes(),
            member.as_bytes().to_vec(),
        )
    })
}

/// An upgrade indexes every IMPORT row it writes in IMPORT's namespace index, so the store serves scans and
/// range deletes over the imported rows from its first op (V-RANGE); a deleted IMPORT row leaves the index.
#[test]
fn import_rows_are_indexed_as_they_are_written() {
    let mut fake = Fake::fixture();
    let (arm, _) = block(run(&mut fake, &plan(true), &mut admits)).expect("migrated");
    assert_eq!(arm, Arm::Migrate);
    let rows: Vec<Vec<u8>> = fake.import().into_iter().cloned().collect();
    assert!(!rows.is_empty());
    let index = format!("busbar:v4:{{{}}}:i:{}", Hex(&[1; 16]), Hex(&IMPORT_NS)).into_bytes();
    let Some(Item::Zset(members)) = fake.keys.get(&index) else {
        panic!("IMPORT's namespace index")
    };
    let prefix = plan(true).import.into_bytes();
    let mut expected: Vec<Vec<u8>> = rows.iter().map(|k| k[prefix.len()..].to_vec()).collect();
    expected.sort();
    assert_eq!(*members, expected);
}

#[path = "r0_rows_opaque.rs"]
mod r0_rows_opaque;

#[test]
fn dangling_key_index_members_are_ignored_by_migration_verification() {
    let mut fake = Fake::fixture();
    let Some(Item::Zset(members)) = fake.keys.get_mut(b"busbar:keys:byrev".as_slice()) else {
        panic!("the fixture's key index")
    };
    // Cross a page boundary as well as retaining both real keys.
    members.extend((0..PAGE).map(|n| format!("gone_{n}").into_bytes()));
    let (_, report) = block(run(&mut fake, &plan(true), &mut admits)).expect("migrated");
    let tally = report.expect("a report").tally;
    assert_eq!(tally.source[usize::from(table::ROW)], 7);
    assert_eq!(tally.fold[usize::from(table::ROW)], 7);
    assert_eq!(tally.ignored, 3 + PAGE as u64);
    assert_eq!(block(detect(&mut fake)), Ok(Arm::Current));
}

#[test]
fn legacy_unsigned_fields_refuse_overflow_before_poison_and_preserve_the_boundary() {
    for (family, fields) in [
        (
            "key",
            vec![
                ("created_at", 8),
                ("expires_at", 9),
                ("deleted_at", 10),
                ("revision", 11),
            ],
        ),
        (
            "credential",
            vec![
                ("created_at", 7),
                ("updated_at", 8),
                ("expires_at", 9),
                ("revoked_at", 10),
                ("revision", 12),
            ],
        ),
        ("audit", vec![("seq", 0), ("ts", 1)]),
    ] {
        for (field, cell) in fields {
            for value in [i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX] {
                let mut fake = Fake::fixture();
                let (key, bytes) = match family {
                    "key" => ("busbar:key:vk_a", key_json("vk_a", "null").into_bytes()),
                    "credential" => ("busbar:cred:vk_a:sigv4:0", row("Recoverable")),
                    _ => ("busbar:audit", audit_json(1, "").into_bytes()),
                };
                let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                if family == "credential" {
                    json["meta"][field] = value.into();
                } else {
                    json[field] = value.into();
                }
                let bytes = serde_json::to_vec(&json).unwrap();
                fake.put(
                    key,
                    if family == "audit" {
                        Item::Zset(vec![bytes])
                    } else {
                        Item::Str(bytes)
                    },
                );
                let before = fake.keys.clone();
                let result = block(run(&mut fake, &plan(true), &mut admits));
                if value > i64::MAX as u64 {
                    let refusal = result.expect_err("unrepresentable integer refused");
                    assert_eq!(refusal.word, Some(Word::Unknown));
                    assert!(refusal.text.contains(key), "{refusal:?}");
                    assert!(refusal.text.contains(field), "{refusal:?}");
                    assert_eq!(fake.keys, before, "{family}.{field}: refused before poison");
                    assert_no_fenced_writes(&fake);
                } else {
                    result.expect("i64::MAX is representable");
                    let value = match family {
                        "key" => {
                            imported(&fake, table::ROW, &[Cell::Text("keys"), Cell::Text("vk_a")])
                        }
                        "credential" => {
                            imported(&fake, table::CREDENTIAL, &[Cell::Text("cred_vk_a_0")])
                        }
                        _ => imported(
                            &fake,
                            table::AUDIT,
                            &[Cell::Int(if field == "seq" { i64::MAX } else { 1 })],
                        ),
                    };
                    assert_eq!(
                        crate::cells::decode(&value).unwrap()[cell],
                        Cell::Int(i64::MAX)
                    );
                }
            }
        }
    }
}

#[test]
fn cursor_page_and_retained_key_limits_are_inclusive() {
    let mut budget = CursorBudget::within(2, 2);
    assert!(budget.page().is_ok());
    assert!(budget.page().is_ok());
    assert_eq!(budget.page().unwrap_err().word, Some(Word::Limit));
    assert!(budget.retain(2).is_ok());
    assert_eq!(budget.retain(3).unwrap_err().word, Some(Word::Limit));
}

#[test]
fn scan_literal_prefix_and_legacy_exclusion_match_callers() {
    assert!(scan_name(b"busbar155:usage:*", b"busbar155:usage:"));
    assert!(!scan_name(b"busbar155:usage:*", b"x"));
    assert!(!scan_name(b"busbar155:usage:*", b"busbar155:metering:x"));
    assert!(scan_name(OLD, b"busbar:schema"));
    assert!(scan_name(OLD, b"busbar:migrate:lock"));
    assert!(scan_name(OLD, b"busbar:V"));
    assert!(!scan_name(OLD, b"busbar:"));
    assert!(!scan_name(OLD, b"busbar:v4:metadata"));
    assert!(!scan_name(OLD, b"busbar155:schema"));
}

#[test]
fn sscan_members_remain_opaque() {
    let mut fake = Fake::fit();
    fake.put(
        "members",
        Item::Set([s("x"), s("outside:prefix")].into_iter().collect()),
    );
    let members = block(cursor_all(
        &mut fake,
        "token",
        &[b"SSCAN", b"members"],
        &[b"COUNT", SCAN_COUNT],
        &mut LeaseKeepalive::new(),
    ))
    .unwrap();
    assert_eq!(members, [s("x"), s("outside:prefix")].into_iter().collect());
}

/// A normal scripted server with one inspection command unavailable or definitively denied.
struct InspectionFailure {
    inner: Fake,
    command: Vec<&'static [u8]>,
    denied: bool,
}

impl Server for InspectionFailure {
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
        let answer = if args.starts_with(&self.command) {
            Err(Fail {
                denied: self.denied,
                text: if self.denied {
                    "NOPERM inspection denied"
                } else {
                    "read: timed out"
                }
                .into(),
                ..Fail::default()
            })
        } else {
            self.inner.answer(args)
        };
        Box::pin(async move { answer })
    }
}

#[test]
fn migration_command_denials_are_configuration_errors_and_timeouts_are_transient() {
    let commands: Vec<Vec<&[u8]>> = vec![
        vec![b"GET", META],
        vec![b"SCAN"],
        vec![b"SSCAN"],
        vec![b"ZRANGE"],
        vec![b"EVAL", BATCH_GET],
        vec![b"EVAL", BATCH_TYPES],
        vec![b"EVAL", VERIFY],
        vec![b"ZCARD"],
        vec![b"SCARD"],
        vec![b"EXISTS"],
    ];
    for command in commands {
        for (denied, word) in [(true, Word::Config), (false, Word::Store)] {
            let mut server = InspectionFailure {
                inner: Fake::fixture(),
                command: command.clone(),
                denied,
            };
            let err = block(run(&mut server, &plan(true), &mut admits)).unwrap_err();
            assert_eq!(err.word, Some(word), "{command:?}: {err:?}");
        }
    }
}

#[test]
fn inspection_failures_keep_transient_and_capability_denials_distinct_before_migration() {
    let commands: Vec<Vec<&[u8]>> = vec![
        vec![b"CONFIG", b"GET", b"maxmemory-policy"],
        vec![b"INFO", b"server"],
        vec![b"INFO", b"cluster"],
        vec![b"ROLE"],
        vec![b"CONFIG", b"GET", b"appendonly"],
        vec![b"INFO", b"persistence"],
    ];
    for legacy in [false, true] {
        for command in &commands {
            for denied in [false, true] {
                let inner = if legacy {
                    Fake::fit().legacy()
                } else {
                    Fake::fit()
                };
                let before = inner.keys.clone();
                let mut server = InspectionFailure {
                    inner,
                    command: command.clone(),
                    denied,
                };
                let error = block(run(&mut server, &plan(true), &mut |_| Ok(()))).unwrap_err();
                assert_eq!(
                    error.word,
                    Some(if denied { Word::Config } else { Word::Store }),
                    "legacy={legacy} denied={denied} command={command:?}: {}",
                    error.render()
                );
                assert_eq!(server.inner.keys, before);
                if !denied {
                    assert!(!error.text.contains("fix the server setting"));
                    assert!(!error.text.contains("grant"));
                }
            }
        }
    }
}

#[test]
fn migration_client_setup_and_timeout_inspection_keep_transient_failures_retryable() {
    for command in [
        vec![b"CLIENT".as_slice(), b"SETNAME".as_slice()],
        vec![
            b"CONFIG".as_slice(),
            b"GET".as_slice(),
            b"timeout".as_slice(),
        ],
    ] {
        for denied in [false, true] {
            let inner = Fake::fit().legacy();
            let before = inner.keys.clone();
            let mut server = InspectionFailure {
                inner,
                command: command.clone(),
                denied,
            };
            let error = block(run(&mut server, &plan(true), &mut |_| Ok(()))).unwrap_err();
            assert_eq!(
                error.word,
                Some(if denied { Word::Config } else { Word::Store })
            );
            assert_eq!(server.inner.keys, before);
            assert_eq!(error.text.contains("grant"), denied, "{}", error.render());
            if !denied {
                assert!(error.text.contains("read: timed out"));
            }
        }
    }
}

#[test]
fn converted_credentials_preserve_json_string_escapes() {
    for (token, expected) in [
        (r#""""#, ""),
        (r#""line\nquote\"slash\\""#, "line\nquote\"slash\\"),
        (r#""日本語 \uD83D\uDE03""#, "日本語 😃"),
    ] {
        let mut fake = Fake::fixture();
        let fixture = String::from_utf8(row("Recoverable")).unwrap();
        fake.put(
            "busbar:cred:vk_a:sigv4:0",
            str_item(&fixture.replace(r#""v1:plain:test-only-secret-0""#, token)),
        );
        block(run(&mut fake, &plan(true), &mut admits)).unwrap();
        let encoded = imported(&fake, table::CREDENTIAL, &[Cell::Text("cred_vk_a_0")]);
        assert_eq!(cells::decode(&encoded).unwrap()[5], Cell::Text(expected));
    }
}

#[test]
fn count_replies_require_nonnegative_cardinalities() {
    for command in [b"ZCARD".as_slice(), b"SCARD", b"EXISTS"] {
        let args = [command, b"key".as_slice()];
        assert_eq!(count_value(&args, Value::Int(0)).unwrap(), 0);
        assert_eq!(count_value(&args, Value::Int(1)).unwrap(), 1);
        assert_eq!(
            count_value(&args, Value::Int(-1)).unwrap_err().word,
            Some(Word::Store)
        );
    }
}

#[test]
fn exists_count_is_bounded_by_named_keys_including_duplicates() {
    let args: [&[u8]; 3] = [b"EXISTS", b"key", b"key"];
    assert_eq!(count_value(&args, Value::Int(2)).unwrap(), 2);
    assert_eq!(
        count_value(&args, Value::Int(3)).unwrap_err().word,
        Some(Word::Store)
    );
    assert_eq!(
        count_value(&[b"ZCARD", b"key"], Value::Int(i64::MAX)).unwrap(),
        i64::MAX as u64
    );
    assert_eq!(
        count_value(&args, Value::Nil).unwrap_err().word,
        Some(Word::Store)
    );
}

#[test]
fn elapsed_lease_time_is_checked_before_cursor_and_count_exchanges() {
    let mut fake = Fake::fit();
    fake.put("busbar:migrate:lock", str_item("token"));
    let mut keepalive = LeaseKeepalive::new();
    keepalive.last -= LEASE_RENEW_INTERVAL;
    block(scan_all(
        &mut fake,
        "token",
        b"busbar155:usage:*",
        &mut keepalive,
    ))
    .unwrap();
    assert_eq!(fake.log[0][1], MOVE155);
    assert_eq!(fake.log[1][0], b"SCAN");
    let bucket = s("busbar155:metering:org:prod");
    keepalive.last -= LEASE_RENEW_INTERVAL;
    block(metering_sets(
        &mut fake,
        "token",
        &[&bucket],
        &mut keepalive,
    ))
    .unwrap();
    assert_eq!(fake.log[2][1], MOVE155);
    assert_eq!(fake.log[3][0], b"SSCAN");
    keepalive.last -= LEASE_RENEW_INTERVAL;
    fake.keys.remove(LOCK);
    let err = block(keepalive.count(&mut fake, "token", &[b"EXISTS", b"key"])).unwrap_err();
    assert_eq!(err.text, LEASE_LOST);
    assert!(fake.sent("EXISTS").is_empty());
}

/// The verify's source count is a read-only pass under the 30 s lease: it renews the lease every page, so a
/// 1.5.5 keyspace with more usage hashes than one page holds does not lose the lease to its own walk, and a
/// lease another node took is noticed there.
#[test]
fn the_source_count_renews_the_lease_every_page() {
    let mut fake = Fake::fit();
    fake.put("busbar:migrate:lock", str_item("token"));
    let hashes = 2 * BATCH_HASH_COUNT + 1;
    for n in 0..hashes {
        fake.put(
            &format!("busbar155:usage:{n:05}"),
            hash(&[("requests", "1")]),
        );
    }
    let counted = block(source_rows(&mut fake, "token")).expect("counted under the lease");
    assert_eq!(counted[usize::from(table::ROW)], hashes as u64);
    assert_eq!(
        fake.fenced,
        hashes / BATCH_HASH_COUNT,
        "one renewal per BATCH_HASH_COUNT usage hashes"
    );

    fake.keys.remove(LOCK);
    let lost = block(source_rows(&mut fake, "token")).unwrap_err();
    assert_eq!(lost.text, LEASE_LOST);
}

/// A peer 1.6 node that finishes the upgrade between this node's detect and its live-writer check serves through
/// unnamed connections: they read as live writers, but the keyspace is current, so the open binds instead of
/// refusing LIVE_WRITER, and nothing is written.
#[test]
fn a_peer_finishing_the_upgrade_during_the_live_writer_check_binds_current() {
    let mut fake = Fake::fixture();
    fake.clients = format!(
        "id={OWN} addr=127.0.0.1:50000 name=busbar-1.6 flags=N db=0\n\
         id=12 addr=10.0.0.5:43000 name= flags=N db=0\n"
    );
    fake.on_list = Some(|peer| {
        peer.keys
            .insert(META.to_vec(), Item::Str(native(PHYSICAL_VERSION)));
    });
    let before = fake.clone();
    let (arm, report) = block(run(&mut fake, &plan(true), &mut never)).expect("bound");
    assert_eq!(arm, Arm::Current);
    assert!(report.is_none());
    assert_eq!(fake.fenced, 0, "no fenced write");
    let mut expected = before.keys;
    expected.insert(META.to_vec(), Item::Str(native(PHYSICAL_VERSION)));
    assert_eq!(fake.keys, expected);
}

/// Text the server chose reaches the operator escaped: a client name or a setting value carrying a terminal
/// escape or a line break is reported with the control characters spelled out, never raw.
#[test]
fn server_chosen_text_is_escaped_before_it_is_reported() {
    let list = format!(
        "id={OWN} name=busbar-1.6 flags=N db=0\nid=12 addr=10.0.0.5:1 name=\u{1b}[2J flags=N db=0\n"
    );
    let found = others(list.as_bytes(), 0, OWN);
    assert_eq!(found, ["id=12 addr=10.0.0.5:1 name=\\u{1b}[2J"]);
    assert_eq!(
        lossy(b"busbar:keys:\x1b]0;x\x07\r\n"),
        "busbar:keys:\\u{1b}]0;x\\u{7}\\r\\n"
    );

    let mut fake = Fake::fit();
    fake.timeout = "30\u{1b}[2J";
    let warn = block(idle_timeout(&mut fake))
        .unwrap()
        .expect("a nonzero timeout");
    assert_eq!(warn, "30\\u{1b}[2J");
}

/// A server whose SCAN answers one scripted page per call, the cursor naming the next, and which counts the
/// lease renewals (`MOVE155` mode R) it is sent.
struct Paged {
    pages: Vec<Vec<Vec<u8>>>,
    at: usize,
    renewals: usize,
    /// The names of each `MOVE155` mode D call, in order.
    deleted: Vec<usize>,
}

impl Server for Paged {
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
        let answer = match args[0] {
            b"SCAN" | b"SSCAN" => {
                let keys = self.pages[self.at]
                    .iter()
                    .cloned()
                    .map(Value::Data)
                    .collect();
                self.at += 1;
                let next = if self.at == self.pages.len() {
                    "0".to_owned()
                } else {
                    self.at.to_string()
                };
                Value::Array(vec![data(next), Value::Array(keys)])
            }
            b"EVAL" if args[5] == b"D" => {
                assert_eq!(args[1], MOVE155);
                self.deleted.push(args.len() - 6);
                data("OK")
            }
            b"EVAL" => {
                assert_eq!((args[1], args[5]), (MOVE155, b"R".as_slice()));
                self.renewals += 1;
                data("OK")
            }
            other => panic!("unexpected {other:?}"),
        };
        Box::pin(async move { Ok(answer) })
    }
}

/// A walk follows the cursor over every page, keeps each key once, and renews the lease every RENEW_PAGES pages;
/// the bytes it keeps are bounded as well as the keys.
#[test]
fn a_cursor_walk_follows_every_page_renews_the_lease_and_bounds_its_bytes() {
    let pages: Vec<Vec<Vec<u8>>> = (0..RENEW_PAGES + 8)
        .map(|n| {
            vec![
                format!("busbar155:usage:{n}").into_bytes(),
                s("busbar155:usage:0"),
            ]
        })
        .collect();
    let mut server = Paged {
        pages,
        at: 0,
        renewals: 0,
        deleted: Vec::new(),
    };
    let keys = block(scan_all(
        &mut server,
        "token",
        b"busbar155:usage:*",
        &mut LeaseKeepalive::new(),
    ))
    .unwrap();
    assert_eq!(keys.len(), RENEW_PAGES + 8, "every page, each key once");
    assert_eq!(server.at, RENEW_PAGES + 8);
    assert_eq!(server.renewals, 1);

    let mut budget = CursorBudget::new();
    assert!(budget.hold(SCAN_BYTES).is_ok());
    assert_eq!(budget.hold(1).unwrap_err().word, Some(Word::Limit));
}

/// A sorted set that never answers a short page cannot hold the open: past SCAN_LIMIT pages the walk is refused,
/// and every page after the first renews the lease.
#[test]
fn a_sorted_set_walk_renews_the_lease_and_is_bounded() {
    let mut fake = Fake::fit();
    fake.put("busbar:migrate:lock", str_item("token"));
    let refused = block(zpage(
        &mut fake,
        "token",
        b"busbar155:audit",
        SCAN_LIMIT * PAGE,
    ))
    .unwrap_err();
    assert_eq!(refused.word, Some(Word::Limit));
    assert_eq!(fake.fenced, 0, "refused before anything is sent");
    assert!(block(zpage(&mut fake, "token", b"busbar155:audit", PAGE))
        .unwrap()
        .is_empty());
    assert_eq!(fake.fenced, 1, "a later page renews");
    assert!(block(zpage(&mut fake, "token", b"busbar155:audit", 0))
        .unwrap()
        .is_empty());
    assert_eq!(fake.fenced, 1, "the first page does not");
}

/// Two 1.5.5 rows that convert to one IMPORT row (`usage:<bucket>:5` and `usage:<bucket>:05` name one window) are
/// refused by the preflight, before the poison, with the keyspace as 1.5.5 left it: refusing them at the write
/// would leave a keyspace neither 1.5.5 nor 1.6 opens.
#[test]
fn two_rows_converting_to_one_import_row_are_refused_before_the_poison() {
    let mut fake = Fake::fixture();
    fake.put("busbar:usage:vk_b:5", hash(&[("requests", "1")]));
    fake.put("busbar:usage:vk_b:05", hash(&[("requests", "2")]));
    let before = fake.keys.clone();
    let refusal = block(run(&mut fake, &plan(true), &mut admits)).expect_err("a duplicate row");
    assert_eq!(refusal.word, Some(Word::Unknown), "{refusal:?}");
    assert!(
        refusal
            .text
            .contains("two 1.5.5 rows convert to one IMPORT row"),
        "{refusal:?}"
    );
    assert_eq!(
        fake.keys, before,
        "the keyspace as 1.5.5 left it: no poison, no move, the lease released"
    );
}

/// The purge deletes every page of a walk, PAGE names per fenced call, and renews the lease on a page that holds
/// nothing to delete: any number of IMPORT or native keys is removed without keeping them.
#[test]
fn a_purge_deletes_every_page_in_fenced_batches() {
    let first: Vec<Vec<u8>> = (0..PAGE + 88)
        .map(|n| format!("busbar:v4:{{01}}:r:00:{n:04x}").into_bytes())
        .collect();
    let mut server = Paged {
        pages: vec![first, Vec::new(), vec![s("busbar:v4:{01}:i:00")]],
        at: 0,
        renewals: 0,
        deleted: Vec::new(),
    };
    block(purge(&mut server, "token", b"busbar:v4:*")).unwrap();
    assert_eq!(server.at, 3, "every page walked");
    assert_eq!(server.deleted, [PAGE, 88, 1]);
    assert_eq!(server.renewals, 1, "the empty page renews");
}

/// The verify counts the IMPORT namespace index: an index member no row was written for (an earlier attempt's,
/// or one a peer added) fails it, and no marker is written.
#[test]
fn an_import_index_holding_more_than_was_written_fails_the_verify() {
    let mut fake = Fake::fixture();
    fake.hook = Some(|f| {
        let index = plan(true).import.replacen("}:r:", "}:i:", 1);
        let index = index.trim_end_matches(':').as_bytes().to_vec();
        let Some(Item::Zset(members)) = f.keys.get_mut(&index) else {
            panic!("the first IMPORT page is indexed")
        };
        members.push(s("ffff"));
        members.sort();
    });
    let refusal = block(run(&mut fake, &plan(true), &mut admits)).expect_err("verify");
    assert_eq!(refusal.word, Some(Word::Verify), "{refusal:?}");
    assert!(refusal.text.contains("IMPORT holds"), "{refusal:?}");
    assert!(fake.import().is_empty(), "IMPORT rows deleted");
    assert!(!fake.keys.contains_key(META));
}

/// A live-writer refusal on a db shared with many clients names the first few and counts the rest.
#[test]
fn a_live_writer_refusal_names_a_bounded_list() {
    let mut fake = Fake::fit();
    fake.clients = (0..LISTED_WRITERS + 5)
        .map(|n| format!("id={} addr=10.0.0.9:{n} name= flags=N db=0\n", 100 + n))
        .collect();
    let refusal = block(live_writers(&mut fake, 0)).expect_err("live writers");
    assert_eq!(refusal.word, Some(Word::LiveWriter));
    assert!(refusal.text.ends_with(" and 5 more"), "{refusal:?}");
    assert_eq!(refusal.text.matches("id=").count(), LISTED_WRITERS);
}

#[test]
fn fenced_maps_acl_denial_to_config_and_unrecognized_reply_to_store() {
    struct ReplyServer(Result<Value, Fail>);
    impl Server for ReplyServer {
        fn call<'a>(&'a mut self, _args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            let res = self.0.clone();
            Box::pin(async move { res })
        }
    }

    let mut denied = ReplyServer(Err(Fail {
        denied: true,
        text: "NOPERM User default has no permissions to run 'eval'".into(),
        ..Fail::default()
    }));
    let err = block(fenced(&mut denied, "token", b"P", &[])).unwrap_err();
    assert_eq!(err.word, Some(Word::Config));

    let mut weird = ReplyServer(Ok(data("WAT unexpected")));
    let err = block(fenced(&mut weird, "token", b"P", &[])).unwrap_err();
    assert_eq!(err.word, Some(Word::Store));
}

#[test]
fn take_lease_maps_acl_denials_on_set_and_pause_to_config() {
    struct LeaseServer {
        pause_denied: bool,
    }
    impl Server for LeaseServer {
        fn call<'a>(&'a mut self, _args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            let res = if self.pause_denied {
                Ok(Value::Nil)
            } else {
                Err(Fail {
                    denied: true,
                    text: "NOPERM no permissions to run 'set'".into(),
                    ..Fail::default()
                })
            };
            Box::pin(async move { res })
        }
        fn pause(&mut self) -> Reply<'_, ()> {
            Box::pin(async {
                Err(Fail {
                    denied: true,
                    text: "NOPERM no permissions to run 'wait'".into(),
                    ..Fail::default()
                })
            })
        }
    }

    let mut set_denied = LeaseServer {
        pause_denied: false,
    };
    let err = block(take_lease(&mut set_denied, &[7; 16])).unwrap_err();
    assert_eq!(err.word, Some(Word::Config));

    let mut pause_denied = LeaseServer { pause_denied: true };
    let err = block(take_lease(&mut pause_denied, &[7; 16])).unwrap_err();
    assert_eq!(err.word, Some(Word::Config));
}

#[test]
fn server_fit_checks_all_aof_durability_sub_conditions_and_eviction_edges() {
    struct FitServer {
        appendonly: &'static str,
        appendfsync: &'static str,
        no_rewrite: &'static str,
        aof_enabled: &'static str,
        aof_status: &'static str,
        eviction_reply: Option<Result<Value, Fail>>,
    }
    impl Default for FitServer {
        fn default() -> Self {
            Self {
                appendonly: "yes",
                appendfsync: "always",
                no_rewrite: "no",
                aof_enabled: "1",
                aof_status: "ok",
                eviction_reply: None,
            }
        }
    }
    impl Server for FitServer {
        fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            let answer = match args {
                [b"CONFIG", b"GET", b"maxmemory-policy"] => match &self.eviction_reply {
                    Some(res) => res.clone(),
                    None => Ok(Value::Array(vec![
                        data("maxmemory-policy"),
                        data("noeviction"),
                    ])),
                },
                [b"INFO", b"server"] => Ok(data("# Server\r\nvalkey_version:8.0.0\r\n")),
                [b"INFO", b"cluster"] => Ok(data("# Cluster\r\ncluster_enabled:0\r\n")),
                [b"ROLE"] => Ok(Value::Array(vec![data("master")])),
                [b"CONFIG", b"GET", ..] => Ok(Value::Array(vec![
                    data("appendonly"),
                    data(self.appendonly),
                    data("appendfsync"),
                    data(self.appendfsync),
                    data("no-appendfsync-on-rewrite"),
                    data(self.no_rewrite),
                ])),
                [b"INFO", b"persistence"] => Ok(data(format!(
                    "# Persistence\r\naof_enabled:{}\r\naof_last_write_status:{}\r\n",
                    self.aof_enabled, self.aof_status
                ))),
                _ => panic!("unexpected fit command"),
            };
            Box::pin(async move { answer })
        }
    }

    let cases: [fn(&mut FitServer); 5] = [
        |s| s.appendonly = "no",
        |s| s.appendfsync = "everysec",
        |s| s.no_rewrite = "yes",
        |s| s.aof_enabled = "0",
        |s| s.aof_status = "err",
    ];
    for mutate in cases {
        let mut s = FitServer::default();
        mutate(&mut s);
        assert_eq!(
            block(server_fit(&mut s, true)).unwrap_err(),
            Unfit::Durability
        );
        assert_eq!(block(server_fit(&mut s, false)), Ok(()));
    }

    let mut empty = FitServer {
        eviction_reply: Some(Ok(Value::Array(Vec::new()))),
        ..FitServer::default()
    };
    let err = block(crate::fit::eviction(&mut empty)).unwrap_err();
    assert!(matches!(err, Unfit::Eviction(msg) if msg.contains("returned no value")));

    let mut denied = FitServer {
        eviction_reply: Some(Err(Fail {
            denied: true,
            text: "NOPERM config get denied".into(),
            ..Fail::default()
        })),
        ..FitServer::default()
    };
    let err = block(crate::fit::eviction(&mut denied)).unwrap_err();
    assert!(matches!(err, Unfit::Eviction(msg) if msg.contains("valkey inspect eviction policy:")));

    let mut refused = FitServer {
        eviction_reply: Some(Err(Fail {
            refused: true,
            text: "custom refusal".into(),
            ..Fail::default()
        })),
        ..FitServer::default()
    };
    assert_eq!(
        block(crate::fit::eviction(&mut refused)).unwrap_err(),
        Unfit::Eviction("custom refusal".into())
    );

    let mut transient = FitServer {
        eviction_reply: Some(Err(Fail {
            text: "timed out".into(),
            ..Fail::default()
        })),
        ..FitServer::default()
    };
    assert_eq!(
        block(crate::fit::eviction(&mut transient)).unwrap_err(),
        Unfit::Inspect("cannot inspect eviction policy")
    );
}

#[test]
fn fenced_exists_and_sweep_and_source_rows_batch_by_page() {
    struct BatchServer {
        exists_reply: Option<Value>,
        moved_batches: Vec<usize>,
        exists_batches: Vec<usize>,
    }
    impl Server for BatchServer {
        fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            let answer = match args[0] {
                b"EVAL" if self.exists_reply.is_some() => self.exists_reply.take().unwrap(),
                b"EVAL" if args[1] == BATCH_TYPES => {
                    assert_eq!(
                        &args[3..],
                        &[
                            b"busbar155:metering:b0".as_slice(),
                            b"busbar155:metering:b0:r0"
                        ]
                    );
                    Value::Array(vec![data("set"), data("hash")])
                }
                b"EVAL" if args[5] == b"M" => {
                    self.moved_batches.push(args.len() - 6);
                    data("OK")
                }
                b"EVAL" if args[5] == b"R" => data("OK"),
                b"SCAN" if args[3] == OLD => {
                    let keys: Vec<Value> = (0..PAGE + 3)
                        .map(|i| Value::Data(format!("busbar:key:{i}").into_bytes()))
                        .collect();
                    Value::Array(vec![data("0"), Value::Array(keys)])
                }
                b"SCAN" if args[3] == b"busbar155:metering:*" => Value::Array(vec![
                    data("0"),
                    Value::Array(vec![
                        data("busbar155:metering:b0"),
                        data("busbar155:metering:b0:r0"),
                    ]),
                ]),
                b"SCAN" => Value::Array(vec![data("0"), Value::Array(Vec::new())]),
                b"SSCAN" => {
                    assert_eq!(args[1], b"busbar155:metering:b0");
                    let members: Vec<Value> = (0..PAGE + 5)
                        .map(|i| Value::Data(format!("busbar:metering:b0:r{i}").into_bytes()))
                        .collect();
                    Value::Array(vec![data("0"), Value::Array(members)])
                }
                b"ZRANGE" => Value::Array(Vec::new()),
                b"EXISTS" => {
                    let keys = args.len() - 1;
                    if keys > 1 {
                        self.exists_batches.push(keys);
                    }
                    Value::Int(i64::try_from(keys).unwrap())
                }
                b"SCARD" | b"ZCARD" => Value::Int(0),
                other => panic!("unexpected command {other:?}"),
            };
            Box::pin(async move { Ok(answer) })
        }
    }

    let mut exists_srv = BatchServer {
        exists_reply: Some(data("EXISTS busbar:v4:{01}:r:00:01")),
        moved_batches: Vec::new(),
        exists_batches: Vec::new(),
    };
    let err = block(fenced(&mut exists_srv, "token", b"I", &[])).unwrap_err();
    assert_eq!(err.word, Some(Word::Unknown));

    let mut batch_srv = BatchServer {
        exists_reply: None,
        moved_batches: Vec::new(),
        exists_batches: Vec::new(),
    };
    let (found, _) = block(sweep(&mut batch_srv, "token", true)).unwrap();
    assert_eq!(found, (PAGE + 3) as u64);
    assert_eq!(batch_srv.moved_batches, [PAGE, 3]);

    let counts = block(source_rows(&mut batch_srv, "token")).unwrap();
    assert_eq!(counts[usize::from(table::ROW)], (PAGE + 5) as u64);
    assert_eq!(batch_srv.exists_batches, [PAGE, 5]);
}

#[test]
fn oversized_denylist_row_is_refused_in_preflight_and_redo_for_sdk_and_resp_scan_limits() {
    use busbar_plugin_sdk::typed::store::{self as wire, room};

    let out_max = usize::try_from(crate::store::OUT_MAX).expect("16 MiB fits usize");
    let sub = "oversized-valkey-sub";
    let key_len = cells::key(table::DENY, &[Cell::Text(sub)]).len();
    let base_val_len = cells::value(&[Cell::Text(sub), Cell::Text(""), Cell::Int(0)]).len();
    let done = room(std::mem::size_of::<wire::ScanDone>());
    let next = room(key_len);
    // Exact SDK boundary with continuation: fits SDK (done + row + next == OUT_MAX), but exceeds
    // scan.lua's RESP2 frame when reply_budget == OUT_MAX.
    let target_val_resp = out_max - done - next - 8 - std::mem::size_of::<wire::RowRec>() - key_len;
    let reason_resp_len = ((target_val_resp - base_val_len) / 8) * 8;
    // One 8-byte step larger: also exceeds SDK reply framing with continuation.
    let reason_sdk_len = reason_resp_len + 8;

    let mut set = BTreeSet::new();
    set.insert(s(sub));

    for reason_len in [reason_resp_len, reason_sdk_len] {
        let mut fake = Fake::fit().legacy();
        fake.put("busbar:denylist", Item::Set(set.clone()));
        fake.put(
            &format!("busbar:denylist:{sub}"),
            Item::Str(vec![b'x'; reason_len]),
        );
        let before = fake.keys.clone();
        let refusal = block(run(&mut fake, &plan(true), &mut never))
            .expect_err("oversized row must be refused in preflight");
        assert_eq!(refusal.word, Some(Word::Limit), "{refusal:?}");
        assert_eq!(fake.keys, before, "preflight leaves source untouched");
    }

    // Redo arm skips Mode::Discard preflight and writes directly in Mode::Write: Sink::row must
    // still refuse the oversized row before publishing the native marker and purge IMPORT rows.
    let mut redo = Fake::fixture();
    redo.interrupt_after_import();
    if let Some(Item::Set(members)) = redo.keys.get_mut(b"busbar155:denylist".as_slice()) {
        members.insert(s(sub));
    } else {
        redo.put("busbar155:denylist", Item::Set(set));
    }
    redo.put(
        &format!("busbar155:denylist:{sub}"),
        Item::Str(vec![b'x'; reason_sdk_len]),
    );
    let refusal = block(run(&mut redo, &plan(true), &mut admits))
        .expect_err("oversized row must be refused in redo write pass");
    assert_eq!(refusal.word, Some(Word::Limit), "{refusal:?}");
    assert!(
        redo.keys.keys().all(|k| !k.starts_with(b"busbar:v4:")),
        "no native marker or IMPORT rows remain after refusal"
    );
}

#[test]
fn redo_refuses_to_purge_live_non_import_v4_keys_when_metadata_is_deleted() {
    let mut fake = Fake::fixture();
    block(run(&mut fake, &plan(true), &mut admits)).expect("initial upgrade succeeds");
    let live_key = format!("busbar:v4:{{{}}}:r:0102030405060708:aabb", Hex(&[1; 16]));
    fake.put(&live_key, Item::Str(b"live-post-upgrade-row".to_vec()));
    fake.keys.remove(META);
    fake.reboot();

    assert_eq!(block(detect(&mut fake)), Ok(Arm::Redo));
    let refusal = block(run(&mut fake, &plan(true), &mut admits))
        .expect_err("redo must refuse when live non-IMPORT v4 keys exist");
    assert_eq!(refusal.word, Some(Word::Unknown), "{refusal:?}");
    assert_eq!(
        fake.keys.get(live_key.as_bytes()),
        Some(&Item::Str(b"live-post-upgrade-row".to_vec())),
        "live post-upgrade v4 data must never be purged"
    );
}

#[test]
fn metering_bucket_with_colon_and_unknown_usage_text_fields_migrate_cleanly() {
    let mut fake = Fake::fit().legacy();
    let mut members = BTreeSet::new();
    members.insert(s("busbar:metering:org:prod:row1"));
    fake.put("busbar:metering:org:prod", Item::Set(members));
    fake.put(
        "busbar:metering:org:prod:row1",
        Item::Hash(vec![(s("model"), s("gpt-5")), (s("requests"), s("7"))]),
    );
    fake.put(
        "busbar:usage:org:prod:1700000000",
        Item::Hash(vec![
            (s("requests"), s("3")),
            (s("note"), s("not-an-int")),
            (s("m:ghost:future_tier"), s("99")),
            (s("m:gpt-5:input"), s("42")),
        ]),
    );

    let (arm, report) = block(run(&mut fake, &plan(true), &mut admits))
        .expect("colon metering bucket and unknown usage fields migrate cleanly");
    assert_eq!(arm, Arm::Migrate);
    let report = report.expect("migrate report");
    assert_eq!(report.tally.ignored, 2);
    let key = [
        Cell::Text("usage_metering"),
        Cell::Text("org:prod"),
        Cell::Text(""),
        Cell::Text(""),
        Cell::Text("gpt-5"),
    ];
    let bytes = imported(&fake, table::ROW, &key);
    let row = cells::decode(&bytes).unwrap();
    assert_eq!(row[..5], key);
    assert_eq!(row[7], Cell::Int(7));
}

/// #15: a usage field 1.5.5 never reads (another name, or a model tier of no 1.5.5 column) is ignored whatever it
/// holds: its text is never read as an integer, so it refuses nothing. The model row a tier of no column names is
/// still one row, as the source count has it, and each such field is counted ignored once.
#[test]
fn ignored_usage_fields_are_never_read_as_integers() {
    let mut baseline = Fake::fixture();
    let (_, report) = block(run(&mut baseline, &plan(true), &mut admits)).expect("migrated");
    let baseline = report.expect("a report").tally;

    let mut fake = Fake::fixture();
    let Item::Hash(mut fields) = hash(&[
        ("requests", "5"),
        ("billable_requests", "4"),
        ("note", "n/a"),
        ("m:gpt-4o:input", "100"),
        ("m:gpt-4o:output", "20"),
        ("m:gpt-4o:unknown_tier", "lots"),
        ("m:claude:cache_read", "-3"),
        ("m:solo:unknown_tier", "x"),
        // An empty model would share the head row's key: never a row of its own.
        ("m::unknown_tier", "x"),
        ("m::input", "7"),
    ]) else {
        unreachable!("hash builds a hash")
    };
    // An ignored field's value is never decoded, so bytes that are not text do not refuse it.
    fields.push((s("note_bin"), b"\xff".to_vec()));
    fields.push((s("m:gpt-4o:unknown_bin"), b"\xff\xfe".to_vec()));
    fake.put(
        &format!("busbar:usage:{BUCKET}:{WINDOW}"),
        Item::Hash(fields),
    );
    let (arm, report) = block(run(&mut fake, &plan(true), &mut admits)).expect("migrated");
    assert_eq!(arm, Arm::Migrate);
    let tally = report.expect("a report").tally;
    let row = usize::from(table::ROW);
    assert_eq!(
        tally.ignored,
        baseline.ignored + 7,
        "two notes, three unknown tiers and two empty-model fields"
    );
    assert_eq!(
        tally.source[row],
        baseline.source[row] + 1,
        "the solo model row"
    );
    assert_eq!(tally.emitted[row], tally.source[row]);
}

/// A scripted server on which a peer acts once, right after this node's `after`-th GET is answered.
struct PeerAfterGets {
    inner: Fake,
    after: usize,
    gets: usize,
    peer: Option<fn(&mut Fake)>,
}

impl Server for PeerAfterGets {
    fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
        let answer = self.inner.answer(args);
        if args[0] == b"GET" {
            self.gets += 1;
            if self.gets == self.after {
                if let Some(peer) = self.peer.take() {
                    peer(&mut self.inner);
                }
            }
        }
        Box::pin(async move { answer })
    }
}

/// A peer's fresh open, as it lands at once: the stubs holding the sentinel and the native marker.
fn peer_fresh(f: &mut Fake) {
    for k in STUBS {
        f.keys.insert(k.to_vec(), Item::Str(SENTINEL.to_vec()));
    }
    f.keys
        .insert(META.to_vec(), Item::Str(native(PHYSICAL_VERSION)));
}

/// One race: the keyspace before, the GET after which the peer acts, and what it writes.
type Race = (fn(&mut Fake), usize, fn(&mut Fake));

/// #17: a peer that publishes the native marker after this node read it absent, but before the legacy reads,
/// leaves mixed observations (the sentinel with no saved schema, `busbar:*` keys with no schema, a schema that is
/// not 6): detect reads the marker again before refusing on them and takes its verdict, the current arm here, a
/// newer format's refusal when the peer wrote one; nothing is written.
#[test]
fn a_marker_published_during_detect_decides_over_mixed_legacy_reads() {
    let races: [Race; 4] = [
        (|_| {}, 1, peer_fresh),
        (|_| {}, 2, peer_fresh),
        (
            |f| f.put("busbar:schema", str_item("5")),
            1,
            |f| {
                f.keys
                    .insert(META.to_vec(), Item::Str(native(PHYSICAL_VERSION)));
            },
        ),
        (
            |f| f.put("busbar:schema", str_item("x")),
            1,
            |f| {
                f.keys
                    .insert(META.to_vec(), Item::Str(native(PHYSICAL_VERSION)));
            },
        ),
    ];
    for (n, (before, after, peer)) in races.into_iter().enumerate() {
        let mut inner = Fake::fit();
        before(&mut inner);
        let mut racing = PeerAfterGets {
            inner,
            after,
            gets: 0,
            peer: Some(peer),
        };
        assert_eq!(block(detect(&mut racing)), Ok(Arm::Current), "race {n}");
        assert!(racing.peer.is_none(), "race {n}: the peer acted");
        assert_nothing_written(&racing.inner);
    }

    let mut racing = PeerAfterGets {
        inner: Fake::fit(),
        after: 1,
        gets: 0,
        peer: Some(|f| {
            peer_fresh(f);
            f.keys
                .insert(META.to_vec(), Item::Str(native(PHYSICAL_VERSION + 1)));
        }),
    };
    let refusal = block(detect(&mut racing)).expect_err("a newer format");
    assert_eq!(refusal.word, Some(Word::Newer), "{refusal:?}");
}

/// The fixture with one more `creds:byrev` member that is no pointer, whose row does not read.
fn fixture_with_a_member_that_is_no_pointer() -> Fake {
    let mut fake = Fake::fixture();
    let Some(Item::Zset(members)) = fake.keys.get_mut(b"busbar:creds:byrev".as_slice()) else {
        panic!("the fixture's credential index")
    };
    members.push(s("not-a-pointer"));
    fake.put("busbar:cred:not-a-pointer", str_item("{\"meta\":{"));
    fake
}

/// #18: the redo arm's preflight reads `creds:byrev` as the conversion and the source count do: a member that is
/// no pointer is ignored without reading its row, so a row the first attempt ignored never blocks the redo of an
/// interrupted upgrade, which converges on what an uninterrupted one writes.
#[test]
fn the_redo_preflight_ignores_a_credential_member_that_is_no_pointer() {
    let mut whole = fixture_with_a_member_that_is_no_pointer();
    let (arm, _) = block(run(&mut whole, &plan(true), &mut admits)).expect("uninterrupted");
    assert_eq!(arm, Arm::Migrate);

    let mut fake = fixture_with_a_member_that_is_no_pointer();
    fake.interrupt_after_import();
    let mut asked = Vec::new();
    let (arm, _) = block(run(&mut fake, &plan(true), &mut |n| {
        asked.push(n);
        Ok(())
    }))
    .expect("the redo completes");
    assert_eq!((arm, asked), (Arm::Redo, vec![1]));
    assert_eq!(fake.keys, whole.keys, "converged");
}

/// #15: recognized usage counters still refuse non-integer text and non-UTF-8 bytes as "a value is not an integer".
#[test]
fn recognized_usage_counters_still_refuse_non_integer_and_binary_values() {
    for (field, value) in [
        ("requests", b"not-a-number".to_vec()),
        ("requests", b"\xff".to_vec()),
        ("billable_requests", b"1.5".to_vec()),
        ("m:gpt-4o:input", b"abc".to_vec()),
        ("m:gpt-4o:output", b"\xff\xfe".to_vec()),
    ] {
        let mut fake = Fake::fixture();
        let Item::Hash(mut fields) = hash(&[("requests", "1")]) else {
            unreachable!("hash builds a hash")
        };
        fields.retain(|(k, _)| k != field.as_bytes());
        fields.push((s(field), value));
        fake.put(
            &format!("busbar:usage:{BUCKET}:{WINDOW}"),
            Item::Hash(fields),
        );
        let refusal = block(run(&mut fake, &plan(true), &mut admits)).expect_err("must refuse");
        assert_eq!(refusal.word, Some(Word::Unknown), "{field}: {refusal:?}");
        assert!(
            refusal.text.contains("a value is not an integer"),
            "{field}: {refusal:?}"
        );
    }
}

#[test]
fn a_thousand_single_member_metering_buckets_fit_the_host_budget_on_migration_and_redo() {
    let mut source = Fake::fit().legacy();
    for i in 0..1000 {
        let set = format!("busbar:metering:org:{i:04}");
        let key = format!("{set}:row");
        source.put(&set, Item::Set(BTreeSet::from([s(&key)])));
        source.put(&key, hash(&[("model", "m"), ("requests", "7")]));
    }
    let mut whole = source.clone();
    for (fake, expected) in [(&mut whole, Arm::Migrate), (&mut source, Arm::Redo)] {
        if expected == Arm::Redo {
            fake.interrupt_after_import();
            fake.log.clear();
        }
        let (arm, report) = block(run(fake, &plan(true), &mut admits)).unwrap();
        assert_eq!(arm, expected);
        let tally = report.unwrap().tally;
        assert_eq!(tally.source[usize::from(table::ROW)], 1000);
        assert_eq!(tally.emitted[usize::from(table::ROW)], 1000);
        assert!(
            fake.log.len() < 1000,
            "{arm:?}: {} round trips",
            fake.log.len()
        );
    }
    assert_eq!(whole.keys, source.keys);
}

#[test]
fn large_metering_sets_fall_back_to_the_cursor_between_small_batches() {
    let mut fake = Fake::fit();
    let names = [s("a"), s("b"), s("c")];
    for (i, name) in names.iter().enumerate() {
        let count = if i == 1 { 65 } else { 2 };
        fake.keys.insert(
            name.clone(),
            Item::Set((0..count).map(|n| s(&n.to_string())).collect()),
        );
    }
    let sets: Vec<_> = names.iter().collect();
    let mut keepalive = LeaseKeepalive::new();
    for (i, name) in names.iter().enumerate() {
        let groups = block(metering_sets(
            &mut fake,
            "token",
            &sets[i..],
            &mut keepalive,
        ))
        .unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(
            fake.keys.get(name),
            Some(&Item::Set(groups.into_iter().next().unwrap()))
        );
    }
    assert_eq!(fake.sent("SSCAN").len(), 2);
}

#[test]
fn large_keyspace_migration_batches_io_well_below_host_step_ceiling() {
    let mut fake = Fake::fit().legacy();
    let mut audit_members = Vec::with_capacity(10_500);
    for seq in 0..10_500_u64 {
        audit_members.push(
            format!(
                "{{\"seq\":{seq},\"ts\":1700000000,\"action\":\"allow\",\"resource\":\"chat\",\
                 \"outcome\":\"ok\",\"principal\":\"u1\",\"prev_hash\":\"p\",\"hash\":\"h\"}}"
            )
            .into_bytes(),
        );
    }
    fake.put("busbar:audit", Item::Zset(audit_members));
    let mut key_ids = Vec::with_capacity(1_500);
    for i in 0..1_500_u64 {
        let id = format!("k{i:04}");
        key_ids.push(id.as_bytes().to_vec());
        fake.put(
            &format!("busbar:key:{id}"),
            str_item(&format!(
                "{{\"id\":\"{id}\",\"generation_hash\":\"gh{i}\",\"name\":\"n{i}\",\"enabled\":true,\"created_at\":1}}"
            )),
        );
    }
    fake.put("busbar:keys:byrev", Item::Zset(key_ids));
    for i in 0..1_000_u64 {
        let win = 1_700_000_000 + i * 60;
        fake.put(
            &format!("busbar:usage:team:{win}"),
            hash(&[("requests", "2"), ("m:gpt-4o:input", "10")]),
        );
    }

    let (arm, _) = block(run(&mut fake, &plan(true), &mut admits)).expect("13k-row migration");
    assert_eq!(arm, Arm::Migrate);
    // Each Server::call costs 2 host steps (write + read); staying well under 2,500 calls keeps
    // total host steps far below Ceilings::DEFAULT.max_steps (10,000), including usage HKEYS.
    assert!(
        fake.log.len() < 1_000,
        "expected batched round trips < 1000, got {}",
        fake.log.len()
    );
}

#[test]
fn fresh_redetect_renews_lease_and_limit_failures_map_to_word_limit() {
    struct MultiPageFresh {
        pages: usize,
        renews: usize,
    }
    impl Server for MultiPageFresh {
        fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            let answer = match args[0] {
                b"GET" => Value::Nil,
                b"SCAN" => {
                    self.pages += 1;
                    let next = if self.pages >= RENEW_PAGES * 2 {
                        "0".to_owned()
                    } else {
                        self.pages.to_string()
                    };
                    Value::Array(vec![
                        data(next),
                        Value::Array(vec![Value::Data(LOCK.to_vec())]),
                    ])
                }
                b"EVAL" if args[1] == MOVE155 && args[5] == b"R" => {
                    self.renews += 1;
                    data("OK")
                }
                other => panic!("unexpected {other:?}"),
            };
            Box::pin(async move { Ok(answer) })
        }
    }

    let mut srv = MultiPageFresh {
        pages: 0,
        renews: 0,
    };
    assert_eq!(block(detect_in(&mut srv, Some("tok"))), Ok(Arm::Fresh));
    assert!(
        srv.renews >= 2,
        "expected >=2 lease renewals across {} pages, got {}",
        srv.pages,
        srv.renews
    );

    let header = format!("${}\r\n", crate::resp::MAX_REPLY_BYTES + 1);
    let limit_fail = Fail::from(crate::resp::tests::parse(header.as_bytes()).unwrap_err());
    assert!(limit_fail.limit);
    assert_eq!(command_err("SET")(limit_fail).word, Some(Word::Limit));

    let report = Report {
        arm: Arm::Migrate,
        tally: Tally::default(),
        idle_timeout: Some("300".into()),
    };
    let levels = report.lines_with_levels();
    assert!(levels
        .iter()
        .any(|(warn, line)| *warn && line.starts_with("WARN:")));
}

#[test]
fn client_id_denial_names_client_id_and_perm() {
    struct ClientIdDenied {
        inner: Fake,
    }
    impl Server for ClientIdDenied {
        fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            if args.starts_with(&[b"CLIENT", b"ID"]) {
                return Box::pin(async {
                    Err(Fail {
                        denied: true,
                        text: "NOPERM no permissions for client|id".into(),
                        ..Fail::default()
                    })
                });
            }
            self.inner.call(args)
        }
    }

    let mut srv = ClientIdDenied {
        inner: Fake::fit().legacy(),
    };
    let err = block(run(&mut srv, &plan(true), &mut admits)).unwrap_err();
    assert_eq!(err.word, Some(Word::LiveWriter));
    assert!(err.text.contains("CLIENT ID"), "{err:?}");
    assert!(err.text.contains("+client|id"), "{err:?}");
}

#[test]
fn redo_preflight_batches_credentials_preserving_saved_precedence() {
    let mut fake = Fake::fit().legacy();
    let mut cred_members = Vec::new();
    for i in 0..80_u64 {
        let key_id = format!("ck{i:04}");
        let m = format!("{key_id}:hmac:0");
        cred_members.push(s(&m));
        if i % 2 == 0 {
            fake.put(
                &format!("busbar155:cred:{m}"),
                Item::Str(cred("Recoverable", &key_id, 0)),
            );
            fake.put(
                &format!("busbar:cred:{m}"),
                Item::Str(cred("Digest", &key_id, 0)),
            );
        } else {
            fake.put(
                &format!("busbar:cred:{m}"),
                Item::Str(cred("Recoverable", &key_id, 0)),
            );
        }
    }
    fake.put("busbar155:creds:byrev", Item::Zset(cred_members));
    let mut p = fake.clone();
    p.keys.insert(LOCK.to_vec(), Item::Str(b"tok".to_vec()));
    let tally = block(preflight(&mut p, "tok")).expect("batched preflight");
    assert_eq!(tally.recoverable, 80);
    // Should use batched BATCH_GET EVAL calls rather than O(N) individual GETs.
    let eval_gets = p
        .sent("EVAL")
        .into_iter()
        .filter(|c| c[1] == BATCH_GET)
        .count();
    assert!((2..=6).contains(&eval_gets), "eval_gets={eval_gets}");
    assert_eq!(p.sent("GET").len(), 0);
}

#[test]
fn initialization_duplicates_and_changed_sentinels_have_distinct_recovery_advice() {
    let mut fake = Fake::fit();
    fake.put("busbar:migrate:lock", str_item("tok"));
    fake.put("busbar:v4:metadata", str_item("peer"));
    let err = block(fenced(&mut fake, "tok", b"F", &[b"new"])).unwrap_err();
    assert!(err.text.contains("fresh initialization"));
    assert_eq!(fake.keys.get(META), Some(&str_item("peer")));

    fake.keys.remove(META);
    fake.put("busbar:key:a", str_item("late"));
    fake.put("busbar155:key:a", str_item("saved"));
    let before = fake.keys.clone();
    let err = block(fenced(&mut fake, "tok", b"M", &[b"busbar:key:a"])).unwrap_err();
    assert!(err.text.contains("reconcile") && err.text.contains("both exist"));
    assert_eq!(fake.keys, before);

    for value in [None, Some(str_item("changed")), Some(hash(&[("a", "b")]))] {
        if let Some(value) = value {
            fake.put("busbar:schema", value);
        }
        let err = block(fenced(&mut fake, "tok", b"C", &[b"new"])).unwrap_err();
        assert!(err.text.contains("sentinel") && err.text.contains("backup"));
        assert!(!fake.keys.contains_key(META));
    }
}

#[test]
fn move155_commit_c_refuses_reappeared_key_before_publishing_marker() {
    let mut fake = Fake::fit().legacy();
    fake.put("busbar:schema", Item::Str(SENTINEL.to_vec()));
    fake.put("busbar:revision", Item::Str(SENTINEL.to_vec()));
    fake.put("busbar:denylist", Item::Str(SENTINEL.to_vec()));
    fake.put("busbar:audit", Item::Str(SENTINEL.to_vec()));
    fake.keys.insert(LOCK.to_vec(), Item::Str(b"tok".to_vec()));
    fake.put("busbar:key:late", str_item("{\"id\":\"late\"}"));
    let err = block(fenced(&mut fake, "tok", b"C", &[b"meta"])).unwrap_err();
    assert_eq!(err.word, Some(Word::LiveWriter));
    assert!(err.text.contains("reconcile late writes"));
    assert!(!fake.keys.contains_key(META));
    assert!(fake.keys.contains_key(LOCK));
}

#[test]
fn hash_and_get_batches_return_one_budgeted_prefix_at_a_time() {
    struct SmallBudget {
        inner: Fake,
        budget: usize,
    }
    impl Server for SmallBudget {
        fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            self.inner.call(args)
        }
        fn reply_budget(&self) -> usize {
            self.budget
        }
    }

    let mut fake = Fake::fit().legacy();
    fake.keys.insert(LOCK.to_vec(), Item::Str(b"tok".to_vec()));
    fake.put("busbar:usage:b:1", hash(&[("requests", "1")]));
    fake.put("busbar:usage:b:2", hash(&[("requests", "2")]));
    fake.put("busbar:usage:b:3", hash(&[("requests", "3")]));
    let mut srv = SmallBudget {
        inner: fake,
        budget: 140,
    };
    let mut keepalive = LeaseKeepalive::new();
    let keys = [
        b"busbar:usage:b:1".as_slice(),
        b"busbar:usage:b:2".as_slice(),
        b"busbar:usage:b:3".as_slice(),
    ];
    for (i, expected) in ["1", "2", "3"].into_iter().enumerate() {
        let got = block(batch_hgetall_raw(
            &mut srv,
            &keys[i..],
            "tok",
            &mut keepalive,
        ))
        .unwrap();
        assert_eq!(got, [vec![("requests".to_owned(), s(expected))]]);
    }
    let fields = block(batch_hkeys_raw(&mut srv, &keys, "tok", &mut keepalive)).unwrap();
    assert_eq!(fields, [vec![s("requests")], vec![s("requests")]]);

    let names = [s("first"), s("second"), s("absent")];
    srv.inner.put("first", Item::Str(vec![1; 60]));
    srv.inner.put("second", Item::Str(vec![2; 60]));
    let mut rows = GetRows::new(&names);
    for (i, byte) in [1_u8, 2].into_iter().enumerate() {
        let (name, value) = block(rows.next(&mut srv, "tok")).unwrap().unwrap();
        assert_eq!(name, names[i]);
        assert_eq!(value.unwrap().as_slice(), &[byte; 60]);
        assert_eq!(
            srv.inner
                .sent("EVAL")
                .iter()
                .filter(|c| c[1] == BATCH_GET)
                .count(),
            i + 1
        );
    }
    let (name, value) = block(rows.next(&mut srv, "tok")).unwrap().unwrap();
    assert_eq!(name, b"absent");
    assert!(value.is_none());
    assert!(block(rows.next(&mut srv, "tok")).unwrap().is_none());

    srv.budget = 20;
    let err = block(batch_hgetall_raw(
        &mut srv,
        &keys[..1],
        "tok",
        &mut keepalive,
    ))
    .unwrap_err();
    assert_eq!(err.word, Some(Word::Limit));
}

#[test]
fn metering_skips_non_utf8_in_ignored_fields_and_foreign_denied_maps_to_config() {
    let mut fake = Fake::fit().legacy();
    fake.put(
        "busbar:metering:1700000000",
        Item::Set(
            [s("busbar:metering:1700000000:k1|m|p")]
                .into_iter()
                .collect(),
        ),
    );
    fake.put(
        "busbar:metering:1700000000:k1|m|p",
        Item::Hash(vec![
            (s("key_id"), s("k1")),
            (s("model"), s("m")),
            (s("provider"), s("p")),
            (s("unknown_binary"), vec![0xff, 0xfe]),
        ]),
    );
    let (arm, rep) = block(run(&mut fake, &plan(true), &mut admits)).expect("metering ok");
    assert_eq!(arm, Arm::Migrate);
    assert!(rep.unwrap().tally.ignored >= 1);

    struct DeniedScan;
    impl Server for DeniedScan {
        fn call<'a>(&'a mut self, _: &'a [&'a [u8]]) -> Reply<'a, Value> {
            Box::pin(async {
                Err(Fail {
                    denied: true,
                    text: "NOPERM no permission for eval".into(),
                    ..Fail::default()
                })
            })
        }
    }
    let err = block(foreign(&mut DeniedScan, b"busbar:v4:{00}:")).unwrap_err();
    assert_eq!(err.word, Some(Word::Config));
}

#[test]
fn move155_fresh_f_refuses_late_busbar_key_without_writing_stubs_or_marker() {
    let mut fake = Fake::fit();
    fake.keys.insert(LOCK.to_vec(), Item::Str(b"tok".to_vec()));
    fake.put("busbar:key:late", str_item("late"));
    let err = block(fenced(&mut fake, "tok", b"F", &[b"meta"])).unwrap_err();
    assert_eq!(err.word, Some(Word::LiveWriter));
    assert!(err.text.contains("busbar:key:late"), "{err:?}");
    assert!(!fake.keys.contains_key(META));
    for stub in STUBS {
        assert!(!fake.keys.contains_key(stub));
    }
}

#[test]
fn redo_arm_refuses_missing_or_corrupted_sentinel_without_recreating_it() {
    for corrupt in [None, Some(str_item("tampered"))] {
        let mut fake = Fake::fixture();
        fake.interrupt_after_import();
        match corrupt {
            Some(v) => {
                fake.put("busbar:denylist", v);
            }
            None => {
                fake.keys.remove(b"busbar:denylist".as_slice());
            }
        }
        let err = block(run(&mut fake, &plan(true), &mut admits)).unwrap_err();
        assert_eq!(err.word, Some(Word::LiveWriter));
        assert!(err.text.contains("sentinel"), "{err:?}");
        assert!(!fake.keys.contains_key(META));
    }
}

#[test]
fn is_import_v4_key_validates_exact_lowercase_hex_format() {
    let ds = "0102030405060708090a0b0c0d0e0f10";
    let ns = "000102030405060708090a0b0c0d0e0f";
    assert!(is_import_v4_key(
        format!("busbar:v4:{{{ds}}}:r:{ns}:0102").as_bytes(),
        ns
    ));
    assert!(is_import_v4_key(
        format!("busbar:v4:{{{ds}}}:i:{ns}").as_bytes(),
        ns
    ));
    for bad in [
        format!("busbar:v4:{{01}}:r:{ns}:0102"),
        format!("busbar:v4:{{01}}:i:{ns}"),
        format!("busbar:v4:{{{}}}:r:{ns}:0102", ds.to_uppercase()),
        format!("busbar:v4:{{{ds}}}:r:{ns}:"),
        format!("busbar:v4:{{{ds}}}:r:{ns}:012"),
        format!("busbar:v4:{{{ds}}}:r:{ns}:01AB"),
    ] {
        assert!(!is_import_v4_key(bad.as_bytes(), ns), "{bad}");
    }
}

#[test]
fn move155_c_and_f_use_bounded_scan_slices() {
    let script = std::str::from_utf8(MOVE155).unwrap();
    assert!(script.contains("until cursor=='0' or pages>=50"));

    struct MultiSliceScan {
        calls: Vec<Vec<Vec<u8>>>,
    }
    impl Server for MultiSliceScan {
        fn call<'a>(&'a mut self, args: &'a [&'a [u8]]) -> Reply<'a, Value> {
            self.calls.push(args.iter().map(|a| a.to_vec()).collect());
            let step = self.calls.len();
            Box::pin(async move {
                Ok(match args {
                    [b"EVAL", ..] if step == 1 => data("SCAN 42"),
                    [b"CLIENT", b"ID"] => Value::Int(OWN),
                    [b"CLIENT", b"LIST"] => data(""),
                    [b"EVAL", ..] => data("OK"),
                    _ => panic!("unexpected call {args:?}"),
                })
            })
        }
    }
    let mut srv = MultiSliceScan { calls: Vec::new() };
    block(fenced_scan(&mut srv, "tok", b"C", b"meta", Some(0))).unwrap();
    assert_eq!(srv.calls.len(), 4);
    assert_eq!(srv.calls[0].last().unwrap().as_slice(), b"meta");
    assert_eq!(srv.calls[3].last().unwrap().as_slice(), b"42");
}

#[test]
fn upgrade_refuses_oversized_keyspace_before_poisoning_via_step_preflight() {
    let mut fake = Fake::fit().legacy();
    let members: BTreeSet<Vec<u8>> = (0..65_u8).map(|j| s(&format!("x{j}"))).collect();
    for i in 0..1_600_u64 {
        fake.put(
            &format!("busbar:metering:1700000000_{i}"),
            Item::Set(members.clone()),
        );
    }
    let err = block(run(&mut fake, &plan(true), &mut admits)).unwrap_err();
    assert_eq!(err.word, Some(Word::Limit));
    assert!(err.text.contains("single-open host step budget"), "{err:?}");
    assert_eq!(
        fake.keys.get(b"busbar:schema".as_slice()),
        Some(&str_item("6"))
    );
    assert!(!fake.keys.contains_key(SAVED_SCHEMA));
}
