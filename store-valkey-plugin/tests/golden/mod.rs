// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wire golden recorder: drives the linked store plugin over a deterministic host
//! and logs `<label> <status> <hex>` per crossing.

use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease, Resumed};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::watch::{ENTRY_DESCRIBE, ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::types::Status;

const MAX_OUT: usize = 16 << 20;

// Fixed instance slot for entry::guard_fixed so host random/crypto calls bind and reclaim per entry.
const SLOT: u32 = 1;

fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

fn cross(
    log: &mut String,
    label: &str,
    entry_index: u8,
    f: impl FnOnce(&mut OutLease) -> Status,
) -> Vec<u8> {
    let mut block = vec![0; MAX_OUT];
    let (status, bytes) = entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("the entry guard ran");
    let _ = write!(log, "{label} {} ", status.0);
    for b in &recorded(label, &bytes) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

// Zero the INSTANCE record's heap-pointer handle in open answers so transcripts are deterministic.
fn recorded(label: &str, answer: &[u8]) -> Vec<u8> {
    let mut bytes = answer.to_vec();
    if label != "open" && !label.starts_with("open.") {
        return bytes;
    }
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(&bytes, at) {
        let body = at + 8;
        if rec_tag == busbar_plugin_sdk::records::tag::INSTANCE && len == 8 {
            if let Some(inst) = bytes.get_mut(body..body + 8) {
                inst.fill(0);
            }
        }
        at = body + len.next_multiple_of(8);
    }
    bytes
}

fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}

/// Deterministic host (fixed clock, counter RNG, stable hash/MAC) for reproducible transcripts.
pub mod det {
    use std::cell::Cell;

    use busbar_plugin_sdk::ffi::{Ctx, HostFns};
    use busbar_plugin_sdk::host::{alg, Host};
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    // 2026-01-01T00:00:00Z in nanoseconds.
    const NOW_NS: u64 = 1_767_225_600_000_000_000;

    std::thread_local! {
        static DRAWS: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn reset() {
        DRAWS.set(0);
    }

    fn mix(alg: u32, key: &[u8], data: &[u8], out: &mut [u8]) {
        for (lane, chunk) in out.chunks_mut(8).enumerate() {
            let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
            for byte in alg
                .to_le_bytes()
                .iter()
                .chain(key)
                .chain(&[0xff])
                .chain(data)
            {
                hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
            chunk.copy_from_slice(&hash.to_le_bytes()[..chunk.len()]);
        }
    }

    fn out_len(number: u32) -> usize {
        match number {
            alg::SHA1 | alg::HMAC_SHA1 => 20,
            alg::SHA384 | alg::HMAC_SHA384 => 48,
            alg::SHA512 | alg::HMAC_SHA512 => 64,
            _ => 32,
        }
    }

    pub struct Det;

    impl HostCrypto for Det {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            CryptoOut::written(out_len(r.alg), |out| {
                mix(r.alg, r.key, r.data, out);
                Ok(())
            })
        }
        fn random(out: &mut [u8]) -> Result<(), u32> {
            let draw = DRAWS.get() + 1;
            DRAWS.set(draw);
            mix(0, &draw.to_le_bytes(), b"random", out);
            Ok(())
        }
        fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            let mut out = [0; 32];
            mix(alg::HMAC_SHA256, key, &parts.concat(), &mut out);
            Ok(out)
        }
        fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(1)
        }
    }

    extern "C" fn now(_: Ctx<'_>) -> u64 {
        NOW_NS
    }

    const BASE: Host = host::<Det>();

    pub static HOST: Host = Host::new(
        0,
        HostFns {
            now: Some(now),
            mono: Some(now),
            random: BASE.fns().random,
            crypto: BASE.fns().crypto,
            log: BASE.fns().log,
            log_level: BASE.fns().log_level,
            grow: BASE.fns().grow,
            deployment: BASE.fns().deployment,
            service: BASE.fns().service,
        },
    );
}

/// Records a store transcript (describe, check, open + NEED steps, info) over [`det::HOST`].
pub fn store(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::store as kind;
    det::reset();
    let host: &'static Host = &det::HOST;
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", ENTRY_DESCRIBE, |lease| {
        image.describe(host, lease)
    });
    cross(&mut log, "check", ENTRY_OPEN, |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), OPEN_DRY_RUN, lease) {
            OpenAnswer::Done(status, _) => status,
            OpenAnswer::Chain(_) => Status::FAULT,
        }
    });
    let mut inst = None;
    let mut chain = None;
    let mut need = cross(&mut log, "open", ENTRY_OPEN, |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), 0, lease) {
            OpenAnswer::Done(status, opened) => {
                inst = opened;
                status
            }
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for step in 1..=64 {
        let Some(c) = chain.as_mut() else { break };
        let results = answer(&need);
        let mut done = false;
        need = cross(
            &mut log,
            &format!("open.{step}"),
            ENTRY_RESUME,
            |lease| match c.resume(results, lease) {
                Resumed::Need => Status::NEED,
                Resumed::Done(status, opened) => {
                    done = true;
                    inst = opened;
                    status
                }
            },
        );
        if done {
            chain = None;
        }
    }
    let Some(inst) = inst else { return log };
    cross(&mut log, "info", method(kind::slot::info), |lease| {
        kind::pack::info(0, |call| inst.call(kind::slot::info, call, lease))
    });
    log
}

/// Extracts `(op, args)` from NEED records in a step answer (native-endian, 8-byte aligned).
pub fn needs(answer: &[u8]) -> Vec<(u32, [Vec<u8>; 4])> {
    let u32_at = |b: &[u8], at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().expect("u32"));
    let mut out = Vec::new();
    let mut at = 0;
    while at + 8 <= answer.len() {
        let rec_tag = u16::from_ne_bytes([answer[at], answer[at + 1]]);
        let len = usize::try_from(u32_at(answer, at + 4)).expect("a length");
        let body = &answer[at + 8..at + 8 + len];
        if rec_tag == busbar_plugin_sdk::records::tag::NEED {
            let mut args: [Vec<u8>; 4] = Default::default();
            let mut from = 48;
            for (i, arg) in args.iter_mut().enumerate() {
                let n = usize::try_from(u32_at(body, 32 + 4 * i)).expect("a length");
                *arg = body[from..from + n].to_vec();
                from += n;
            }
            out.push((u32_at(body, 0), args));
        }
        at += 8 + len.next_multiple_of(8);
    }
    out
}

/// Encodes one native-endian, 8-byte-aligned NEED_RES record (non-OK clears payload fields).
pub fn need_res_raw(op: u32, status: u32, a: u64, data0: &[u8], data1: &[u8]) -> Vec<u8> {
    let (a, data0, data1) = if status == 0 {
        (a, data0, data1)
    } else {
        (0, &[][..], &[][..])
    };
    let mut out = Vec::new();
    out.extend_from_slice(&busbar_plugin_sdk::records::tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    let body = u32::try_from(40 + data0.len() + data1.len()).expect("a record length");
    out.extend_from_slice(&body.to_ne_bytes());
    for word in [op, status] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [a, 0] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [data0.len(), data1.len()] {
        out.extend_from_slice(&u32::try_from(len).expect("a length").to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(data0);
    out.extend_from_slice(data1);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}
