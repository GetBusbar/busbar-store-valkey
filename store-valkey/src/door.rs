// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OPEN SIDE of the store kind (`busbar_plugin_sdk::typed::Plugin`): `check`, `describe` and `open`, which is the
//! store's own upgrade (round 31): settings conversion (`settings`), then the 1.5.5 keyspace conversion over the
//! same connection (`migrate`, behind the recoverable gate `h.migrate_admit`), then the bind to the dataset the
//! marker names (`connect.lua`). It runs once per load path, never per op, so this module carries no request-path
//! marker; the per-op half is `store`.

use crate::fit::{server_fit, Unfit};
use crate::meta::{self, PHYSICAL_VERSION};
use crate::migrate::{self, Refusal, Word};
use crate::resp::{Args, Conn};
use crate::settings::{self, Settled};
use crate::store::{
    corrupt, dial, fault, invalid, run_script, unavailable, Prefix, ValkeyStore, EVAL_CONNECT,
    OUT_MAX,
};
use crate::target::Target;
use crate::Hex;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::typed::store::plumbing::{RECEIPT_ERA_REFUSAL, RECEIPT_ERA_VERSION};
use busbar_plugin_sdk::typed::store::{self as wire, migrate_admit};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, Ctx, Describe, Endpoints, Full, Plugin, Settled as Answer,
};
use std::collections::BTreeSet;
use std::sync::Mutex;

/// 16 random bytes that are not all zero (a zero identity reads as absent).
fn identity(cx: Ctx<'_>) -> Result<[u8; 16], Fail> {
    loop {
        let id = cx.services().random::<16>()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

/// The refusal of a migration step as the answer core reads: the word picks the status and code.
fn refusal(r: &Refusal) -> Fail {
    let text = r.render();
    match r.word {
        Some(Word::Newer | Word::Unsupported | Word::Unknown) => {
            Fail::refused_because(refused::R_VERSION, text)
        }
        Some(Word::LiveWriter) => Fail::refused_because(refused::R_CONFLICT, text),
        Some(Word::Config) | None => Fail::refused_because(refused::R_CONFIG, text),
        Some(Word::Verify) => Fail::failed_because(failed::F_INTERNAL, text),
        Some(Word::Store) => Fail::failed_because(failed::F_UNAVAILABLE, text),
        // A fixed bound answers the same on every attempt: a limit, not an outage to retry.
        Some(Word::Limit) => Fail::failed_because(failed::F_LIMIT, text),
    }
}

/// The upgrade's refusal as core reads it: the recoverable gate's own answer (the one refusal with no word) comes
/// back exactly as `migrate_admit` gave it, its status and code included; every other one by its word.
pub(crate) fn upgrade_refusal(r: &Refusal, gate: Option<Fail>) -> Fail {
    match gate {
        Some(fail) if r.word.is_none() => fail,
        _ => refusal(r),
    }
}

impl Plugin for ValkeyStore {
    const SCHEMA: &'static str = settings::SCHEMA;

    /// The settings conversion and the identities a fresh dataset would take: no I/O. `opened` dials.
    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let Settled {
            target,
            budget,
            canonical,
            core_cfg,
            removed,
        } = settings::settle(settings)?;
        settings::budget_floor(budget)?;
        for line in &removed {
            cx.services().log(level::WARN, line);
        }
        let proposed = wire::InfoRec {
            dataset: identity(cx)?,
            atomic_domain: identity(cx)?,
            clock_authority: identity(cx)?,
            physical_version: PHYSICAL_VERSION,
            durability: wire::DUR_EPHEMERAL,
        };
        Ok(ValkeyStore {
            target,
            budget,
            info: proposed,
            marker: [0; meta::ENCODED_SIZE],
            canonical,
            core_cfg,
            ready: Mutex::new(BTreeSet::new()),
        })
    }

    /// The store's own upgrade over one connection, then the bind to the dataset its marker names.
    async fn opened(mut self, cx: Ctx<'static>) -> Result<Self, Fail> {
        let mut c = dial(cx, &self.target, &self.ready, self.budget).await?;
        match Self::upgrade(cx, &mut c, &self.target, &self.info).await {
            Ok((info, marker)) => {
                self.info = info;
                self.marker = marker;
                self.finish(c).await;
                Ok(self)
            }
            Err(e) => {
                c.wire().discard();
                self.finish(c).await;
                Err(e)
            }
        }
    }

    fn settled(&self, out: &mut Answer<'_, '_>) -> Result<(), Full> {
        if let Some(bag) = &self.canonical {
            out.config(bag)?;
            for (section, name, value) in &self.core_cfg {
                out.core(*section, name, value)?;
            }
        }
        Ok(())
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let settled = settings::settle(settings)?;
        // k1: the same floor `open` runs, so `--validate` refuses the budget `open` refuses.
        settings::budget_floor(settled.budget)?;
        let tls = tls_of(&settled.target);
        ends.open(&settled.target.addr, tls, egress::OPERATOR_INFRASTRUCTURE);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // `FB_ATOMIC_COMMIT` (M17, the store's ATOMIC_COMMIT): one commit is one EVALSHA of `v4/commit.lua` on the
        // one non-cluster master (`server_fit` refuses a cluster and a replica at open): a script runs without
        // interleaving, judges the slot row, every fence, the guard and every predicate before its first write,
        // checks every publication command (ACL and index types) before the first write, then publishes the effects
        // and records the slot verdict last; the AOF the fit requires (`appendfsync always`) logs the script's writes as one
        // transaction. `max_out` is also the per-instance commit bound core sizes a commit by (12b; 16 MiB, above
        // the 256 KiB floor). Row 17: `/url` is the one position whose operator-written value names the host this
        // instance dials (`redis://`, `rediss://`, `valkey://`, `valkeys://`: its port or the scheme default 6379).
        d.ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url")
            .max_out(OUT_MAX);
    }
}

/// The TLS mode the OPEN states: `rediss://` and `valkeys://` are required (verified by core), every other scheme and
/// every unix socket is none, for core to judge (no loopback, unix or plaintext rule here).
pub(crate) fn tls_of(target: &crate::target::Target) -> u32 {
    if target.tls {
        need_flag::TLS_REQUIRED
    } else {
        need_flag::TLS_NONE
    }
}

impl ValkeyStore {
    /// The store's own upgrade, then the bind (module doc): the dataset's facts and the marker's exact bytes.
    async fn upgrade(
        cx: Ctx<'static>,
        c: &mut Conn,
        target: &Target,
        proposed: &wire::InfoRec,
    ) -> Result<(wire::InfoRec, [u8; meta::ENCODED_SIZE]), Fail> {
        let marker = meta::persisted(proposed).ok_or_else(corrupt)?;
        let sha256 = move |bytes: &[u8]| host_sha256(cx, bytes);
        // Always `local`: the store is durable only (settings refuses `ephemeral`; describe never states
        // FB_EPHEMERAL), so the 1.5.5 data step and the server fit always hold the AOF requirement.
        let plan = migrate::Plan {
            local: true,
            db: target.db,
            meta: marker.to_vec(),
            import: format!("{}r:{}:", Prefix(proposed.dataset), Hex(&wire::IMPORT_NS)),
            token: identity(cx)?,
            sha256: migrate::HostSha(&sha256),
        };
        // The gate's answer is kept whole: the migration carries only its text, and the refusal returns it unchanged.
        let mut gated = None;
        let mut gate = |n: u64| {
            migrate_admit(cx, n).map_err(|fail| {
                let text = fail.text().to_owned();
                gated = Some(fail);
                text
            })
        };
        let ran = migrate::run(c, &plan, &mut gate).await;
        let (_, report) = ran.map_err(|r| upgrade_refusal(&r, gated.take()))?;
        if let Some(report) = report {
            for (is_warn, line) in report.lines_with_levels() {
                let lvl = if is_warn { level::WARN } else { level::INFO };
                cx.services().log(lvl, &line);
            }
        }
        server_fit(c, true).await.map_err(|unfit| match unfit {
            Unfit::Inspect(text) => unavailable(text),
            // As the migration arms answer them (`fit_refusal`: UNSUPPORTED): a server this store cannot use at all.
            unusable @ (Unfit::Version(_) | Unfit::Cluster) => {
                Fail::refused_because(refused::R_VERSION, unusable.text())
            }
            other => Fail::refused_because(refused::R_CONFIG, other.text()),
        })?;
        let mut args = Args::new();
        args.bulk(&marker);
        args.bulk_hex(&wire::GENERATION_NS);
        let foreign = || invalid("the keyspace holds data the valkey store did not write");
        let (decoded, checked) = run_script(c, &EVAL_CONNECT, &mut args, |answer| match answer {
            [tag, bytes] if *tag == b"metadata" || *tag == b"bound" => {
                let marker = <[u8; meta::ENCODED_SIZE]>::try_from(*bytes).ok()?;
                Some((marker, *tag == b"metadata"))
            }
            _ => None,
        })
        .await
        .map_err(|e| fault(&e, "open"))?
        .ok_or_else(foreign)?;
        let mut info = meta::decode(&decoded).ok_or_else(corrupt)?;
        // A dataset already in service was only bound: its keyspace is walked here, a page at a time, never in
        // one script that holds every other node's commits behind it.
        if !checked {
            let prefix = Prefix(info.dataset).to_string();
            if migrate::foreign(c, prefix.as_bytes())
                .await
                .map_err(|r| refusal(&r))?
            {
                return Err(foreign());
            }
        }
        if info.physical_version == RECEIPT_ERA_VERSION {
            return Err(Fail::refused_because(
                refused::R_VERSION,
                RECEIPT_ERA_REFUSAL,
            ));
        }
        if info.physical_version != PHYSICAL_VERSION {
            let text = if info.physical_version > PHYSICAL_VERSION {
                "NEWER: this keyspace names a physical format newer than this valkey store reads"
            } else {
                "pre-release dataset from an earlier 1.6.0 store format; recreate it or re-run the \
                 1.5.5 migration"
            };
            return Err(Fail::refused_because(refused::R_VERSION, text));
        }
        // connect.lua upgrades a current dataset to the indexed marker format; no other format is served.
        if !meta::indexed(&decoded) {
            return Err(corrupt());
        }
        // C-STORE-INFO round 12: DUR_LOCAL, never DUR_EPHEMERAL, matching the describe facts (no FB_EPHEMERAL).
        info.durability = wire::DUR_LOCAL;
        Ok((info, decoded))
    }
}

busbar_plugin_sdk::typed_plugin!(Store, ValkeyStore, former_names: "valkey,busbar-store-valkey-plugin");

/// The host's SHA-256 of `bytes` (core performs it; this plugin has no hash code of its own).
fn host_sha256(cx: Ctx<'_>, bytes: &[u8]) -> Result<[u8; 32], String> {
    let mut digest = Digest::empty();
    cx.services()
        .digest_into(Hash::Sha256, bytes, &mut digest)
        .map_err(|fail| Fail::from(fail).text().to_owned())?;
    <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| "the host's SHA-256 is not 32 bytes".to_owned())
}
