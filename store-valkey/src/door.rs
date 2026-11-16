// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `Plugin` lifecycle (`describe`, `check`, `open`/`opened`): settles settings, runs 1.5.5 migration, and binds `connect.lua`.

use crate::meta::{self, PHYSICAL_VERSION};
use crate::migrate::{self, Refusal, Word};
use crate::resp::{Args, Conn};
use crate::settings::{self, Settled};
use crate::store::{
    corrupt, dial, fault, invalid, run_script, verify_server_fit, Prefix, ValkeyStore,
    EVAL_CONNECT, OUT_MAX,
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

// Non-zero 16-byte identity (all-zero means absent).
fn identity(cx: Ctx<'_>) -> Result<[u8; 16], Fail> {
    loop {
        let id = cx.services().random::<16>()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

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
        // Fixed bounds recur identically on retry; report F_LIMIT rather than F_UNAVAILABLE.
        Some(Word::Limit) => Fail::failed_because(failed::F_LIMIT, text),
    }
}

// Preserve migrate_admit's Fail verbatim when r.word is None; otherwise map by refusal word.
pub(crate) fn upgrade_refusal(r: &Refusal, gate: Option<Fail>) -> Fail {
    match gate {
        Some(fail) if r.word.is_none() => fail,
        _ => refusal(r),
    }
}

impl Plugin for ValkeyStore {
    const SCHEMA: &'static str = settings::SCHEMA;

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
            enforce_fit: true,
            last_fit: Mutex::new(None),
        })
    }

    async fn opened(mut self, cx: Ctx<'static>) -> Result<Self, Fail> {
        let mut c = dial(cx, &self.target, &self.ready, self.budget).await?;
        match Self::upgrade(cx, &mut c, &self.target, &self.info).await {
            Ok((info, marker)) => {
                self.info = info;
                self.marker = marker;
                let now = cx.services().mono_ns();
                if let Ok(mut last) = self.last_fit.lock() {
                    *last = (now != 0).then_some(now);
                }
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
        // Enforce the same budget floor as open so --validate matches open.
        settings::budget_floor(settled.budget)?;
        let tls = tls_of(&settled.target);
        ends.open(&settled.target.addr, tls, egress::OPERATOR_INFRASTRUCTURE);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // Atomic commits run as single EVALSHA scripts on a non-cluster master with AOF appendfsync always.
        // max_out also bounds per-commit sizing; /url is the sole operator-configured dial target.
        d.ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url")
            .max_out(OUT_MAX);
    }
}

// TLS is required for rediss:///valkeys://; all other schemes defer policy to core.
pub(crate) fn tls_of(target: &crate::target::Target) -> u32 {
    if target.tls {
        need_flag::TLS_REQUIRED
    } else {
        need_flag::TLS_NONE
    }
}

impl ValkeyStore {
    async fn upgrade(
        cx: Ctx<'static>,
        c: &mut Conn,
        target: &Target,
        proposed: &wire::InfoRec,
    ) -> Result<(wire::InfoRec, [u8; meta::ENCODED_SIZE]), Fail> {
        let marker = meta::persisted(proposed).ok_or_else(corrupt)?;
        let sha256 = move |bytes: &[u8]| host_sha256(cx, bytes);
        // Always local durability: settings rejects ephemeral, so AOF fit checks always apply.
        let plan = migrate::Plan {
            local: true,
            db: target.db,
            meta: marker.to_vec(),
            import: format!("{}r:{}:", Prefix(proposed.dataset), Hex(&wire::IMPORT_NS)),
            token: identity(cx)?,
            sha256: migrate::HostSha(&sha256),
        };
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
        Self::bind_dataset(c, &marker).await
    }

    // Binds to the dataset the keyspace's marker names, once the server fits and the keyspace holds only its keys.
    pub(crate) async fn bind_dataset(
        c: &mut Conn,
        marker: &[u8; meta::ENCODED_SIZE],
    ) -> Result<(wire::InfoRec, [u8; meta::ENCODED_SIZE]), Fail> {
        verify_server_fit(c).await?;
        let mut args = Args::new();
        args.bulk(marker);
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
        // An already-bound dataset is walked here, in short slices that let other nodes' commits run between them.
        if !checked {
            let prefix = Prefix(info.dataset).to_string();
            if migrate::check_dataset(c, prefix.as_bytes())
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
        // connect.lua upgrades current datasets to marker format 2 (indexed); refuse anything else.
        if !meta::indexed(&decoded) {
            return Err(corrupt());
        }
        // Always report DUR_LOCAL to match describe capabilities.
        info.durability = wire::DUR_LOCAL;
        Ok((info, decoded))
    }
}

busbar_plugin_sdk::typed_plugin!(Store, ValkeyStore, former_names: "valkey,busbar-store-valkey-plugin");

fn host_sha256(cx: Ctx<'_>, bytes: &[u8]) -> Result<[u8; 32], String> {
    let mut digest = Digest::empty();
    cx.services()
        .digest_into(Hash::Sha256, bytes, &mut digest)
        .map_err(|fail| Fail::from(fail).text().to_owned())?;
    <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| "the host's SHA-256 is not 32 bytes".to_owned())
}
