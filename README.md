<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-store-valkey

The Valkey store as a droppable busbar plugin: a cdylib exporting the store C ABI. Drop it in the plugins folder and set store.module: valkey. One Valkey behind a fleet of busbar nodes means shared virtual keys, budgets, usage, and audit across the cluster.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `store` | `valkey` | `busbar-store-valkey-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

**This plugin's version: v1.6.0.** (Independently versioned from busbar
itself — see [Versioning](#versioning) below.)

[![Coverage](https://codecov.io/gh/GetBusbar/busbar-store-valkey/branch/dev/graph/badge.svg)](https://codecov.io/gh/GetBusbar/busbar-store-valkey)
[![Release](https://img.shields.io/github/v/release/GetBusbar/busbar-store-valkey)](https://github.com/GetBusbar/busbar-store-valkey/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The first-party, signed `kind: store` plugin for
[busbar](https://getbusbar.com): the Valkey backend for busbar's durable
governance store, packaged as a droppable `cdylib`. Build it, drop the
resulting `.so`/`.dylib`/`.dll` into the engine's plugins folder, and set
`store: { module: valkey, settings: { url: "redis://..." } }`; the engine
loads it in-process at boot. One
Valkey behind a fleet of busbar nodes means shared virtual keys, credentials,
usage ledgers, metering, and audit across the fleet — the multi-node story a single-file
SQLite store cannot offer.

Use a standalone or replicated Valkey endpoint. Valkey Cluster is unsupported: the store's
multi-key transactions and scripts span keys without a shared cluster hash tag.

### Renamed: `redis` → `valkey` (BREAKING)

This plugin, its repository, its crates, and its published artifact are now
named for **Valkey** — the Linux-Foundation-governed, BSD-licensed store this
plugin has always actually targeted. Three of those changes are user-visible
breaking changes, and none is silently compatible:

- **The config alias changed**: `store: { module: redis }` is now
  `store: { module: valkey }`. Busbar core ships a config migrator entry that
  retires the old spelling — but pinned/vendored configs should be updated.
- **The published artifact / signed manifest name changed**:
  `busbar-store-redis-plugin` is now `busbar-store-valkey-plugin`, and the
  release asset is `busbar-store-valkey-<ver>-<target>.tar.gz`. That manifest
  name is the plugin's **trust identity** and the key its anti-downgrade
  version floor is recorded under, so the renamed plugin is a *new* identity to
  the loader: it must be installed fresh, and the old floor does not carry
  over. Uninstall `busbar-store-redis-plugin` before installing this.
- **v1.0.4 and every earlier release are UNLOADABLE by busbar 1.5.3+.** They
  were published under the retired identity, so both config spellings dead-end:
  `store.module: valkey` finds no plugin, and `store.module: redis` is refused
  at config load as a 1.x marker. The first release carrying the loadable
  identity is **v1.0.5**.

Internally, the lib/plugin crates are `busbar-store-valkey` /
`busbar-store-valkey-plugin`, the store type is `ValkeyStore`, and the test
env var is `VALKEY_URL`. The only pre-fork spellings left in this tree are
things upstream owns and we cannot rename: the RESP driver crate on crates.io
(still published under its pre-fork name) and the `redis://` / `rediss://` URL
schemes that driver parses. Nothing busbar-owned says "redis" any more.

### Versioning

This plugin is versioned **independently of busbar** — `v1.6.0` here says
nothing about which busbar release it is. Compatibility with busbar is
stated separately: v1.6.0 speaks the busbar **1.6.0** record contract and builds against the
busbar rev in [`.busbar-ref`](.busbar-ref). Pin both versions
explicitly in production; do not assume they move together.

### Upgrading an existing database

Stop older busbar nodes before opening this build on the existing Valkey. The connect step upgrades the namespace in place,
once, and writes the `busbar:schema` marker last, so a crash mid-upgrade re-runs the step on the
next connect (two nodes upgrading at once land in the same place).

- **Schema v6** (the plugin released with busbar 1.5.5): upgrades directly to **v9**.
  The upgrade scrubs revoked credential secrets and preserves historical metering attribution.
  It also handles typed task, task-event, demotion, spent-approval and retired-slot data from
  later development schemas; those rows are not evidence of released 1.5.5 features.
  A conflicting task-event position keeps its source key for an operator. Other `busbar:mcp:*`
  keys are neither migrated nor removed. Ambiguous destinations or missing indexed rows refuse
  migration without guessing.
- **Schema v7:** upgrades to **v9** by converting quantity aggregates from whole units to exact
  micro-units. The same conversion runs after the v6 upgrade steps. Each quantity is multiplied
  by 1,000,000; request and billable-request counters remain unscaled. All quantity conversions
  and the v9 marker update are atomic, so reopening cannot scale the same namespace twice.
  Whole-unit quantities above 170,141,183,460,469,231,731,687,303,715,884 or invalid stored quantities refuse conversion
  without changing any quantity. Earlier v6 migration steps may already have completed; back up
  the namespace before upgrading.
- **Schema v8:** validates existing micro-unit quantities and advances the marker to **v9**
  atomically, without scaling them again.
- **Schema v9:** current; nonnegative quantity mantissas through `i128::MAX` at scale 6.
- **Older than v6, or keys with no marker:** refused without changing the namespace. If the marker
  was lost, restore only the original schema version verified from a backup or deployment record.
  Never guess an older marker: marking an already migrated v8 or v9 namespace as v6 or v7 would multiply
  its micro-unit quantities again. If the original version cannot be established, restore a
  verified backup before opening the store.
- **Newer than this build:** refused. Run a build of that version or later.

Metering rows preserve their recorded historical attribution through v7. Previously combined history cannot be reconstructed. Each hash rename and index update is atomic and repeatable after a lost reply; the schema marker advances only after all rows have moved. Keep older nodes stopped throughout the upgrade and subsequent operation.

Single-use token redemption reads server TIME inside its atomic script. Caller `now` cannot expire
or reclaim a receipt. A candidate expires only after its absolute second; cleanup is scheduled at
the first second after that boundary. Grants beyond the existing TTL cap remain without TTL.
Schema v7 repairs surviving older receipts, including imported v6 approvals, before admitting new
operations. Receipts already deleted by an older writer's early TTL cannot be reconstructed. Drain
older nodes before upgrade. Generic multi-use token checks retain their separate policy. Reserved ticket preflight reads a terminal record with the exact signed deadline against the store clock and never spends the token. The reserved kernel `ticket` record kind stores an absolute deadline in `ts`; its age cleanup is capped at the same store clock. Other record kinds keep their existing retention policy.

The server must run `maxmemory-policy noeviction`; the connect step refuses to start otherwise.

It is a `cdylib` that implements busbar's store v3 table (`RecordStore` plus the
`StoreSlots` additions of the store SDK in
[`busbar-contract`](https://github.com/GetBusbar/busbar/tree/main/crates/busbar-contract),
`busbar_contract::abi::sdk::store`) and is loaded in-process by busbar over the memory ABI —
`dlopen`'d, not spawned as a separate process. The logic crate states the store's one door
(`store_door!`, `busbar_store_valkey::door`); the cdylib exports it (`export_door!`), and a busbar
build can LINK the same door (`LinkedRow::of(door)`). Both doors run the same code, and
[`tests/conformance.rs`](store-valkey-plugin/tests/conformance.rs) proves they behave as one store.

The store v3 additions are durable in Valkey: every `op_id` write is deduped by a record
(`busbar:op:*`, kept 24 h) written in the same atomic step as its effect (one server-side script
for usage, metering and plane append, or `WATCH`/`MULTI`/`EXEC` for conditional records), and the kernel's records (`busbar:records:*`)
are an additive keyspace beside the v7 ones. The store keeps ledger counts, not money: busbar
derives money from the counts and its rate card.

The v6 → v7 upgrade deletes what the deleted store slots kept: on the first connect of a v6
namespace it removes the money keys (`busbar:cap:*`, `busbar:slice:*`, `busbar:open:*`,
`busbar:slices`, `busbar:epoch`), the journal (`busbar:journal:*`) and the sessions
(`busbar:session:*`, `busbar:sessions:*`) with `SCAN` and `UNLINK`, and the `busbar:op:*` dedupe
hashes of the deleted slots. The dedupe hash of a kept slot is untouched, so a retry across the
upgrade still answers its original. A namespace newer than the build is refused.

The same v7 upgrade clears secret material and resets the secret form on previously revoked credentials,
preserving their revocation time and reason. Each repair advances the credential revision so hydrated
caches observe it. Clean revoked rows and live credentials remain unchanged; concurrent slot remints
are reread before a repair can commit. Retire older writers before upgrading: an already-connected
older node could otherwise write the old revoked form again.


- **Multi-node deployments**: a fleet of busbar nodes sharing one Valkey
  instance share virtual keys, credentials, token usage ledgers, and metering/audit rows — the store is the durability layer
  behind the engine's in-memory enforcement counters (boot-hydrate +
  periodic write-behind flush), not a request-hot-path dependency.
- **Fleet-honest accrual**: `add_usage_batch` and `add_metering_batch` are
  atomic server-side scripts that validate every cell, apply them all and
  record the op under its `op_id`, so a replay applies nothing; N nodes each flushing their own
  delta-since-last sum to the true fleet total (an absolute `put_usage`
  overwrite would be last-writer-wins across nodes). Request and billable-request counters remain
  unscaled `u64` values and saturate at `u64::MAX`. Quantities use exact decimal arithmetic with
  nonnegative `i128` totals: positive overflow refuses the whole batch, and ordinary usage
  refunds floor at zero. Corrections conditionally replace the exact observed state.

This crate (`busbar-store-valkey-plugin`) is intentionally a thin
adapter: all the Valkey schema/serialization logic — and the `open`
that turns the engine's JSON config into a `ValkeyStore` — lives in the
`busbar-store-valkey` library crate it re-exports, in the `store-valkey/`
directory of this repository.

The store holds **no socket and no TLS stack of its own**: it declares one
outbound `tcp` need and speaks RESP2 over the connection busbar's connector
dials, secures and wakes for it. The store keeps up to eight connections across ops
(each dialled, secured, `AUTH`, `SELECT` once); one op holds one connection, and a read that has nothing yet pends on the op's ticket
instead of blocking a thread. 1.5.5's reconnect-and-retry is kept: a dropped
connection is re-dialled and a read (or idempotent write) retried once on the
fresh one; the non-idempotent writes are never replayed. `open` only parses the
settings; its connect step makes the first connection, migrates the schema and
checks `maxmemory-policy noeviction`, so an unreachable or misconfigured server
still refuses the store at boot, in the store's own words.

## Config

The engine passes `store.settings` through as this plugin's `open`
config, mirroring how the Postgres store plugin receives its libpq URL:

```json
{ "url": "rediss://:password@valkey.internal:6380/0", "connect_timeout_ms": 10000 }
```

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | none | A `redis://` or `rediss://` (TLS) connection string (`valkey://` / `valkeys://` read the same): `[user[:password]@]host[:port][/db]`, or a unix-socket URL (`unix://`, `redis+unix://`, `valkey+unix://` `/path?db=N&user=U&pass=P`). TLS is busbar's connector's, always verified against busbar's trust store (`advanced.tls`; list a private CA under `advanced.tls.destinations`). `redis://` (no TLS) is accepted only to a loopback host (BUSBAR-3141), and a password never crosses in clear to any other host (BUSBAR-3146). 1.5.5's `#insecure` is refused, never converted (BUSBAR-3143): remove it, then put the server's CA under `advanced.tls.trust_anchors`, pin its key under `advanced.tls.destinations` with `verify: pin`, or accept the risk with the instance's `insecure_transport: { accept: unverified_tls, reason: "..." }` (TRANSPORT-SECURITY-POLICY). |
| `connect_timeout_ms` | no | `10000` | Bounds every new connection's dial and handshake (TLS, `AUTH`, `SELECT`) in all, as 1.5.5's driver did. A `null` reads as absent. |

The SDK captures URL passwords while parsing settings, including host-lent secret markers. The
store retains opaque credentials and sends the SDK's complete sealed RESP `AUTH` command through
the host wire. Error redaction covers the raw and decoded password spellings.

## Differences from 1.5.5

The store refuses unknown URL query options instead of silently ignoring them. RESP replies
are bounded to 512 MiB including framing, one million array entries and 64 KiB status/header
lines; SCAN is bounded to one million pages per operation and one million collected keys.
Malformed replies and control characters in server diagnostics are handled defensively.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs); `rust-toolchain.toml` pins the version CI uses).
Nothing else: busbar is a pinned git dependency (see [Dependencies](#dependencies)).

```sh
cargo build --release      # cdylib: target/release/libbusbar_store_valkey_plugin.{so,dylib}
cargo test                 # the store's suite, the linked + dropped-in conformance, the end-to-end tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The end-to-end tests boot a REAL `busbar`; they build it from a busbar checkout named by
`BUSBAR_CHECKOUT` (default: a sibling `../busbar`), which must be at the `.busbar-ref` rev.

### Dependencies

`busbar-store-valkey`, the store logic (and the store's one door registration and its `linked` row,
so a busbar build can link it), lives in this repository; `busbar-store-valkey-plugin` re-exports it
as the droppable cdylib. The one busbar crate either names is `busbar-contract` (the plugin contract
and SDK); the tests also use `busbar-plugin-loader`. Both are git dependencies on
[GetBusbar/busbar](https://github.com/GetBusbar/busbar) pinned to the rev in field 1 of
[`.busbar-ref`](.busbar-ref); CI's `pin` job refuses a manifest that names any other rev, a retired
busbar crate, or a sibling path.

### Pack and sign

Once built, the cdylib is packed and signed like any other busbar plugin
— see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)
in busbar for the full reference. In short:

```sh
BUSBAR_SIGN_KEY=<signing key> busbar-plugin-pack pack \
    --lib target/release/libbusbar_store_valkey_plugin.so \
    --name busbar-store-valkey-plugin --alias valkey --kind store \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --out busbar-store-valkey-1.6.0-x86_64-unknown-linux-gnu.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_unsigned: true`.

Drop the resulting tarball into busbar's configured `plugins.dir` and
set:

```yaml
store:
  module: valkey
  settings: { url: "rediss://:password@valkey.internal:6380/0" }
```

— see [`docs/configuration.md`](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)
for the full store config reference.

## Tests

`cargo test` runs the pure unit tests (config parsing) and the real-ABI
end-to-end test in [`store-valkey-plugin/tests/e2e.rs`](store-valkey-plugin/tests/e2e.rs), which `dlopen`s the
*built* cdylib over the real `busbar-plugin-loader` ABI seam — the same
seam busbar's engine uses — against a **real, live Valkey** (not a mock
or an in-process fake).

Unlike a file-backed store, Valkey has no "reopen the same file"
persistence check available — so this crate's coverage proves
persistence the way that's actually meaningful for a shared backend:
write a key/usage through the `dlopen`'d plugin over the C ABI, drop the
plugin (closing its connection), then read the SAME Valkey instance back
through a **fresh connection** — the same library's linked door opened
through `busbar-plugin-loader` and the same store ABI. The admin e2e test
also reads the stored bytes through the independent upstream RESP client. These checks prove that
`store: valkey` operations over the ABI actually land in Valkey, not just
in an in-process cache.

The live-Valkey coverage is gated on the `VALKEY_URL` environment
variable: it skips cleanly when unset locally (no server needed for a
default `cargo test`), but under CI (`CI` set) a missing `VALKEY_URL` is
a **hard failure**, never a silent skip. Some durable MCP cases require the URL even locally.
Destructive namespace tests run in both the normal suite and CI's `--ignored` pass.
Their private databases are protected for the complete fixture lifetime by endpoint-and-database
file locks shared across test binaries and nextest processes. They flush before use and on drop,
including panic unwinding; the shared database selected by `VALKEY_URL` is never flushed. See
[`.github/workflows/ci.yml`](.github/workflows/ci.yml), which runs a
real `valkey/valkey:8` GitHub Actions service container on every push and PR.
On macOS, where GitHub runs no service containers, CI starts a brew-installed `valkey-server`
instead.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.
