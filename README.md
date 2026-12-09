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
Valkey behind a fleet of busbar nodes means every record core commits is shared
across the fleet — the multi-node story a single-file store cannot offer.

Use a standalone Valkey 8+ primary, optionally with replicas. Valkey Cluster is unsupported;
open checks the server version, topology and writable primary role.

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
`busbar-store-valkey-plugin`, and the store type is `ValkeyStore`. Tests locate a disposable
server through `BUSBAR_VALKEY_SERVER` or `valkey-server` on `PATH`. The upstream test client
crate and compatible URL schemes retain the `redis` spelling, as do historical migration
diagnostics.

### Versioning

This plugin is versioned **independently of busbar** — `v1.6.0` here says
nothing about which busbar release it is. Compatibility with busbar is
stated separately: v1.6.0 speaks the busbar **1.6.0** record contract and builds against the
busbar rev in [`.busbar-ref`](.busbar-ref). Pin both versions
explicitly in production; do not assume they move together.

### Upgrading an existing database

Stop every older busbar node before opening this build on the existing Valkey. The first open converts
a busbar 1.5.5 keyspace in place (see [The store's own upgrade](#the-stores-own-upgrade) below) and writes
its marker last, so a crash mid-upgrade re-runs the step on the next open (two nodes upgrading at once land
in the same place). An already converted keyspace is detected with one marker read; open also
checks server fitness and scans for foreign keys. A keyspace written by a newer
store is refused; run a build of that version or later.

The server must run `maxmemory-policy noeviction`; `open` refuses to start otherwise.

It is a `cdylib` that implements busbar's store kind (`busbar_plugin_sdk::Store`: `read`, `scan`,
`commit`, `clock` and `info`, plus `Open`) and is loaded in-process by busbar — `dlopen`'d, not spawned as a
separate process. The logic crate states the store's header (`plugin!`, `busbar_store_valkey::PLUGIN`); the cdylib
exports it (`export!`), and a busbar build can LINK `&PLUGIN` as a row. Both run the same code.

The store is a driver: it keeps neutral records in Valkey, one key per record under `busbar:v4:{<dataset>}:r:<namespace>:<key>` (hex components), and one hash of slot rows per writer under `busbar:v4:{<dataset>}:s:<writer>`. Each op is one script (`store-valkey/src/v4/*.lua`), one atomic native transaction: `commit.lua` is STORE-TRANSACTIONS §2.5 M1 (bind to the dataset, the slot row with its replay, STALE and OPID_CONFLICT, the fences, the time guard, the predicates, one MSET, the generation bump of every mutated namespace). Core owns every domain record, the fences, the retries and the readback; the store knows no writer, epoch, closure or upgrade of its own.

- **Multi-node deployments**: a fleet of busbar nodes sharing one Valkey
  instance shares every record core commits through the store kind — the
  store is the durability layer behind core, not a request-hot-path dependency.
- **Opaque records**: the store keeps namespaces of opaque keys and values and
  never decodes one; what a record means, its retention and its money are core's.

This crate (`busbar-store-valkey-plugin`) is intentionally a thin
adapter: all the Valkey schema/serialization logic — and the `open`
that turns the engine's JSON config into a `ValkeyStore` — lives in the
`busbar-store-valkey` library crate it re-exports, in the `store-valkey/`
directory of this repository.

The store holds **no socket and no TLS stack of its own**: it speaks RESP2 over a connection
busbar's connector dials, secures, pools and wakes for it. Each op borrows one host connection;
the store remembers which pooled connection IDs have completed `AUTH` and `SELECT`.
Connection failures return to core, which owns retries and commit readback. A `NOSCRIPT`
reply triggers one script reload and retry because the server has not executed that script.
`open` parses settings, dials the first connection, migrates the keyspace and verifies server
fitness, including `maxmemory-policy noeviction` and the AOF requirements for local durability.
An unreachable or misconfigured server therefore refuses the store at boot.

## Config

The engine passes `store.settings` through as this plugin's `open`
config, mirroring how the Postgres store plugin receives its libpq URL:

```json
{ "url": "rediss://:password@valkey.internal:6380/0", "durability": "local", "input_budget": 67108864 }
```

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | none | A `redis://` or `rediss://` (TLS) connection string (`valkey://` / `valkeys://` read the same): `[user[:password]@]host[:port][/db]`, or a unix-socket URL (`unix://`, `redis+unix://`, `valkey+unix://` `/path?db=N&user=U&pass=P`). The operator may write it as a secret reference; the store always sees the resolved string. The store states what it dials (`rediss://`, `valkeys://`: verified TLS; `redis://`, `valkey://`, the unix forms: no TLS) and busbar judges it like any endpoint of its class: the store has no loopback, unix or plaintext rule of its own. 1.5.5's `#insecure` is refused, never converted (BUSBAR-3143): remove it, then put the server's CA under `advanced.tls.trust_anchors`, pin its key under `advanced.tls.destinations` with `verify: pin`, or accept the risk with the instance's `insecure_transport: { accept: unverified_tls, reason: "..." }` (TRANSPORT-SECURITY-POLICY). |
| `durability` | no | `local` | `local` requires a server with healthy AOF, `appendfsync always` and no fsync suppression, and the store answers `DUR_LOCAL`; `local` is the only value a current bag accepts: the store is durable only (its describe facts never state `FB_EPHEMERAL`), so `ephemeral` is refused CONFIG; for state lost on restart use the memory store (`store: {module: memory}`). A 1.5.5 bag has none, or one 1.5.5 ignored: the store states `local` back. |
| `input_budget` | no | `67108864` | The most request or reply bytes one entry holds. At least the store's `max_out` (16777216): core sizes one commit up to it, so `open` and `check` refuse a smaller budget as config, naming both numbers, and the settings schema states that minimum. A 1.5.5 bag has none and gains the default, so an upgraded bag always opens. |

`connect_timeout_ms`, a 1.5.x setting, is moved by the store's own `open` to busbar's per-instance limits
(`limits.connect_timeout_ms`) when it is a positive integer; otherwise it is dropped. In both
cases it leaves the bag. Every other 1.5.x key the store never read is dropped with
one report line each. `open` states the canonical bag back (`url`, `durability`, `input_budget`), so a second
open of it changes nothing.

The URL's password is held in a wiping buffer and written once, into the `AUTH` command; no error text carries it.

## The store's own upgrade

`open` is the migration, on every load path (boot, reload, admin install): it converts the settings bag, then a
1.5.5 keyspace (detect, server fit, lease, preflight, the recoverable-credential gate
`migrate_admit`, poison, move, copy records returned by the 1.5.5 read paths as legacy
rows (table, then cells) into the import namespace for core's migration to interpret, verify both ways,
record), then binds to the
dataset its marker names. Current data detection costs one marker read; open also checks server
fitness and scans for foreign keys. Data written by a newer store is refused R_VERSION; a
pre-release 1.6.0 format (physical version 1 or 2) is refused with an explanation. A live 1.5.5 writer, or a peer
holding the lease, is refused R_CONFLICT or waited on, and nothing is written.

## Differences from 1.5.5

The store refuses unknown URL query options instead of silently ignoring them. Each connection
bounds complete RESP replies, including framing, by `input_budget` (64 MiB by default),
with at most one million array entries and 64 KiB status/header lines. A store `scan` page ends early,
with its continuation, where that reply or the 16 MiB answer (`max_out`) is full. A SCAN or SSCAN walk
accepts up to one million pages and retains up to one million distinct matching keys. Malformed replies and control
characters in server diagnostics are handled defensively.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs); `rust-toolchain.toml` pins the version CI uses).
Nothing else: busbar is a pinned git dependency (see [Dependencies](#dependencies)).

Build the dropped-in artifact separately from ordinary test units so it exports the plugin header:

```sh
cargo build --release --locked -p busbar-store-valkey-plugin --lib --features dropped-in
# target/release/libbusbar_store_valkey_plugin.{so,dylib}
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

The live tests need a Valkey 8+ server binary (`BUSBAR_VALKEY_SERVER`, otherwise `valkey-server`
on `PATH`); fixtures start isolated disposable processes. Builds, linting and tests run in CI.

### Dependencies

`busbar-store-valkey`, the store logic (and the store's one door registration and its `linked` row,
so a busbar build can link it), lives in this repository; `busbar-store-valkey-plugin` re-exports it
as the droppable cdylib. The one busbar crate the logic names is `busbar-plugin-sdk`; there is no busbar dev-dependency. It is a git dependency on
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
  private_reach: ["tcp://valkey.internal:6380"]   # a private Valkey: its exact host:port
  settings: { url: "rediss://:password@valkey.internal:6380/0" }
```

A Valkey on a private, loopback or cluster address (the usual case) is reached only through the store's `private_reach`, which lists its exact `tcp://host:port` (core's key beside `module`, never in `settings`); without it the open is refused with BUSBAR-5051.

— see [`docs/configuration.md`](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)
for the full store config reference.

## Tests

The unit suite covers settings, URLs, RESP framing and the store's request builders, answer
decoders and Lua scripts. Native script tests use disposable Valkey processes and independently
read stored bytes with the upstream RESP client. Migration tests exercise the 1.5.5 conversion
through a scripted server.

[`testing/conformance/cases.toml`](testing/conformance/cases.toml) is run in CI by `busbar-plugin-conformance`
against the built image (store and migration suites) over the `valkey` service of `testing/services`. Host connection pooling, TLS and
full engine boot are covered by the host SDK and QA rather than this repository's old kernel
e2e tests.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.
