# busbar-store-valkey

`busbar-store-valkey` is a Busbar 1.6.0 governance store backed by Valkey. It is not linked into the default Busbar 1.6.0 distribution. It ships as a signed drop-in `kind: store` plugin: drop the signed tarball into the plugins directory and set `store.module: valkey`. Several Busbar nodes can share one Valkey, so virtual keys, budgets, usage and audit records are shared across the cluster.

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `store` | `valkey` | `busbar-store-valkey-plugin` (logic: `busbar-store-valkey`) | 1.6.0 | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) · [Releases](https://github.com/GetBusbar/busbar-store-valkey/releases)

## Overview

- **Deployment target:** a standalone Valkey 8+ primary, optionally with replicas. Valkey Cluster is not supported. `open` checks the server version, the topology and that the primary is writable.
- **Plugin type:** an in-process `cdylib`. Busbar loads it with `dlopen`; it does not run as a separate process. It implements Busbar's store kind (`busbar_plugin_sdk::Store`: `read`, `scan`, `commit`, `clock` and `info`, plus `Open`). The logic crate declares the store's header (`plugin!`, `busbar_store_valkey::PLUGIN`). The plugin crate exports that header as `busbar_plugin` (`export!`). A Busbar build can also link `&PLUGIN` directly, and both paths run the same code.
- **Stored data:** records are opaque. The store keeps namespaces of opaque keys and values and never decodes them. Core owns what a record means, its retention, its money, the fences, the retries and the readback. The store has no writer, epoch or closure logic of its own.
- **Key layout:** each record is one key, `busbar:v4:{<dataset>}:r:<namespace>:<key>`, with components in hex. Each writer has one hash of slot rows, `busbar:v4:{<dataset>}:s:<writer>`.
- **Atomicity:** each operation is one Lua script ([`store-valkey/src/v4/`](store-valkey/src/v4/commit.lua)) that runs as one atomic native transaction. `commit.lua` does all of the following in one script:
  - binds to the dataset
  - checks the writer's slot row, with its replay, `STALE` and `OPID_CONFLICT` handling
  - checks the fences, the time guard and the predicates
  - writes in chunked `MSET` calls (`MSET_CHUNK = 4000` arguments per call) after preflighting every ACL check and placing allocating writes before deletes so `noeviction` OOM rejects before mutation (Valkey executes the Lua script non-interleaved as one unit of isolation, though Lua does not roll back earlier writes if an unexpected failure occurs mid-script)
  - bumps the generation of every namespace it changed
- **Durability:** durable only, with `local` durability. The store requires a server with healthy AOF, `appendfsync always`, no fsync suppression and `maxmemory-policy noeviction`. `open` refuses to start otherwise.
- **Networking:** the plugin has no socket and no TLS stack. It speaks RESP2 itself over a connection that Busbar's connector dials, secures, pools, times out and wakes.
  - Each operation borrows one host connection.
  - The store remembers which pooled connection IDs have already completed `AUTH` and `SELECT`.
  - Connection failures go back to core, which owns retries and commit readback.
  - A `NOSCRIPT` reply triggers one script reload and one retry, because the server has not run that script.
- **Checks at boot:** `open` parses the settings, dials the first connection, migrates the keyspace and checks that the server is fit to use. An unreachable or misconfigured server makes the store fail at boot.
- **Credential handling:** the URL password is kept in a buffer that is wiped when dropped. It is written once, into the `AUTH` command, and never appears in error text. Stored values and request bytes are also wiped when dropped.

## Configuration (Busbar 1.6.0)

Turn on plugin loading, put the signed tarball in `plugins.dir`, and select the store:

```yaml
plugins:
  enabled: true
  dir: plugins

store:
  module: valkey
  private_reach: ["tcp://valkey.internal:6380"]   # a private Valkey: its exact host:port
  settings:
    url: "rediss://:password@valkey.internal:6380/0"
    durability: local
    input_budget: 67108864
```

Busbar passes `store.settings` to the plugin's `open` as its config.

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | none | See [The `url` setting](#the-url-setting) below. |
| `durability` | no | `local` | `local` is the only accepted value. It requires healthy AOF, `appendfsync always` and no fsync suppression, and the store reports `DUR_LOCAL`. `ephemeral` is refused as a config error, because the store never states `FB_EPHEMERAL`. For state that is lost on restart, use the memory store (`store: { module: memory }`). |
| `input_budget` | no | `67108864` | The most request or reply bytes one entry can hold. It must be at least the store's `max_out` (16777216), because core sizes one commit up to that limit. `open` and `check` refuse a smaller budget as a config error and name both numbers; the settings schema states the same minimum. |

### The `url` setting

**Accepted forms:**

- TCP: `redis://` or `rediss://` (TLS), written as `[user[:password]@]host[:port][/db]`. `valkey://` and `valkeys://` mean the same as `redis://` and `rediss://`.
- Unix socket: `unix://`, `redis+unix://` or `valkey+unix://`, written as `/path?db=N&user=U&pass=P`. Requires a Busbar host build that populates the Unix socket allowlist (engine dev past the pinned `engine-green` revision `7565b71`, which denies unlisted socket paths).
- The URL can be written as a secret reference. The store always receives the resolved string.
- Unknown query options are refused.

**Transport security:**

- `rediss://` and `valkeys://` use verified TLS.
- `redis://`, `valkey://` and the unix forms use no TLS.
- Busbar decides whether to allow the endpoint the same way it does for any endpoint of its class. The store has no loopback, unix or plaintext rules of its own.

**Private addresses:** a Valkey on a private, loopback or cluster address (the usual case) is only reachable if it is listed in `store.private_reach` as its exact `tcp://host:port`. This is a core key next to `module`, not a key inside `settings`. Without it, `open` is refused with BUSBAR-5051.

See [`docs/configuration.md`](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md) in Busbar for the full store config reference.

## Upgrading from 1.5.5

### Upgrade and rollback runbook

1. **Stop every writer.** Stop every Busbar node older than 1.6.0 that writes to this Valkey. Do not continue until none of them is running.
2. **Take the rollback backup.** With all writers stopped, take a backup of the Valkey dataset. Because nothing is writing, the backup includes every final write from the older nodes. This backup is your only rollback point, because the conversion is done in place. Also check that the upgrade fits:
   - **Memory.** The upgrade keeps the 1.5.5 data and writes a second, converted copy next to it. Make sure `maxmemory` (and the host) has room for both. If the server reaches `maxmemory` during the upgrade, the open fails and nothing past the limit is written. Raise `maxmemory` and start 1.6.0 again to finish.
   - **Size.** One open has a fixed budget of 10,000 host steps, and an upgrade projected to need more than 9,000 is refused before anything is written. Roughly, that is 230,000 keys in the database, unrelated keys included, or 25 to 45 MB of 1.5.5 records (the lower figure for usage and metering, the higher for keys and audit). A database that is large in both ways reaches the limit sooner. If yours is over, move unrelated keys to another database, or remove usage, metering and audit history you no longer need, while 1.5.5 can still run on it.
3. **Remove the old plugin identity.** If you used the old Redis-named plugin, uninstall `busbar-store-redis-plugin` (see [Renamed: `redis` → `valkey`](#renamed-redis--valkey-breaking)).
4. **Install and start 1.6.0.** Install the signed `busbar-store-valkey-plugin`, update the config to `store.module: valkey` (with `private_reach` if needed), and start the 1.6.0 nodes. The first `open` converts the settings and the keyspace. Several nodes upgrading at once end up in the same state.
5. **To roll back:** stop every 1.6.0 node, restore the backup from step 2, then start the 1.5.5 nodes with their 1.5.5 configuration.
6. **Remove the saved copy.** The 1.5.5 data stays under `busbar155:*`, recoverable credential secrets included, even ones rotated or revoked later. Nothing deletes it for you. Once 1.6.0 is verified and every node runs it, delete those keys, for example with `valkey-cli -n <db> --scan --pattern 'busbar155:*' | xargs -d '\n' -n 500 valkey-cli -n <db> UNLINK`. Never delete them while an upgrade is unfinished (`busbar:v4:metadata` does not exist): until then they are the only copy of the data.

### What `open` does on every load path

`open` is the store's own upgrade. It runs on every load path: boot, reload and admin install. First it converts the settings bag. Then it converts a 1.5.5 keyspace in these steps:

1. **Detect.** On already converted data this costs one marker read. `open` also checks server fitness and walks the `busbar:*` keys, as described below. A database with no schema and no marker is started as new only if it holds no `busbar:*` and no `busbar155:*` key.
2. **Server fit.** Version, topology, writable primary role, `maxmemory-policy noeviction`, and the AOF requirements for `local` durability.
3. **Lease.** Take the migration lease.
4. **Preflight.**
5. **Credential gate (`migrate_admit`).** The recoverable-credential gate.
6. **Poison.** Poison the 1.5.5 keyspace.
7. **Move.**
8. **Copy.** Records returned by the 1.5.5 read paths are copied as legacy rows (table, then cells) into the import namespace. Core's migration interprets them there.
9. **Verify.** Check the copy in both directions.
10. **Record.** Write the marker last, so a crash mid-upgrade re-runs the step on the next open.

After the conversion, and on every later open, the store **binds to the dataset that the marker names**, which selects the dataset that all following operations use. It then walks the keyspace in short script slices, so commits from other nodes run in between, and refuses a `busbar:*` key that the store did not write. The first such walk of a dataset also repairs its namespace indexes and record counts, and records that it did in `busbar:v4:{<dataset>}:i:reconciled`. That walk can run `ZADD`, `SET`, `ZREM` and `DEL`, and the open fails with `NOPERM store open ...` if the ACL denies one that it needs. Later walks only read. To have the repair run again, delete that key and reopen the store.

**Cases that are refused:**

- A keyspace written by a newer store is refused with `R_VERSION`. Run a build of that version or later.
- A pre-release 1.6.0 format (physical version 1 or 2) is refused with an explanation.
- If a 1.5.5 writer is still running, stop it before retrying. The store polls for writers and for a peer's lease using the keyless `WAIT` command. Grant `+wait` for these retries.
- If a marker or legacy key appears during fresh initialization, check the selected database and stop competing writers. Leave the key intact and retry so the store detects the current state.
- If a migration sentinel is missing, changed or has the wrong type, stop all writers and preserve the current database for investigation. Do not delete or recreate sentinels by hand. Restore the pre-upgrade backup if the state cannot be verified, accounting for any later writes first.
- If legacy keys appear after the move, follow the reconciliation procedure below. Restarting alone cannot resolve a key that exists under both prefixes.
- If a database holds `busbar155:*` keys but neither `busbar:schema` nor `busbar:v4:metadata`, someone deleted the `busbar:*` keys of an interrupted upgrade. The saved keys are the only copy of the 1.5.5 data, so the store refuses to start as new. Restore the pre-upgrade backup, or delete `busbar155:*` if nothing in it is needed.
- If a 1.5.5 keyspace exceeds a fixed bound of the upgrade (the size limit in step 2 of the runbook, or for example more than 1M usage hashes in one walk), the open fails with `F_LIMIT`. The same keyspace fails the same way on every attempt, so this is not reported as an outage to retry.

### Reconcile late writes and duplicate keys

1. Stop all Busbar nodes and other writers. Keep the original rollback backup and take a separate snapshot of the current database, including both `busbar:*` and `busbar155:*`.
2. For each reported live key, compare it with the same suffix under `busbar155:`. Check related indexes, audit entries and billing counters against the snapshots. Distinguish repeated data from new writes before merging so each event is counted once.
3. For an ordinary duplicate, preserve the reconciled 1.5.5 value under `busbar155:` and verify it against the snapshot before removing only the redundant live key. Leave valid live keys without a saved copy for the next move. Never remove metadata, the lease or the four sentinel keys (`schema`, `revision`, `denylist`, `audit`) this way. For a sentinel conflict or an uncertain merge, reconcile on a restored 1.5.5 backup and upgrade that database afresh.
4. Start one 1.6.0 node, check the migration counts and confirm the reconciled data before starting the remaining nodes.

### Settings conversion

A 1.5.x settings bag held `url` and sometimes `connect_timeout_ms`, and 1.5.5 ignored every other key. In 1.6.0 the store reads `url`, `durability` and `input_budget`. When `open` converts a 1.5.x bag:

- **`url`** is kept as written, and core maps it back to your secret reference. A `#insecure` suffix from 1.5.5 is refused, never converted. Remove it, then choose one of:
  - put the server's CA under `advanced.tls.trust_anchors`
  - pin the server's key under `advanced.tls.destinations` with `verify: pin`
  - accept the risk with the instance's `insecure_transport: { accept: unverified_tls, reason: "..." }`
- **`connect_timeout_ms`** always leaves the bag. If it is a positive integer, 1.5.5 used it as the connect timeout, so it moves to Busbar's per-instance limits (`limits.connect_timeout_ms`). If it is any other value, 1.5.5 had fallen back to its default timeout, so it is dropped and the default stays in effect.
- **`durability`:** a bag without `input_budget` is treated as a 1.5.x bag. 1.5.5 ignored `durability` and used the store as durable, so the value is replaced with `local`.
- **`input_budget`** is added with the value `67108864`, so an upgraded bag always opens.
- **Every other key** is dropped, with one report line per key. The line names the key, never its value.

`open` returns the canonical bag (`url`, `durability`, `input_budget`). Opening that bag again changes nothing, and a bag that is already canonical produces no conversion.

### Differences from 1.5.5

- Unknown URL query options are refused; 1.5.5 ignored them silently.
- Each connection limits complete RESP replies, including framing, to `input_budget` (64 MiB by default). Arrays are limited to one million entries, and status and header lines to 64 KiB.
- A store `scan` page ends early, with its continuation, when that reply or the 16 MiB answer limit (`max_out`) is full. The store accepts commits up to `max_out` (16 MiB) for evaluation, chunking RESP2 frames larger than one 16 MiB host write up to a 64 MiB frame ceiling. A PUT must fit a one-row scan page including its key again as the continuation and all framing under both limits. Otherwise the commit returns `COMMIT_CAPACITY_REFUSED` without publishing any mutations.
- A `SCAN` or `SSCAN` walk accepts up to one million pages and keeps up to one million distinct matching keys.
- Malformed replies, and control characters in server diagnostics, are handled defensively.

### Renamed: `redis` → `valkey` (BREAKING)

The plugin, its repository, its crates and its published artifact are now named for Valkey, the Linux Foundation-governed, BSD-licensed store that this plugin has always targeted. Three of these changes are user-visible and breaking:

- **Config alias.** `store: { module: redis }` is now `store: { module: valkey }`. Busbar core ships a config migrator entry that retires the old spelling, but pinned or vendored configs should be updated.
- **Artifact and signed manifest name.** `busbar-store-redis-plugin` is now `busbar-store-valkey-plugin`, and the release asset is `busbar-store-valkey-<ver>-<target>.tar.gz`.
  - The manifest name is the plugin's trust identity, and its anti-downgrade version floor is recorded under that name.
  - The loader therefore treats the renamed plugin as a new identity. It must be installed fresh, and the old floor does not carry over.
  - Uninstall `busbar-store-redis-plugin` before installing this plugin.
- **Old releases are unloadable.** v1.0.4 and every earlier release cannot be loaded by Busbar 1.5.3 or later, because they were published under the retired identity. Both config spellings fail: `store.module: valkey` finds no plugin, and `store.module: redis` is refused at config load as a 1.x marker. The first release with the loadable identity is v1.0.5.

Internally, the crates are `busbar-store-valkey` and `busbar-store-valkey-plugin`, and the store type is `ValkeyStore`. The upstream test client crate and the compatible URL schemes still use the `redis` spelling, as do historical migration diagnostics.

### Versioning

This plugin is versioned independently of Busbar. Plugin v1.6.0 uses the Busbar 1.6.0 record contract and builds against the Busbar plugin SDK `busbar-plugin-sdk` `=1.6.0-rc.2` (git tag `engine-green`, at the commit recorded in `Cargo.lock`), not a final 1.6.0 SDK release. In production, pin both the plugin version and the Busbar version explicitly; do not assume they change together.

## Building & Testing

You need a Rust toolchain ([rustup](https://rustup.rs)); `rust-toolchain.toml` pins the version. The workspace has two crates:

- `busbar-store-valkey` (`store-valkey/`): the store logic and its `PLUGIN` header, built as an rlib.
- `busbar-store-valkey-plugin` (`store-valkey-plugin/`): the thin `cdylib` that re-exports the logic and exports `busbar_plugin`.

The only Busbar crate the logic depends on is `busbar-plugin-sdk`.

Build the drop-in artifact separately from the test units, with the `dropped-in` feature, so that it exports the plugin header:

```sh
cargo build --release --locked -p busbar-store-valkey-plugin --lib --features dropped-in
# target/release/libbusbar_store_valkey_plugin.{so,dylib}
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

**Tests:**

- **Live-server tests** need a Valkey 8+ server binary: set `BUSBAR_VALKEY_SERVER`, or have `valkey-server` on `PATH`. The fixtures start isolated, disposable server processes.
- **Unit tests** cover settings, URLs, RESP framing, and the store's request builders, answer decoders and Lua scripts.
- **Native script tests** read the stored bytes back independently, using the upstream RESP client (test-only; it is never in the shipped image).
- **Migration tests** exercise the 1.5.5 conversion against a scripted server.
- **TLS fixtures** for the native tests are described in [`testing/native/tls/README.md`](testing/native/tls/README.md).
- **Conformance:** `busbar-plugin-conformance` runs [`testing/conformance/cases.toml`](testing/conformance/cases.toml) (the store and migration suites) against the built image, over the `valkey` service defined in [`testing/services`](testing/services).

Host connection pooling, TLS and full engine boot are covered by the host SDK and by Busbar's own test suites.

### Pack and sign

Pack and sign the built `cdylib` like any other Busbar plugin. See [Signing and packaging](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging) for the full reference. First set `BUSBAR_SIGN_KEY` in the environment to your signing key, then run:

```sh
busbar-plugin-pack pack \
    --lib target/release/libbusbar_store_valkey_plugin.so \
    --name busbar-store-valkey-plugin --alias valkey --kind store \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --out busbar-store-valkey-1.6.0-x86_64-unknown-linux-gnu.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack --allow-unsigned` produces a tarball. Busbar loads an unsigned tarball only when `plugins.trust.allow_unsigned: true` is set.

## Contributing & Security

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues through [SECURITY.md](SECURITY.md), not public issues.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
