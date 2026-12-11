# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

Pantalaimon is an E2E encryption-aware Matrix reverse proxy daemon written in Rust. It sits between Matrix clients and a homeserver, transparently encrypting outgoing messages and decrypting incoming ones. Crypto is handled by [Vodozemac](https://github.com/matrix-org/vodozemac) via `matrix-sdk-crypto`. No libolm or Python dependency.

## Commands

```bash
# Build (with D-Bus/panctl support)
cargo build --features ui

# Build without D-Bus (no panctl, works on macOS natively)
cargo build

# Run pantalaimon
cargo run --bin pantalaimon --features ui -- -c ~/.config/pantalaimon/pantalaimon.conf --data-path ~/.local/share/pantalaimon

# Run panctl (requires D-Bus, Linux only)
cargo run --bin panctl --features ui --

# Run tests
cargo test

# Run a specific test
cargo test test_name
```

Real key-exchange integration tests (two independent PanClients against a
real containerized homeserver — Olm/Megolm exchange, SAS verification,
unverified-device send-block) live in
`crates/pantalaimon/tests/key_exchange_test.rs` and are `#[ignore]`d by
default. See [docs/testing.md](docs/testing.md) for how to run them.

## Container

D-Bus is Linux-only; the container is required on macOS to use panctl.

```bash
# Build image
podman build -t pantalaimon .

# Run
podman run -it --rm \
  --name pantalaimon \
  -v ~/.local/share/pantalaimon:/data \
  -v ~/.config/pantalaimon:/config \
  --publish 8009:8009 \
  -e RUST_LOG=pantalaimon=debug \
  pantalaimon \
  -c /config/pantalaimon.conf --data-path /data

# Use panctl inside the running container
podman exec -it pantalaimon panctl <command>
```

`entrypoint.sh` starts `dbus-daemon` at a fixed socket path before exec-ing `pantalaimon`. `DBUS_SESSION_BUS_ADDRESS` is baked into the image. The Dockerfile uses BuildKit cache mounts for the cargo registry and `target/` directory; subsequent builds only recompile changed crates.

## Crate layout

```
crates/
  pantalaimon/   — daemon binary + library
    src/
      main.rs       — startup, channel wiring, message_router task
      config.rs     — INI config parser (PanConfig, ServerConfig)
      client.rs     — PanClient: crypto, sync processing, SAS verification
      proxy/
        daemon.rs   — ProxyDaemon: per-server state, client registry
        routes.rs   — axum route handlers
        mod.rs
      dbus/
        server.rs   — DbusServer: zbus ControlIface + DevicesIface
        mod.rs
      messages.rs   — DaemonToUi / UiToDaemon enums
      store.rs      — PanStore: SQLite via rusqlite (tokens, media keys)
      tokens.rs     — access-token persistence: pan.db vs OS keyring, startup migration
      error.rs      — AppError
      lib.rs
  panctl/        — panctl binary (clap CLI + zbus client)
```

## Architecture

### Request flow

```
Matrix client → axum (ProxyDaemon, proxy/routes.rs)
                    ↓ intercepts select routes
                PanClient (client.rs, matrix-sdk-crypto OlmMachine)
                    ↓ driven by client syncs; own fallback /sync when no client syncs
                Matrix homeserver
```

`ProxyDaemon` handles all HTTP. It maintains one `PanClient` per logged-in user in `pan_clients`, looked up by access token via `token_to_user`. Intercepted routes:

- `POST /login` — creates `PanClient`, stores token
- `GET /sync` — initial sync is proxy-passed; subsequent syncs call `process_sync` then `run_post_sync_tasks` in a spawned task
- `GET /rooms/{id}/messages` — decrypts paginated history
- `PUT /rooms/{id}/send/{type}/{txn}` — encrypts outgoing events; blocks if unverified devices (unless `IgnoreVerification = True`)
- `POST /media/upload` — encrypts attachment, stores keys
- `GET /media/download/{server}/{id}` — fetches and decrypts attachment

### PanClient

`OlmMachine` is Arc-backed and internally synchronised; no external Mutex needed. `PanClient` itself is wrapped in `Arc<PanClient>` in the daemon.

**Sync processing** (`process_sync`):
1. Extract to-device events, device lists, OTK counts from sync body
2. `olm.receive_sync_changes()` — feeds crypto state machine
3. Track rooms gaining `m.room.encryption` state events
4. Decrypt `m.room.encrypted` timeline events in-place
5. `check_incoming_verifications()` — scan to-device events for `m.key.verification.request`, emit `SasInvite`

**Post-sync tasks** (`run_post_sync_tasks`, spawned so sync response returns immediately):
- `process_outgoing_requests()` — flush OlmMachine outgoing requests (keys/upload, keys/query, keys/claim, to-device, signature upload, room message)
- `check_pending_requests()` — for outgoing SAS flows, call `start_sas()` once remote accepts
- `check_sas_states()` — emit `SasShow` (emoji ready) and `SasDone` (done/cancelled); cleans up `active_sas`, `notified_show`, `notified_done`, `notified_invite` on flow end

**Unverified device check** uses `device.is_verified()` which covers both manual `LocalTrust::Verified` and cross-signing trust. Skips `self.user_id`. Blocked sends wait up to 30 seconds for a `SendAnyways` or `CancelSending` command from panctl.

### D-Bus / panctl

Two zbus interfaces at `/org/pantalaimon1`:
- `org.pantalaimon1.control` — verification flows, key import/export, identity recovery, send decisions
- `org.pantalaimon1.devices` — list/verify/blacklist devices

panctl is a one-shot subcommand CLI (not an interactive REPL). Each invocation connects to D-Bus, sends a command, waits for the response signal, and exits.

Signal flow: `DaemonToUi` messages are sent over an `mpsc` channel to `DbusServer`, which emits zbus signals. `UiToDaemon` commands arrive as D-Bus method calls and are routed by `message_router` in `main.rs` to the correct `PanClient`.

### Config

INI format, `[Default]` section + one section per server. Key options:

| Key | Default | Notes |
|-----|---------|-------|
| `LogLevel` | `Warning` | Error/Warning/Info/Debug |
| `Homeserver` | required | Upstream homeserver URL |
| `ListenAddress` | `localhost` | Use `0.0.0.0` in containers |
| `ListenPort` | `8009` | |
| `UseSSL` / `SSL` | `True` | Whether upstream uses HTTPS |
| `UseKeyring` | `True` | Token in OS keyring, `pan.db` row holds `""`; falls back to `pan.db` if a keyring call fails or exceeds 10s. At most 2 keyring calls run at once, and while a timed-out or cancelled call is still blocked new calls fail fast (no thread leak). Store open is retried every 30s. Set `False` in containers |
| `IgnoreVerification` | `False` | Skip unverified-device check |
| `Tofu` | `False` | Trust-on-first-use: auto-trust a user's devices the first time seen; new devices added later, or a key that no longer matches, still require manual verification. No effect if `IgnoreVerification = True` |
| `DropOldKeys` | `False` | Prune duplicate Megolm sessions on startup |

### Store

`PanStore` uses rusqlite, pinned to the version `matrix-sdk-sqlite` uses (both link `libsqlite3-sys`, so they can't differ). Table names match the Python pantalaimon's peewee schema:
- `servers`, `serverusers` — which users belong to which server
- `accesstokens` — one row per session; this is how sessions are enumerated at startup. `token` is the access token, or `""` when the token is in the OS keyring. Go through `tokens.rs` (`save`/`resolve`/`delete`), not the store methods directly, so the keyring stays in sync
- `pansynctokens`, `panfetchertasks` — sync state (Python schema; unused)
- `clienttodevicequeue` — to-device events the fallback sync took, waiting for the Matrix client; `delivered_in` = `next_batch` of the last response that carried them, deleted when a client sync sends that as `since`, or by `purge_session`
- `syncpositions` — last processed `/sync` position (client or fallback) per `(server, user_id, device_id)`, plus the most recent processed to-device keys (`seen`, JSON); a since token carries the device's to-device stream position, so it must never be reused by another device
- `panmediainfo` — media encryption keys keyed by `(server, mxc_server, mxc_path)`
- `panuploadinfo` — filename + mimetype for uploaded media
- `pantofudevices` — TOFU-pinned device keys
- `pendingkeyringdeletes` — keyring entries that may hold a token they shouldn't: a timed-out keyring write (could land later), or a delete that failed when the session was removed; retried at startup (`tokens::retry_pending_deletes`), cleared by a new keyring save for the same session
- `schema_version` — migration tracking

Crypto state (Olm/Megolm sessions, device keys, verification state) is stored separately per user in `matrix-sdk-sqlite` (`SqliteCryptoStore`) under `<data_dir>/crypto-<user>_<device>/`.

### Known limitations

- One device per Matrix user. `pan_clients` is keyed by user ID. In `create_client_for_token`, a new token for the *same* device (refresh, upstream re-login) is mapped to the client as an extra token (`TokenHistory`, at most 3 kept, ordered by first sight). The client's access token and the saved token move to the newest extra only once whoami rejects the current one: checked when the new token is first seen, then at most every 30s on the fast path while the device keeps using it. Never moves to an older token, so overlapping tokens under refresh can't flip it back; tokens dropped from the extras are remembered (up to 16) with their original order, so a straggler can't jump ahead. A token for a *different* device replaces the served device only if whoami rejects that device's token *and* `GET /devices` (read with the newcomer's valid token) no longer lists it. `soft_logout` alone can't be trusted: Synapse+MAS returns `soft_logout: false` for merely expired tokens. Otherwise the newcomer is refused (`Unavailable`, sends/uploads 503, cached for 30s). Logging in through pantalaimon as a new device drops the previous device's saved token. At startup, users with several saved devices (pre-0.12 data) are resolved by `select_sessions_to_restore`: devices whose token is rejected and which a valid sibling token's `/devices` no longer lists lose their saved token, the newest remaining one with a valid token is restored (newest overall if none is valid), and a warning names any others. Eviction on whoami evidence never deletes a crypto store (an unknown token does not prove the device is gone); only explicit `/logout` and `/logout/all` do. Changes to a user's client or saved session (token switch, auto-create, stale replacement, login, logout) hold the per-user `lock_user` lock; lock order is token `resolving` lock, then user lock. whoami and `/devices` have their own 10s timeout (`WHOAMI_TIMEOUT`); the shared HTTP client has none because it carries long-poll `/sync`.

- Mostly driven by client syncs. Each `PanClient` runs a fallback sync loop (`fallback_sync_loop` in client.rs) that syncs on pantalaimon's own behalf only after `FALLBACK_SYNC_IDLE` (30s) with no client `/sync` (initial or incremental; an incremental sync with a registered token takes the guard and records `since` before forwarding with no homeserver call, and one with a not-yet-bound token resolves its client in a task alongside the forward and takes the guard once resolved; on a non-success upstream response the task is detached, never aborted, because `resolve_client` is not cancel-safe (it registers clients and saves sessions across await points), and an initial sync with a not-yet-bound token holds the guard on the client its background resolve creates until the forward ends, so a not-yet-bound token holds the guard too) in flight or finished, or at once after an outgoing verification request (`kick_fallback_sync`). It uses a filter without room data and `set_presence=offline` (so it doesn't show the user online), spawns its post-sync tasks instead of awaiting them (at most one run in flight, so a stalled upstream request can't wedge the loop; a batch that arrives during a run gets one more pass afterwards, `RerunGate`), continues from the last acknowledged position: its own `next_batch`, or a client sync's request `since`, recorded before forwarding (`record_client_since`) — never a client response's `next_batch`, which the client may never have read; a client returning with an older `since` moves it back, and the replay is kept out of the OlmMachine by the dedupe and out of the queue by its unique key (persisted per device in `syncpositions`, deleted by `purge_session`), saves its own `next_batch` only if no client sync recorded a position meanwhile, never hands its `next_batch` to a client, and has only its HTTP fetch aborted when a client sync starts (a fetched response is always processed to the end). `register_client` (on replace) and `remove_client` stop the old client's loop via `stop_sync`. Because the two streams use different `since` values, the homeserver redelivers the last batch one of them processed to the other; `process_sync` leaves to-device events it already fed out of the OlmMachine input and the verification scan (the client's response keeps them) (`SeenToDevice`, keyed by SHA-256 of sender/type/content, last 1024), keys are recorded only after `receive_sync_changes` succeeds (if it fails, the position is not advanced: the fallback returns an error, backs off and refetches the same batch; a client sync is failed with 503 instead of returning the body, so the client retries the same `since` and the homeserver redelivers the batch — returning it would hand the client a `next_batch` whose next use makes the homeserver delete those events; after `CLIENT_RECEIVE_FAILURE_LIMIT` (3) failures in a row the body is passed through with an `error` log, since `receive_sync_changes` only fails on crypto-store errors, which are usually persistent, and room data matters more than that batch), and `to_device_lock` is held from dedupe through `receive_sync_changes` and while the position is updated/saved (`commit_sync_position`), so batches are fed whole and in order. Client sync processing runs in its own task (`process_client_sync`) so a client disconnect can't cut it off halfway. The position plus the most recent 256 keys are saved after every fallback sync and after every client sync whose response fed new to-device events (saving the current position, not that response's `next_batch`), so the dedupe survives a restart. Because the fallback acknowledges to-device events on the device's stream (the homeserver deletes them once it syncs past them), every to-device event it takes (not only ones new to the OlmMachine, so a refetched batch the client never received is queued too) is queued in `clienttodevicequeue` before the OlmMachine gets them, in the same locked step (idempotent via a unique key index; if queueing fails the OlmMachine doesn't get them and the position stays, like a failed receive; cap 1000, oldest dropped) and added to every client sync response (`deliver_queued_to_device`) until a client sync sends `since` = the `next_batch` of a response that carried them; an event the homeserver redelivered in the same body isn't added twice. A client sync with `since` = the `next_batch` of one of the last 16 client responses (`client_response_keys`) also drops queued copies of the to-device events that response carried (the latest response with to-device events is saved as `last_response` in `syncpositions` and restored at startup): the fallback resumes from the client's last request `since`, so it re-fetches the window of a response the client read but didn't follow up on (one-shot background syncs). A successful initial client sync (proxy-passed, but `forward_request` buffers the body) is handed to the client at once, then has its `next_batch` and `to_device.events` read in the background by a targeted deserialize on a blocking thread (bodies can be hundreds of MB), with `to_device_lock` held from before the parse so the client's next sync waits for it; `note_initial_sync` drops queued copies of exactly those keys and remembers them under that `next_batch`, so a fallback that re-queues them before the client's next sync doesn't deliver them twice. Only keys the body carried are dropped: guessing which batch is still upstream loses events, because a fallback fetch acknowledges the previous batch as soon as it is sent. `purge_session` stops a still-served client of that device before deleting (a login as a new device purges the old one before `register_client` replaces it).
- panctl is not interactive (no REPL); each command is a separate invocation. `panctl watch` runs continuously and prints events (blocked sends, SAS invites) as they arrive, with the exact follow-up command to run — but there are still no OS notifications, so a terminal has to be watching it.
- A blocked send (unverified devices) holds the original `PUT /send` request open for `UNVERIFIED_SEND_TIMEOUT_SECS` (client.rs, currently 120s) waiting for `send-anyways`/`cancel-sending`. This is server-side only — it does not extend the Matrix client's own HTTP timeout on that request. If the client gives up and closes the connection first, its request future is dropped, and a `send-anyways` issued afterward silently does nothing (the oneshot receiver is already gone). `panctl watch` reduces how often this happens by cutting reaction time, but doesn't eliminate the race.
