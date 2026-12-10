# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Fixed
- `panctl start-verification` no longer waits forever when no Matrix client is syncing through pantalaimon (for example after logging in with curl), and verification requests from other devices now reach panctl in that case too ([#3]). When no client has synced through pantalaimon for 30 seconds, pantalaimon runs its own `/sync` for the session, limited to encryption data (no room events), and stops as soon as a client syncs again. Starting a verification triggers this sync at once. To-device events this sync takes from the homeserver are kept for the Matrix client and delivered in its next syncs.

[#3]: https://github.com/troublemaker-dev/pantalaimon-rs/issues/3

## 0.12.0 2026-12-10

### Added
- `Tofu` config option: trust a user's devices automatically the first time they are seen. Devices added later, or a key that no longer matches, still require manual verification.
- `panctl watch`: prints daemon events (blocked sends, SAS invites, emoji comparison, verification done, device updates) as they happen, with the follow-up command to run.
- After a self-verification SAS flow completes, pantalaimon requests the cross-signing secrets from the other session, so a newly verified device gets them without the recovery key. `panctl request-missing-secrets` retries this manually.
- `panctl bootstrap-cross-signing`: create a cross-signing identity from scratch. Handles a `m.login.dummy` user-interactive auth challenge; other challenges fail with an error, because pantalaimon holds only an access token, not the password.
- When an event can't be decrypted because its room key is missing, pantalaimon now requests the key from other devices instead of only logging the failure.
- `/logout` and `/logout/all` are intercepted, so the session's access token, keyring entry and crypto store are removed instead of being restored as dead sessions on restart.

### Fixed
- An encryption error while sending now returns `500 M_UNKNOWN` instead of forwarding the message to the homeserver **in plain text**.
- `panctl send-anyways` and `cancel-sending` wait for the daemon's answer and report errors such as an expired pending send, instead of always printing a fixed message.
- The unverified-device send block now waits 120 seconds (was 30) for a `send-anyways` or `cancel-sending` decision.
- `recover-identity` now signs the device with the recovered identity, so other clients see it as verified.
- Device lists are queried before encrypting, so messages are encrypted for all of the room members' devices.
- Concurrent post-sync tasks on the same client could stall; they now run one at a time.
- `UseKeyring = True` now stores access tokens in the OS keyring (Keychain, Credential Manager, Secret Service). Previously the keyring crate ran on its in-memory mock store and every token stayed in plain text in `pan.db`.
- Sessions that a client resumes without logging in through pantalaimon (no saved session, e.g. after the data directory was reset) now get an encryption client. The lookup called `/_matrix/client/v3/whoami` instead of `/_matrix/client/v3/account/whoami`, so it always failed and messages from such sessions were **sent to the homeserver unencrypted**. Their tokens are also no longer written to `pan.db` regardless of `UseKeyring`.
- If pantalaimon cannot set up an encryption client for a valid token, sends and media uploads are refused with a 503 instead of being forwarded as plaintext. An attachment that fails to encrypt is refused instead of uploaded as-is. Concurrent first requests on a resumed session wait for its client instead of proceeding without one.
- Shutdown no longer hangs when a keyring call is stuck on an unanswered unlock prompt.
- A token for a second device of a user pantalaimon already serves is refused instead of being handled by the first device's encryption client. pantalaimon supports one device per user. If the served device no longer exists upstream (its token is rejected and the account's device list lacks it), the new device replaces it, keeping its encryption keys on disk; an expired token (refresh tokens, MAS) does not count. Logging in through pantalaimon as a new device drops the old device's saved session. **Upgrade note:** if `pan.db` holds several saved devices for one account, the first start drops those that no longer exist upstream and restores the newest of the rest that still has a working token (or the newest, if none does), with a warning if that was ambiguous (see README).
- A new access token for the same device (token refresh, or re-login upstream) is now picked up and saved as soon as the old one stops working, including when the client refreshes before expiry; previously the encryption client kept using the old, revoked token.
- `logout/all` from a device pantalaimon does not serve now also purges the served device's session.
- Re-login with the served device's own device ID (for example after a soft logout) keeps its encryption client and switches the token, instead of opening a second encryption client on the same crypto store.
- A panctl command (SAS, key import/export) no longer blocks logins, logouts and client changes for the same user while it runs; on a single-CPU host this could deadlock the daemon.

### Changed
- On the first start with `UseKeyring = True`, tokens already in `pan.db` move into the keyring. Switching `UseKeyring` off moves them back. **Downgrading** to 0.11.0 or earlier requires one start with `UseKeyring = False` first; see the README.
- If the keyring is unavailable or does not answer within 10 seconds, the token is kept in `pan.db` with a warning, so login and startup never hang on a locked keyring.
- Upgraded matrix-sdk-crypto and matrix-sdk-sqlite to 0.20, ruma to 0.18, axum to 0.8, reqwest to 0.13 (rustls only; OpenSSL is no longer a dependency), zbus to 6, dirs to 7 and clap_mangen to 0.3.

---

## 0.11.0 — Rust rewrite

Complete rewrite in Rust. The Python implementation and its libolm dependency have been removed.

### Changed
- Crypto backend replaced with [Vodozemac](https://github.com/matrix-org/vodozemac) via matrix-sdk-crypto; libolm is no longer required
- D-Bus interface reimplemented with zbus
- panctl reimplemented as a Rust CLI (clap + zbus)
- Config file format unchanged; `UseSSL` accepted as alias for `SSL`
- Data directory layout changed: crypto state is stored per-user in SQLite via matrix-sdk-sqlite; access tokens remain in `pan.db`

### Added
- `recover-identity` panctl command: restore cross-signing keys from SSSS security key or passphrase
- `send-anyways` / `cancel-sending` panctl commands to resolve blocked sends interactively
- `continue-keyshare` / `cancel-keyshare` panctl commands (key forwarding to verified devices is automatic)
- `DropOldKeys` config option: prune duplicate inbound Megolm sessions on startup
- Cross-signing trust recognised in unverified-device check — devices verified via another client's cross-signing flow no longer block sends
- `IgnoreVerification` config option now correctly bypasses the unverified-device check
- `list-devices` output distinguishes `cross-signing-verified` from `unset`
- Dockerfile uses BuildKit cache mounts for fast incremental rebuilds; upgraded to Debian trixie

---

## 0.10.5 2022-09-28

### Added

- [[#137]] Proxy the v3 endpoints as well

### Fixed

- [[#130]] Make sure the token variable is declared

[#137]: https://github.com/matrix-org/pantalaimon/pull/137
[#130]: https://github.com/matrix-org/pantalaimon/pull/130

## 0.10.4 2022-02-04

### Fixed

- [[#122]] Fix the GLib import for panctl on some distributions
- [[#120]] Don't use strip to filter Bearer from the auth header
- [[#118]] Don't use the raw path if we need to sanitize filters, fixing room
  history fetching for Fractal

[#122]: https://github.com/matrix-org/pantalaimon/pull/122
[#120]: https://github.com/matrix-org/pantalaimon/pull/120
[#118]: https://github.com/matrix-org/pantalaimon/pull/118

## 0.10.3 2021-09-02

### Fixed

- [[#105]] Use the raw_path when forwarding requests, avoiding URL
  decoding/encoding issues.

[#105]: https://github.com/matrix-org/pantalaimon/pull/105


## 0.10.2 2021-07-14

### Fixed

- [[#103]] Prevent E2EE downgrade on failed syncs

[#103]: https://github.com/matrix-org/pantalaimon/pull/103


## 0.10.1 2021-07-06

### Fixed

- [[#100]] Don't require the rooms dicts in the sync response
- [[#99]] Thumbnails not generating for media uploaded in unencrypted rooms
  whole LRU cache when it shouldn't

[#100]: https://github.com/matrix-org/pantalaimon/pull/100
[#99]: https://github.com/matrix-org/pantalaimon/pull/99


## 0.10.0 2021-05-14

### Added

- [[#98]] Add the ability to remove old room keys
- [[#95]] Encrypt thumbnails uploaded by a client

### Fixed

- [[#96]] Split out the media cache loading logic to avoid returning the
  whole LRU cache when it shouldn't

[#98]: https://github.com/matrix-org/pantalaimon/pull/98
[#96]: https://github.com/matrix-org/pantalaimon/pull/96
[#95]: https://github.com/matrix-org/pantalaimon/pull/95

## 0.9.3 2021-05-14

### Changed

- [[#73f68c7]] Bump the allowed nio version

[73f68c7]: https://github.com/matrix-org/pantalaimon/commit/73f68c76fb05037bd7fe71688ce39eb1f526a385

## 0.9.2 2021-03-10

### Changed

- [[#89]] Bump the allowed nio version

[#89]: https://github.com/matrix-org/pantalaimon/pull/89

## 0.9.1 2021-01-19

### Changed

- [[3baae08]] Bump the allowed nio version

[3baae08]: https://github.com/matrix-org/pantalaimon/commit/3baae08ac36e258632e224b655e177a765a939f3

## 0.9.0 2021-01-19

### Fixed

- [[59051c5]] Fix the notification initialization allowing the DBUS thread to
  start again

### Added

- [[#79]] Support media uploads, thanks to @aspacca

[59051c5]: https://github.com/matrix-org/pantalaimon/commit/59051c530a343a6887ea0f9ccddd6f6964f6d923
[#79]: https://github.com/matrix-org/pantalaimon/pull/79

## 0.8.0 2020-09-30

### Changed

- [[#69]] If no password is provided to /login, the daemon will re-use the original login response.

[#69]: https://github.com/matrix-org/pantalaimon/pull/69

## 0.7.0 2020-09-02

### Fixed

- [[#60]] Sanitize the GET /rooms/{room_id}/messages filters as well.
- [[#62]] Store media info when decrypting instead of using a event callback.

### Changed

- [[d425e2d]] Increase the max POST size.

[#62]: https://github.com/matrix-org/pantalaimon/pull/62
[#60]: https://github.com/matrix-org/pantalaimon/pull/60
[d425e2d]: https://github.com/matrix-org/pantalaimon/commit/d425e2d188aed32c3fe87cac210c0943fd51b085

## 0.6.5 2020-07-02

### Fixed

- [[a1ce950]] Allow to send messages using a POST request since Synapse seems to
  allow it.

[a1ce950]: https://github.com/matrix-org/pantalaimon/commit/a1ce95076ecd80c880028691feeced8d28cacad9

## 0.6.4 2020-06-21

### Changed
- Bump the maximal supported nio version.

## 0.6.3 2020-05-28

### Fixed
- Fix our dep requirements to avoid incompatibilities between nio and pantalaimon.

## 0.6.2 2020-05-27

### Fixed
- Don't require exact patch versions for our deps.

## 0.6.1 2020-05-12

### Fixed
- Bump the version to trigger a docker hub build with the latest nio release.

## 0.6.0 2020-05-10

### Added
- Add support for Janus 0.5.0.
- Added media endpoint handling to the /media/v1 path.

### Fixed
- Modify media events so they contain the unencrypted URL fields as well.
