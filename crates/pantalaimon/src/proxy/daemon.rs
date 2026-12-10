use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use axum::{body::Body, extract::Request, response::Response};
use bytes::Bytes;
use dashmap::DashMap;
use http::header::HeaderName;
use reqwest::Client;
use serde::Deserialize;
use tracing::{debug, info, warn};

use tokio::sync::mpsc;

use crate::{
    client::PanClient,
    config::ServerConfig,
    error::AppError,
    messages::DaemonToUi,
    store::PanStore,
};

/// Headers that must not be forwarded between client ↔ proxy ↔ upstream.
static HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

fn is_hop_by_hop(name: &HeaderName) -> bool {
    let s = name.as_str();
    HOP_BY_HOP.iter().any(|h| *h == s)
}

/// Shared state for one homeserver proxy instance (one per `[section]` in
/// the config).  Wrapped in `Arc` and used as axum `State`.
pub struct ProxyDaemon {
    pub name: String,
    pub server_conf: ServerConfig,
    pub store: Arc<PanStore>,
    pub data_dir: PathBuf,
    pub http_client: Client,
    /// Channel to forward daemon→UI signals from freshly-created PanClients.
    pub ui_tx: Option<mpsc::Sender<DaemonToUi>>,

    /// user_id → PanClient.  One client per logged-in user.
    pub pan_clients: DashMap<String, Arc<PanClient>>,

    /// access_token → user_id reverse-lookup so we can find a client from
    /// an arbitrary Bearer token without scanning pan_clients linearly.
    /// Only written once the user's PanClient is in `pan_clients`, so a hit
    /// here always has a client behind it.
    token_to_user: DashMap<String, String>,

    /// One lock per token whose client is being looked up or auto-created,
    /// so concurrent first requests with the same token create one
    /// PanClient, and later ones wait for it instead of proceeding without
    /// encryption.
    resolving: DashMap<String, Arc<tokio::sync::Mutex<()>>>,

    /// Recently refused second-device tokens: token → (when, user_id, device_id).
    /// Saves two whoami calls per request from a client that keeps polling
    /// through pantalaimon, and keeps the refusal warning to once per
    /// [`REFUSAL_TTL`]. Cleared for a user whenever their client changes.
    refused: DashMap<String, (Instant, String, String)>,

    /// One lock per user, held while that user's client or saved session
    /// changes: token switches, auto-create and stale-device replacement,
    /// login, and logout. Without it two token switches could interleave
    /// (leaving the client on the older token), or a switch could write the
    /// saved session back after a login or logout removed it. Lock order:
    /// a token's `resolving` lock, then the user lock.
    user_locks: DashMap<String, Arc<tokio::sync::Mutex<()>>>,

    /// user_id → tokens the served device presented besides the client's
    /// own. See [`TokenHistory`].
    token_history: DashMap<String, TokenHistory>,

    /// Minimum time between checks of whether a client's own token has
    /// died while its device uses a newer one. Milliseconds; adjustable for
    /// tests via [`set_token_recheck_interval`](Self::set_token_recheck_interval).
    token_recheck_ms: AtomicU64,
}

/// Extra tokens of one served device, in the order pantalaimon first saw
/// them. Under refresh tokens the device moves to a new token while the
/// old one stays valid for a while, so the client keeps its token until
/// that one dies, then moves to the newest extra. Ordering is what stops
/// a late request with an older token from moving it back.
#[derive(Default)]
struct TokenHistory {
    next_seq: u64,
    /// Sequence number of the client's current token (0 = the token it was
    /// created or restored with).
    current_seq: u64,
    /// Mapped tokens other than the current one, oldest first (by seq), at
    /// most [`MAX_EXTRA_TOKENS`].
    extra: VecDeque<(String, u64)>,
    /// Tokens dropped from `extra` (or replaced as current), with their
    /// original seq, at most [`MAX_RETIRED_TOKENS`]. A straggler request
    /// with one of them gets its old place back instead of a new, highest
    /// seq that would let it roll the client back.
    retired: VecDeque<(String, u64)>,
    last_check: Option<Instant>,
}

impl TokenHistory {
    fn retire(&mut self, token: String, seq: u64) {
        self.retired.push_back((token, seq));
        while self.retired.len() > MAX_RETIRED_TOKENS {
            self.retired.pop_front();
        }
    }
}

/// Extra tokens kept mapped per user. Older ones are unmapped; if one shows
/// up again it goes through whoami like any unknown token.
const MAX_EXTRA_TOKENS: usize = 3;

/// Retired tokens remembered per user (see `TokenHistory::retired`).
const MAX_RETIRED_TOKENS: usize = 16;

/// Default for `token_recheck_ms`.
const TOKEN_RECHECK: Duration = Duration::from_secs(30);

/// How long a second-device refusal is remembered.
const REFUSAL_TTL: Duration = Duration::from_secs(30);

/// Deadline for one whoami call. Set per request rather than on the shared
/// client, which also carries long-poll `/sync`. Startup restore and the
/// per-token `resolving` lock both wait on whoami, so it must not hang on a
/// blackholed homeserver.
const WHOAMI_TIMEOUT: Duration = Duration::from_secs(10);

/// Result of looking up the `PanClient` for an access token.
pub enum ClientLookup {
    Found(Arc<PanClient>),
    /// The homeserver does not accept the token (or none was given). The
    /// request can be forwarded; the homeserver will reject it.
    NotAuthenticated,
    /// The token may be valid but pantalaimon could not set up a client for
    /// it (homeserver unreachable, crypto store failed to open, or a second
    /// device of a user already served). Requests that need encryption must
    /// not be forwarded as plaintext. `user_id` and `device_id` are set when
    /// whoami identified the token.
    Unavailable { user_id: Option<String>, device_id: Option<String> },
}

/// A token's entry in `ProxyDaemon::resolving`, removed again when this is
/// dropped, unless another request still holds it. Dropping also happens
/// when the request's future is cancelled (client disconnect), so
/// abandoned lookups (including ones with made-up tokens) don't pile up.
/// Declare the lock guard after this, so it is released first.
struct ResolvingEntry<'a> {
    map: &'a DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    token: &'a str,
    lock: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl<'a> ResolvingEntry<'a> {
    fn new(map: &'a DashMap<String, Arc<tokio::sync::Mutex<()>>>, token: &'a str) -> Self {
        let lock = map.entry(token.to_owned()).or_default().clone();
        Self { map, token, lock: Some(lock) }
    }

    fn lock(&self) -> &tokio::sync::Mutex<()> {
        self.lock.as_ref().expect("lock present until drop")
    }
}

impl Drop for ResolvingEntry<'_> {
    fn drop(&mut self) {
        self.lock = None;
        // Only the map's own reference left: nobody else is waiting.
        self.map.remove_if(self.token, |_, l| Arc::strong_count(l) <= 1);
    }
}

/// Outcome of `GET /account/whoami` for one token.
enum Whoami {
    Valid { user_id: String, device_id: String },
    /// 401/403. `soft_logout` means the device still exists upstream and
    /// only the token is invalid, so its crypto state must be kept.
    Rejected { soft_logout: bool },
    Failed,
}

impl ProxyDaemon {
    pub async fn new(
        server_conf: ServerConfig,
        store: Arc<PanStore>,
        data_dir: PathBuf,
        ui_tx: Option<mpsc::Sender<DaemonToUi>>,
    ) -> Result<Arc<Self>> {
        let mut client_builder = Client::builder();

        if let Some(proxy_url) = &server_conf.proxy {
            client_builder =
                client_builder.proxy(reqwest::Proxy::all(proxy_url.as_str())?);
        }

        if !server_conf.ssl {
            client_builder = client_builder.danger_accept_invalid_certs(true);
        }

        let http_client = client_builder.build()?;

        Ok(Arc::new(Self {
            name: server_conf.name.clone(),
            server_conf,
            store,
            data_dir,
            http_client,
            ui_tx,
            pan_clients: DashMap::new(),
            token_to_user: DashMap::new(),
            resolving: DashMap::new(),
            refused: DashMap::new(),
            token_history: DashMap::new(),
            user_locks: DashMap::new(),
            token_recheck_ms: AtomicU64::new(TOKEN_RECHECK.as_millis() as u64),
        }))
    }

    // -----------------------------------------------------------------------
    // Client registry
    // -----------------------------------------------------------------------

    /// Register a freshly created (or restored) `PanClient`.
    ///
    /// Replaces any client the user already has, and drops every token
    /// mapped to the user so stale Bearer tokens stop resolving.
    pub fn register_client(&self, client: Arc<PanClient>) {
        let user_id = client.user_id.clone();
        self.bind_token(&user_id, &client.access_token());
        self.refused.retain(|_, (_, u, _)| *u != user_id);
        if let Some(old) = self.pan_clients.insert(user_id, client.clone()) {
            if !Arc::ptr_eq(&old, &client) {
                old.stop_sync();
            }
        }
    }

    /// Switch `client` to `token` after a fresh login for the same device:
    /// the login makes it the only token for the user. Call with the user's
    /// lock held.
    pub fn relogin_client(&self, client: &Arc<PanClient>, token: &str) {
        client.set_access_token(token);
        self.bind_token(&client.user_id, token);
        self.refused.retain(|_, (_, u, _)| *u != client.user_id);
    }

    /// Make `token` the only token that resolves to `user_id`.
    fn bind_token(&self, user_id: &str, token: &str) {
        self.token_to_user.retain(|_, u| u != user_id);
        self.token_history.remove(user_id);
        self.token_to_user.insert(token.to_owned(), user_id.to_owned());
    }

    /// Map a newer token of the served device to its client without
    /// switching the client to it yet. Keeps at most [`MAX_EXTRA_TOKENS`].
    fn add_extra_token(&self, user_id: &str, token: &str) {
        let mut h = self.token_history.entry(user_id.to_owned()).or_default();
        // A token seen before keeps its original place in the order.
        let seq = match h.retired.iter().position(|(t, _)| t == token) {
            Some(pos) => h.retired.remove(pos).map(|(_, seq)| seq).unwrap_or(0),
            None => {
                h.next_seq += 1;
                h.next_seq
            }
        };
        let at = h.extra.partition_point(|(_, s)| *s < seq);
        h.extra.insert(at, (token.to_owned(), seq));
        // The current token was just checked by the caller.
        h.last_check = Some(Instant::now());
        self.token_to_user.insert(token.to_owned(), user_id.to_owned());
        while h.extra.len() > MAX_EXTRA_TOKENS {
            if let Some((old, old_seq)) = h.extra.pop_front() {
                self.token_to_user.remove(&old);
                h.retire(old, old_seq);
            }
        }
    }

    /// True if `token` currently resolves to `user_id`'s client.
    pub fn token_maps_to(&self, token: &str, user_id: &str) -> bool {
        self.token_to_user.get(token).is_some_and(|u| u.as_str() == user_id)
    }

    /// Number of tokens that resolve to `user_id`. For tests.
    #[doc(hidden)]
    #[allow(dead_code)] // used by integration tests, not the binary
    pub fn mapped_token_count(&self, user_id: &str) -> usize {
        self.token_to_user.iter().filter(|e| e.value() == user_id).count()
    }

    /// Change how often a client's own token is re-checked while its
    /// device uses a newer one. For tests.
    #[doc(hidden)]
    #[allow(dead_code)] // used by integration tests, not the binary
    pub fn set_token_recheck_interval(&self, interval: Duration) {
        self.token_recheck_ms.store(interval.as_millis() as u64, Ordering::Relaxed);
    }

    /// True if `token` is the newest extra token of `user_id`, newer than
    /// the client's own, and a re-check is due. Marks the check as done.
    fn recheck_due(&self, user_id: &str, token: &str) -> bool {
        let Some(mut h) = self.token_history.get_mut(user_id) else { return false };
        let is_candidate = matches!(h.extra.back(), Some((t, seq)) if t == token && *seq > h.current_seq);
        let interval = Duration::from_millis(self.token_recheck_ms.load(Ordering::Relaxed));
        if !is_candidate || h.last_check.is_some_and(|at| at.elapsed() < interval) {
            return false;
        }
        h.last_check = Some(Instant::now());
        true
    }

    /// Take `user_id`'s lock (see `user_locks`).
    pub async fn lock_user(&self, user_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self.user_locks.entry(user_id.to_owned()).or_default().clone();
        lock.lock_owned().await
    }

    /// True if `client` is the user's registered client.
    pub fn is_registered(&self, client: &Arc<PanClient>) -> bool {
        self.pan_clients.get(&client.user_id).is_some_and(|c| Arc::ptr_eq(&c, client))
    }

    /// Switch `client` to `token` (one of its device's tokens) and save it.
    /// Only moves forward: does nothing if `token` is not newer than the
    /// client's current token. The client's previous token is unmapped.
    /// Call with the user's lock held.
    async fn make_current(&self, client: &Arc<PanClient>, token: &str) {
        let user_id = &client.user_id;
        // Replaced or logged out since the caller looked it up.
        if !self.is_registered(client) {
            return;
        }
        {
            let mut h = self.token_history.entry(user_id.clone()).or_default();
            // Only a mapped extra token can become current. One that is not
            // there was dropped by a re-login or a newer switch while the
            // caller waited; taking it would roll the client back.
            let Some(pos) = h.extra.iter().position(|(t, _)| t == token) else {
                return;
            };
            let seq = h.extra[pos].1;
            if seq <= h.current_seq {
                return;
            }
            h.extra.remove(pos);
            let old_seq = std::mem::replace(&mut h.current_seq, seq);
            h.retire(client.access_token(), old_seq);
        }
        let old = client.access_token();
        info!(%user_id, device_id = %client.device_id, "Access token rotated for existing session");
        client.set_access_token(token);
        self.token_to_user.remove(&old);
        self.token_to_user.insert(token.to_owned(), user_id.clone());
        self.save_session(user_id, &client.device_id, token).await;

        // Logout takes the user lock too, so this is a backstop: if the
        // client was removed while the save ran, don't leave it saved.
        if !self.pan_clients.contains_key(user_id) {
            self.purge_session(user_id, &client.device_id, false).await;
        }
    }

    /// The device is using `token`, newer than the client's own. If the
    /// client's token has died, move the client to `token`.
    async fn advance_if_current_dead(&self, client: &Arc<PanClient>, token: &str) {
        let entry = ResolvingEntry::new(&self.resolving, token);
        let _guard = entry.lock().lock().await;
        let checked = client.access_token();
        if let Whoami::Rejected { .. } = self.whoami(&checked).await {
            let _user = self.lock_user(&client.user_id).await;
            // The whoami ran without the user lock; if the client's token
            // changed meanwhile (re-login, another switch), the check is
            // about a token that is no longer current.
            if client.access_token() == checked {
                self.make_current(client, token).await;
            }
        }
    }

    /// Drop a registered `PanClient` (e.g. on logout) — removes its
    /// `user_id → client` entry and every token mapped to the user, and
    /// returns the removed client so the caller can clean up its on-disk
    /// state.
    pub fn remove_client(&self, user_id: &str) -> Option<Arc<PanClient>> {
        self.token_to_user.retain(|_, u| u != user_id);
        self.token_history.remove(user_id);
        self.refused.retain(|_, (_, u, _)| u != user_id);
        let client = self.pan_clients.remove(user_id).map(|(_, client)| client)?;
        client.stop_sync();
        Some(client)
    }

    /// Forget a saved session on disk: its access token (DB row and keyring
    /// entry) and, if `remove_crypto_store`, its Olm/Megolm state. Keep the
    /// crypto store when the device may still exist upstream, so its keys
    /// survive if it comes back.
    pub async fn purge_session(&self, user_id: &str, device_id: &str, remove_crypto_store: bool) {
        info!(%user_id, %device_id, remove_crypto_store, "Purging saved session");

        // Stop the device's sync work first if it is still served (a login
        // as a new device purges the old one before replacing its client):
        // its writes check the stop flag under the store lock, so none can
        // land after the deletes below.
        if let Some(client) = self.pan_clients.get(user_id).map(|c| c.clone()) {
            if client.device_id == device_id {
                client.stop_sync();
            }
        }

        if let Err(e) = crate::tokens::delete(
            &self.store,
            &crate::tokens::OS_KEYRING,
            self.server_conf.use_keyring,
            user_id,
            device_id,
        )
        .await
        {
            warn!(%user_id, %device_id, "Failed to delete access token: {e:#}");
        }
        // The device's sync position goes with its session: if the
        // device comes back, a sync without `since` loses nothing.
        if let Err(e) =
            self.store.delete_sync_position(&self.server_conf.name, user_id, device_id).await
        {
            warn!(%user_id, %device_id, "Failed to delete sync position: {e:#}");
        }
        if remove_crypto_store {
            let crypto_dir = crate::client::crypto_store_dir(&self.data_dir, user_id, device_id);
            if let Err(e) = tokio::fs::remove_dir_all(&crypto_dir).await {
                if e.kind() != std::io::ErrorKind::NotFound {
                    warn!(path = %crypto_dir.display(), "Failed to remove crypto store: {e}");
                }
            }
        }
    }

    /// Choose which saved session to restore for each user at startup.
    ///
    /// `sessions` is (user_id, device_id, token), oldest first. Before
    /// pantalaimon kept one device per user, logins never removed the
    /// previous device's row, so a user may have several. For those, each
    /// token is checked with whoami: rejected tokens are dropped (crypto
    /// store kept);
    /// of the rest (valid, expired-but-alive, or unknown because whoami
    /// failed) the most recently created is restored. If more than one may
    /// still be alive, the others are kept on disk and a warning names them.
    ///
    /// A `None` token is a session whose token could not be read (keyring
    /// unavailable). If a user with several saved devices has one of those,
    /// nothing is restored for that user: the unreadable one may be the
    /// device in use, and restoring another would get it refused as a
    /// second device. Its first request auto-creates the right client.
    pub async fn select_sessions_to_restore(
        &self,
        sessions: Vec<(String, String, Option<String>)>,
    ) -> Vec<(String, String, String)> {
        let mut by_user: indexmap::IndexMap<String, Vec<(String, Option<String>)>> =
            indexmap::IndexMap::new();
        for (user_id, device_id, token) in sessions {
            by_user.entry(user_id).or_default().push((device_id, token));
        }

        let mut selected = Vec::new();
        for (user_id, devices) in by_user {
            if devices.len() == 1 {
                if let Some((device_id, Some(token))) = devices.into_iter().next() {
                    selected.push((user_id, device_id, token));
                }
                continue;
            }
            if devices.iter().any(|(_, t)| t.is_none()) {
                let devices: Vec<&str> = devices.iter().map(|(d, _)| d.as_str()).collect();
                warn!(
                    %user_id, ?devices,
                    "Several saved devices and not every token could be read; not \
                     restoring any. The device in use is set up on its first request."
                );
                continue;
            }
            let devices: Vec<(String, String)> =
                devices.into_iter().map(|(d, t)| (d, t.unwrap_or_default())).collect();

            let checks =
                futures_util::future::join_all(devices.iter().map(|(_, t)| self.whoami(t))).await;
            // A rejected token only means its device is gone if the account's
            // device list, read with a token that still works, lacks it.
            let valid_token = devices
                .iter()
                .zip(&checks)
                .find(|(_, c)| matches!(c, Whoami::Valid { .. }))
                .map(|((_, t), _)| t.clone());
            let mut alive = Vec::new();
            for ((device_id, token), check) in devices.into_iter().zip(checks) {
                let gone = match (&check, &valid_token) {
                    (Whoami::Rejected { .. }, Some(valid)) => {
                        self.device_exists(valid, &device_id).await == Some(false)
                    }
                    _ => false,
                };
                if gone {
                    info!(%user_id, %device_id, "Saved device no longer exists upstream; removing its saved token");
                    // Token only; see create_client_for_token on why the
                    // crypto store is kept.
                    self.purge_session(&user_id, &device_id, false).await;
                } else {
                    let valid = matches!(check, Whoami::Valid { .. });
                    alive.push((device_id, token, valid));
                }
            }

            // A valid token is direct evidence the device is in use; prefer
            // the newest such device, else the newest overall.
            let pick = alive.iter().rposition(|(_, _, valid)| *valid).or(alive.len().checked_sub(1));
            let Some(pick) = pick else { continue };
            let (device_id, token, _) = alive.remove(pick);
            if !alive.is_empty() {
                let others: Vec<&str> = alive.iter().map(|(d, ..)| d.as_str()).collect();
                warn!(
                    %user_id, restoring = %device_id, not_restored = ?others,
                    "Several saved devices for one user; pantalaimon serves one device per \
                     user and is restoring the newest one with a working token (or the newest, \
                     if none works). If that is not the \
                     device you use, log in again through pantalaimon with the right one \
                     (or log the others out)."
                );
            }
            selected.push((user_id, device_id, token));
        }
        selected
    }

    /// Purge every saved session of `user_id` except `keep_device`.
    pub async fn purge_other_sessions(
        &self,
        user_id: &str,
        keep_device: Option<&str>,
        remove_crypto_store: bool,
    ) {
        match self.store.load_session_tokens(&self.name).await {
            Ok(sessions) => {
                for (uid, device_id, _) in sessions {
                    if uid == user_id && Some(device_id.as_str()) != keep_device {
                        self.purge_session(&uid, &device_id, remove_crypto_store).await;
                    }
                }
            }
            Err(e) => warn!(%user_id, "load_session_tokens: {e}"),
        }
    }

    /// Find the `PanClient` that owns `token`, or `None`. See
    /// [`lookup_client`](Self::lookup_client) for callers that must tell an
    /// invalid token apart from a client that could not be set up.
    pub async fn resolve_client(&self, token: &str) -> Option<Arc<PanClient>> {
        match self.lookup_client(token).await {
            ClientLookup::Found(client) => Some(client),
            ClientLookup::NotAuthenticated | ClientLookup::Unavailable { .. } => None,
        }
    }

    /// The client registered for `token`, without any homeserver lookup.
    pub fn registered_client(&self, token: &str) -> Option<Arc<PanClient>> {
        let user_id = self.token_to_user.get(token)?;
        self.pan_clients.get(user_id.as_str()).map(|r| r.clone())
    }

    /// Find the `PanClient` that owns `token`.
    ///
    /// Fast path: `token_to_user` cache hit → O(1) lookup.
    /// Slow path: call `/_matrix/client/v3/whoami` to resolve the token.
    /// If the token is valid but no PanClient exists (e.g. daemon restarted
    /// and ement resumed with its stored token without a fresh login), a
    /// PanClient is created on the fly and the session is persisted so the
    /// next restart finds it without needing whoami.
    ///
    /// Concurrent slow-path lookups for the same token are serialised: the
    /// first creates the client, the rest wait and then take the fast path.
    pub async fn lookup_client(&self, token: &str) -> ClientLookup {
        if let Some(client) = self.registered_client(token) {
            if self.recheck_due(&client.user_id, token) {
                self.advance_if_current_dead(&client, token).await;
            }
            return ClientLookup::Found(client);
        }
        if let Some(entry) = self.refused.get(token) {
            let (at, user_id, device_id) = entry.value();
            if at.elapsed() < REFUSAL_TTL {
                return ClientLookup::Unavailable {
                    user_id: Some(user_id.clone()),
                    device_id: Some(device_id.clone()),
                };
            }
        }

        let entry = ResolvingEntry::new(&self.resolving, token);
        let _guard = entry.lock().lock().await;

        // Another request may have created the client while we waited.
        match self.registered_client(token) {
            Some(client) => ClientLookup::Found(client),
            None => self.create_client_for_token(token).await,
        }
    }

    /// Number of tokens with a lookup in progress. For tests.
    #[doc(hidden)]
    #[allow(dead_code)] // used by integration tests, not the binary
    pub fn resolving_len(&self) -> usize {
        self.resolving.len()
    }

    /// Wait until no lookup for `token` is in progress, including the
    /// session save that follows an auto-create. Logout calls this before
    /// deleting the saved session, so a save that is still running cannot
    /// write it back afterwards.
    pub async fn settle_token(&self, token: &str) {
        if !self.resolving.contains_key(token) {
            return;
        }
        // Through `ResolvingEntry`, so the map entry is removed afterwards
        // even if the lookup we waited for finished while we held it.
        let entry = ResolvingEntry::new(&self.resolving, token);
        drop(entry.lock().lock().await);
    }

    /// Slow path of [`lookup_client`](Self::lookup_client). Call only while
    /// holding the token's `resolving` lock.
    async fn whoami(&self, token: &str) -> Whoami {
        #[derive(Deserialize)]
        struct WhoamiResp {
            user_id: String,
            device_id: Option<String>,
        }
        #[derive(Deserialize, Default)]
        struct ErrorResp {
            #[serde(default)]
            soft_logout: bool,
        }

        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let url = format!("{base}/_matrix/client/v3/account/whoami");

        let resp = match self
            .http_client
            .get(&url)
            .bearer_auth(token)
            .timeout(WHOAMI_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                warn!("whoami request failed: {e}");
                return Whoami::Failed;
            }
        };

        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            let soft_logout = resp.json::<ErrorResp>().await.unwrap_or_default().soft_logout;
            return Whoami::Rejected { soft_logout };
        }
        if !status.is_success() {
            warn!(%status, "whoami failed");
            return Whoami::Failed;
        }
        match resp.json::<WhoamiResp>().await {
            Ok(w) => Whoami::Valid {
                user_id: w.user_id,
                device_id: w.device_id.unwrap_or_else(|| "UNKNOWN".to_owned()),
            },
            Err(e) => {
                warn!("Could not parse whoami response: {e}");
                Whoami::Failed
            }
        }
    }

    /// Whether `device_id` still exists on the account `token` belongs to,
    /// per `GET /devices`. `None` if that could not be determined.
    ///
    /// A rejected token alone does not say whether its device is gone:
    /// Synapse with delegated auth (MAS) reports an expired token as
    /// `M_UNKNOWN_TOKEN` with `soft_logout: false`, the same as a revoked one.
    /// The device list does.
    async fn device_exists(&self, token: &str, device_id: &str) -> Option<bool> {
        #[derive(Deserialize)]
        struct Device {
            device_id: String,
        }
        #[derive(Deserialize)]
        struct Devices {
            devices: Vec<Device>,
        }

        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let url = format!("{base}/_matrix/client/v3/devices");
        let resp = self
            .http_client
            .get(&url)
            .bearer_auth(token)
            .timeout(WHOAMI_TIMEOUT)
            .send()
            .await
            .inspect_err(|e| warn!("devices request failed: {e}"))
            .ok()?;
        if !resp.status().is_success() {
            warn!(status = %resp.status(), "devices request failed");
            return None;
        }
        let devices = resp
            .json::<Devices>()
            .await
            .inspect_err(|e| warn!("Could not parse devices response: {e}"))
            .ok()?;
        Some(devices.devices.iter().any(|d| d.device_id == device_id))
    }

    /// Persist `token` as the saved session for `(user_id, device_id)`.
    async fn save_session(&self, user_id: &str, device_id: &str, token: &str) {
        if let Err(e) = crate::tokens::save(
            &self.store,
            &crate::tokens::OS_KEYRING,
            self.server_conf.use_keyring,
            user_id,
            device_id,
            token,
        )
        .await
        {
            warn!(%user_id, "Failed to save access token: {e:#}");
        }
        if let Err(e) = self.store.save_server_user(&self.name, user_id).await {
            warn!(%user_id, "save_server_user: {e}");
        }
    }

    async fn create_client_for_token(&self, token: &str) -> ClientLookup {
        let (user_id, device_id) = match self.whoami(token).await {
            Whoami::Valid { user_id, device_id } => (user_id, device_id),
            Whoami::Rejected { .. } => return ClientLookup::NotAuthenticated,
            Whoami::Failed => return ClientLookup::Unavailable { user_id: None, device_id: None },
        };
        // Held for the rest of this function: it may replace, switch or
        // create the user's client and saved session.
        let _user = self.lock_user(&user_id).await;

        if let Some(existing) = self.pan_clients.get(&user_id).map(|r| r.clone()) {
            // Same device, different token. Under refresh tokens the old
            // token often stays valid until it expires, and a long-poll
            // started with it can come back after the client moved on. So
            // switch the client's token (and the saved one) only when its
            // current token is dead; otherwise just accept this token too.
            if existing.device_id == device_id {
                // The client's own token, e.g. registered by a login that
                // finished while this request waited for the user lock.
                if existing.access_token() == token {
                    self.token_to_user.insert(token.to_owned(), user_id);
                    return ClientLookup::Found(existing);
                }
                // Map it either way; `lookup_client` moves the client to it
                // later if the current token dies first.
                self.add_extra_token(&user_id, token);
                match self.whoami(&existing.access_token()).await {
                    Whoami::Rejected { .. } => self.make_current(&existing, token).await,
                    Whoami::Valid { .. } | Whoami::Failed => {
                        debug!(%user_id, %device_id, "Additional token for existing session");
                    }
                }
                return ClientLookup::Found(existing);
            }

            // Another device of the same account. pantalaimon keeps one
            // client per user, and that client's Olm identity belongs to its
            // own device. Replace the served device only if it no longer
            // exists upstream: its token is rejected *and* the device list
            // (read with this, valid, token) lacks it. A rejected token alone
            // is not enough: an expired token under refresh / MAS is rejected
            // too (with `soft_logout: false` on Synapse+MAS), and that device
            // is alive and will come back with a new token. Otherwise refuse
            // this one: encrypting with the other device's identity would
            // send as the wrong device.
            let served_gone = match self.whoami(&existing.access_token()).await {
                Whoami::Rejected { soft_logout: false } => {
                    self.device_exists(token, &existing.device_id).await == Some(false)
                }
                Whoami::Rejected { soft_logout: true } | Whoami::Valid { .. } | Whoami::Failed => {
                    false
                }
            };
            if served_gone {
                info!(
                    %user_id, %device_id, stale_device_id = %existing.device_id,
                    "Served device no longer exists upstream; replacing it with this device"
                );
                self.remove_client(&user_id);
                // Keep its crypto store anyway: deleting a device's keys
                // cannot be undone, and disk is cheap.
                self.purge_session(&user_id, &existing.device_id, false).await;
            } else {
                warn!(
                    %user_id, %device_id, served_device_id = %existing.device_id,
                    "Refusing a second device of a user pantalaimon already serves \
                     (one device per user). Log in through pantalaimon with this device, \
                     or log the served device out, to switch."
                );
                self.refused.retain(|_, (at, _, _)| at.elapsed() < REFUSAL_TTL);
                self.refused.insert(token.to_owned(), (Instant::now(), user_id.clone(), device_id.clone()));
                return ClientLookup::Unavailable { user_id: Some(user_id), device_id: Some(device_id) };
            }
        }

        // No PanClient yet — the user has a valid token but this daemon
        // instance never intercepted their login (e.g. daemon restarted and
        // ement reused its stored token).  Create a client on the fly so
        // crypto works immediately, and persist the session so the next
        // restart restores it properly without this whoami call.
        // whoami ran before the user lock. A logout of this device may have
        // run in between (it removes the client, so this branch is reached,
        // and deletes the crypto store); creating a client now would bring
        // the logged-out device back. Check the token again under the lock.
        match self.whoami(token).await {
            Whoami::Valid { user_id: u, device_id: d } if u == user_id && d == device_id => {}
            Whoami::Rejected { .. } => return ClientLookup::NotAuthenticated,
            _ => return ClientLookup::Unavailable { user_id: Some(user_id), device_id: Some(device_id) },
        }

        info!(%user_id, %device_id, "auto-creating PanClient for resumed session");

        let client = match crate::client::PanClient::new(
            user_id.clone(),
            device_id.clone(),
            token.to_owned(),
            self.server_conf.clone(),
            self.store.clone(),
            &self.data_dir,
            self.http_client.clone(),
            self.ui_tx.clone(),
        )
        .await
        {
            Ok(client) => Arc::new(client),
            Err(e) => {
                warn!(%user_id, "auto-create PanClient failed: {e}");
                return ClientLookup::Unavailable { user_id: Some(user_id), device_id: Some(device_id) };
            }
        };
        client.clone().start_sync().await;
        // Register before persisting: other requests with this token find
        // the client right away instead of waiting on a slow keyring write.
        self.register_client(client.clone());

        // Persist while still holding the token's `resolving` lock, so a
        // logout can wait for it (see `settle_token`). Doing this in a
        // detached task let a slow save land after logout's delete and
        // resurrect the session.
        self.save_session(&user_id, &device_id, token).await;

        ClientLookup::Found(client)
    }

    // -----------------------------------------------------------------------
    // HTTP proxy
    // -----------------------------------------------------------------------

    /// Transparently forward `req` to the configured homeserver.
    pub async fn forward_request(&self, req: Request) -> Result<Response, AppError> {
        let method = req.method().clone();
        let uri = req.uri().clone();
        let headers = req.headers().clone();

        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("");

        let base = self
            .server_conf
            .homeserver
            .as_str()
            .trim_end_matches('/');
        let upstream_url = format!("{base}{path_and_query}");

        debug!("{method} {upstream_url}");

        let mut req_builder = self.http_client.request(method, &upstream_url);

        for (name, value) in &headers {
            if !is_hop_by_hop(name) && name != "host" {
                req_builder = req_builder.header(name.clone(), value.clone());
            }
        }

        // 100 MiB hard limit on request body — matches the Python daemon.
        let body_bytes: Bytes = axum::body::to_bytes(req.into_body(), 100 * 1024 * 1024)
            .await
            .map_err(|_| AppError::Body)?;

        if !body_bytes.is_empty() {
            req_builder = req_builder.body(body_bytes);
        }

        let upstream_resp = req_builder.send().await?;

        let status = upstream_resp.status();
        let resp_headers = upstream_resp.headers().clone();
        let resp_bytes = upstream_resp.bytes().await?;

        let mut builder = Response::builder().status(status);
        for (name, value) in &resp_headers {
            if !is_hop_by_hop(name) {
                builder = builder.header(name.clone(), value.clone());
            }
        }

        Ok(builder.body(Body::from(resp_bytes)).unwrap())
    }
}
