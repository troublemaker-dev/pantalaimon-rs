use std::{path::PathBuf, sync::Arc};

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
}

/// Result of looking up the `PanClient` for an access token.
pub enum ClientLookup {
    Found(Arc<PanClient>),
    /// The homeserver does not accept the token (or none was given). The
    /// request can be forwarded; the homeserver will reject it.
    NotAuthenticated,
    /// The token may be valid but pantalaimon could not set up a client for
    /// it (homeserver unreachable, crypto store failed to open, or a second
    /// device of a user already served). Requests that need encryption must
    /// not be forwarded as plaintext. `user_id` is set when whoami succeeded.
    Unavailable { user_id: Option<String> },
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
        self.pan_clients.insert(user_id, client);
    }

    /// Make `token` the only token that resolves to `user_id`.
    fn bind_token(&self, user_id: &str, token: &str) {
        self.token_to_user.retain(|_, u| u != user_id);
        self.token_to_user.insert(token.to_owned(), user_id.to_owned());
    }

    /// Drop a registered `PanClient` (e.g. on logout) — removes its
    /// `user_id → client` entry and every token mapped to the user, and
    /// returns the removed client so the caller can clean up its on-disk
    /// state.
    pub fn remove_client(&self, user_id: &str) -> Option<Arc<PanClient>> {
        self.token_to_user.retain(|_, u| u != user_id);
        self.pan_clients.remove(user_id).map(|(_, client)| client)
    }

    /// Forget a saved session on disk: its access token (DB row and keyring
    /// entry) and, if `remove_crypto_store`, its Olm/Megolm state. Keep the
    /// crypto store when the device may still exist upstream, so its keys
    /// survive if it comes back.
    pub async fn purge_session(&self, user_id: &str, device_id: &str, remove_crypto_store: bool) {
        info!(%user_id, %device_id, remove_crypto_store, "Purging saved session");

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
        if remove_crypto_store {
            let crypto_dir = crate::client::crypto_store_dir(&self.data_dir, user_id, device_id);
            if let Err(e) = tokio::fs::remove_dir_all(&crypto_dir).await {
                if e.kind() != std::io::ErrorKind::NotFound {
                    warn!(path = %crypto_dir.display(), "Failed to remove crypto store: {e}");
                }
            }
        }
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

    fn registered_client(&self, token: &str) -> Option<Arc<PanClient>> {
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
            return ClientLookup::Found(client);
        }

        let lock = self.resolving.entry(token.to_owned()).or_default().clone();
        let guard = lock.lock().await;

        // Another request may have created the client while we waited.
        let result = match self.registered_client(token) {
            Some(client) => ClientLookup::Found(client),
            None => self.create_client_for_token(token).await,
        };

        drop(guard);
        // Drop the lock entry unless another request is waiting on it
        // (one reference held here, one by the map).
        self.resolving.remove_if(token, |_, l| Arc::strong_count(l) <= 2);
        result
    }

    /// Wait until no lookup for `token` is in progress, including the
    /// session save that follows an auto-create. Logout calls this before
    /// deleting the saved session, so a save that is still running cannot
    /// write it back afterwards.
    pub async fn settle_token(&self, token: &str) {
        let lock = self.resolving.get(token).map(|l| l.clone());
        if let Some(lock) = lock {
            drop(lock.lock().await);
        }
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

        let resp = match self.http_client.get(&url).bearer_auth(token).send().await {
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
            Whoami::Failed => return ClientLookup::Unavailable { user_id: None },
        };

        if let Some(existing) = self.pan_clients.get(&user_id).map(|r| r.clone()) {
            // Same device with a new token (refresh, or re-login upstream):
            // the old token is dead, so the client switches to this one and
            // it becomes the saved token.
            if existing.device_id == device_id {
                info!(%user_id, %device_id, "Access token rotated for existing session");
                existing.set_access_token(token);
                self.bind_token(&user_id, token);
                self.save_session(&user_id, &device_id, token).await;
                return ClientLookup::Found(existing);
            }

            // Another device of the same account. pantalaimon keeps one
            // client per user, and that client's Olm identity belongs to its
            // own device. If that device is still live, refuse this one:
            // encrypting with the other identity would send as the wrong
            // device. If its token is dead, it is stale; replace it.
            match self.whoami(&existing.access_token()).await {
                Whoami::Rejected { soft_logout } => {
                    info!(
                        %user_id, %device_id, stale_device_id = %existing.device_id,
                        "Existing session's token is no longer valid; replacing it with this device"
                    );
                    self.remove_client(&user_id);
                    // A soft-logged-out device still exists upstream: keep
                    // its keys in case it comes back with a new token.
                    self.purge_session(&user_id, &existing.device_id, !soft_logout).await;
                }
                Whoami::Valid { .. } | Whoami::Failed => {
                    warn!(
                        %user_id, %device_id, existing_device_id = %existing.device_id,
                        "Token belongs to a second device of a user pantalaimon already serves; \
                         only one device per user is supported"
                    );
                    return ClientLookup::Unavailable { user_id: Some(user_id) };
                }
            }
        }

        // No PanClient yet — the user has a valid token but this daemon
        // instance never intercepted their login (e.g. daemon restarted and
        // ement reused its stored token).  Create a client on the fly so
        // crypto works immediately, and persist the session so the next
        // restart restores it properly without this whoami call.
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
                return ClientLookup::Unavailable { user_id: Some(user_id) };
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
