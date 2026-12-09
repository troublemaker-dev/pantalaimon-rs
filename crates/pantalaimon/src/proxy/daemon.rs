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
    /// it (homeserver unreachable, crypto store failed to open). Requests
    /// that need encryption must not be forwarded as plaintext.
    Unavailable,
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
    /// If the same user_id already has a client, its old token mapping is
    /// removed so stale Bearer tokens stop resolving.
    pub fn register_client(&self, client: Arc<PanClient>) {
        let user_id = client.user_id.clone();
        let token = client.access_token.clone();

        // Remove the old token → user_id entry so the old token stops working.
        if let Some(old) = self.pan_clients.get(&user_id) {
            self.token_to_user.remove(&old.access_token);
        }

        self.token_to_user.insert(token, user_id.clone());
        self.pan_clients.insert(user_id, client);
    }

    /// Drop a registered `PanClient` (e.g. on logout) — removes both its
    /// `user_id → client` entry and its `access_token → user_id`
    /// reverse-lookup, and returns the removed client so the caller can
    /// clean up its on-disk state.
    pub fn remove_client(&self, user_id: &str) -> Option<Arc<PanClient>> {
        let (_, client) = self.pan_clients.remove(user_id)?;
        self.token_to_user.remove(&client.access_token);
        Some(client)
    }

    /// Find the `PanClient` that owns `token`, or `None`. See
    /// [`lookup_client`](Self::lookup_client) for callers that must tell an
    /// invalid token apart from a client that could not be set up.
    pub async fn resolve_client(&self, token: &str) -> Option<Arc<PanClient>> {
        match self.lookup_client(token).await {
            ClientLookup::Found(client) => Some(client),
            ClientLookup::NotAuthenticated | ClientLookup::Unavailable => None,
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
    async fn create_client_for_token(&self, token: &str) -> ClientLookup {
        #[derive(Deserialize)]
        struct WhoamiResp {
            user_id: String,
            device_id: Option<String>,
        }

        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let url = format!("{base}/_matrix/client/v3/account/whoami");

        let resp = match self
            .http_client
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                warn!("whoami request failed: {e}");
                return ClientLookup::Unavailable;
            }
        };

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
            || resp.status() == reqwest::StatusCode::FORBIDDEN
        {
            return ClientLookup::NotAuthenticated;
        }
        if !resp.status().is_success() {
            warn!(status = %resp.status(), "whoami failed");
            return ClientLookup::Unavailable;
        }

        let whoami: WhoamiResp = match resp.json().await {
            Ok(w) => w,
            Err(e) => {
                warn!("Could not parse whoami response: {e}");
                return ClientLookup::Unavailable;
            }
        };
        let user_id = whoami.user_id;
        let device_id = whoami.device_id.unwrap_or_else(|| "UNKNOWN".to_owned());

        // A PanClient for this user already exists under a different token.
        if let Some(client) = self.pan_clients.get(&user_id).map(|r| r.clone()) {
            // Same device (e.g. the token was refreshed): use that client.
            if client.device_id == device_id {
                self.token_to_user.insert(token.to_owned(), user_id);
                return ClientLookup::Found(client);
            }
            // Another device of the same account. pantalaimon keeps one
            // client per user, and that client's Olm identity belongs to
            // its own device: encrypting with it would send as the wrong
            // device, and a logout on this token would purge the other
            // device's session. Refuse instead (sends and uploads get 503,
            // never plaintext).
            warn!(
                %user_id, %device_id, existing_device_id = %client.device_id,
                "Token belongs to a second device of a user pantalaimon already serves; \
                 only one device per user is supported"
            );
            return ClientLookup::Unavailable;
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
                return ClientLookup::Unavailable;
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
        if let Err(e) = crate::tokens::save(
            &self.store,
            &crate::tokens::OS_KEYRING,
            self.server_conf.use_keyring,
            &user_id,
            &device_id,
            token,
        )
        .await
        {
            warn!(%user_id, "Failed to save access token: {e:#}");
        }
        if let Err(e) = self.store.save_server_user(&self.name, &user_id).await {
            warn!(%user_id, "save_server_user: {e}");
        }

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
