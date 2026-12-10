use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use bytes::Bytes;
use matrix_sdk_crypto::MediaEncryptionInfo;
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::store::MediaInfo;

use crate::{
    client::PanClient,
    error::AppError,
    proxy::daemon::{ClientLookup, ProxyDaemon},
    tokens,
};

// ---------------------------------------------------------------------------
// Token extraction
// ---------------------------------------------------------------------------

/// Extract the Matrix access token from a request.
///
/// Checks `Authorization: Bearer <token>` first, then falls back to the
/// `?access_token=<token>` query parameter (deprecated but still in use).
pub fn extract_token(req: &Request) -> Option<String> {
    if let Some(auth) = req.headers().get(http::header::AUTHORIZATION) {
        if let Ok(s) = auth.to_str() {
            if let Some(tok) = s.strip_prefix("Bearer ") {
                return Some(tok.trim().to_owned());
            }
        }
    }

    if let Some(query) = req.uri().query() {
        for pair in query.split('&') {
            if let Some(value) = pair.strip_prefix("access_token=") {
                return Some(value.to_owned());
            }
        }
    }

    None
}

/// A Matrix-style JSON error response (`M_UNKNOWN`).
fn matrix_error(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"errcode": "M_UNKNOWN", "error": message}).to_string(),
        ))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

#[derive(Deserialize, Debug)]
struct LoginResponse {
    user_id: String,
    device_id: String,
    access_token: String,
}

/// Everything pantalaimon does after a successful upstream login: replace
/// the user's saved session and served client with this device's.
async fn finish_login(daemon: Arc<ProxyDaemon>, lr: LoginResponse) {
    let _user = daemon.lock_user(&lr.user_id).await;

    // pantalaimon serves one device per user, and this login
    // replaces whichever device it served before. Drop the old
    // device's saved token so a restart can't restore it in
    // place of this one. Its crypto store is kept: that device
    // may still be logged in upstream.
    daemon
        .purge_other_sessions(&lr.user_id, Some(&lr.device_id), false)
        .await;

    if let Err(e) = tokens::save(
        &daemon.store,
        &tokens::OS_KEYRING,
        daemon.server_conf.use_keyring,
        &lr.user_id,
        &lr.device_id,
        &lr.access_token,
    )
    .await
    {
        warn!("Failed to save access token: {e:#}");
    }

    if let Err(e) =
        daemon.store.save_server_user(&daemon.name, &lr.user_id).await
    {
        warn!("Failed to save server user to DB: {e}");
    }

    // Same device as the served client (e.g. re-login after a
    // soft logout keeps the device_id): keep that client and
    // switch its token. A second PanClient would open a second
    // OlmMachine on the same crypto store while the first is
    // still running, and the two would diverge.
    let existing = daemon.pan_clients.get(&lr.user_id).map(|c| c.clone());
    if let Some(existing) = existing.filter(|c| c.device_id == lr.device_id) {
        info!(user_id = %lr.user_id, device_id = %lr.device_id, "Re-login of served device; keeping its client");
        daemon.relogin_client(&existing, &lr.access_token);
        return;
    }

    let user_id = lr.user_id.clone();
    match PanClient::new(
        lr.user_id,
        lr.device_id,
        lr.access_token,
        daemon.server_conf.clone(),
        daemon.store.clone(),
        &daemon.data_dir,
        daemon.http_client.clone(),
        daemon.ui_tx.clone(),
    )
    .await
    {
        Ok(client) => {
            let client = Arc::new(client);
            client.clone().start_sync().await;
            daemon.register_client(client);
        }
        Err(e) => {
            // The old device's saved session is already gone
            // and this device's is saved; stop serving the old
            // device so this one's next request retries the
            // client setup instead of being refused as a
            // second device.
            warn!("Failed to create PanClient: {e}");
            daemon.remove_client(&user_id);
        }
    }
}

/// `POST /_matrix/client/{r0,v3}/login`
pub async fn login(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    let (parts, body) = req.into_parts();
    let body_bytes: Bytes =
        axum::body::to_bytes(body, 1024 * 1024).await.map_err(|_| AppError::Body)?;

    let path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let base = daemon.server_conf.homeserver.as_str().trim_end_matches('/');
    let url = format!("{base}{path}");

    let mut builder = daemon.http_client.post(&url);
    for (name, value) in &parts.headers {
        if name != "host" {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    let upstream_resp = builder.body(body_bytes).send().await?;

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await?;

    if status.is_success() {
        match serde_json::from_slice::<LoginResponse>(&resp_bytes) {
            Ok(lr) => {
                info!(user_id = %lr.user_id, device_id = %lr.device_id, "Login captured");
                // Run the bookkeeping in its own task: if the client drops
                // the connection, hyper drops this handler, and stopping
                // halfway (old device's session purged, new client not yet
                // registered) would leave the new device refused as a
                // second device.
                let task = tokio::spawn(finish_login(daemon.clone(), lr));
                if let Err(e) = task.await {
                    warn!("Login bookkeeping task failed: {e}");
                }
            }
            Err(e) => warn!("Could not parse login response: {e}"),
        }
    }

    build_response(status, resp_headers, resp_bytes)
}

// ---------------------------------------------------------------------------
// Logout — drop the session so a dead token isn't restored on next startup
// ---------------------------------------------------------------------------

/// `POST /_matrix/client/{r0,v3}/logout` — invalidates the calling device's
/// session only.
/// Look up the session a logout is for, before forwarding it. Once the
/// upstream logout succeeds the token is dead and its session can no longer
/// be identified to clean up, so an inconclusive lookup (whoami timed out or
/// failed) is retried once and then refused with 503 rather than forwarded
/// blind.
async fn identify_for_logout(daemon: &ProxyDaemon, token: &str) -> Result<ClientLookup, Response> {
    for _ in 0..2 {
        match daemon.lookup_client(token).await {
            ClientLookup::Unavailable { user_id: None, .. } => continue,
            found => return Ok(found),
        }
    }
    warn!("Could not identify the session for a logout; refusing it");
    Err(matrix_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "pantalaimon could not verify this session; try again",
    ))
}

pub async fn logout(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    let token = extract_token(&req);
    let lookup = match &token {
        Some(tok) => match identify_for_logout(&daemon, tok).await {
            Ok(lookup) => Some(lookup),
            Err(resp) => return Ok(resp),
        },
        None => None,
    };
    let (client, unserved) = match lookup {
        Some(ClientLookup::Found(client)) => (Some(client), None),
        // Identified, but no client for it: a refused second device, or
        // a saved session whose client couldn't be set up (keyring
        // unreadable at startup, crypto store failed to open).
        Some(ClientLookup::Unavailable { user_id: Some(u), device_id: Some(d) }) => (None, Some((u, d))),
        _ => (None, None),
    };

    let (status, resp_headers, resp_bytes) = forward_post(&daemon, req).await?;

    if status.is_success() {
        if let Some((user_id, device_id)) = unserved {
            // Its saved session (if any) holds a token that is dead now;
            // remove it so the next start doesn't restore it.
            let daemon = daemon.clone();
            let token = token.clone();
            let task = tokio::spawn(async move {
                // A concurrent request with this token may be creating its
                // client right now (its checks passed before the upstream
                // logout landed); wait for it, as the `Found` path does.
                if let Some(tok) = &token {
                    daemon.settle_token(tok).await;
                }
                let _user = daemon.lock_user(&user_id).await;
                let served_device = daemon
                    .pan_clients
                    .get(&user_id)
                    .is_some_and(|c| c.device_id == device_id);
                let via_this_token =
                    token.as_deref().is_some_and(|t| daemon.token_maps_to(t, &user_id));
                if served_device && via_this_token {
                    // That request won the race: its client runs on the
                    // token just logged out.
                    daemon.remove_client(&user_id);
                    daemon.purge_session(&user_id, &device_id, true).await;
                } else if !served_device {
                    daemon.purge_session(&user_id, &device_id, true).await;
                }
                // Otherwise the device is served through a different token
                // (logged in again with the same device ID): leave it.
            });
            if let Err(e) = task.await {
                warn!("Logout cleanup task failed: {e}");
            }
        }
        if let Some(client) = client {
            // The device is gone upstream now. Finish the cleanup in its own
            // task so a client disconnect can't leave it half done (a saved
            // dead session would be restored at the next start).
            let daemon = daemon.clone();
            let task = tokio::spawn(async move {
                if let Some(tok) = &token {
                    daemon.settle_token(tok).await;
                }
                let _user = daemon.lock_user(&client.user_id).await;
                // Only if it is still the served client: a login of another
                // device may have replaced it since it was resolved.
                if daemon.is_registered(&client) {
                    daemon.remove_client(&client.user_id);
                }
                daemon.purge_session(&client.user_id, &client.device_id, true).await;
            });
            if let Err(e) = task.await {
                warn!("Logout cleanup task failed: {e}");
            }
        }
    }

    build_response(status, resp_headers, resp_bytes)
}

/// `POST /_matrix/client/{r0,v3}/logout/all` — invalidates every device
/// belonging to the calling user.
pub async fn logout_all(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    let token = extract_token(&req);
    // The user whose devices are being logged out. A second-device token
    // (`Unavailable` with a known user) still identifies the user, and
    // logout/all invalidates the served device's token too.
    let user_id = match &token {
        Some(tok) => match identify_for_logout(&daemon, tok).await {
            Ok(ClientLookup::Found(client)) => Some(client.user_id.clone()),
            Ok(ClientLookup::Unavailable { user_id, .. }) => user_id,
            Ok(ClientLookup::NotAuthenticated) => None,
            Err(resp) => return Ok(resp),
        },
        None => None,
    };

    let (status, resp_headers, resp_bytes) = forward_post(&daemon, req).await?;

    if status.is_success() {
        if let Some(user_id) = user_id {
            // As in `logout`: don't let a disconnect stop this halfway.
            let daemon = daemon.clone();
            let task = tokio::spawn(async move {
                if let Some(tok) = &token {
                    daemon.settle_token(tok).await;
                }
                let _user = daemon.lock_user(&user_id).await;
                daemon.remove_client(&user_id);
                daemon.purge_other_sessions(&user_id, None, true).await;
            });
            if let Err(e) = task.await {
                warn!("Logout cleanup task failed: {e}");
            }
        }
    }

    build_response(status, resp_headers, resp_bytes)
}

/// Forward a `POST` request upstream as-is and return its raw response
/// parts, without consuming/building an axum `Response` — shared by
/// `logout`/`logout_all` so they can inspect the status before deciding
/// whether to purge local state.
async fn forward_post(
    daemon: &ProxyDaemon,
    req: Request,
) -> Result<(reqwest::StatusCode, reqwest::header::HeaderMap, Bytes), AppError> {
    let (parts, body) = req.into_parts();
    let body_bytes: Bytes =
        axum::body::to_bytes(body, 1024 * 1024).await.map_err(|_| AppError::Body)?;

    let path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let base = daemon.server_conf.homeserver.as_str().trim_end_matches('/');
    let url = format!("{base}{path}");

    let mut builder = daemon.http_client.post(&url);
    for (name, value) in &parts.headers {
        if name != "host" {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    let upstream_resp = builder.body(body_bytes).send().await?;

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await?;
    Ok((status, resp_headers, resp_bytes))
}

// ---------------------------------------------------------------------------
// Sync  — decrypt incoming events
// ---------------------------------------------------------------------------

/// The parts of an initial `/sync` response pantalaimon reads.
#[derive(serde::Deserialize)]
struct InitialSyncToDevice {
    next_batch: String,
    #[serde(default)]
    to_device: InitialToDeviceSection,
}

#[derive(serde::Deserialize, Default)]
struct InitialToDeviceSection {
    #[serde(default)]
    events: Vec<serde_json::Value>,
}

pub async fn sync(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    let token = extract_token(&req);
    let t0 = std::time::Instant::now();

    // Initial sync (no `since` param) requests full state and can take a long
    // time on the homeserver side.  We have no Megolm sessions yet so there
    // is nothing to decrypt, and receive_sync_changes can happen in the
    // background.  Proxy-pass it directly to avoid buffering a large body and
    // racing against the client's timeout.
    let is_initial_sync = req
        .uri()
        .query()
        .map(|q| !q.split('&').any(|kv| kv.starts_with("since=")))
        .unwrap_or(true);

    // While a client sync is in flight, pantalaimon's own fallback sync
    // stays off (see `PanClient::fallback_sync_loop`).
    if is_initial_sync {
        let registered = token.as_deref().and_then(|t| daemon.registered_client(t));
        let _sync_guard = registered.as_ref().map(|c| c.client_sync_guard());
        // Sent (or dropped) when this request ends: releases the guard the
        // background task below takes on a client it creates, and hands it
        // the `next_batch` and to-device events of a successful response.
        let (request_done, request_done_rx) =
            tokio::sync::oneshot::channel::<Option<(String, Vec<serde_json::Value>)>>();
        debug!("initial sync — proxy-passing without processing");
        // Trigger PanClient creation in the background while the homeserver
        // is generating the (potentially slow) full-state response.  Without
        // this, a daemon restart followed by a resync never fires resolve_client
        // and panctl commands fail with "no PanClient for user".
        if let Some(tok) = token {
            let d = daemon.clone();
            let already_guarded = registered.is_some();
            tokio::spawn(async move {
                let client = d.resolve_client(&tok).await;
                // A token not bound yet (a resumed session, a refreshed
                // token): its client is created now, and its fallback idle
                // timer starts at creation. Hold the guard on it until this
                // initial sync ends, or a long one would let the fallback
                // take (and acknowledge) the to-device events it carries.
                let _guard = client.as_ref().filter(|_| !already_guarded).map(|c| c.client_sync_guard());
                // The client now has this initial sync's to-device events;
                // see `PanClient::note_initial_sync`.
                if let (Ok(Some((next_batch, events))), Some(client)) = (request_done_rx.await, &client) {
                    client.note_initial_sync(&next_batch, &events).await;
                }
            });
        }
        let resp = daemon.forward_request(req).await?;
        if !resp.status().is_success() {
            return Ok(resp);
        }
        // `forward_request` buffered the body; read its to-device events
        // (a targeted deserialize skips the room payload) and hand the
        // same bytes on.
        let (resp_parts, resp_body) = resp.into_parts();
        let bytes = axum::body::to_bytes(resp_body, usize::MAX).await.map_err(|_| AppError::Body)?;
        if let Ok(initial) = serde_json::from_slice::<InitialSyncToDevice>(&bytes) {
            let _ = request_done.send(Some((initial.next_batch, initial.to_device.events)));
        }
        return Ok(Response::from_parts(resp_parts, Body::from(bytes)));
    }

    let since = url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "since")
        .map(|(_, v)| v.into_owned());
    // A registered token takes the guard and records its `since` at once,
    // without any homeserver call.
    let registered = token.as_deref().and_then(|t| daemon.registered_client(t));
    let _sync_guard = registered.as_ref().map(|c| c.client_sync_guard());
    if let (Some(client), Some(since)) = (&registered, &since) {
        client.record_client_since(since).await;
    }
    // A token not bound yet (the first sync after a token refresh) must
    // hold the guard for its long-poll too, or the fallback could run
    // alongside it. Resolving it can take a whoami round trip, so do it
    // alongside the forward rather than before it; the guard is taken as
    // soon as the client is known.
    let early_resolve = match (&registered, &token) {
        (None, Some(tok)) => {
            let (d, tok, since) = (daemon.clone(), tok.clone(), since.clone());
            Some(tokio::spawn(async move {
                let client = d.resolve_client(&tok).await?;
                let guard = client.client_sync_guard();
                if let Some(since) = &since {
                    client.record_client_since(since).await;
                }
                Some((client, guard))
            }))
        }
        _ => None,
    };

    // Forward the sync request to the homeserver.
    let (parts, body) = req.into_parts();
    let body_bytes: Bytes =
        axum::body::to_bytes(body, 100 * 1024 * 1024).await.map_err(|_| AppError::Body)?;

    let path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let base = daemon.server_conf.homeserver.as_str().trim_end_matches('/');
    let url = format!("{base}{path}");

    let mut builder = daemon.http_client.request(parts.method.clone(), &url);
    for (name, value) in &parts.headers {
        if name != "host" && name.as_str() != "connection" {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    let upstream_resp = builder.send().await?;
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await?;
    debug!(elapsed_ms = t0.elapsed().as_millis(), body_bytes = resp_bytes.len(), "homeserver sync response received");

    // As before this sync was guarded, use the client only for a
    // successful response. An early resolve still running is left to
    // finish (its handle is dropped, detaching it), never aborted:
    // `resolve_client` registers clients, switches tokens and saves
    // sessions across await points, and cutting it off there leaves a
    // served client without its saved session. Its guard is released when
    // it ends.
    let mut _early_guard = None;
    let client = if !status.is_success() {
        drop(early_resolve);
        None
    } else if let Some(task) = early_resolve {
        match task.await {
            Ok(Some((client, guard))) => {
                _early_guard = Some(guard);
                Some(client)
            }
            _ => None,
        }
    } else {
        match &token {
            Some(tok) => daemon.resolve_client(tok).await,
            None => None,
        }
    };

    if status.is_success() {
        {
            if let Some(client) = &client {
                let t_parse = std::time::Instant::now();
                if let Ok(body_json) = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                {
                    debug!(elapsed_ms = t_parse.elapsed().as_millis(), "json parse");
                    let t_process = std::time::Instant::now();
                    // Processed in its own task (see `process_client_sync`),
                    // which also records and saves the sync position.
                    // A failure must not hand the response to the client:
                    // with its `next_batch`, the client's next request would
                    // make the homeserver delete to-device events the
                    // OlmMachine never got. Fail the request instead; the
                    // client retries with the same `since`.
                    let body_json = match client.process_client_sync(since.clone(), body_json).await {
                        Some((body, Ok(()))) => Some(body),
                        Some((_, Err(e))) => {
                            warn!("process_sync error: {e:#}; failing this sync so the client retries it");
                            return Ok(matrix_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "pantalaimon could not process this sync's encryption data; retry",
                            ));
                        }
                        None => {
                            warn!("process_sync task panicked; failing this sync so the client retries it");
                            return Ok(matrix_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "pantalaimon could not process this sync's encryption data; retry",
                            ));
                        }
                    };
                    if let Some(Ok(patched)) = body_json.map(|body_json| {
                        debug!(elapsed_ms = t_process.elapsed().as_millis(), "process_sync");
                        let t_ser = std::time::Instant::now();
                        let v = serde_json::to_vec(&body_json);
                        debug!(elapsed_ms = t_ser.elapsed().as_millis(), "json serialize");
                        v
                    }) {
                        tokio::spawn(client.clone().run_post_sync_tasks());
                        let mut resp_builder = Response::builder().status(status.as_u16());
                        for (name, value) in &resp_headers {
                            if !should_strip_response_header(name.as_str()) {
                                resp_builder = resp_builder.header(name.as_str(), value.as_bytes());
                            }
                        }
                        debug!(total_ms = t0.elapsed().as_millis(), "sync response dispatched");
                        return Ok(resp_builder.body(Body::from(patched)).unwrap());
                    }
                }
            }
        }
    }

    build_response(status, resp_headers, resp_bytes)
}

// ---------------------------------------------------------------------------
// Room messages  — decrypt paginated history
// ---------------------------------------------------------------------------

pub async fn messages(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    let token = extract_token(&req);

    let (parts, body) = req.into_parts();
    let room_id = parts
        .uri
        .path()
        .split('/')
        .find(|seg| seg.starts_with('!'))
        .map(str::to_owned);
    let body_bytes: Bytes =
        axum::body::to_bytes(body, 100 * 1024 * 1024).await.map_err(|_| AppError::Body)?;

    let path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let base = daemon.server_conf.homeserver.as_str().trim_end_matches('/');
    let url = format!("{base}{path}");

    let mut builder = daemon.http_client.request(parts.method.clone(), &url);
    for (name, value) in &parts.headers {
        if name != "host" && name.as_str() != "connection" {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    let upstream_resp = builder.send().await?;
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await?;

    if status.is_success() {
        if let (Some(tok), Some(rid)) = (token, room_id) {
            if let Some(client) = daemon.resolve_client(&tok).await {
                if let Ok(mut body_json) =
                    serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                {
                    // Decrypt each event in chunk
                    if let Some(events) =
                        body_json.get_mut("chunk").and_then(|c| c.as_array_mut())
                    {
                        for event in events.iter_mut() {
                            if event.get("type").and_then(|t| t.as_str())
                                == Some("m.room.encrypted")
                            {
                                if let Some(cleartext) =
                                    client.decrypt_event(&rid, event).await
                                {
                                    *event = cleartext;
                                }
                            }
                        }
                    }

                    if let Ok(patched) = serde_json::to_vec(&body_json) {
                        let mut resp_builder = Response::builder().status(status.as_u16());
                        for (name, value) in &resp_headers {
                            if name.as_str() != "content-length" {
                                resp_builder =
                                    resp_builder.header(name.as_str(), value.as_bytes());
                            }
                        }
                        return Ok(resp_builder.body(Body::from(patched)).unwrap());
                    }
                }
            }
        }
    }

    build_response(status, resp_headers, resp_bytes)
}

// ---------------------------------------------------------------------------
// Send  — encrypt outgoing events
// ---------------------------------------------------------------------------

pub async fn send_message(
    State(daemon): State<Arc<ProxyDaemon>>,
    Path((room_id, event_type, _txn_id)): Path<(String, String, String)>,
    req: Request,
) -> Result<Response, AppError> {
    let token = extract_token(&req);

    let (parts, body) = req.into_parts();
    let body_bytes: Bytes =
        axum::body::to_bytes(body, 100 * 1024 * 1024).await.map_err(|_| AppError::Body)?;

    // Try to encrypt if we have a client for this token
    if let Some(tok) = token {
        let client = match daemon.lookup_client(&tok).await {
            ClientLookup::Found(client) => Some(client),
            // Invalid token: forward and let the homeserver reject it.
            ClientLookup::NotAuthenticated => None,
            // Valid-looking token but no client to encrypt with. Without one
            // pantalaimon can't tell whether the room is encrypted, so refuse
            // rather than risk sending plaintext into an encrypted room.
            ClientLookup::Unavailable { .. } => {
                warn!(%room_id, "No encryption session for this token, refusing to send");
                return Ok(matrix_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "pantalaimon could not set up encryption for this session; message not sent",
                ));
            }
        };
        if let Some(client) = client {
            match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
                Ok(content) => {
                    match client.prepare_and_encrypt(&room_id, &event_type, content).await {
                        Ok(crate::client::SendOutcome::Encrypted {
                            event_type: new_type,
                            content: encrypted_content,
                        }) => {
                            let encrypted_bytes =
                                serde_json::to_vec(&encrypted_content).map_err(|e| {
                                    AppError::Internal(anyhow::anyhow!(
                                        "serialize encrypted event: {e}"
                                    ))
                                })?;

                            let path = parts
                                .uri
                                .path()
                                .replacen(&event_type, &new_type, 1);
                            let qs = parts
                                .uri
                                .query()
                                .map(|q| format!("?{q}"))
                                .unwrap_or_default();
                            let base = daemon
                                .server_conf
                                .homeserver
                                .as_str()
                                .trim_end_matches('/');
                            let url = format!("{base}{path}{qs}");

                            debug!(
                                %room_id,
                                body_len = encrypted_bytes.len(),
                                preview = %String::from_utf8_lossy(&encrypted_bytes[..encrypted_bytes.len().min(120)]),
                                "sending encrypted event to homeserver"
                            );
                            let mut builder = daemon.http_client.put(&url);
                            for (name, value) in &parts.headers {
                                let n = name.as_str();
                                if n != "host" && n != "connection" && n != "content-length" {
                                    builder = builder.header(name.clone(), value.clone());
                                }
                            }
                            let upstream_resp = builder.body(encrypted_bytes).send().await?;
                            let status = upstream_resp.status();
                            let resp_headers = upstream_resp.headers().clone();
                            let resp_bytes = upstream_resp.bytes().await?;
                            if !status.is_success() {
                                warn!(%room_id, %status, body = %String::from_utf8_lossy(&resp_bytes), "homeserver rejected encrypted send");
                            }
                            return build_response(status, resp_headers, resp_bytes);
                        }
                        Ok(crate::client::SendOutcome::Cancelled) => {
                            return Ok(Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::json!({
                                        "errcode": "M_FORBIDDEN",
                                        "error": "Send cancelled: room contains unverified devices",
                                    })
                                    .to_string(),
                                ))
                                .unwrap());
                        }
                        Ok(crate::client::SendOutcome::NotEncrypted) => {}
                        Err(e) => {
                            warn!(%room_id, "Encryption error, refusing to send: {e}");
                            return Ok(Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    serde_json::json!({
                                        "errcode": "M_UNKNOWN",
                                        "error": format!("Failed to encrypt event: {e}"),
                                    })
                                    .to_string(),
                                ))
                                .unwrap());
                        }
                    }
                }
                Err(e) => debug!(%room_id, "Could not parse send body: {e}"),
            }
        }
    }

    // Fallback: forward as-is
    debug!(
        %room_id,
        encrypted = false,
        body_len = body_bytes.len(),
        preview = %String::from_utf8_lossy(&body_bytes[..body_bytes.len().min(120)]),
        "forwarding plaintext event to homeserver"
    );
    let path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let base = daemon.server_conf.homeserver.as_str().trim_end_matches('/');
    let url = format!("{base}{path}");

    let mut builder = daemon.http_client.put(&url);
    for (name, value) in &parts.headers {
        if name != "host" && name.as_str() != "connection" {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    let upstream_resp = builder.body(body_bytes).send().await?;
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await?;
    if !status.is_success() {
        warn!(%room_id, %status, body = %String::from_utf8_lossy(&resp_bytes), "homeserver rejected send");
    }
    build_response(status, resp_headers, resp_bytes)
}

// ---------------------------------------------------------------------------
// Media upload — encrypt before forwarding
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct UploadResponse {
    content_uri: String,
}

pub async fn upload(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    let token = extract_token(&req);

    let (parts, body) = req.into_parts();
    let body_bytes: Bytes =
        axum::body::to_bytes(body, 100 * 1024 * 1024).await.map_err(|_| AppError::Body)?;

    // Encrypt for every session pantalaimon manages. Same rule as
    // `send_message`: a valid-looking token with no client to encrypt for
    // is refused, never uploaded as plaintext.
    let encrypt = match &token {
        None => false,
        Some(tok) => match daemon.lookup_client(tok).await {
            ClientLookup::Found(_) => true,
            // Invalid token: forward and let the homeserver reject it.
            ClientLookup::NotAuthenticated => false,
            ClientLookup::Unavailable { .. } => {
                warn!("No encryption session for this token, refusing upload");
                return Ok(matrix_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "pantalaimon could not set up encryption for this session; upload refused",
                ));
            }
        },
    };

    let (upload_bytes, enc_info) = if encrypt && !body_bytes.is_empty() {
        match crate::client::PanClient::encrypt_attachment(body_bytes.clone()).await {
            Ok((cipher, info)) => (cipher, Some(info)),
            Err(e) => {
                warn!("Failed to encrypt attachment, refusing upload: {e}");
                return Ok(matrix_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Failed to encrypt attachment: {e}"),
                ));
            }
        }
    } else {
        (body_bytes, None)
    };

    // Pull filename and content-type from original request
    let filename = parts.uri.query().and_then(|q| {
        q.split('&').find_map(|p| p.strip_prefix("filename=").map(str::to_owned))
    });
    let content_type = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();

    // Forward to homeserver
    let path = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let base = daemon.server_conf.homeserver.as_str().trim_end_matches('/');
    let url = format!("{base}{path}");

    let mut builder = daemon.http_client.post(&url);
    for (name, value) in &parts.headers {
        if name != "host" && name.as_str() != "content-length" {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    let upstream_resp = builder.body(upload_bytes).send().await?;

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await?;

    // If we encrypted, store the keys keyed by the returned mxc URI
    if let (Some(info), true) = (enc_info, status.is_success()) {
        if let Ok(upload_resp) = serde_json::from_slice::<UploadResponse>(&resp_bytes) {
            let uri = &upload_resp.content_uri; // "mxc://server/path"
            let without_prefix = uri.trim_start_matches("mxc://");
            if let Some(slash) = without_prefix.find('/') {
                let mxc_server = &without_prefix[..slash];
                let mxc_path = &without_prefix[slash + 1..];

                // Serialize MediaEncryptionInfo fields to match MediaInfo storage
                if let Ok(info_json) = serde_json::to_value(&info) {
                    let media = MediaInfo {
                        mxc_server: mxc_server.to_owned(),
                        mxc_path: mxc_path.to_owned(),
                        key: info_json["key"].clone(),
                        iv: info_json["iv"].as_str().unwrap_or("").to_owned(),
                        hashes: info_json["hashes"].clone(),
                    };

                    if let Err(e) = daemon.store.save_media(&daemon.name, &media).await {
                        warn!("Failed to store media keys: {e}");
                    } else {
                        // Also record filename + mimetype for later retrieval
                        if let Some(fname) = &filename {
                            if let Err(e) = daemon
                                .store
                                .save_upload(&daemon.name, uri, fname, &content_type)
                                .await
                            {
                                warn!("Failed to store upload info: {e}");
                            }
                        }
                        debug!(%uri, "Stored media encryption keys");
                    }
                }
            }
        }
    }

    build_response(status, resp_headers, resp_bytes)
}

// ---------------------------------------------------------------------------
// Media download — decrypt after fetching
// ---------------------------------------------------------------------------

/// Extract `(server_name, media_id)` from a Matrix media download path.
///
/// Handles both `/_matrix/media/{ver}/download/{server}/{id}` and the
/// `/{server}/{id}/{filename}` variant by finding the two segments that
/// follow "download/".
fn mxc_from_path(path: &str) -> Option<(&str, &str)> {
    let after = path.split("/download/").nth(1)?;
    let mut parts = after.splitn(3, '/');
    let server = parts.next()?;
    let media_id = parts.next()?;
    Some((server, media_id))
}

pub async fn download(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    // Extract server + media_id from path without a typed Path extractor so
    // the same handler works for both the 2- and 3-segment URL forms.
    let (server_name, media_id) = match mxc_from_path(req.uri().path()) {
        Some(pair) => (pair.0.to_owned(), pair.1.to_owned()),
        None => return daemon.forward_request(req).await,
    };

    let media = daemon
        .store
        .load_media(&daemon.name, &server_name, &media_id)
        .await
        .unwrap_or(None);

    if let Some(media_info) = media {
        let enc_info_result: anyhow::Result<MediaEncryptionInfo> = (|| {
            let info_json = serde_json::json!({
                "v": "v2",
                "key": media_info.key,
                "iv": media_info.iv,
                "hashes": media_info.hashes,
            });
            Ok(serde_json::from_value(info_json)?)
        })();

        match enc_info_result {
            Ok(enc_info) => {
                let path = req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
                let base = daemon.server_conf.homeserver.as_str().trim_end_matches('/');
                let url = format!("{base}{path}");

                let mut builder = daemon.http_client.get(&url);
                for (name, value) in req.headers() {
                    if name != "host" {
                        builder = builder.header(name.clone(), value.clone());
                    }
                }
                let upstream_resp = builder.send().await?;
                let status = upstream_resp.status();
                let resp_headers = upstream_resp.headers().clone();

                if status.is_success() {
                    let cipher_bytes = upstream_resp.bytes().await?;
                    match crate::client::PanClient::decrypt_attachment(cipher_bytes, enc_info).await {
                        Ok(plaintext) => {
                            let mut resp_builder = Response::builder().status(status.as_u16());
                            for (name, value) in &resp_headers {
                                if name.as_str() != "content-length" {
                                    resp_builder =
                                        resp_builder.header(name.as_str(), value.as_bytes());
                                }
                            }
                            return Ok(resp_builder.body(Body::from(plaintext)).unwrap());
                        }
                        Err(e) => warn!(%server_name, %media_id, "Decrypt failed: {e}"),
                    }
                } else {
                    let resp_bytes = upstream_resp.bytes().await?;
                    return build_response(status, resp_headers, resp_bytes);
                }
            }
            Err(e) => warn!(%server_name, %media_id, "Bad stored enc info: {e}"),
        }
    }

    daemon.forward_request(req).await
}

// ---------------------------------------------------------------------------
// Misc pass-throughs
// ---------------------------------------------------------------------------

pub async fn create_room(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    daemon.forward_request(req).await
}

pub async fn filter(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    daemon.forward_request(req).await
}

pub async fn profile(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    daemon.forward_request(req).await
}

pub async fn well_known(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    daemon.forward_request(req).await
}

pub async fn search(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    if daemon.server_conf.search_requests {
        daemon.forward_request(req).await
    } else {
        Ok((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "errcode": "M_NOT_FOUND",
                "error": "Local search is not enabled",
            })),
        )
            .into_response())
    }
}

pub async fn search_opts(
    State(_daemon): State<Arc<ProxyDaemon>>,
    _req: Request,
) -> impl IntoResponse {
    StatusCode::OK
}

/// Catch-all: forward anything else to the homeserver unchanged.
pub async fn proxy_pass(
    State(daemon): State<Arc<ProxyDaemon>>,
    req: Request,
) -> Result<Response, AppError> {
    daemon.forward_request(req).await
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

/// Returns true for headers that must not be forwarded to downstream clients.
///
/// Hop-by-hop headers are framing concerns handled by hyper/reqwest.
/// content-encoding and content-length are stripped because reqwest
/// transparently decompresses response bodies, leaving the original
/// headers stale and mismatched.
fn should_strip_response_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-encoding"
            | "content-length"
    )
}

fn build_response(
    status: reqwest::StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let axum_status =
        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    let mut builder = Response::builder().status(axum_status);
    for (name, value) in &headers {
        if !should_strip_response_header(name.as_str()) {
            builder = builder.header(name.as_str(), value.as_bytes());
        }
    }
    Ok(builder.body(Body::from(body)).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    /// A client sync whose to-device events the OlmMachine failed to take
    /// is failed with 503: the client must not get its `next_batch`, or its
    /// next request would make the homeserver delete those events.
    #[tokio::test]
    async fn test_sync_fails_when_olm_machine_rejects_to_device() {
        use std::sync::atomic::Ordering;
        use tower::ServiceExt;
        use wiremock::{matchers::{method, path}, Mock, MockServer, ResponseTemplate};

        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/_matrix/client/v3/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "user_id": "@alice:localhost", "device_id": "DEVICE1", "access_token": "tok"
            })))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "next_batch": "c2",
                "to_device": {"events": [{"sender": "@bob:localhost", "type": "m.room.encrypted",
                    "content": {"algorithm": "m.olm.v1.curve25519-aes-sha2", "sender_key": "k",
                                "ciphertext": {"c": {"type": 1, "body": "b"}}}}]}
            })))
            .mount(&mock)
            .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&mock)
            .await;

        let dir = tempfile::TempDir::new().unwrap();
        let store = std::sync::Arc::new(crate::store::PanStore::new(dir.path()).await.unwrap());
        let conf = crate::config::ServerConfig {
            name: "test".to_owned(),
            homeserver: url::Url::parse(&mock.uri()).unwrap(),
            listen_address: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            listen_port: 8009,
            proxy: None,
            ssl: false,
            ignore_verification: false,
            tofu: false,
            use_keyring: false,
            search_requests: false,
            index_encrypted_only: false,
            indexing_batch_size: 100,
            history_fetch_delay: 3.0,
            drop_old_keys: false,
        };
        let daemon = ProxyDaemon::new(conf, store, dir.path().to_path_buf(), None).await.unwrap();
        let router = crate::proxy::build_router(daemon.clone());
        let login = axum::http::Request::builder()
            .method("POST")
            .uri("/_matrix/client/v3/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"type":"m.login.password","password":"pw"}"#))
            .unwrap();
        assert_eq!(router.clone().oneshot(login).await.unwrap().status(), 200);

        let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
        client.fail_receive_sync_changes.store(true, Ordering::SeqCst);
        let sync = axum::http::Request::builder()
            .uri("/_matrix/client/v3/sync?since=c1&timeout=0")
            .header("Authorization", "Bearer tok")
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(sync).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["errcode"], "M_UNKNOWN");
        assert!(body.get("next_batch").is_none(), "the client must not get next_batch");
    }

    fn req_with_bearer(token: &str) -> Request {
        axum::http::Request::builder()
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    }

    fn req_with_query(token: &str) -> Request {
        axum::http::Request::builder()
            .uri(format!("/_matrix/client/v3/sync?access_token={token}&timeout=30000"))
            .body(Body::empty())
            .unwrap()
    }

    fn req_empty() -> Request {
        axum::http::Request::builder().body(Body::empty()).unwrap()
    }

    #[test]
    fn test_extract_token_bearer() {
        let req = req_with_bearer("syt_abc123");
        assert_eq!(extract_token(&req), Some("syt_abc123".to_owned()));
    }

    #[test]
    fn test_extract_token_query_param() {
        let req = req_with_query("syt_xyz789");
        assert_eq!(extract_token(&req), Some("syt_xyz789".to_owned()));
    }

    #[test]
    fn test_extract_token_bearer_takes_priority() {
        let req = axum::http::Request::builder()
            .uri("/_matrix/client/v3/sync?access_token=from_query")
            .header("Authorization", "Bearer from_header")
            .body(Body::empty())
            .unwrap();
        assert_eq!(extract_token(&req), Some("from_header".to_owned()));
    }

    #[test]
    fn test_extract_token_none() {
        let req = req_empty();
        assert_eq!(extract_token(&req), None);
    }

    #[test]
    fn test_mxc_from_path_standard() {
        let path = "/_matrix/media/v3/download/matrix.org/abc123";
        assert_eq!(mxc_from_path(path), Some(("matrix.org", "abc123")));
    }

    #[test]
    fn test_mxc_from_path_with_filename() {
        let path = "/_matrix/media/v3/download/matrix.org/abc123/photo.jpg";
        assert_eq!(mxc_from_path(path), Some(("matrix.org", "abc123")));
    }

    #[test]
    fn test_mxc_from_path_r0_variant() {
        let path = "/_matrix/media/r0/download/example.com/xyz";
        assert_eq!(mxc_from_path(path), Some(("example.com", "xyz")));
    }

    #[test]
    fn test_mxc_from_path_no_download_segment() {
        let path = "/_matrix/media/v3/upload";
        assert_eq!(mxc_from_path(path), None);
    }

    #[test]
    fn test_mxc_from_path_missing_media_id() {
        // Only server name, no media_id
        let path = "/_matrix/media/v3/download/matrix.org";
        assert_eq!(mxc_from_path(path), None);
    }

    #[test]
    fn test_should_strip_response_header_hops() {
        for h in &["connection", "transfer-encoding", "content-encoding", "content-length"] {
            assert!(should_strip_response_header(h), "{h} should be stripped");
        }
    }

    #[test]
    fn test_should_strip_response_header_keeps_content_type() {
        assert!(!should_strip_response_header("content-type"));
        assert!(!should_strip_response_header("x-matrix-server"));
    }
}
