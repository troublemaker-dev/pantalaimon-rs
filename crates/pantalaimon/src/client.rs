#![allow(dead_code)]

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use matrix_sdk_crypto::{
    AttachmentDecryptor, AttachmentEncryptor, CrossSigningKeyExport, CrossSigningStatus,
    DecryptionSettings, EncryptionSettings, EncryptionSyncChanges, LocalTrust, MediaEncryptionInfo,
    MegolmError, OlmMachine, Sas, TrustRequirement, UserDevices, VerificationRequestState,
    decrypt_room_key_export, encrypt_room_key_export,
    secret_storage::{AesHmacSha2EncryptedData, SecretStorageKey},
    types::{
        events::room::encrypted::EncryptedEvent,
        requests::{
            AnyIncomingResponse, AnyOutgoingRequest, OutgoingRequest, OutgoingVerificationRequest,
            RoomMessageRequest, ToDeviceRequest,
        },
    },
};
use reqwest::Client as HttpClient;
use rusqlite;
use ruma::{
    api::client::{
        keys::{
            claim_keys::v3::Response as KeysClaimResponse,
            get_keys::v3::Response as KeysQueryResponse,
            upload_keys::v3::Response as KeysUploadResponse,
            upload_signatures::v3::Response as SignatureUploadResponse,
        },
        message::send_message_event::v3::Response as RoomMessageResponse,
        sync::sync_events::DeviceLists,
        to_device::send_event_to_device::v3::Response as ToDeviceResponse,
    },
    events::{
        AnyToDeviceEvent, EventContentFromType, MessageLikeEventContent as _,
        secret::request::SecretName,
        secret_storage::{
            default_key::SecretStorageDefaultKeyEventContent,
            key::SecretStorageKeyEventContent,
            secret::{SecretEncryptedData, SecretEventContent},
        },
    },
    serde::Raw,
    EventId, OneTimeKeyAlgorithm, OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, UInt, UserId,
};
use serde::Deserialize;
use serde_json::{json, value::to_raw_value, Value};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify};
use tracing::{debug, info, warn};

use crate::{
    config::ServerConfig,
    messages::{DaemonToUi, UiToDaemon},
    store::{PanStore, SyncPosition},
};

/// How long to hold an outgoing send open while waiting for a manual
/// send-anyways/cancel-sending decision on a room with unverified devices.
const UNVERIFIED_SEND_TIMEOUT_SECS: u64 = 120;

/// How long no Matrix client may sync through pantalaimon before
/// pantalaimon syncs on its own behalf (see [`PanClient::fallback_sync_loop`]).
const FALLBACK_SYNC_IDLE: Duration = Duration::from_secs(30);
/// Long-poll timeout of a fallback `/sync`, in milliseconds.
const FALLBACK_SYNC_POLL_MS: u64 = 30_000;
/// Upper bound on one fallback `/sync` round trip. The shared HTTP client
/// has no timeout of its own (it carries clients' long-poll syncs).
const FALLBACK_SYNC_TIMEOUT: Duration = Duration::from_secs(90);
/// Retry delay after a failed fallback sync; doubles up to the maximum.
const FALLBACK_SYNC_MIN_BACKOFF: Duration = Duration::from_secs(5);
const FALLBACK_SYNC_MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Filter for fallback syncs: only what the OlmMachine needs (to-device
/// events, device list changes, one-time key counts). No room data, so the
/// sync stays cheap even without a `since` token.
const FALLBACK_SYNC_FILTER: &str = r#"{"room":{"rooms":[]},"presence":{"not_types":["*"]},"account_data":{"not_types":["*"]}}"#;

/// Outcome of `prepare_and_encrypt`.
pub enum SendOutcome {
    /// Room is not E2E-encrypted; caller should forward the original body.
    NotEncrypted,
    /// Body was encrypted; use these fields for the upstream PUT.
    Encrypted { event_type: String, content: Value },
    /// User (or timeout) cancelled the send; caller should return 403.
    Cancelled,
}

/// Directory holding a `(user_id, device_id)` session's crypto store
/// (`matrix-sdk-crypto.sqlite3` lives inside it). Shared between
/// `PanClient::new`, which opens it, and logout handling, which deletes it.
pub fn crypto_store_dir(data_dir: &Path, user_id: &str, device_id: &str) -> PathBuf {
    let sanitized_uid = user_id.trim_start_matches('@').replace(':', "_");
    let sanitized_did = device_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
        .collect::<String>();
    data_dir.join(format!("crypto-{}_{}", sanitized_uid, sanitized_did))
}

/// Delete all but the most recently inserted inbound group session per
/// `(room_id, sender_key)`.  Called before opening `SqliteCryptoStore` so
/// there is no concurrent writer.  No-op if the DB doesn't exist yet.
fn prune_old_inbound_sessions(db_path: &PathBuf) -> Result<usize> {
    if !db_path.exists() {
        return Ok(0);
    }
    let conn = rusqlite::Connection::open(db_path)?;
    conn.execute_batch("PRAGMA journal_mode=WAL;")?;

    let table_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE type='table' AND name='inbound_group_session'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n > 0)
        .unwrap_or(false);

    if !table_exists {
        return Ok(0);
    }

    // sender_key was added in migration 009; skip legacy rows that predate it.
    let deleted = conn.execute(
        "DELETE FROM inbound_group_session
         WHERE sender_key IS NOT NULL
           AND rowid NOT IN (
               SELECT MAX(rowid)
               FROM   inbound_group_session
               WHERE  sender_key IS NOT NULL
               GROUP  BY room_id, sender_key
           )",
        [],
    )?;
    Ok(deleted)
}

/// Per-user crypto + session state, one per logged-in user.
///
/// `OlmMachine` is `Clone` (Arc-backed) and internally synchronized; no
/// external Mutex is needed.
pub struct PanClient {
    pub user_id: String,
    pub device_id: String,
    /// Current access token. Swappable because a client may rotate its
    /// token for the same device (refresh, or re-login upstream); see
    /// `ProxyDaemon::create_client_for_token`.
    access_token: std::sync::RwLock<String>,
    server_conf: ServerConfig,
    store: Arc<PanStore>,
    olm: OlmMachine,
    http_client: HttpClient,
    /// Rooms known to have m.room.encryption enabled (populated from sync state).
    encrypted_rooms: DashMap<String, bool>,
    ui_tx: Option<mpsc::Sender<DaemonToUi>>,

    // Phase 5 — SAS verification state
    /// Active SAS flows keyed by "{user_id}:{device_id}".
    active_sas: DashMap<String, Sas>,
    /// Outgoing requests we initiated, keyed by flow_id → user_id string.
    /// Checked each sync to call start_sas() once the remote accepts.
    pending_requests: DashMap<String, String>,
    /// flow_ids for which we have already emitted SasInvite.
    notified_invite: DashMap<String, ()>,
    /// "{user_id}:{device_id}" keys for which we have already emitted SasShow.
    notified_show: DashMap<String, ()>,
    /// "{user_id}:{device_id}" keys for which we have already emitted SasDone.
    notified_done: DashMap<String, ()>,
    /// Room sends pending a user decision (room_id → oneshot, true=proceed/false=cancel).
    pending_sends: DashMap<String, oneshot::Sender<bool>>,
    /// Events queued for a room-key re-request after a MissingRoomKey decrypt
    /// failure during `process_sync`; flushed in `run_post_sync_tasks`.
    missing_room_keys: std::sync::Mutex<Vec<(OwnedRoomId, Raw<EncryptedEvent>)>>,
    /// Serializes `run_post_sync_tasks` — the real `/sync` route spawns it
    /// fire-and-forget after every sync response, so overlapping syncs (a
    /// client retry, or a caller that also awaits it directly) can otherwise
    /// run two invocations concurrently on the same OlmMachine at once.
    sync_tasks_lock: AsyncMutex<()>,

    // Fallback sync (see `fallback_sync_loop`)
    /// Latest `next_batch` from any processed sync, client or fallback.
    /// The fallback sync continues from here.
    sync_token: std::sync::Mutex<Option<String>>,
    /// Client `/sync` requests currently in flight through the proxy.
    client_syncs_in_flight: AtomicUsize,
    /// When the last client `/sync` finished (or the client was created).
    last_client_sync: std::sync::Mutex<Instant>,
    /// Idle time before the fallback sync starts, in milliseconds.
    fallback_idle_ms: AtomicU64,
    /// Set to run a fallback sync now, without waiting for the idle time.
    fallback_kicked: AtomicBool,
    /// Wakes the fallback loop (kick).
    fallback_wake: Notify,
    /// Signalled when a client `/sync` starts, to abort a fallback sync in
    /// flight: the client's sync delivers the same to-device events.
    client_sync_started: Notify,
    /// Set to `true` to stop the fallback loop for good.
    stop_tx: watch::Sender<bool>,
    /// To-device events already fed to the OlmMachine (see `SeenToDevice`).
    seen_to_device: std::sync::Mutex<SeenToDevice>,
    /// Held from the to-device dedupe through `receive_sync_changes`, and
    /// while the sync position is updated and saved. One sync's to-device
    /// batch is fed completely before another sync's dedupe runs, so Olm
    /// messages reach the OlmMachine in order (a pre-key message before the
    /// messages on the session it creates), and keys are recorded only for
    /// events the OlmMachine actually received.
    to_device_lock: AsyncMutex<()>,
    /// `next_batch` → keys of the to-device events of the client sync
    /// responses that ended there (the last `CLIENT_RESPONSE_KEYS_KEPT`).
    /// A client sync with `since` = one of these proves the client got
    /// those events, so the fallback's queued copies of them are dropped:
    /// the fallback resumes from the client's last request `since` and
    /// re-fetches (and queues) the window of a response the client read
    /// but didn't follow up on, like a one-shot background sync.
    client_response_keys: std::sync::Mutex<std::collections::VecDeque<(String, Vec<String>)>>,
    /// Runs a fallback sync's post-sync tasks one at a time, with a rerun
    /// for batches that arrive meanwhile (see
    /// `spawn_fallback_post_sync_tasks`).
    fallback_post_sync: RerunGate,
    /// Consecutive client syncs whose to-device batch the OlmMachine
    /// rejected (see `CLIENT_RECEIVE_FAILURE_LIMIT`). Reset on success.
    client_receive_failures: std::sync::atomic::AtomicU32,
    /// Test hook: make `receive_sync_changes` fail.
    #[cfg(test)]
    pub(crate) fail_receive_sync_changes: AtomicBool,
    /// Test hook: make `queue_for_client` fail.
    #[cfg(test)]
    fail_queue_for_client: AtomicBool,
}

/// How many processed to-device events [`SeenToDevice`] remembers. A sync
/// batch carries at most 100 on Synapse; only the last unacknowledged batch
/// can be delivered again, so this is ample.
const SEEN_TO_DEVICE_CAP: usize = 1024;

/// Recently processed to-device events, by [`to_device_key`].
///
/// The fallback sync and client syncs each use their own `since`, and the
/// homeserver deletes a to-device message only once a later request sends a
/// `since` past it. So the last batch one side processed is delivered again
/// to the other: a client resuming from its older `since` after the
/// fallback ran, or a client sync that starts after a fallback fetch came
/// back. Feeding those to the OlmMachine twice would make replayed Olm
/// messages fail to decrypt (which can mark the session wedged) and emit a
/// second `SasInvite`, so `process_sync` leaves them out of the OlmMachine
/// input. The client's response keeps them.
#[derive(Default)]
struct SeenToDevice {
    order: std::collections::VecDeque<String>,
    set: std::collections::HashSet<String>,
}

impl SeenToDevice {
    fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    /// The `n` most recently recorded keys, oldest first.
    fn recent(&self, n: usize) -> Vec<String> {
        let skip = self.order.len().saturating_sub(n);
        self.order.iter().skip(skip).cloned().collect()
    }

    /// Record `key`; `false` if it was already there.
    fn insert(&mut self, key: String) -> bool {
        if !self.set.insert(key.clone()) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > SEEN_TO_DEVICE_CAP {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

/// Consecutive client syncs failed because the OlmMachine rejected their
/// to-device batch before pantalaimon gives up on that batch and hands the
/// response to the client anyway. `receive_sync_changes` only fails on
/// crypto-store errors (disk full, corrupt store), which are usually
/// persistent; failing every sync would starve the client of room data.
const CLIENT_RECEIVE_FAILURE_LIMIT: u32 = 3;

/// How many recent client sync responses' to-device keys are remembered
/// (see `PanClient::client_response_keys`).
const CLIENT_RESPONSE_KEYS_KEPT: usize = 16;

/// Most to-device events kept queued for the Matrix client (see
/// `PanClient::deliver_queued_to_device`); the oldest are dropped beyond.
const CLIENT_TO_DEVICE_QUEUE_CAP: usize = 1000;

/// How many of the most recent [`SeenToDevice`] keys are saved with the
/// sync position, so the dedupe survives a restart. Covers the last
/// unacknowledged batch (at most 100 events on Synapse) of either stream.
const PERSISTED_SEEN_KEYS: usize = 256;

/// Identity of a to-device event across deliveries: SHA-256 of its sender,
/// type and content. Olm ciphertexts and verification transaction IDs make
/// distinct events differ; a resend of identical content is a duplicate.
fn to_device_key(event: &Value) -> Option<String> {
    use sha2::Digest;
    let sender = event.get("sender")?.as_str()?;
    let event_type = event.get("type")?.as_str()?;
    let content = serde_json::to_string(event.get("content")?).ok()?;
    let mut hasher = sha2::Sha256::new();
    for part in [sender, event_type, content.as_str()] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    Some(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// What `process_sync_keyed` did with a response's to-device part.
struct ToDeviceOutcome {
    /// Keys of the to-device events fed to the OlmMachine (after dedupe).
    keys: Vec<String>,
    /// `false` if `receive_sync_changes` failed: the OlmMachine may not have
    /// stored this batch's to-device events, so the sync position must not
    /// move past it (the homeserver would delete them).
    received: bool,
}

/// The parts of an initial `/sync` response pantalaimon reads (a targeted
/// deserialize: the room payload is skipped, not built).
#[derive(Deserialize)]
struct InitialSyncToDevice {
    next_batch: String,
    #[serde(default)]
    to_device: InitialToDeviceSection,
}

#[derive(Deserialize, Default)]
struct InitialToDeviceSection {
    #[serde(default)]
    events: Vec<Value>,
}

/// One fetched fallback `/sync` response.
struct FallbackSync {
    body: Value,
    /// The `since` the request used (`None` for the first one).
    since: Option<String>,
    next_batch: String,
}

/// Marks a client `/sync` as in flight through the proxy for as long as it
/// lives. While any is in flight, the fallback sync does not run.
pub struct ClientSyncGuard {
    client: Arc<PanClient>,
}

impl Drop for ClientSyncGuard {
    fn drop(&mut self) {
        *self.client.last_client_sync.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        // A client is syncing, so a pending kick is moot: its next sync
        // delivers what the kick was waiting for.
        self.client.fallback_kicked.store(false, Ordering::SeqCst);
        self.client.client_syncs_in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl PanClient {
    /// The access token this client currently uses for homeserver calls.
    pub fn access_token(&self) -> String {
        self.access_token.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Switch to a new access token for the same device.
    pub fn set_access_token(&self, token: &str) {
        *self.access_token.write().unwrap_or_else(|e| e.into_inner()) = token.to_owned();
    }

    pub async fn new(
        user_id: String,
        device_id: String,
        access_token: String,
        server_conf: ServerConfig,
        store: Arc<PanStore>,
        data_dir: &Path,
        http_client: HttpClient,
        ui_tx: Option<mpsc::Sender<DaemonToUi>>,
    ) -> Result<Self> {
        let ruma_uid = UserId::parse(&user_id)
            .with_context(|| format!("invalid user_id {user_id:?}"))?;
        let ruma_did = OwnedDeviceId::from(device_id.as_str());

        // SqliteCryptoStore::open takes a directory; it creates
        // matrix-sdk-crypto.sqlite3 inside it.  Include device_id so that
        // multiple sessions for the same user each get their own store.
        let crypto_db = crypto_store_dir(data_dir, &user_id, &device_id);

        // Drop old inbound Megolm sessions before opening the store (no concurrent access).
        // The actual SQLite file is matrix-sdk-crypto.sqlite3 inside the crypto_db directory.
        let prune_path = crypto_db.join("matrix-sdk-crypto.sqlite3");
        let pruned = tokio::task::spawn_blocking(move || prune_old_inbound_sessions(&prune_path))
            .await
            .context("prune task panicked")??;
        if pruned > 0 {
            tracing::info!(count = pruned, path = %crypto_db.display(), "pruned old inbound group sessions");
        }

        let crypto_store = matrix_sdk_sqlite::SqliteCryptoStore::open(&crypto_db, None)
            .await
            .with_context(|| format!("Cannot open crypto store at {}", crypto_db.display()))?;
        let olm = matrix_sdk_crypto::OlmMachineBuilder::new(&ruma_uid, ruma_did.as_ref())
            .with_crypto_store(crypto_store)
            .build()
            .await
            .context("Cannot initialise OlmMachine")?;

        Ok(Self {
            user_id,
            device_id,
            access_token: std::sync::RwLock::new(access_token),
            server_conf,
            store,
            olm,
            http_client,
            encrypted_rooms: DashMap::new(),
            ui_tx,
            active_sas: DashMap::new(),
            pending_requests: DashMap::new(),
            notified_invite: DashMap::new(),
            notified_show: DashMap::new(),
            notified_done: DashMap::new(),
            pending_sends: DashMap::new(),
            missing_room_keys: std::sync::Mutex::new(Vec::new()),
            sync_tasks_lock: AsyncMutex::new(()),
            sync_token: std::sync::Mutex::new(None),
            client_syncs_in_flight: AtomicUsize::new(0),
            last_client_sync: std::sync::Mutex::new(Instant::now()),
            fallback_idle_ms: AtomicU64::new(FALLBACK_SYNC_IDLE.as_millis() as u64),
            fallback_kicked: AtomicBool::new(false),
            fallback_wake: Notify::new(),
            client_sync_started: Notify::new(),
            stop_tx: watch::Sender::new(false),
            seen_to_device: std::sync::Mutex::new(SeenToDevice::default()),
            to_device_lock: AsyncMutex::new(()),
            client_receive_failures: std::sync::atomic::AtomicU32::new(0),
            fallback_post_sync: RerunGate::default(),
            client_response_keys: std::sync::Mutex::new(std::collections::VecDeque::new()),
            #[cfg(test)]
            fail_receive_sync_changes: AtomicBool::new(false),
            #[cfg(test)]
            fail_queue_for_client: AtomicBool::new(false),
        })
    }

    pub fn mark_room_encrypted(&self, room_id: &str) {
        self.encrypted_rooms.insert(room_id.to_owned(), true);
    }

    pub fn is_room_encrypted(&self, room_id: &str) -> bool {
        self.encrypted_rooms.get(room_id).map(|v| *v).unwrap_or(false)
    }

    /// Check if a room has encryption enabled, lazily fetching state from the
    /// homeserver on first access and caching the result.
    pub async fn fetch_room_encryption(&self, room_id: &str) -> bool {
        if let Some(v) = self.encrypted_rooms.get(room_id) {
            return *v;
        }
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let url = format!(
            "{base}/_matrix/client/v3/rooms/{room_id}/state/m.room.encryption"
        );
        let encrypted = self
            .http_client
            .get(&url)
            .bearer_auth(self.access_token())
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        debug!(%room_id, encrypted, "fetched room encryption state from homeserver");
        self.encrypted_rooms.insert(room_id.to_owned(), encrypted);
        encrypted
    }

    /// Start the fallback sync loop. UI commands arrive via the shared
    /// `message_router` task in main. Pair with [`stop_sync`](Self::stop_sync)
    /// when the client is replaced or removed.
    pub async fn start_sync(self: Arc<Self>) {
        match self
            .store
            .load_sync_position(&self.server_conf.name, &self.user_id, &self.device_id)
            .await
        {
            Ok(Some(SyncPosition { token, seen, last_response })) => {
                {
                    let mut current = self.sync_token.lock().unwrap_or_else(|e| e.into_inner());
                    if current.is_none() {
                        *current = Some(token);
                    }
                }
                // A client syncing from its last response after a restart
                // still acknowledges that response's events, so the
                // fallback's queued copies of them aren't delivered again.
                if let Some((next_batch, keys)) = last_response {
                    let mut remembered = self.client_response_keys.lock().unwrap_or_else(|e| e.into_inner());
                    if remembered.is_empty() {
                        remembered.push_back((next_batch, keys));
                    }
                }
                // The last fallback batch before a restart is still on the
                // homeserver; a client resuming from an older `since` gets
                // it again.
                let mut seen_set = self.seen_to_device.lock().unwrap_or_else(|e| e.into_inner());
                for key in seen {
                    seen_set.insert(key);
                }
            }
            Ok(None) => {}
            Err(e) => warn!(user_id = %self.user_id, "cannot load sync token: {e}"),
        }
        let stop = self.stop_tx.subscribe();
        tokio::spawn(self.clone().fallback_sync_loop(stop));
        debug!(user_id = %self.user_id, "PanClient ready");
    }

    /// Stop the fallback sync loop. Idempotent; also works before
    /// `start_sync`, in which case the loop exits as soon as it starts.
    pub fn stop_sync(&self) {
        self.stop_tx.send_replace(true);
    }

    /// Mark a client `/sync` as in flight until the guard is dropped, and
    /// abort any fallback sync in flight.
    pub fn client_sync_guard(self: &Arc<Self>) -> ClientSyncGuard {
        self.client_syncs_in_flight.fetch_add(1, Ordering::SeqCst);
        self.client_sync_started.notify_waiters();
        ClientSyncGuard { client: self.clone() }
    }

    /// Record the `next_batch` of a processed client sync, so a later
    /// fallback sync continues from there.
    pub fn record_sync_token(&self, token: &str) {
        *self.sync_token.lock().unwrap_or_else(|e| e.into_inner()) = Some(token.to_owned());
    }

    /// Override the idle time before the fallback sync starts (tests).
    pub fn set_fallback_sync_idle(&self, idle: Duration) {
        self.fallback_idle_ms.store(idle.as_millis() as u64, Ordering::SeqCst);
        self.fallback_wake.notify_one();
    }

    /// Run a fallback sync now if no client sync is in flight, instead of
    /// waiting for the idle time. Used when pantalaimon itself starts a flow
    /// that needs the remote's answer (an outgoing verification request).
    fn kick_fallback_sync(&self) {
        self.fallback_kicked.store(true, Ordering::SeqCst);
        self.fallback_wake.notify_one();
    }

    /// `None` if a fallback sync is due now, else how long to wait before
    /// checking again.
    fn fallback_sync_wait(&self) -> Option<Duration> {
        let idle = Duration::from_millis(self.fallback_idle_ms.load(Ordering::SeqCst));
        if self.client_syncs_in_flight.load(Ordering::SeqCst) > 0 {
            return Some(idle);
        }
        if self.fallback_kicked.load(Ordering::SeqCst) {
            return None;
        }
        let since = self.last_client_sync.lock().unwrap_or_else(|e| e.into_inner()).elapsed();
        idle.checked_sub(since).filter(|d| !d.is_zero())
    }

    /// Sync on pantalaimon's own behalf while no Matrix client syncs
    /// through it.
    ///
    /// pantalaimon's OlmMachine only learns about to-device events (Olm
    /// messages, room keys, verification requests and answers) and device
    /// list changes from `/sync` responses. Without this loop, a session
    /// with no client syncing through the proxy (logged in with curl, or the
    /// client is closed) never sees a verification answer, so
    /// `panctl start-verification` waits forever.
    ///
    /// Runs only after [`FALLBACK_SYNC_IDLE`] without a client sync, or at
    /// once after [`kick_fallback_sync`](Self::kick_fallback_sync). A client
    /// sync that starts aborts the fallback sync in flight. The fallback
    /// sync uses a filter without room data and its own position
    /// (`sync_token`, persisted in `syncpositions`); its `next_batch` is
    /// never given to a client.
    async fn fallback_sync_loop(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut backoff = FALLBACK_SYNC_MIN_BACKOFF;
        let mut announced = false;
        loop {
            if *stop.borrow_and_update() {
                break;
            }

            // Register for a client-sync start before checking whether one
            // is in flight, so one that starts in between still aborts us.
            let client_started = self.client_sync_started.notified();
            tokio::pin!(client_started);
            client_started.as_mut().enable();

            if let Some(wait) = self.fallback_sync_wait() {
                if announced {
                    debug!(user_id = %self.user_id, "client syncing again; fallback sync paused");
                    announced = false;
                }
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = self.fallback_wake.notified() => {}
                    _ = stop.changed() => break,
                }
                continue;
            }
            if !announced {
                info!(user_id = %self.user_id, "no client syncing through pantalaimon; syncing on its own behalf");
                announced = true;
            }
            self.fallback_kicked.store(false, Ordering::SeqCst);

            // Only the fetch can be aborted. Once a response is in, it is
            // processed to the end: cancelling OlmMachine work halfway is
            // not known to be safe.
            let fetched = tokio::select! {
                r = tokio::time::timeout(FALLBACK_SYNC_TIMEOUT, self.fetch_fallback_sync()) => {
                    r.unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")))
                }
                _ = &mut client_started => {
                    debug!(user_id = %self.user_id, "client sync started; fallback sync aborted");
                    continue;
                }
                _ = stop.changed() => break,
            };
            let result = match fetched {
                Ok(sync) => self.process_fallback_sync(sync).await,
                Err(e) => Err(e),
            };

            match result {
                Ok(()) => backoff = FALLBACK_SYNC_MIN_BACKOFF,
                Err(e) => {
                    warn!(user_id = %self.user_id, retry_in = ?backoff, "fallback sync failed: {e}");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = stop.changed() => break,
                    }
                    backoff = (backoff * 2).min(FALLBACK_SYNC_MAX_BACKOFF);
                }
            }
        }
        debug!(user_id = %self.user_id, "fallback sync loop stopped");
    }

    /// Fetch one fallback `/sync`; returns the body, the `since` it used
    /// and its `next_batch`.
    async fn fetch_fallback_sync(&self) -> Result<FallbackSync> {
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let since = self.sync_token.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut query = vec![
            ("filter", FALLBACK_SYNC_FILTER.to_owned()),
            ("timeout", FALLBACK_SYNC_POLL_MS.to_string()),
            // `/sync` defaults to `online`: without this, the user would
            // show as online around the clock while no client is open.
            ("set_presence", "offline".to_owned()),
        ];
        if let Some(since) = &since {
            query.push(("since", since.clone()));
        }
        let url = url::Url::parse_with_params(&format!("{base}/_matrix/client/v3/sync"), &query)
            .context("invalid sync URL")?;
        let resp = self
            .http_client
            .get(url)
            .bearer_auth(self.access_token())
            .send()
            .await
            .context("request failed")?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("homeserver returned {status}: {body}");
        }
        let bytes = resp.bytes().await.context("reading sync response")?;
        let body: Value = serde_json::from_slice(&bytes).context("invalid sync response")?;
        let next_batch = body
            .get("next_batch")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("sync response has no next_batch")?;
        Ok(FallbackSync { body, since, next_batch })
    }

    /// Feed a fallback sync to the OlmMachine, run the post-sync tasks, then
    /// save the new position.
    async fn process_fallback_sync(self: &Arc<Self>, sync: FallbackSync) -> Result<()> {
        let FallbackSync { mut body, since, next_batch } = sync;
        let outcome = self.process_sync_keyed(&mut body, true).await?;
        self.spawn_fallback_post_sync_tasks();
        if !outcome.received {
            // Keep the position: the next fallback sync (after the loop's
            // backoff) fetches the same batch again from the same `since`.
            anyhow::bail!("OlmMachine did not take the to-device events; retrying this batch");
        }
        self.commit_sync_position(&since, &next_batch, true).await;
        Ok(())
    }

    /// Run the post-sync tasks for a fallback sync in their own task, like
    /// the client path does. Awaiting them in the loop would let one stalled
    /// upstream request (the shared HTTP client has no timeout) stop the
    /// fallback for good, silently. At most one runs at a time. A batch that
    /// arrives while one runs asks for one more pass instead of starting its
    /// own: the running pass may already be past `check_pending_requests`,
    /// so without the rerun a verification answer in that batch would wait
    /// for the next sync, up to a full long-poll later.
    fn spawn_fallback_post_sync_tasks(self: &Arc<Self>) {
        if !self.fallback_post_sync.request() {
            debug!(user_id = %self.user_id, "fallback post-sync tasks running; queued one more pass");
            return;
        }
        // Clears `running` if the task ends or panics while it holds it.
        struct Running(Arc<PanClient>);
        impl Drop for Running {
            fn drop(&mut self) {
                self.0.fallback_post_sync.release();
            }
        }
        let client = self.clone();
        let mut running = Some(Running(self.clone()));
        tokio::spawn(async move {
            loop {
                while client.fallback_post_sync.take_pass() {
                    client.clone().run_post_sync_tasks().await;
                }
                drop(running.take());
                if !client.fallback_post_sync.reacquire() {
                    break;
                }
                running = Some(Running(client.clone()));
            }
        });
    }

    /// Process a client `/sync` response and save its position. `Err` if
    /// the response must not reach the client (see below).
    ///
    /// Runs in its own task: if the client disconnects, axum drops the
    /// handler future, and processing cut off halfway could leave events
    /// recorded as seen but never received, or received but never saved.
    /// Returns the processed body (or the error), and `None` if the task
    /// panicked.
    pub async fn process_client_sync(
        self: &Arc<Self>,
        since: Option<String>,
        mut body: Value,
    ) -> Option<(Value, Result<()>)> {
        let client = self.clone();
        tokio::spawn(async move {
            let next_batch = body.get("next_batch").and_then(|v| v.as_str()).map(str::to_owned);
            let result = client.process_sync_keyed(&mut body, false).await;
            let received = result.as_ref().is_ok_and(|o| o.received);
            // After `CLIENT_RECEIVE_FAILURE_LIMIT` failures in a row, stop
            // failing the client's syncs: the store is likely broken for
            // good, and room data matters more than this batch.
            let give_up = if received {
                client.client_receive_failures.store(0, Ordering::SeqCst);
                false
            } else {
                let failures = client.client_receive_failures.fetch_add(1, Ordering::SeqCst) + 1;
                if failures >= CLIENT_RECEIVE_FAILURE_LIMIT {
                    tracing::error!(
                        user_id = %client.user_id, failures,
                        "crypto store keeps rejecting to-device events; passing the sync through, \
                         this batch's to-device events (room keys, Olm messages) are lost"
                    );
                    true
                } else {
                    false
                }
            };
            let received = received || give_up;
            if let (true, Some(next_batch)) = (received, &next_batch) {
                client.deliver_queued_to_device(since.as_deref(), next_batch, &mut body).await;
                client.remember_client_response(next_batch, &body);
            }

            // The position doesn't move to this response's `next_batch`: the
            // client may never get the response (see `record_client_since`).
            // Save the current position, the new keys and this response's
            // keys, though, when the response carried to-device events:
            // only then can a replay or redelivery after a restart do harm.
            let carried_to_device = body
                .pointer("/to_device/events")
                .and_then(|v| v.as_array())
                .is_some_and(|events| !events.is_empty());
            if received && result.is_ok() && carried_to_device {
                client.persist_sync_position().await;
            }

            // If the OlmMachine didn't take the to-device events, the client
            // must not get this response: its next request would send this
            // `next_batch` as `since`, and the homeserver would delete the
            // events. Failing the request makes it retry the same `since`,
            // and the homeserver delivers the batch again (its keys weren't
            // recorded, so it is fed again).
            let result = result.and_then(|_| {
                if received {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!("OlmMachine did not take the to-device events"))
                }
            });
            (body, result)
        })
        .await
        .ok()
    }

    /// Queue to-device events a fallback sync took for the Matrix client.
    /// Call with `to_device_lock` held.
    async fn queue_for_client(&self, events: Vec<(Option<String>, Value)>) -> Result<()> {
        #[cfg(test)]
        if self.fail_queue_for_client.load(Ordering::SeqCst) {
            anyhow::bail!("injected queue failure");
        }
        let stop = self.stop_tx.subscribe();
        let dropped = self
            .store
            .queue_client_to_device(
                &self.server_conf.name,
                &self.user_id,
                &self.device_id,
                events,
                CLIENT_TO_DEVICE_QUEUE_CAP,
                move || !*stop.borrow(),
            )
            .await?;
        if dropped > 0 {
            warn!(
                user_id = %self.user_id, dropped,
                "no client synced for a long time; dropped the oldest to-device events queued for it"
            );
        }
        Ok(())
    }

    /// Remember the to-device keys a client sync response carries, under
    /// its `next_batch` (see `client_response_keys`).
    fn remember_client_response(&self, next_batch: &str, body: &Value) {
        let keys: Vec<String> = body
            .pointer("/to_device/events")
            .and_then(|v| v.as_array())
            .map(|events| events.iter().filter_map(to_device_key).collect())
            .unwrap_or_default();
        self.remember_client_response_keys(next_batch, keys);
    }

    fn remember_client_response_keys(&self, next_batch: &str, keys: Vec<String>) {
        let mut remembered = self.client_response_keys.lock().unwrap_or_else(|e| e.into_inner());
        remembered.retain(|(nb, _)| nb != next_batch);
        remembered.push_back((next_batch.to_owned(), keys));
        while remembered.len() > CLIENT_RESPONSE_KEYS_KEPT {
            remembered.pop_front();
        }
    }

    /// After a successful initial client sync, which pantalaimon passes
    /// through without processing: `body` is its response, which the
    /// client now has. Drop queued copies of exactly its to-device events
    /// (the fallback may have queued them while the homeserver still held
    /// them), and remember them under the initial `next_batch`, so that if
    /// the fallback queues them again before the client's next sync, that
    /// sync (with `since` = `next_batch`) acknowledges them. Only keys the
    /// body actually carried are dropped: nothing the homeserver already
    /// deleted is lost.
    ///
    /// Runs after the response is handed to the client. `to_device_lock` is
    /// taken before parsing, so the client's next sync (whose queue
    /// delivery takes it too) waits for this instead of delivering the
    /// copies. The parse scans the whole body (it can be hundreds of MB),
    /// so it runs on a blocking thread.
    pub async fn note_initial_sync(&self, body: Bytes) {
        let _guard = self.to_device_lock.lock().await;
        let parsed = tokio::task::spawn_blocking(move || {
            serde_json::from_slice::<InitialSyncToDevice>(&body).ok()
        })
        .await
        .ok()
        .flatten();
        let Some(InitialSyncToDevice { next_batch, to_device }) = parsed else {
            return;
        };
        let keys: Vec<String> = to_device.events.iter().filter_map(to_device_key).collect();
        self.remember_client_response_keys(&next_batch, keys.clone());
        if keys.is_empty() {
            return;
        }
        if let Err(e) = self
            .store
            .drop_queued_client_to_device(&self.server_conf.name, &self.user_id, &self.device_id, keys)
            .await
        {
            warn!(user_id = %self.user_id, "cannot drop queued to-device events: {e}");
        }
        self.save_position_locked().await;
    }

    /// Whether `stop_sync` was called.
    pub fn is_sync_stopped(&self) -> bool {
        *self.stop_tx.borrow()
    }

    /// Add the to-device events the fallback sync took to a client sync
    /// response (`since` = the request's `since`, `next_batch` = the
    /// response's), before the homeserver's own.
    ///
    /// The homeserver deletes a to-device message once a later sync sends a
    /// `since` past it, so events the fallback sync took never reach the
    /// client from the homeserver. They are queued instead
    /// (`queue_for_client`) and handled the same way: added to every client
    /// sync response until the client acknowledges one, by syncing with
    /// `since` = that response's `next_batch`. An event the homeserver
    /// delivered again in this response is not added twice.
    async fn deliver_queued_to_device(&self, since: Option<&str>, next_batch: &str, body: &mut Value) {
        let _guard = self.to_device_lock.lock().await;
        let acked_keys: Vec<String> = since
            .and_then(|since| {
                let remembered = self.client_response_keys.lock().unwrap_or_else(|e| e.into_inner());
                remembered.iter().find(|(nb, _)| nb == since).map(|(_, keys)| keys.clone())
            })
            .unwrap_or_default();
        let queued = match self
            .store
            .ack_and_take_client_to_device(
                &self.server_conf.name,
                &self.user_id,
                &self.device_id,
                since,
                &acked_keys,
                next_batch,
            )
            .await
        {
            Ok(q) => q,
            Err(e) => {
                warn!(user_id = %self.user_id, "cannot read queued to-device events: {e}");
                return;
            }
        };
        if queued.is_empty() {
            return;
        }
        let present: std::collections::HashSet<String> = body
            .pointer("/to_device/events")
            .and_then(|v| v.as_array())
            .map(|events| events.iter().filter_map(to_device_key).collect())
            .unwrap_or_default();
        let mut events: Vec<Value> = queued
            .into_iter()
            .filter(|(key, _)| key.as_ref().is_none_or(|k| !present.contains(k)))
            .map(|(_, event)| event)
            .collect();
        if events.is_empty() {
            return;
        }
        debug!(user_id = %self.user_id, count = events.len(), "adding queued to-device events to client sync");
        if !body.get("to_device").is_some_and(Value::is_object) {
            body["to_device"] = json!({});
        }
        if let Some(existing) = body["to_device"].get("events").and_then(|v| v.as_array()) {
            events.extend(existing.iter().cloned());
        }
        body["to_device"]["events"] = Value::Array(events);
    }

    /// A client sync request with `since` proves the client received the
    /// response that ended at `since`; make it the sync position, before
    /// the request is forwarded (a long-poll that never gets answered still
    /// counts).
    ///
    /// Not the response's `next_batch`: the client may never read that
    /// response (an app suspended mid-poll), and a fallback sync from there
    /// would make the homeserver delete the batch the client never got. From
    /// `since`, the fallback refetches that batch and queues it for the
    /// client. A client coming back with an older `since` moves the
    /// position back; the replay that follows is kept out of the OlmMachine
    /// by the to-device dedupe and out of the queue by its unique key.
    pub async fn record_client_since(&self, since: &str) {
        let _guard = self.to_device_lock.lock().await;
        *self.sync_token.lock().unwrap_or_else(|e| e.into_inner()) = Some(since.to_owned());
    }

    /// Save the current sync position with the most recent processed
    /// to-device keys.
    async fn persist_sync_position(&self) {
        let _guard = self.to_device_lock.lock().await;
        self.save_position_locked().await;
    }

    /// Record `next_batch` as the sync position and, if `persist`, save it
    /// with the most recent processed to-device keys.
    ///
    /// `fetched_since` is the `since` the fallback sync used: the position
    /// advances only if it is still that, so a client sync that recorded its
    /// own position meanwhile isn't overwritten.
    async fn commit_sync_position(&self, fetched_since: &Option<String>, next_batch: &str, persist: bool) {
        let _guard = self.to_device_lock.lock().await;
        {
            let mut current = self.sync_token.lock().unwrap_or_else(|e| e.into_inner());
            if *current == *fetched_since {
                *current = Some(next_batch.to_owned());
            }
        }
        if persist {
            self.save_position_locked().await;
        }
    }

    /// Save the current sync position with the most recent processed
    /// to-device keys. Call with `to_device_lock` held.
    async fn save_position_locked(&self) {
        let position = self.sync_token.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(position) = position else { return };
        // The latest batches stay on the homeserver until a sync sends a
        // `since` past them, so after a restart they can be delivered
        // again; the saved keys let the dedupe drop them.
        let seen = self.seen_to_device.lock().unwrap_or_else(|e| e.into_inner()).recent(PERSISTED_SEEN_KEYS);
        let last_response = self
            .client_response_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .find(|(_, keys)| !keys.is_empty())
            .cloned();
        let position = SyncPosition { token: position, seen, last_response };
        if let Err(e) = self
            .store
            .save_sync_position(&self.server_conf.name, &self.user_id, &self.device_id, &position, {
                // A stopped client was removed or replaced, and its session
                // may be purged; don't write its position back. Checked
                // under the store's lock: every purge stops the client
                // first, so the delete either follows this write or sees it
                // skipped.
                let stop = self.stop_tx.subscribe();
                move || !*stop.borrow()
            })
            .await
        {
            warn!(user_id = %self.user_id, "cannot save sync token: {e}");
        }
    }

    // -----------------------------------------------------------------------
    // Sync interception
    // -----------------------------------------------------------------------

    /// Process a homeserver sync response in-place.
    ///
    /// 1. Extracts to-device events / device lists / OTK counts and feeds them
    ///    to the OlmMachine (`receive_sync_changes`).
    /// 2. Flushes any pending outgoing crypto requests (key upload/query/claim,
    ///    to-device messages) back to the homeserver.
    /// 3. Tracks rooms that gain `m.room.encryption` state.
    /// 4. Decrypts `m.room.encrypted` timeline events, replacing them with
    ///    their cleartext equivalents in the JSON.
    pub async fn process_sync(&self, body: &mut Value) -> Result<()> {
        self.process_sync_keyed(body, false).await.map(|_| ())
    }



    /// The to-device events of `body` not processed yet (and not repeated
    /// within it), with their keys. Only these go to the OlmMachine and the
    /// verification scan; `body` itself is left alone, so the client still
    /// gets every event. The caller records the keys once the OlmMachine
    /// has received them. Call with `to_device_lock` held.
    fn new_to_device_events(&self, body: &Value) -> Vec<(Option<String>, Value)> {
        let Some(events) = body.pointer("/to_device/events").and_then(|v| v.as_array()) else {
            return Vec::new();
        };
        let mut new_events: Vec<(Option<String>, Value)> = Vec::new();
        let seen = self.seen_to_device.lock().unwrap_or_else(|e| e.into_inner());
        for event in events {
            let key = to_device_key(event);
            if let Some(k) = &key {
                if seen.contains(k) || new_events.iter().any(|(nk, _)| nk.as_ref() == Some(k)) {
                    debug!(
                        event_type = event.get("type").and_then(|t| t.as_str()).unwrap_or(""),
                        "to-device event already processed; not feeding it again"
                    );
                    continue;
                }
            }
            new_events.push((key, event.clone()));
        }
        new_events
    }

    /// `process_sync`, reporting what happened to the to-device part (see
    /// `new_to_device_events`). A failed `receive_sync_changes` is reported
    /// in the outcome rather than as `Err`, so the rest of the response
    /// (room decryption) is still processed for the client.
    ///
    /// `queue_for_client` (fallback syncs): the homeserver won't deliver
    /// these to-device events to the Matrix client any more once the
    /// fallback moves past them, so queue the new ones for it. Queued before
    /// the OlmMachine gets them, in the same locked step: if queueing fails,
    /// the OlmMachine doesn't get them either and the outcome says not
    /// received, so the position stays and the batch is fetched again.
    /// Queueing is idempotent, so a retry after a failed receive is safe.
    async fn process_sync_keyed(&self, body: &mut Value, queue_for_client: bool) -> Result<ToDeviceOutcome> {
        let t0 = std::time::Instant::now();
        // Step 0 — drop to-device events another sync already processed.
        // The lock is held through step 2, so concurrent syncs feed each
        // event once and in order.
        let to_device_guard = self.to_device_lock.lock().await;
        let new_events = self.new_to_device_events(body);
        if !new_events.is_empty() || body.pointer("/to_device/events").is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty())) {
            // Types and senders only; contents can carry key material.
            let summary: Vec<String> = new_events
                .iter()
                .map(|(_, e)| {
                    format!(
                        "{} from {}",
                        e.get("type").and_then(Value::as_str).unwrap_or("?"),
                        e.get("sender").and_then(Value::as_str).unwrap_or("?"),
                    )
                })
                .collect();
            let total = body.pointer("/to_device/events").and_then(Value::as_array).map_or(0, Vec::len);
            debug!(
                user_id = %self.user_id,
                fallback = queue_for_client,
                total,
                new = new_events.len(),
                events = ?summary,
                "to-device events in sync"
            );
        }
        let mut to_device_keys: Vec<String> = new_events.iter().filter_map(|(k, _)| k.clone()).collect();

        // Step 1 — collect crypto inputs from the sync response
        let to_device_events: Vec<Raw<AnyToDeviceEvent>> = new_events
            .iter()
            .filter_map(|(_, e)| Some(Raw::from_json(to_raw_value(e).ok()?)))
            .collect();

        let device_lists: DeviceLists = body
            .get("device_lists")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let otk_counts: BTreeMap<OneTimeKeyAlgorithm, UInt> = body
            .get("device_one_time_keys_count")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let next_batch = body
            .get("next_batch")
            .and_then(|v| v.as_str())
            .map(String::from);

        // Step 2 — feed to OlmMachine
        let decryption_settings = DecryptionSettings {
            sender_device_trust_requirement: TrustRequirement::Untrusted,
        };
        let sync_changes = EncryptionSyncChanges {
            to_device_events,
            changed_devices: &device_lists,
            one_time_keys_counts: &otk_counts,
            unused_fallback_keys: None,
            next_batch_token: next_batch,
        };
        // Every event the fallback takes, not only the ones new to the
        // OlmMachine: a batch the client never received (its response was
        // lost) is refetched by the fallback, and the OlmMachine has seen it
        // already. The queue's unique key drops what is already queued.
        let queued = if queue_for_client {
            let taken: Vec<(Option<String>, Value)> = body
                .pointer("/to_device/events")
                .and_then(|v| v.as_array())
                .map(|events| events.iter().map(|e| (to_device_key(e), e.clone())).collect())
                .unwrap_or_default();
            if taken.is_empty() { Ok(()) } else { self.queue_for_client(taken).await }
        } else {
            Ok(())
        };
        let receive_result: Result<()> = match queued {
            Err(e) => Err(e.context("cannot queue to-device events for the client")),
            Ok(()) => self
                .olm
                .receive_sync_changes(sync_changes, &decryption_settings)
                .await
                .map(|_| ())
                .map_err(Into::into),
        };
        #[cfg(test)]
        let receive_result = if self.fail_receive_sync_changes.load(Ordering::SeqCst) {
            Err(anyhow::anyhow!("injected receive_sync_changes failure"))
        } else {
            receive_result
        };
        let to_device_received = receive_result.is_ok();
        match receive_result {
            Ok(()) => {
                // Only now are these events processed; a retry of a sync
                // that failed before this point feeds them again.
                let mut seen = self.seen_to_device.lock().unwrap_or_else(|e| e.into_inner());
                for key in &to_device_keys {
                    seen.insert(key.clone());
                }
            }
            Err(e) => {
                warn!("to-device events not processed: {e:#}");
                to_device_keys.clear();
            }
        }
        drop(to_device_guard);
        debug!(elapsed_ms = t0.elapsed().as_millis(), "receive_sync_changes");

        // Step 3 — outgoing crypto requests are flushed after the response is
        // returned (see run_post_sync_tasks), so skip them here.

        // Step 4 — track encryption-enabled rooms
        if let Some(join) = body.pointer("/rooms/join").and_then(|r| r.as_object()) {
            for (room_id, room_data) in join {
                for section in &["/state/events", "/timeline/events"] {
                    if let Some(events) =
                        room_data.pointer(section).and_then(|e| e.as_array())
                    {
                        for event in events {
                            if event.get("type").and_then(|t| t.as_str())
                                == Some("m.room.encryption")
                            {
                                self.mark_room_encrypted(room_id);
                            }
                        }
                    }
                }
            }
        }

        // Step 5 — decrypt m.room.encrypted timeline events
        let t_decrypt = std::time::Instant::now();
        let room_ids: Vec<String> = body
            .pointer("/rooms/join")
            .and_then(|r| r.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let n_rooms = room_ids.len();

        for room_id_str in room_ids {
            let room_id = match RoomId::parse(&room_id_str) {
                Ok(id) => id,
                Err(_) => continue,
            };

            let events_ptr = format!("/rooms/join/{room_id_str}/timeline/events");
            let events = match body
                .pointer_mut(&events_ptr)
                .and_then(|e| e.as_array_mut())
            {
                Some(e) => e,
                None => continue,
            };

            for event in events.iter_mut() {
                if event.get("type").and_then(|t| t.as_str()) != Some("m.room.encrypted") {
                    continue;
                }

                let raw_json = match to_raw_value(event) {
                    Ok(j) => j,
                    Err(e) => {
                        warn!("serialize encrypted event: {e}");
                        continue;
                    }
                };
                let raw_event: Raw<EncryptedEvent> = Raw::from_json(raw_json);

                match self
                    .olm
                    .decrypt_room_event(&raw_event, &room_id, &decryption_settings)
                    .await
                {
                    Ok(decrypted) => match serde_json::to_value(&decrypted.event) {
                        Ok(mut cleartext) => {
                            for field in
                                ["event_id", "origin_server_ts", "sender", "room_id", "unsigned"]
                            {
                                if let Some(val) = event.get(field) {
                                    cleartext[field] = val.clone();
                                }
                            }
                            *event = cleartext;
                        }
                        Err(e) => warn!("serialize decrypted event: {e}"),
                    },
                    Err(e) => {
                        debug!("decrypt {room_id_str}: {e}");
                        if matches!(e, MegolmError::MissingRoomKey(_)) {
                            self.missing_room_keys
                                .lock()
                                .unwrap()
                                .push((room_id.clone(), raw_event.clone()));
                        }
                    }
                }
            }
        }

        debug!(elapsed_ms = t_decrypt.elapsed().as_millis(), rooms = n_rooms, "decrypt loop");

        // Step 6 — detect new incoming verification requests
        let new_event_values: Vec<Value> = new_events.into_iter().map(|(_, e)| e).collect();
        self.check_incoming_verifications(&new_event_values).await;

        // Steps 6-7 (check_pending_requests, check_sas_states) are also
        // deferred to run_post_sync_tasks.

        debug!(elapsed_ms = t0.elapsed().as_millis(), "process_sync total");
        Ok(ToDeviceOutcome { keys: to_device_keys, received: to_device_received })
    }

    /// Decrypt a paginated-history event (same logic as sync timeline decryption).
    pub async fn decrypt_event(&self, room_id: &str, event: &Value) -> Option<Value> {
        let room_id = RoomId::parse(room_id).ok()?;
        let raw_event: Raw<EncryptedEvent> =
            Raw::from_json(to_raw_value(event).ok()?);
        let decryption_settings = DecryptionSettings {
            sender_device_trust_requirement: TrustRequirement::Untrusted,
        };
        let decrypted = match self
            .olm
            .decrypt_room_event(&raw_event, &room_id, &decryption_settings)
            .await
        {
            Ok(d) => d,
            Err(e) => {
                debug!("decrypt {room_id}: {e}");
                if matches!(e, MegolmError::MissingRoomKey(_)) {
                    self.request_and_send_room_key(&raw_event, &room_id).await;
                }
                return None;
            }
        };
        let mut cleartext = serde_json::to_value(&decrypted.event).ok()?;
        for field in ["event_id", "origin_server_ts", "sender", "room_id", "unsigned"] {
            if let Some(val) = event.get(field) {
                cleartext[field] = val.clone();
            }
        }
        Some(cleartext)
    }

    // -----------------------------------------------------------------------
    // Send interception
    // -----------------------------------------------------------------------

    /// Prepare a room event for sending.
    ///
    /// If the room is known to be E2E-encrypted, claims any missing OTKs,
    /// shares the room key, and returns `("m.room.encrypted", encrypted_json)`.
    /// Otherwise returns the original `(event_type, content)` unchanged.
    /// Make sure `olm` is tracking `users` and has a fresh `/keys/query` for
    /// any of them it doesn't yet know about, flushing that query
    /// synchronously so callers immediately see up-to-date device lists.
    async fn ensure_devices_tracked(&self, users: &[OwnedUserId]) -> Result<()> {
        self.olm
            .update_tracked_users(users.iter().map(AsRef::as_ref))
            .await
            .context("update_tracked_users")?;
        self.process_outgoing_requests().await;
        Ok(())
    }

    pub async fn prepare_and_encrypt(
        &self,
        room_id: &str,
        event_type: &str,
        mut content: Value,
    ) -> Result<SendOutcome> {
        if !self.fetch_room_encryption(room_id).await {
            return Ok(SendOutcome::NotEncrypted);
        }

        // Inject encryption keys for any attached media before encrypting
        self.inject_media_keys(room_id, &mut content).await?;

        let ruma_room_id = RoomId::parse(room_id)?;
        let users = self.get_room_member_ids(&ruma_room_id).await?;

        // OlmMachine never queries a user's keys on its own — without this,
        // share_room_key/get_missing_sessions below silently operate on
        // whatever's already cached (nothing, for a user we've never sent
        // to), so the room key never reaches devices we haven't tracked.
        self.ensure_devices_tracked(&users).await?;

        // Block if any room member has unverified devices (unless config says ignore)
        if !self.server_conf.ignore_verification && self.has_unverified_devices(&users).await {
            if self.pending_sends.contains_key(room_id) {
                anyhow::bail!("another send is already pending for room {room_id}");
            }

            let room_name = self.fetch_room_display_name(room_id).await;
            self.emit(DaemonToUi::UnverifiedDevices {
                pan_user: self.user_id.clone(),
                room_id: room_id.to_owned(),
                room_display_name: room_name,
            })
            .await;

            let (tx, rx) = oneshot::channel::<bool>();
            self.pending_sends.insert(room_id.to_owned(), tx);

            let proceed = match tokio::time::timeout(
                std::time::Duration::from_secs(UNVERIFIED_SEND_TIMEOUT_SECS),
                rx,
            )
            .await
            {
                Ok(Ok(v)) => v,
                _ => {
                    self.pending_sends.remove(room_id);
                    false
                }
            };

            if !proceed {
                return Ok(SendOutcome::Cancelled);
            }
        }

        // Claim missing 1-to-1 Olm sessions
        if let Some((txn_id, claim_req)) = self
            .olm
            .get_missing_sessions(users.iter().map(AsRef::as_ref))
            .await?
        {
            let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
            self.send_keys_claim(base, &self.access_token(), &claim_req, &txn_id)
                .await?;
            self.process_outgoing_requests().await;
        }

        // Share the Megolm outbound session with all room members
        let share_reqs = self
            .olm
            .share_room_key(
                &ruma_room_id,
                users.iter().map(AsRef::as_ref),
                EncryptionSettings::default(),
            )
            .await?;

        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        for req in &share_reqs {
            let txn_id = req.txn_id.clone();
            if let Err(e) = self
                .send_to_device(base, &self.access_token(), req, &txn_id)
                .await
            {
                warn!("share_room_key to-device: {e}");
            }
        }

        // Encrypt
        let raw_content: Raw<ruma::events::AnyMessageLikeEventContent> =
            Raw::from_json(to_raw_value(&content)?);
        let encrypted = self
            .olm
            .encrypt_room_event_raw(&ruma_room_id, event_type, &raw_content)
            .await?;
        // `encrypt_room_event_raw` bundles the actual encrypted event content
        // together with local `encryption_info` about the operation we just
        // performed (our own device/session info) — only `content` is the
        // wire event body; `encryption_info` is never sent to the homeserver.
        let encrypted_value = serde_json::to_value(&encrypted.content)?;

        Ok(SendOutcome::Encrypted {
            event_type: "m.room.encrypted".to_owned(),
            content: encrypted_value,
        })
    }

    /// Trust-on-first-use: the first time we ever see a device for
    /// `user_id`, mark it locally verified and remember its Ed25519 key.
    /// A device we've never recorded that shows up *after* we've already
    /// established a baseline for this user is left untouched — that's a
    /// new device and still needs a real verification. A device whose key
    /// no longer matches what we recorded is also left untouched — that's
    /// a key-change violation, not something TOFU should paper over.
    async fn apply_tofu(&self, user_id: &UserId, devices: &UserDevices) {
        let known = match self.store.load_tofu_devices(&self.server_conf.name, user_id.as_str()).await
        {
            Ok(k) => k,
            Err(e) => {
                warn!(%user_id, "tofu: load_tofu_devices failed: {e}");
                return;
            }
        };
        let first_contact = known.is_empty();
        let known: HashMap<String, String> = known.into_iter().collect();

        for device in devices.devices() {
            if device.is_verified() {
                continue;
            }
            let Some(key) = device.ed25519_key() else { continue };
            let key_b64 = key.to_base64();
            let device_id = device.device_id().to_string();

            match known.get(&device_id) {
                Some(recorded) if *recorded != key_b64 => {
                    warn!(%user_id, %device_id, "tofu: device key changed since first contact, refusing to auto-trust");
                }
                Some(_) => {}
                None if first_contact => {
                    if let Err(e) = device.set_local_trust(LocalTrust::Verified).await {
                        warn!(%user_id, %device_id, "tofu: set_local_trust failed: {e}");
                        continue;
                    }
                    if let Err(e) = self
                        .store
                        .save_tofu_device(&self.server_conf.name, user_id.as_str(), &device_id, &key_b64)
                        .await
                    {
                        warn!(%user_id, %device_id, "tofu: save_tofu_device failed: {e}");
                    }
                    debug!(%user_id, %device_id, "tofu: trusted device on first contact");
                }
                None => {
                    debug!(%user_id, %device_id, "tofu: new device for already-known user, requires manual verification");
                }
            }
        }
    }

    /// Returns true if any room member (other than ourselves) has a device
    /// that is not verified (neither manually nor via cross-signing).
    async fn has_unverified_devices(&self, users: &[OwnedUserId]) -> bool {
        for user_id in users {
            if user_id.as_str() == self.user_id {
                continue;
            }
            if let Ok(devices) = self.olm.get_user_devices(user_id, None).await {
                if self.server_conf.tofu {
                    self.apply_tofu(user_id, &devices).await;
                }
                for device in devices.devices() {
                    if !device.is_verified() {
                        debug!(
                            %user_id,
                            device_id = %device.device_id(),
                            local_trust = ?device.local_trust_state(),
                            cross_signing = device.is_cross_signing_trusted(),
                            "blocking send: unverified device"
                        );
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Fetch the room display name from the homeserver, falling back to the
    /// room_id string if the state event is missing or the request fails.
    async fn fetch_room_display_name(&self, room_id: &str) -> String {
        #[derive(Deserialize)]
        struct NameEvent {
            name: String,
        }

        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let url = format!("{base}/_matrix/client/v3/rooms/{room_id}/state/m.room.name");

        if let Ok(resp) = self
            .http_client
            .get(&url)
            .bearer_auth(self.access_token())
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(ne) = resp.json::<NameEvent>().await {
                    return ne.name;
                }
            }
        }

        room_id.to_owned()
    }

    // -----------------------------------------------------------------------
    // Post-sync background work
    // -----------------------------------------------------------------------

    /// Flush outgoing crypto requests and advance verification flows.
    /// Called from the sync handler in a spawned task so the sync response
    /// is returned to the client before any homeserver round-trips happen.
    pub async fn run_post_sync_tasks(self: std::sync::Arc<Self>) {
        let _guard = self.sync_tasks_lock.lock().await;
        self.flush_missing_room_key_requests().await;
        self.process_outgoing_requests().await;
        self.check_pending_requests().await;
        self.check_sas_states().await;
    }

    /// Drain room-key re-requests queued by the last `process_sync` decrypt
    /// pass (see `missing_room_keys`) and send them out.
    async fn flush_missing_room_key_requests(&self) {
        let pending: Vec<_> = std::mem::take(&mut *self.missing_room_keys.lock().unwrap());
        for (room_id, raw_event) in pending {
            self.request_and_send_room_key(&raw_event, &room_id).await;
        }
    }

    /// Ask other devices for the Megolm session used to encrypt `raw_event`,
    /// sending the resulting to-device request(s) immediately.
    async fn request_and_send_room_key(&self, raw_event: &Raw<EncryptedEvent>, room_id: &RoomId) {
        let (cancel, request) = match self.olm.request_room_key(raw_event, room_id).await {
            Ok(r) => r,
            Err(e) => {
                warn!("request_room_key for {room_id}: {e}");
                return;
            }
        };
        if let Some(cancel) = &cancel {
            self.send_key_request(cancel).await;
        }
        self.send_key_request(&request).await;
    }

    async fn send_key_request(&self, req: &OutgoingRequest) {
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        match req.request() {
            AnyOutgoingRequest::ToDeviceRequest(r) => {
                if let Err(e) = self
                    .send_to_device(base, &self.access_token(), r, req.request_id())
                    .await
                {
                    warn!("room key request to-device: {e}");
                }
            }
            _ => warn!("unexpected outgoing request type from request_room_key"),
        }
    }

    // -----------------------------------------------------------------------
    // Outgoing crypto request pump
    // -----------------------------------------------------------------------

    pub async fn process_outgoing_requests(&self) {
        let requests = match self.olm.outgoing_requests().await {
            Ok(r) => r,
            Err(e) => {
                warn!("outgoing_requests: {e}");
                return;
            }
        };

        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let token = &self.access_token();

        for req in requests {
            let id = req.request_id().to_owned();
            let result = match req.request() {
                AnyOutgoingRequest::KeysUpload(r) => {
                    self.send_keys_upload(base, token, r, &id).await
                }
                AnyOutgoingRequest::KeysQuery(r) => {
                    self.send_keys_query(base, token, r, &id).await
                }
                AnyOutgoingRequest::KeysClaim(r) => {
                    self.send_keys_claim(base, token, r, &id).await
                }
                AnyOutgoingRequest::ToDeviceRequest(r) => {
                    self.send_to_device(base, token, r, &id).await
                }
                AnyOutgoingRequest::SignatureUpload(r) => {
                    self.send_signature_upload(base, token, r, &id).await
                }
                AnyOutgoingRequest::RoomMessage(r) => {
                    self.send_room_message(base, token, r, &id).await
                }
            };

            if let Err(e) = result {
                warn!(%id, "outgoing crypto request failed: {e}");
            }
        }
    }

    async fn send_keys_upload(
        &self,
        base: &str,
        token: &str,
        req: &ruma::api::client::keys::upload_keys::v3::Request,
        request_id: &ruma::TransactionId,
    ) -> Result<()> {
        // Serialize only the body fields the spec expects.
        let body = json!({
            "device_keys": req.device_keys,
            "one_time_keys": req.one_time_keys,
            "fallback_keys": req.fallback_keys,
        });
        let resp_bytes = self
            .http_client
            .post(format!("{base}/_matrix/client/v3/keys/upload"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .bytes()
            .await?;

        let json: Value = serde_json::from_slice(&resp_bytes)?;
        let counts: BTreeMap<OneTimeKeyAlgorithm, UInt> = json
            .get("one_time_key_counts")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let ruma_resp = KeysUploadResponse::new(counts);
        self.olm
            .mark_request_as_sent(request_id, AnyIncomingResponse::KeysUpload(&ruma_resp))
            .await
            .context("mark keys_upload sent")
    }

    async fn send_keys_query(
        &self,
        base: &str,
        token: &str,
        req: &matrix_sdk_crypto::types::requests::KeysQueryRequest,
        request_id: &ruma::TransactionId,
    ) -> Result<()> {
        let body = json!({ "device_keys": req.device_keys });
        let resp_bytes = self
            .http_client
            .post(format!("{base}/_matrix/client/v3/keys/query"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .bytes()
            .await?;

        let json: Value = serde_json::from_slice(&resp_bytes)?;

        let mut ruma_resp = KeysQueryResponse::default();
        if let Some(v) = json.get("device_keys") {
            ruma_resp.device_keys = serde_json::from_value(v.clone()).unwrap_or_default();
        }
        if let Some(v) = json.get("master_keys") {
            ruma_resp.master_keys = serde_json::from_value(v.clone()).unwrap_or_default();
        }
        if let Some(v) = json.get("self_signing_keys") {
            ruma_resp.self_signing_keys = serde_json::from_value(v.clone()).unwrap_or_default();
        }
        if let Some(v) = json.get("user_signing_keys") {
            ruma_resp.user_signing_keys = serde_json::from_value(v.clone()).unwrap_or_default();
        }

        self.olm
            .mark_request_as_sent(request_id, AnyIncomingResponse::KeysQuery(&ruma_resp))
            .await
            .context("mark keys_query sent")
    }

    async fn send_keys_claim(
        &self,
        base: &str,
        token: &str,
        req: &ruma::api::client::keys::claim_keys::v3::Request,
        request_id: &ruma::TransactionId,
    ) -> Result<()> {
        let body = json!({ "one_time_keys": req.one_time_keys });
        let resp_bytes = self
            .http_client
            .post(format!("{base}/_matrix/client/v3/keys/claim"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .bytes()
            .await?;

        let json: Value = serde_json::from_slice(&resp_bytes)?;
        let one_time_keys = json
            .get("one_time_keys")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let ruma_resp = KeysClaimResponse::new(one_time_keys);
        self.olm
            .mark_request_as_sent(request_id, AnyIncomingResponse::KeysClaim(&ruma_resp))
            .await
            .context("mark keys_claim sent")
    }

    async fn send_to_device(
        &self,
        base: &str,
        token: &str,
        req: &ToDeviceRequest,
        request_id: &ruma::TransactionId,
    ) -> Result<()> {
        let event_type = req.event_type.to_string();
        let txn_id = req.txn_id.as_str();
        let body = json!({ "messages": req.messages });

        self.http_client
            .put(format!("{base}/_matrix/client/v3/sendToDevice/{event_type}/{txn_id}"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?;

        let ruma_resp = ToDeviceResponse::new();
        self.olm
            .mark_request_as_sent(request_id, AnyIncomingResponse::ToDevice(&ruma_resp))
            .await
            .context("mark to_device sent")
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    async fn get_room_member_ids(&self, room_id: &RoomId) -> Result<Vec<OwnedUserId>> {
        #[derive(Deserialize)]
        struct Resp {
            joined: BTreeMap<OwnedUserId, Value>,
        }

        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let resp: Resp = self
            .http_client
            .get(format!("{base}/_matrix/client/v3/rooms/{room_id}/joined_members"))
            .bearer_auth(self.access_token())
            .send()
            .await?
            .json()
            .await?;

        Ok(resp.joined.into_keys().collect())
    }

    // -----------------------------------------------------------------------
    // Phase 4 — media encryption
    // -----------------------------------------------------------------------

    /// Encrypt raw bytes (a media upload) using AES-256-CTR.
    ///
    /// Returns `(ciphertext, MediaEncryptionInfo)`.  Runs in a blocking
    /// thread so the event loop is not stalled by the I/O-bound cipher loop.
    pub async fn encrypt_attachment(
        data: bytes::Bytes,
    ) -> Result<(bytes::Bytes, MediaEncryptionInfo)> {
        tokio::task::spawn_blocking(move || {
            let mut cursor = std::io::Cursor::new(data.as_ref());
            let mut encryptor = AttachmentEncryptor::new(&mut cursor);
            let mut ciphertext = Vec::new();
            std::io::Read::read_to_end(&mut encryptor, &mut ciphertext)?;
            let info = encryptor.finish();
            Ok((bytes::Bytes::from(ciphertext), info))
        })
        .await?
    }

    /// Decrypt a previously encrypted attachment.
    ///
    /// `info` must match the `MediaEncryptionInfo` produced at upload time.
    /// Runs in a blocking thread to avoid stalling the event loop.
    pub async fn decrypt_attachment(
        data: bytes::Bytes,
        info: MediaEncryptionInfo,
    ) -> Result<bytes::Bytes> {
        tokio::task::spawn_blocking(move || {
            let mut cursor = std::io::Cursor::new(data.as_ref());
            let mut decryptor = AttachmentDecryptor::new(&mut cursor, info)
                .map_err(|e| anyhow::anyhow!("AttachmentDecryptor::new: {e}"))?;
            let mut plaintext = Vec::new();
            std::io::Read::read_to_end(&mut decryptor, &mut plaintext)?;
            Ok(bytes::Bytes::from(plaintext))
        })
        .await?
    }

    /// If `content["url"]` is an mxc URI for which we stored encryption keys,
    /// transform the content so it uses `"file"` instead of `"url"`, ready for
    /// embedding in an encrypted event.
    ///
    /// No-op if the URL is not recognised or the room is not E2E.
    pub async fn inject_media_keys(
        &self,
        room_id: &str,
        content: &mut Value,
    ) -> Result<()> {
        if !self.is_room_encrypted(room_id) {
            return Ok(());
        }
        let url = match content.get("url").and_then(|v| v.as_str()) {
            Some(u) if u.starts_with("mxc://") => u.to_owned(),
            _ => return Ok(()),
        };

        // Parse mxc://server/path
        let without_prefix = url.trim_start_matches("mxc://");
        let slash = match without_prefix.find('/') {
            Some(i) => i,
            None => return Ok(()),
        };
        let mxc_server = &without_prefix[..slash];
        let mxc_path = &without_prefix[slash + 1..];

        let media = match self.store.load_media(&self.server_conf.name, mxc_server, mxc_path).await? {
            Some(m) => m,
            None => return Ok(()),
        };

        // Build the EncryptedFile object the spec expects
        let file_obj = serde_json::json!({
            "url": url,
            "key": media.key,
            "iv": media.iv,
            "hashes": media.hashes,
            "v": "v2"
        });

        if let Some(obj) = content.as_object_mut() {
            obj.remove("url");
            obj.insert("file".to_owned(), file_obj);
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Key import / export
    // -----------------------------------------------------------------------

    async fn do_export_keys(&self, file_path: &str, passphrase: &str) -> Result<usize> {
        let keys = self.olm.store().export_room_keys(|_| true).await?;
        let count = keys.len();
        let passphrase = passphrase.to_owned();
        let file_path = file_path.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let encrypted = encrypt_room_key_export(&keys, &passphrase, 32768)?;
            std::fs::write(&file_path, encrypted)?;
            Ok(())
        })
        .await??;
        Ok(count)
    }

    async fn do_import_keys(&self, file_path: &str, passphrase: &str) -> Result<(usize, usize)> {
        let passphrase = passphrase.to_owned();
        let file_path = file_path.to_owned();
        let keys = tokio::task::spawn_blocking(move || -> Result<_> {
            let data = std::fs::read(&file_path)?;
            Ok(decrypt_room_key_export(std::io::Cursor::new(data), &passphrase)?)
        })
        .await??;
        let result = self.olm.store().import_room_keys(keys, None, |_, _| {}).await?;
        Ok((result.imported_count, result.total_count))
    }

    // -----------------------------------------------------------------------
    // Phase 5 — SAS device verification
    // -----------------------------------------------------------------------

    /// Send a signal to the UI layer (no-op if no channel is configured).
    async fn emit(&self, msg: DaemonToUi) {
        if let Some(tx) = &self.ui_tx {
            let _ = tx.send(msg).await;
        }
    }

    /// Dispatch a command received from the D-Bus layer.
    pub async fn handle_ui_command(&self, cmd: UiToDaemon) {
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let token = &self.access_token();

        macro_rules! respond {
            ($mid:expr, $code:expr, $msg:expr) => {
                self.emit(DaemonToUi::Response {
                    message_id: $mid,
                    pan_user: self.user_id.clone(),
                    code: $code.into(),
                    message: $msg.into(),
                })
                .await
            };
        }

        match cmd {
            UiToDaemon::StartSas { message_id, user_id, device_id, .. } => {
                match self.start_sas_for_device(base, token, &user_id, &device_id).await {
                    Ok(()) => respond!(message_id, "M_OK", "SAS request sent"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::AcceptSas { message_id, user_id, device_id, .. } => {
                match self.accept_sas_from_device(base, token, &user_id, &device_id).await {
                    Ok(()) => respond!(message_id, "M_OK", "SAS accepted"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::ConfirmSas { message_id, user_id, device_id, .. } => {
                match self.confirm_sas_with_device(base, token, &user_id, &device_id).await {
                    Ok(()) => respond!(message_id, "M_OK", "SAS confirmed"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::CancelSas { message_id, user_id, device_id, .. } => {
                match self.cancel_sas_with_device(base, token, &user_id, &device_id).await {
                    Ok(()) => respond!(message_id, "M_OK", "SAS cancelled"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::VerifyDevice { message_id, user_id, device_id, .. } => {
                match self.set_device_trust(&user_id, &device_id, LocalTrust::Verified).await {
                    Ok(()) => respond!(message_id, "M_OK", "Device verified"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::UnverifyDevice { message_id, user_id, device_id, .. } => {
                match self.set_device_trust(&user_id, &device_id, LocalTrust::Unset).await {
                    Ok(()) => respond!(message_id, "M_OK", "Device unverified"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::BlacklistDevice { message_id, user_id, device_id, .. } => {
                match self.set_device_trust(&user_id, &device_id, LocalTrust::BlackListed).await {
                    Ok(()) => respond!(message_id, "M_OK", "Device blacklisted"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::UnblacklistDevice { message_id, user_id, device_id, .. } => {
                match self.set_device_trust(&user_id, &device_id, LocalTrust::Unset).await {
                    Ok(()) => respond!(message_id, "M_OK", "Device unblacklisted"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::ExportKeys { message_id, file_path, passphrase, .. } => {
                match self.do_export_keys(&file_path, &passphrase).await {
                    Ok(count) => respond!(message_id, "M_OK", format!("Exported {count} sessions to {file_path}")),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::ImportKeys { message_id, file_path, passphrase, .. } => {
                match self.do_import_keys(&file_path, &passphrase).await {
                    Ok((imported, total)) => respond!(
                        message_id, "M_OK",
                        format!("Imported {imported}/{total} sessions from {file_path}")
                    ),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::ContinueKeyShare { message_id, .. } => {
                // Key forwarding to verified devices is automatic; no manual action needed.
                respond!(message_id, "M_OK", "Key forwarding is automatic for verified devices");
            }
            UiToDaemon::CancelKeyShare { message_id, .. } => {
                // Forwarding only happens to verified devices; unverified requests are
                // discarded automatically.
                respond!(message_id, "M_OK", "Key forwarding to unverified devices is always denied");
            }
            UiToDaemon::SendAnyways { message_id, room_id, .. } => {
                if let Some((_, tx)) = self.pending_sends.remove(&room_id) {
                    let _ = tx.send(true);
                    respond!(message_id, "M_OK", "Send allowed");
                } else {
                    respond!(message_id, "M_NOT_FOUND", "No pending send for that room");
                }
            }
            UiToDaemon::CancelSending { message_id, room_id, .. } => {
                if let Some((_, tx)) = self.pending_sends.remove(&room_id) {
                    let _ = tx.send(false);
                    respond!(message_id, "M_OK", "Send cancelled");
                } else {
                    respond!(message_id, "M_NOT_FOUND", "No pending send for that room");
                }
            }
            UiToDaemon::RecoverIdentity { message_id, key_input, .. } => {
                match self.do_recover_identity(&key_input).await {
                    Ok(()) => respond!(message_id, "M_OK", "Cross-signing keys imported and signatures uploaded"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::RequestMissingSecrets { message_id, .. } => {
                match self.request_missing_secrets().await {
                    Ok(true) => respond!(message_id, "M_OK", "Requested missing secrets from other sessions"),
                    Ok(false) => respond!(message_id, "M_OK", "No missing secrets to request"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
            UiToDaemon::BootstrapCrossSigning { message_id, reset, .. } => {
                match self.do_bootstrap_cross_signing(reset).await {
                    Ok(()) => respond!(message_id, "M_OK", "Cross-signing identity created and published"),
                    Err(e) => respond!(message_id, "M_UNKNOWN", e.to_string()),
                }
            }
        }
    }

    /// Initiate outgoing SAS verification with a specific remote device.
    async fn start_sas_for_device(
        &self,
        base: &str,
        token: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<()> {
        let uid = UserId::parse(user_id)?;
        let did = OwnedDeviceId::from(device_id);

        // The OlmMachine may not yet know this device (fresh store or first
        // contact).  Fetch keys on demand so we don't rely on a prior sync.
        if self.olm.get_device(&uid, &did, None).await?.is_none() {
            self.refresh_device_keys(&uid).await;
        }

        let device = self
            .olm
            .get_device(&uid, &did, None)
            .await?
            .with_context(|| format!("device {device_id} not found for {user_id}"))?;

        let (verification_request, outgoing) = device.request_verification();
        let flow_id = verification_request.flow_id().as_str().to_owned();
        info!(%user_id, %device_id, %flow_id, "sending SAS verification request");
        self.send_outgoing_verification(base, token, &outgoing).await;

        // Record the flow_id so check_pending_requests calls start_sas when ready.
        self.pending_requests.insert(flow_id, user_id.to_owned());
        // The remote's answer only arrives in a sync; if no client is
        // syncing through pantalaimon, fetch it ourselves.
        self.kick_fallback_sync();

        Ok(())
    }

    /// Accept an incoming SAS verification request from a remote device.
    async fn accept_sas_from_device(
        &self,
        base: &str,
        token: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<()> {
        let uid = UserId::parse(user_id)?;
        let all_requests = self.olm.get_verification_requests(&uid);
        debug!(
            %user_id,
            count = all_requests.len(),
            requests = ?all_requests.iter().map(|r| format!(
                "flow={} device={:?} done={} cancelled={} we_started={}",
                r.flow_id().as_str(),
                r.other_device_id(),
                r.is_done(),
                r.is_cancelled(),
                r.we_started(),
            )).collect::<Vec<_>>(),
            "accept-sas: verification requests in OlmMachine"
        );
        let request = all_requests
            .into_iter()
            .find(|r| {
                r.other_device_id()
                    .as_deref()
                    .map(|d| d.as_str() == device_id)
                    .unwrap_or(false)
                    && !r.is_done()
                    && !r.we_started()
            })
            .with_context(|| {
                format!("no pending verification request from {user_id}:{device_id}")
            })?;

        // Sends m.key.verification.ready
        if let Some(outgoing) = request.accept() {
            self.send_outgoing_verification(base, token, &outgoing).await;
        }

        // Sends m.key.verification.start, gives us the Sas object
        if let Some((sas, outgoing)) = request.start_sas().await? {
            self.send_outgoing_verification(base, token, &outgoing).await;
            self.active_sas
                .insert(format!("{user_id}:{device_id}"), sas);
        }

        Ok(())
    }

    /// Confirm that the SAS emoji/decimals match (sends MAC).
    async fn confirm_sas_with_device(
        &self,
        base: &str,
        token: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<()> {
        let key = format!("{user_id}:{device_id}");
        let sas = self
            .active_sas
            .get(&key)
            .map(|e| e.clone())
            .with_context(|| format!("no active SAS with {user_id}:{device_id}"))?;

        let (requests, sig_req) = sas.confirm().await?;
        for req in &requests {
            self.send_outgoing_verification(base, token, req).await;
        }
        if let Some(sig) = sig_req {
            let txn_id = ruma::TransactionId::new();
            if let Err(e) = self.send_signature_upload(base, token, &sig, &txn_id).await {
                warn!("signature upload after SAS confirm: {e}");
            }
        }

        Ok(())
    }

    /// Cancel an active SAS flow.
    async fn cancel_sas_with_device(
        &self,
        base: &str,
        token: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<()> {
        let key = format!("{user_id}:{device_id}");
        if let Some((_, sas)) = self.active_sas.remove(&key) {
            if let Some(outgoing) = sas.cancel() {
                self.send_outgoing_verification(base, token, &outgoing).await;
            }
        }
        Ok(())
    }

    /// Set the local trust level of a specific device.
    async fn set_device_trust(
        &self,
        user_id: &str,
        device_id: &str,
        trust: LocalTrust,
    ) -> Result<()> {
        let uid = UserId::parse(user_id)?;
        let did = OwnedDeviceId::from(device_id);
        let device = self
            .olm
            .get_device(&uid, &did, None)
            .await?
            .with_context(|| format!("device {device_id} not found for {user_id}"))?;
        device.set_local_trust(trust).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Cross-signing bootstrap (creating a brand-new identity) + UIA
    // -----------------------------------------------------------------------

    /// Current local cross-signing key material this device has.
    pub async fn cross_signing_status(&self) -> CrossSigningStatus {
        self.olm.cross_signing_status().await
    }

    /// POST `body` to `url`, transparently completing a user-interactive-auth
    /// (UIA) challenge if the homeserver responds with one and it can be
    /// satisfied without extra credentials — currently: a flow consisting
    /// solely of the trivial `m.login.dummy` stage.
    ///
    /// `PanClient` only ever holds an access token, never the account
    /// password (pantalaimon proxies the login request but doesn't retain
    /// the password afterward), so any flow that actually requires a
    /// credential stage (`m.login.password`, etc.) can't be completed here.
    /// That case returns a clear, actionable error instead of a raw 401.
    async fn post_with_uia(&self, url: &str, mut body: Value) -> Result<Value> {
        let resp =
            self.http_client.post(url).bearer_auth(self.access_token()).json(&body).send().await?;
        if resp.status().as_u16() != 401 {
            let status = resp.status();
            let json: Value = resp.json().await.unwrap_or(Value::Null);
            return if status.is_success() {
                Ok(json)
            } else {
                anyhow::bail!("{status}: {json}")
            };
        }

        let challenge: Value = resp.json().await?;
        let session = challenge
            .get("session")
            .and_then(|v| v.as_str())
            .context("UIA challenge response missing session id")?
            .to_owned();
        let flows = challenge.get("flows").and_then(|v| v.as_array()).cloned().unwrap_or_default();

        let dummy_flow = flows.iter().any(|f| {
            f.get("stages")
                .and_then(|s| s.as_array())
                .map(|s| s.len() == 1 && s[0].as_str() == Some("m.login.dummy"))
                .unwrap_or(false)
        });

        if !dummy_flow {
            let stages: Vec<String> = flows
                .iter()
                .filter_map(|f| f.get("stages").and_then(|s| s.as_array()))
                .flat_map(|s| s.iter().filter_map(|v| v.as_str().map(str::to_owned)))
                .collect();
            anyhow::bail!(
                "homeserver requires interactive auth ({}) for this action (session {session}) \
                 — pantalaimon only holds an access token, not your account password, so it \
                 can't complete this automatically. Complete it from a client that has your \
                 credentials, then retry.",
                stages.join(", ")
            );
        }

        body["auth"] = json!({ "type": "m.login.dummy", "session": session });
        let resp =
            self.http_client.post(url).bearer_auth(self.access_token()).json(&body).send().await?;
        let status = resp.status();
        let json: Value = resp.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            Ok(json)
        } else {
            anyhow::bail!("{status}: {json}")
        }
    }

    /// Create (or, with `reset`, replace) this account's cross-signing
    /// identity from scratch. Unlike `request_missing_secrets` (which asks
    /// for *existing* secrets from another session), this generates brand
    /// new cross-signing keys locally and publishes them — there is nothing
    /// to gossip beforehand, so this is only meaningful for an account that
    /// has never set up cross-signing (or wants to reset it).
    async fn do_bootstrap_cross_signing(&self, reset: bool) -> Result<()> {
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let reqs = self.olm.bootstrap_cross_signing(reset).await?;

        if let Some(upload_keys_req) = &reqs.upload_keys_req {
            if let AnyOutgoingRequest::KeysUpload(r) = upload_keys_req.request() {
                self.send_keys_upload(base, &self.access_token(), r, upload_keys_req.request_id())
                    .await?;
            }
        }

        let signing_body = json!({
            "master_key": reqs.upload_signing_keys_req.master_key,
            "self_signing_key": reqs.upload_signing_keys_req.self_signing_key,
            "user_signing_key": reqs.upload_signing_keys_req.user_signing_key,
        });
        self.post_with_uia(&format!("{base}/_matrix/client/v3/keys/device_signing/upload"), signing_body)
            .await
            .context("uploading cross-signing keys")?;

        let sig_body = serde_json::to_value(&reqs.upload_signatures_req.signed_keys)?;
        self.http_client
            .post(format!("{base}/_matrix/client/v3/keys/signatures/upload"))
            .bearer_auth(self.access_token())
            .json(&sig_body)
            .send()
            .await
            .context("uploading cross-signing signatures")?;

        Ok(())
    }

    // -----------------------------------------------------------------------
    // SSSS / cross-signing identity recovery
    // -----------------------------------------------------------------------

    /// Restore cross-signing keys from the SSSS security key or passphrase.
    ///
    /// `key_input` is either the Base58-encoded recovery key (spaces ignored)
    /// or a passphrase.  `SecretStorageKey::from_account_data` tries passphrase
    /// derivation first when the key info indicates one was set, then falls back
    /// to Base58; otherwise it goes straight to Base58.  The MAC check built into
    /// the key constructor catches a wrong input before we attempt any decryption.
    async fn do_recover_identity(&self, key_input: &str) -> Result<()> {
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let token = &self.access_token();
        let uid = &self.user_id;

        // 1. Find the default SSSS key ID.
        let default_key: SecretStorageDefaultKeyEventContent = self
            .fetch_account_data(base, token, uid, "m.secret_storage.default_key")
            .await
            .context("Cannot fetch m.secret_storage.default_key — set up a Security Key in your client first")?;

        let key_id = default_key.key_id;
        info!(%key_id, "found SSSS default key");

        // 2. Fetch the key info (algorithm, passphrase params, MAC check values).
        let event_type = format!("m.secret_storage.key.{key_id}");
        let key_info_json: serde_json::Value = self
            .fetch_account_data(base, token, uid, &event_type)
            .await
            .context("Cannot fetch secret storage key info")?;

        let key_info = SecretStorageKeyEventContent::from_parts(
            &event_type,
            &serde_json::value::to_raw_value(&key_info_json)
                .context("Cannot re-encode key info")?,
        )
        .context("Cannot parse secret storage key info")?;

        // 3. Reconstruct the SecretStorageKey — this validates the input against
        //    the stored MAC, so a wrong key/passphrase is caught here.
        let storage_key = SecretStorageKey::from_account_data(key_input, key_info)
            .map_err(|e| anyhow::anyhow!("Security key or passphrase rejected: {e}"))?;

        info!(%key_id, "security key verified");

        // 4. Decrypt the three cross-signing secrets and import them.
        let master = self
            .decrypt_ssss_secret(base, token, uid, &storage_key, &key_id, SecretName::CrossSigningMasterKey)
            .await
            .context("Cannot decrypt master cross-signing key")?;

        let self_signing = self
            .decrypt_ssss_secret(base, token, uid, &storage_key, &key_id, SecretName::CrossSigningSelfSigningKey)
            .await
            .context("Cannot decrypt self-signing cross-signing key")?;

        let user_signing = self
            .decrypt_ssss_secret(base, token, uid, &storage_key, &key_id, SecretName::CrossSigningUserSigningKey)
            .await
            .context("Cannot decrypt user-signing cross-signing key")?;

        self.olm
            .import_cross_signing_keys(CrossSigningKeyExport {
                master_key: Some(master),
                self_signing_key: Some(self_signing),
                user_signing_key: Some(user_signing),
            })
            .await
            .map_err(|e| anyhow::anyhow!("Failed to import cross-signing keys: {e}"))?;

        info!("cross-signing keys imported; signing our own device");

        // 5. `import_cross_signing_keys` only stores the private keys locally —
        //    it does not retroactively sign this device. If this device was
        //    uploaded before recovery ran (e.g. a fresh login done prior to
        //    running this command), its /keys/upload went out with no
        //    self-signing signature, and nothing else ever re-signs it after
        //    the fact. `bootstrap_cross_signing(false)` picks the
        //    just-imported identity back up (it only creates a *new* identity
        //    when `reset` is set or none is loaded) and produces the missing
        //    signature for us to upload. The public cross-signing keys
        //    themselves are already published (that's what we just recovered
        //    from SSSS), so only the signature needs sending — re-uploading
        //    them would risk hitting an unnecessary UIA prompt.
        let bootstrap = self
            .olm
            .bootstrap_cross_signing(false)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to prepare device signature: {e}"))?;

        let txn_id = ruma::TransactionId::new();
        if let Err(e) = self
            .send_signature_upload(base, token, &bootstrap.upload_signatures_req, &txn_id)
            .await
        {
            warn!("signature upload after recover-identity: {e}");
        }

        // 6. Flush anything else outgoing (e.g. a keys/query the import
        //    triggered) without waiting for the next sync cycle.
        self.process_outgoing_requests().await;

        Ok(())
    }

    /// GET `/_matrix/client/v3/user/{uid}/account_data/{event_type}` and
    /// deserialize the response body.
    async fn fetch_account_data<T: serde::de::DeserializeOwned>(
        &self,
        base: &str,
        token: &str,
        uid: &str,
        event_type: &str,
    ) -> Result<T> {
        let url = format!("{base}/_matrix/client/v3/user/{uid}/account_data/{event_type}");
        let resp = self
            .http_client
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .with_context(|| format!("GET {event_type}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("GET {event_type}: {status}: {body}");
        }

        resp.json().await.with_context(|| format!("Deserialise {event_type}"))
    }

    /// Fetch one encrypted SSSS secret, decrypt it, and return the UTF-8 plaintext.
    async fn decrypt_ssss_secret(
        &self,
        base: &str,
        token: &str,
        uid: &str,
        storage_key: &SecretStorageKey,
        key_id: &str,
        secret_name: SecretName,
    ) -> Result<String> {
        let type_str = secret_name.as_str();
        let content: SecretEventContent = self
            .fetch_account_data(base, token, uid, type_str)
            .await
            .with_context(|| format!("Cannot fetch {type_str}"))?;

        let encrypted = content
            .encrypted
            .get(key_id)
            .with_context(|| format!("{type_str} is not encrypted with key {key_id}"))?;

        let encrypted_data: AesHmacSha2EncryptedData = SecretEncryptedData::deserialize_as_aes_hmac_sha2(encrypted)
            .and_then(TryInto::try_into)
            .map_err(|e: serde_json::Error| {
                anyhow::anyhow!("Invalid encrypted payload for {type_str}: {e}")
            })?;

        let plaintext = storage_key
            .decrypt(&encrypted_data, &secret_name)
            .map_err(|e| anyhow::anyhow!("Decryption failed for {type_str}: {e}"))?;

        String::from_utf8(plaintext).context("Decrypted key is not valid UTF-8")
    }

    /// Scan to-device events in the sync body for incoming verification requests
    /// and emit a `SasInvite` signal for each new one.
    async fn check_incoming_verifications(&self, events: &[Value]) {
        for event in events {
            let event_type = event.get("type").and_then(|t| t.as_str()).unwrap_or("");
            if event_type.starts_with("m.key.verification") {
                debug!(event_type, "to-device verification event received");
            }
            if event_type != "m.key.verification.request" {
                continue;
            }
            let sender = match event.get("sender").and_then(|s| s.as_str()) {
                Some(s) => s.to_owned(),
                None => continue,
            };
            let txn_id = match event
                .get("content")
                .and_then(|c| c.get("transaction_id"))
                .and_then(|t| t.as_str())
            {
                Some(t) => t.to_owned(),
                None => continue,
            };

            if self.notified_invite.contains_key(&txn_id) {
                continue;
            }

            let uid = match UserId::parse(&sender) {
                Ok(u) => u,
                Err(_) => continue,
            };

            if let Some(req) = self.olm.get_verification_request(&uid, &txn_id) {
                self.notified_invite.insert(txn_id.clone(), ());
                let device_id = req
                    .other_device_id()
                    .map(|d| d.to_string())
                    .unwrap_or_default();
                self.emit(DaemonToUi::SasInvite {
                    pan_user: self.user_id.clone(),
                    user_id: sender,
                    device_id,
                    transaction_id: txn_id,
                })
                .await;
            }
        }
    }

    /// For outgoing requests we started, call start_sas() once the remote has
    /// accepted (request becomes ready).
    pub async fn check_pending_requests(&self) {
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let token = &self.access_token();
        let mut to_remove = Vec::new();

        for entry in self.pending_requests.iter() {
            let flow_id = entry.key().clone();
            let user_id_str = entry.value().clone();

            let uid = match UserId::parse(&user_id_str) {
                Ok(u) => u,
                Err(_) => {
                    to_remove.push(flow_id);
                    continue;
                }
            };

            let req = match self.olm.get_verification_request(&uid, &flow_id) {
                Some(r) => r,
                None => {
                    warn!(%user_id_str, %flow_id, "outgoing verification request no longer known to the OlmMachine; dropping it");
                    to_remove.push(flow_id);
                    continue;
                }
            };

            let state = req.state();
            debug!(%user_id_str, %flow_id, state = request_state_name(&state), "pending verification request");

            if req.is_done() || req.is_cancelled() {
                if let Some(info) = req.cancel_info() {
                    warn!(
                        %user_id_str,
                        %flow_id,
                        code = %info.cancel_code(),
                        reason = info.reason(),
                        by_us = info.cancelled_by_us(),
                        "outgoing verification request cancelled"
                    );
                } else {
                    info!(%user_id_str, %flow_id, "outgoing verification request done");
                }
                to_remove.push(flow_id);
                continue;
            }

            if req.is_ready() {
                info!(%user_id_str, %flow_id, "remote accepted verification; starting SAS");
                match req.start_sas().await {
                    Ok(Some((sas, outgoing))) => {
                        self.send_outgoing_verification(base, token, &outgoing).await;
                        let device_id = sas.other_device_id().to_string();
                        info!(%user_id_str, %device_id, %flow_id, "SAS started; waiting for key exchange");
                        self.active_sas
                            .insert(format!("{user_id_str}:{device_id}"), sas);
                        to_remove.push(flow_id);
                    }
                    Ok(None) => {} // not ready yet
                    Err(e) => {
                        warn!(%flow_id, "start_sas on pending request: {e}");
                        to_remove.push(flow_id);
                    }
                }
                continue;
            }

            // The remote can send `m.key.verification.ready` immediately
            // followed by its own `m.key.verification.start` (this is what
            // `accept_sas_from_device` does). If both land in the same sync
            // batch, `receive_sync_changes` processes them together and the
            // request skips straight from `Requested` to `Transitioned`
            // without ever being observably `Ready` here — `is_ready()`
            // above misses it entirely. Without this branch the pending
            // request lingers forever and the initiator never sees the Sas
            // the other side already started.
            if let VerificationRequestState::Transitioned { verification, .. } = state {
                if let Some(sas) = verification.sas_v1() {
                    let device_id = sas.other_device_id().to_string();
                    info!(%user_id_str, %device_id, %flow_id, "SAS already started by remote; adopting it");
                    // We're the recipient of their `m.key.verification.start`
                    // (we didn't call start_sas() ourselves), so we still owe
                    // them our own `m.key.verification.accept`.
                    if let Some(outgoing) = sas.accept() {
                        self.send_outgoing_verification(base, token, &outgoing).await;
                    }
                    self.active_sas.insert(format!("{user_id_str}:{device_id}"), *sas);
                    to_remove.push(flow_id);
                } else {
                    warn!(%user_id_str, %flow_id, "remote started a non-SAS verification; only SAS is supported");
                }
            }
        }

        for key in to_remove {
            self.pending_requests.remove(&key);
        }
    }

    /// Check all active SAS flows and emit SasShow / SasDone signals as state
    /// advances.
    pub async fn check_sas_states(&self) {
        let mut to_remove = Vec::new();

        for entry in self.active_sas.iter() {
            let key = entry.key().clone();
            let sas = entry.value().clone();

            if sas.is_cancelled() || sas.is_done() {
                if let Some(cancel) = sas.cancel_info() {
                    warn!(
                        flow_id = %sas.flow_id().as_str(),
                        code = %cancel.cancel_code(),
                        reason = cancel.reason(),
                        by_us = cancel.cancelled_by_us(),
                        "SAS cancelled"
                    );
                }
                info!(
                    user_id = %sas.other_user_id(),
                    device_id = %sas.other_device_id(),
                    flow_id = %sas.flow_id().as_str(),
                    cancelled = sas.is_cancelled(),
                    "SAS flow ended"
                );
                if !self.notified_done.contains_key(&key) {
                    self.notified_done.insert(key.clone(), ());
                    self.emit(DaemonToUi::SasDone {
                        pan_user: self.user_id.clone(),
                        user_id: sas.other_user_id().to_string(),
                        device_id: sas.other_device_id().to_string(),
                        transaction_id: sas.flow_id().as_str().to_owned(),
                    })
                    .await;

                    // A successful verification means we now mutually trust
                    // this device — ask it (and any other verified sessions)
                    // for cross-signing secrets we're missing, the same way
                    // Element bootstraps a freshly-verified device.
                    if !sas.is_cancelled() && sas.is_self_verification() {
                        if let Err(e) = self.request_missing_secrets().await {
                            warn!("request_missing_secrets after SAS done: {e}");
                        }
                    }
                }
                to_remove.push((key, sas.flow_id().as_str().to_owned()));
                continue;
            }

            if let Some(emojis) = sas.emoji() {
                if !self.notified_show.contains_key(&key) {
                    self.notified_show.insert(key.clone(), ());
                    info!(
                        user_id = %sas.other_user_id(),
                        device_id = %sas.other_device_id(),
                        "SAS emoji ready"
                    );
                    let emoji_vec: Vec<(String, String)> = emojis
                        .iter()
                        .map(|e| (e.symbol.to_owned(), e.description.to_owned()))
                        .collect();
                    self.emit(DaemonToUi::SasShow {
                        pan_user: self.user_id.clone(),
                        user_id: sas.other_user_id().to_string(),
                        device_id: sas.other_device_id().to_string(),
                        transaction_id: sas.flow_id().as_str().to_owned(),
                        emoji: emoji_vec,
                    })
                    .await;
                }
            }
        }

        for (key, flow_id) in to_remove {
            self.active_sas.remove(&key);
            self.notified_show.remove(&key);
            self.notified_done.remove(&key);
            self.notified_invite.remove(&flow_id);
        }
    }

    /// Ask our other sessions to gossip any cross-signing secrets (and the
    /// key-backup decryption key) this device is missing, via
    /// `m.secret.request`/`m.secret.send` to-device messages. A verified
    /// peer session answers automatically (`receive_sync_changes` already
    /// handles incoming `m.secret.request`s and queues the reply as a normal
    /// outgoing to-device request), and an incoming `m.secret.send` is
    /// imported automatically too — this call only needs to kick off the
    /// request and flush it.
    ///
    /// Returns `true` if a request was actually sent (i.e. something was
    /// missing and not already requested).
    async fn request_missing_secrets(&self) -> Result<bool> {
        let requested = self.olm.query_missing_secrets_from_other_sessions().await?;
        if requested {
            info!("requesting missing cross-signing secrets from other sessions");
            self.process_outgoing_requests().await;
        }
        Ok(requested)
    }

    /// Dispatch an `OutgoingVerificationRequest` — either a to-device message
    /// or an in-room event.
    async fn send_outgoing_verification(
        &self,
        base: &str,
        token: &str,
        req: &OutgoingVerificationRequest,
    ) {
        match req {
            OutgoingVerificationRequest::ToDevice(r) => {
                let id = r.txn_id.clone();
                if let Err(e) = self.send_to_device(base, token, r, &id).await {
                    warn!("send verification to-device: {e}");
                }
            }
            OutgoingVerificationRequest::InRoom(r) => {
                let id = r.txn_id.clone();
                if let Err(e) = self.send_room_message(base, token, r, &id).await {
                    warn!("send verification in-room: {e}");
                }
            }
        }
    }

    /// POST cross-signing signatures to the homeserver.
    async fn send_signature_upload(
        &self,
        base: &str,
        token: &str,
        req: &ruma::api::client::keys::upload_signatures::v3::Request,
        request_id: &ruma::TransactionId,
    ) -> Result<()> {
        let body = serde_json::to_value(&req.signed_keys)?;
        self.http_client
            .post(format!("{base}/_matrix/client/v3/keys/signatures/upload"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?;

        let ruma_resp = SignatureUploadResponse::new();
        self.olm
            .mark_request_as_sent(request_id, AnyIncomingResponse::SignatureUpload(&ruma_resp))
            .await
            .context("mark signature_upload sent")
    }

    /// PUT an in-room event (used for in-room verification messages).
    async fn send_room_message(
        &self,
        base: &str,
        token: &str,
        req: &RoomMessageRequest,
        request_id: &ruma::TransactionId,
    ) -> Result<()> {
        let event_type = req.content.event_type();
        let txn_id = req.txn_id.as_str();
        let room_id = &req.room_id;
        let body = serde_json::to_value(&*req.content)?;

        let resp: Value = self
            .http_client
            .put(format!(
                "{base}/_matrix/client/v3/rooms/{room_id}/send/{event_type}/{txn_id}"
            ))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .json()
            .await?;

        let event_id = resp
            .get("event_id")
            .and_then(|v| v.as_str())
            .and_then(|s| EventId::parse(s).ok())
            .unwrap_or_else(|| EventId::parse("$placeholder:placeholder.invalid").unwrap());

        let ruma_resp = RoomMessageResponse::new(event_id);
        self.olm
            .mark_request_as_sent(request_id, AnyIncomingResponse::RoomMessage(&ruma_resp))
            .await
            .context("mark room_message sent")
    }

    // -----------------------------------------------------------------------
    // Device listing (for D-Bus queries)
    // -----------------------------------------------------------------------

    /// Fetch fresh device keys for `user_id` from the homeserver right now.
    ///
    /// Called before operations that need an up-to-date device list (listing,
    /// verification) without waiting for the next sync cycle to trigger it.
    async fn refresh_device_keys(&self, uid: &UserId) {
        let base = self.server_conf.homeserver.as_str().trim_end_matches('/');
        let (txn_id, query_req) = self.olm.query_keys_for_users([uid]);
        if let Err(e) = self.send_keys_query(base, &self.access_token(), &query_req, &txn_id).await {
            warn!(%uid, "refresh_device_keys: {e}");
        }
    }

    pub async fn list_user_devices(&self, user_id: &str) -> Vec<HashMap<String, String>> {
        let uid = match UserId::parse(user_id) {
            Ok(u) => u,
            Err(_) => return Vec::new(),
        };
        self.refresh_device_keys(&uid).await;
        match self.olm.get_user_devices(&uid, None).await {
            Ok(devices) => devices
                .devices()
                .map(|d| {
                    let trust_state = match d.local_trust_state() {
                        LocalTrust::BlackListed => "blacklisted",
                        LocalTrust::Ignored => "ignored",
                        LocalTrust::Verified => "verified",
                        LocalTrust::Unset if d.is_cross_signing_trusted() => "cross-signing-verified",
                        LocalTrust::Unset => "unset",
                    };
                    HashMap::from([
                        ("user_id".into(), d.user_id().to_string()),
                        ("device_id".into(), d.device_id().to_string()),
                        (
                            "device_display_name".into(),
                            d.display_name().unwrap_or("").to_owned(),
                        ),
                        (
                            "ed25519".into(),
                            d.ed25519_key()
                                .map(|k| k.to_base64())
                                .unwrap_or_default(),
                        ),
                        ("trust_state".into(), trust_state.to_owned()),
                    ])
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Returns all devices the OlmMachine knows about across all tracked users.
    /// OlmMachine has no list-all-users API; callers should iterate per-user
    /// via `list_user_devices` or derive from the pan_users set.
    pub fn list_all_devices(&self) -> Vec<HashMap<String, String>> {
        Vec::new()
    }
}

/// Single-runner gate with a rerun flag: [`request`](Self::request) asks
/// for a pass and says whether the caller must start the runner; the runner
/// loops on [`take_pass`](Self::take_pass), then [`release`](Self::release)s
/// and [`reacquire`](Self::reacquire)s to catch a request that came in
/// between its last `take_pass` and the release.
#[derive(Default)]
struct RerunGate {
    running: AtomicBool,
    pending: AtomicBool,
}

impl RerunGate {
    /// Ask for a pass. `true`: no runner is active and the caller is now
    /// it. `false`: the active runner will make the pass.
    fn request(&self) -> bool {
        self.pending.store(true, Ordering::SeqCst);
        !self.running.swap(true, Ordering::SeqCst)
    }

    /// Runner: claim the pending pass, if any.
    fn take_pass(&self) -> bool {
        self.pending.swap(false, Ordering::SeqCst)
    }

    /// Runner: stop being the runner.
    fn release(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    /// Runner, after `release`: `true` if a pass was requested meanwhile
    /// and no other runner took it, in which case the caller is the runner
    /// again.
    fn reacquire(&self) -> bool {
        self.pending.load(Ordering::SeqCst) && !self.running.swap(true, Ordering::SeqCst)
    }
}

/// Short name of a verification request state, for logs.
fn request_state_name(state: &VerificationRequestState) -> &'static str {
    match state {
        VerificationRequestState::Created { .. } => "created",
        VerificationRequestState::Requested { .. } => "requested",
        VerificationRequestState::Ready { .. } => "ready",
        VerificationRequestState::Transitioned { .. } => "transitioned",
        VerificationRequestState::Done => "done",
        VerificationRequestState::Cancelled(_) => "cancelled",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    /// Build the minimal inbound_group_session schema that SqliteCryptoStore
    /// creates (migrations 001 + 009), then insert `sessions` rows.
    ///
    /// Each session is (session_id, room_id, sender_key_hex).  Pass `None` as
    /// sender_key_hex to simulate a pre-migration 009 legacy row.
    fn setup_crypto_db(
        path: &std::path::Path,
        sessions: &[(&str, &str, Option<&str>)],
    ) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE \"inbound_group_session\" (
                 \"session_id\" BLOB PRIMARY KEY NOT NULL,
                 \"room_id\"    BLOB NOT NULL,
                 \"backed_up\"  INTEGER NOT NULL DEFAULT 0,
                 \"data\"       BLOB NOT NULL,
                 \"sender_key\" BLOB,
                 \"sender_data_type\" INTEGER
             );",
        )
        .unwrap();
        for (sid, room, sender) in sessions {
            conn.execute(
                "INSERT INTO inbound_group_session
                 (session_id, room_id, backed_up, data, sender_key)
                 VALUES (?1, ?2, 0, X'01', ?3)",
                rusqlite::params![sid.as_bytes(), room.as_bytes(), sender.map(|s| s.as_bytes().to_vec())],
            )
            .unwrap();
        }
    }

    fn count_sessions(path: &std::path::Path) -> usize {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM inbound_group_session",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as usize
    }

    #[test]
    fn test_prune_nonexistent_path() {
        let tmp = std::env::temp_dir().join("pantalaimon_test_nonexistent_9999.db");
        let result = prune_old_inbound_sessions(&tmp.to_path_buf());
        assert_eq!(result.unwrap(), 0);
    }

    #[test]
    fn test_prune_no_table() {
        let f = NamedTempFile::new().unwrap();
        // DB exists but has no tables — should return 0, not error
        let result = prune_old_inbound_sessions(&f.path().to_path_buf());
        assert_eq!(result.unwrap(), 0);
    }

    #[test]
    fn test_prune_no_duplicates() {
        let f = NamedTempFile::new().unwrap();
        setup_crypto_db(
            f.path(),
            &[
                ("s1", "!roomA:h", Some("senderX")),
                ("s2", "!roomA:h", Some("senderY")),
                ("s3", "!roomB:h", Some("senderX")),
            ],
        );
        let deleted = prune_old_inbound_sessions(&f.path().to_path_buf()).unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(count_sessions(f.path()), 3);
    }

    #[test]
    fn test_prune_removes_duplicates() {
        let f = NamedTempFile::new().unwrap();
        // roomA+senderX: 3 sessions → keep latest (s3), delete 2
        // roomA+senderY: 1 session → untouched
        // roomB+senderX: 2 sessions → keep latest (s6), delete 1
        // roomC+NULL:    1 session → untouched (legacy, no sender_key)
        setup_crypto_db(
            f.path(),
            &[
                ("s1", "!roomA:h", Some("senderX")),
                ("s2", "!roomA:h", Some("senderX")),
                ("s3", "!roomA:h", Some("senderX")),
                ("s4", "!roomA:h", Some("senderY")),
                ("s5", "!roomB:h", Some("senderX")),
                ("s6", "!roomB:h", Some("senderX")),
                ("s7", "!roomC:h", None),
            ],
        );
        let deleted = prune_old_inbound_sessions(&f.path().to_path_buf()).unwrap();
        assert_eq!(deleted, 3, "expected 3 rows pruned");
        // 7 total - 3 deleted = 4 remaining
        assert_eq!(count_sessions(f.path()), 4);
    }

    #[test]
    fn test_prune_idempotent() {
        let f = NamedTempFile::new().unwrap();
        setup_crypto_db(
            f.path(),
            &[
                ("s1", "!roomA:h", Some("senderX")),
                ("s2", "!roomA:h", Some("senderX")),
            ],
        );
        prune_old_inbound_sessions(&f.path().to_path_buf()).unwrap();
        let second = prune_old_inbound_sessions(&f.path().to_path_buf()).unwrap();
        assert_eq!(second, 0, "second prune should find nothing to delete");
        assert_eq!(count_sessions(f.path()), 1);
    }

    #[test]
    fn rerun_gate_runs_a_pass_requested_while_running() {
        let gate = RerunGate::default();
        assert!(gate.request(), "first request starts the runner");
        assert!(gate.take_pass());
        // A batch arrives while the pass runs.
        assert!(!gate.request(), "runner already active");
        assert!(gate.take_pass(), "runner makes one more pass");
        assert!(!gate.take_pass());
        gate.release();
        assert!(!gate.reacquire(), "nothing pending");
        assert!(gate.request(), "idle again: next request starts a runner");
    }

    #[test]
    fn rerun_gate_catches_a_request_between_last_pass_and_release() {
        let gate = RerunGate::default();
        assert!(gate.request());
        assert!(gate.take_pass());
        assert!(!gate.take_pass());
        // Request lands after the runner's last check, before it releases.
        assert!(!gate.request());
        gate.release();
        assert!(gate.reacquire(), "runner takes the late request");
        assert!(gate.take_pass());
    }

    #[test]
    fn rerun_gate_reacquire_yields_to_a_new_runner() {
        let gate = RerunGate::default();
        assert!(gate.request());
        assert!(gate.take_pass());
        gate.release();
        // A new request after the release starts its own runner.
        assert!(gate.request());
        assert!(!gate.reacquire(), "old runner must not run alongside it");
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_attachment_roundtrip() {
        let plaintext = b"the quick brown fox jumps over the lazy dog";
        let (ciphertext, info) =
            PanClient::encrypt_attachment(bytes::Bytes::from_static(plaintext))
                .await
                .unwrap();

        assert_ne!(ciphertext.as_ref(), plaintext, "ciphertext must differ from plaintext");

        let recovered = PanClient::decrypt_attachment(ciphertext, info).await.unwrap();
        assert_eq!(recovered.as_ref(), plaintext);
    }

    #[tokio::test]
    async fn test_encrypt_attachment_empty() {
        let (ciphertext, info) = PanClient::encrypt_attachment(bytes::Bytes::new()).await.unwrap();
        let recovered = PanClient::decrypt_attachment(ciphertext, info).await.unwrap();
        assert!(recovered.is_empty());
    }

    #[tokio::test]
    async fn test_encrypt_attachment_different_keys_each_call() {
        let data = bytes::Bytes::from_static(b"same input");
        let (ct1, _) = PanClient::encrypt_attachment(data.clone()).await.unwrap();
        let (ct2, _) = PanClient::encrypt_attachment(data).await.unwrap();
        // Each encryption uses a fresh random IV/key so ciphertexts should differ.
        assert_ne!(ct1, ct2);
    }
}

#[cfg(test)]
mod fallback_sync_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use wiremock::{matchers::any, Mock, MockServer, ResponseTemplate};

    async fn make_client(mock: &MockServer, dir: &Path) -> Arc<PanClient> {
        // Permissive homeserver for the OlmMachine's own requests.
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"one_time_key_counts": {}, "device_keys": {}}),
            ))
            .mount(mock)
            .await;
        let conf = ServerConfig {
            name: "test".to_owned(),
            homeserver: url::Url::parse(&mock.uri()).unwrap(),
            listen_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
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
        let store = Arc::new(PanStore::new(dir).await.unwrap());
        let client = PanClient::new(
            "@alice:localhost".to_owned(),
            "DEVICE1".to_owned(),
            "tok".to_owned(),
            conf,
            store,
            dir,
            HttpClient::new(),
            None,
        )
        .await
        .unwrap();
        Arc::new(client)
    }

    fn fetched(since: Option<&str>, next_batch: &str) -> FallbackSync {
        FallbackSync {
            body: json!({"next_batch": next_batch}),
            since: since.map(str::to_owned),
            next_batch: next_batch.to_owned(),
        }
    }

    async fn saved(client: &PanClient) -> Option<String> {
        client
            .store
            .load_sync_position("test", "@alice:localhost", "DEVICE1")
            .await
            .unwrap()
            .map(|p| p.token)
    }

    fn current(client: &PanClient) -> Option<String> {
        client.sync_token.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn fallback_sync_advances_from_its_own_since() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        client.record_sync_token("s1");

        client.process_fallback_sync(fetched(Some("s1"), "fb1")).await.unwrap();
        assert_eq!(current(&client).as_deref(), Some("fb1"));
        assert_eq!(saved(&client).await.as_deref(), Some("fb1"));
    }

    /// A client sync that records a newer position while a fallback sync is
    /// processed wins: the fallback must not move the position back.
    #[tokio::test]
    async fn fallback_sync_never_moves_position_back_over_client_sync() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        client.record_sync_token("s1");

        // Fallback fetched from s1; meanwhile a client sync recorded c2.
        let sync = fetched(Some("s1"), "fb1");
        client.record_sync_token("c2");
        client.process_fallback_sync(sync).await.unwrap();

        assert_eq!(current(&client).as_deref(), Some("c2"));
        assert_eq!(saved(&client).await.as_deref(), Some("c2"), "the newer position is persisted");
    }

    /// After a restart, the keys saved with the last fallback batch still
    /// keep that batch's to-device events from the OlmMachine when a client
    /// sync replays them.
    #[tokio::test]
    async fn restored_batch_keys_drop_replayed_to_device_events() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        let event = json!({
            "sender": "@bob:localhost",
            "type": "m.room.encrypted",
            "content": {"algorithm": "m.olm.v1.curve25519-aes-sha2", "sender_key": "k",
                        "ciphertext": {"c": {"type": 1, "body": "b"}}}
        });
        let key = to_device_key(&event).unwrap();
        client
            .store
            .save_sync_position(
                "test",
                "@alice:localhost",
                "DEVICE1",
                &SyncPosition { token: "fb1".to_owned(), seen: vec![key], last_response: None },
                || true,
            )
            .await
            .unwrap();

        client.clone().start_sync().await;
        client.stop_sync();
        assert_eq!(current(&client).as_deref(), Some("fb1"));

        let mut body = json!({"next_batch": "c2", "to_device": {"events": [event.clone()]}});
        let outcome = client.process_sync_keyed(&mut body, false).await.unwrap();
        assert!(outcome.keys.is_empty(), "replayed event not fed to the OlmMachine again");
        assert_eq!(body["to_device"]["events"], json!([event]), "the client still gets it");
    }

    fn olm_event(body: &str) -> Value {
        json!({
            "sender": "@bob:localhost",
            "type": "m.room.encrypted",
            "content": {"algorithm": "m.olm.v1.curve25519-aes-sha2", "sender_key": "k",
                        "ciphertext": {"c": {"type": 1, "body": body}}}
        })
    }

    async fn saved_full(client: &PanClient) -> Option<(String, Vec<String>)> {
        client
            .store
            .load_sync_position("test", "@alice:localhost", "DEVICE1")
            .await
            .unwrap()
            .map(|p| (p.token, p.seen))
    }

    /// A client sync that fed new to-device events saves the position (the
    /// request's `since`, not the response's `next_batch`) with their keys,
    /// so a restart doesn't replay the client's last batch into the
    /// OlmMachine.
    #[tokio::test]
    async fn client_sync_with_to_device_events_saves_position_and_keys() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        let event = olm_event("b1");
        let key = to_device_key(&event).unwrap();

        client.record_client_since("c4").await;
        let body = json!({"next_batch": "c5", "to_device": {"events": [event]}});
        let (_, result) = client.process_client_sync(Some("c4".to_owned()), body).await.unwrap();
        result.unwrap();
        assert_eq!(current(&client).as_deref(), Some("c4"), "position is the acknowledged since");
        assert_eq!(saved_full(&client).await, Some(("c4".to_owned(), vec![key])));

        // A batch with nothing new is not written.
        client.record_client_since("c5").await;
        let body = json!({"next_batch": "c6", "to_device": {"events": []}});
        client.process_client_sync(Some("c5".to_owned()), body).await.unwrap().1.unwrap();
        assert_eq!(current(&client).as_deref(), Some("c5"));
        assert_eq!(saved_full(&client).await.map(|(t, _)| t).as_deref(), Some("c4"));
    }

    /// If the client disconnects, axum drops the handler future; the
    /// processing task still runs to the end, so the events are both fed and
    /// recorded, never recorded-but-lost.
    #[tokio::test]
    async fn client_sync_processing_survives_dropped_handler() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        let event = olm_event("b2");
        let key = to_device_key(&event).unwrap();

        client.record_client_since("c6").await;
        let body = json!({"next_batch": "c7", "to_device": {"events": [event]}});
        // First poll spawns the task, then the caller goes away.
        let _ = tokio::time::timeout(Duration::ZERO, client.process_client_sync(Some("c6".to_owned()), body)).await;

        let deadline = Instant::now() + Duration::from_secs(5);
        while saved_full(&client).await.is_none() {
            assert!(Instant::now() < deadline, "processing did not finish");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(saved_full(&client).await, Some(("c6".to_owned(), vec![key])));
        assert!(client.seen_to_device.lock().unwrap().contains(&to_device_key(&olm_event("b2")).unwrap()));
    }

    /// If the OlmMachine fails to take a fallback batch's to-device events,
    /// the position stays put (so the homeserver keeps them), the loop gets
    /// an error to back off on, and the retry feeds the same events again.
    #[tokio::test]
    async fn failed_receive_keeps_fallback_position_and_retries() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        client.record_sync_token("s1");
        let batch = || FallbackSync {
            body: json!({"next_batch": "fb1", "to_device": {"events": [olm_event("r1")]}}),
            since: Some("s1".to_owned()),
            next_batch: "fb1".to_owned(),
        };

        client.fail_receive_sync_changes.store(true, Ordering::SeqCst);
        assert!(client.process_fallback_sync(batch()).await.is_err());
        assert_eq!(current(&client).as_deref(), Some("s1"), "position not advanced");
        assert_eq!(saved(&client).await, None, "nothing persisted");

        client.fail_receive_sync_changes.store(false, Ordering::SeqCst);
        let mut retry = batch();
        let outcome = client.process_sync_keyed(&mut retry.body, true).await.unwrap();
        assert_eq!(outcome.keys.len(), 1, "the retried event is not dropped as seen");
        assert!(outcome.received);
    }

    async fn queued(client: &PanClient) -> usize {
        client
            .store
            .ack_and_take_client_to_device("test", "@alice:localhost", "DEVICE1", None, &[], "peek")
            .await
            .unwrap()
            .len()
    }

    /// If the fallback can't queue a batch for the client, the OlmMachine
    /// doesn't get it either, and the position stays put: the retry
    /// queues and feeds it.
    #[tokio::test]
    async fn failed_queue_keeps_fallback_position_and_retries() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        client.record_sync_token("s1");
        let batch = || FallbackSync {
            body: json!({"next_batch": "fb1", "to_device": {"events": [olm_event("q1")]}}),
            since: Some("s1".to_owned()),
            next_batch: "fb1".to_owned(),
        };

        client.fail_queue_for_client.store(true, Ordering::SeqCst);
        assert!(client.process_fallback_sync(batch()).await.is_err());
        assert_eq!(current(&client).as_deref(), Some("s1"), "position not advanced");
        assert_eq!(queued(&client).await, 0);

        client.fail_queue_for_client.store(false, Ordering::SeqCst);
        client.process_fallback_sync(batch()).await.unwrap();
        assert_eq!(current(&client).as_deref(), Some("fb1"));
        assert_eq!(queued(&client).await, 1, "the retry queued the event");
    }

    /// A batch queued before a failed receive is queued only once when the
    /// retry succeeds.
    #[tokio::test]
    async fn retry_after_failed_receive_does_not_queue_twice() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        client.record_sync_token("s1");
        let batch = || FallbackSync {
            body: json!({"next_batch": "fb1", "to_device": {"events": [olm_event("q2")]}}),
            since: Some("s1".to_owned()),
            next_batch: "fb1".to_owned(),
        };

        client.fail_receive_sync_changes.store(true, Ordering::SeqCst);
        assert!(client.process_fallback_sync(batch()).await.is_err());
        client.fail_receive_sync_changes.store(false, Ordering::SeqCst);
        client.process_fallback_sync(batch()).await.unwrap();
        assert_eq!(queued(&client).await, 1);
    }

    /// A client sync whose to-device events the OlmMachine failed to take
    /// is an error (the route doesn't hand the response to the client), and
    /// records no position.
    #[tokio::test]
    async fn failed_receive_on_client_sync_does_not_record_position() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        client.record_sync_token("s1");

        client.fail_receive_sync_changes.store(true, Ordering::SeqCst);
        let body = json!({"next_batch": "c2", "to_device": {"events": [olm_event("r2")]}});
        let (_, result) = client.process_client_sync(None, body).await.unwrap();
        assert!(result.is_err());
        assert_eq!(current(&client).as_deref(), Some("s1"));
        assert_eq!(saved(&client).await, None);
    }

    /// A crypto store that keeps rejecting to-device events fails the
    /// client's syncs only `CLIENT_RECEIVE_FAILURE_LIMIT - 1` times in a
    /// row; after that the response goes through, so room data keeps
    /// flowing. A success resets the count.
    #[tokio::test]
    async fn persistent_receive_failure_passes_client_sync_through() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        let sync = |n: u32| json!({"next_batch": format!("c{n}"), "to_device": {"events": [olm_event("p")]}});

        client.fail_receive_sync_changes.store(true, Ordering::SeqCst);
        for n in 1..CLIENT_RECEIVE_FAILURE_LIMIT {
            let (_, result) = client.process_client_sync(None, sync(n)).await.unwrap();
            assert!(result.is_err(), "failure {n} is retried");
        }
        let (body, result) = client.process_client_sync(None, sync(9)).await.unwrap();
        result.expect("passed through at the limit");
        assert_eq!(body["next_batch"], "c9");
        assert_eq!(saved(&client).await, None, "no position saved for a lost batch");

        client.fail_receive_sync_changes.store(false, Ordering::SeqCst);
        client.process_client_sync(None, sync(10)).await.unwrap().1.unwrap();
        client.fail_receive_sync_changes.store(true, Ordering::SeqCst);
        let (_, result) = client.process_client_sync(None, sync(11)).await.unwrap();
        assert!(result.is_err(), "the count restarts after a success");
    }

    /// The latest client response's keys survive a restart: after the
    /// fallback re-queues that response's events, a client syncing from its
    /// `next_batch` still acknowledges them instead of getting them again.
    #[tokio::test]
    async fn last_client_response_survives_restart() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let event = olm_event("e");
        {
            let client = make_client(&mock, dir.path()).await;
            client.record_client_since("A").await;
            let body = json!({"next_batch": "B", "to_device": {"events": [event.clone()]}});
            client.process_client_sync(Some("A".to_owned()), body).await.unwrap().1.unwrap();
        }

        // Restart; the fallback (from A) takes the same event and queues it.
        let client = make_client(&mock, dir.path()).await;
        client.clone().start_sync().await;
        client.stop_sync();
        client
            .store
            .queue_client_to_device(
                "test",
                "@alice:localhost",
                "DEVICE1",
                vec![(to_device_key(&event), event)],
                CLIENT_TO_DEVICE_QUEUE_CAP,
                || true,
            )
            .await
            .unwrap();

        let body = json!({"next_batch": "C", "to_device": {"events": []}});
        let (body, result) = client.process_client_sync(Some("B".to_owned()), body).await.unwrap();
        result.unwrap();
        assert_eq!(body["to_device"]["events"], json!([]), "already received before the restart");
    }

    /// An initial sync drops queued copies of exactly the to-device events
    /// it carried (nothing else: the rest may exist only in the queue), and
    /// remembers them, so the fallback re-queueing them before the client's
    /// next sync doesn't deliver them twice.
    #[tokio::test]
    async fn initial_sync_acknowledges_exactly_its_to_device_events() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;
        let queue = |events: Vec<Value>| {
            let client = client.clone();
            async move {
                client
                    .store
                    .queue_client_to_device(
                        "test",
                        "@alice:localhost",
                        "DEVICE1",
                        events.into_iter().map(|e| (to_device_key(&e), e)).collect(),
                        CLIENT_TO_DEVICE_QUEUE_CAP,
                        || true,
                    )
                    .await
                    .unwrap();
            }
        };
        // The fallback queued "carried" (still upstream) and "only_queued"
        // (already deleted upstream).
        queue(vec![olm_event("carried"), olm_event("only_queued")]).await;

        let initial = json!({"next_batch": "I", "rooms": {"join": {}}, "to_device": {"events": [olm_event("carried")]}});
        client.note_initial_sync(Bytes::from(serde_json::to_vec(&initial).unwrap())).await;
        // The fallback, idle after the initial sync, takes "carried" again.
        queue(vec![olm_event("carried")]).await;

        let body = json!({"next_batch": "J", "to_device": {"events": []}});
        let (body, result) = client.process_client_sync(Some("I".to_owned()), body).await.unwrap();
        result.unwrap();
        let bodies: Vec<&str> = body["to_device"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["content"]["ciphertext"]["c"]["body"].as_str().unwrap())
            .collect();
        assert_eq!(bodies, ["only_queued"], "the carried event is not delivered again; the other is kept");
    }

    /// A stopped loop (client removed or replaced) doesn't write its
    /// position after the session may have been purged.
    #[tokio::test]
    async fn stopped_fallback_sync_does_not_persist() {
        let mock = MockServer::start().await;
        let dir = tempfile::TempDir::new().unwrap();
        let client = make_client(&mock, dir.path()).await;

        client.stop_sync();
        client.process_fallback_sync(fetched(None, "fb1")).await.unwrap();
        assert_eq!(saved(&client).await, None);
    }
}
