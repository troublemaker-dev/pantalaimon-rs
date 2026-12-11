//! Access-token persistence.
//!
//! Every logged-in session has a row in the `accesstokens` table, which is
//! how sessions are enumerated at startup. Where the token itself lives
//! depends on `UseKeyring`:
//!
//! - `UseKeyring = True`: the token is in the OS keyring (Keychain on macOS,
//!   Secret Service on Linux, Credential Manager on Windows) and the DB row
//!   holds an empty string. If the keyring write fails or times out, for
//!   example on a headless Linux host with no Secret Service or a locked
//!   collection nobody unlocks, the token is written to the DB row instead
//!   so the session still survives a restart.
//! - `UseKeyring = False`: the token is in the DB row.
//!
//! [`resolve`] runs for each saved session at startup. It moves the token
//! to wherever the current setting says it belongs: into the keyring for
//! rows written before keyring support worked (or after a failed keyring
//! write), and back into the DB when `UseKeyring` has been switched off.
//!
//! An empty `token` is specific to this version: older binaries read it as
//! the token itself. Downgrading needs one start with `UseKeyring = False`
//! first, which moves every token back into the DB (see README).

use std::{
    sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use keyring_core::{CredentialStore, Entry};
use tokio::{sync::Semaphore, task::spawn_blocking};
use tracing::{debug, info, warn};

use crate::store::PanStore;

const SERVICE: &str = "pantalaimon";

/// How long one keyring call may take. A locked Secret Service collection
/// or a Keychain access prompt blocks until someone answers it, which on a
/// headless host or under a service manager is never. After this the call
/// is treated as failed and the pan.db fallback applies. The blocking
/// thread itself cannot be cancelled and is left to finish on its own.
const KEYRING_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(10)
};

/// Minimum time between attempts to open the platform store after one
/// fails, so a keyring that starts after pantalaimon is picked up without a
/// restart but a missing one is not probed on every request.
const STORE_RETRY_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(30)
};

/// Most keyring calls allowed on the blocking pool at once, per store.
const MAX_KEYRING_CALLS: usize = 2;

/// Limits how many blocking threads one secret store can tie up.
///
/// A timed-out keyring call cannot be cancelled: its thread stays blocked
/// until the keyring answers, which may be never. Without a limit, every
/// later call (each login, auto-create and token rotation) would leak one
/// more thread from the blocking pool that `PanStore` and `tokio::fs` share,
/// until database calls stopped running. So:
/// - at most [`MAX_KEYRING_CALLS`] calls run at once; others wait for a slot
///   within the same [`KEYRING_TIMEOUT`];
/// - while any timed-out call is still blocked, new calls fail at once (and
///   take the pan.db fallback) instead of starting another thread.
pub struct CallGate {
    slots: Semaphore,
    /// Timed-out calls whose thread has not returned yet.
    hung: AtomicUsize,
}

impl CallGate {
    pub const fn new() -> Self {
        Self { slots: Semaphore::const_new(MAX_KEYRING_CALLS), hung: AtomicUsize::new(0) }
    }
}

impl Default for CallGate {
    fn default() -> Self {
        Self::new()
    }
}

/// A place to keep secrets outside pan.db. The real implementation is
/// [`OsKeyring`]; tests substitute an in-memory one.
///
/// Methods are blocking (the OS backends may do D-Bus or XPC round trips,
/// or wait on an unlock prompt), so callers in this module run them on the
/// blocking thread pool under [`KEYRING_TIMEOUT`].
pub trait SecretStore: Send + Sync {
    fn set(&self, key: &str, secret: &str) -> Result<()>;
    /// `Ok(None)` when there is no entry for `key`.
    fn get(&self, key: &str) -> Result<Option<String>>;
    /// Deleting a missing entry is not an error.
    fn delete(&self, key: &str) -> Result<()>;
    /// The gate every call to this store goes through.
    fn gate(&self) -> &CallGate;
}

/// The platform credential store, via `keyring-core`.
///
/// The store is opened on first use. If that fails it is retried on a later
/// call, at most every [`STORE_RETRY_INTERVAL`], instead of failing for the
/// rest of the process as the `keyring` crate's built-in setup does.
pub struct OsKeyring {
    state: Mutex<StoreState>,
    /// Signalled when an open finishes, for callers waiting on `Opening`.
    opened: Condvar,
    open: fn() -> keyring_core::Result<Arc<CredentialStore>>,
    gate: CallGate,
}

enum StoreState {
    Unopened,
    /// A thread is opening the store. The mutex is not held while opening,
    /// since that can block (D-Bus activation that never answers).
    Opening { since: Instant },
    Open(Arc<CredentialStore>),
    Failed { at: Instant, error: String },
}

pub static OS_KEYRING: OsKeyring = OsKeyring::new(open_platform_store);

impl OsKeyring {
    const fn new(open: fn() -> keyring_core::Result<Arc<CredentialStore>>) -> Self {
        Self {
            state: Mutex::new(StoreState::Unopened),
            opened: Condvar::new(),
            open,
            gate: CallGate::new(),
        }
    }

    /// True while an open has been running for longer than
    /// [`KEYRING_TIMEOUT`], i.e. it looks hung.
    fn open_is_hung(&self) -> bool {
        matches!(&*self.lock_state(), StoreState::Opening { since } if since.elapsed() >= KEYRING_TIMEOUT)
    }

    fn store(&self) -> Result<Arc<CredentialStore>> {
        let mut state = self.lock_state();
        loop {
            match &*state {
                StoreState::Open(store) => return Ok(store.clone()),
                // Someone else is opening: wait for them (several sessions
                // resolve concurrently at startup), but not past the point
                // where the open counts as hung.
                StoreState::Opening { since } => {
                    let waited = since.elapsed();
                    if waited >= KEYRING_TIMEOUT {
                        bail!(
                            "OS keyring unavailable: opening it has not finished after {waited:.1?} \
                             and looks hung; restart pantalaimon to try again"
                        );
                    }
                    state = self
                        .opened
                        .wait_timeout(state, KEYRING_TIMEOUT - waited)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                StoreState::Failed { at, error } if at.elapsed() < STORE_RETRY_INTERVAL => {
                    bail!("OS keyring unavailable: {error}")
                }
                StoreState::Unopened | StoreState::Failed { .. } => break,
            }
        }
        *state = StoreState::Opening { since: Instant::now() };
        drop(state);

        // If this hangs, the state stays Opening for the life of the
        // process and callers report it as hung. No new open is started
        // while one is outstanding, so a hung open leaks one thread rather
        // than one per retry.
        // A panicking backend must not leave the state at Opening (which
        // would read as hung until restart); treat it as a failed open so
        // the normal retry applies.
        let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(self.open))
            .unwrap_or_else(|_| {
                Err(keyring_core::Error::PlatformFailure("opening the store panicked".into()))
            });

        let mut state = self.lock_state();
        let result = match opened {
            Ok(store) => {
                *state = StoreState::Open(store.clone());
                Ok(store)
            }
            Err(e) => {
                let error = e.to_string();
                *state = StoreState::Failed { at: Instant::now(), error: error.clone() };
                Err(anyhow::anyhow!("OS keyring unavailable: {error}"))
            }
        };
        drop(state);
        self.opened.notify_all();
        result
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, StoreState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn entry(&self, key: &str) -> Result<Entry> {
        Ok(Entry::new_in_store(&self.store()?, SERVICE, key)?)
    }
}

/// The same per-platform choice keyring 4's `v1` feature makes. The store
/// crates are target-specific dependencies in Cargo.toml.
#[allow(unreachable_code)]
fn open_platform_store() -> keyring_core::Result<Arc<CredentialStore>> {
    #[cfg(target_os = "macos")]
    return Ok(apple_native_keyring_store::keychain::Store::new()?);

    #[cfg(target_os = "windows")]
    return Ok(windows_native_keyring_store::Store::new()?);

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "android"))))]
    return Ok(zbus_secret_service_keyring_store::Store::new()?);

    Err(keyring_core::Error::Invalid(
        "platform".to_owned(),
        "no OS keyring support on this platform".to_owned(),
    ))
}

impl SecretStore for OsKeyring {
    fn set(&self, key: &str, secret: &str) -> Result<()> {
        self.entry(key)?.set_password(secret)?;
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<String>> {
        match self.entry(key)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        match self.entry(key)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn gate(&self) -> &CallGate {
        &self.gate
    }
}

/// Open the OS keyring once at startup, so a missing or locked keyring is
/// reported in one clear line instead of only per session.
pub async fn check_os_keyring() {
    match run_blocking(&OS_KEYRING.gate, || OS_KEYRING.store().map(|_| ())).await {
        Ok(()) => info!("OS keyring available"),
        Err(e) if OS_KEYRING.open_is_hung() => warn!(
            "{e:#}. Opening the OS keyring is not responding, so keyring access is \
             off until it does; access tokens are kept in pan.db meanwhile. Restart \
             pantalaimon if it stays stuck."
        ),
        Err(e) => warn!(
            "{e:#}. Access tokens will be kept in pan.db until the keyring can be \
             opened (retried every {}s); restart pantalaimon to move them into it.",
            STORE_RETRY_INTERVAL.as_secs()
        ),
    }
}

fn entry_key(user_id: &str, device_id: &str) -> String {
    format!("{user_id}:{device_id}")
}

/// A keyring call that was started but did not finish within
/// [`KEYRING_TIMEOUT`]. Unlike the other failures, its effect may still
/// happen later (a write landing after all).
#[derive(Debug)]
struct KeyringTimedOut;

impl std::fmt::Display for KeyringTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "keyring did not respond within {KEYRING_TIMEOUT:?} (locked, or waiting on an unlock prompt?)"
        )
    }
}

impl std::error::Error for KeyringTimedOut {}

/// Run a blocking keyring call on the blocking pool through `gate`, giving
/// up after [`KEYRING_TIMEOUT`] (waiting for a slot included).
async fn run_blocking<T, F>(gate: &'static CallGate, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    const RUNNING: u8 = 0;
    const DONE: u8 = 1;
    const ABANDONED: u8 = 2;

    if gate.hung.load(Ordering::Acquire) > 0 {
        bail!("an earlier keyring call is still not responding (locked, or waiting on an unlock prompt?)");
    }
    let deadline = tokio::time::Instant::now() + KEYRING_TIMEOUT;
    let Ok(permit) = tokio::time::timeout_at(deadline, gate.slots.acquire()).await else {
        bail!("keyring busy: no free slot within {KEYRING_TIMEOUT:?}");
    };
    let permit = permit.context("keyring gate closed")?;

    /// Marks the call abandoned if the async side stops waiting for any
    /// reason: timeout, or the caller's future being dropped (client
    /// disconnect cancels the handler). Either way the thread may still be
    /// blocked, so it must count as hung until it returns.
    struct AbandonOnDrop {
        state: Arc<AtomicU8>,
        gate: &'static CallGate,
    }
    impl Drop for AbandonOnDrop {
        fn drop(&mut self) {
            // Normal completion: nothing to do (and no transient bump that
            // could make a concurrent call fail fast).
            if self.state.load(Ordering::Acquire) == DONE {
                return;
            }
            self.gate.hung.fetch_add(1, Ordering::AcqRel);
            if self
                .state
                .compare_exchange(RUNNING, ABANDONED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                // Already finished; the thread will not decrement.
                self.gate.hung.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    let state = Arc::new(AtomicU8::new(RUNNING));
    let task_state = state.clone();
    /// Runs when the blocking call ends, by return or by panic: frees the
    /// slot (only now, so hung calls keep holding theirs) and, if the async
    /// side gave up on the call, takes it off the hung count.
    struct FinishOnDrop {
        state: Arc<AtomicU8>,
        gate: &'static CallGate,
        _permit: tokio::sync::SemaphorePermit<'static>,
    }
    impl Drop for FinishOnDrop {
        fn drop(&mut self) {
            if self.state.swap(DONE, Ordering::AcqRel) == ABANDONED {
                self.gate.hung.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    let finish = FinishOnDrop { state: task_state, gate, _permit: permit };
    let task = spawn_blocking(move || {
        let _finish = finish;
        f()
    });

    let _abandon = AbandonOnDrop { state: state.clone(), gate };
    match tokio::time::timeout_at(deadline, task).await {
        Ok(joined) => joined.context("keyring task panicked")?,
        Err(_) => Err(anyhow::Error::new(KeyringTimedOut)),
    }
}

async fn ks_set(ks: &'static dyn SecretStore, key: String, secret: String) -> Result<()> {
    run_blocking(ks.gate(), move || ks.set(&key, &secret)).await
}

async fn ks_get(ks: &'static dyn SecretStore, key: String) -> Result<Option<String>> {
    run_blocking(ks.gate(), move || ks.get(&key)).await
}

async fn ks_delete(ks: &'static dyn SecretStore, key: String) -> Result<()> {
    run_blocking(ks.gate(), move || ks.delete(&key)).await
}

/// Record that the keyring may hold a token pan.db no longer points at, so
/// it is deleted at startup or when the session is removed.
async fn note_keyring_copy(store: &PanStore, user_id: &str, device_id: &str) {
    if let Err(e) = store.add_pending_keyring_delete(user_id, device_id).await {
        warn!(%user_id, %device_id, "Failed to record keyring entry to clean up: {e:#}");
    }
}

/// Retry keyring deletes that failed when their session was removed (see
/// [`delete`]). Run once at startup.
pub async fn retry_pending_deletes(store: &PanStore, ks: &'static dyn SecretStore) {
    let pending = match store.load_pending_keyring_deletes().await {
        Ok(p) => p,
        Err(e) => {
            warn!("load_pending_keyring_deletes: {e:#}");
            return;
        }
    };
    for (user_id, device_id) in pending {
        match store.load_access_token(&user_id, &device_id).await {
            // Saved again since (re-login): the entry is live now.
            Ok(Some(t)) if t.is_empty() => {
                let _ = store.remove_pending_keyring_delete(&user_id, &device_id).await;
                continue;
            }
            Ok(_) => {}
            // Can't tell whether the entry is live; try again next start.
            Err(e) => {
                warn!(%user_id, %device_id, "Skipping pending keyring delete: {e:#}");
                continue;
            }
        }
        match ks_delete(ks, entry_key(&user_id, &device_id)).await {
            Ok(()) => {
                info!(%user_id, %device_id, "Deleted keyring entry of a removed session");
                if let Err(e) = store.remove_pending_keyring_delete(&user_id, &device_id).await {
                    warn!(%user_id, %device_id, "Failed to clear pending keyring delete: {e:#}");
                }
            }
            Err(e) => warn!(
                %user_id, %device_id,
                "Keyring entry of a removed session still could not be deleted: {e:#}"
            ),
        }
    }
}

/// Persist a newly issued access token for `(user_id, device_id)`.
pub async fn save(
    store: &PanStore,
    ks: &'static dyn SecretStore,
    use_keyring: bool,
    user_id: &str,
    device_id: &str,
    token: &str,
) -> Result<()> {
    // If the token being replaced is in the keyring and this write fails,
    // that old copy stays there with nothing pointing at it.
    let replacing_keyring_token =
        store.load_access_token(user_id, device_id).await.ok().flatten().as_deref() == Some("");
    let db_value = if use_keyring {
        match ks_set(ks, entry_key(user_id, device_id), token.to_owned()).await {
            Ok(()) => {
                // The entry holds a live token again; a deletion still
                // pending from an earlier logout must not remove it.
                if let Err(e) = store.remove_pending_keyring_delete(user_id, device_id).await {
                    warn!(%user_id, %device_id, "Failed to clear pending keyring delete: {e:#}");
                }
                ""
            }
            Err(e) => {
                warn!(
                    %user_id, %device_id,
                    "Keyring write failed, storing access token in pan.db instead: {e:#}"
                );
                // A write that timed out may still land; remember that the
                // keyring may hold a copy, so removing the session cleans
                // it up (and retries if that fails).
                if replacing_keyring_token || e.downcast_ref::<KeyringTimedOut>().is_some() {
                    note_keyring_copy(store, user_id, device_id).await;
                }
                token
            }
        }
    } else {
        // UseKeyring off, but the token being replaced is in the keyring
        // (it couldn't be moved out at startup): that copy is orphaned now.
        if replacing_keyring_token {
            note_keyring_copy(store, user_id, device_id).await;
        }
        token
    };
    store.save_access_token(user_id, device_id, db_value).await
}

/// Return the access token for a saved session, migrating it between pan.db
/// and the keyring if it is not where `use_keyring` says it should be.
///
/// `db_token` is the value of the session's `accesstokens` row. Returns
/// `None` when the token cannot be found, and the caller skips the session.
/// That is not fatal: the Matrix client still holds the token, and its next
/// request through pantalaimon re-creates the session via `whoami`
/// (`ProxyDaemon::resolve_client`), saving the token again. The DB row is
/// left in place so a later restart can also find it once the keyring is
/// reachable.
pub async fn resolve(
    store: &PanStore,
    ks: &'static dyn SecretStore,
    use_keyring: bool,
    user_id: &str,
    device_id: &str,
    db_token: &str,
) -> Option<String> {
    let key = entry_key(user_id, device_id);

    match (use_keyring, db_token.is_empty()) {
        // Token in the DB but should be in the keyring: a row from before
        // keyring support worked, or an earlier keyring write failed.
        (true, false) => {
            match ks_set(ks, key, db_token.to_owned()).await {
                Ok(()) => match store.save_access_token(user_id, device_id, "").await {
                    Ok(()) => info!(%user_id, %device_id, "Moved access token from pan.db into the keyring"),
                    Err(e) => warn!(
                        %user_id, %device_id,
                        "Copied access token to the keyring but could not clear it from pan.db: {e:#}"
                    ),
                },
                Err(e) => {
                    warn!(
                        %user_id, %device_id,
                        "Keyring unavailable, keeping access token in pan.db: {e:#}"
                    );
                    // A timed-out write may land later (as in `save`).
                    if e.downcast_ref::<KeyringTimedOut>().is_some() {
                        note_keyring_copy(store, user_id, device_id).await;
                    }
                }
            }
            Some(db_token.to_owned())
        }

        (true, true) => match ks_get(ks, key).await {
            Ok(Some(token)) => Some(token),
            Ok(None) => {
                warn!(
                    %user_id, %device_id,
                    "No access token in the keyring for this session; skipping it until the client's next request"
                );
                None
            }
            Err(e) => {
                warn!(
                    %user_id, %device_id,
                    "Cannot read access token from the keyring; skipping session until the client's next request: {e:#}"
                );
                None
            }
        },

        (false, false) => Some(db_token.to_owned()),

        // UseKeyring was switched off, but the token is still in the keyring.
        (false, true) => match ks_get(ks, key.clone()).await {
            Ok(Some(token)) => {
                if let Err(e) = store.save_access_token(user_id, device_id, &token).await {
                    warn!(%user_id, %device_id, "Could not move access token into pan.db: {e:#}");
                    return Some(token);
                }
                if let Err(e) = ks_delete(ks, key).await {
                    warn!(%user_id, %device_id, "Moved access token into pan.db but could not delete the keyring entry yet; retrying at next start: {e:#}");
                    note_keyring_copy(store, user_id, device_id).await;
                }
                info!(%user_id, %device_id, "Moved access token from the keyring into pan.db (UseKeyring = False)");
                Some(token)
            }
            Ok(None) => {
                warn!(
                    %user_id, %device_id,
                    "Session has no access token in pan.db or the keyring; skipping it until the client's next request"
                );
                None
            }
            Err(e) => {
                warn!(
                    %user_id, %device_id,
                    "Session's access token is in the keyring (UseKeyring was on) but the keyring is unavailable; skipping session until the client's next request: {e:#}"
                );
                None
            }
        },
    }
}

/// Forget the access token for `(user_id, device_id)`: the DB row and any
/// keyring entry.
///
/// The keyring entry is deleted if the token is there (empty DB token) or
/// may be there (a keyring write for it timed out and could have landed
/// later; [`save`] records that in `pendingkeyringdeletes`). If that delete
/// fails it is kept in `pendingkeyringdeletes` and retried at startup.
/// Otherwise, with `UseKeyring` on, a delete is still attempted but its
/// failure is only logged at debug level: the usual reason the token was in
/// the DB is a missing Secret Service, and queueing those would pile up.
///
/// Keyring failures are not returned: the session is gone from pan.db
/// either way, so it will not be restored.
pub async fn delete(
    store: &PanStore,
    ks: &'static dyn SecretStore,
    use_keyring: bool,
    user_id: &str,
    device_id: &str,
) -> Result<()> {
    let in_keyring = store.load_access_token(user_id, device_id).await?.as_deref() == Some("");
    let maybe_in_keyring = store
        .load_pending_keyring_deletes()
        .await
        .map(|p| p.iter().any(|(u, d)| u == user_id && d == device_id))
        .unwrap_or(true);

    store.delete_access_token(user_id, device_id).await?;

    if !(in_keyring || maybe_in_keyring || use_keyring) {
        return Ok(());
    }
    match ks_delete(ks, entry_key(user_id, device_id)).await {
        Ok(()) => {
            if maybe_in_keyring {
                if let Err(e) = store.remove_pending_keyring_delete(user_id, device_id).await {
                    warn!(%user_id, %device_id, "Failed to clear pending keyring delete: {e:#}");
                }
            }
        }
        Err(e) if in_keyring || maybe_in_keyring => {
            warn!(
                %user_id, %device_id,
                "Session removed, but its keyring entry could not be deleted yet; \
                 retrying at next start: {e:#}"
            );
            // The row was the only record of the entry; keep one so the
            // token doesn't stay in the keyring forever.
            if let Err(e) = store.add_pending_keyring_delete(user_id, device_id).await {
                warn!(%user_id, %device_id, "Failed to record pending keyring delete: {e:#}");
            }
        }
        Err(e) => debug!(%user_id, %device_id, "No keyring entry removed: {e:#}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use super::*;

    /// In-memory keyring. `fail = true` makes every call error, like a host
    /// with no Secret Service.
    #[derive(Default)]
    struct FakeKeyring {
        entries: Mutex<HashMap<String, String>>,
        fail: bool,
        /// Block every call this long, like an unanswered unlock prompt.
        hang: Option<Duration>,
        /// Calls that reached the store (i.e. got a blocking thread).
        calls: AtomicUsize,
        /// Panic in the next call, like a buggy keyring backend.
        panic_next: std::sync::atomic::AtomicBool,
        /// Panic in the next call once its hang is over.
        panic_after_hang: std::sync::atomic::AtomicBool,
        /// Make `delete` fail (other calls work).
        fail_delete: std::sync::atomic::AtomicBool,
        gate: CallGate,
    }

    impl FakeKeyring {
        fn leak(fail: bool) -> &'static FakeKeyring {
            Box::leak(Box::new(FakeKeyring { fail, ..Default::default() }))
        }

        /// A keyring whose calls outlast `KEYRING_TIMEOUT`.
        fn leak_hanging() -> &'static FakeKeyring {
            Box::leak(Box::new(FakeKeyring {
                hang: Some(KEYRING_TIMEOUT * 3),
                ..Default::default()
            }))
        }

        fn entry(&self, user_id: &str, device_id: &str) -> Option<String> {
            self.entries.lock().unwrap().get(&entry_key(user_id, device_id)).cloned()
        }

        fn check(&self) -> Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.panic_next.swap(false, Ordering::SeqCst) {
                panic!("keyring backend panicked");
            }
            if let Some(hang) = self.hang {
                std::thread::sleep(hang);
                if self.panic_after_hang.swap(false, Ordering::SeqCst) {
                    panic!("keyring backend panicked after hanging");
                }
            }
            if self.fail {
                anyhow::bail!("no keyring available");
            }
            Ok(())
        }
    }

    impl SecretStore for FakeKeyring {
        fn set(&self, key: &str, secret: &str) -> Result<()> {
            self.check()?;
            self.entries.lock().unwrap().insert(key.to_owned(), secret.to_owned());
            Ok(())
        }

        fn get(&self, key: &str) -> Result<Option<String>> {
            self.check()?;
            Ok(self.entries.lock().unwrap().get(key).cloned())
        }

        fn delete(&self, key: &str) -> Result<()> {
            self.check()?;
            if self.fail_delete.load(Ordering::SeqCst) {
                anyhow::bail!("keyring delete failed");
            }
            self.entries.lock().unwrap().remove(key);
            Ok(())
        }

        fn gate(&self) -> &CallGate {
            &self.gate
        }
    }

    const U: &str = "@alice:localhost";
    const D: &str = "DEVICE1";

    async fn make_store() -> (PanStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = PanStore::new(dir.path()).await.unwrap();
        (store, dir)
    }

    async fn db_token(store: &PanStore) -> Option<String> {
        store.load_access_token(U, D).await.unwrap()
    }

    #[tokio::test]
    async fn save_with_keyring_keeps_token_out_of_db() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some(""));
        assert_eq!(ks.entry(U, D).as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn save_falls_back_to_db_when_keyring_fails() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(true);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn save_without_keyring_writes_db_only() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, false, U, D, "tok").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some("tok"));
        assert_eq!(ks.entry(U, D), None);
    }

    #[tokio::test]
    async fn resolve_moves_db_token_into_keyring() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        store.save_access_token(U, D, "tok").await.unwrap();
        let got = resolve(&store, ks, true, U, D, "tok").await;
        assert_eq!(got.as_deref(), Some("tok"));
        assert_eq!(db_token(&store).await.as_deref(), Some(""));
        assert_eq!(ks.entry(U, D).as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn resolve_keeps_db_token_when_keyring_fails() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(true);
        store.save_access_token(U, D, "tok").await.unwrap();
        let got = resolve(&store, ks, true, U, D, "tok").await;
        assert_eq!(got.as_deref(), Some("tok"));
        assert_eq!(db_token(&store).await.as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn resolve_reads_token_from_keyring() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        let got = resolve(&store, ks, true, U, D, "").await;
        assert_eq!(got.as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn resolve_skips_session_missing_from_keyring_but_keeps_row() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        store.save_access_token(U, D, "").await.unwrap();
        assert_eq!(resolve(&store, ks, true, U, D, "").await, None);
        assert_eq!(db_token(&store).await.as_deref(), Some(""));
    }

    #[tokio::test]
    async fn resolve_moves_keyring_token_into_db_when_keyring_disabled() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        let got = resolve(&store, ks, false, U, D, "").await;
        assert_eq!(got.as_deref(), Some("tok"));
        assert_eq!(db_token(&store).await.as_deref(), Some("tok"));
        assert_eq!(ks.entry(U, D), None);
    }

    #[tokio::test]
    async fn resolve_without_keyring_returns_db_token() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(true);
        let got = resolve(&store, ks, false, U, D, "tok").await;
        assert_eq!(got.as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn delete_removes_db_row_and_keyring_entry() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        delete(&store, ks, true, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
        assert_eq!(ks.entry(U, D), None);
    }

    #[tokio::test]
    async fn delete_clears_keyring_entry_after_keyring_disabled() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        // UseKeyring now off, but the row still says the token is in the keyring.
        delete(&store, ks, false, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
        assert_eq!(ks.entry(U, D), None);
    }

    #[tokio::test]
    async fn delete_without_keyring_does_not_touch_keyring() {
        let (store, _dir) = make_store().await;
        // A failing keyring proves it is never called.
        let ks = FakeKeyring::leak(true);
        save(&store, ks, false, U, D, "tok").await.unwrap();
        delete(&store, ks, false, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
    }

    #[tokio::test]
    async fn delete_after_keyring_fallback_succeeds_without_keyring() {
        let (store, _dir) = make_store().await;
        // UseKeyring = True but no keyring: token falls back to pan.db.
        let ks = FakeKeyring::leak(true);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        delete(&store, ks, true, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
    }

    #[tokio::test]
    async fn delete_removes_keyring_copy_left_by_timed_out_write() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        // save() fell back to pan.db after a timeout, but the keyring write
        // went through later: both hold the token.
        store.save_access_token(U, D, "tok").await.unwrap();
        ks.set(&entry_key(U, D), "tok").unwrap();
        delete(&store, ks, true, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
        assert_eq!(ks.entry(U, D), None);
    }

    #[tokio::test]
    async fn delete_succeeds_when_keyring_delete_fails() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        let failing = FakeKeyring::leak(true);
        delete(&store, failing, true, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
    }

    #[tokio::test]
    async fn save_falls_back_to_db_when_keyring_hangs() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak_hanging();
        save(&store, ks, true, U, D, "tok").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some("tok"));
    }

    #[tokio::test]
    async fn resolve_keeps_db_token_when_keyring_hangs() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak_hanging();
        store.save_access_token(U, D, "tok").await.unwrap();
        let got = resolve(&store, ks, true, U, D, "tok").await;
        assert_eq!(got.as_deref(), Some("tok"));
        assert_eq!(db_token(&store).await.as_deref(), Some("tok"));
    }

    /// A keyring that hangs on every call must not take one blocking thread
    /// per call: after the first timeout, calls fail fast (pan.db fallback)
    /// until the hung thread returns, then go through again.
    #[tokio::test(flavor = "multi_thread")]
    async fn hung_keyring_calls_do_not_leak_threads() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak_hanging();
        let store = &store;

        let saves = (0..20).map(|i| async move {
            let device = format!("DEV{i}");
            save(store, ks, true, U, &device, "tok").await.unwrap();
        });
        futures_util::future::join_all(saves).await;
        // One more round after the first calls timed out: all fail fast.
        let started = Instant::now();
        for i in 0..20 {
            save(store, ks, true, U, &format!("LATE{i}"), "tok").await.unwrap();
        }
        assert!(started.elapsed() < KEYRING_TIMEOUT, "calls did not fail fast");
        assert!(ks.calls.load(Ordering::SeqCst) <= MAX_KEYRING_CALLS);
        // Every token fell back to pan.db.
        for i in 0..20 {
            let t = store.load_access_token(U, &format!("DEV{i}")).await.unwrap();
            assert_eq!(t.as_deref(), Some("tok"));
        }

        // Once the hung threads return, the gate reopens.
        tokio::time::sleep(KEYRING_TIMEOUT * 3).await;
        assert_eq!(ks.gate.hung.load(Ordering::SeqCst), 0);
        let before = ks.calls.load(Ordering::SeqCst);
        save(store, ks, true, U, "AFTER", "tok").await.unwrap();
        assert_eq!(ks.calls.load(Ordering::SeqCst), before + 1);
    }

    /// A keyring call that panics must not leave the gate thinking a call is
    /// still stuck (which would send every later token to pan.db).
    #[tokio::test]
    async fn panicking_keyring_call_does_not_wedge_gate() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        ks.panic_next.store(true, Ordering::SeqCst);
        save(&store, ks, true, U, D, "first").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some("first"));
        assert_eq!(ks.gate.hung.load(Ordering::SeqCst), 0);

        save(&store, ks, true, U, D, "second").await.unwrap();
        assert_eq!(ks.entry(U, D).as_deref(), Some("second"));
        assert_eq!(db_token(&store).await.as_deref(), Some(""));
    }

    /// A call that times out and then panics must still leave the hung
    /// count, or every later call would fail fast until restart.
    #[tokio::test(flavor = "multi_thread")]
    async fn hung_call_that_panics_reopens_gate() {
        let (store, _dir) = make_store().await;
        let ks: &'static FakeKeyring = Box::leak(Box::new(FakeKeyring {
            hang: Some(KEYRING_TIMEOUT * 2),
            ..Default::default()
        }));
        ks.panic_after_hang.store(true, Ordering::SeqCst);
        save(&store, ks, true, U, D, "first").await.unwrap();
        assert_eq!(ks.gate.hung.load(Ordering::SeqCst), 1);

        tokio::time::sleep(KEYRING_TIMEOUT * 2).await;
        assert_eq!(ks.gate.hung.load(Ordering::SeqCst), 0);
    }

    /// A caller that stops waiting before the timeout (its future dropped,
    /// e.g. the HTTP client disconnected) still leaves the call counted as
    /// hung, so later calls fail fast instead of racing the stuck one.
    #[tokio::test(flavor = "multi_thread")]
    async fn cancelled_keyring_call_counts_as_hung() {
        let (store, _dir) = make_store().await;
        // Hang far longer than the elapsed bound below, so the bound can be
        // loose enough for slow CI disks and still catch a wait on this call.
        let ks: &'static FakeKeyring = Box::leak(Box::new(FakeKeyring {
            hang: Some(KEYRING_TIMEOUT * 10),
            ..Default::default()
        }));
        let cancelled =
            tokio::time::timeout(KEYRING_TIMEOUT / 4, save(&store, ks, true, U, D, "old")).await;
        assert!(cancelled.is_err(), "save should still be running");
        assert_eq!(ks.gate.hung.load(Ordering::SeqCst), 1);

        let started = Instant::now();
        save(&store, ks, true, U, D, "new").await.unwrap();
        // The second save never reached the keyring: that is the fail-fast
        // proof. The elapsed check only rules out waiting on the hung call
        // (which would take most of its 10x hang). It also times the pan.db
        // writes (pending-delete note and fallback token), which took over
        // KEYRING_TIMEOUT on a CI runner, so it allows 5x.
        assert_eq!(ks.calls.load(Ordering::SeqCst), 1, "second save reached the keyring");
        assert!(started.elapsed() < KEYRING_TIMEOUT * 5, "did not fail fast");
        assert_eq!(db_token(&store).await.as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn resolve_skips_session_when_keyring_hangs() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak_hanging();
        store.save_access_token(U, D, "").await.unwrap();
        let started = Instant::now();
        assert_eq!(resolve(&store, ks, true, U, D, "").await, None);
        assert!(started.elapsed() < KEYRING_TIMEOUT * 2, "resolve waited for the hung call");
        assert_eq!(db_token(&store).await.as_deref(), Some(""));
    }

    /// A backend that panics while opening is treated as a failed open and
    /// retried, not reported as hung until restart.
    #[test]
    fn os_keyring_recovers_from_panicking_open() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static OPENS: AtomicUsize = AtomicUsize::new(0);

        fn open() -> keyring_core::Result<Arc<CredentialStore>> {
            if OPENS.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("backend bug");
            }
            Ok(keyring_core::mock::Store::new()?)
        }

        let ks = OsKeyring::new(open);
        let err = ks.set("k", "v").unwrap_err().to_string();
        assert!(err.contains("panicked"), "{err}");
        assert!(!ks.open_is_hung());

        std::thread::sleep(STORE_RETRY_INTERVAL * 2);
        ks.set("k", "v").unwrap();
        assert_eq!(OPENS.load(Ordering::SeqCst), 2);
    }

    /// A keyring delete that fails when a session is removed is retried at
    /// the next start, so the token doesn't stay in the keyring.
    #[tokio::test]
    async fn failed_keyring_delete_is_retried() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();

        let failing: &'static FakeKeyring = FakeKeyring::leak(true);
        failing.entries.lock().unwrap().insert(entry_key(U, D), "tok".into());
        delete(&store, failing, true, U, D).await.unwrap();
        assert_eq!(failing.entry(U, D).as_deref(), Some("tok"));
        assert_eq!(store.load_pending_keyring_deletes().await.unwrap().len(), 1);

        // Next start, keyring working.
        let working: &'static FakeKeyring = FakeKeyring::leak(false);
        working.entries.lock().unwrap().insert(entry_key(U, D), "tok".into());
        retry_pending_deletes(&store, working).await;
        assert_eq!(working.entry(U, D), None);
        assert!(store.load_pending_keyring_deletes().await.unwrap().is_empty());
    }

    /// A failed keyring delete for a pan.db session with no timed-out write
    /// (keyring simply unavailable) is not queued: on hosts without a
    /// Secret Service that would add a row per logout, retried forever.
    #[tokio::test]
    async fn failed_delete_of_db_session_is_not_queued() {
        let (store, _dir) = make_store().await;
        let failing = FakeKeyring::leak(true);
        save(&store, failing, true, U, D, "tok").await.unwrap();
        delete(&store, failing, true, U, D).await.unwrap();
        assert!(store.load_pending_keyring_deletes().await.unwrap().is_empty());
    }

    /// A save whose keyring write timed out may leave a copy later; if
    /// removing the session can't delete it, the delete is retried.
    #[tokio::test]
    async fn timed_out_write_copy_is_queued_until_deleted() {
        let (store, _dir) = make_store().await;
        let hanging = FakeKeyring::leak_hanging();
        save(&store, hanging, true, U, D, "tok").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some("tok"));
        assert_eq!(store.load_pending_keyring_deletes().await.unwrap().len(), 1);

        let failing = FakeKeyring::leak(true);
        delete(&store, failing, true, U, D).await.unwrap();
        assert_eq!(store.load_pending_keyring_deletes().await.unwrap().len(), 1);

        let working = FakeKeyring::leak(false);
        working.entries.lock().unwrap().insert(entry_key(U, D), "tok".into());
        retry_pending_deletes(&store, working).await;
        assert_eq!(working.entry(U, D), None);
        assert!(store.load_pending_keyring_deletes().await.unwrap().is_empty());
    }

    /// UseKeyring switched off and the keyring entry can't be deleted after
    /// moving the token into pan.db: the copy is recorded and removed later,
    /// even though the keyring is no longer in use.
    #[tokio::test]
    async fn keyring_copy_left_by_disabling_keyring_is_cleaned_up() {
        let (store, _dir) = make_store().await;
        store.save_access_token(U, D, "").await.unwrap();
        let ks = FakeKeyring::leak(false);
        ks.fail_delete.store(true, Ordering::SeqCst);
        ks.entries.lock().unwrap().insert(entry_key(U, D), "tok".into());
        assert_eq!(resolve(&store, ks, false, U, D, "").await.as_deref(), Some("tok"));
        assert_eq!(store.load_pending_keyring_deletes().await.unwrap().len(), 1);

        // Session removed later, keyring still off: the copy is deleted.
        let working = FakeKeyring::leak(false);
        working.entries.lock().unwrap().insert(entry_key(U, D), "tok".into());
        delete(&store, working, false, U, D).await.unwrap();
        assert_eq!(working.entry(U, D), None);
        assert!(store.load_pending_keyring_deletes().await.unwrap().is_empty());
    }

    /// Moving a pan.db token into the keyring times out: the write may land
    /// later, so it is recorded for cleanup like a timed-out `save`.
    #[tokio::test]
    async fn timed_out_migration_into_keyring_is_recorded() {
        let (store, _dir) = make_store().await;
        store.save_access_token(U, D, "tok").await.unwrap();
        let hanging = FakeKeyring::leak_hanging();
        assert_eq!(resolve(&store, hanging, true, U, D, "tok").await.as_deref(), Some("tok"));
        assert_eq!(store.load_pending_keyring_deletes().await.unwrap().len(), 1);
    }

    /// Replacing a keyring-held token when the keyring write fails leaves
    /// the old copy behind; it is recorded for cleanup.
    #[tokio::test]
    async fn failed_save_over_keyring_token_records_old_copy() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "old").await.unwrap();
        let failing = FakeKeyring::leak(true);
        save(&store, failing, true, U, D, "new").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some("new"));
        assert_eq!(store.load_pending_keyring_deletes().await.unwrap().len(), 1);
    }

    /// UseKeyring off, replacing a token still held in the keyring: the old
    /// keyring copy is recorded for cleanup.
    #[tokio::test]
    async fn save_without_keyring_over_keyring_token_records_old_copy() {
        let (store, _dir) = make_store().await;
        store.save_access_token(U, D, "").await.unwrap();
        let ks = FakeKeyring::leak(false);
        save(&store, ks, false, U, D, "new").await.unwrap();
        assert_eq!(db_token(&store).await.as_deref(), Some("new"));
        assert_eq!(store.load_pending_keyring_deletes().await.unwrap().len(), 1);
    }

    /// A pending delete must not remove a token saved again since.
    #[tokio::test]
    async fn pending_delete_cleared_by_new_save() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        store.add_pending_keyring_delete(U, D).await.unwrap();
        save(&store, ks, true, U, D, "new").await.unwrap();
        retry_pending_deletes(&store, ks).await;
        assert_eq!(ks.entry(U, D).as_deref(), Some("new"));
    }

    #[test]
    fn os_keyring_retries_store_open_after_interval() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static OPENS: AtomicUsize = AtomicUsize::new(0);

        // Fails the first time, like a Secret Service that is not up yet.
        fn open() -> keyring_core::Result<Arc<CredentialStore>> {
            if OPENS.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(keyring_core::Error::NoStorageAccess("not started yet".into()));
            }
            Ok(keyring_core::mock::Store::new()?)
        }

        let ks = OsKeyring::new(open);
        let err = ks.set("k", "v").unwrap_err().to_string();
        assert!(err.contains("not started yet"), "{err}");

        // Within the retry interval the failure is reported without reopening.
        assert!(ks.set("k", "v").is_err());
        assert_eq!(OPENS.load(Ordering::SeqCst), 1);

        std::thread::sleep(STORE_RETRY_INTERVAL * 2);
        ks.set("k", "v").unwrap();
        assert_eq!(OPENS.load(Ordering::SeqCst), 2);

        // The opened store is kept.
        ks.delete("k").unwrap();
        assert_eq!(OPENS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn os_keyring_reports_hung_open_without_queueing() {
        // Opening blocks well past KEYRING_TIMEOUT, like Secret Service
        // D-Bus activation that never answers.
        fn open() -> keyring_core::Result<Arc<CredentialStore>> {
            std::thread::sleep(KEYRING_TIMEOUT * 3);
            Ok(keyring_core::mock::Store::new()?)
        }
        static KS: OsKeyring = OsKeyring::new(open);

        let opener = std::thread::spawn(|| KS.set("k", "v"));
        std::thread::sleep(Duration::from_millis(20));

        // A caller during the open waits at most until it counts as hung.
        let started = Instant::now();
        let err = KS.set("k", "v").unwrap_err().to_string();
        assert!(err.contains("looks hung"), "{err}");
        assert!(started.elapsed() < KEYRING_TIMEOUT + Duration::from_millis(100));
        assert!(KS.open_is_hung());

        // Once hung, later callers fail immediately.
        let started = Instant::now();
        assert!(KS.set("k", "v").is_err());
        assert!(started.elapsed() < Duration::from_millis(20));

        // If the open eventually finishes, the store is used.
        opener.join().unwrap().unwrap();
        KS.set("k", "v").unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_resolves_wait_for_store_open() {
        use std::sync::OnceLock;

        // One persistent mock store holding tokens from an earlier
        // UseKeyring = True run; opening it is slow but finishes in time.
        static SHARED: OnceLock<Arc<CredentialStore>> = OnceLock::new();
        fn shared() -> Arc<CredentialStore> {
            SHARED.get_or_init(|| keyring_core::mock::Store::new().unwrap()).clone()
        }
        fn open() -> keyring_core::Result<Arc<CredentialStore>> {
            std::thread::sleep(KEYRING_TIMEOUT / 2);
            Ok(shared())
        }
        static KS: OsKeyring = OsKeyring::new(open);

        let (store, _dir) = make_store().await;
        let devices: Vec<String> = (0..5).map(|i| format!("DEV{i}")).collect();
        for d in &devices {
            Entry::new_in_store(&shared(), SERVICE, &entry_key(U, d))
                .unwrap()
                .set_password(&format!("tok-{d}"))
                .unwrap();
            store.save_access_token(U, d, "").await.unwrap();
        }

        // UseKeyring switched off: every session migrates back to pan.db.
        let results = futures_util::future::join_all(
            devices.iter().map(|d| resolve(&store, &KS, false, U, d, "")),
        )
        .await;

        for (d, got) in devices.iter().zip(results) {
            assert_eq!(got, Some(format!("tok-{d}")), "session {d} was skipped");
            assert_eq!(store.load_access_token(U, d).await.unwrap(), Some(format!("tok-{d}")));
        }
    }
}
