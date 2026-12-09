//! Access-token persistence.
//!
//! Every logged-in session has a row in the `accesstokens` table, which is
//! how sessions are enumerated at startup. Where the token itself lives
//! depends on `UseKeyring`:
//!
//! - `UseKeyring = True`: the token is in the OS keyring (Keychain on macOS,
//!   Secret Service on Linux, Credential Manager on Windows) and the DB row
//!   holds an empty string. If the keyring write fails, for example on a
//!   headless Linux host with no Secret Service, the token is written to the
//!   DB row instead so the session still survives a restart.
//! - `UseKeyring = False`: the token is in the DB row.
//!
//! [`resolve`] runs for each saved session at startup. It moves the token
//! to wherever the current setting says it belongs: into the keyring for
//! rows written before keyring support worked (or after a failed keyring
//! write), and back into the DB when `UseKeyring` has been switched off.

use anyhow::{Context, Result};
use tokio::task::spawn_blocking;
use tracing::{info, warn};

use crate::store::PanStore;

const SERVICE: &str = "pantalaimon";

/// A place to keep secrets outside pan.db. The real implementation is
/// [`OsKeyring`]; tests substitute an in-memory one.
///
/// Methods are blocking (the OS backends may do D-Bus or XPC round trips),
/// so callers in this module run them on the blocking thread pool.
pub trait SecretStore: Send + Sync {
    fn set(&self, key: &str, secret: &str) -> Result<()>;
    /// `Ok(None)` when there is no entry for `key`.
    fn get(&self, key: &str) -> Result<Option<String>>;
    /// Deleting a missing entry is not an error.
    fn delete(&self, key: &str) -> Result<()>;
}

/// The platform credential store, via the `keyring` crate.
pub struct OsKeyring;

pub static OS_KEYRING: OsKeyring = OsKeyring;

impl OsKeyring {
    fn entry(key: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, key).map_err(|e| match (&e, keyring::Entry::store_status()) {
            // NoDefaultStore only says initialisation failed; report why.
            (keyring::Error::NoDefaultStore, Err(init)) => {
                anyhow::anyhow!("OS keyring unavailable: {init}")
            }
            _ => e.into(),
        })
    }
}

impl SecretStore for OsKeyring {
    fn set(&self, key: &str, secret: &str) -> Result<()> {
        Self::entry(key)?.set_password(secret)?;
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<String>> {
        match Self::entry(key)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        match Self::entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn entry_key(user_id: &str, device_id: &str) -> String {
    format!("{user_id}:{device_id}")
}

async fn ks_set(ks: &'static dyn SecretStore, key: String, secret: String) -> Result<()> {
    spawn_blocking(move || ks.set(&key, &secret))
        .await
        .context("keyring task panicked")?
}

async fn ks_get(ks: &'static dyn SecretStore, key: String) -> Result<Option<String>> {
    spawn_blocking(move || ks.get(&key))
        .await
        .context("keyring task panicked")?
}

async fn ks_delete(ks: &'static dyn SecretStore, key: String) -> Result<()> {
    spawn_blocking(move || ks.delete(&key))
        .await
        .context("keyring task panicked")?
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
    let db_value = if use_keyring {
        match ks_set(ks, entry_key(user_id, device_id), token.to_owned()).await {
            Ok(()) => "",
            Err(e) => {
                warn!(
                    %user_id, %device_id,
                    "Keyring write failed, storing access token in pan.db instead: {e:#}"
                );
                token
            }
        }
    } else {
        token
    };
    store.save_access_token(user_id, device_id, db_value).await
}

/// Return the access token for a saved session, migrating it between pan.db
/// and the keyring if it is not where `use_keyring` says it should be.
///
/// `db_token` is the value of the session's `accesstokens` row. Returns
/// `None` when the token cannot be found; the caller should skip the session
/// (the user has to log in through pantalaimon again). The DB row is left in
/// place in that case, so a keyring that is only temporarily unavailable
/// (locked, or not started yet) does not lose the session for good.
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
                Err(e) => warn!(
                    %user_id, %device_id,
                    "Keyring unavailable, keeping access token in pan.db: {e:#}"
                ),
            }
            Some(db_token.to_owned())
        }

        (true, true) => match ks_get(ks, key).await {
            Ok(Some(token)) => Some(token),
            Ok(None) => {
                warn!(
                    %user_id, %device_id,
                    "No access token in the keyring for this session; log in through pantalaimon again"
                );
                None
            }
            Err(e) => {
                warn!(
                    %user_id, %device_id,
                    "Cannot read access token from the keyring, skipping session: {e:#}"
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
                    warn!(%user_id, %device_id, "Moved access token into pan.db but could not delete the keyring entry: {e:#}");
                }
                info!(%user_id, %device_id, "Moved access token from the keyring into pan.db (UseKeyring = False)");
                Some(token)
            }
            Ok(None) => {
                warn!(
                    %user_id, %device_id,
                    "Session has no access token in pan.db or the keyring; log in through pantalaimon again"
                );
                None
            }
            Err(e) => {
                warn!(
                    %user_id, %device_id,
                    "Session's access token is in the keyring (UseKeyring was on) but the keyring is unavailable: {e:#}"
                );
                None
            }
        },
    }
}

/// Forget the access token for `(user_id, device_id)`: the DB row, and the
/// keyring entry if the token was kept there.
///
/// An empty DB token is the only sign that the token is in the keyring;
/// a token in the DB row means the keyring was off or unavailable, so the
/// keyring is not touched (and a missing Secret Service is not an error).
/// A keyring delete failure is logged, not returned: the session is gone
/// from pan.db either way, so it will not be restored.
pub async fn delete(
    store: &PanStore,
    ks: &'static dyn SecretStore,
    user_id: &str,
    device_id: &str,
) -> Result<()> {
    let in_keyring = store.load_access_token(user_id, device_id).await?.as_deref() == Some("");

    store.delete_access_token(user_id, device_id).await?;

    if in_keyring {
        if let Err(e) = ks_delete(ks, entry_key(user_id, device_id)).await {
            warn!(
                %user_id, %device_id,
                "Session removed, but its keyring entry could not be deleted: {e:#}"
            );
        }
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
    }

    impl FakeKeyring {
        fn leak(fail: bool) -> &'static FakeKeyring {
            Box::leak(Box::new(FakeKeyring { fail, ..Default::default() }))
        }

        fn entry(&self, user_id: &str, device_id: &str) -> Option<String> {
            self.entries.lock().unwrap().get(&entry_key(user_id, device_id)).cloned()
        }

        fn check(&self) -> Result<()> {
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
            self.entries.lock().unwrap().remove(key);
            Ok(())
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
        delete(&store, ks, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
        assert_eq!(ks.entry(U, D), None);
    }

    #[tokio::test]
    async fn delete_clears_keyring_entry_after_keyring_disabled() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        // UseKeyring now off, but the row still says the token is in the keyring.
        delete(&store, ks, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
        assert_eq!(ks.entry(U, D), None);
    }

    #[tokio::test]
    async fn delete_without_keyring_does_not_touch_keyring() {
        let (store, _dir) = make_store().await;
        // A failing keyring proves it is never called.
        let ks = FakeKeyring::leak(true);
        save(&store, ks, false, U, D, "tok").await.unwrap();
        delete(&store, ks, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
    }

    #[tokio::test]
    async fn delete_after_keyring_fallback_does_not_touch_keyring() {
        let (store, _dir) = make_store().await;
        // UseKeyring = True but no keyring: token falls back to pan.db.
        let ks = FakeKeyring::leak(true);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        delete(&store, ks, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
    }

    #[tokio::test]
    async fn delete_succeeds_when_keyring_delete_fails() {
        let (store, _dir) = make_store().await;
        let ks = FakeKeyring::leak(false);
        save(&store, ks, true, U, D, "tok").await.unwrap();
        let failing = FakeKeyring::leak(true);
        delete(&store, failing, U, D).await.unwrap();
        assert_eq!(db_token(&store).await, None);
    }
}
