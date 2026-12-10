#![allow(dead_code)]

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use tokio::task::spawn_blocking;
use tracing::debug;

// ---------------------------------------------------------------------------
// Value types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct MediaInfo {
    pub mxc_server: String,
    pub mxc_path: String,
    pub key: serde_json::Value,
    pub iv: String,
    pub hashes: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct UploadInfo {
    pub content_uri: String,
    pub filename: String,
    pub mimetype: String,
}

#[derive(Debug, Clone)]
pub struct FetchTask {
    pub room_id: String,
    pub token: String,
}

#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub user_id: String,
    pub access_token: String,
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// A device's saved `/sync` position (see the `syncpositions` table).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncPosition {
    pub token: String,
    /// Keys of the most recently processed to-device events.
    pub seen: Vec<String>,
    /// `(next_batch, keys)` of the latest client sync response that
    /// carried to-device events.
    pub last_response: Option<(String, Vec<String>)>,
}

/// SQLite-backed persistence for pantalaimon.
///
/// Table names intentionally match the peewee-generated names from the Python
/// version so that existing pan.db files can be opened without migration.
pub struct PanStore {
    conn: Arc<Mutex<Connection>>,
}

impl PanStore {
    pub async fn new(data_dir: &Path) -> Result<Self> {
        let db_path = data_dir.join("pan.db");
        debug!("Opening pan.db at {}", db_path.display());
        let db_path_str = db_path.to_string_lossy().into_owned();

        let conn = spawn_blocking(move || -> Result<Connection> {
            let conn = Connection::open(&db_path_str)
                .with_context(|| format!("Cannot open {db_path_str}"))?;
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
            Ok(conn)
        })
        .await
        .context("spawn_blocking panicked")??;

        let store = Self { conn: Arc::new(Mutex::new(conn)) };
        store.create_tables().await?;
        let ver = store.schema_version().await.unwrap_or(0);
        debug!("pan.db schema version {ver}");
        Ok(store)
    }

    pub async fn schema_version(&self) -> Result<i64> {
        let conn = self.conn.clone();
        spawn_blocking(move || -> Result<i64> {
            let db = conn.lock().unwrap();
            let ver = db
                .query_row("SELECT version FROM schema_version LIMIT 1", [], |r| r.get(0))
                .context("schema_version query")?;
            Ok(ver)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    async fn create_tables(&self) -> Result<()> {
        let conn = self.conn.clone();
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER NOT NULL
                );
                INSERT INTO schema_version (version)
                SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_version);

                CREATE TABLE IF NOT EXISTS servers (
                    id   INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT    NOT NULL UNIQUE
                );

                CREATE TABLE IF NOT EXISTS serverusers (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id   TEXT    NOT NULL,
                    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                    UNIQUE(user_id, server_id)
                );

                CREATE TABLE IF NOT EXISTS accesstokens (
                    user_id   TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    token     TEXT NOT NULL,
                    PRIMARY KEY (user_id, device_id)
                );

                CREATE TABLE IF NOT EXISTS pansynctokens (
                    server_user_id INTEGER NOT NULL PRIMARY KEY
                        REFERENCES serverusers(id) ON DELETE CASCADE,
                    token TEXT NOT NULL
                );

                -- Last processed /sync position (client or fallback sync),
                -- per device: the fallback sync continues from it. A since
                -- token carries the device's to-device stream position, so
                -- another device of the same user must not reuse it.
                -- To-device events pantalaimon's fallback /sync took from
                -- the device's stream, waiting for the Matrix client: added
                -- to client sync responses until a client sync acknowledges
                -- one (since = the next_batch it was delivered in).
                CREATE TABLE IF NOT EXISTS clienttodevicequeue (
                    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                    server       TEXT NOT NULL,
                    user_id      TEXT NOT NULL,
                    device_id    TEXT NOT NULL,
                    event_key    TEXT,
                    event        TEXT NOT NULL,
                    delivered_in TEXT
                );
                CREATE INDEX IF NOT EXISTS clienttodevicequeue_device
                    ON clienttodevicequeue(server, user_id, device_id);
                -- Queueing a batch again (a retried fallback sync) is a no-op.
                CREATE UNIQUE INDEX IF NOT EXISTS clienttodevicequeue_event
                    ON clienttodevicequeue(server, user_id, device_id, event_key);

                CREATE TABLE IF NOT EXISTS syncpositions (
                    server    TEXT NOT NULL,
                    user_id   TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    token     TEXT NOT NULL,
                    -- JSON array: keys of the most recently processed
                    -- to-device events, which the homeserver may deliver
                    -- again (see SeenToDevice in client.rs).
                    seen      TEXT NOT NULL DEFAULT '[]',
                    -- JSON [next_batch, [keys]] of the latest client sync
                    -- response that carried to-device events; restored so
                    -- a client syncing from it after a restart still
                    -- acknowledges those events (see client_response_keys).
                    last_response TEXT,
                    PRIMARY KEY (server, user_id, device_id)
                );

                CREATE TABLE IF NOT EXISTS panfetchertasks (
                    id             INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_user_id INTEGER NOT NULL
                        REFERENCES serverusers(id) ON DELETE CASCADE,
                    room_id        TEXT NOT NULL,
                    token          TEXT NOT NULL,
                    UNIQUE(server_user_id, room_id, token)
                );

                CREATE TABLE IF NOT EXISTS panmediainfo (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id  INTEGER NOT NULL
                        REFERENCES servers(id) ON DELETE CASCADE,
                    mxc_server TEXT NOT NULL,
                    mxc_path   TEXT NOT NULL,
                    key_data   TEXT NOT NULL,
                    iv         TEXT NOT NULL,
                    hashes     TEXT NOT NULL,
                    UNIQUE(server_id, mxc_server, mxc_path)
                );

                CREATE TABLE IF NOT EXISTS panuploadinfo (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id   INTEGER NOT NULL
                        REFERENCES servers(id) ON DELETE CASCADE,
                    content_uri TEXT NOT NULL,
                    filename    TEXT NOT NULL,
                    mimetype    TEXT NOT NULL,
                    UNIQUE(server_id, content_uri)
                );

                CREATE TABLE IF NOT EXISTS pendingkeyringdeletes (
                    user_id   TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    PRIMARY KEY (user_id, device_id)
                );

                CREATE TABLE IF NOT EXISTS pantofudevices (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id   INTEGER NOT NULL
                        REFERENCES servers(id) ON DELETE CASCADE,
                    user_id     TEXT NOT NULL,
                    device_id   TEXT NOT NULL,
                    ed25519_key TEXT NOT NULL,
                    UNIQUE(server_id, user_id, device_id)
                );",
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // -----------------------------------------------------------------------
    // Servers / users
    // -----------------------------------------------------------------------

    async fn get_or_create_server(&self, server_name: &str) -> Result<i64> {
        let conn = self.conn.clone();
        let server_name = server_name.to_owned();
        spawn_blocking(move || -> Result<i64> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT INTO servers(name) VALUES(?1) ON CONFLICT(name) DO UPDATE SET name=name",
                params![server_name],
            )?;
            let id = db.query_row(
                "SELECT id FROM servers WHERE name=?1",
                params![server_name],
                |r| r.get(0),
            )?;
            Ok(id)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    async fn get_or_create_server_user(&self, server_id: i64, user_id: &str) -> Result<i64> {
        let conn = self.conn.clone();
        let user_id = user_id.to_owned();
        spawn_blocking(move || -> Result<i64> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT INTO serverusers(user_id, server_id) VALUES(?1, ?2)
                 ON CONFLICT(user_id, server_id) DO UPDATE SET user_id=user_id",
                params![user_id, server_id],
            )?;
            let id = db.query_row(
                "SELECT id FROM serverusers WHERE user_id=?1 AND server_id=?2",
                params![user_id, server_id],
                |r| r.get(0),
            )?;
            Ok(id)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn save_server_user(&self, server_name: &str, user_id: &str) -> Result<()> {
        let server_id = self.get_or_create_server(server_name).await?;
        self.get_or_create_server_user(server_id, user_id).await?;
        Ok(())
    }

    pub async fn load_users(&self, server_name: &str) -> Result<Vec<String>> {
        let conn = self.conn.clone();
        let server_name = server_name.to_owned();
        spawn_blocking(move || -> Result<Vec<String>> {
            let db = conn.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT su.user_id FROM serverusers su
                 JOIN servers s ON s.id = su.server_id
                 WHERE s.name = ?1",
            )?;
            let rows = stmt.query_map(params![server_name], |r| r.get::<_, String>(0))?;
            rows.map(|r| r.map_err(anyhow::Error::from)).collect()
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // -----------------------------------------------------------------------
    // Access tokens
    // -----------------------------------------------------------------------

    pub async fn save_access_token(
        &self,
        user_id: &str,
        device_id: &str,
        token: &str,
    ) -> Result<()> {
        let conn = self.conn.clone();
        let (user_id, device_id, token) =
            (user_id.to_owned(), device_id.to_owned(), token.to_owned());
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT INTO accesstokens(user_id, device_id, token) VALUES(?1, ?2, ?3)
                 ON CONFLICT(user_id, device_id) DO UPDATE SET token=excluded.token",
                params![user_id, device_id, token],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn load_access_token(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<String>> {
        let conn = self.conn.clone();
        let (user_id, device_id) = (user_id.to_owned(), device_id.to_owned());
        spawn_blocking(move || -> Result<Option<String>> {
            let db = conn.lock().unwrap();
            let token = db
                .query_row(
                    "SELECT token FROM accesstokens WHERE user_id=?1 AND device_id=?2",
                    params![user_id, device_id],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(token)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Remove one `(user_id, device_id)` session — called on logout so a
    /// dead access token isn't restored (and retried against the
    /// homeserver) on the next daemon startup.
    /// Remember that the keyring entry for `(user_id, device_id)` still has
    /// to be deleted (its session row is gone; see `tokens::delete`).
    pub async fn add_pending_keyring_delete(&self, user_id: &str, device_id: &str) -> Result<()> {
        self.exec_user_device(
            "INSERT OR IGNORE INTO pendingkeyringdeletes (user_id, device_id) VALUES (?1, ?2)",
            user_id,
            device_id,
        )
        .await
    }

    pub async fn remove_pending_keyring_delete(&self, user_id: &str, device_id: &str) -> Result<()> {
        self.exec_user_device(
            "DELETE FROM pendingkeyringdeletes WHERE user_id=?1 AND device_id=?2",
            user_id,
            device_id,
        )
        .await
    }

    pub async fn load_pending_keyring_deletes(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn.clone();
        spawn_blocking(move || -> Result<Vec<(String, String)>> {
            let db = conn.lock().unwrap();
            let mut stmt = db.prepare("SELECT user_id, device_id FROM pendingkeyringdeletes")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    async fn exec_user_device(&self, sql: &'static str, user_id: &str, device_id: &str) -> Result<()> {
        let conn = self.conn.clone();
        let (user_id, device_id) = (user_id.to_owned(), device_id.to_owned());
        spawn_blocking(move || -> Result<()> {
            conn.lock().unwrap().execute(sql, params![user_id, device_id])?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn delete_access_token(&self, user_id: &str, device_id: &str) -> Result<()> {
        let conn = self.conn.clone();
        let (user_id, device_id) = (user_id.to_owned(), device_id.to_owned());
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "DELETE FROM accesstokens WHERE user_id=?1 AND device_id=?2",
                params![user_id, device_id],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn load_all_tokens(&self) -> Result<Vec<(String, String, String)>> {
        let conn = self.conn.clone();
        spawn_blocking(move || -> Result<Vec<(String, String, String)>> {
            let db = conn.lock().unwrap();
            let mut stmt =
                db.prepare("SELECT user_id, device_id, token FROM accesstokens")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            rows.map(|r| r.map_err(anyhow::Error::from)).collect()
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Load (user_id, device_id, db_token) for every user belonging to
    /// `server_name`, oldest session first (by rowid; a token update keeps
    /// the row, so this is the order sessions were first saved).  `db_token` is empty when the token is kept in the OS
    /// keyring; resolve it with `tokens::resolve`.
    pub async fn load_session_tokens(
        &self,
        server_name: &str,
    ) -> Result<Vec<(String, String, String)>> {
        let conn = self.conn.clone();
        let server_name = server_name.to_owned();
        spawn_blocking(move || -> Result<Vec<(String, String, String)>> {
            let db = conn.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT at.user_id, at.device_id, at.token
                 FROM accesstokens at
                 JOIN serverusers su ON su.user_id = at.user_id
                 JOIN servers s ON s.id = su.server_id
                 WHERE s.name = ?1
                 ORDER BY at.rowid",
            )?;
            let rows = stmt.query_map(params![server_name], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            rows.map(|r| r.map_err(anyhow::Error::from)).collect()
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // -----------------------------------------------------------------------
    // Sync tokens
    // -----------------------------------------------------------------------

    pub async fn save_sync_token(
        &self,
        server_name: &str,
        user_id: &str,
        token: &str,
    ) -> Result<()> {
        let server_id = self.get_or_create_server(server_name).await?;
        let su_id = self.get_or_create_server_user(server_id, user_id).await?;
        let conn = self.conn.clone();
        let token = token.to_owned();
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT INTO pansynctokens(server_user_id, token) VALUES(?1, ?2)
                 ON CONFLICT(server_user_id) DO UPDATE SET token=excluded.token",
                params![su_id, token],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn load_sync_token(
        &self,
        server_name: &str,
        user_id: &str,
    ) -> Result<Option<String>> {
        let conn = self.conn.clone();
        let (server_name, user_id) = (server_name.to_owned(), user_id.to_owned());
        spawn_blocking(move || -> Result<Option<String>> {
            let db = conn.lock().unwrap();
            let token = db
                .query_row(
                    "SELECT pst.token FROM pansynctokens pst
                     JOIN serverusers su ON su.id = pst.server_user_id
                     JOIN servers s ON s.id = su.server_id
                     WHERE s.name = ?1 AND su.user_id = ?2",
                    params![server_name, user_id],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(token)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Save the sync position of one device, with the keys of the most
    /// recently processed to-device events, unless `still_wanted` (called
    /// with the database locked) returns `false`.
    pub async fn save_sync_position(
        &self,
        server: &str,
        user_id: &str,
        device_id: &str,
        position: &SyncPosition,
        still_wanted: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<()> {
        let conn = self.conn.clone();
        let seen = serde_json::to_string(&position.seen)?;
        let last_response = position.last_response.as_ref().map(serde_json::to_string).transpose()?;
        let args = [server, user_id, device_id, &position.token, &seen].map(str::to_owned);
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            // Checked with the connection locked, so the write is ordered
            // against a concurrent delete of the row.
            if !still_wanted() {
                return Ok(());
            }
            db.execute(
                "INSERT INTO syncpositions(server, user_id, device_id, token, seen, last_response)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(server, user_id, device_id)
                 DO UPDATE SET token=excluded.token, seen=excluded.seen,
                               last_response=excluded.last_response",
                params![args[0], args[1], args[2], args[3], args[4], last_response],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// The saved sync position of one device, if any.
    pub async fn load_sync_position(
        &self,
        server: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<SyncPosition>> {
        let conn = self.conn.clone();
        let args = [server, user_id, device_id].map(str::to_owned);
        spawn_blocking(move || -> Result<Option<SyncPosition>> {
            let db = conn.lock().unwrap();
            let row: Option<(String, String, Option<String>)> = db
                .query_row(
                    "SELECT token, seen, last_response FROM syncpositions
                     WHERE server = ?1 AND user_id = ?2 AND device_id = ?3",
                    params![args[0], args[1], args[2]],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            Ok(row.map(|(token, seen, last_response)| SyncPosition {
                token,
                seen: serde_json::from_str(&seen).unwrap_or_default(),
                last_response: last_response.and_then(|r| serde_json::from_str(&r).ok()),
            }))
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Queue to-device events for one device's Matrix client, keeping at
    /// most `cap` (oldest dropped). An event already queued (same key) is
    /// ignored, so queueing a batch again is harmless. Skipped if `still_wanted` (called with
    /// the database locked) returns `false`. Returns how many were dropped.
    pub async fn queue_client_to_device(
        &self,
        server: &str,
        user_id: &str,
        device_id: &str,
        events: Vec<(Option<String>, serde_json::Value)>,
        cap: usize,
        still_wanted: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<usize> {
        let conn = self.conn.clone();
        let ids = [server, user_id, device_id].map(str::to_owned);
        spawn_blocking(move || -> Result<usize> {
            let mut db = conn.lock().unwrap();
            if !still_wanted() {
                return Ok(0);
            }
            let tx = db.transaction()?;
            for (key, event) in events {
                tx.execute(
                    "INSERT OR IGNORE INTO clienttodevicequeue(server, user_id, device_id, event_key, event)
                     VALUES(?1, ?2, ?3, ?4, ?5)",
                    params![ids[0], ids[1], ids[2], key, serde_json::to_string(&event)?],
                )?;
            }
            let dropped = tx.execute(
                "DELETE FROM clienttodevicequeue
                 WHERE server = ?1 AND user_id = ?2 AND device_id = ?3 AND seq NOT IN (
                     SELECT seq FROM clienttodevicequeue
                     WHERE server = ?1 AND user_id = ?2 AND device_id = ?3
                     ORDER BY seq DESC LIMIT ?4)",
                params![ids[0], ids[1], ids[2], cap as i64],
            )?;
            tx.commit()?;
            Ok(dropped)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// A client sync with `since` acknowledges the queued events delivered
    /// in the response whose `next_batch` was `since`, and every queued
    /// event with a key in `acked_keys` (to-device events that response
    /// carried from the homeserver): delete them. Then return every event
    /// still queued, oldest first, marked as delivered in `next_batch`.
    pub async fn ack_and_take_client_to_device(
        &self,
        server: &str,
        user_id: &str,
        device_id: &str,
        since: Option<&str>,
        acked_keys: &[String],
        next_batch: &str,
    ) -> Result<Vec<(Option<String>, serde_json::Value)>> {
        let conn = self.conn.clone();
        let ids = [server, user_id, device_id, next_batch].map(str::to_owned);
        let since = since.map(str::to_owned);
        let acked_keys = acked_keys.to_vec();
        spawn_blocking(move || -> Result<Vec<(Option<String>, serde_json::Value)>> {
            let mut db = conn.lock().unwrap();
            let tx = db.transaction()?;
            if let Some(since) = since {
                tx.execute(
                    "DELETE FROM clienttodevicequeue
                     WHERE server = ?1 AND user_id = ?2 AND device_id = ?3 AND delivered_in = ?4",
                    params![ids[0], ids[1], ids[2], since],
                )?;
            }
            for key in &acked_keys {
                tx.execute(
                    "DELETE FROM clienttodevicequeue
                     WHERE server = ?1 AND user_id = ?2 AND device_id = ?3 AND event_key = ?4",
                    params![ids[0], ids[1], ids[2], key],
                )?;
            }
            tx.execute(
                "UPDATE clienttodevicequeue SET delivered_in = ?4
                 WHERE server = ?1 AND user_id = ?2 AND device_id = ?3",
                params![ids[0], ids[1], ids[2], ids[3]],
            )?;
            let events = {
                let mut stmt = tx.prepare(
                    "SELECT event_key, event FROM clienttodevicequeue
                     WHERE server = ?1 AND user_id = ?2 AND device_id = ?3 ORDER BY seq",
                )?;
                let rows = stmt.query_map(params![ids[0], ids[1], ids[2]], |r| {
                    Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?))
                })?;
                let mut events = Vec::new();
                for row in rows {
                    let (key, event) = row?;
                    if let Ok(event) = serde_json::from_str(&event) {
                        events.push((key, event));
                    }
                }
                events
            };
            tx.commit()?;
            Ok(events)
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Drop queued client to-device events with these keys.
    pub async fn drop_queued_client_to_device(
        &self,
        server: &str,
        user_id: &str,
        device_id: &str,
        keys: Vec<String>,
    ) -> Result<()> {
        let conn = self.conn.clone();
        let ids = [server, user_id, device_id].map(str::to_owned);
        spawn_blocking(move || -> Result<()> {
            let mut db = conn.lock().unwrap();
            let tx = db.transaction()?;
            for key in &keys {
                tx.execute(
                    "DELETE FROM clienttodevicequeue
                     WHERE server = ?1 AND user_id = ?2 AND device_id = ?3 AND event_key = ?4",
                    params![ids[0], ids[1], ids[2], key],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Forget the sync position of one device and its queued client
    /// to-device events.
    pub async fn delete_sync_position(
        &self,
        server: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<()> {
        let conn = self.conn.clone();
        let args = [server, user_id, device_id].map(str::to_owned);
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "DELETE FROM syncpositions
                 WHERE server = ?1 AND user_id = ?2 AND device_id = ?3",
                params![args[0], args[1], args[2]],
            )?;
            db.execute(
                "DELETE FROM clienttodevicequeue
                 WHERE server = ?1 AND user_id = ?2 AND device_id = ?3",
                params![args[0], args[1], args[2]],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // -----------------------------------------------------------------------
    // Fetcher tasks
    // -----------------------------------------------------------------------

    pub async fn save_fetcher_task(
        &self,
        server_name: &str,
        user_id: &str,
        task: &FetchTask,
    ) -> Result<()> {
        let server_id = self.get_or_create_server(server_name).await?;
        let su_id = self.get_or_create_server_user(server_id, user_id).await?;
        let conn = self.conn.clone();
        let (room_id, token) = (task.room_id.clone(), task.token.clone());
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT OR REPLACE INTO panfetchertasks(server_user_id, room_id, token)
                 VALUES(?1, ?2, ?3)",
                params![su_id, room_id, token],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn load_fetcher_tasks(
        &self,
        server_name: &str,
        user_id: &str,
    ) -> Result<Vec<FetchTask>> {
        let conn = self.conn.clone();
        let (server_name, user_id) = (server_name.to_owned(), user_id.to_owned());
        spawn_blocking(move || -> Result<Vec<FetchTask>> {
            let db = conn.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT pft.room_id, pft.token FROM panfetchertasks pft
                 JOIN serverusers su ON su.id = pft.server_user_id
                 JOIN servers s ON s.id = su.server_id
                 WHERE s.name = ?1 AND su.user_id = ?2",
            )?;
            let rows = stmt.query_map(params![server_name, user_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            rows.map(|r| {
                r.map(|(room_id, token)| FetchTask { room_id, token })
                    .map_err(anyhow::Error::from)
            })
            .collect()
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn delete_fetcher_task(
        &self,
        server_name: &str,
        user_id: &str,
        task: &FetchTask,
    ) -> Result<()> {
        let conn = self.conn.clone();
        let (server_name, user_id, room_id, token) = (
            server_name.to_owned(),
            user_id.to_owned(),
            task.room_id.clone(),
            task.token.clone(),
        );
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "DELETE FROM panfetchertasks
                 WHERE server_user_id = (
                     SELECT su.id FROM serverusers su
                     JOIN servers s ON s.id = su.server_id
                     WHERE s.name = ?1 AND su.user_id = ?2
                 ) AND room_id = ?3 AND token = ?4",
                params![server_name, user_id, room_id, token],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // -----------------------------------------------------------------------
    // Media info (encrypted upload keys)
    // -----------------------------------------------------------------------

    pub async fn save_media(&self, server_name: &str, media: &MediaInfo) -> Result<()> {
        let server_id = self.get_or_create_server(server_name).await?;
        let conn = self.conn.clone();
        let (mxc_server, mxc_path, key_str, iv, hashes_str) = (
            media.mxc_server.clone(),
            media.mxc_path.clone(),
            media.key.to_string(),
            media.iv.clone(),
            media.hashes.to_string(),
        );
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT OR IGNORE INTO panmediainfo
                 (server_id, mxc_server, mxc_path, key_data, iv, hashes)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![server_id, mxc_server, mxc_path, key_str, iv, hashes_str],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn load_media(
        &self,
        server_name: &str,
        mxc_server: &str,
        mxc_path: &str,
    ) -> Result<Option<MediaInfo>> {
        let conn = self.conn.clone();
        let (server_name, mxc_server, mxc_path) =
            (server_name.to_owned(), mxc_server.to_owned(), mxc_path.to_owned());
        let raw: Option<(String, String, String, String, String)> = spawn_blocking(
            move || -> Result<Option<(String, String, String, String, String)>> {
                let db = conn.lock().unwrap();
                let row = db
                    .query_row(
                        "SELECT pmi.mxc_server, pmi.mxc_path, pmi.key_data, pmi.iv, pmi.hashes
                         FROM panmediainfo pmi
                         JOIN servers s ON s.id = pmi.server_id
                         WHERE s.name = ?1 AND pmi.mxc_server = ?2 AND pmi.mxc_path = ?3",
                        params![server_name, mxc_server, mxc_path],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, String>(4)?,
                            ))
                        },
                    )
                    .optional()?;
                Ok(row)
            },
        )
        .await
        .context("spawn_blocking panicked")??;

        match raw {
            None => Ok(None),
            Some((ms, mp, key_str, iv, hashes_str)) => Ok(Some(MediaInfo {
                mxc_server: ms,
                mxc_path: mp,
                key: serde_json::from_str(&key_str)?,
                iv,
                hashes: serde_json::from_str(&hashes_str)?,
            })),
        }
    }

    // -----------------------------------------------------------------------
    // Upload info (original filename / mimetype for encrypted files)
    // -----------------------------------------------------------------------

    pub async fn save_upload(
        &self,
        server_name: &str,
        content_uri: &str,
        filename: &str,
        mimetype: &str,
    ) -> Result<()> {
        let server_id = self.get_or_create_server(server_name).await?;
        let conn = self.conn.clone();
        let (content_uri, filename, mimetype) =
            (content_uri.to_owned(), filename.to_owned(), mimetype.to_owned());
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT OR IGNORE INTO panuploadinfo(server_id, content_uri, filename, mimetype)
                 VALUES(?1, ?2, ?3, ?4)",
                params![server_id, content_uri, filename, mimetype],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    pub async fn load_upload(
        &self,
        server_name: &str,
        content_uri: &str,
    ) -> Result<Option<UploadInfo>> {
        let conn = self.conn.clone();
        let (server_name, content_uri) = (server_name.to_owned(), content_uri.to_owned());
        spawn_blocking(move || -> Result<Option<UploadInfo>> {
            let db = conn.lock().unwrap();
            let row = db
                .query_row(
                    "SELECT pui.content_uri, pui.filename, pui.mimetype
                     FROM panuploadinfo pui
                     JOIN servers s ON s.id = pui.server_id
                     WHERE s.name = ?1 AND pui.content_uri = ?2",
                    params![server_name, content_uri],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()?;
            Ok(row.map(|(c, f, m)| UploadInfo { content_uri: c, filename: f, mimetype: m }))
        })
        .await
        .context("spawn_blocking panicked")?
    }

    // -----------------------------------------------------------------------
    // Trust-on-first-use device records
    // -----------------------------------------------------------------------

    /// Record a device as trusted-on-first-use. A no-op if this
    /// `(user_id, device_id)` is already recorded, so the originally-seen
    /// key is never silently overwritten.
    pub async fn save_tofu_device(
        &self,
        server_name: &str,
        user_id: &str,
        device_id: &str,
        ed25519_key: &str,
    ) -> Result<()> {
        let server_id = self.get_or_create_server(server_name).await?;
        let conn = self.conn.clone();
        let (user_id, device_id, ed25519_key) =
            (user_id.to_owned(), device_id.to_owned(), ed25519_key.to_owned());
        spawn_blocking(move || -> Result<()> {
            let db = conn.lock().unwrap();
            db.execute(
                "INSERT OR IGNORE INTO pantofudevices(server_id, user_id, device_id, ed25519_key)
                 VALUES(?1, ?2, ?3, ?4)",
                params![server_id, user_id, device_id, ed25519_key],
            )?;
            Ok(())
        })
        .await
        .context("spawn_blocking panicked")?
    }

    /// Devices previously trusted-on-first-use for this user, as
    /// `(device_id, ed25519_key)` pairs. Empty means we have never seen a
    /// device for this user before.
    pub async fn load_tofu_devices(
        &self,
        server_name: &str,
        user_id: &str,
    ) -> Result<Vec<(String, String)>> {
        let conn = self.conn.clone();
        let (server_name, user_id) = (server_name.to_owned(), user_id.to_owned());
        spawn_blocking(move || -> Result<Vec<(String, String)>> {
            let db = conn.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT ptd.device_id, ptd.ed25519_key
                 FROM pantofudevices ptd
                 JOIN servers s ON s.id = ptd.server_id
                 WHERE s.name = ?1 AND ptd.user_id = ?2",
            )?;
            let rows = stmt.query_map(params![server_name, user_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            rows.map(|r| r.map_err(anyhow::Error::from)).collect()
        })
        .await
        .context("spawn_blocking panicked")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    async fn make_store() -> (PanStore, TempDir) {
        let dir = TempDir::new().unwrap();
        let store = PanStore::new(dir.path()).await.unwrap();
        (store, dir)
    }

    #[tokio::test]
    async fn test_schema_version() {
        let (store, _dir) = make_store().await;
        let ver = store.schema_version().await.unwrap();
        assert_eq!(ver, 1);
    }

    #[tokio::test]
    async fn test_server_user_roundtrip() {
        let (store, _dir) = make_store().await;
        store.save_server_user("local", "@alice:localhost").await.unwrap();
        let users = store.load_users("local").await.unwrap();
        assert_eq!(users, vec!["@alice:localhost"]);
    }

    #[tokio::test]
    async fn test_server_user_idempotent() {
        let (store, _dir) = make_store().await;
        store.save_server_user("local", "@alice:localhost").await.unwrap();
        store.save_server_user("local", "@alice:localhost").await.unwrap();
        let users = store.load_users("local").await.unwrap();
        assert_eq!(users.len(), 1);
    }

    #[tokio::test]
    async fn test_load_users_empty_server() {
        let (store, _dir) = make_store().await;
        let users = store.load_users("nonexistent").await.unwrap();
        assert!(users.is_empty());
    }

    #[tokio::test]
    async fn test_access_token_roundtrip() {
        let (store, _dir) = make_store().await;
        store.save_access_token("@alice:localhost", "DEVICE1", "tok_abc").await.unwrap();
        let got = store.load_access_token("@alice:localhost", "DEVICE1").await.unwrap();
        assert_eq!(got, Some("tok_abc".to_owned()));
    }

    #[tokio::test]
    async fn test_access_token_update() {
        let (store, _dir) = make_store().await;
        store.save_access_token("@alice:localhost", "D1", "old_tok").await.unwrap();
        store.save_access_token("@alice:localhost", "D1", "new_tok").await.unwrap();
        let got = store.load_access_token("@alice:localhost", "D1").await.unwrap();
        assert_eq!(got, Some("new_tok".to_owned()));
    }

    #[tokio::test]
    async fn test_access_token_missing() {
        let (store, _dir) = make_store().await;
        let got = store.load_access_token("@nobody:localhost", "D1").await.unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn test_delete_access_token() {
        let (store, _dir) = make_store().await;
        store.save_access_token("@alice:localhost", "D1", "tok_a").await.unwrap();
        store.delete_access_token("@alice:localhost", "D1").await.unwrap();
        let got = store.load_access_token("@alice:localhost", "D1").await.unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn test_delete_access_token_leaves_other_devices() {
        let (store, _dir) = make_store().await;
        store.save_access_token("@alice:localhost", "D1", "tok_a").await.unwrap();
        store.save_access_token("@alice:localhost", "D2", "tok_b").await.unwrap();
        store.delete_access_token("@alice:localhost", "D1").await.unwrap();
        assert!(store.load_access_token("@alice:localhost", "D1").await.unwrap().is_none());
        assert_eq!(
            store.load_access_token("@alice:localhost", "D2").await.unwrap(),
            Some("tok_b".to_owned())
        );
    }

    #[tokio::test]
    async fn test_delete_access_token_missing_is_noop() {
        let (store, _dir) = make_store().await;
        store.delete_access_token("@nobody:localhost", "D1").await.unwrap();
    }

    #[tokio::test]
    async fn test_session_tokens() {
        let (store, _dir) = make_store().await;
        store.save_server_user("local", "@alice:localhost").await.unwrap();
        store.save_access_token("@alice:localhost", "D1", "tok_alice").await.unwrap();
        let rows = store.load_session_tokens("local").await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "@alice:localhost");
        assert_eq!(rows[0].2, "tok_alice");
    }

    #[tokio::test]
    async fn test_sync_token_roundtrip() {
        let (store, _dir) = make_store().await;
        store.save_sync_token("local", "@alice:localhost", "s123_456").await.unwrap();
        let got = store.load_sync_token("local", "@alice:localhost").await.unwrap();
        assert_eq!(got, Some("s123_456".to_owned()));
    }

    #[tokio::test]
    async fn test_client_to_device_queue_cap_ack_and_purge() {
        let (store, _dir) = make_store().await;
        let ev = |n: u32| (Some(format!("k{n}")), serde_json::json!({"n": n}));
        let dropped = store
            .queue_client_to_device("local", "@a:l", "D1", vec![ev(1), ev(2), ev(3)], 2, || true)
            .await
            .unwrap();
        assert_eq!(dropped, 1, "oldest dropped beyond the cap");
        let take = |since: Option<&'static str>, nb: &'static str| {
            store.ack_and_take_client_to_device("local", "@a:l", "D1", since, &[], nb)
        };
        let got = take(None, "n1").await.unwrap();
        assert_eq!(got, vec![ev(2), ev(3)]);
        assert_eq!(take(Some("other"), "n2").await.unwrap().len(), 2, "not acknowledged");
        assert!(take(Some("n2"), "n3").await.unwrap().is_empty(), "acknowledged");

        store.queue_client_to_device("local", "@a:l", "D1", vec![ev(4)], 2, || true).await.unwrap();
        store.delete_sync_position("local", "@a:l", "D1").await.unwrap();
        assert!(take(None, "n4").await.unwrap().is_empty(), "purged with the session");
    }

    fn pos(token: &str, seen: &[String]) -> SyncPosition {
        SyncPosition { token: token.to_owned(), seen: seen.to_vec(), last_response: None }
    }

    #[tokio::test]
    async fn test_sync_position_not_written_when_unwanted() {
        let (store, _dir) = make_store().await;
        store.save_sync_position("local", "@alice:localhost", "DEV1", &pos("s1", &[]), || false).await.unwrap();
        assert_eq!(store.load_sync_position("local", "@alice:localhost", "DEV1").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_sync_position_is_per_device() {
        let (store, _dir) = make_store().await;
        let seen = vec!["k1".to_owned()];
        store.save_sync_position("local", "@alice:localhost", "DEV1", &pos("s1", &[]), || true).await.unwrap();
        let mut second = pos("s2", &seen);
        second.last_response = Some(("b2".to_owned(), seen.clone()));
        store.save_sync_position("local", "@alice:localhost", "DEV1", &second, || true).await.unwrap();
        let load = |d: &'static str| store.load_sync_position("local", "@alice:localhost", d);
        assert_eq!(load("DEV1").await.unwrap(), Some(second));
        assert_eq!(load("DEV2").await.unwrap(), None, "another device never sees it");
        store.delete_sync_position("local", "@alice:localhost", "DEV1").await.unwrap();
        assert_eq!(load("DEV1").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_sync_token_update() {
        let (store, _dir) = make_store().await;
        store.save_sync_token("local", "@alice:localhost", "s1").await.unwrap();
        store.save_sync_token("local", "@alice:localhost", "s2").await.unwrap();
        let got = store.load_sync_token("local", "@alice:localhost").await.unwrap();
        assert_eq!(got, Some("s2".to_owned()));
    }

    #[tokio::test]
    async fn test_media_roundtrip() {
        let (store, _dir) = make_store().await;
        let key_json = serde_json::json!({"kty":"oct","k":"AAAA","alg":"A256CTR","ext":true});
        let hashes_json = serde_json::json!({"sha256":"abc123"});
        let media = MediaInfo {
            mxc_server: "matrix.org".to_owned(),
            mxc_path: "abc123def456".to_owned(),
            key: key_json.clone(),
            iv: "AAAAAAAAAAAAAAAA".to_owned(),
            hashes: hashes_json.clone(),
        };
        store.save_media("local", &media).await.unwrap();
        let got = store.load_media("local", "matrix.org", "abc123def456").await.unwrap();
        let got = got.expect("media should be found");
        assert_eq!(got.mxc_server, "matrix.org");
        assert_eq!(got.mxc_path, "abc123def456");
        assert_eq!(got.iv, "AAAAAAAAAAAAAAAA");
        assert_eq!(got.hashes, hashes_json);
    }

    #[tokio::test]
    async fn test_media_missing() {
        let (store, _dir) = make_store().await;
        let got = store.load_media("local", "matrix.org", "doesnotexist").await.unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn test_upload_roundtrip() {
        let (store, _dir) = make_store().await;
        store
            .save_upload("local", "mxc://matrix.org/file1", "photo.jpg", "image/jpeg")
            .await
            .unwrap();
        let got = store.load_upload("local", "mxc://matrix.org/file1").await.unwrap();
        let got = got.expect("upload should be found");
        assert_eq!(got.filename, "photo.jpg");
        assert_eq!(got.mimetype, "image/jpeg");
    }

    #[tokio::test]
    async fn test_upload_missing() {
        let (store, _dir) = make_store().await;
        let got = store.load_upload("local", "mxc://matrix.org/nope").await.unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn test_fetcher_task_roundtrip() {
        let (store, _dir) = make_store().await;
        let task = FetchTask { room_id: "!room:localhost".to_owned(), token: "t1".to_owned() };
        store.save_fetcher_task("local", "@alice:localhost", &task).await.unwrap();
        let tasks = store.load_fetcher_tasks("local", "@alice:localhost").await.unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].room_id, "!room:localhost");
    }

    #[tokio::test]
    async fn test_fetcher_task_delete() {
        let (store, _dir) = make_store().await;
        let task = FetchTask { room_id: "!room:localhost".to_owned(), token: "t1".to_owned() };
        store.save_fetcher_task("local", "@alice:localhost", &task).await.unwrap();
        store.delete_fetcher_task("local", "@alice:localhost", &task).await.unwrap();
        let tasks = store.load_fetcher_tasks("local", "@alice:localhost").await.unwrap();
        assert!(tasks.is_empty());
    }

    #[tokio::test]
    async fn test_fetcher_task_multiple() {
        let (store, _dir) = make_store().await;
        let t1 = FetchTask { room_id: "!room1:localhost".to_owned(), token: "a".to_owned() };
        let t2 = FetchTask { room_id: "!room2:localhost".to_owned(), token: "b".to_owned() };
        store.save_fetcher_task("local", "@alice:localhost", &t1).await.unwrap();
        store.save_fetcher_task("local", "@alice:localhost", &t2).await.unwrap();
        let tasks = store.load_fetcher_tasks("local", "@alice:localhost").await.unwrap();
        assert_eq!(tasks.len(), 2);
    }

    #[tokio::test]
    async fn test_load_all_tokens() {
        let (store, _dir) = make_store().await;
        store.save_access_token("@alice:localhost", "D1", "tok_a").await.unwrap();
        store.save_access_token("@bob:localhost", "D2", "tok_b").await.unwrap();
        let all = store.load_all_tokens().await.unwrap();
        assert_eq!(all.len(), 2);
        let user_ids: Vec<&str> = all.iter().map(|(u, _, _)| u.as_str()).collect();
        assert!(user_ids.contains(&"@alice:localhost"));
        assert!(user_ids.contains(&"@bob:localhost"));
    }

    #[tokio::test]
    async fn test_session_tokens_multiple_users() {
        let (store, _dir) = make_store().await;
        store.save_server_user("local", "@alice:localhost").await.unwrap();
        store.save_server_user("local", "@bob:localhost").await.unwrap();
        store.save_access_token("@alice:localhost", "D1", "tok_a").await.unwrap();
        store.save_access_token("@bob:localhost", "D2", "tok_b").await.unwrap();
        let rows = store.load_session_tokens("local").await.unwrap();
        assert_eq!(rows.len(), 2);
    }

    #[tokio::test]
    async fn test_media_server_isolation() {
        let (store, _dir) = make_store().await;
        let key = serde_json::json!({"kty":"oct","k":"AAAA","alg":"A256CTR","ext":true});
        let hashes = serde_json::json!({"sha256":"abc"});
        let media = MediaInfo {
            mxc_server: "matrix.org".to_owned(),
            mxc_path: "file1".to_owned(),
            key: key.clone(),
            iv: "AAAA".to_owned(),
            hashes: hashes.clone(),
        };
        store.save_media("server_a", &media).await.unwrap();

        // Same mxc URI stored under a different pan-server name — should not be found
        let not_found = store.load_media("server_b", "matrix.org", "file1").await.unwrap();
        assert!(not_found.is_none());

        let found = store.load_media("server_a", "matrix.org", "file1").await.unwrap();
        assert!(found.is_some());
    }

    #[tokio::test]
    async fn test_upload_idempotent() {
        // save_upload uses INSERT OR IGNORE — a second call for the same URI is a no-op.
        let (store, _dir) = make_store().await;
        store.save_upload("local", "mxc://h/f1", "original.jpg", "image/jpeg").await.unwrap();
        store.save_upload("local", "mxc://h/f1", "renamed.jpg", "image/png").await.unwrap();
        let got = store.load_upload("local", "mxc://h/f1").await.unwrap().unwrap();
        // Second write is ignored; first row is preserved.
        assert_eq!(got.filename, "original.jpg");
        assert_eq!(got.mimetype, "image/jpeg");
    }

    #[tokio::test]
    async fn test_tofu_device_roundtrip() {
        let (store, _dir) = make_store().await;
        store
            .save_tofu_device("local", "@bob:localhost", "DEVICE1", "ed25519key1")
            .await
            .unwrap();
        let devices = store.load_tofu_devices("local", "@bob:localhost").await.unwrap();
        assert_eq!(devices, vec![("DEVICE1".to_owned(), "ed25519key1".to_owned())]);
    }

    #[tokio::test]
    async fn test_tofu_device_unknown_user_empty() {
        let (store, _dir) = make_store().await;
        let devices = store.load_tofu_devices("local", "@nobody:localhost").await.unwrap();
        assert!(devices.is_empty());
    }

    #[tokio::test]
    async fn test_tofu_device_does_not_overwrite_key() {
        // save_tofu_device uses INSERT OR IGNORE — the first-seen key wins
        // even if a later call reports a different one for the same device.
        let (store, _dir) = make_store().await;
        store
            .save_tofu_device("local", "@bob:localhost", "DEVICE1", "original_key")
            .await
            .unwrap();
        store
            .save_tofu_device("local", "@bob:localhost", "DEVICE1", "different_key")
            .await
            .unwrap();
        let devices = store.load_tofu_devices("local", "@bob:localhost").await.unwrap();
        assert_eq!(devices, vec![("DEVICE1".to_owned(), "original_key".to_owned())]);
    }

    #[tokio::test]
    async fn test_tofu_device_server_isolation() {
        let (store, _dir) = make_store().await;
        store
            .save_tofu_device("server_a", "@bob:localhost", "DEVICE1", "key1")
            .await
            .unwrap();
        let devices = store.load_tofu_devices("server_b", "@bob:localhost").await.unwrap();
        assert!(devices.is_empty());
    }
}
