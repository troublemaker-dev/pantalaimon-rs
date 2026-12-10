// Integration test for the D-Bus control surface (`dbus/server.rs`).
//
// Starts a private `dbus-daemon`, runs the real `DbusServer` against it, and
// talks to it the same way panctl does: a `#[zbus::proxy]` client for method
// calls, plus a signal match rule and a `MessageStream` for signals.
//
// Linux-only and requires the `ui` feature plus a `dbus-daemon` binary:
//
//     cargo test --features ui --test dbus_test
//
// A single test function is used on purpose: the server claims the
// well-known name `org.pantalaimon1`, and its task lives on the test's Tokio
// runtime, so one bus + one server per process keeps things simple.

#![cfg(all(feature = "ui", target_os = "linux"))]

use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    net::{IpAddr, Ipv4Addr},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use dashmap::DashMap;
use futures_util::StreamExt;
use pantalaimon::{
    config::ServerConfig,
    dbus::server::DbusServer,
    messages::{DaemonToUi, UiToDaemon},
    proxy::daemon::ProxyDaemon,
    store::PanStore,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use url::Url;

const TIMEOUT: Duration = Duration::from_secs(5);

#[zbus::proxy(
    interface = "org.pantalaimon1.control",
    default_service = "org.pantalaimon1",
    default_path = "/org/pantalaimon1"
)]
trait Control {
    async fn list_servers(&self) -> zbus::Result<Vec<HashMap<String, String>>>;
    async fn start_sas(
        &self,
        pan_user: &str,
        user_id: &str,
        device_id: &str,
    ) -> zbus::Result<String>;
}

#[zbus::proxy(
    interface = "org.pantalaimon1.devices",
    default_service = "org.pantalaimon1",
    default_path = "/org/pantalaimon1"
)]
trait Devices {
    async fn verify_device(
        &self,
        pan_user: &str,
        user_id: &str,
        device_id: &str,
    ) -> zbus::Result<String>;
}

/// A private session bus, killed on drop.
struct PrivateBus {
    child: Child,
    address: String,
    _dir: TempDir,
}

impl PrivateBus {
    fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let mut child = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--nopidfile")
            .arg("--print-address=1")
            .arg(format!(
                "--address=unix:path={}",
                dir.path().join("bus").display()
            ))
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon must be installed to run the D-Bus tests");

        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let address = address.trim().to_owned();
        assert!(!address.is_empty(), "dbus-daemon did not print an address");

        Self {
            child,
            address,
            _dir: dir,
        }
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn server_conf() -> ServerConfig {
    ServerConfig {
        name: "test".to_owned(),
        homeserver: Url::parse("http://127.0.0.1:9").unwrap(),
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
    }
}

/// Wait for the next signal with the given interface and member on `stream`.
async fn next_signal(
    stream: &mut zbus::MessageStream,
    interface: &str,
    member: &str,
) -> zbus::Message {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let msg = stream.next().await.expect("stream ended").unwrap();
            let hdr = msg.header();
            if hdr.message_type() == zbus::message::Type::Signal
                && hdr.interface().map(|i| i.as_str()) == Some(interface)
                && hdr.member().map(|m| m.as_str()) == Some(member)
            {
                return msg;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {interface}.{member}"))
}

#[tokio::test]
async fn test_dbus_methods_and_signals_round_trip() {
    let bus = PrivateBus::start();
    // `DbusServer` connects with `Builder::session()`, which reads this.
    // This test binary has a single test, so nothing races on the env.
    std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &bus.address);

    // ── Server ───────────────────────────────────────────────────────────────
    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let daemon = ProxyDaemon::new(server_conf(), store, dir.path().to_path_buf(), None)
        .await
        .unwrap();
    let daemons = Arc::new(DashMap::new());
    daemons.insert("test".to_owned(), daemon);

    let (pan_tx, mut pan_rx) = mpsc::channel::<UiToDaemon>(16);
    let (ui_tx, ui_rx) = mpsc::channel::<DaemonToUi>(16);
    let server = tokio::spawn(DbusServer::new(pan_tx, ui_rx, daemons).run());

    // ── Client, set up the way panctl does it ────────────────────────────────
    let conn = zbus::connection::Builder::address(bus.address.as_str())
        .build()
        .await
        .unwrap();
    let fdo = zbus::fdo::DBusProxy::new(&conn).await.unwrap();

    tokio::time::timeout(TIMEOUT, async {
        while !fdo
            .name_has_owner("org.pantalaimon1".try_into().unwrap())
            .await
            .unwrap()
        {
            assert!(
                !server.is_finished(),
                "D-Bus server exited before claiming its name"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("org.pantalaimon1 never appeared on the bus");

    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.pantalaimon1")
        .build()
        .unwrap();
    fdo.add_match_rule(rule).await.unwrap();
    let mut stream = zbus::MessageStream::from(&conn);

    let ctrl = ControlProxy::new(&conn).await.unwrap();
    let devs = DevicesProxy::new(&conn).await.unwrap();

    // ── Method returning data ────────────────────────────────────────────────
    let servers = ctrl.list_servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0]["name"], "test");
    assert_eq!(servers[0]["listen_port"], "8009");

    // ── Methods forwarding commands to the daemon (both interfaces) ─────────
    let mid = ctrl
        .start_sas("@alice:localhost", "@bob:localhost", "BOBDEV")
        .await
        .unwrap();
    match tokio::time::timeout(TIMEOUT, pan_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        UiToDaemon::StartSas {
            message_id,
            pan_user,
            user_id,
            device_id,
        } => {
            assert_eq!(message_id, mid);
            assert_eq!(pan_user, "@alice:localhost");
            assert_eq!(user_id, "@bob:localhost");
            assert_eq!(device_id, "BOBDEV");
        }
        other => panic!("expected StartSas, got {other:?}"),
    }

    let mid2 = devs
        .verify_device("@alice:localhost", "@bob:localhost", "BOBDEV")
        .await
        .unwrap();
    assert_ne!(mid2, mid, "message IDs must be unique");
    match tokio::time::timeout(TIMEOUT, pan_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        UiToDaemon::VerifyDevice { message_id, .. } => assert_eq!(message_id, mid2),
        other => panic!("expected VerifyDevice, got {other:?}"),
    }

    // ── Signals emitted from DaemonToUi messages ─────────────────────────────
    ui_tx
        .send(DaemonToUi::Response {
            message_id: mid.clone(),
            pan_user: "@alice:localhost".to_owned(),
            code: "M_OK".to_owned(),
            message: "done".to_owned(),
        })
        .await
        .unwrap();
    let msg = next_signal(&mut stream, "org.pantalaimon1.control", "Response").await;
    let body: (String, String, String, String) = msg.body().deserialize().unwrap();
    assert_eq!(
        body,
        (
            mid.clone(),
            "@alice:localhost".to_owned(),
            "M_OK".to_owned(),
            "done".to_owned()
        )
    );

    let emoji = vec![
        ("🐶".to_owned(), "Dog".to_owned()),
        ("🔑".to_owned(), "Key".to_owned()),
    ];
    ui_tx
        .send(DaemonToUi::SasShow {
            pan_user: "@alice:localhost".to_owned(),
            user_id: "@bob:localhost".to_owned(),
            device_id: "BOBDEV".to_owned(),
            transaction_id: "txn1".to_owned(),
            emoji: emoji.clone(),
        })
        .await
        .unwrap();
    let msg = next_signal(&mut stream, "org.pantalaimon1.control", "SasShow").await;
    let body: (String, String, String, String, Vec<(String, String)>) =
        msg.body().deserialize().unwrap();
    assert_eq!(body.3, "txn1");
    assert_eq!(body.4, emoji);

    ui_tx
        .send(DaemonToUi::UpdateDevices {
            pan_user: "@alice:localhost".to_owned(),
            devices: serde_json::json!([{"device_id": "BOBDEV"}]),
        })
        .await
        .unwrap();
    let msg = next_signal(&mut stream, "org.pantalaimon1.devices", "UpdateDevices").await;
    let (pan_user, devices_json): (String, String) = msg.body().deserialize().unwrap();
    assert_eq!(pan_user, "@alice:localhost");
    let devices: serde_json::Value = serde_json::from_str(&devices_json).unwrap();
    assert_eq!(devices[0]["device_id"], "BOBDEV");

    server.abort();
}
