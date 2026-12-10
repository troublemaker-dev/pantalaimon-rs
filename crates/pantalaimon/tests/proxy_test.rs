// Integration tests for the proxy route handlers.
//
// Each test spins up a `wiremock::MockServer` to stand in for the homeserver
// and drives the axum router via `tower::ServiceExt::oneshot`.

use std::{net::{IpAddr, Ipv4Addr}, sync::Arc, time::Duration};

use axum::{body::{to_bytes, Body}, http::Request};
use pantalaimon::{
    config::ServerConfig,
    proxy::{
        build_router,
        daemon::{ClientLookup, ProxyDaemon},
    },
    store::PanStore,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;
use wiremock::{
    matchers::{header, method, path, path_regex},
    Mock, MockServer, ResponseTemplate,
};

// ─── Test infrastructure ──────────────────────────────────────────────────────

fn server_conf(homeserver_url: &str) -> ServerConfig {
    ServerConfig {
        name: "test".to_owned(),
        homeserver: Url::parse(homeserver_url).unwrap(),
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

async fn make_router(mock: &MockServer) -> (axum::Router, Arc<PanStore>, TempDir) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let daemon =
        ProxyDaemon::new(server_conf(&mock.uri()), store.clone(), dir.path().to_path_buf(), None)
            .await
            .unwrap();
    (build_router(daemon), store, dir)
}

/// Like `make_router`, but also returns the daemon for direct calls.
async fn make_daemon(mock: &MockServer) -> (Arc<ProxyDaemon>, axum::Router, TempDir) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let daemon = ProxyDaemon::new(server_conf(&mock.uri()), store, dir.path().to_path_buf(), None)
        .await
        .unwrap();
    (daemon.clone(), build_router(daemon), dir)
}

async fn mount_whoami(mock: &MockServer, response: ResponseTemplate, expected_calls: u64) {
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/account/whoami"))
        .respond_with(response)
        .expect(expected_calls)
        .mount(mock)
        .await;
}

fn whoami_ok() -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({"user_id": "@alice:localhost", "device_id": "DEVICE1"}))
}

fn send_request(token: &str) -> Request<Body> {
    Request::builder()
        .method("PUT")
        .uri("/_matrix/client/v3/rooms/testroom/send/m.room.message/txn1")
        .header("Authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({"msgtype": "m.text", "body": "secret"}).to_string()))
        .unwrap()
}

/// Mount permissive mocks for OlmMachine background requests (key upload/query).
/// These aren't the subject of any assertion — they just prevent log noise.
async fn mount_crypto_noise(mock: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/keys/upload"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"one_time_key_counts": {}})),
        )
        .mount(mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/keys/query"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"device_keys": {}})),
        )
        .mount(mock)
        .await;
}

fn login_json() -> Value {
    json!({
        "user_id": "@alice:localhost",
        "device_id": "DEVICE1",
        "access_token": "syt_test_token",
        "home_server": "localhost"
    })
}

fn basic_sync_json() -> Value {
    json!({
        "next_batch": "s2",
        "rooms": {"join": {}, "leave": {}, "invite": {}},
        "to_device": {"events": []},
        "device_lists": {"changed": [], "left": []},
        "device_one_time_keys_count": {}
    })
}

/// Perform a login through the proxy and return the router for further use.
/// Mounts the required homeserver stub on `mock`.
async fn do_login(router: axum::Router, mock: &MockServer) -> axum::Router {
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_json()))
        .mount(mock)
        .await;

    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/login")
        .header("content-type", "application/json")
        .body(Body::from(json!({"type": "m.login.password", "password": "pw"}).to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200, "login should succeed");
    router
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// Unrecognised paths fall through to the homeserver unchanged.
#[tokio::test]
async fn test_fallback_proxies_unknown_route() {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/some/custom/endpoint"))
        .respond_with(ResponseTemplate::new(200).set_body_string("pong"))
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder().uri("/some/custom/endpoint").body(Body::empty()).unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&bytes[..], b"pong");
}

/// Successful login is forwarded, the client is registered, and subsequent
/// incremental syncs with the token are processed rather than just proxied.
#[tokio::test]
async fn test_login_success_registers_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, _store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(basic_sync_json()))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .uri("/_matrix/client/v3/sync?since=s1&timeout=0")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = body_json(resp).await;
    // process_sync ran and preserved next_batch
    assert_eq!(body["next_batch"], "s2");
}

/// A non-2xx homeserver response on login is forwarded as-is.
#[tokio::test]
async fn test_login_upstream_failure_forwarded() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/login"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(json!({"errcode": "M_FORBIDDEN", "error": "Bad password"})),
        )
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/login")
        .header("content-type", "application/json")
        .body(Body::from(json!({"password": "wrong"}).to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 403);
    let body = body_json(resp).await;
    assert_eq!(body["errcode"], "M_FORBIDDEN");
}

/// The r0 login route behaves identically to v3.
#[tokio::test]
async fn test_login_r0_route_works() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/r0/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(login_json()))
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/r0/login")
        .header("content-type", "application/json")
        .body(Body::from(json!({"type": "m.login.password", "password": "pw"}).to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
}

/// Initial sync (no `since`) is proxy-passed directly without buffering/processing.
#[tokio::test]
async fn test_sync_initial_is_proxied_directly() {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(basic_sync_json()))
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    // No `since` → initial sync
    let req = Request::builder()
        .uri("/_matrix/client/v3/sync?timeout=30000")
        .header("Authorization", "Bearer any_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = body_json(resp).await;
    assert_eq!(body["next_batch"], "s2");
}

/// Incremental sync with an unknown token is forwarded without crypto processing.
#[tokio::test]
async fn test_sync_incremental_unknown_token_proxied() {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(basic_sync_json()))
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .uri("/_matrix/client/v3/sync?since=s1&timeout=0")
        .header("Authorization", "Bearer unknown_tok")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
}

/// Incremental sync with a registered client runs `process_sync`.
#[tokio::test]
async fn test_sync_incremental_with_registered_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, _store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(basic_sync_json()))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .uri("/_matrix/client/v3/sync?since=s1&timeout=0")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = body_json(resp).await;
    assert_eq!(body["next_batch"], "s2");
}

/// Send with no auth token is forwarded to the homeserver without encryption.
#[tokio::test]
async fn test_send_no_token_proxied() {
    let mock = MockServer::start().await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"event_id": "$ev:h"})))
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .method("PUT")
        .uri("/_matrix/client/v3/rooms/testroom/send/m.room.message/txn1")
        .header("content-type", "application/json")
        .body(Body::from(json!({"msgtype": "m.text", "body": "hi"}).to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
}

/// After login, sending to a non-encrypted room is forwarded as plaintext.
/// The proxy checks the room encryption state (404 → not encrypted) and
/// returns `SendOutcome::NotEncrypted`, so the original body passes through.
#[tokio::test]
async fn test_send_unencrypted_room_forwarded_plaintext() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, _store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    // Room encryption state: 404 → not encrypted
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/rooms/testroom/state/m.room.encryption"))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(json!({"errcode": "M_NOT_FOUND"})),
        )
        .mount(&mock)
        .await;

    // Forwarded plaintext send
    Mock::given(method("PUT"))
        .and(path("/_matrix/client/v3/rooms/testroom/send/m.room.message/txn1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"event_id": "$ev1:h"})))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .method("PUT")
        .uri("/_matrix/client/v3/rooms/testroom/send/m.room.message/txn1")
        .header("Authorization", "Bearer syt_test_token")
        .header("content-type", "application/json")
        .body(Body::from(json!({"msgtype": "m.text", "body": "hello"}).to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = body_json(resp).await;
    assert_eq!(body["event_id"], "$ev1:h");
}

/// Upload with a token the homeserver rejects is forwarded unchanged (no
/// AES encryption applied), so the client sees the homeserver's own error.
/// A token pantalaimon cannot check is refused instead; see
/// `test_upload_fails_closed_when_client_unavailable`.
#[tokio::test]
async fn test_upload_unknown_token_not_encrypted() {
    let mock = MockServer::start().await;
    mount_whoami(
        &mock,
        ResponseTemplate::new(401).set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN"})),
        1,
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/_matrix/media/v3/upload"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"content_uri": "mxc://h/abc"})),
        )
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/media/v3/upload?filename=test.txt")
        .header("Authorization", "Bearer unknown")
        .header("content-type", "text/plain")
        .body(Body::from("hello world"))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = body_json(resp).await;
    assert_eq!(body["content_uri"], "mxc://h/abc");
}

/// Upload from a registered user encrypts the body (AES-256-CTR) and stores
/// the encryption keys in PanStore keyed by the returned mxc URI.
#[tokio::test]
async fn test_upload_known_token_stores_encryption_keys() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let daemon =
        ProxyDaemon::new(server_conf(&mock.uri()), store.clone(), dir.path().to_path_buf(), None)
            .await
            .unwrap();
    let router = build_router(daemon);
    let router = do_login(router, &mock).await;

    Mock::given(method("POST"))
        .and(path("/_matrix/media/v3/upload"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"content_uri": "mxc://localhost/xyz789"})),
        )
        .mount(&mock)
        .await;

    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/media/v3/upload?filename=secret.bin")
        .header("Authorization", "Bearer syt_test_token")
        .header("content-type", "application/octet-stream")
        .body(Body::from(b"secret content".to_vec()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);

    let media = store.load_media("test", "localhost", "xyz789").await.unwrap();
    assert!(media.is_some(), "encryption keys must be stored after upload");
    let media = media.unwrap();
    assert!(!media.iv.is_empty(), "iv should be stored");
    assert!(media.hashes.is_object(), "hashes should be stored");
}

/// Download for media with no stored keys is proxied to the homeserver.
#[tokio::test]
async fn test_download_no_stored_keys_proxied() {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/_matrix/media/v3/download/matrix.org/abc123"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/octet-stream")
                .set_body_bytes(b"raw file bytes".to_vec()),
        )
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .uri("/_matrix/media/v3/download/matrix.org/abc123")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&bytes[..], b"raw file bytes");
}

/// Download, decrypt, and return the plaintext when keys are stored.
///
/// Uploads a file so the proxy encrypts it and stores the keys, then captures
/// the actual ciphertext that was forwarded to the mock homeserver during
/// upload, serves that ciphertext back on download, and verifies the proxy
/// decrypts it to the original plaintext.
#[tokio::test]
async fn test_download_stored_keys_decrypts() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let daemon =
        ProxyDaemon::new(server_conf(&mock.uri()), store.clone(), dir.path().to_path_buf(), None)
            .await
            .unwrap();
    let router = build_router(daemon);
    let router = do_login(router, &mock).await;

    let plaintext = b"decryption test content";

    // ── Step 1: upload — proxy encrypts body and forwards ciphertext ──────────
    Mock::given(method("POST"))
        .and(path("/_matrix/media/v3/upload"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"content_uri": "mxc://localhost/dec_test"})),
        )
        .mount(&mock)
        .await;

    let upload_req = Request::builder()
        .method("POST")
        .uri("/_matrix/media/v3/upload")
        .header("Authorization", "Bearer syt_test_token")
        .header("content-type", "application/octet-stream")
        .body(Body::from(plaintext.to_vec()))
        .unwrap();
    router.clone().oneshot(upload_req).await.unwrap();

    // ── Step 2: retrieve the actual ciphertext sent to the mock ───────────────
    // wiremock records all received requests; find the upload body.
    let received = mock.received_requests().await.unwrap();
    let ciphertext = received
        .iter()
        .find(|r| r.url.path().ends_with("/upload"))
        .map(|r| r.body.clone())
        .expect("proxy must have forwarded the upload to the mock homeserver");

    // ── Step 3: serve that same ciphertext back on download ───────────────────
    Mock::given(method("GET"))
        .and(path("/_matrix/media/v3/download/localhost/dec_test"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/octet-stream")
                .set_body_bytes(ciphertext),
        )
        .mount(&mock)
        .await;

    let dl_req = Request::builder()
        .uri("/_matrix/media/v3/download/localhost/dec_test")
        .body(Body::empty())
        .unwrap();
    let dl_resp = router.oneshot(dl_req).await.unwrap();
    assert_eq!(dl_resp.status(), 200);
    let dl_bytes = to_bytes(dl_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&dl_bytes[..], plaintext, "downloaded bytes must equal the original plaintext");
}

/// Search returns M_NOT_FOUND when search_requests is false (default).
#[tokio::test]
async fn test_search_disabled_returns_404() {
    let mock = MockServer::start().await;
    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/search")
        .header("content-type", "application/json")
        .body(Body::from(json!({"search_categories": {}}).to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 404);
    let body = body_json(resp).await;
    assert_eq!(body["errcode"], "M_NOT_FOUND");
}

/// When search_requests is enabled, the search endpoint is forwarded to the homeserver.
#[tokio::test]
async fn test_search_enabled_forwards_to_homeserver() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"search_categories": {}})))
        .mount(&mock)
        .await;

    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let mut conf = server_conf(&mock.uri());
    conf.search_requests = true;
    let daemon = ProxyDaemon::new(conf, store, dir.path().to_path_buf(), None).await.unwrap();
    let router = build_router(daemon);

    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/search")
        .header("content-type", "application/json")
        .body(Body::from(json!({"search_categories": {}}).to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
}

/// The /messages endpoint (paginated history) is forwarded and the response returned.
/// Encrypted events that can't be decrypted (no session) pass through as-is.
#[tokio::test]
async fn test_messages_endpoint_proxied() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, _store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/rooms/!testroom:localhost/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chunk": [
                {"type": "m.room.message", "content": {"msgtype": "m.text", "body": "hello"}, "event_id": "$e1:h"}
            ],
            "start": "t1",
            "end": "t2"
        })))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .uri("/_matrix/client/v3/rooms/!testroom:localhost/messages?dir=b&limit=20")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = body_json(resp).await;
    assert_eq!(body["chunk"][0]["type"], "m.room.message");
}

/// The r0 sync route behaves identically to v3.
#[tokio::test]
async fn test_sync_r0_route_works() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, _store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    Mock::given(method("GET"))
        .and(path("/_matrix/client/r0/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(basic_sync_json()))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .uri("/_matrix/client/r0/sync?since=s1&timeout=0")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
}

/// IgnoreVerification flag is plumbed through to the server config.
#[tokio::test]
async fn test_ignore_verification_config_propagated() {
    let mock = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let mut conf = server_conf(&mock.uri());
    conf.ignore_verification = true;
    let daemon =
        ProxyDaemon::new(conf.clone(), store, dir.path().to_path_buf(), None).await.unwrap();
    // Verify the flag is on the daemon's server config.
    assert!(daemon.server_conf.ignore_verification);
}

/// Download with a three-segment path (server/id/filename) resolves correctly.
#[tokio::test]
async fn test_download_with_filename_segment_proxied() {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/_matrix/media/v3/download/matrix.org/abc123/photo.jpg"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "image/jpeg")
                .set_body_bytes(b"jpeg data".to_vec()),
        )
        .mount(&mock)
        .await;

    let (router, _store, _dir) = make_router(&mock).await;
    let req = Request::builder()
        .uri("/_matrix/media/v3/download/matrix.org/abc123/photo.jpg")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&bytes[..], b"jpeg data");
}

/// A successful logout purges the saved access token and the crypto store,
/// so the session isn't restored on the next daemon startup.
#[tokio::test]
async fn test_logout_purges_session() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let dir = TempDir::new().unwrap();
    let store = Arc::new(PanStore::new(dir.path()).await.unwrap());
    let daemon =
        ProxyDaemon::new(server_conf(&mock.uri()), store.clone(), dir.path().to_path_buf(), None)
            .await
            .unwrap();
    let router = build_router(daemon);
    let router = do_login(router, &mock).await;

    let crypto_dir = pantalaimon::client::crypto_store_dir(
        dir.path(),
        "@alice:localhost",
        "DEVICE1",
    );
    assert!(crypto_dir.exists(), "crypto store should exist after login");
    assert_eq!(
        store.load_access_token("@alice:localhost", "DEVICE1").await.unwrap(),
        Some("syt_test_token".to_owned())
    );

    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/logout")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);

    assert!(
        store.load_access_token("@alice:localhost", "DEVICE1").await.unwrap().is_none(),
        "access token should be deleted after logout"
    );
    assert!(!crypto_dir.exists(), "crypto store should be removed after logout");
}

/// A non-2xx logout response (homeserver rejected it) leaves the session
/// untouched — we must not purge local state the homeserver didn't accept.
#[tokio::test]
async fn test_logout_upstream_failure_keeps_session() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            json!({"errcode": "M_UNKNOWN_TOKEN", "error": "Invalid token"}),
        ))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/logout")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 401);

    assert_eq!(
        store.load_access_token("@alice:localhost", "DEVICE1").await.unwrap(),
        Some("syt_test_token".to_owned()),
        "session must survive a rejected logout"
    );
}

/// `logout/all` purges every device belonging to the calling user, not just
/// the one that made the request.
#[tokio::test]
async fn test_logout_all_purges_every_device() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    // A second device for the same user, as if it had logged in previously.
    store.save_server_user("test", "@alice:localhost").await.unwrap();
    store.save_access_token("@alice:localhost", "DEVICE2", "syt_other_token").await.unwrap();

    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout/all"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&mock)
        .await;

    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/logout/all")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);

    assert!(store.load_access_token("@alice:localhost", "DEVICE1").await.unwrap().is_none());
    assert!(store.load_access_token("@alice:localhost", "DEVICE2").await.unwrap().is_none());
}

// ─── Route matching ───────────────────────────────────────────────────────────
//
// Most intercepted handlers forward to the homeserver just like the fallback,
// so a route pattern that silently stops matching (e.g. after an axum path
// syntax change) would not fail the tests above. These tests assert behaviour
// that only the dedicated handler produces, for every path variant registered.

/// Every registered download path form is routed to the `download` handler,
/// which decrypts media whose keys are stored. The fallback would return the
/// ciphertext unchanged.
#[tokio::test]
async fn test_download_all_route_variants_decrypt() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;

    let (router, _store, _dir) = make_router(&mock).await;
    let router = do_login(router, &mock).await;

    let plaintext = b"route variant content";

    Mock::given(method("POST"))
        .and(path("/_matrix/media/v3/upload"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"content_uri": "mxc://localhost/route_test"})),
        )
        .mount(&mock)
        .await;

    let upload_req = Request::builder()
        .method("POST")
        .uri("/_matrix/media/v3/upload")
        .header("Authorization", "Bearer syt_test_token")
        .header("content-type", "application/octet-stream")
        .body(Body::from(plaintext.to_vec()))
        .unwrap();
    let upload_resp = router.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_resp.status(), 200);

    let ciphertext = mock
        .received_requests()
        .await
        .unwrap()
        .iter()
        .find(|r| r.url.path().ends_with("/upload"))
        .map(|r| r.body.clone())
        .expect("proxy must have forwarded the upload");
    assert_ne!(&ciphertext[..], plaintext, "upload must have been encrypted");

    Mock::given(method("GET"))
        .and(path_regex(r"^/_matrix/media/(v1|v3|r0)/download/localhost/route_test(/[^/]+)?$"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/octet-stream")
                .set_body_bytes(ciphertext),
        )
        .mount(&mock)
        .await;

    for uri in [
        "/_matrix/media/v1/download/localhost/route_test",
        "/_matrix/media/v3/download/localhost/route_test",
        "/_matrix/media/r0/download/localhost/route_test",
        "/_matrix/media/v1/download/localhost/route_test/file.bin",
        "/_matrix/media/v3/download/localhost/route_test/file.bin",
        "/_matrix/media/r0/download/localhost/route_test/file.bin",
    ] {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 200, "{uri}");
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], plaintext, "{uri} must be decrypted by the download handler");
    }
}

/// Both send routes reach `send_message`, which extracts the room ID from the
/// path and checks the room's encryption state. The fallback would forward the
/// PUT without that check.
#[tokio::test]
async fn test_send_all_route_variants_intercepted() {
    for version in ["r0", "v3"] {
        let mock = MockServer::start().await;
        mount_crypto_noise(&mock).await;

        let (router, _store, _dir) = make_router(&mock).await;
        let router = do_login(router, &mock).await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/client/(r0|v3)/rooms/testroom/state/m\.room\.encryption"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"errcode": "M_NOT_FOUND"})),
            )
            .expect(1)
            .named(format!("{version} encryption state lookup"))
            .mount(&mock)
            .await;

        let send_path = format!("/_matrix/client/{version}/rooms/testroom/send/m.room.message/txn1");
        Mock::given(method("PUT"))
            .and(path(send_path.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"event_id": "$ev1:h"})))
            .mount(&mock)
            .await;

        let req = Request::builder()
            .method("PUT")
            .uri(send_path.as_str())
            .header("Authorization", "Bearer syt_test_token")
            .header("content-type", "application/json")
            .body(Body::from(json!({"msgtype": "m.text", "body": "hello"}).to_string()))
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 200, "{send_path}");
        mock.verify().await;
    }
}

/// Both search routes reach `search` (404 when disabled) and answer OPTIONS
/// locally. The fallback would forward to the homeserver, which has no mocks
/// here and would not return the M_NOT_FOUND body or a 200 for OPTIONS.
#[tokio::test]
async fn test_search_all_route_variants_intercepted() {
    let mock = MockServer::start().await;
    let (router, _store, _dir) = make_router(&mock).await;

    for version in ["r0", "v3"] {
        let uri = format!("/_matrix/client/{version}/search");

        let req = Request::builder()
            .method("POST")
            .uri(uri.as_str())
            .header("content-type", "application/json")
            .body(Body::from(json!({"search_categories": {}}).to_string()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 404, "{uri}");
        assert_eq!(body_json(resp).await["error"], "Local search is not enabled", "{uri}");

        let req = Request::builder().method("OPTIONS").uri(uri.as_str()).body(Body::empty()).unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), 200, "{uri} OPTIONS");
    }

    assert!(
        mock.received_requests().await.unwrap().is_empty(),
        "search routes must not reach the homeserver when search is disabled"
    );
}

// ─── Resumed sessions (token not seen at login) ───────────────────────────────

/// A client that resumes with a stored token, without logging in through
/// pantalaimon, gets a PanClient auto-created via the spec whoami endpoint.
#[tokio::test]
async fn test_resumed_session_auto_creates_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_whoami(&mock, whoami_ok(), 2).await; // lookup + re-check under the user lock

    let (daemon, _router, _dir) = make_daemon(&mock).await;
    match daemon.lookup_client("syt_resumed").await {
        ClientLookup::Found(client) => assert_eq!(client.user_id, "@alice:localhost"),
        _ => panic!("expected a client for a valid resumed token"),
    }
    // Second lookup takes the fast path (no further whoami).
    assert!(daemon.resolve_client("syt_resumed").await.is_some());
}

/// Concurrent first requests with the same token create exactly one
/// PanClient; the second waits for the first instead of seeing no client.
#[tokio::test]
async fn test_concurrent_first_lookups_create_one_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_whoami(&mock, whoami_ok().set_delay(Duration::from_millis(200)), 2).await; // lookup + re-check under the user lock

    let (daemon, _router, _dir) = make_daemon(&mock).await;
    let (a, b) = tokio::join!(
        daemon.lookup_client("syt_resumed"),
        daemon.lookup_client("syt_resumed"),
    );
    match (a, b) {
        (ClientLookup::Found(a), ClientLookup::Found(b)) => assert!(Arc::ptr_eq(&a, &b)),
        _ => panic!("both lookups should find the same client"),
    }
}

/// If whoami fails for a reason other than a rejected token, there is no
/// client to encrypt with: the send is refused, not forwarded as plaintext.
#[tokio::test]
async fn test_send_fails_closed_when_client_unavailable() {
    let mock = MockServer::start().await;
    mount_whoami(&mock, ResponseTemplate::new(502), 1).await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"event_id": "$leak:h"})))
        .expect(0)
        .mount(&mock)
        .await;

    let (_daemon, router, _dir) = make_daemon(&mock).await;
    let resp = router.oneshot(send_request("syt_resumed")).await.unwrap();
    assert_eq!(resp.status(), 503);
}

/// A token the homeserver rejects is forwarded unchanged so the client sees
/// the homeserver's own 401 (and can re-authenticate).
#[tokio::test]
async fn test_send_with_rejected_token_forwarded() {
    let mock = MockServer::start().await;
    mount_whoami(
        &mock,
        ResponseTemplate::new(401).set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN"})),
        1,
    )
    .await;
    Mock::given(method("PUT"))
        .and(path("/_matrix/client/v3/rooms/testroom/send/m.room.message/txn1"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN"})),
        )
        .expect(1)
        .mount(&mock)
        .await;

    let (_daemon, router, _dir) = make_daemon(&mock).await;
    let resp = router.oneshot(send_request("syt_bad")).await.unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(body_json(resp).await["errcode"], "M_UNKNOWN_TOKEN");
}

fn upload_request(token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/_matrix/media/v3/upload?filename=secret.txt")
        .header("Authorization", format!("Bearer {token}"))
        .header("content-type", "text/plain")
        .body(Body::from("attachment plaintext"))
        .unwrap()
}

/// Upload follows the send rule: no client for a valid-looking token means
/// the upload is refused, not sent to the homeserver unencrypted.
#[tokio::test]
async fn test_upload_fails_closed_when_client_unavailable() {
    let mock = MockServer::start().await;
    mount_whoami(&mock, ResponseTemplate::new(502), 1).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/media/v3/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"content_uri": "mxc://h/leak"})))
        .expect(0)
        .mount(&mock)
        .await;

    let (_daemon, router, _dir) = make_daemon(&mock).await;
    let resp = router.oneshot(upload_request("syt_resumed")).await.unwrap();
    assert_eq!(resp.status(), 503);
}

/// A resumed session's first upload auto-creates its client and is
/// encrypted (previously only tokens already in the cache were encrypted).
#[tokio::test]
async fn test_upload_from_resumed_session_is_encrypted() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_whoami(&mock, whoami_ok(), 2).await; // lookup + re-check under the user lock
    Mock::given(method("POST"))
        .and(path("/_matrix/media/v3/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"content_uri": "mxc://h/abc"})))
        .expect(1)
        .mount(&mock)
        .await;

    let (_daemon, router, _dir) = make_daemon(&mock).await;
    let resp = router.oneshot(upload_request("syt_resumed")).await.unwrap();
    assert_eq!(resp.status(), 200);

    let uploads: Vec<_> = mock
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/_matrix/media/v3/upload")
        .collect();
    assert_eq!(uploads.len(), 1);
    assert_ne!(uploads[0].body, b"attachment plaintext", "upload was not encrypted");
}

/// Logout as the first request of a resumed session auto-creates the
/// client (saving the session) and then purges it. The save must not land
/// after the purge and bring the session back.
#[tokio::test]
async fn test_logout_as_first_request_leaves_no_saved_session() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_whoami(&mock, whoami_ok(), 2).await; // lookup + re-check under the user lock
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&mock)
        .await;

    let (daemon, router, _dir) = make_daemon(&mock).await;
    let req = Request::builder()
        .method("POST")
        .uri("/_matrix/client/v3/logout")
        .header("Authorization", "Bearer syt_resumed")
        .body(Body::from("{}"))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(daemon.store.load_access_token("@alice:localhost", "DEVICE1").await.unwrap().is_none());
    assert!(daemon.store.load_session_tokens("test").await.unwrap().is_empty());
}

// ─── One device per user: rotation, stale devices, second devices ────────────

const T1: &str = "syt_test_token"; // DEVICE1, from login_json()

/// whoami for one specific token.
async fn mount_whoami_for(mock: &MockServer, token: &str, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/account/whoami"))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(response)
        .mount(mock)
        .await;
}

/// `GET /devices` for one token, listing `devices`.
async fn mount_devices_for(mock: &MockServer, token: &str, devices: &[&str]) {
    let list: Vec<_> = devices.iter().map(|d| json!({"device_id": d})).collect();
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/devices"))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"devices": list})))
        .mount(mock)
        .await;
}

fn whoami_device(device_id: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({"user_id": "@alice:localhost", "device_id": device_id}))
}

fn token_rejected(soft_logout: bool) -> ResponseTemplate {
    ResponseTemplate::new(401)
        .set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN", "soft_logout": soft_logout}))
}

fn some(sessions: Vec<(String, String, String)>) -> Vec<(String, String, Option<String>)> {
    sessions.into_iter().map(|(u, d, t)| (u, d, Some(t))).collect()
}

async fn saved_token(daemon: &ProxyDaemon, device_id: &str) -> Option<String> {
    daemon.store.load_access_token("@alice:localhost", device_id).await.unwrap()
}

fn post(uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::from("{}"))
        .unwrap()
}

/// A new token for the same device (refresh / re-login upstream) switches
/// the existing client to it, saves it, and retires the old token.
#[tokio::test]
async fn test_same_device_token_rotation_updates_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    mount_whoami_for(&mock, "syt_rotated", whoami_device("DEVICE1")).await;
    mount_whoami_for(&mock, T1, token_rejected(true)).await;
    let client = match daemon.lookup_client("syt_rotated").await {
        ClientLookup::Found(c) => c,
        _ => panic!("rotated token should resolve to the existing client"),
    };
    assert_eq!(client.device_id, "DEVICE1");
    // Every crypto call (keys/upload, keys/claim, sendToDevice…) uses this.
    assert_eq!(client.access_token(), "syt_rotated");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some("syt_rotated"));

    // The old token no longer maps to the client: it would need whoami,
    // which is rejected.
    assert!(matches!(daemon.lookup_client(T1).await, ClientLookup::NotAuthenticated));
}

/// Under refresh tokens the old token can stay valid for a while, and a
/// long-poll started with it returns after the client moved on. A second
/// valid token for the same device is accepted without switching the
/// client or the saved token, so the two never flip back and forth.
#[tokio::test]
async fn test_second_valid_token_same_device_does_not_flip() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    mount_whoami_for(&mock, "syt_new", whoami_device("DEVICE1")).await;
    mount_whoami_for(&mock, T1, whoami_device("DEVICE1")).await;

    let client = match daemon.lookup_client("syt_new").await {
        ClientLookup::Found(c) => c,
        _ => panic!("second token for the served device should resolve"),
    };
    assert_eq!(client.access_token(), T1);
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some(T1));
    // Both tokens resolve to the same client.
    assert!(matches!(daemon.lookup_client(T1).await, ClientLookup::Found(_)));
    assert!(matches!(daemon.lookup_client("syt_new").await, ClientLookup::Found(_)));
    assert_eq!(client.access_token(), T1);
}

/// The device refreshes early: its new token is accepted while the old one
/// still works, and once the old one dies the client moves to the new one
/// (its own homeserver calls would otherwise all get 401).
#[tokio::test]
async fn test_client_advances_when_current_token_dies() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;
    daemon.set_token_recheck_interval(std::time::Duration::ZERO);

    mount_whoami_for(&mock, "syt_new", whoami_device("DEVICE1")).await;
    mount_whoami_for(&mock, T1, whoami_device("DEVICE1")).await;
    let ClientLookup::Found(client) = daemon.lookup_client("syt_new").await else {
        panic!("new token should resolve");
    };
    assert_eq!(client.access_token(), T1);

    // T1 expires.
    mock.reset().await;
    mount_crypto_noise(&mock).await;
    mount_whoami_for(&mock, T1, token_rejected(true)).await;

    assert!(matches!(daemon.lookup_client("syt_new").await, ClientLookup::Found(_)));
    assert_eq!(client.access_token(), "syt_new");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some("syt_new"));
    assert!(matches!(daemon.lookup_client(T1).await, ClientLookup::NotAuthenticated));
}

/// A straggler with a token that was dropped from the extras (more than
/// three newer ones since) keeps its original place in the order: it never
/// becomes current, and the device's real newest token still can.
#[tokio::test]
async fn test_reseen_evicted_token_does_not_roll_back() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;
    daemon.set_token_recheck_interval(Duration::ZERO);

    mount_whoami_for(&mock, T1, whoami_device("DEVICE1")).await;
    for t in ["syt_a", "syt_b", "syt_c", "syt_d"] {
        mount_whoami_for(&mock, t, whoami_device("DEVICE1")).await;
        assert!(matches!(daemon.lookup_client(t).await, ClientLookup::Found(_)));
    }
    // syt_a has been evicted from the extras by now.

    mock.reset().await;
    mount_crypto_noise(&mock).await;
    mount_whoami_for(&mock, T1, token_rejected(true)).await;
    mount_whoami_for(&mock, "syt_a", whoami_device("DEVICE1")).await;

    let ClientLookup::Found(client) = daemon.lookup_client("syt_a").await else { panic!() };
    assert_ne!(client.access_token(), "syt_a", "rolled back to an evicted token");

    assert!(matches!(daemon.lookup_client("syt_d").await, ClientLookup::Found(_)));
    assert_eq!(client.access_token(), "syt_d");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some("syt_d"));
}

/// A request with an older extra token never moves the client back.
#[tokio::test]
async fn test_client_never_advances_to_older_token() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;
    daemon.set_token_recheck_interval(std::time::Duration::ZERO);

    for t in ["syt_a", "syt_b", T1] {
        mount_whoami_for(&mock, t, whoami_device("DEVICE1")).await;
    }
    let ClientLookup::Found(client) = daemon.lookup_client("syt_a").await else { panic!() };
    assert!(matches!(daemon.lookup_client("syt_b").await, ClientLookup::Found(_)));

    mock.reset().await;
    mount_crypto_noise(&mock).await;
    mount_whoami_for(&mock, T1, token_rejected(true)).await;
    mount_whoami_for(&mock, "syt_b", token_rejected(true)).await;

    // syt_a is not the newest token: no move.
    assert!(matches!(daemon.lookup_client("syt_a").await, ClientLookup::Found(_)));
    assert_eq!(client.access_token(), T1);
    // syt_b is: the client moves to it.
    assert!(matches!(daemon.lookup_client("syt_b").await, ClientLookup::Found(_)));
    assert_eq!(client.access_token(), "syt_b");
    // syt_b later dies too, but syt_a is older: the client stays put.
    assert!(matches!(daemon.lookup_client("syt_a").await, ClientLookup::Found(_)));
    assert_eq!(client.access_token(), "syt_b");
}

/// Rotating tokens do not pile up in the token map.
#[tokio::test]
async fn test_extra_tokens_are_bounded() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    mount_whoami_for(&mock, T1, whoami_device("DEVICE1")).await;
    for i in 0..20 {
        let t = format!("syt_rot{i}");
        mount_whoami_for(&mock, &t, whoami_device("DEVICE1")).await;
        assert!(matches!(daemon.lookup_client(&t).await, ClientLookup::Found(_)));
    }
    // The client's own token plus at most three extras.
    assert_eq!(daemon.mapped_token_count("@alice:localhost"), 4);
}

/// A second device of a user whose served device is still valid is refused:
/// its sends get 503, and its logout leaves the other session alone.
#[tokio::test]
async fn test_second_device_of_same_user_not_aliased() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    mount_whoami_for(&mock, "syt_device2", whoami_device("DEVICE2")).await;
    mount_whoami_for(&mock, T1, whoami_device("DEVICE1")).await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"event_id": "$x:h"})))
        .expect(0)
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&mock)
        .await;

    assert!(matches!(daemon.lookup_client("syt_device2").await, ClientLookup::Unavailable { .. }));

    let resp = router.clone().oneshot(send_request("syt_device2")).await.unwrap();
    assert_eq!(resp.status(), 503);

    let resp = router.oneshot(post("/_matrix/client/v3/logout", "syt_device2")).await.unwrap();
    assert_eq!(resp.status(), 200);

    let client = daemon.resolve_client(T1).await.expect("DEVICE1 client");
    assert_eq!(client.device_id, "DEVICE1");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some(T1));
}

/// If the served device's token is dead (logged out upstream without going
/// through pantalaimon), a new device of the same user replaces it.
#[tokio::test]
async fn test_stale_device_replaced_by_new_device() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;
    let device1_store =
        pantalaimon::client::crypto_store_dir(dir.path(), "@alice:localhost", "DEVICE1");
    assert!(device1_store.exists());

    mount_whoami_for(&mock, "syt_device2", whoami_device("DEVICE2")).await;
    mount_whoami_for(&mock, T1, token_rejected(false)).await;
    mount_devices_for(&mock, "syt_device2", &["DEVICE2"]).await;

    let client = match daemon.lookup_client("syt_device2").await {
        ClientLookup::Found(c) => c,
        _ => panic!("new device should replace the stale one"),
    };
    assert_eq!(client.device_id, "DEVICE2");
    assert_eq!(saved_token(&daemon, "DEVICE2").await.as_deref(), Some("syt_device2"));
    assert_eq!(saved_token(&daemon, "DEVICE1").await, None);
    // An unknown token does not prove the device is gone: keep its keys.
    assert!(device1_store.exists());
}

/// Synapse with MAS reports an expired token as `M_UNKNOWN_TOKEN` with
/// `soft_logout: false`, like a revoked one. If the served device is still
/// on the account's device list it is alive: keep it, refuse the newcomer.
#[tokio::test]
async fn test_rejected_token_of_listed_device_does_not_evict() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    mount_whoami_for(&mock, "syt_device2", whoami_device("DEVICE2")).await;
    mount_whoami_for(&mock, T1, token_rejected(false)).await;
    mount_devices_for(&mock, "syt_device2", &["DEVICE1", "DEVICE2"]).await;

    assert!(matches!(daemon.lookup_client("syt_device2").await, ClientLookup::Unavailable { .. }));
    assert_eq!(daemon.pan_clients.get("@alice:localhost").unwrap().device_id, "DEVICE1");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some(T1));
}

/// Same at startup: a legacy device whose token is rejected but which is
/// still listed upstream keeps its saved session.
#[tokio::test]
async fn test_restore_selection_keeps_listed_device_with_rejected_token() {
    let mock = MockServer::start().await;
    let (daemon, _router, _dir) = make_daemon(&mock).await;
    for (device, token) in [("DEVICE1", "t1"), ("DEVICE2", "t2")] {
        daemon.store.save_access_token("@alice:localhost", device, token).await.unwrap();
    }
    daemon.store.save_server_user("test", "@alice:localhost").await.unwrap();
    mount_whoami_for(&mock, "t1", token_rejected(false)).await;
    mount_whoami_for(&mock, "t2", whoami_device("DEVICE2")).await;
    mount_devices_for(&mock, "t2", &["DEVICE1", "DEVICE2"]).await;

    let sessions = daemon.store.load_session_tokens("test").await.unwrap();
    daemon.select_sessions_to_restore(some(sessions)).await;
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some("t1"));
}

/// Two newer tokens arriving together while the client's token is dead:
/// the client and the saved token end up on the same token, and both new
/// tokens still resolve.
#[tokio::test(flavor = "multi_thread")]
async fn test_concurrent_rotations_agree() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    mount_whoami_for(&mock, T1, token_rejected(true)).await;
    for t in ["syt_2", "syt_3"] {
        mount_whoami_for(&mock, t, whoami_device("DEVICE1")).await;
    }
    let (a, b) =
        tokio::join!(daemon.lookup_client("syt_2"), daemon.lookup_client("syt_3"));
    let (ClientLookup::Found(client), ClientLookup::Found(_)) = (a, b) else { panic!() };

    let current = client.access_token();
    assert!(current == "syt_2" || current == "syt_3");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some(current.as_str()));
    assert!(matches!(daemon.lookup_client(&current).await, ClientLookup::Found(_)));
}

/// An expired token (`soft_logout`, e.g. short-lived tokens under refresh
/// or MAS) means the served device is alive and will refresh. A second
/// device must not evict it.
#[tokio::test]
async fn test_expired_served_token_does_not_evict_device() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;
    let device1_store =
        pantalaimon::client::crypto_store_dir(dir.path(), "@alice:localhost", "DEVICE1");

    mount_whoami_for(&mock, "syt_device2", whoami_device("DEVICE2")).await;
    mount_whoami_for(&mock, T1, token_rejected(true)).await;

    assert!(matches!(daemon.lookup_client("syt_device2").await, ClientLookup::Unavailable { .. }));
    assert_eq!(daemon.pan_clients.get("@alice:localhost").unwrap().device_id, "DEVICE1");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some(T1));
    assert!(device1_store.exists());

    // DEVICE1 comes back with its refreshed token and is served as before.
    mount_whoami_for(&mock, "syt_refreshed", whoami_device("DEVICE1")).await;
    assert!(matches!(daemon.lookup_client("syt_refreshed").await, ClientLookup::Found(_)));
}

/// A refused second-device token is remembered briefly, so a polling client
/// does not cost two whoami calls per request.
#[tokio::test]
async fn test_refused_second_device_is_cached() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    for (token, device) in [("syt_device2", "DEVICE2"), (T1, "DEVICE1")] {
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/account/whoami"))
            .and(header("authorization", format!("Bearer {token}").as_str()))
            .respond_with(whoami_device(device))
            .expect(1)
            .mount(&mock)
            .await;
    }

    for _ in 0..3 {
        match daemon.lookup_client("syt_device2").await {
            ClientLookup::Unavailable { user_id, .. } => {
                assert_eq!(user_id.as_deref(), Some("@alice:localhost"))
            }
            _ => panic!("second device should be refused"),
        }
    }
}

/// Saved sessions from before one-device-per-user: several rows for one
/// user. A device logged out upstream is purged; the newest live device is
/// restored; other users are untouched.
#[tokio::test]
async fn test_restore_selection_purges_dead_legacy_device() {
    let mock = MockServer::start().await;
    let (daemon, _router, _dir) = make_daemon(&mock).await;
    for (user, device, token) in [
        ("@alice:localhost", "DEVICE1", "t1"),
        ("@alice:localhost", "DEVICE2", "t2"),
        ("@bob:localhost", "DEVICE3", "t3"),
    ] {
        daemon.store.save_access_token(user, device, token).await.unwrap();
        daemon.store.save_server_user("test", user).await.unwrap();
    }
    mount_whoami_for(&mock, "t1", token_rejected(false)).await;
    mount_whoami_for(&mock, "t2", whoami_device("DEVICE2")).await;
    mount_devices_for(&mock, "t2", &["DEVICE2"]).await;

    let sessions = daemon.store.load_session_tokens("test").await.unwrap();
    let selected = daemon.select_sessions_to_restore(some(sessions)).await;

    let picked: Vec<(&str, &str)> =
        selected.iter().map(|(u, d, _)| (u.as_str(), d.as_str())).collect();
    assert_eq!(picked, vec![("@alice:localhost", "DEVICE2"), ("@bob:localhost", "DEVICE3")]);
    assert_eq!(saved_token(&daemon, "DEVICE1").await, None);
}

/// A request with a new token for the served device whose whoami finished
/// just before a logout of that device must not bring the device back.
#[tokio::test(flavor = "multi_thread")]
async fn test_logout_racing_auto_create_stays_logged_out() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;
    let crypto_dir =
        pantalaimon::client::crypto_store_dir(dir.path(), "@alice:localhost", "DEVICE1");

    // First whoami for T2 (before the user lock) is valid but slow; by the
    // re-check the logout has invalidated it.
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/account/whoami"))
        .and(header("authorization", "Bearer syt_t2"))
        .respond_with(whoami_device("DEVICE1").set_delay(Duration::from_millis(300)))
        .up_to_n_times(1)
        .mount(&mock)
        .await;
    mount_whoami_for(&mock, "syt_t2", token_rejected(false)).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&mock)
        .await;

    let (lookup, resp) = tokio::join!(daemon.lookup_client("syt_t2"), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        router.oneshot(post("/_matrix/client/v3/logout", T1)).await.unwrap()
    });
    assert_eq!(resp.status(), 200);
    assert!(matches!(lookup, ClientLookup::NotAuthenticated));
    assert!(daemon.pan_clients.get("@alice:localhost").is_none());
    assert_eq!(saved_token(&daemon, "DEVICE1").await, None);
    assert!(!crypto_dir.exists());
}

/// A lookup abandoned mid-whoami (client hung up) must not leave its
/// per-token lock entry behind: any caller can send made-up tokens.
#[tokio::test]
async fn test_cancelled_lookup_leaves_no_resolving_entry() {
    let mock = MockServer::start().await;
    let (daemon, _router, _dir) = make_daemon(&mock).await;
    mount_whoami(&mock, whoami_ok().set_delay(Duration::from_millis(500)), 5).await;

    for i in 0..5 {
        let token = format!("syt_random{i}");
        let r = tokio::time::timeout(Duration::from_millis(50), daemon.lookup_client(&token)).await;
        assert!(r.is_err(), "lookup should still be waiting on whoami");
    }
    assert_eq!(daemon.resolving_len(), 0);
}

/// settle_token overlapping a lookup of the same token must not leave the
/// token's resolving entry behind.
#[tokio::test(flavor = "multi_thread")]
async fn test_settle_overlapping_lookup_leaves_no_entry() {
    let mock = MockServer::start().await;
    let (daemon, _router, _dir) = make_daemon(&mock).await;
    mount_whoami(&mock, ResponseTemplate::new(401).set_delay(Duration::from_millis(200)), 1).await;

    let (lookup, _) = tokio::join!(daemon.lookup_client("syt_x"), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        daemon.settle_token("syt_x").await;
    });
    assert!(matches!(lookup, ClientLookup::NotAuthenticated));
    assert_eq!(daemon.resolving_len(), 0);
}

/// logout/all is not forwarded if pantalaimon can't tell whose sessions it
/// would have to clean up (whoami failing twice); afterwards the token is
/// dead and the user could no longer be identified.
#[tokio::test]
async fn test_logout_all_refused_when_user_unknown() {
    let mock = MockServer::start().await;
    let (_daemon, router, _dir) = make_daemon(&mock).await;
    mount_whoami(&mock, ResponseTemplate::new(502), 2).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout/all"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .mount(&mock)
        .await;

    let resp = router.oneshot(post("/_matrix/client/v3/logout/all", "syt_x")).await.unwrap();
    assert_eq!(resp.status(), 503);
}

/// Same for a single logout: if the token's session can't be identified,
/// the logout is refused rather than forwarded, since its saved session
/// could not be cleaned up afterwards.
#[tokio::test]
async fn test_logout_refused_when_session_unknown() {
    let mock = MockServer::start().await;
    let (_daemon, router, _dir) = make_daemon(&mock).await;
    mount_whoami(&mock, ResponseTemplate::new(502), 2).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .mount(&mock)
        .await;

    let resp = router.oneshot(post("/_matrix/client/v3/logout", "syt_x")).await.unwrap();
    assert_eq!(resp.status(), 503);
}

/// A saved session with no client (e.g. its token was unreadable at
/// startup) whose client setup fails during the logout's lookup: after the
/// upstream logout succeeds, its saved session must still be removed.
#[tokio::test]
async fn test_logout_purges_identified_session_without_client() {
    let mock = MockServer::start().await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    daemon.store.save_access_token("@alice:localhost", "DEVICE1", "syt_saved").await.unwrap();
    daemon.store.save_server_user("test", "@alice:localhost").await.unwrap();

    // whoami identifies the token, then the re-check under the user lock
    // fails, so no client is created.
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/account/whoami"))
        .respond_with(whoami_device("DEVICE1"))
        .up_to_n_times(1)
        .mount(&mock)
        .await;
    mount_whoami(&mock, ResponseTemplate::new(502), 1).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&mock)
        .await;

    let resp = router.oneshot(post("/_matrix/client/v3/logout", "syt_saved")).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(saved_token(&daemon, "DEVICE1").await, None);
}

/// The logout's lookup finds no client, but a concurrent request with the
/// same token creates one before the upstream logout lands: the cleanup
/// must still remove that client and its saved session.
#[tokio::test(flavor = "multi_thread")]
async fn test_logout_cleans_up_client_created_by_racing_request() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    daemon.store.save_access_token("@alice:localhost", "DEVICE1", "syt_saved").await.unwrap();
    daemon.store.save_server_user("test", "@alice:localhost").await.unwrap();

    // Logout's lookup: identified, re-check fails (no client). Later
    // lookups succeed.
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/account/whoami"))
        .respond_with(whoami_device("DEVICE1"))
        .up_to_n_times(1)
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/account/whoami"))
        .respond_with(ResponseTemplate::new(502))
        .up_to_n_times(1)
        .mount(&mock)
        .await;
    mount_whoami_for(&mock, "syt_saved", whoami_device("DEVICE1")).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({}))
                .set_delay(Duration::from_millis(400)),
        )
        .mount(&mock)
        .await;

    let (resp, raced) = tokio::join!(
        router.oneshot(post("/_matrix/client/v3/logout", "syt_saved")),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            daemon.lookup_client("syt_saved").await
        }
    );
    assert_eq!(resp.unwrap().status(), 200);
    assert!(matches!(raced, ClientLookup::Found(_)), "racing request should create a client");
    assert!(daemon.pan_clients.get("@alice:localhost").is_none());
    assert_eq!(saved_token(&daemon, "DEVICE1").await, None);
}

/// A legacy multi-device user whose newest device's token can't be read
/// (keyring down) gets nothing restored, rather than the older device.
#[tokio::test]
async fn test_restore_selection_skips_user_with_unreadable_token() {
    let mock = MockServer::start().await;
    let (daemon, _router, _dir) = make_daemon(&mock).await;
    let sessions = vec![
        ("@alice:localhost".to_owned(), "DEVICE1".to_owned(), Some("t1".to_owned())),
        ("@alice:localhost".to_owned(), "DEVICE2".to_owned(), None),
        ("@bob:localhost".to_owned(), "DEVICE3".to_owned(), Some("t3".to_owned())),
    ];
    let selected = daemon.select_sessions_to_restore(sessions).await;
    let picked: Vec<&str> = selected.iter().map(|(_, d, _)| d.as_str()).collect();
    assert_eq!(picked, vec!["DEVICE3"]);
}

/// When more than one legacy device may still be alive (here an older one
/// with a valid token, a newer one with an expired token), the one with the
/// valid token is restored, and the other is kept on disk rather than
/// guessed away.
#[tokio::test]
async fn test_restore_selection_keeps_ambiguous_legacy_devices() {
    let mock = MockServer::start().await;
    let (daemon, _router, _dir) = make_daemon(&mock).await;
    for (device, token) in [("DEVICE1", "t1"), ("DEVICE2", "t2")] {
        daemon.store.save_access_token("@alice:localhost", device, token).await.unwrap();
    }
    daemon.store.save_server_user("test", "@alice:localhost").await.unwrap();
    mount_whoami_for(&mock, "t1", whoami_device("DEVICE1")).await;
    mount_whoami_for(&mock, "t2", token_rejected(true)).await;

    let sessions = daemon.store.load_session_tokens("test").await.unwrap();
    let selected = daemon.select_sessions_to_restore(some(sessions)).await;

    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].1, "DEVICE1");
    assert_eq!(saved_token(&daemon, "DEVICE2").await.as_deref(), Some("t2"));
}

/// Re-login with the served device's own device_id (spec behaviour after a
/// soft logout) keeps the existing client and switches its token, instead
/// of opening a second OlmMachine on the same crypto store.
#[tokio::test]
async fn test_same_device_relogin_keeps_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;
    let before = daemon.pan_clients.get("@alice:localhost").unwrap().clone();

    mock.reset().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "@alice:localhost",
            "device_id": "DEVICE1",
            "access_token": "syt_relogin",
        })))
        .mount(&mock)
        .await;
    let resp = router.oneshot(post("/_matrix/client/v3/login", "")).await.unwrap();
    assert_eq!(resp.status(), 200);

    let after = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    assert!(Arc::ptr_eq(&before, &after), "client was replaced");
    assert_eq!(after.access_token(), "syt_relogin");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some("syt_relogin"));
    assert_eq!(daemon.mapped_token_count("@alice:localhost"), 1);
}

/// A same-device re-login landing while a token advance is waiting on
/// whoami must win: the advance was about the pre-login token.
#[tokio::test(flavor = "multi_thread")]
async fn test_relogin_during_advance_keeps_login_token() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;
    daemon.set_token_recheck_interval(Duration::ZERO);

    mount_whoami_for(&mock, "syt_new", whoami_device("DEVICE1")).await;
    mount_whoami_for(&mock, T1, whoami_device("DEVICE1")).await;
    assert!(matches!(daemon.lookup_client("syt_new").await, ClientLookup::Found(_)));

    mock.reset().await;
    mount_crypto_noise(&mock).await;
    mount_whoami_for(&mock, T1, token_rejected(true).set_delay(Duration::from_millis(500))).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "@alice:localhost",
            "device_id": "DEVICE1",
            "access_token": "syt_relogin",
        })))
        .mount(&mock)
        .await;

    let (_, resp) = tokio::join!(daemon.lookup_client("syt_new"), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        router.oneshot(post("/_matrix/client/v3/login", "")).await.unwrap()
    });
    assert_eq!(resp.status(), 200);

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    assert_eq!(client.access_token(), "syt_relogin");
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some("syt_relogin"));
}

/// If the client for a newly logged-in device can't be set up, the old
/// device must not stay served (its saved session is already gone): the
/// new device's next request retries the setup.
#[tokio::test]
async fn test_failed_new_device_login_does_not_keep_old_device() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    // Make DEVICE2's crypto store unopenable: a file where its dir goes.
    let blocker = pantalaimon::client::crypto_store_dir(dir.path(), "@alice:localhost", "DEVICE2");
    std::fs::create_dir_all(blocker.parent().unwrap()).unwrap();
    std::fs::write(&blocker, b"").unwrap();

    mock.reset().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "@alice:localhost",
            "device_id": "DEVICE2",
            "access_token": "syt_device2",
        })))
        .mount(&mock)
        .await;
    let resp = router.oneshot(post("/_matrix/client/v3/login", "")).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(daemon.pan_clients.get("@alice:localhost").is_none());

    std::fs::remove_file(&blocker).unwrap();
    mount_whoami_for(&mock, "syt_device2", whoami_device("DEVICE2")).await;
    let ClientLookup::Found(client) = daemon.lookup_client("syt_device2").await else {
        panic!("new device should be served once its client can be set up");
    };
    assert_eq!(client.device_id, "DEVICE2");
}

/// Logging in through pantalaimon as a new device drops the previous
/// device's saved token, so a restart restores the new one.
#[tokio::test]
async fn test_login_as_new_device_drops_old_saved_session() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;
    assert_eq!(saved_token(&daemon, "DEVICE1").await.as_deref(), Some(T1));

    mock.reset().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": "@alice:localhost",
            "device_id": "DEVICE2",
            "access_token": "syt_device2",
        })))
        .mount(&mock)
        .await;
    let resp = router.oneshot(post("/_matrix/client/v3/login", "")).await.unwrap();
    assert_eq!(resp.status(), 200);

    assert_eq!(saved_token(&daemon, "DEVICE1").await, None);
    assert_eq!(saved_token(&daemon, "DEVICE2").await.as_deref(), Some("syt_device2"));
    let sessions = daemon.store.load_session_tokens("test").await.unwrap();
    assert_eq!(sessions.len(), 1);
}

/// logout/all from a second device (which pantalaimon refuses to serve)
/// still purges the served device: upstream just invalidated its token.
#[tokio::test]
async fn test_logout_all_from_second_device_purges_served_device() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    mount_whoami_for(&mock, "syt_device2", whoami_device("DEVICE2")).await;
    mount_whoami_for(&mock, T1, whoami_device("DEVICE1")).await;
    Mock::given(method("POST"))
        .and(path("/_matrix/client/v3/logout/all"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&mock)
        .await;

    let resp = router.oneshot(post("/_matrix/client/v3/logout/all", "syt_device2")).await.unwrap();
    assert_eq!(resp.status(), 200);

    assert_eq!(saved_token(&daemon, "DEVICE1").await, None);
    assert!(daemon.pan_clients.get("@alice:localhost").is_none());
}

// ─── Fallback sync (no client syncing through pantalaimon) ───────────────────

/// Mount a `/sync` stub that answers every request after `delay` with
/// `next_batch` = the request's `since` plus `"+"` (or `"fb"` without one).
async fn mount_sync_echo(mock: &MockServer, delay: Duration) {
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(move |req: &wiremock::Request| {
            let since = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "since")
                .map(|(_, v)| v.into_owned());
            let next = since.map(|s| format!("{s}+")).unwrap_or_else(|| "fb".to_owned());
            ResponseTemplate::new(200)
                .set_body_json(json!({"next_batch": next, "to_device": {"events": []}}))
                .set_delay(delay)
        })
        .mount(mock)
        .await;
}

/// `since` values of the fallback syncs (the ones carrying a `filter`)
/// the homeserver has received so far.
async fn fallback_syncs(mock: &MockServer) -> Vec<Option<String>> {
    mock.received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path() == "/_matrix/client/v3/sync")
        .filter(|r| r.url.query_pairs().any(|(k, _)| k == "filter"))
        .map(|r| r.url.query_pairs().find(|(k, _)| k == "since").map(|(_, v)| v.into_owned()))
        .collect()
}

async fn wait_for_fallback_syncs(mock: &MockServer, n: usize) -> Vec<Option<String>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let syncs = fallback_syncs(mock).await;
        if syncs.len() >= n {
            return syncs;
        }
        assert!(tokio::time::Instant::now() < deadline, "expected {n} fallback syncs, saw {syncs:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn client_sync(since: &str) -> Request<Body> {
    Request::builder()
        .uri(format!("/_matrix/client/v3/sync?since={since}&timeout=0"))
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap()
}

/// With no client syncing, pantalaimon syncs on its own (issue #3), chains
/// `since` from one fallback sync to the next and persists the position.
#[tokio::test]
async fn test_fallback_sync_runs_when_no_client_syncs() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(50)).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(50));

    let syncs = wait_for_fallback_syncs(&mock, 3).await;
    assert_eq!(syncs[0], None, "first fallback sync has no position yet");
    assert_eq!(syncs[1].as_deref(), Some("fb"));
    assert_eq!(syncs[2].as_deref(), Some("fb+"));

    let saved =
        daemon.store.load_sync_position("test", "@alice:localhost", "DEVICE1").await.unwrap();
    assert!(saved.is_some_and(|p| p.token.starts_with("fb")), "position is persisted");

    // Purging the session (logout, stale replacement) forgets the position,
    // so another device of the same user never starts from it.
    daemon.remove_client("@alice:localhost");
    daemon.purge_session("@alice:localhost", "DEVICE1", false).await;
    let saved =
        daemon.store.load_sync_position("test", "@alice:localhost", "DEVICE1").await.unwrap();
    assert_eq!(saved, None, "purge_session deletes the position");
}

/// The fallback sync continues from the last client sync's `since` (what
/// the client acknowledged), and never runs while a client sync is in
/// flight.
#[tokio::test]
async fn test_fallback_sync_follows_client_and_pauses_for_it() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(400)).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    // Start a client sync (400ms upstream), then shorten the idle time
    // while it is in flight: no fallback sync may start meanwhile. (Set
    // before the client sync, the idle time could run out first.)
    let in_flight = tokio::spawn(router.oneshot(client_sync("c1")));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(50));

    let resp = in_flight.await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(body_json(resp).await["next_batch"], "c1+");
    assert!(
        fallback_syncs(&mock).await.is_empty(),
        "no fallback sync while a client sync is in flight"
    );

    let syncs = wait_for_fallback_syncs(&mock, 1).await;
    assert_eq!(
        syncs[0].as_deref(),
        Some("c1"),
        "fallback continues from the client's acknowledged position (its last since)"
    );
}

/// Removing the client (logout, replacement) stops its fallback sync loop.
#[tokio::test]
async fn test_fallback_sync_stops_when_client_removed() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(20)).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(10));
    wait_for_fallback_syncs(&mock, 1).await;

    daemon.remove_client("@alice:localhost");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after_stop = fallback_syncs(&mock).await.len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fallback_syncs(&mock).await.len(), after_stop, "no fallback syncs after removal");
}

fn olm_to_device(body: &str) -> Value {
    json!({
        "sender": "@bob:localhost",
        "type": "m.room.encrypted",
        "content": {
            "algorithm": "m.olm.v1.curve25519-aes-sha2",
            "sender_key": "bobcurve",
            "ciphertext": {"alicecurve": {"type": 1, "body": body}}
        }
    })
}

/// Bodies (the `ciphertext.alicecurve.body` field) of the to-device events
/// in a sync response.
fn to_device_bodies(body: &Value) -> Vec<String> {
    body["to_device"]["events"]
        .as_array()
        .map(|events| {
            events
                .iter()
                .filter_map(|e| e["content"]["ciphertext"]["alicecurve"]["body"].as_str())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The homeserver keeps the fallback's last batch until a sync sends a
/// `since` past it, so a client resuming from an older `since` gets those
/// to-device events again. The client still gets them (once), alongside
/// new ones; only the OlmMachine input skips what it already took.
#[tokio::test]
async fn test_client_sync_keeps_to_device_events_fallback_processed() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(|req: &wiremock::Request| {
            let is_fallback = req.url.query_pairs().any(|(k, _)| k == "filter");
            let events = if is_fallback {
                vec![olm_to_device("replayed")]
            } else {
                vec![olm_to_device("replayed"), olm_to_device("new")]
            };
            ResponseTemplate::new(200)
                .set_body_json(json!({"next_batch": "n", "to_device": {"events": events}}))
                .set_delay(Duration::from_millis(30))
        })
        .mount(&mock)
        .await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(10));
    // A second fallback request means the first one was processed.
    wait_for_fallback_syncs(&mock, 2).await;

    let resp = router.oneshot(client_sync("c0")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = body_json(resp).await;
    assert_eq!(to_device_bodies(&body), ["replayed", "new"], "each event once");
}

/// To-device events the fallback sync took (and the homeserver therefore
/// deleted) are queued for the client: added to its sync responses until it
/// acknowledges one by syncing from that response's `next_batch`.
#[tokio::test]
async fn test_fallback_to_device_events_are_queued_for_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(|req: &wiremock::Request| {
            let is_fallback = req.url.query_pairs().any(|(k, _)| k == "filter");
            let since = req.url.query_pairs().find(|(k, _)| k == "since").map(|(_, v)| v.into_owned());
            // The fallback's first sync takes "taken"; the homeserver has
            // nothing for anyone after that.
            let events = if is_fallback && since.is_none() { vec![olm_to_device("taken")] } else { vec![] };
            // `_`, not `+`: a raw `+` in a query string decodes as a space.
            let next = format!("{}_n", since.unwrap_or_default());
            ResponseTemplate::new(200)
                .set_body_json(json!({"next_batch": next, "to_device": {"events": events}}))
                .set_delay(Duration::from_millis(30))
        })
        .mount(&mock)
        .await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(10));
    wait_for_fallback_syncs(&mock, 2).await;

    // The client comes back from its old position: the homeserver has
    // nothing, but the queued event is delivered.
    let body = body_json(router.clone().oneshot(client_sync("c0")).await.unwrap()).await;
    assert_eq!(to_device_bodies(&body), ["taken"]);
    assert_eq!(body["next_batch"], "c0_n");

    // A retry from the same position gets it again (not acknowledged).
    let body = body_json(router.clone().oneshot(client_sync("c0")).await.unwrap()).await;
    assert_eq!(to_device_bodies(&body), ["taken"]);

    // Syncing from the response's next_batch acknowledges it.
    let body = body_json(router.oneshot(client_sync("c0_n")).await.unwrap()).await;
    assert!(to_device_bodies(&body).is_empty(), "acknowledged events are not delivered again");
}

/// An initial client sync (no `since`) also keeps the fallback sync off;
/// on big accounts it can take longer than the idle time.
#[tokio::test]
async fn test_fallback_sync_pauses_for_initial_client_sync() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(400)).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    let initial = Request::builder()
        .uri("/_matrix/client/v3/sync?timeout=0")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let in_flight = tokio::spawn(router.oneshot(initial));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(50));

    let resp = in_flight.await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    assert!(
        fallback_syncs(&mock).await.is_empty(),
        "no fallback sync while an initial client sync is in flight"
    );
}

/// A client sync with a token pantalaimon hasn't bound yet (the first sync
/// after a token refresh) also keeps the fallback sync off for its whole
/// long-poll: the client is resolved before the request is forwarded.
#[tokio::test]
async fn test_fallback_sync_pauses_for_client_sync_with_new_token() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(400)).await;
    mount_whoami_for(&mock, "syt_refreshed", whoami_device("DEVICE1")).await;
    mount_whoami_for(&mock, "syt_test_token", whoami_device("DEVICE1")).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    let req = Request::builder()
        .uri("/_matrix/client/v3/sync?since=c1&timeout=0")
        .header("Authorization", "Bearer syt_refreshed")
        .body(Body::empty())
        .unwrap();
    let in_flight = tokio::spawn(router.oneshot(req));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(50));

    let resp = in_flight.await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    assert!(
        fallback_syncs(&mock).await.is_empty(),
        "no fallback sync while a client sync with a new token is in flight"
    );
}

/// The client's last response may never reach it (an app suspended
/// mid-poll). The fallback then continues from the client's `since`, not
/// that response's `next_batch`, refetches the batch the client never got
/// and queues it, so the client still gets those events when it resumes,
/// although the homeserver has deleted them meanwhile.
#[tokio::test]
async fn test_lost_client_response_events_reach_client_via_fallback_queue() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let client_calls = Arc::new(AtomicUsize::new(0));
    let calls = client_calls.clone();
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(move |req: &wiremock::Request| {
            let is_fallback = req.url.query_pairs().any(|(k, _)| k == "filter");
            let since = req.url.query_pairs().find(|(k, _)| k == "since").map(|(_, v)| v.into_owned());
            let (events, next) = if is_fallback {
                // Nobody sent since=c5, so the c5 batch is still there for
                // a sync from c4; after that the fallback has moved past it.
                match since.as_deref() {
                    Some("c4") => (vec![olm_to_device("lost")], "f1".to_owned()),
                    other => (vec![], format!("{}_n", other.unwrap_or("f"))),
                }
            } else if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                // First client sync c4 -> c5 carries the event; the client
                // never reads this response.
                (vec![olm_to_device("lost")], "c5".to_owned())
            } else {
                // By now the fallback synced past the batch: deleted.
                (vec![], "c6".to_owned())
            };
            ResponseTemplate::new(200)
                .set_body_json(json!({"next_batch": next, "to_device": {"events": events}}))
                .set_delay(Duration::from_millis(20))
        })
        .mount(&mock)
        .await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    // c4 -> c5 with the event; pretend the client never got the body.
    let _lost = router.clone().oneshot(client_sync("c4")).await.unwrap();

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(10));
    let syncs = wait_for_fallback_syncs(&mock, 2).await;
    assert_eq!(syncs[0].as_deref(), Some("c4"), "fallback starts from the client's since");

    // The client resumes from c4: the homeserver has nothing any more, the
    // queue has the event.
    let body = body_json(router.oneshot(client_sync("c4")).await.unwrap()).await;
    assert_eq!(to_device_bodies(&body), ["lost"]);
}

/// A one-shot client sync (A -> B, read, no follow-up) leaves its window on
/// the homeserver; the fallback, resuming from A, re-fetches and queues it.
/// When the client later syncs from B, it has proven it got those events,
/// so the queued copies are dropped instead of delivered a second time.
#[tokio::test]
async fn test_queued_copies_of_events_client_received_are_not_redelivered() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let client_calls = Arc::new(AtomicUsize::new(0));
    let calls = client_calls.clone();
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(move |req: &wiremock::Request| {
            let is_fallback = req.url.query_pairs().any(|(k, _)| k == "filter");
            let since = req.url.query_pairs().find(|(k, _)| k == "since").map(|(_, v)| v.into_owned());
            let (events, next) = if is_fallback {
                match since.as_deref() {
                    Some("A") => (vec![olm_to_device("seen")], "f1".to_owned()),
                    other => (vec![], format!("{}_n", other.unwrap_or("f"))),
                }
            } else if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                (vec![olm_to_device("seen")], "B".to_owned())
            } else {
                (vec![], "C".to_owned())
            };
            ResponseTemplate::new(200)
                .set_body_json(json!({"next_batch": next, "to_device": {"events": events}}))
                .set_delay(Duration::from_millis(20))
        })
        .mount(&mock)
        .await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    // A -> B with the event; the client reads it, then goes quiet.
    let body = body_json(router.clone().oneshot(client_sync("A")).await.unwrap()).await;
    assert_eq!(to_device_bodies(&body), ["seen"]);

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(10));
    let syncs = wait_for_fallback_syncs(&mock, 2).await;
    assert_eq!(syncs[0].as_deref(), Some("A"));

    // Waking up from B: the event must not come again.
    let body = body_json(router.oneshot(client_sync("B")).await.unwrap()).await;
    assert!(to_device_bodies(&body).is_empty(), "already received: {:?}", to_device_bodies(&body));
}

/// purge_session stops the sync work of a client still serving that device
/// (a login as a new device purges the old one before replacing its
/// client), so the old client can't write sync state back after the purge.
#[tokio::test]
async fn test_purge_session_stops_served_client_of_that_device() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    daemon.purge_session("@alice:localhost", "OTHERDEVICE", false).await;
    assert!(!client.is_sync_stopped(), "another device's purge leaves it alone");
    daemon.purge_session("@alice:localhost", "DEVICE1", false).await;
    assert!(client.is_sync_stopped());
}

/// An initial sync with a token pantalaimon hasn't bound yet (a resumed
/// session) creates the client in the background; that client's fallback
/// stays off until the initial sync ends, then starts.
#[tokio::test]
async fn test_fallback_sync_pauses_for_initial_sync_that_creates_client() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(500)).await;
    mount_whoami_for(&mock, "syt_resumed", whoami_device("DEVICE1")).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;

    let initial = Request::builder()
        .uri("/_matrix/client/v3/sync?timeout=0")
        .header("Authorization", "Bearer syt_resumed")
        .body(Body::empty())
        .unwrap();
    let in_flight = tokio::spawn(router.oneshot(initial));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let client = loop {
        if let Some(c) = daemon.pan_clients.get("@alice:localhost") {
            break c.clone();
        }
        assert!(tokio::time::Instant::now() < deadline, "client not auto-created");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    client.set_fallback_sync_idle(Duration::from_millis(20));

    let resp = in_flight.await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    assert!(
        fallback_syncs(&mock).await.is_empty(),
        "no fallback sync while the initial sync that created the client is in flight"
    );
    wait_for_fallback_syncs(&mock, 1).await;
}

/// Resolving a token pantalaimon hasn't bound yet (a whoami round trip)
/// runs alongside the forward: a slow whoami doesn't delay the sync
/// request reaching the homeserver.
#[tokio::test]
async fn test_incremental_sync_with_new_token_is_forwarded_before_whoami_returns() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(10)).await;
    mount_whoami_for(&mock, "syt_refreshed", whoami_device("DEVICE1").set_delay(Duration::from_secs(1))).await;
    mount_whoami_for(&mock, "syt_test_token", whoami_device("DEVICE1")).await;
    let (_daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    let req = Request::builder()
        .uri("/_matrix/client/v3/sync?since=c1&timeout=0")
        .header("Authorization", "Bearer syt_refreshed")
        .body(Body::empty())
        .unwrap();
    let in_flight = tokio::spawn(router.oneshot(req));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let forwarded = mock
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .any(|r| r.url.path() == "/_matrix/client/v3/sync" && r.url.query_pairs().all(|(k, _)| k != "filter"));
    assert!(forwarded, "the sync went upstream while whoami was still pending");
    assert_eq!(in_flight.await.unwrap().unwrap().status(), 200);
}

/// An initial sync is passed through, but pantalaimon reads its to-device
/// events: queued copies of events it carried are dropped, so the first
/// incremental sync doesn't deliver them a second time.
#[tokio::test]
async fn test_initial_sync_acknowledges_queued_copies_of_its_events() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(|req: &wiremock::Request| {
            let is_fallback = req.url.query_pairs().any(|(k, _)| k == "filter");
            let since = req.url.query_pairs().find(|(k, _)| k == "since").map(|(_, v)| v.into_owned());
            let (events, next) = match (is_fallback, since.as_deref()) {
                // The fallback takes E while the homeserver still holds it...
                (true, None) => (vec![olm_to_device("both")], "f1".to_owned()),
                // ...and the client's initial sync carries it too.
                (false, None) => (vec![olm_to_device("both")], "I".to_owned()),
                (_, Some(s)) => (vec![], format!("{s}_n")),
            };
            ResponseTemplate::new(200)
                .set_body_json(json!({"next_batch": next, "to_device": {"events": events}}))
                .set_delay(Duration::from_millis(20))
        })
        .mount(&mock)
        .await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let router = do_login(router, &mock).await;

    let client = daemon.pan_clients.get("@alice:localhost").unwrap().clone();
    client.set_fallback_sync_idle(Duration::from_millis(10));
    // A second fallback request means the first batch was processed (queued).
    wait_for_fallback_syncs(&mock, 2).await;

    let initial = Request::builder()
        .uri("/_matrix/client/v3/sync?timeout=0")
        .header("Authorization", "Bearer syt_test_token")
        .body(Body::empty())
        .unwrap();
    let body = body_json(router.clone().oneshot(initial).await.unwrap()).await;
    assert_eq!(to_device_bodies(&body), ["both"]);
    // note_initial_sync runs right after the response.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let body = body_json(router.oneshot(client_sync("I")).await.unwrap()).await;
    assert!(to_device_bodies(&body).is_empty(), "not delivered twice: {:?}", to_device_bodies(&body));
}

/// A failed upstream sync doesn't cut off the resolve of a token that is
/// not bound yet: it runs to the end, so a resumed session still gets its
/// client registered and its session saved.
#[tokio::test]
async fn test_failed_sync_does_not_cancel_resolve_of_new_token() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    Mock::given(method("GET"))
        .and(path("/_matrix/client/v3/sync"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({"errcode": "M_UNKNOWN"})))
        .mount(&mock)
        .await;
    mount_whoami_for(&mock, "syt_resumed", whoami_device("DEVICE1").set_delay(Duration::from_millis(300))).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;

    let req = Request::builder()
        .uri("/_matrix/client/v3/sync?since=c1&timeout=0")
        .header("Authorization", "Bearer syt_resumed")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 500, "the upstream error comes back before whoami does");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let saved = daemon.store.load_session_tokens("test").await.unwrap();
        if daemon.pan_clients.contains_key("@alice:localhost") && saved.len() == 1 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "resolve was cut off: client or session missing");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Fallback syncs don't mark the user online: they send
/// `set_presence=offline` (`/sync` defaults to `online`).
#[tokio::test]
async fn test_fallback_sync_sets_presence_offline() {
    let mock = MockServer::start().await;
    mount_crypto_noise(&mock).await;
    mount_sync_echo(&mock, Duration::from_millis(20)).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;
    daemon.pan_clients.get("@alice:localhost").unwrap().set_fallback_sync_idle(Duration::from_millis(10));
    wait_for_fallback_syncs(&mock, 1).await;

    let requests = mock.received_requests().await.unwrap_or_default();
    let fallback: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/_matrix/client/v3/sync" && r.url.query_pairs().any(|(k, _)| k == "filter"))
        .collect();
    assert!(!fallback.is_empty());
    for r in fallback {
        assert!(
            r.url.query_pairs().any(|(k, v)| k == "set_presence" && v == "offline"),
            "fallback sync without set_presence=offline: {}",
            r.url
        );
    }
}

/// A stalled post-sync request (keys upload/query hanging upstream) doesn't
/// stop the fallback loop: it keeps syncing.
#[tokio::test]
async fn test_fallback_keeps_syncing_while_post_sync_tasks_stall() {
    let mock = MockServer::start().await;
    for p in ["/_matrix/client/v3/keys/upload", "/_matrix/client/v3/keys/query"] {
        Mock::given(method("POST"))
            .and(path(p))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})).set_delay(Duration::from_secs(60)))
            .mount(&mock)
            .await;
    }
    mount_sync_echo(&mock, Duration::from_millis(20)).await;
    let (daemon, router, _dir) = make_daemon(&mock).await;
    let _router = do_login(router, &mock).await;
    daemon.pan_clients.get("@alice:localhost").unwrap().set_fallback_sync_idle(Duration::from_millis(10));

    wait_for_fallback_syncs(&mock, 4).await;
    let stalled = mock
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .any(|r| r.url.path().starts_with("/_matrix/client/v3/keys/"));
    assert!(stalled, "the test needs a post-sync request in flight");
}
