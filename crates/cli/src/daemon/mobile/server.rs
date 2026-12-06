//! Loopback HTTP/1.1 mobile sync server (`127.0.0.1` / `[::1]` only, fronted by
//! Tailscale Serve).
//!
//! Every request is authenticated with the phone's Ed25519 `dbauth1…` key
//! BEFORE routing. All authentication and authorization failures return an
//! identical `401 Unauthorized` (`{"error":"unauthorized"}`) so unauthenticated
//! callers learn nothing about routes, vault existence, or lock state.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use super::auth::{is_valid_nonce, parse_auth_key, verify_request_signature};
use super::store::{CacheMeta, PairedPhone};
use super::{ExportOutcome, VaultSummary};
use crate::browser::host::Bucket;
use crate::daemon::Daemon;
use crate::lock;

const HEADER_AUTH_KEY: &str = "x-shuvbolt-auth-key";
const HEADER_TIMESTAMP: &str = "x-shuvbolt-timestamp";
const HEADER_NONCE: &str = "x-shuvbolt-nonce";
const HEADER_SIGNATURE: &str = "x-shuvbolt-signature";

const MAX_CLOCK_SKEW_SECS: i128 = 60;
const REPLAY_TTL: Duration = Duration::from_secs(120);
const REPLAY_MAX_ENTRIES: usize = 4096;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_CONNS: usize = 64;
/// Per-phone rate limit: burst 15, refill 2 req/sec.
const PHONE_RATE_LIMIT: (u32, Duration) = (15, Duration::from_millis(500));

/// Bounded replay window keyed by `(auth_key, nonce)` with FIFO eviction.
#[derive(Default)]
struct ReplayCache {
    seen: HashMap<(String, String), Instant>,
    order: VecDeque<(Instant, (String, String))>,
}

impl ReplayCache {
    fn check_and_record(&mut self, auth_key: &str, nonce: &str, now: Instant) -> bool {
        while let Some((ts, key)) = self.order.front() {
            if now.saturating_duration_since(*ts) >= REPLAY_TTL {
                let Some((expired_ts, expired_key)) = self.order.pop_front() else {
                    break;
                };
                if self.seen.get(&expired_key) == Some(&expired_ts) {
                    self.seen.remove(&expired_key);
                }
            } else {
                let _ = key;
                break;
            }
        }
        let entry = (auth_key.to_owned(), nonce.to_owned());
        if self.seen.contains_key(&entry) {
            return false;
        }
        while self.seen.len() >= REPLAY_MAX_ENTRIES {
            let Some((old_ts, old_key)) = self.order.pop_front() else {
                break;
            };
            if self.seen.get(&old_key) == Some(&old_ts) {
                self.seen.remove(&old_key);
            }
        }
        self.seen.insert(entry.clone(), now);
        self.order.push_back((now, entry));
        true
    }
}

struct ServerState {
    daemon: Arc<Daemon>,
    replays: Mutex<ReplayCache>,
    rates: Mutex<HashMap<String, Bucket>>,
}

impl ServerState {
    fn new(daemon: Arc<Daemon>) -> Arc<Self> {
        Arc::new(Self {
            daemon,
            replays: Mutex::default(),
            rates: Mutex::default(),
        })
    }

    fn take_rate_token(&self, fingerprint: &str) -> bool {
        let now = Instant::now();
        let mut rates = lock(&self.rates);
        let bucket = rates
            .entry(fingerprint.to_owned())
            .or_insert_with(|| Bucket::new(PHONE_RATE_LIMIT, now));
        bucket.take(now)
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        // Authenticate BEFORE routing so unauthenticated callers never learn
        // whether a route, vault, or unlocked session exists.
        let Some(phone) = self.authenticate(&req) else {
            return unauthorized();
        };
        if !self.take_rate_token(&phone.fingerprint) {
            return json_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        }
        if *req.method() != Method::GET {
            let mut resp = json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
            resp.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET"));
            return resp;
        }
        let path = req.uri().path();
        if path == "/v1/vaults" {
            return self.handle_list_vaults(&phone);
        }
        if let Some(vault_id) = parse_export_path(path) {
            if !phone.vault_ids.iter().any(|id| id == vault_id) {
                return unauthorized();
            }
            let if_none_match = req
                .headers()
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok());
            return self.handle_export(&phone, vault_id, if_none_match);
        }
        json_error(StatusCode::NOT_FOUND, "not_found")
    }

    fn authenticate(&self, req: &Request<Incoming>) -> Option<PairedPhone> {
        let uri = req.uri();
        if uri.scheme().is_some() || uri.authority().is_some() || uri.query().is_some() {
            return None;
        }
        let auth_header = single_header(req.headers(), HEADER_AUTH_KEY)?;
        let ts_header = single_header(req.headers(), HEADER_TIMESTAMP)?;
        let nonce_header = single_header(req.headers(), HEADER_NONCE)?;
        let sig_header = single_header(req.headers(), HEADER_SIGNATURE)?;

        if ts_header.is_empty() || !ts_header.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let timestamp: u64 = ts_header.parse().ok()?;
        let now = crate::config::now();
        if (i128::from(now) - i128::from(timestamp)).abs() > MAX_CLOCK_SKEW_SECS {
            return None;
        }
        if !is_valid_nonce(nonce_header) {
            return None;
        }
        let (verifying_key, canonical_auth) = parse_auth_key(auth_header).ok()?;
        let phone = self
            .daemon
            .mobile_store
            .find_by_auth_key(&canonical_auth)
            .ok()??;
        let path = uri.path();
        if !verify_request_signature(
            &verifying_key,
            req.method().as_str(),
            path,
            timestamp,
            nonce_header,
            sig_header,
        ) {
            return None;
        }
        if !lock(&self.replays).check_and_record(&canonical_auth, nonce_header, Instant::now()) {
            return None;
        }
        Some(phone)
    }

    fn handle_list_vaults(&self, phone: &PairedPhone) -> Response<Full<Bytes>> {
        #[derive(Serialize)]
        struct Body {
            vaults: Vec<VaultSummary>,
        }
        let vaults = self.daemon.mobile_vault_summaries(phone);
        match serde_json::to_vec(&Body { vaults }) {
            Ok(bytes) => {
                let mut resp = Response::new(Full::new(Bytes::from(bytes)));
                *resp.status_mut() = StatusCode::OK;
                add_common_headers(&mut resp, "application/json");
                resp
            }
            Err(error) => {
                warn!(phone = %phone.fingerprint, %error, "serializing /v1/vaults failed");
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
        }
    }

    fn handle_export(
        &self,
        phone: &PairedPhone,
        vault_id: &str,
        if_none_match: Option<&str>,
    ) -> Response<Full<Bytes>> {
        match self
            .daemon
            .serve_mobile_export(phone, vault_id, if_none_match)
        {
            Ok(ExportOutcome::NotModified { meta, cached }) => {
                let mut resp = Response::new(Full::new(Bytes::new()));
                *resp.status_mut() = StatusCode::NOT_MODIFIED;
                add_security_headers(&mut resp);
                add_export_headers(&mut resp, &meta, cached);
                resp
            }
            Ok(ExportOutcome::Data { meta, dbmx, cached }) => {
                let mut resp = Response::new(Full::new(Bytes::from(dbmx)));
                *resp.status_mut() = StatusCode::OK;
                add_common_headers(&mut resp, "application/octet-stream");
                add_export_headers(&mut resp, &meta, cached);
                resp
            }
            Ok(ExportOutcome::LockedNoCache) => {
                json_error(StatusCode::SERVICE_UNAVAILABLE, "vault_locked_no_cache")
            }
            Ok(ExportOutcome::VaultUnavailable) => {
                json_error(StatusCode::SERVICE_UNAVAILABLE, "vault_unavailable")
            }
            Err(error) => {
                warn!(
                    phone = %phone.fingerprint,
                    vault = %crate::daemon::short_id(vault_id),
                    "mobile sync export failed: {error:#}"
                );
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "export_failed")
            }
        }
    }
}

/// Binds a loopback TCP listener for the mobile sync server.
pub(crate) async fn bind(addr: SocketAddr) -> Result<TcpListener> {
    if !addr.ip().is_loopback() {
        bail!("mobile_sync_bind ({addr}) must be a loopback address");
    }
    TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding mobile sync listener on {addr}"))
}

/// Serves mobile sync HTTP/1.1 requests on an already-bound loopback listener.
pub(crate) async fn serve_listener(daemon: Arc<Daemon>, listener: TcpListener) {
    let state = ServerState::new(daemon);
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    if let Ok(local) = listener.local_addr() {
        info!(bind = %local, "mobile sync server listening");
    }
    loop {
        let Ok(permit) = permits.clone().acquire_owned().await else {
            return;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                drop(permit);
                debug!("mobile sync accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !peer.ip().is_loopback() {
            drop(permit);
            continue;
        }
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_connection(state, stream).await;
        });
    }
}

async fn serve_connection(state: Arc<ServerState>, stream: TcpStream) {
    let service = service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(state.handle(req).await) }
    });
    let result = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .keep_alive(true)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    if let Err(error) = result {
        debug!("mobile sync connection ended: {error}");
    }
}

fn single_header<'a>(headers: &'a hyper::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn parse_export_path(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/v1/vaults/")?;
    let vault_id = rest.strip_suffix("/export")?;
    if vault_id.len() == 64
        && vault_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(vault_id)
    } else {
        None
    }
}

/// Checks whether an `If-None-Match` header matches `pack_hash` (stripping
/// optional `W/` weak prefix and surrounding quotes).
pub(super) fn etag_matches(header_value: &str, pack_hash: &str) -> bool {
    if pack_hash.is_empty() {
        return false;
    }
    header_value.split(',').any(|part| {
        let token = part.trim();
        let token = token.strip_prefix("W/").unwrap_or(token).trim();
        let token = token
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(token);
        token.eq_ignore_ascii_case(pack_hash)
    })
}

fn unauthorized() -> Response<Full<Bytes>> {
    json_error(StatusCode::UNAUTHORIZED, "unauthorized")
}

fn json_error(status: StatusCode, code: &'static str) -> Response<Full<Bytes>> {
    let body = format!(r#"{{"error":"{code}"}}"#);
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    add_common_headers(&mut resp, "application/json");
    resp
}

fn add_common_headers(resp: &mut Response<Full<Bytes>>, content_type: &'static str) {
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    add_security_headers(resp);
}

fn add_security_headers(resp: &mut Response<Full<Bytes>>) {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
}

fn add_export_headers(resp: &mut Response<Full<Bytes>>, meta: &CacheMeta, cached: bool) {
    let headers = resp.headers_mut();
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", meta.pack_hash)) {
        headers.insert(header::ETAG, etag);
    }
    if let Ok(gen_val) = HeaderValue::from_str(&meta.generation.to_string()) {
        headers.insert(HeaderName::from_static("x-shuvbolt-generation"), gen_val);
    }
    if let Ok(exp_val) = HeaderValue::from_str(&meta.expires_unix.to_string()) {
        headers.insert(HeaderName::from_static("x-shuvbolt-expires-unix"), exp_val);
    }
    let clean_name: String = meta
        .vault_name
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect();
    if !clean_name.is_empty()
        && let Ok(name_val) = HeaderValue::from_str(&clean_name)
    {
        headers.insert(HeaderName::from_static("x-shuvbolt-vault-name"), name_val);
    }
    if cached {
        headers.insert(
            HeaderName::from_static("x-shuvbolt-cached"),
            HeaderValue::from_static("true"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_matching_handles_weak_and_quoted_values() {
        let hash = "a".repeat(64);
        assert!(etag_matches(&format!("\"{hash}\""), &hash));
        assert!(etag_matches(&format!("W/\"{hash}\""), &hash));
        assert!(etag_matches(&format!("\"other\", W/\"{hash}\""), &hash));
        assert!(!etag_matches("\"wrong\"", &hash));
        assert!(!etag_matches("*", &hash));
        assert!(!etag_matches("\"\"", ""));
    }

    #[test]
    fn replay_cache_rejects_duplicates_and_evicts_at_bound() {
        let mut cache = ReplayCache::default();
        let t0 = Instant::now();
        assert!(cache.check_and_record("k1", "n1", t0));
        assert!(!cache.check_and_record("k1", "n1", t0 + Duration::from_secs(1)));
        assert!(cache.check_and_record("k2", "n1", t0 + Duration::from_secs(1)));
        // After TTL expires, the nonce is accepted again.
        assert!(cache.check_and_record("k1", "n1", t0 + REPLAY_TTL + Duration::from_secs(1)));

        // Filling beyond REPLAY_MAX_ENTRIES evicts the oldest entry.
        let t1 = t0 + Duration::from_secs(300);
        for i in 0..REPLAY_MAX_ENTRIES {
            assert!(cache.check_and_record("k1", &format!("nonce-{i:026}"), t1));
        }
        assert_eq!(cache.seen.len(), REPLAY_MAX_ENTRIES);
        assert!(cache.check_and_record("k1", "overflow-nonce", t1));
        assert_eq!(cache.seen.len(), REPLAY_MAX_ENTRIES);
    }

    async fn spawn_test_daemon(
        cache_enabled: bool,
    ) -> (
        tempfile::TempDir,
        Arc<Daemon>,
        SocketAddr,
        crate::daemon::AbortOnDrop,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths {
            data: dir.path().join("data"),
            config: dir.path().join("config.toml"),
            socket: dir.path().join("daemon.sock"),
            lock: dir.path().join("daemon.lock"),
            log: dir.path().join("daemon.log"),
        };
        std::fs::write(
            &paths.config,
            format!("mobile_sync_bind = \"127.0.0.1:0\"\nmobile_sync_cache = {cache_enabled}\n"),
        )
        .unwrap();
        let fast = crate::disk::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let daemon = Daemon::new(paths, true, fast);
        daemon
            .setup(zeroize::Zeroizing::new("passphrase".into()), "host".into())
            .await
            .unwrap();
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            crate::daemon::AbortOnDrop(tokio::spawn(serve_listener(daemon.clone(), listener)));
        (dir, daemon, addr, server)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper for signed HTTP requests"
    )]
    async fn signed_http(
        client: &reqwest::Client,
        addr: SocketAddr,
        method: reqwest::Method,
        path: &str,
        signing: &ed25519_dalek::SigningKey,
        timestamp: u64,
        nonce: &str,
        if_none_match: Option<&str>,
    ) -> reqwest::Response {
        let auth_key = super::super::auth::encode_auth_key(&signing.verifying_key().to_bytes());
        let sig =
            super::super::auth::sign_request(signing, method.as_str(), path, timestamp, nonce);
        let mut req = client
            .request(method, format!("http://{addr}{path}"))
            .header(HEADER_AUTH_KEY, auth_key)
            .header(HEADER_TIMESTAMP, timestamp.to_string())
            .header(HEADER_NONCE, nonce)
            .header(HEADER_SIGNATURE, sig);
        if let Some(etag) = if_none_match {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        req.send().await.unwrap()
    }

    #[tokio::test]
    async fn end_to_end_sync_unlocked_locked_cache_etag_auth_and_revoke() {
        use deadbolt_core::v2::KemSecret;
        use deadbolt_pack::{Blocks, MemBlocks};
        use deadbolt_viewer::{PackViewer, open_export, phone_key_text};
        use ed25519_dalek::SigningKey;

        let (_dir, daemon, addr, _server) = spawn_test_daemon(true).await;
        let vault_id = daemon
            .with(|s| {
                let (id, _) = s.create_vault_with_kit("personal")?;
                deadbolt_engine::items::create_with(
                    s,
                    Some(&id.to_string()),
                    "login",
                    Some("GitHub".into()),
                    vec![
                        crate::protocol::FieldInput {
                            name: "username".into(),
                            kind: None,
                            value: "kyle".into(),
                        },
                        crate::protocol::FieldInput {
                            name: "password".into(),
                            kind: None,
                            value: "secret-v1".into(),
                        },
                    ],
                    false,
                    vec![],
                )?;
                Ok(id)
            })
            .unwrap();
        let vid = vault_id.to_string();

        let phone_kem = KemSecret::from_bytes(&[11u8; 32]);
        let phone_key = phone_key_text(&phone_kem.public_key());
        let signing = SigningKey::from_bytes(&[22u8; 32]);
        let auth_key = super::super::auth::encode_auth_key(&signing.verifying_key().to_bytes());

        let reply = daemon
            .mobile_command(crate::protocol::Command::MobilePair {
                vault: Some(vid.clone()),
                name: "Kyle's iPhone".into(),
                phone_key: phone_key.clone(),
                auth_key: auth_key.clone(),
            })
            .unwrap();
        assert!(matches!(reply, crate::protocol::Reply::MobilePaired { .. }));

        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now = crate::config::now();

        // 1. Unauthenticated / bad auth / skew / replay / unauthorized vault -> uniform 401.
        let unauth = client
            .get(format!("http://{addr}/v1/vaults"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(unauth.text().await.unwrap(), r#"{"error":"unauthorized"}"#);

        let skewed = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            "/v1/vaults",
            &signing,
            now - 120,
            "00000000000000000000000000000001",
            None,
        )
        .await;
        assert_eq!(skewed.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(skewed.text().await.unwrap(), r#"{"error":"unauthorized"}"#);

        // Unauthorized vault id returns identical 401.
        let wrong_vault = "f".repeat(64);
        let unauth_vault = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &format!("/v1/vaults/{wrong_vault}/export"),
            &signing,
            now,
            "00000000000000000000000000000002",
            None,
        )
        .await;
        assert_eq!(unauth_vault.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth_vault.text().await.unwrap(),
            r#"{"error":"unauthorized"}"#
        );

        // Authenticated non-GET returns 405.
        let post = signed_http(
            &client,
            addr,
            reqwest::Method::POST,
            "/v1/vaults",
            &signing,
            now,
            "00000000000000000000000000000003",
            None,
        )
        .await;
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);

        // 2. Authenticated GET /v1/vaults lists the paired vault.
        let list_nonce = "00000000000000000000000000000004";
        let list_resp = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            "/v1/vaults",
            &signing,
            now,
            list_nonce,
            None,
        )
        .await;
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(list_json["vaults"].as_array().unwrap().len(), 1);
        assert_eq!(list_json["vaults"][0]["id"], vid);
        assert_eq!(list_json["vaults"][0]["name"], "personal");
        assert_eq!(list_json["vaults"][0]["cached"], true);

        // Replaying the exact same nonce fails with 401.
        let replay = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            "/v1/vaults",
            &signing,
            now,
            list_nonce,
            None,
        )
        .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        // 3. Authenticated GET /v1/vaults/<id>/export returns valid DBMX + ETag.
        let export_path = format!("/v1/vaults/{vid}/export");
        let resp = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &export_path,
            &signing,
            now,
            "00000000000000000000000000000005",
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let gen1: u64 = resp
            .headers()
            .get("x-shuvbolt-generation")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let dbmx = resp.bytes().await.unwrap();
        let opened = open_export(&phone_kem, &dbmx).unwrap();
        assert_eq!(opened.header.generation, gen1);
        let blocks = MemBlocks::new();
        blocks
            .create_new(
                &format!("gen-{}.pack", opened.header.generation),
                opened.pack,
            )
            .unwrap();
        let viewer = PackViewer::open(&blocks, &opened.bundle, now).unwrap();
        let hits = viewer.list().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            viewer
                .fill_secret(&hits[0].item_id)
                .unwrap()
                .password
                .as_deref()
                .map(String::as_str),
            Some("secret-v1")
        );

        // 4. Same ETag (including weak W/ prefix) -> 304 Not Modified.
        let not_mod = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &export_path,
            &signing,
            now,
            "00000000000000000000000000000006",
            Some(&format!("W/{etag}")),
        )
        .await;
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

        // 5. Modify item while unlocked -> next pull checkpoints and returns 200 with updated secret.
        daemon
            .with(|s| {
                deadbolt_engine::items::set_with(
                    s,
                    Some(&vid),
                    &["GitHub".into()],
                    vec![crate::protocol::FieldInput {
                        name: "password".into(),
                        kind: None,
                        value: "secret-v2".into(),
                    }],
                    None,
                    &[],
                    None,
                    &[],
                    &[],
                )
            })
            .unwrap();
        let updated = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &export_path,
            &signing,
            now,
            "00000000000000000000000000000007",
            Some(&etag),
        )
        .await;
        assert_eq!(updated.status(), StatusCode::OK);
        let etag2 = updated
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_ne!(etag2, etag);
        let gen2: u64 = updated
            .headers()
            .get("x-shuvbolt-generation")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(gen2 > gen1);
        let dbmx2 = updated.bytes().await.unwrap();
        let opened2 = open_export(&phone_kem, &dbmx2).unwrap();
        let blocks2 = MemBlocks::new();
        blocks2
            .create_new(
                &format!("gen-{}.pack", opened2.header.generation),
                opened2.pack,
            )
            .unwrap();
        let viewer2 = PackViewer::open(&blocks2, &opened2.bundle, now).unwrap();
        let hits2 = viewer2.list().unwrap();
        assert_eq!(
            viewer2
                .fill_secret(&hits2[0].item_id)
                .unwrap()
                .password
                .as_deref()
                .map(String::as_str),
            Some("secret-v2")
        );

        // 6. Lock daemon -> serves from pre-sealed cache with X-Shuvbolt-Cached: true.
        daemon.lock().await;
        let locked_200 = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &export_path,
            &signing,
            now,
            "00000000000000000000000000000008",
            None,
        )
        .await;
        assert_eq!(locked_200.status(), StatusCode::OK);
        assert_eq!(
            locked_200
                .headers()
                .get("x-shuvbolt-cached")
                .unwrap()
                .to_str()
                .unwrap(),
            "true"
        );
        let locked_304 = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &export_path,
            &signing,
            now,
            "00000000000000000000000000000009",
            Some(&etag2),
        )
        .await;
        assert_eq!(locked_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            locked_304
                .headers()
                .get("x-shuvbolt-cached")
                .unwrap()
                .to_str()
                .unwrap(),
            "true"
        );

        // 7. Revoke phone while locked -> deletes cache and rejects requests with 401.
        daemon
            .mobile_command(crate::protocol::Command::MobileRevoke {
                vault: None,
                phone: "Kyle's iPhone".into(),
            })
            .unwrap();
        let revoked = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &export_path,
            &signing,
            now,
            "0000000000000000000000000000000a",
            None,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn locked_daemon_without_cache_returns_503() {
        use deadbolt_core::v2::KemSecret;
        use deadbolt_viewer::phone_key_text;
        use ed25519_dalek::SigningKey;

        let (_dir, daemon, addr, _server) = spawn_test_daemon(false).await;
        let vault_id = daemon
            .with(|s| Ok(s.create_vault_with_kit("personal")?.0))
            .unwrap();
        let vid = vault_id.to_string();

        let phone_kem = KemSecret::from_bytes(&[13u8; 32]);
        let phone_key = phone_key_text(&phone_kem.public_key());
        let signing = SigningKey::from_bytes(&[24u8; 32]);
        let auth_key = super::super::auth::encode_auth_key(&signing.verifying_key().to_bytes());

        daemon
            .mobile_command(crate::protocol::Command::MobilePair {
                vault: Some(vid.clone()),
                name: "iPhone".into(),
                phone_key,
                auth_key,
            })
            .unwrap();

        daemon.lock().await;
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now = crate::config::now();
        let resp = signed_http(
            &client,
            addr,
            reqwest::Method::GET,
            &format!("/v1/vaults/{vid}/export"),
            &signing,
            now,
            "00000000000000000000000000000010",
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.text().await.unwrap(),
            r#"{"error":"vault_locked_no_cache"}"#
        );
    }
}
