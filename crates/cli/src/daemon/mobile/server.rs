//! Loopback HTTP/1.1 mobile sync server (`127.0.0.1` / `[::1]` only, fronted by
//! Tailscale Serve).
//!
//! Every request is authenticated with the phone's Ed25519 `dbauth1…` key
//! BEFORE routing, reading only the in-memory `Arc<PhoneRegistry>` (zero disk
//! I/O). All authentication and authorization failures return an identical
//! `401 Unauthorized` (`{"error":"unauthorized"}`) so unauthenticated callers
//! learn nothing about routes, vault existence, or lock state.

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

use super::auth::{is_valid_authority, is_valid_nonce, parse_auth_key, verify_request_signature};
use super::store::{CacheMeta, PairedPhone};
use super::{ExportOutcome, VaultSummary};
use crate::browser::host::Bucket;
use crate::daemon::Daemon;
use crate::lock;

const HEADER_HOST: &str = "x-shuvbolt-host";
const HEADER_AUTH_KEY: &str = "x-shuvbolt-auth-key";
const HEADER_TIMESTAMP: &str = "x-shuvbolt-timestamp";
const HEADER_NONCE: &str = "x-shuvbolt-nonce";
const HEADER_SIGNATURE: &str = "x-shuvbolt-signature";

const MAX_CLOCK_SKEW_SECS: i128 = 60;
/// `2 * MAX_CLOCK_SKEW_SECS + 10` so a nonce can never expire while its
/// timestamp is still inside the skew window.
const REPLAY_TTL: Duration = Duration::from_secs(130);
const REPLAY_MAX_ENTRIES: usize = 4096;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_CONNS: usize = 64;
/// Per-phone rate limit: burst 15, refill 2 req/sec.
const PHONE_RATE_LIMIT: (u32, Duration) = (15, Duration::from_millis(500));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayOutcome {
    Accepted,
    Replay,
    Full,
}

/// Bounded replay window keyed by `(auth_key, nonce)` that fails closed when
/// full rather than evicting unexpired nonces.
struct ReplayCache {
    seen: HashMap<(String, String), Instant>,
    order: VecDeque<(Instant, (String, String))>,
    max_entries: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_capacity(REPLAY_MAX_ENTRIES)
    }
}

impl ReplayCache {
    fn with_capacity(max_entries: usize) -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    fn check_and_record(&mut self, auth_key: &str, nonce: &str, now: Instant) -> ReplayOutcome {
        while let Some((ts, _)) = self.order.front() {
            if now.saturating_duration_since(*ts) >= REPLAY_TTL {
                let Some((expired_ts, expired_key)) = self.order.pop_front() else {
                    break;
                };
                if self.seen.get(&expired_key) == Some(&expired_ts) {
                    self.seen.remove(&expired_key);
                }
            } else {
                break;
            }
        }
        let entry = (auth_key.to_owned(), nonce.to_owned());
        if self.seen.contains_key(&entry) {
            return ReplayOutcome::Replay;
        }
        if self.seen.len() >= self.max_entries {
            return ReplayOutcome::Full;
        }
        self.seen.insert(entry.clone(), now);
        self.order.push_back((now, entry));
        ReplayOutcome::Accepted
    }
}

enum AuthResult {
    Authenticated(PairedPhone),
    Unauthorized,
    RateLimited,
    ReplayFull,
}

struct ServerState {
    daemon: Arc<Daemon>,
    expected_authority: String,
    replays: Mutex<ReplayCache>,
    rates: Mutex<HashMap<String, Bucket>>,
}

impl ServerState {
    fn new(daemon: Arc<Daemon>, expected_authority: String, replay_capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            daemon,
            expected_authority,
            replays: Mutex::new(ReplayCache::with_capacity(replay_capacity)),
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
        let phone = match self.authenticate(&req) {
            AuthResult::Authenticated(phone) => phone,
            AuthResult::Unauthorized => return unauthorized(),
            AuthResult::RateLimited => {
                return json_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
            }
            AuthResult::ReplayFull => {
                return json_error(StatusCode::SERVICE_UNAVAILABLE, "service_unavailable");
            }
        };
        if *req.method() != Method::GET {
            let mut resp = json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
            resp.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET"));
            return resp;
        }
        let path = req.uri().path();
        if path == "/v1/vaults" {
            return self.handle_list_vaults(phone).await;
        }
        if let Some(vault_id) = parse_export_path(path) {
            if !phone.vault_ids.iter().any(|id| id == vault_id) {
                return unauthorized();
            }
            let if_none_match = req
                .headers()
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            return self
                .handle_export(phone, vault_id.to_owned(), if_none_match)
                .await;
        }
        json_error(StatusCode::NOT_FOUND, "not_found")
    }

    fn authenticate(&self, req: &Request<Incoming>) -> AuthResult {
        let uri = req.uri();
        if uri.scheme().is_some() || uri.authority().is_some() || uri.query().is_some() {
            return AuthResult::Unauthorized;
        }
        let Some(host_header) = single_header(req.headers(), HEADER_HOST) else {
            return AuthResult::Unauthorized;
        };
        let Some(auth_header) = single_header(req.headers(), HEADER_AUTH_KEY) else {
            return AuthResult::Unauthorized;
        };
        let Some(ts_header) = single_header(req.headers(), HEADER_TIMESTAMP) else {
            return AuthResult::Unauthorized;
        };
        let Some(nonce_header) = single_header(req.headers(), HEADER_NONCE) else {
            return AuthResult::Unauthorized;
        };
        let Some(sig_header) = single_header(req.headers(), HEADER_SIGNATURE) else {
            return AuthResult::Unauthorized;
        };

        if !is_valid_authority(&self.expected_authority)
            || !is_valid_authority(host_header)
            || host_header != self.expected_authority
        {
            return AuthResult::Unauthorized;
        }

        if ts_header.is_empty() || !ts_header.bytes().all(|b| b.is_ascii_digit()) {
            return AuthResult::Unauthorized;
        }
        let Ok(timestamp) = ts_header.parse::<u64>() else {
            return AuthResult::Unauthorized;
        };
        let now = crate::config::now();
        if (i128::from(now) - i128::from(timestamp)).abs() > MAX_CLOCK_SKEW_SECS {
            return AuthResult::Unauthorized;
        }
        if !is_valid_nonce(nonce_header) {
            return AuthResult::Unauthorized;
        }
        let Ok((verifying_key, canonical_auth)) = parse_auth_key(auth_header) else {
            return AuthResult::Unauthorized;
        };
        // Non-blocking in-memory lookup (zero disk I/O).
        let Some(phone) = self.daemon.mobile_store.find_by_auth_key(&canonical_auth) else {
            return AuthResult::Unauthorized;
        };
        let path = uri.path();
        if !verify_request_signature(
            &verifying_key,
            host_header,
            req.method().as_str(),
            path,
            timestamp,
            nonce_header,
            sig_header,
        ) {
            return AuthResult::Unauthorized;
        }
        if !self.take_rate_token(&phone.fingerprint) {
            return AuthResult::RateLimited;
        }
        match lock(&self.replays).check_and_record(&canonical_auth, nonce_header, Instant::now()) {
            ReplayOutcome::Accepted => AuthResult::Authenticated(phone),
            ReplayOutcome::Replay => AuthResult::Unauthorized,
            ReplayOutcome::Full => AuthResult::ReplayFull,
        }
    }

    async fn handle_list_vaults(&self, phone: PairedPhone) -> Response<Full<Bytes>> {
        #[derive(Serialize)]
        struct Body {
            vaults: Vec<VaultSummary>,
        }
        let daemon = self.daemon.clone();
        let fp = phone.fingerprint.clone();
        let vaults = match tokio::task::spawn_blocking(move || {
            daemon.mobile_vault_summaries(&phone)
        })
        .await
        {
            Ok(vaults) => vaults,
            Err(error) => {
                warn!(phone = %fp, %error, "mobile /v1/vaults task panicked");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            }
        };
        match serde_json::to_vec(&Body { vaults }) {
            Ok(bytes) => {
                let mut resp = Response::new(Full::new(Bytes::from(bytes)));
                *resp.status_mut() = StatusCode::OK;
                add_common_headers(&mut resp, "application/json");
                resp
            }
            Err(error) => {
                warn!(phone = %fp, %error, "serializing /v1/vaults failed");
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
        }
    }

    async fn handle_export(
        &self,
        phone: PairedPhone,
        vault_id: String,
        if_none_match: Option<String>,
    ) -> Response<Full<Bytes>> {
        let daemon = self.daemon.clone();
        let fp = phone.fingerprint.clone();
        let short_vault = crate::daemon::short_id(&vault_id);
        let outcome = tokio::task::spawn_blocking(move || {
            daemon.serve_mobile_export(&phone, &vault_id, if_none_match.as_deref())
        })
        .await;
        match outcome {
            Ok(Ok(ExportOutcome::NotModified { meta, cached })) => {
                let mut resp = Response::new(Full::new(Bytes::new()));
                *resp.status_mut() = StatusCode::NOT_MODIFIED;
                add_security_headers(&mut resp);
                add_export_headers(&mut resp, &meta, cached);
                resp
            }
            Ok(Ok(ExportOutcome::Data { meta, dbmx, cached })) => {
                let mut resp = Response::new(Full::new(Bytes::from(dbmx)));
                *resp.status_mut() = StatusCode::OK;
                add_common_headers(&mut resp, "application/octet-stream");
                add_export_headers(&mut resp, &meta, cached);
                resp
            }
            Ok(Ok(ExportOutcome::LockedNoCache)) => {
                json_error(StatusCode::SERVICE_UNAVAILABLE, "vault_locked_no_cache")
            }
            Ok(Ok(ExportOutcome::VaultUnavailable)) => {
                json_error(StatusCode::SERVICE_UNAVAILABLE, "vault_unavailable")
            }
            Ok(Err(error)) => {
                warn!(
                    phone = %fp,
                    vault = %short_vault,
                    "mobile sync export failed: {error:#}"
                );
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "export_failed")
            }
            Err(error) => {
                warn!(
                    phone = %fp,
                    vault = %short_vault,
                    %error,
                    "mobile sync export task panicked"
                );
                json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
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
pub(crate) async fn serve_listener(
    daemon: Arc<Daemon>,
    listener: TcpListener,
    expected_authority: String,
) {
    serve_with_state(
        ServerState::new(daemon, expected_authority, REPLAY_MAX_ENTRIES),
        listener,
    )
    .await;
}

async fn serve_with_state(state: Arc<ServerState>, listener: TcpListener) {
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

    const TEST_AUTHORITY: &str = "shuvdev.tail1234.ts.net:10019";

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
    fn replay_cache_rejects_duplicates_and_fails_closed_at_capacity() {
        let mut cache = ReplayCache::with_capacity(4);
        let t0 = Instant::now();
        assert_eq!(
            cache.check_and_record("k1", "n1", t0),
            ReplayOutcome::Accepted
        );
        assert_eq!(
            cache.check_and_record("k1", "n1", t0 + Duration::from_secs(1)),
            ReplayOutcome::Replay
        );
        assert_eq!(
            cache.check_and_record("k2", "n1", t0 + Duration::from_secs(1)),
            ReplayOutcome::Accepted
        );
        assert_eq!(
            cache.check_and_record("k1", "n2", t0 + Duration::from_secs(2)),
            ReplayOutcome::Accepted
        );
        assert_eq!(
            cache.check_and_record("k1", "n3", t0 + Duration::from_secs(3)),
            ReplayOutcome::Accepted
        );
        // At capacity: new nonces fail closed instead of evicting live ones.
        assert_eq!(
            cache.check_and_record("k1", "n4", t0 + Duration::from_secs(4)),
            ReplayOutcome::Full
        );
        // Existing live nonce is still remembered and rejected as Replay.
        assert_eq!(
            cache.check_and_record("k1", "n1", t0 + Duration::from_secs(5)),
            ReplayOutcome::Replay
        );
        // Still live at 125s (< 130s TTL).
        assert_eq!(
            cache.check_and_record("k1", "n1", t0 + Duration::from_secs(125)),
            ReplayOutcome::Replay
        );
        // After 130s TTL expires, entries prune and new nonces are accepted.
        assert_eq!(
            cache.check_and_record("k1", "n4", t0 + REPLAY_TTL + Duration::from_secs(1)),
            ReplayOutcome::Accepted
        );
    }

    async fn spawn_test_daemon_with(
        cache_enabled: bool,
        expected_authority: &str,
        replay_capacity: usize,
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
            format!(
                "mobile_sync_bind = \"127.0.0.1:0\"\nmobile_sync_cache = {cache_enabled}\nmobile_sync_url = \"https://{expected_authority}\"\n"
            ),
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
        let state = ServerState::new(
            daemon.clone(),
            expected_authority.to_owned(),
            replay_capacity,
        );
        let server = crate::daemon::AbortOnDrop(tokio::spawn(serve_with_state(state, listener)));
        (dir, daemon, addr, server)
    }

    struct SignedClient {
        client: reqwest::Client,
        addr: SocketAddr,
        signing: ed25519_dalek::SigningKey,
        authority: String,
    }

    impl SignedClient {
        fn new(addr: SocketAddr, signing: ed25519_dalek::SigningKey, authority: &str) -> Self {
            rustls::crypto::ring::default_provider()
                .install_default()
                .ok();
            Self {
                client: reqwest::Client::builder().no_proxy().build().unwrap(),
                addr,
                signing,
                authority: authority.to_owned(),
            }
        }

        async fn send(
            &self,
            method: reqwest::Method,
            path: &str,
            timestamp: u64,
            nonce: &str,
            if_none_match: Option<&str>,
        ) -> reqwest::Response {
            self.send_with_authority(
                &self.authority,
                method,
                path,
                timestamp,
                nonce,
                if_none_match,
            )
            .await
        }

        async fn send_with_authority(
            &self,
            authority: &str,
            method: reqwest::Method,
            path: &str,
            timestamp: u64,
            nonce: &str,
            if_none_match: Option<&str>,
        ) -> reqwest::Response {
            let auth_key =
                super::super::auth::encode_auth_key(&self.signing.verifying_key().to_bytes());
            let sig = super::super::auth::sign_request(
                &self.signing,
                authority,
                method.as_str(),
                path,
                timestamp,
                nonce,
            );
            let mut req = self
                .client
                .request(method, format!("http://{}{path}", self.addr))
                .header(HEADER_HOST, authority)
                .header(HEADER_AUTH_KEY, auth_key)
                .header(HEADER_TIMESTAMP, timestamp.to_string())
                .header(HEADER_NONCE, nonce)
                .header(HEADER_SIGNATURE, sig);
            if let Some(etag) = if_none_match {
                req = req.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            req.send().await.unwrap()
        }
    }

    #[tokio::test]
    async fn end_to_end_sync_unlocked_locked_cache_etag_auth_and_revoke() {
        use deadbolt_core::v2::KemSecret;
        use deadbolt_pack::{Blocks, MemBlocks};
        use deadbolt_viewer::{PackViewer, open_export, phone_key_text};
        use ed25519_dalek::SigningKey;

        let (_dir, daemon, addr, _server) =
            spawn_test_daemon_with(true, TEST_AUTHORITY, REPLAY_MAX_ENTRIES).await;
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

        let tc = SignedClient::new(addr, signing, TEST_AUTHORITY);
        let now = crate::config::now();

        // 1. Unauthenticated / host mismatch / skew / replay / unauthorized vault -> uniform 401.
        let unauth = tc
            .client
            .get(format!("http://{addr}/v1/vaults"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(unauth.text().await.unwrap(), r#"{"error":"unauthorized"}"#);

        // X-Shuvbolt-Host mismatch -> uniform 401.
        let wrong_host = tc
            .send_with_authority(
                "shuvbot.tail1234.ts.net:10019",
                reqwest::Method::GET,
                "/v1/vaults",
                now,
                "00000000000000000000000000000000",
                None,
            )
            .await;
        assert_eq!(wrong_host.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            wrong_host.text().await.unwrap(),
            r#"{"error":"unauthorized"}"#
        );

        let skewed = tc
            .send(
                reqwest::Method::GET,
                "/v1/vaults",
                now - 120,
                "00000000000000000000000000000001",
                None,
            )
            .await;
        assert_eq!(skewed.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(skewed.text().await.unwrap(), r#"{"error":"unauthorized"}"#);

        // Unauthorized vault id returns identical 401.
        let wrong_vault = "f".repeat(64);
        let unauth_vault = tc
            .send(
                reqwest::Method::GET,
                &format!("/v1/vaults/{wrong_vault}/export"),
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
        let post = tc
            .send(
                reqwest::Method::POST,
                "/v1/vaults",
                now,
                "00000000000000000000000000000003",
                None,
            )
            .await;
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);

        // 2. Authenticated GET /v1/vaults lists the paired vault.
        let list_nonce = "00000000000000000000000000000004";
        let list_resp = tc
            .send(reqwest::Method::GET, "/v1/vaults", now, list_nonce, None)
            .await;
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(list_json["vaults"].as_array().unwrap().len(), 1);
        assert_eq!(list_json["vaults"][0]["id"], vid);
        assert_eq!(list_json["vaults"][0]["name"], "personal");
        assert_eq!(list_json["vaults"][0]["cached"], true);

        // Replaying the exact same nonce fails with 401.
        let replay = tc
            .send(reqwest::Method::GET, "/v1/vaults", now, list_nonce, None)
            .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        // 3. Authenticated GET /v1/vaults/<id>/export returns valid DBMX + ETag.
        let export_path = format!("/v1/vaults/{vid}/export");
        let resp = tc
            .send(
                reqwest::Method::GET,
                &export_path,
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
        let not_mod = tc
            .send(
                reqwest::Method::GET,
                &export_path,
                now,
                "00000000000000000000000000000006",
                Some(&format!("W/{etag}")),
            )
            .await;
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

        // 5. Modify item while unlocked, then lock immediately WITHOUT pulling first:
        //    pre-lock refresh must checkpoint and capture secret-v2 in the 0600 cache!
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
        daemon.lock().await;

        let locked_200 = tc
            .send(
                reqwest::Method::GET,
                &export_path,
                now,
                "00000000000000000000000000000007",
                Some(&etag),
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
        let etag2 = locked_200
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_ne!(etag2, etag);
        let gen2: u64 = locked_200
            .headers()
            .get("x-shuvbolt-generation")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(gen2 > gen1);
        let dbmx2 = locked_200.bytes().await.unwrap();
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

        let locked_304 = tc
            .send(
                reqwest::Method::GET,
                &export_path,
                now,
                "00000000000000000000000000000008",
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

        // 6. Revoke phone while locked via the daemon command dispatcher ->
        //    deletes cache and rejects subsequent HTTP requests with 401.
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let (_, write) = a.into_split();
        let (_tx, answers) = tokio::sync::mpsc::channel(1);
        let (_closed_tx, closed) = tokio::sync::watch::channel(false);
        let conv = crate::daemon::Conversation {
            write: tokio::sync::Mutex::new(write),
            answers: tokio::sync::Mutex::new(answers),
            closed,
        };
        let ctx = crate::daemon::commands::ReqCtx::for_tests(&conv);
        let rev_reply = daemon
            .clone()
            .run(
                crate::protocol::Command::MobileRevoke {
                    vault: None,
                    phone: "Kyle's iPhone".into(),
                },
                &ctx,
            )
            .await
            .unwrap();
        assert!(matches!(
            rev_reply,
            crate::protocol::Reply::MobileRevoked { .. }
        ));
        assert!(daemon.mobile_store.list_phones().is_empty());

        let revoked = tc
            .send(
                reqwest::Method::GET,
                &export_path,
                now,
                "00000000000000000000000000000009",
                None,
            )
            .await;
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn replay_cache_full_returns_503_without_evicting_live_nonces() {
        use deadbolt_core::v2::KemSecret;
        use deadbolt_viewer::phone_key_text;
        use ed25519_dalek::SigningKey;

        let (_dir, daemon, addr, _server) = spawn_test_daemon_with(true, TEST_AUTHORITY, 2).await;
        let vault_id = daemon
            .with(|s| Ok(s.create_vault_with_kit("personal")?.0))
            .unwrap();
        let phone_kem = KemSecret::from_bytes(&[15u8; 32]);
        let signing = SigningKey::from_bytes(&[25u8; 32]);
        daemon
            .mobile_command(crate::protocol::Command::MobilePair {
                vault: Some(vault_id.to_string()),
                name: "iPhone".into(),
                phone_key: phone_key_text(&phone_kem.public_key()),
                auth_key: super::super::auth::encode_auth_key(&signing.verifying_key().to_bytes()),
            })
            .unwrap();

        let tc = SignedClient::new(addr, signing, TEST_AUTHORITY);
        let now = crate::config::now();

        let r1 = tc
            .send(
                reqwest::Method::GET,
                "/v1/vaults",
                now,
                "00000000000000000000000000000001",
                None,
            )
            .await;
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = tc
            .send(
                reqwest::Method::GET,
                "/v1/vaults",
                now,
                "00000000000000000000000000000002",
                None,
            )
            .await;
        assert_eq!(r2.status(), StatusCode::OK);

        // Cache is now full (2/2): a 3rd fresh nonce fails closed with 503.
        let r3 = tc
            .send(
                reqwest::Method::GET,
                "/v1/vaults",
                now,
                "00000000000000000000000000000003",
                None,
            )
            .await;
        assert_eq!(r3.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Live nonce 1 was NOT evicted: replaying it still fails with 401.
        let replay = tc
            .send(
                reqwest::Method::GET,
                "/v1/vaults",
                now,
                "00000000000000000000000000000001",
                None,
            )
            .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn locked_daemon_without_cache_returns_503() {
        use deadbolt_core::v2::KemSecret;
        use deadbolt_viewer::phone_key_text;
        use ed25519_dalek::SigningKey;

        let (_dir, daemon, addr, _server) =
            spawn_test_daemon_with(false, TEST_AUTHORITY, REPLAY_MAX_ENTRIES).await;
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
        let tc = SignedClient::new(addr, signing, TEST_AUTHORITY);
        let now = crate::config::now();
        let resp = tc
            .send(
                reqwest::Method::GET,
                &format!("/v1/vaults/{vid}/export"),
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

    #[tokio::test]
    async fn rate_limited_phone_does_not_fill_replay_cache_for_other_phones() {
        use deadbolt_core::v2::KemSecret;
        use deadbolt_viewer::phone_key_text;
        use ed25519_dalek::SigningKey;

        // Burst is 15 requests; capacity 18 with 25 rapid requests guarantees
        // phone A triggers multiple 429s and would exhaust the replay cache
        // (returning 503 for phone B) if 429s inserted into the replay cache.
        let (_dir, daemon, addr, _server) = spawn_test_daemon_with(true, TEST_AUTHORITY, 18).await;
        let vault_id = daemon
            .with(|s| Ok(s.create_vault_with_kit("personal")?.0))
            .unwrap();
        let vid = vault_id.to_string();

        let kem_a = KemSecret::from_bytes(&[31u8; 32]);
        let sign_a = SigningKey::from_bytes(&[41u8; 32]);
        daemon
            .mobile_command(crate::protocol::Command::MobilePair {
                vault: Some(vid.clone()),
                name: "Phone A".into(),
                phone_key: phone_key_text(&kem_a.public_key()),
                auth_key: super::super::auth::encode_auth_key(&sign_a.verifying_key().to_bytes()),
            })
            .unwrap();

        let kem_b = KemSecret::from_bytes(&[32u8; 32]);
        let sign_b = SigningKey::from_bytes(&[42u8; 32]);
        daemon
            .mobile_command(crate::protocol::Command::MobilePair {
                vault: Some(vid),
                name: "Phone B".into(),
                phone_key: phone_key_text(&kem_b.public_key()),
                auth_key: super::super::auth::encode_auth_key(&sign_b.verifying_key().to_bytes()),
            })
            .unwrap();

        let client_a = SignedClient::new(addr, sign_a, TEST_AUTHORITY);
        let client_b = SignedClient::new(addr, sign_b, TEST_AUTHORITY);
        let now = crate::config::now();

        let mut ok_count = 0usize;
        let mut limited_count = 0usize;
        for i in 0..25usize {
            let nonce = format!("{i:032x}");
            let resp = client_a
                .send(reqwest::Method::GET, "/v1/vaults", now, &nonce, None)
                .await;
            match resp.status() {
                StatusCode::OK => ok_count += 1,
                StatusCode::TOO_MANY_REQUESTS => limited_count += 1,
                other => panic!("unexpected status {other} on request {i}"),
            }
        }
        assert!(ok_count <= 17, "expected at most 17 ok, got {ok_count}");
        assert!(
            limited_count >= 5,
            "expected at least 5 rate-limited requests, got {limited_count}"
        );

        let resp_b = client_b
            .send(
                reqwest::Method::GET,
                "/v1/vaults",
                now,
                "ffffffffffffffffffffffffffffffff",
                None,
            )
            .await;
        assert_eq!(
            resp_b.status(),
            StatusCode::OK,
            "phone A's 429s must not exhaust replay slots for phone B"
        );
    }
}
