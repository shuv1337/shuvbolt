//! Linux cross-workspace approval alerts via `org.freedesktop.Notifications`.
//!
//! When an approval card opens on Linux/Wayland, tiling compositors such as
//! Hyprland may map or hold the window on a background workspace without
//! switching to it. This module posts a strictly value-free desktop
//! notification naming only the request kind and sanitized host, tracks the
//! active server notification id, closes it immediately once the card is
//! answered, cancelled, dismissed, or expired, and forwards notification
//! click activation tokens (`ActivationToken` + `ActionInvoked`) back to the
//! panel window.
//!
//! Formatting and lifecycle tracking compile on every platform so unit tests
//! exercise them everywhere; the D-Bus worker compiles only on Linux and
//! degrades silently to a no-op when no session bus or notification daemon is
//! available.

#[cfg(test)]
use std::sync::{Arc, Mutex};

use deadbolt_proto::daemon::{display_destination_host, sanitize_untrusted_text};
use url::{Host, Url};

use super::{Ask, AskKind};
use crate::model::App;

/// Desktop notification application name.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const APP_NAME: &str = "Shuvbolt";
/// Maximum characters kept in a notification host label (head-eliding long left
/// subdomains so the registrable domain and port stay visible).
pub const MAX_HOST_CHARS: usize = 64;
/// Freedesktop Notifications specification urgency level `2` (`critical`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const URGENCY_CRITICAL: u8 = 2;

/// Strictly value-free desktop notification payload for a pending `Ask`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskNotification {
    /// Daemon approval id used to update in place or close when finished.
    pub id: String,
    /// Value-free headline: request kind plus optional sanitized host.
    pub summary: String,
    /// Static value-free prompt line.
    pub body: String,
    /// Remaining approval lifetime in milliseconds (`org.freedesktop.Notifications` `expire_timeout`).
    pub expire_ms: i32,
}

/// Lifecycle events recorded by [`AskNotifier::spy`] in tests.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NotifyEvent {
    Show(AskNotification),
    Close(String),
    CloseAll,
}

/// Commands delivered from the UI thread to the background Linux D-Bus worker.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum NotifyCmd {
    Show(AskNotification),
    Close(String),
    CloseAll,
}

/// Coalesced desired notification state after draining queued commands.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum DesiredState {
    /// Show or update this approval notification.
    Show(AskNotification),
    /// Close the notification for this ask id if currently shown.
    Close(String),
    /// Close any currently shown notification.
    CloseAll,
}

/// Builds a strictly value-free desktop notification for a live pending `Ask`.
///
/// Returns `None` for synthetic scene fixtures (`ask.id.is_none()`). Never
/// includes secrets, passwords, usernames, tokens, raw URL paths/queries/
/// fragments, item titles, commands, or untrusted caller/purpose text.
pub(super) fn format_ask_notification(ask: &Ask, locked: bool) -> Option<AskNotification> {
    let id = ask.id.as_ref()?.trim();
    if id.is_empty() {
        return None;
    }
    let host = notification_host(ask);
    let summary = match ask.kind() {
        AskKind::BrowserPasskey => match host {
            Some(host) => format!("Passkey request for {host}"),
            None => "Passkey request".to_owned(),
        },
        AskKind::BrowserSignIn => match host {
            Some(host) => format!("Sign-in request for {host}"),
            None => "Sign-in request".to_owned(),
        },
        AskKind::BrowserPassword => match host {
            Some(host) => format!("Password update for {host}"),
            None => "Password update requested".to_owned(),
        },
        AskKind::BrowserConnect => "Browser connection requested".to_owned(),
        AskKind::Broker | AskKind::Confirm => match host {
            Some(host) => format!("Approval requested for {host}"),
            None => "Approval requested".to_owned(),
        },
    };
    let body = if locked || ask.locked {
        "Unlock Shuvbolt to review this request."
    } else if ask.remote {
        "Open Shuvbolt to review this cross-device request."
    } else {
        "Open Shuvbolt to review this request."
    };
    let secs = ask.left.clamp(1, 3600);
    let expire_ms = i32::try_from(secs).unwrap_or(60).saturating_mul(1000);
    Some(AskNotification {
        id: id.to_owned(),
        summary,
        body: body.to_owned(),
        expire_ms,
    })
}

fn notification_host(ask: &Ask) -> Option<String> {
    match ask.kind() {
        AskKind::BrowserConnect => None,
        AskKind::BrowserPasskey => sanitized_notification_host(&ask.destination).or_else(|| {
            ask.confirm
                .as_ref()
                .and_then(|c| c.saved_host.as_deref())
                .and_then(sanitized_notification_host)
        }),
        AskKind::BrowserSignIn | AskKind::BrowserPassword | AskKind::Broker | AskKind::Confirm => {
            sanitized_notification_host(&ask.destination)
        }
    }
}

/// Extracts a strictly sanitized `host[:port]` label from a destination or
/// HTTP(S) URL. Never preserves userinfo, paths, query strings, fragments, or
/// arbitrary unparsed prose.
pub(crate) fn sanitized_notification_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(host) = display_destination_host(trimmed) {
        host
    } else {
        extract_http_host_port(trimmed)?
    };
    let clean = sanitize_untrusted_text(&candidate, 512);
    let clean = clean.trim();
    if clean.is_empty() {
        return None;
    }
    Some(elide_host_head(clean, MAX_HOST_CHARS))
}

fn extract_http_host_port(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host_str = parsed.host_str()?.to_ascii_lowercase();
    match parsed.host()? {
        Host::Domain(domain) => {
            let lowered = domain.to_ascii_lowercase();
            let bare = lowered.strip_suffix('.').unwrap_or(&lowered);
            if bare.is_empty()
                || bare.starts_with('.')
                || bare.contains("..")
                || (bare != "localhost" && !bare.contains('.'))
            {
                return None;
            }
        }
        Host::Ipv4(_) | Host::Ipv6(_) => {}
    }
    let display_host = if host_str.starts_with('[') {
        host_str
    } else {
        host_str.trim_end_matches('.').to_owned()
    };
    Some(match parsed.port() {
        Some(port) => format!("{display_host}:{port}"),
        None => display_host,
    })
}

fn elide_host_head(host: &str, max_chars: usize) -> String {
    let count = host.chars().count();
    if count <= max_chars {
        return host.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let tail: String = host.chars().skip(count.saturating_sub(keep)).collect();
    format!("…{tail}")
}

/// Escapes XML markup characters for `org.freedesktop.Notifications` servers
/// advertising the `body-markup` capability.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn escape_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Coalesces a batch of pending commands into the final desired state so a
/// `Show` immediately followed by a matching `Close` never flashes a stale
/// notification over D-Bus.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn coalesce_commands(first: NotifyCmd, rest: impl IntoIterator<Item = NotifyCmd>) -> DesiredState {
    let mut desired = match first {
        NotifyCmd::Show(notif) => DesiredState::Show(notif),
        NotifyCmd::Close(id) => DesiredState::Close(id),
        NotifyCmd::CloseAll => DesiredState::CloseAll,
    };
    for cmd in rest {
        match cmd {
            NotifyCmd::Show(notif) => desired = DesiredState::Show(notif),
            NotifyCmd::Close(id) => match &desired {
                // Cancelling a queued `Show` must also close any older server
                // notification that the `Show` would have replaced.
                DesiredState::Show(cur) if cur.id == id => desired = DesiredState::CloseAll,
                DesiredState::Show(_) => {}
                DesiredState::Close(prev) if prev != &id => desired = DesiredState::CloseAll,
                DesiredState::Close(_) | DesiredState::CloseAll => {}
            },
            NotifyCmd::CloseAll => desired = DesiredState::CloseAll,
        }
    }
    desired
}

/// Owner of Linux desktop notifications for the quick panel's active `Ask`.
pub(crate) struct AskNotifier {
    active_id: Option<String>,
    backend: Backend,
}

enum Backend {
    Disabled,
    #[cfg(target_os = "linux")]
    Live(linux::LiveBackend),
    #[cfg(test)]
    Spy(Arc<Mutex<Vec<NotifyEvent>>>),
}

impl AskNotifier {
    /// No-op notifier used by tests, headless/tooling runs, macOS, and Windows.
    pub(crate) fn disabled() -> Self {
        Self {
            active_id: None,
            backend: Backend::Disabled,
        }
    }

    /// Live notifier bound to the panel window handle. Active on Linux only;
    /// returns a no-op on macOS and Windows.
    #[cfg(target_os = "linux")]
    pub(crate) fn live(panel: rune::AppHandle<App>) -> Self {
        Self {
            active_id: None,
            backend: Backend::Live(linux::LiveBackend::new(panel)),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn live(_panel: rune::AppHandle<App>) -> Self {
        Self::disabled()
    }

    /// Test double that records every show/close lifecycle event in memory.
    #[cfg(test)]
    pub(crate) fn spy() -> (Self, Arc<Mutex<Vec<NotifyEvent>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                active_id: None,
                backend: Backend::Spy(Arc::clone(&log)),
            },
            log,
        )
    }

    /// Posts or updates the desktop notification for a pending approval card.
    pub(crate) fn show(&mut self, notification: AskNotification) {
        self.active_id = Some(notification.id.clone());
        match &mut self.backend {
            Backend::Disabled => {}
            #[cfg(target_os = "linux")]
            Backend::Live(live) => live.send(NotifyCmd::Show(notification)),
            #[cfg(test)]
            Backend::Spy(log) => {
                if let Ok(mut events) = log.lock() {
                    events.push(NotifyEvent::Show(notification));
                }
            }
        }
    }

    /// Closes the active notification if it belongs to `id`.
    pub(crate) fn close(&mut self, id: &str) {
        if self.active_id.as_deref() != Some(id) {
            return;
        }
        self.active_id = None;
        match &mut self.backend {
            Backend::Disabled => {}
            #[cfg(target_os = "linux")]
            Backend::Live(live) => live.send(NotifyCmd::Close(id.to_owned())),
            #[cfg(test)]
            Backend::Spy(log) => {
                if let Ok(mut events) = log.lock() {
                    events.push(NotifyEvent::Close(id.to_owned()));
                }
            }
        }
    }

    /// Closes any active approval notification.
    pub(crate) fn close_all(&mut self) {
        if self.active_id.take().is_none() {
            return;
        }
        match &mut self.backend {
            Backend::Disabled => {}
            #[cfg(target_os = "linux")]
            Backend::Live(live) => live.send(NotifyCmd::CloseAll),
            #[cfg(test)]
            Backend::Spy(log) => {
                if let Ok(mut events) = log.lock() {
                    events.push(NotifyEvent::CloseAll);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, VecDeque};
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::time::Duration;

    use tokio::sync::mpsc;
    use zbus::export::futures_core::Stream;
    use zbus::message::Type;
    use zbus::zvariant::Value;
    use zbus::{Connection, MatchRule, MessageStream, Proxy};

    use super::{
        APP_NAME, AskNotification, DesiredState, NotifyCmd, URGENCY_CRITICAL, coalesce_commands,
        escape_markup,
    };
    use crate::model::App;

    const FDO_NAME: &str = "org.freedesktop.Notifications";
    const FDO_PATH: &str = "/org/freedesktop/Notifications";
    const DEFAULT_ACTION: &str = "default";
    const CHANNEL_CAP: usize = 32;
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    const RPC_TIMEOUT: Duration = Duration::from_secs(2);
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

    #[derive(Clone, Copy, Debug, Default)]
    struct Caps {
        actions: bool,
        markup: bool,
    }

    impl Caps {
        fn from_list(caps: &[String]) -> Self {
            Self {
                actions: caps.iter().any(|c| c == "actions"),
                markup: caps.iter().any(|c| c == "body-markup"),
            }
        }
    }

    struct Shown {
        ask_id: String,
        server_id: u32,
        token: Option<String>,
    }

    pub(super) struct LiveBackend {
        panel: rune::AppHandle<App>,
        tx: Option<mpsc::Sender<NotifyCmd>>,
        started: bool,
    }

    impl LiveBackend {
        pub(super) fn new(panel: rune::AppHandle<App>) -> Self {
            Self {
                panel,
                tx: None,
                started: false,
            }
        }

        pub(super) fn send(&mut self, cmd: NotifyCmd) {
            if !self.started {
                if !matches!(cmd, NotifyCmd::Show(_)) {
                    return;
                }
                self.started = true;
                self.tx = spawn_worker(self.panel.clone());
            }
            let Some(tx) = &self.tx else { return };
            if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(cmd) {
                self.tx = None;
            }
        }
    }

    fn spawn_worker(panel: rune::AppHandle<App>) -> Option<mpsc::Sender<NotifyCmd>> {
        let (tx, rx) = mpsc::channel(CHANNEL_CAP);
        let spawned = std::thread::Builder::new()
            .name("shuvbolt-ask-notify".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(run_worker(rx, panel, None));
            });
        spawned.ok().map(|_| tx)
    }

    async fn connect_fdo(
        address: Option<&str>,
    ) -> zbus::Result<(Connection, Proxy<'static>, MessageStream, Caps)> {
        let conn = match address {
            Some(addr) => zbus::connection::Builder::address(addr)?.build().await?,
            None => Connection::session().await?,
        };
        let proxy = Proxy::new(&conn, FDO_NAME, FDO_PATH, FDO_NAME).await?;
        // Single stream keeps `ActivationToken` ahead of its `ActionInvoked`,
        // and `sender(FDO_NAME)` rejects spoofed signals from other peers.
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(FDO_NAME)?
            .interface(FDO_NAME)?
            .path(FDO_PATH)?
            .build();
        let signals = MessageStream::for_match_rule(rule, &conn, None).await?;
        let caps: Vec<String> = proxy.call("GetCapabilities", &()).await?;
        Ok((conn, proxy, signals, Caps::from_list(&caps)))
    }

    pub(super) async fn run_worker(
        mut rx: mpsc::Receiver<NotifyCmd>,
        panel: rune::AppHandle<App>,
        address: Option<&str>,
    ) {
        let Ok(Ok((_conn, proxy, mut signals, caps))) =
            tokio::time::timeout(CONNECT_TIMEOUT, connect_fdo(address)).await
        else {
            return;
        };

        let mut shown: Option<Shown> = None;
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    let Some(first) = cmd else {
                        if let Some(active) = shown.take() {
                            close_notification(&proxy, active.server_id, SHUTDOWN_TIMEOUT).await;
                        }
                        return;
                    };
                    let mut rest = VecDeque::new();
                    while let Ok(next) = rx.try_recv() {
                        rest.push_back(next);
                    }
                    match coalesce_commands(first, rest) {
                        DesiredState::Show(notif) => {
                            let replaces_id = match &shown {
                                Some(active) if active.ask_id == notif.id => active.server_id,
                                Some(_) => {
                                    if let Some(old) = shown.take() {
                                        close_notification(&proxy, old.server_id, RPC_TIMEOUT).await;
                                    }
                                    0
                                }
                                None => 0,
                            };
                            if let Some(server_id) =
                                post_notification(&proxy, caps, replaces_id, &notif).await
                            {
                                shown = Some(Shown {
                                    ask_id: notif.id,
                                    server_id,
                                    token: None,
                                });
                            }
                        }
                        DesiredState::Close(id) => {
                            if shown.as_ref().is_some_and(|s| s.ask_id == id)
                                && let Some(active) = shown.take()
                            {
                                close_notification(&proxy, active.server_id, RPC_TIMEOUT).await;
                            }
                        }
                        DesiredState::CloseAll => {
                            if let Some(active) = shown.take() {
                                close_notification(&proxy, active.server_id, RPC_TIMEOUT).await;
                            }
                        }
                    }
                }
                signal = next_signal(&mut signals) => {
                    let Some(result) = signal else {
                        return;
                    };
                    let Ok(message) = result else {
                        continue;
                    };
                    let header = message.header();
                    let body = message.body();
                    match header.member().map(|m| m.as_str()) {
                        Some("ActivationToken") => {
                            if let Ok((server_id, token)) = body.deserialize::<(u32, String)>()
                                && !token.is_empty()
                                && let Some(active) = &mut shown
                                && active.server_id == server_id
                            {
                                active.token = Some(token);
                            }
                        }
                        Some("ActionInvoked") => {
                            if let Ok((server_id, key)) = body.deserialize::<(u32, String)>()
                                && key == DEFAULT_ACTION
                                && let Some(active) = &mut shown
                                && active.server_id == server_id
                            {
                                let ask_id = active.ask_id.clone();
                                let token = active.token.take();
                                panel.update(move |s, _tx| {
                                    s.activate_ask_from_notification(&ask_id, token);
                                });
                            }
                        }
                        Some("NotificationClosed") => {
                            if let Ok((server_id, _reason)) = body.deserialize::<(u32, u32)>()
                                && shown.as_ref().is_some_and(|s| s.server_id == server_id)
                            {
                                shown = None;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    async fn next_signal(signals: &mut MessageStream) -> Option<zbus::Result<zbus::Message>> {
        poll_fn(|cx| Pin::new(&mut *signals).poll_next(cx)).await
    }

    async fn post_notification(
        proxy: &Proxy<'static>,
        caps: Caps,
        replaces_id: u32,
        notif: &AskNotification,
    ) -> Option<u32> {
        let actions: &[&str] = if caps.actions {
            &[DEFAULT_ACTION, "Open Shuvbolt"]
        } else {
            &[]
        };
        let body = if caps.markup {
            escape_markup(&notif.body)
        } else {
            notif.body.clone()
        };
        let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
        hints.insert("urgency", Value::U8(URGENCY_CRITICAL));
        hints.insert("desktop-entry", Value::from(crate::APP_ID));
        hints.insert("transient", Value::from(true));

        let args = (
            APP_NAME,
            replaces_id,
            crate::APP_ID,
            notif.summary.as_str(),
            body.as_str(),
            actions,
            hints,
            notif.expire_ms,
        );
        match tokio::time::timeout(RPC_TIMEOUT, proxy.call::<_, _, u32>("Notify", &args)).await {
            Ok(Ok(id)) if id != 0 => Some(id),
            _ => None,
        }
    }

    async fn close_notification(proxy: &Proxy<'static>, server_id: u32, limit: Duration) {
        drop(
            tokio::time::timeout(
                limit,
                proxy.call::<_, _, ()>("CloseNotification", &(server_id,)),
            )
            .await,
        );
    }

    #[cfg(test)]
    pub(super) fn probe_unreachable_bus_gracefully() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread tokio runtime");
        let app = rune::App::new(crate::panel::spec());
        let handle = app.handle();
        let (tx, rx) = mpsc::channel(4);
        let notif = AskNotification {
            id: "ask-no-bus".into(),
            summary: "Approval requested".into(),
            body: "Open Shuvbolt to review this request.".into(),
            expire_ms: 30_000,
        };
        assert!(tx.try_send(NotifyCmd::Show(notif)).is_ok());
        drop(tx);
        rt.block_on(run_worker(
            rx,
            handle,
            Some("unix:path=/nonexistent/shuvbolt-test-dbus-socket"),
        ));
    }
}

#[cfg(test)]
mod tests {
    use deadbolt_proto::daemon::{AskConfirm, AskDecision, AskPrompt, AskPromptItem};

    use super::{
        AskNotification, AskNotifier, DesiredState, NotifyCmd, NotifyEvent, coalesce_commands,
        escape_markup, format_ask_notification, sanitized_notification_host,
    };
    use crate::daemon::Daemon;
    use crate::model::{App, Screen};
    use crate::panel::ask::Ask;

    fn prompt_from_ask(id: &str, ask: Ask) -> AskPrompt {
        AskPrompt {
            id: id.into(),
            origin_device: ask.origin_device,
            remote: ask.remote,
            locked: ask.locked,
            candidates: ask.candidates,
            caller: ask.caller,
            purpose: ask.purpose,
            service: ask.service,
            items: ask.items,
            vault: ask.vault,
            destination: ask.destination,
            carried: ask.carried,
            command: ask.command,
            expires_secs: ask.total,
            confirm: ask.confirm,
        }
    }

    #[test]
    fn formatting_is_value_free_across_every_ask_kind() {
        // 1. BrowserPasskey: host only, never username/purpose/query/fragment/secrets.
        let mut passkey = Ask::fixture_browser_passkey(true);
        passkey.id = Some("ask-pk".into());
        passkey.destination =
            "https://user:s3cr3t@github.com/settings?token=ghp_secret#frag".into();
        passkey.purpose = "SUPER_SECRET_PURPOSE".into();
        passkey.caller = "EvilCaller".into();
        passkey.service = "My Secret Passkey Item".into();
        let n = format_ask_notification(&passkey, false).expect("notification");
        assert_eq!(n.summary, "Passkey request for github.com");
        assert_eq!(n.body, "Open Shuvbolt to review this request.");
        assert_eq!(n.expire_ms, i32::try_from(passkey.left).unwrap() * 1000);
        for leaked in [
            "s3cr3t",
            "ghp_secret",
            "SUPER_SECRET_PURPOSE",
            "EvilCaller",
            "My Secret Passkey Item",
            "frag",
            "settings",
        ] {
            assert!(
                !n.summary.contains(leaked),
                "summary leaked {leaked}: {}",
                n.summary
            );
            assert!(!n.body.contains(leaked), "body leaked {leaked}: {}", n.body);
        }

        // 2. BrowserSignIn (browser-fill): host only, never login title/username/purpose.
        let mut signin = Ask::fixture_browser_fill();
        signin.id = Some("ask-login".into());
        signin.purpose = "UNTRUSTED_LOGIN_PURPOSE".into();
        let n = format_ask_notification(&signin, false).expect("notification");
        assert_eq!(n.summary, "Sign-in request for example.com");
        assert!(!n.summary.contains("Acme Work"));
        assert!(!n.summary.contains("alex@acme.test"));
        assert!(!n.summary.contains("UNTRUSTED_LOGIN_PURPOSE"));

        // 3. BrowserPassword (create-login / update-password).
        let mut pw = Ask::fixture_browser_fill();
        pw.id = Some("ask-pw".into());
        pw.items[0].field = "update-password".into();
        pw.destination = "https://accounts.example.com:8443/reset?pw=hunter2".into();
        let n = format_ask_notification(&pw, false).expect("notification");
        assert_eq!(n.summary, "Password update for accounts.example.com:8443");
        assert!(!n.summary.contains("hunter2"));
        assert!(!n.summary.contains("reset"));

        // 4. BrowserConnect (profile enrollment): never leaks profile id or "this computer".
        let mut enroll = Ask::fixture_browser_enroll();
        enroll.id = Some("ask-enroll".into());
        let n = format_ask_notification(&enroll, false).expect("notification");
        assert_eq!(n.summary, "Browser connection requested");
        assert!(!n.summary.contains("1a2b3c"));
        assert!(!n.summary.contains("this computer"));

        // 5. Broker (`shuvbolt ask` secret brokering): destination host only, never item/command/purpose/vault.
        let mut broker = Ask::fixture_broker();
        broker.id = Some("ask-broker".into());
        broker.purpose = "steal sk-live-secret".into();
        broker.command = "curl -H Bearer:sk-live-secret".into();
        broker.service = "OpenAI Production Key".into();
        let n = format_ask_notification(&broker, false).expect("notification");
        assert_eq!(n.summary, "Approval requested for api.openai.com");
        for leaked in [
            "sk-live-secret",
            "OpenAI Production Key",
            "curl",
            "eval.py",
            "/v1",
        ] {
            assert!(
                !n.summary.contains(leaked),
                "leaked {leaked}: {}",
                n.summary
            );
            assert!(!n.body.contains(leaked), "leaked {leaked}: {}", n.body);
        }

        // 6. Remote broker + locked prompt body strings stay value-free.
        let mut remote = Ask::fixture_remote_exact();
        remote.id = Some("ask-remote".into());
        let n = format_ask_notification(&remote, false).expect("notification");
        assert_eq!(n.summary, "Approval requested for api.openai.com");
        assert_eq!(n.body, "Open Shuvbolt to review this cross-device request.");
        assert!(!n.summary.contains("workstation"));
        assert!(!n.body.contains("workstation"));

        let locked = format_ask_notification(&remote, true).expect("notification");
        assert_eq!(locked.body, "Unlock Shuvbolt to review this request.");

        // 7. Generic Confirm with unparseable destination falls back to generic label.
        let mut confirm = Ask::fixture_browser_enroll();
        confirm.id = Some("ask-confirm".into());
        confirm.items = vec![AskPromptItem {
            title: "Secret".into(),
            field: "other".into(),
        }];
        confirm.destination = "raw secret=hunter2 prose".into();
        confirm.confirm = Some(AskConfirm {
            title: "Custom secret title".into(),
            note: "Custom note".into(),
            allow: "Allow".into(),
            username: None,
            saved_host: None,
            open_tab: None,
        });
        let n = format_ask_notification(&confirm, false).expect("notification");
        assert_eq!(n.summary, "Approval requested");
        assert!(!n.summary.contains("hunter2"));
        assert!(!n.summary.contains("Custom secret title"));

        // 8. Synthetic fixtures without an ask id produce no notification.
        let fixture = Ask::fixture_broker();
        assert_eq!(format_ask_notification(&fixture, false), None);
    }

    #[test]
    fn host_sanitizer_strips_secrets_normalizes_idn_and_head_elides_long_hosts() {
        assert_eq!(
            sanitized_notification_host("https://user:pass@github.com:8443/a/b?q=1#f").as_deref(),
            Some("github.com:8443")
        );
        assert_eq!(
            sanitized_notification_host("https://аpple.com/login").as_deref(),
            Some("xn--pple-43d.com")
        );
        assert_eq!(
            sanitized_notification_host("api.openai.com/v1, api.anthropic.com/v1").as_deref(),
            Some("api.openai.com (+1)")
        );
        assert_eq!(sanitized_notification_host("this computer"), None);
        assert_eq!(sanitized_notification_host("https://click-here"), None);
        assert_eq!(sanitized_notification_host("javascript:alert(1)"), None);

        let long =
            "https://accounts.google.com.login-verify-session-portal.attacker.example:8443/path";
        let host = sanitized_notification_host(long).expect("sanitized host");
        assert!(host.starts_with('…'), "{host}");
        assert!(host.ends_with("attacker.example:8443"), "{host}");
        assert!(host.chars().count() <= super::MAX_HOST_CHARS);
    }

    #[test]
    fn markup_escape_and_command_coalescing_prevent_stale_flashes() {
        assert_eq!(escape_markup("a & <b>"), "a &amp; &lt;b&gt;");

        let show_a = AskNotification {
            id: "a".into(),
            summary: "Approval requested".into(),
            body: "Open Shuvbolt to review this request.".into(),
            expire_ms: 60_000,
        };
        let show_b = AskNotification {
            id: "b".into(),
            summary: "Passkey request for github.com".into(),
            body: "Open Shuvbolt to review this request.".into(),
            expire_ms: 45_000,
        };

        // Show(a) immediately followed by Close(a) collapses to CloseAll (closes any prior or current notification without flashing).
        assert_eq!(
            coalesce_commands(
                NotifyCmd::Show(show_a.clone()),
                [NotifyCmd::Close("a".into())]
            ),
            DesiredState::CloseAll
        );
        // Close(old) -> Show(a) -> Close(a) also closes old without flashing a.
        assert_eq!(
            coalesce_commands(
                NotifyCmd::Close("old".into()),
                [
                    NotifyCmd::Show(show_a.clone()),
                    NotifyCmd::Close("a".into())
                ]
            ),
            DesiredState::CloseAll
        );
        // Two distinct closes collapse to CloseAll so neither leaks.
        assert_eq!(
            coalesce_commands(
                NotifyCmd::Close("old".into()),
                [NotifyCmd::Close("other".into())]
            ),
            DesiredState::CloseAll
        );
        // Show(a) followed by Close(other) keeps Show(a).
        assert_eq!(
            coalesce_commands(
                NotifyCmd::Show(show_a.clone()),
                [NotifyCmd::Close("other".into())]
            ),
            DesiredState::Show(show_a.clone())
        );
        // Show(a) followed by Show(b) keeps Show(b).
        assert_eq!(
            coalesce_commands(NotifyCmd::Show(show_a), [NotifyCmd::Show(show_b.clone())]),
            DesiredState::Show(show_b)
        );
        // Show(a) followed by CloseAll collapses to CloseAll.
        assert_eq!(
            coalesce_commands(
                NotifyCmd::Show(AskNotification {
                    id: "c".into(),
                    summary: "Approval requested".into(),
                    body: "Open Shuvbolt to review this request.".into(),
                    expire_ms: 10_000,
                }),
                [NotifyCmd::CloseAll]
            ),
            DesiredState::CloseAll
        );
    }

    #[test]
    fn app_notification_lifecycle_opens_updates_replaces_and_closes() {
        let mut rt = rune::Runtime::new(
            App::panel(Daemon::offline()),
            crate::panel::view::panel,
            crate::panel::SIZE,
            rune::Env {
                system_dark: true,
                scale: 1.0,
            },
        );
        let (notifier, log) = AskNotifier::spy();
        rt.update(move |s, _| {
            s.screen = Screen::Vault;
            s.ask_notifier = notifier;
        });

        // 1. New pending ask opens a notification.
        let p1 = prompt_from_ask("ask-1", Ask::fixture_browser_passkey(false));
        rt.update(move |s, tx| s.summon_ask(p1, tx));
        {
            let events = log.lock().unwrap();
            assert_eq!(events.len(), 1);
            match &events[0] {
                NotifyEvent::Show(n) => {
                    assert_eq!(n.id, "ask-1");
                    assert_eq!(n.summary, "Passkey request for www.example.com:8443");
                }
                other => panic!("expected Show, got {other:?}"),
            }
        }

        // 2. Answering / denying closes the notification immediately.
        rt.update(|s, tx| s.decide_ask(AskDecision::Deny, tx));
        {
            let events = log.lock().unwrap();
            assert_eq!(events.last(), Some(&NotifyEvent::Close("ask-1".into())));
            // Duplicate close via begin_close/cancel is deduplicated.
            assert_eq!(events.len(), 2);
        }

        // 3. Replacing ask-2 with ask-3 closes ask-2 and opens ask-3.
        let p2 = prompt_from_ask("ask-2", Ask::fixture_browser_fill());
        let p3 = prompt_from_ask("ask-3", Ask::fixture_broker());
        rt.update(move |s, tx| s.summon_ask(p2, tx));
        rt.update(move |s, tx| s.summon_ask(p3, tx));
        {
            let events = log.lock().unwrap();
            assert_eq!(
                events[2..],
                [
                    NotifyEvent::Show(AskNotification {
                        id: "ask-2".into(),
                        summary: "Sign-in request for example.com".into(),
                        body: "Open Shuvbolt to review this request.".into(),
                        expire_ms: 60_000,
                    }),
                    NotifyEvent::Close("ask-2".into()),
                    NotifyEvent::Show(AskNotification {
                        id: "ask-3".into(),
                        summary: "Approval requested for api.openai.com".into(),
                        body: "Open Shuvbolt to review this request.".into(),
                        expire_ms: 60_000,
                    }),
                ]
            );
        }

        // 4. Daemon withdrawal (`dismiss_ask`) closes ask-3 immediately.
        rt.update(|s, tx| s.dismiss_ask("ask-3", tx));
        {
            let events = log.lock().unwrap();
            assert_eq!(events.last(), Some(&NotifyEvent::Close("ask-3".into())));
        }

        // 5. Expiry via `tick_ask` closes ask-4 immediately.
        let mut expiring = Ask::fixture_browser_fill();
        expiring.total = 5;
        let p4 = prompt_from_ask("ask-4", expiring);
        rt.update(move |s, tx| {
            s.clock = 10.0;
            s.summon_ask(p4, tx);
            s.clock = 20.0;
            s.tick_ask(20.0, tx);
        });
        {
            let events = log.lock().unwrap();
            assert_eq!(events.last(), Some(&NotifyEvent::Close("ask-4".into())));
        }

        // 6. Locked-to-unlocked refresh updates the same ask id in place.
        let mut locked = Ask::fixture_browser_fill();
        locked.locked = true;
        let p5_locked = prompt_from_ask("ask-5", locked);
        let p5_unlocked = prompt_from_ask("ask-5", Ask::fixture_browser_fill());
        rt.update(move |s, tx| {
            s.screen = Screen::Locked;
            s.summon_ask(p5_locked, tx);
            s.screen = Screen::Vault;
            s.summon_ask(p5_unlocked, tx);
        });
        {
            let events = log.lock().unwrap();
            let last_two = &events[events.len() - 2..];
            assert_eq!(
                last_two,
                [
                    NotifyEvent::Show(AskNotification {
                        id: "ask-5".into(),
                        summary: "Sign-in request for example.com".into(),
                        body: "Unlock Shuvbolt to review this request.".into(),
                        expire_ms: 60_000,
                    }),
                    NotifyEvent::Show(AskNotification {
                        id: "ask-5".into(),
                        summary: "Sign-in request for example.com".into(),
                        body: "Open Shuvbolt to review this request.".into(),
                        expire_ms: 60_000,
                    }),
                ]
            );
        }

        // 7. `App::close` closes any active notification.
        rt.update(|s, tx| s.close(tx));
        {
            let events = log.lock().unwrap();
            assert_eq!(events.last(), Some(&NotifyEvent::Close("ask-5".into())));
        }
    }

    #[test]
    fn unavailable_dbus_session_degrades_gracefully_without_panicking() {
        // Offline / disabled notifier is always a silent no-op.
        let mut app = App::panel(Daemon::offline());
        app.ask_notifier.show(AskNotification {
            id: "ask-noop".into(),
            summary: "Approval requested".into(),
            body: "Open Shuvbolt to review this request.".into(),
            expire_ms: 30_000,
        });
        app.ask_notifier.close("ask-noop");
        app.ask_notifier.close_all();

        // Real Linux D-Bus worker degrades cleanly when no session bus exists.
        #[cfg(target_os = "linux")]
        super::linux::probe_unreachable_bus_gracefully();
    }
}
