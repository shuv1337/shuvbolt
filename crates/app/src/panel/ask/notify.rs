//! Linux cross-workspace approval alerts via `org.freedesktop.Notifications`.
//!
//! When an approval card opens on Linux/Wayland, tiling compositors such as
//! Hyprland may map or hold the window on a background workspace without
//! switching to it. This module posts a strictly value-free desktop
//! notification naming only the request kind and sanitized host, tracks the
//! active server notification id, closes it immediately once the card is
//! answered, cancelled, dismissed, expired, or disconnected, and forwards
//! notification click activation tokens (`ActivationToken` + `ActionInvoked`)
//! back to the panel window.
//!
//! Formatting and lifecycle tracking compile on every platform so unit tests
//! exercise them everywhere; the D-Bus worker compiles only on Linux and
//! degrades silently to a no-op when no session bus or notification daemon is
//! available.

#[cfg(any(target_os = "linux", test))]
use std::sync::{Arc, Mutex};

use deadbolt_proto::daemon::{display_destination_host, sanitize_untrusted_text};
use url::{Host, Url};

use super::{Ask, AskKind};
use crate::model::App;

/// Desktop notification application name.
#[cfg(target_os = "linux")]
pub const APP_NAME: &str = "Shuvbolt";
/// Maximum characters kept in a notification host label (head-eliding long left
/// subdomains so the registrable domain and port stay visible).
pub const MAX_HOST_CHARS: usize = 64;
/// Freedesktop Notifications specification urgency level `2` (`critical`).
#[cfg(target_os = "linux")]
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

/// Coalesced pending update held in [`Mailbox`].
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum PendingUpdate {
    /// Show or update this approval notification.
    Show(AskNotification),
    /// Close the notification for this ask id if currently shown.
    Close(String),
    /// Close any currently shown notification.
    CloseAll,
}

/// Next reconciled action delivered from [`Mailbox`] to the Linux worker.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum MailboxAction {
    Update(PendingUpdate),
    Shutdown,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Default)]
struct MailboxState {
    pending: Option<PendingUpdate>,
    shutdown: bool,
}

/// Lossless latest-state mailbox between the UI thread and the background D-Bus
/// worker. Rapid updates coalesce into a single latest state so final `Close`,
/// `CloseAll`, or `Shutdown` transitions can never be dropped by a full queue.
#[cfg(any(target_os = "linux", test))]
struct Mailbox {
    state: Mutex<MailboxState>,
    wake: tokio::sync::Notify,
}

#[cfg(any(target_os = "linux", test))]
impl Mailbox {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MailboxState::default()),
            wake: tokio::sync::Notify::new(),
        })
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, MailboxState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn push_show(&self, notif: AskNotification) {
        {
            let mut state = self.lock_state();
            if state.shutdown {
                return;
            }
            state.pending = Some(PendingUpdate::Show(notif));
        }
        self.wake.notify_one();
    }

    fn push_close(&self, id: String) {
        {
            let mut state = self.lock_state();
            if state.shutdown {
                return;
            }
            state.pending = match &state.pending {
                None => Some(PendingUpdate::Close(id)),
                // Cancelling a queued `Show` must also close any older server
                // notification that the `Show` would have replaced.
                Some(PendingUpdate::Show(cur)) if cur.id == id => Some(PendingUpdate::CloseAll),
                Some(PendingUpdate::Show(_)) => state.pending.clone(),
                Some(PendingUpdate::Close(prev)) if prev != &id => Some(PendingUpdate::CloseAll),
                Some(PendingUpdate::Close(_) | PendingUpdate::CloseAll) => state.pending.clone(),
            };
        }
        self.wake.notify_one();
    }

    fn push_close_all(&self) {
        {
            let mut state = self.lock_state();
            if state.shutdown {
                return;
            }
            state.pending = Some(PendingUpdate::CloseAll);
        }
        self.wake.notify_one();
    }

    fn request_shutdown(&self) {
        {
            let mut state = self.lock_state();
            state.shutdown = true;
            state.pending = Some(PendingUpdate::CloseAll);
        }
        self.wake.notify_one();
    }

    fn take_next(&self) -> Option<MailboxAction> {
        let mut state = self.lock_state();
        if state.shutdown {
            state.pending = None;
            return Some(MailboxAction::Shutdown);
        }
        state.pending.take().map(MailboxAction::Update)
    }

    fn is_shutdown(&self) -> bool {
        self.lock_state().shutdown
    }

    /// Cancel-safe wait for the next coalesced update or shutdown signal.
    async fn recv(&self) -> MailboxAction {
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(action) = self.take_next() {
                return action;
            }
            notified.await;
        }
    }

    /// Waits until shutdown is requested (used to abort in-flight startup D-Bus
    /// connects promptly on drop).
    async fn wait_shutdown(&self) {
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_shutdown() {
                return;
            }
            notified.await;
        }
    }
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
#[cfg(any(target_os = "linux", test))]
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
            Backend::Live(live) => live.show(notification),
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
            Backend::Live(live) => live.close(id.to_owned()),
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
            Backend::Live(live) => live.close_all(),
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
    use std::collections::HashMap;
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use zbus::export::futures_core::Stream;
    use zbus::proxy::SignalStream;
    use zbus::zvariant::Value;
    use zbus::{Connection, Proxy};

    use super::{
        APP_NAME, AskNotification, Mailbox, MailboxAction, PendingUpdate, URGENCY_CRITICAL,
        escape_markup,
    };
    use crate::model::App;

    const FDO_NAME: &str = "org.freedesktop.Notifications";
    const FDO_PATH: &str = "/org/freedesktop/Notifications";
    const DEFAULT_ACTION: &str = "default";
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

    struct DoneGuard(Arc<(Mutex<bool>, Condvar)>);

    impl Drop for DoneGuard {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.0;
            let mut finished = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *finished = true;
            cvar.notify_all();
        }
    }

    pub(super) struct LiveBackend {
        panel: rune::AppHandle<App>,
        mailbox: Option<Arc<Mailbox>>,
        done: Option<Arc<(Mutex<bool>, Condvar)>>,
        worker: Option<JoinHandle<()>>,
        started: bool,
    }

    impl LiveBackend {
        pub(super) fn new(panel: rune::AppHandle<App>) -> Self {
            Self {
                panel,
                mailbox: None,
                done: None,
                worker: None,
                started: false,
            }
        }

        fn ensure_started(&mut self) {
            if self.started {
                return;
            }
            self.started = true;
            let mailbox = Mailbox::new();
            let done = Arc::new((Mutex::new(false), Condvar::new()));
            if let Some(handle) =
                spawn_worker(Arc::clone(&mailbox), Arc::clone(&done), self.panel.clone())
            {
                self.mailbox = Some(mailbox);
                self.done = Some(done);
                self.worker = Some(handle);
            }
        }

        pub(super) fn show(&mut self, notification: AskNotification) {
            self.ensure_started();
            if let Some(mailbox) = &self.mailbox {
                mailbox.push_show(notification);
            }
        }

        pub(super) fn close(&mut self, id: String) {
            if let Some(mailbox) = &self.mailbox {
                mailbox.push_close(id);
            }
        }

        pub(super) fn close_all(&mut self) {
            if let Some(mailbox) = &self.mailbox {
                mailbox.push_close_all();
            }
        }
    }

    impl Drop for LiveBackend {
        fn drop(&mut self) {
            if let Some(mailbox) = &self.mailbox {
                mailbox.request_shutdown();
            }
            if let (Some(done), Some(handle)) = (self.done.take(), self.worker.take()) {
                let (lock, cvar) = &*done;
                let guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (finished, _) = cvar
                    .wait_timeout_while(guard, SHUTDOWN_TIMEOUT, |done| !*done)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if *finished {
                    drop(handle.join());
                }
            }
        }
    }

    fn spawn_worker(
        mailbox: Arc<Mailbox>,
        done: Arc<(Mutex<bool>, Condvar)>,
        panel: rune::AppHandle<App>,
    ) -> Option<JoinHandle<()>> {
        std::thread::Builder::new()
            .name("shuvbolt-ask-notify".into())
            .spawn(move || {
                let _done = DoneGuard(done);
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(run_worker(mailbox, panel, None));
            })
            .ok()
    }

    async fn connect_fdo(
        address: Option<&str>,
    ) -> zbus::Result<(Connection, Proxy<'static>, SignalStream<'static>, Caps)> {
        let conn = match address {
            Some(addr) => zbus::connection::Builder::address(addr)?.build().await?,
            None => Connection::session().await?,
        };
        let proxy = Proxy::new(&conn, FDO_NAME, FDO_PATH, FDO_NAME).await?;
        // `Proxy::receive_all_signals` tracks the current unique bus name owner
        // of `org.freedesktop.Notifications` (via `NameOwnerChanged`) so spoofed
        // direct signals from other peers are rejected, while keeping
        // `ActivationToken` ahead of its `ActionInvoked` on one ordered stream.
        let signals = proxy.receive_all_signals().await?;
        let caps: Vec<String> = proxy.call("GetCapabilities", &()).await?;
        Ok((conn, proxy, signals, Caps::from_list(&caps)))
    }

    pub(super) async fn run_worker(
        mailbox: Arc<Mailbox>,
        panel: rune::AppHandle<App>,
        address: Option<&str>,
    ) {
        let connected = tokio::select! {
            res = tokio::time::timeout(CONNECT_TIMEOUT, connect_fdo(address)) => res,
            () = mailbox.wait_shutdown() => return,
        };
        let Ok(Ok((_conn, proxy, mut signals, caps))) = connected else {
            return;
        };

        let mut shown: Option<Shown> = None;
        loop {
            tokio::select! {
                action = mailbox.recv() => {
                    match action {
                        MailboxAction::Shutdown => {
                            if let Some(active) = shown.take() {
                                close_notification(&proxy, active.server_id, SHUTDOWN_TIMEOUT).await;
                            }
                            return;
                        }
                        MailboxAction::Update(PendingUpdate::Show(notif)) => {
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
                        MailboxAction::Update(PendingUpdate::Close(id)) => {
                            if shown.as_ref().is_some_and(|s| s.ask_id == id)
                                && let Some(active) = shown.take()
                            {
                                close_notification(&proxy, active.server_id, RPC_TIMEOUT).await;
                            }
                        }
                        MailboxAction::Update(PendingUpdate::CloseAll) => {
                            if let Some(active) = shown.take() {
                                close_notification(&proxy, active.server_id, RPC_TIMEOUT).await;
                            }
                        }
                    }
                }
                signal = next_signal(&mut signals) => {
                    let Some(message) = signal else {
                        return;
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

    async fn next_signal(signals: &mut SignalStream<'static>) -> Option<zbus::Message> {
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
        let mailbox = Mailbox::new();
        mailbox.push_show(AskNotification {
            id: "ask-no-bus".into(),
            summary: "Approval requested".into(),
            body: "Open Shuvbolt to review this request.".into(),
            expire_ms: 30_000,
        });
        rt.block_on(run_worker(
            mailbox,
            handle,
            Some("unix:path=/nonexistent/shuvbolt-test-dbus-socket"),
        ));
    }

    #[cfg(test)]
    pub(super) fn probe_bounded_drop_shutdown() {
        let app = rune::App::new(crate::panel::spec());
        let mailbox = Mailbox::new();
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let done_worker = Arc::clone(&done);
        let mailbox_worker = Arc::clone(&mailbox);
        let handle = std::thread::Builder::new()
            .name("shuvbolt-ask-notify-test".into())
            .spawn(move || {
                let _done = DoneGuard(done_worker);
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                rt.block_on(mailbox_worker.wait_shutdown());
            })
            .expect("spawn test worker");
        let backend = LiveBackend {
            panel: app.handle(),
            mailbox: Some(mailbox),
            done: Some(done),
            worker: Some(handle),
            started: true,
        };
        let started = std::time::Instant::now();
        drop(backend);
        assert!(
            started.elapsed() < SHUTDOWN_TIMEOUT,
            "drop should wake and join well within SHUTDOWN_TIMEOUT"
        );
    }
}

#[cfg(test)]
mod tests {
    use deadbolt_proto::daemon::{AskConfirm, AskDecision, AskPrompt, AskPromptItem, Change};

    use super::{
        AskNotification, AskNotifier, Mailbox, MailboxAction, NotifyEvent, PendingUpdate,
        escape_markup, format_ask_notification, sanitized_notification_host,
    };
    use crate::daemon::{Daemon, Done};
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

    fn panel_runtime() -> rune::Runtime<App> {
        rune::Runtime::new(
            App::panel(Daemon::offline()),
            crate::panel::view::panel,
            crate::panel::SIZE,
            rune::Env {
                system_dark: true,
                scale: 1.0,
            },
        )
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
    fn mailbox_preserves_final_close_and_shutdown_under_rapid_updates() {
        assert_eq!(escape_markup("a & <b>"), "a &amp; &lt;b&gt;");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        let make = |id: &str| AskNotification {
            id: id.into(),
            summary: format!("Approval requested for {id}.example"),
            body: "Open Shuvbolt to review this request.".into(),
            expire_ms: 60_000,
        };

        // 1. Rapid burst of 100 replacements followed by Close of the last id
        //    never drops the final close and collapses to CloseAll.
        let mb = Mailbox::new();
        for i in 0..100 {
            mb.push_show(make(&format!("ask-{i}")));
        }
        mb.push_close("ask-99".into());
        assert_eq!(
            rt.block_on(mb.recv()),
            MailboxAction::Update(PendingUpdate::CloseAll)
        );

        // 2. Close(old) -> Show(a) -> Close(a) collapses to CloseAll so old is
        //    still closed and a never flashes.
        let mb = Mailbox::new();
        mb.push_close("old".into());
        mb.push_show(make("a"));
        mb.push_close("a".into());
        assert_eq!(
            rt.block_on(mb.recv()),
            MailboxAction::Update(PendingUpdate::CloseAll)
        );

        // 3. Show(a) followed by stale Close(other) retains Show(a).
        let mb = Mailbox::new();
        let a = make("a");
        mb.push_show(a.clone());
        mb.push_close("other".into());
        assert_eq!(
            rt.block_on(mb.recv()),
            MailboxAction::Update(PendingUpdate::Show(a))
        );

        // 4. Two distinct closes collapse to CloseAll so neither leaks.
        let mb = Mailbox::new();
        mb.push_close("old".into());
        mb.push_close("other".into());
        assert_eq!(
            rt.block_on(mb.recv()),
            MailboxAction::Update(PendingUpdate::CloseAll)
        );

        // 5. CloseAll and Shutdown always win over queued updates, and
        //    wait_shutdown resolves immediately once requested.
        let mb = Mailbox::new();
        mb.push_show(make("a"));
        mb.push_close_all();
        assert_eq!(
            rt.block_on(mb.recv()),
            MailboxAction::Update(PendingUpdate::CloseAll)
        );
        mb.push_show(make("b"));
        mb.request_shutdown();
        mb.push_show(make("ignored-after-shutdown"));
        assert_eq!(rt.block_on(mb.recv()), MailboxAction::Shutdown);
        rt.block_on(mb.wait_shutdown());
    }

    #[test]
    fn app_notification_lifecycle_opens_updates_replaces_and_closes() {
        let mut rt = panel_runtime();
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
    fn daemon_disconnect_and_stopping_close_active_notification() {
        for (screen, event) in [
            (Screen::Vault, Done::WatchLost),
            (Screen::Locked, Done::WatchLost),
            (Screen::Vault, Done::Changed(Change::Stopping)),
            (Screen::Locked, Done::Changed(Change::Stopping)),
        ] {
            let mut rt = panel_runtime();
            let (notifier, log) = AskNotifier::spy();
            let prompt = prompt_from_ask("ask-disconnect", Ask::fixture_browser_passkey(false));
            rt.update(move |s, tx| {
                s.screen = screen;
                s.ask_notifier = notifier;
                s.summon_ask(prompt, tx);
                s.apply(event, tx);
            });
            let events = log.lock().unwrap();
            assert_eq!(events.len(), 2, "expected Show then CloseAll: {events:?}");
            assert!(matches!(events[0], NotifyEvent::Show(_)));
            assert_eq!(events[1], NotifyEvent::CloseAll);
        }
    }

    #[test]
    fn unavailable_dbus_session_and_drop_shutdown_degrade_gracefully() {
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

        // Real Linux D-Bus worker degrades cleanly when no session bus exists
        // and joins promptly on Drop within SHUTDOWN_TIMEOUT.
        #[cfg(target_os = "linux")]
        {
            super::linux::probe_unreachable_bus_gracefully();
            super::linux::probe_bounded_drop_shutdown();
        }
    }
}
