//! Linux: `systemd-logind` screen lock over the system bus.
//!
//! Watches one session: the user's `Display` (primary graphical) session,
//! found from the daemon's own PID (`GetUserByPID`, which works from a user
//! service in `user-<uid>.slice` as well as a session scope), else the session
//! the daemon itself runs in (`GetSessionByPID`). `SessionNew` re-resolves it,
//! and `SessionRemoved` for the watched one counts as a lock.
//!
//! Every signal comes through a `zbus::Proxy` bound to the well-known name
//! `org.freedesktop.login1`, whose streams keep only messages from that
//! name's current unique owner (tracked through `NameOwnerChanged`), so an
//! unprivileged bus peer can't fake a lock or an unlock.
//!
//! No system bus, no logind, or no session (containers, CI, a bare TTY) leaves
//! only the clock source: logged at debug, retried quietly, never an error.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use zbus::export::futures_core::Stream;
use zbus::proxy::{CacheProperties, SignalStream};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::{Connection, Message, Proxy};

use super::SystemEvent;
use super::logind::{HintUpdate, Input, SESSION_INTERFACE, Tracker, display_session, hint_update};

const LOGIN1: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
const USER_INTERFACE: &str = "org.freedesktop.login1.User";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const LOCKED_HINT: &str = "LockedHint";
/// How long after a `Lock` request the locker has to set `LockedHint`.
const HINT_GRACE: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

pub async fn run(events: mpsc::Sender<SystemEvent>) {
    if crate::config::test_env("DEADBOLT_TEST_CONSOLE_UNLOCKED").as_deref() == Some("1") {
        return;
    }
    let mut retry = RETRY;
    loop {
        let mut was_ready = false;
        match watch(&events, &mut retry, &mut was_ready).await {
            Ok(()) => return,
            Err(error) if was_ready => {
                warn!("logind screen-lock watcher stopped: {error:#}");
                if events.send(SystemEvent::WatcherLost).await.is_err() {
                    return;
                }
            }
            Err(error) => debug!("no logind screen-lock watcher: {error:#}"),
        }
        tokio::select! {
            () = events.closed() => return,
            () = tokio::time::sleep(retry) => {}
        }
        retry = (retry * 2).min(RETRY_MAX);
    }
}

/// Watches logind until `events` closes (`Ok`) or the bus fails.
async fn watch(
    events: &mpsc::Sender<SystemEvent>,
    retry: &mut Duration,
    was_ready: &mut bool,
) -> Result<()> {
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, Connection::system())
        .await
        .context("connecting to the system bus timed out")?
        .context("connecting to the system bus")?;
    let manager = proxy(&conn, MANAGER_PATH, MANAGER_INTERFACE).await?;
    // Subscribed before resolving, so a session that appears meanwhile isn't missed.
    let mut sessions = manager.receive_all_signals().await?;
    loop {
        let Some(session) = resolve(&manager).await else {
            debug!("no logind session to watch for screen lock");
            tokio::select! {
                () = events.closed() => return Ok(()),
                () = tokio::time::sleep(RETRY_MAX) => {}
                signal = next(&mut sessions) => {
                    signal.context("logind's signals ended")?;
                }
            }
            continue;
        };
        if !follow(
            &conn,
            &manager,
            &session,
            &mut sessions,
            events,
            retry,
            was_ready,
        )
        .await?
        {
            return Ok(());
        }
    }
}

/// Follows one session's lock state. `Ok(true)` asks for the session to be
/// resolved again (it was removed, or another one became the display session);
/// `Ok(false)` means `events` closed.
async fn follow(
    conn: &Connection,
    manager: &Proxy<'static>,
    path: &OwnedObjectPath,
    sessions: &mut SignalStream<'static>,
    events: &mpsc::Sender<SystemEvent>,
    retry: &mut Duration,
    was_ready: &mut bool,
) -> Result<bool> {
    let session = proxy(conn, path.as_str(), SESSION_INTERFACE).await?;
    let properties = proxy(conn, path.as_str(), PROPERTIES_INTERFACE).await?;
    let mut lock = session.receive_signal("Lock").await?;
    let mut unlock = session.receive_signal("Unlock").await?;
    let mut changed = properties
        .receive_signal_with_args("PropertiesChanged", &[(0, SESSION_INTERFACE)])
        .await?;
    // Read after subscribing, so a change in between still arrives.
    let hint = locked_hint(&session)
        .await
        .context("reading the session's LockedHint")?;
    info!(
        watcher = "logind",
        session = path.as_str(),
        "watching for screen lock"
    );
    *retry = RETRY;
    *was_ready = true;
    let mut tracker = Tracker::default();
    let grace = tokio::time::sleep(HINT_GRACE);
    tokio::pin!(grace);
    let mut input = Some(Input::Snapshot(hint));
    loop {
        if let Some(input) = input.take() {
            let was_awaiting = tracker.awaiting_hint();
            if let Some(event) = tracker.step(input) {
                debug!(?input, ?event, "logind screen-lock event");
                if events.send(event).await.is_err() {
                    return Ok(false);
                }
            }
            if input == Input::SessionGone {
                return Ok(true);
            }
            if !was_awaiting && tracker.awaiting_hint() {
                grace
                    .as_mut()
                    .reset(tokio::time::Instant::now() + HINT_GRACE);
            }
        }
        input = tokio::select! {
            () = events.closed() => return Ok(false),
            signal = next(&mut lock) => {
                signal.context("logind's Lock signals ended")?;
                Some(Input::LockRequested)
            }
            signal = next(&mut unlock) => {
                signal.context("logind's Unlock signals ended")?;
                Some(Input::UnlockRequested)
            }
            signal = next(&mut changed) => {
                let signal = signal.context("logind's PropertiesChanged signals ended")?;
                match parse_changed(&signal) {
                    HintUpdate::Unchanged => None,
                    HintUpdate::Value(value) => Some(Input::Hint(value)),
                    // Unreadable now: the session is likely going, which
                    // `SessionRemoved` reports.
                    HintUpdate::Refetch => locked_hint(&session).await.ok().map(Input::Hint),
                }
            }
            signal = next(sessions) => {
                let signal = signal.context("logind's signals ended")?;
                match session_signal(&signal) {
                    Some(SessionSignal::Removed(removed)) if removed == *path => {
                        Some(Input::SessionGone)
                    }
                    Some(SessionSignal::New) => {
                        if resolve(manager).await.is_some_and(|now| now != *path) {
                            return Ok(true);
                        }
                        None
                    }
                    _ => None,
                }
            }
            () = &mut grace, if tracker.awaiting_hint() => {
                // One last read in case the hint changed without a signal.
                Some(match locked_hint(&session).await {
                    Ok(true) => Input::Hint(true),
                    Ok(false) | Err(_) => Input::HintGraceExpired,
                })
            }
        };
    }
}

/// The user's display session, else the daemon's own.
async fn resolve(manager: &Proxy<'static>) -> Option<OwnedObjectPath> {
    if let Some(display) = display(manager).await {
        return Some(display);
    }
    rpc(manager.call("GetSessionByPID", &(std::process::id(),)))
        .await
        .ok()
}

async fn display(manager: &Proxy<'static>) -> Option<OwnedObjectPath> {
    let user: OwnedObjectPath = rpc(manager.call("GetUserByPID", &(std::process::id(),)))
        .await
        .ok()?;
    let user = proxy(manager.connection(), user.as_str(), USER_INTERFACE)
        .await
        .ok()?;
    let (id, path): (String, OwnedObjectPath) = rpc(user.get_property("Display")).await.ok()?;
    display_session(&id, path.as_str())?;
    Some(path)
}

async fn locked_hint(session: &Proxy<'static>) -> Result<bool> {
    rpc(session.get_property(LOCKED_HINT)).await
}

/// A proxy for a logind object without a property cache: every read is a
/// fresh `Get`, and no background task follows changes.
async fn proxy(conn: &Connection, path: &str, interface: &'static str) -> Result<Proxy<'static>> {
    Ok(zbus::proxy::Builder::<Proxy<'static>>::new(conn)
        .destination(LOGIN1)?
        .path(path.to_owned())?
        .interface(interface)?
        .cache_properties(CacheProperties::No)
        .build()
        .await?)
}

async fn rpc<T>(call: impl Future<Output = zbus::Result<T>>) -> Result<T> {
    Ok(tokio::time::timeout(RPC_TIMEOUT, call)
        .await
        .context("logind didn't answer in time")??)
}

async fn next(signals: &mut SignalStream<'static>) -> Option<Message> {
    poll_fn(|cx| Pin::new(&mut *signals).poll_next(cx)).await
}

fn parse_changed(signal: &Message) -> HintUpdate {
    let Ok((interface, changed, invalidated)) =
        signal
            .body()
            .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
    else {
        return HintUpdate::Unchanged;
    };
    let hint = changed
        .get(LOCKED_HINT)
        .map(|value| bool::try_from(value).ok());
    hint_update(
        &interface,
        hint,
        invalidated.iter().any(|name| name == LOCKED_HINT),
    )
}

enum SessionSignal {
    New,
    Removed(OwnedObjectPath),
}

/// A manager `SessionNew` / `SessionRemoved(id, path)` signal.
fn session_signal(signal: &Message) -> Option<SessionSignal> {
    let header = signal.header();
    let member = header.member()?;
    let removed = match member.as_str() {
        "SessionNew" => false,
        "SessionRemoved" => true,
        _ => return None,
    };
    let (_id, path) = signal
        .body()
        .deserialize::<(String, OwnedObjectPath)>()
        .ok()?;
    Some(if removed {
        SessionSignal::Removed(path)
    } else {
        SessionSignal::New
    })
}
