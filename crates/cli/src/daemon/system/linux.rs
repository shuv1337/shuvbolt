//! Linux: `systemd-logind` screen lock over the system bus.
//!
//! Watches one session owned by the daemon's effective UID: that user's
//! `Display` (primary graphical) session (`GetUser(euid)`), else the session
//! the daemon itself runs in (`GetSessionByPID`), each checked against the
//! session's own `User`. `SessionNew` re-resolves it; a removed or replaced
//! watched session is a lock boundary.
//!
//! Trust: release builds connect only to the system bus socket itself
//! (`/run/dbus/system_bus_socket`), never to a `DBUS_SYSTEM_BUS_ADDRESS` from
//! whoever started the daemon. Every signal must come from the unique name
//! that owned `org.freedesktop.login1` when the watch began: the manager's
//! through a `zbus::Proxy` bound to the name, the session's through one
//! ordered match-rule stream checked against that owner, and any owner change
//! ends the watch. So an unprivileged bus peer can't fake a lock or unlock.
//!
//! Failing closed: once a session is watched, a lost bus, a new logind owner,
//! or a call that fails or times out ends the watch with `WatcherLost`, and the
//! next watch starts from a fresh `LockedHint` snapshot. No system bus, no
//! logind, or no session (containers, CI, a bare TTY) before that leaves only
//! the clock source: logged at debug, retried quietly, never an error.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use zbus::export::futures_core::Stream;
use zbus::message::Type;
use zbus::names::{BusName, UniqueName};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::{Connection, MatchRule, Message, MessageStream, Proxy, proxy::CacheProperties};

use super::SystemEvent;
use super::logind::{HintUpdate, Input, SESSION_INTERFACE, Tracker, display_session, hint_update};

const LOGIN1: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
const USER_INTERFACE: &str = "org.freedesktop.login1.User";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const LOCKED_HINT: &str = "LockedHint";
/// The system bus, by its well-known socket (`/var/run` for systems that
/// don't link it to `/run`).
const SYSTEM_BUS: [&str; 2] = [
    "unix:path=/run/dbus/system_bus_socket",
    "unix:path=/var/run/dbus/system_bus_socket",
];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Every method call, including zbus's own `AddMatch` and `GetNameOwner`.
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_QUEUE: usize = 64;
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

pub async fn run(events: mpsc::Sender<SystemEvent>) {
    if crate::config::test_env("DEADBOLT_TEST_CONSOLE_UNLOCKED").as_deref() == Some("1") {
        return;
    }
    run_at(&events, &system_bus()).await;
}

/// Where the system bus is. Only debug builds honor `DBUS_SYSTEM_BUS_ADDRESS`.
fn system_bus() -> Vec<String> {
    match crate::config::test_env("DBUS_SYSTEM_BUS_ADDRESS") {
        Some(address) => vec![address],
        None => SYSTEM_BUS.iter().map(|a| (*a).to_owned()).collect(),
    }
}

async fn run_at(events: &mpsc::Sender<SystemEvent>, addresses: &[String]) {
    let mut retry = RETRY;
    loop {
        let mut was_ready = false;
        match watch(events, addresses, &mut retry, &mut was_ready).await {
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

async fn connect(addresses: &[String]) -> Result<Connection> {
    let mut last = anyhow!("no system bus address");
    for address in addresses {
        let attempt = async {
            zbus::connection::Builder::address(address.as_str())?
                .method_timeout(RPC_TIMEOUT)
                .build()
                .await
        };
        last = match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
            Ok(Ok(conn)) => return Ok(conn),
            Ok(Err(error)) => {
                anyhow::Error::from(error).context(format!("connecting to {address}"))
            }
            Err(_) => anyhow!("connecting to {address} timed out"),
        };
    }
    Err(last)
}

/// Watches logind until `events` closes (`Ok`) or the bus fails.
async fn watch(
    events: &mpsc::Sender<SystemEvent>,
    addresses: &[String],
    retry: &mut Duration,
    was_ready: &mut bool,
) -> Result<()> {
    let conn = connect(addresses).await?;
    let manager = proxy(&conn, MANAGER_PATH, MANAGER_INTERFACE).await?;
    // Subscribed before resolving, so a session or owner change meanwhile isn't missed.
    let mut owners = manager.receive_owner_changed().await?;
    let mut sessions = manager.receive_all_signals().await?;
    let euid = rustix::process::geteuid().as_raw();
    loop {
        let Some(session) = resolve(&manager, euid).await else {
            debug!("no logind session to watch for screen lock");
            tokio::select! {
                () = events.closed() => return Ok(()),
                () = tokio::time::sleep(RETRY_MAX) => {}
                owner = next(&mut owners) => {
                    owner.context("logind's owner changes ended")?;
                }
                signal = next(&mut sessions) => {
                    signal.context("logind's signals ended")?;
                }
            }
            continue;
        };
        let watched = Watched {
            conn: &conn,
            manager: &manager,
            path: &session,
            euid,
        };
        match follow(
            watched,
            &mut owners,
            &mut sessions,
            events,
            retry,
            was_ready,
        )
        .await?
        {
            Followed::EventsClosed => return Ok(()),
            Followed::Resolve => {}
        }
    }
}

struct Watched<'a> {
    conn: &'a Connection,
    manager: &'a Proxy<'static>,
    path: &'a OwnedObjectPath,
    euid: u32,
}

enum Followed {
    EventsClosed,
    /// The session was removed or replaced: find the one to watch now.
    Resolve,
}

/// Follows one session's lock state, every session signal in bus order.
async fn follow(
    watched: Watched<'_>,
    owners: &mut (impl Stream<Item = Option<UniqueName<'static>>> + Unpin),
    sessions: &mut (impl Stream<Item = Message> + Unpin),
    events: &mpsc::Sender<SystemEvent>,
    retry: &mut Duration,
    was_ready: &mut bool,
) -> Result<Followed> {
    let Watched {
        conn,
        manager,
        path,
        euid,
    } = watched;
    let session = proxy(conn, path.as_str(), SESSION_INTERFACE).await?;
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(LOGIN1)?
        .path(path.as_str())?
        .build();
    let mut signals = MessageStream::for_match_rule(rule, conn, Some(SIGNAL_QUEUE)).await?;
    // The owner every signal must come from, read after subscribing: a
    // change before this read is still in `owners` and ends the watch.
    let owner = login1_owner(conn).await?;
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
    let mut input = Some(Input::Snapshot(hint));
    loop {
        if let Some(input) = input.take() {
            if let Some(event) = tracker.step(input) {
                debug!(?input, ?event, "logind screen-lock event");
                if events.send(event).await.is_err() {
                    return Ok(Followed::EventsClosed);
                }
            }
            if input == Input::SessionGone {
                return Ok(Followed::Resolve);
            }
        }
        input = tokio::select! {
            () = events.closed() => return Ok(Followed::EventsClosed),
            changed = next(owners) => match changed {
                Some(now) => bail!("org.freedesktop.login1 changed owner to {now:?}"),
                None => bail!("logind's owner changes ended"),
            },
            signal = next(&mut signals) => {
                let signal = signal
                    .context("logind's session signals ended")?
                    .context("reading a logind session signal")?;
                if !from_owner(&signal, &owner) {
                    continue;
                }
                match session_update(&signal) {
                    SessionUpdate::Lock => Some(Input::LockRequested),
                    SessionUpdate::Unlock => Some(Input::UnlockRequested),
                    SessionUpdate::Hint(HintUpdate::Value(value)) => Some(Input::Hint(value)),
                    SessionUpdate::Hint(HintUpdate::Refetch) => Some(Input::Hint(
                        locked_hint(&session)
                            .await
                            .context("re-reading the session's LockedHint")?,
                    )),
                    SessionUpdate::Hint(HintUpdate::Unchanged) | SessionUpdate::Other => None,
                }
            }
            signal = next(sessions) => {
                let signal = signal.context("logind's signals ended")?;
                match session_signal(&signal) {
                    Some(SessionSignal::Removed(removed)) if removed == *path => {
                        Some(Input::SessionGone)
                    }
                    // Replaced (say, a new graphical login): a lock boundary
                    // before the new session's snapshot.
                    Some(SessionSignal::New) => resolve(manager, euid)
                        .await
                        .is_some_and(|now| now != *path)
                        .then_some(Input::SessionGone),
                    _ => None,
                }
            }
        };
    }
}

/// `euid`'s display session, else the daemon's own, as long as `euid` owns it.
async fn resolve(manager: &Proxy<'static>, euid: u32) -> Option<OwnedObjectPath> {
    let conn = manager.connection();
    if let Some(display) = display(manager, euid).await
        && session_uid(conn, &display).await == Some(euid)
    {
        return Some(display);
    }
    let own: OwnedObjectPath = rpc(manager.call("GetSessionByPID", &(std::process::id(),)))
        .await
        .ok()?;
    (session_uid(conn, &own).await == Some(euid)).then_some(own)
}

async fn display(manager: &Proxy<'static>, euid: u32) -> Option<OwnedObjectPath> {
    let user: OwnedObjectPath = rpc(manager.call("GetUser", &(euid,))).await.ok()?;
    let user = proxy(manager.connection(), user.as_str(), USER_INTERFACE)
        .await
        .ok()?;
    let (id, path): (String, OwnedObjectPath) = rpc(user.get_property("Display")).await.ok()?;
    display_session(&id, path.as_str())?;
    Some(path)
}

/// The UID that owns a session (its `User` property).
async fn session_uid(conn: &Connection, path: &OwnedObjectPath) -> Option<u32> {
    let session = proxy(conn, path.as_str(), SESSION_INTERFACE).await.ok()?;
    let (uid, _user): (u32, OwnedObjectPath) = rpc(session.get_property("User")).await.ok()?;
    Some(uid)
}

async fn login1_owner(conn: &Connection) -> Result<UniqueName<'static>> {
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    let owner = rpc(async {
        dbus.get_name_owner(BusName::try_from(LOGIN1)?)
            .await
            .map_err(zbus::Error::from)
    })
    .await
    .context("finding org.freedesktop.login1's owner")?;
    Ok(owner.into_inner())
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

async fn next<S: Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
}

/// Whether a signal came from logind's unique owner.
fn from_owner(signal: &Message, owner: &UniqueName<'_>) -> bool {
    signal.header().sender() == Some(owner)
}

#[derive(Debug, PartialEq, Eq)]
enum SessionUpdate {
    Lock,
    Unlock,
    Hint(HintUpdate),
    Other,
}

/// A session object's signal: `Lock`, `Unlock`, or `PropertiesChanged`.
fn session_update(signal: &Message) -> SessionUpdate {
    let header = signal.header();
    let interface = header.interface().map(|i| i.as_str());
    let member = header.member().map(|m| m.as_str());
    match (interface, member) {
        (Some(SESSION_INTERFACE), Some("Lock")) => SessionUpdate::Lock,
        (Some(SESSION_INTERFACE), Some("Unlock")) => SessionUpdate::Unlock,
        (Some(PROPERTIES_INTERFACE), Some("PropertiesChanged")) => {
            SessionUpdate::Hint(parse_changed(signal))
        }
        _ => SessionUpdate::Other,
    }
}

fn parse_changed(signal: &Message) -> HintUpdate {
    let Ok((interface, changed, invalidated)) =
        signal
            .body()
            .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
    else {
        // From logind itself but unreadable: read the hint directly.
        return HintUpdate::Refetch;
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

#[derive(Debug, PartialEq, Eq)]
enum SessionSignal {
    New,
    Removed(OwnedObjectPath),
}

/// A manager `SessionNew` / `SessionRemoved(id, path)` signal.
fn session_signal(signal: &Message) -> Option<SessionSignal> {
    let header = signal.header();
    let removed = match header.member()?.as_str() {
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

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;
