use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use tokio::sync::mpsc;
use zbus::Message;
use zbus::names::UniqueName;
use zbus::zvariant::{ObjectPath, Value};

use super::*;

const SESSION_PATH: &str = "/org/freedesktop/login1/session/_34";
const LOGIND: &str = ":1.5";

fn signal<B>(path: &str, interface: &str, member: &str, sender: Option<&str>, body: &B) -> Message
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let mut builder = Message::signal(path, interface, member).unwrap();
    if let Some(sender) = sender {
        builder = builder.sender(sender).unwrap();
    }
    builder.build(body).unwrap()
}

fn changed(interface: &str, props: &[(&str, Value<'_>)], invalidated: &[&str]) -> Message {
    let props: HashMap<&str, &Value<'_>> = props.iter().map(|(k, v)| (*k, v)).collect();
    signal(
        SESSION_PATH,
        PROPERTIES_INTERFACE,
        "PropertiesChanged",
        Some(LOGIND),
        &(interface, props, invalidated.to_vec()),
    )
}

#[test]
fn session_signals_read_lock_unlock_and_the_hint() {
    let lock = signal(SESSION_PATH, SESSION_INTERFACE, "Lock", Some(LOGIND), &());
    let unlock = signal(SESSION_PATH, SESSION_INTERFACE, "Unlock", Some(LOGIND), &());
    assert_eq!(session_update(&lock), SessionUpdate::Lock);
    assert_eq!(session_update(&unlock), SessionUpdate::Unlock);
    for value in [true, false] {
        assert_eq!(
            session_update(&changed(
                SESSION_INTERFACE,
                &[
                    ("LockedHint", Value::from(value)),
                    ("IdleHint", Value::from(true))
                ],
                &[]
            )),
            SessionUpdate::Hint(HintUpdate::Value(value))
        );
    }
    assert_eq!(
        session_update(&changed(
            SESSION_INTERFACE,
            &[("IdleHint", Value::from(true))],
            &[]
        )),
        SessionUpdate::Hint(HintUpdate::Unchanged)
    );
    assert_eq!(
        session_update(&changed(SESSION_INTERFACE, &[], &["LockedHint"])),
        SessionUpdate::Hint(HintUpdate::Refetch)
    );
    assert_eq!(
        session_update(&changed(
            SESSION_INTERFACE,
            &[("LockedHint", Value::from("yes"))],
            &[]
        )),
        SessionUpdate::Hint(HintUpdate::Refetch),
        "a hint that isn't a boolean is read again"
    );
    assert_eq!(
        session_update(&changed(
            USER_INTERFACE,
            &[("LockedHint", Value::from(true))],
            &[]
        )),
        SessionUpdate::Hint(HintUpdate::Unchanged)
    );
    let malformed = signal(
        SESSION_PATH,
        PROPERTIES_INTERFACE,
        "PropertiesChanged",
        Some(LOGIND),
        &("only a string",),
    );
    assert_eq!(
        session_update(&malformed),
        SessionUpdate::Hint(HintUpdate::Refetch)
    );
    // The `Lock` name on another interface is not the session's.
    let other = signal(SESSION_PATH, USER_INTERFACE, "Lock", Some(LOGIND), &());
    assert_eq!(session_update(&other), SessionUpdate::Other);
}

#[test]
fn only_logind_s_owner_counts_as_logind() {
    let owner = UniqueName::try_from(LOGIND).unwrap();
    let lock = |sender| signal(SESSION_PATH, SESSION_INTERFACE, "Lock", sender, &());
    assert!(from_owner(&lock(Some(LOGIND)), &owner));
    assert!(
        !from_owner(&lock(Some(":1.99")), &owner),
        "another peer's signal is spoofed"
    );
    assert!(!from_owner(&lock(None), &owner));
}

#[test]
fn manager_signals_read_new_and_removed_sessions() {
    let path = ObjectPath::try_from(SESSION_PATH).unwrap();
    let new = signal(
        MANAGER_PATH,
        MANAGER_INTERFACE,
        "SessionNew",
        Some(LOGIND),
        &("4", &path),
    );
    let removed = signal(
        MANAGER_PATH,
        MANAGER_INTERFACE,
        "SessionRemoved",
        Some(LOGIND),
        &("4", &path),
    );
    assert_eq!(session_signal(&new), Some(SessionSignal::New));
    assert_eq!(
        session_signal(&removed),
        Some(SessionSignal::Removed(path.clone().into()))
    );
    let sleep = signal(
        MANAGER_PATH,
        MANAGER_INTERFACE,
        "PrepareForSleep",
        Some(LOGIND),
        &(true,),
    );
    assert_eq!(session_signal(&sleep), None);
    let malformed = signal(
        MANAGER_PATH,
        MANAGER_INTERFACE,
        "SessionRemoved",
        Some(LOGIND),
        &(4u32,),
    );
    assert_eq!(session_signal(&malformed), None);
}

#[test]
fn release_builds_use_the_system_bus_socket_itself() {
    for address in SYSTEM_BUS {
        assert!(address.starts_with("unix:path=/") && address.ends_with("/dbus/system_bus_socket"));
    }
}

/// No system bus: nothing is sent (not even `WatcherLost`, since nothing was
/// ever watched), and the watcher stops as soon as the daemon's channel closes.
#[tokio::test]
async fn an_unreachable_bus_sends_nothing_and_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let missing = format!(
        "unix:path={}",
        dir.path().join("system_bus_socket").display()
    );
    assert!(connect(std::slice::from_ref(&missing)).await.is_err());

    let (tx, mut rx) = mpsc::channel(4);
    let watcher = tokio::spawn(async move { run_at(&tx, &[missing]).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(300), rx.recv())
            .await
            .is_err(),
        "no event without a bus"
    );
    drop(rx);
    tokio::time::timeout(Duration::from_secs(2), watcher)
        .await
        .expect("the watcher stops once events close")
        .unwrap();
}

/// A stand-in logind on a private `dbus-daemon`: one user whose display
/// session is `SESSION_PATH`.
mod fake {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use zbus::interface;
    use zbus::zvariant::OwnedObjectPath;

    pub const USER_PATH: &str = "/org/freedesktop/login1/user/_1000";

    fn path(p: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(p).unwrap()
    }

    /// `fail` makes lookups fail the way a broken logind would (not "no such
    /// user", which only means there is nothing to watch).
    pub struct Manager {
        pub fail: Arc<AtomicBool>,
    }

    impl Manager {
        fn answer(&self, p: &str) -> zbus::fdo::Result<OwnedObjectPath> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(zbus::fdo::Error::Failed("logind is broken".into()));
            }
            Ok(path(p))
        }
    }

    #[interface(name = "org.freedesktop.login1.Manager")]
    impl Manager {
        fn get_user(&self, _uid: u32) -> zbus::fdo::Result<OwnedObjectPath> {
            self.answer(USER_PATH)
        }
        #[zbus(name = "GetSessionByPID")]
        fn get_session_by_pid(&self, _pid: u32) -> zbus::fdo::Result<OwnedObjectPath> {
            self.answer(super::SESSION_PATH)
        }
    }

    pub struct User;

    #[interface(name = "org.freedesktop.login1.User")]
    impl User {
        #[zbus(property)]
        fn display(&self) -> (String, OwnedObjectPath) {
            ("c1".into(), path(super::SESSION_PATH))
        }
    }

    pub struct Session {
        pub uid: u32,
        pub hint: Arc<AtomicBool>,
    }

    #[interface(name = "org.freedesktop.login1.Session")]
    impl Session {
        #[zbus(property)]
        fn user(&self) -> (u32, OwnedObjectPath) {
            (self.uid, path(USER_PATH))
        }
        #[zbus(property)]
        fn locked_hint(&self) -> bool {
            self.hint.load(Ordering::SeqCst)
        }
    }
}

struct PrivateBus {
    address: String,
    _daemon: tokio::process::Child,
    _dir: tempfile::TempDir,
}

/// A private `dbus-daemon`, or `None` where there is none to run.
async fn private_bus() -> Option<PrivateBus> {
    use tokio::io::AsyncBufReadExt;
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = tokio::process::Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address"])
        .arg(format!(
            "--address=unix:path={}",
            dir.path().join("bus").display()
        ))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let stdout = daemon.stdout.take()?;
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let address = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .ok()?
        .ok()??;
    Some(PrivateBus {
        address: address.trim().to_owned(),
        _daemon: daemon,
        _dir: dir,
    })
}

async fn connect_to(address: &str) -> zbus::Connection {
    zbus::connection::Builder::address(address)
        .unwrap()
        .build()
        .await
        .unwrap()
}

async fn emit<B>(conn: &zbus::Connection, interface: &str, member: &str, body: &B)
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    conn.emit_signal(None::<()>, SESSION_PATH, interface, member, body)
        .await
        .unwrap();
}

async fn set_hint(logind: &zbus::Connection, hint: &AtomicBool, value: bool) {
    hint.store(value, std::sync::atomic::Ordering::SeqCst);
    let changed: HashMap<&str, Value<'_>> = HashMap::from([("LockedHint", Value::from(value))]);
    emit(
        logind,
        PROPERTIES_INTERFACE,
        "PropertiesChanged",
        &(SESSION_INTERFACE, changed, Vec::<String>::new()),
    )
    .await;
}

/// Serves the fake logind on `bus` and takes `org.freedesktop.login1`.
async fn start_logind(
    bus: &PrivateBus,
    hint: &Arc<AtomicBool>,
    fail: &Arc<AtomicBool>,
) -> zbus::Connection {
    let logind = connect_to(&bus.address).await;
    let server = logind.object_server();
    let manager = fake::Manager { fail: fail.clone() };
    server.at(MANAGER_PATH, manager).await.unwrap();
    server.at(fake::USER_PATH, fake::User).await.unwrap();
    let session = fake::Session {
        uid: rustix::process::geteuid().as_raw(),
        hint: hint.clone(),
    };
    server.at(SESSION_PATH, session).await.unwrap();
    logind.request_name(LOGIN1).await.unwrap();
    logind
}

/// End to end over a real bus: logind's own signals drive the tracker in
/// order, the same signals from another peer are ignored, and logind going
/// away fails closed with `WatcherLost`.
#[tokio::test]
async fn a_private_bus_logind_drives_screen_lock_and_spoofs_are_ignored() {
    let Some(bus) = private_bus().await else {
        eprintln!("skipped: no dbus-daemon");
        return;
    };
    let hint = Arc::new(AtomicBool::new(false));
    let logind = start_logind(&bus, &hint, &Arc::default()).await;
    let spoofer = connect_to(&bus.address).await;

    let (tx, mut rx) = mpsc::channel(16);
    let addresses = vec![bus.address.clone()];
    let watcher = tokio::spawn(async move { run_at(&tx, &addresses).await });
    let mut next_event = async || {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("an event in time")
            .expect("the watcher is running")
    };
    assert_eq!(
        next_event().await,
        SystemEvent::ScreenState { locked: false }
    );

    emit(&spoofer, SESSION_INTERFACE, "Lock", &()).await;
    emit(&logind, SESSION_INTERFACE, "Lock", &()).await;
    assert_eq!(next_event().await, SystemEvent::ScreenLockRequested);
    // A spoofed unlock is ignored; logind's hint confirms the lock.
    emit(&spoofer, SESSION_INTERFACE, "Unlock", &()).await;
    set_hint(&logind, &hint, true).await;
    assert_eq!(next_event().await, SystemEvent::ScreenLocked);
    // `Unlock` can't end a confirmed lock, and a spoofed hint can't either:
    // only logind's own cleared hint does.
    emit(&logind, SESSION_INTERFACE, "Unlock", &()).await;
    set_hint(&spoofer, &AtomicBool::new(false), false).await;
    set_hint(&logind, &hint, false).await;
    assert_eq!(next_event().await, SystemEvent::ScreenUnlocked);

    // logind leaving the bus ends the watch, failing closed.
    drop(logind);
    assert_eq!(next_event().await, SystemEvent::WatcherLost);
    drop(next_event);
    drop(rx);
    tokio::time::timeout(Duration::from_secs(2), watcher)
        .await
        .expect("the watcher stops once events close")
        .unwrap();
}

/// A lookup that fails on `SessionNew` ends the watch (`WatcherLost`) rather
/// than keeping a session that may have been replaced, and the reconnect to
/// the same session keeps an unconfirmed lock: `LockedHint` still false is no
/// unlock. logind's `Unlock` still ends it after the reconnect.
#[tokio::test]
async fn a_failed_lookup_fails_closed_and_a_reconnect_keeps_an_unconfirmed_lock() {
    let Some(bus) = private_bus().await else {
        eprintln!("skipped: no dbus-daemon");
        return;
    };
    let hint = Arc::new(AtomicBool::new(false));
    let fail = Arc::new(AtomicBool::new(false));
    let logind = start_logind(&bus, &hint, &fail).await;

    let (tx, mut rx) = mpsc::channel(16);
    let addresses = vec![bus.address.clone()];
    let watcher = tokio::spawn(async move { run_at(&tx, &addresses).await });
    let mut next_event = async || {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("an event in time")
            .expect("the watcher is running")
    };
    assert_eq!(
        next_event().await,
        SystemEvent::ScreenState { locked: false }
    );
    emit(&logind, SESSION_INTERFACE, "Lock", &()).await;
    assert_eq!(next_event().await, SystemEvent::ScreenLockRequested);

    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let path = ObjectPath::try_from("/org/freedesktop/login1/session/c2").unwrap();
    logind
        .emit_signal(
            None::<()>,
            MANAGER_PATH,
            MANAGER_INTERFACE,
            "SessionNew",
            &("c2", &path),
        )
        .await
        .unwrap();
    assert_eq!(next_event().await, SystemEvent::WatcherLost);

    // logind recovers; the watcher reconnects to the same session.
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        next_event().await,
        SystemEvent::ScreenLockRequested,
        "a reconnect's false hint can't clear an unconfirmed lock"
    );
    emit(&logind, SESSION_INTERFACE, "Unlock", &()).await;
    assert_eq!(next_event().await, SystemEvent::ScreenUnlocked);

    drop(next_event);
    drop(rx);
    tokio::time::timeout(Duration::from_secs(2), watcher)
        .await
        .expect("the watcher stops once events close")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn only_not_found_lookups_mean_no_session() {
    let call = Message::method_call(SESSION_PATH, "Get")
        .unwrap()
        .build(&())
        .unwrap();
    let failed = |name: &str| {
        let reply = Message::error(&call.header(), name)
            .unwrap()
            .build(&("detail",))
            .unwrap();
        zbus::Error::from(reply)
    };
    let found = lookup(async { Ok::<_, zbus::Error>(7u32) }).await.unwrap();
    assert_eq!(found, Some(7));
    for absent in [
        failed("org.freedesktop.login1.NoSuchUser"),
        failed("org.freedesktop.login1.NoSessionForPID"),
        zbus::Error::FDO(Box::new(zbus::fdo::Error::UnknownObject("gone".into()))),
    ] {
        let none = lookup(async { Err::<u32, _>(absent) }).await.unwrap();
        assert_eq!(none, None);
    }
    for failure in [
        failed("org.freedesktop.DBus.Error.NoReply"),
        zbus::Error::FDO(Box::new(zbus::fdo::Error::Failed("broken".into()))),
        zbus::Error::InputOutput(std::io::Error::other("bus gone").into()),
    ] {
        assert!(lookup(async { Err::<u32, _>(failure) }).await.is_err());
    }
    assert!(
        lookup(std::future::pending::<zbus::Result<u32>>())
            .await
            .is_err(),
        "a call that never answers fails"
    );
}
