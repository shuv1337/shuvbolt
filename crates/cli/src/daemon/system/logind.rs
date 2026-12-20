//! The pure half of the Linux `systemd-logind` screen-lock observer: turns
//! what logind reports about one session into the shared [`SystemEvent`]s.
//! Compiled on every platform under test so the state machine and parsers are
//! exercised everywhere; the D-Bus worker lives in `linux.rs`.
//!
//! logind reports a lock two ways, and lockers differ in which they drive:
//!
//! - `Lock` / `Unlock` signals are *requests* (`loginctl lock-session`, an
//!   idle daemon) asking the screen locker to act.
//! - `LockedHint` is set by lockers that report their state (GNOME, KDE and
//!   others call `SetLockedHint`): true while locked, false once unlocked.
//!
//! Everything fails closed. A `Lock` request locks at once
//! ([`SystemEvent::ScreenLockRequested`]); `LockedHint` turning true confirms
//! it ([`SystemEvent::ScreenLocked`]). Only positive
//! unlock evidence unlocks:
//!
//! - a confirmed lock (`LockedHint` true) only when `LockedHint` clears: an
//!   `Unlock` signal then is merely a request the locker may refuse;
//! - an unconfirmed lock (a locker that never sets `LockedHint`, such as
//!   swaylock) on an `Unlock` signal, or, in the daemon, an interactive
//!   passphrase unlock. Unlocking at such a locker by typing a password sends
//!   neither, so without the passphrase path `screen_locked` would hold.
//!
//! The worker keeps a session's tracker across reconnects, so a reconnect's
//! `LockedHint` false re-asserts an unconfirmed lock rather than clearing it,
//! and a removed or replaced session always takes the lock path again.

use super::SystemEvent;

/// What logind said about the watched session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::daemon) enum Input {
    /// `LockedHint` read when the watch (re)starts.
    Snapshot(bool),
    /// The session's `Lock` signal.
    LockRequested,
    /// The session's `Unlock` signal.
    UnlockRequested,
    /// `LockedHint` changed (or was re-read) to this value.
    Hint(bool),
    /// The session was removed or replaced (logged out): the person left.
    SessionGone,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Unlocked,
    /// Locked by a `Lock` request the locker hasn't confirmed.
    Requested,
    /// `LockedHint` is true (or the session went away).
    Confirmed,
}

/// Screen-lock state of one watched logind session, kept across reconnects
/// to the same session.
#[derive(Debug, Default)]
pub(in crate::daemon) struct Tracker {
    state: State,
}

impl Tracker {
    /// Applies one input, returning the event to send, if any.
    pub(in crate::daemon) fn step(&mut self, input: Input) -> Option<SystemEvent> {
        let (next, event) = match (self.state, input) {
            // A reconnect to the same session: `LockedHint` false is no
            // unlock evidence for a lock the locker never confirmed, so the
            // lock is re-asserted (`WatcherLost` held it as confirmed meanwhile).
            (State::Requested, Input::Snapshot(false)) => {
                (State::Requested, Some(SystemEvent::ScreenLockRequested))
            }
            (State::Requested, Input::Snapshot(true)) => {
                (State::Confirmed, Some(SystemEvent::ScreenLocked))
            }
            (_, Input::Snapshot(locked)) => (
                if locked {
                    State::Confirmed
                } else {
                    State::Unlocked
                },
                Some(SystemEvent::ScreenState { locked }),
            ),
            // Always the whole lock path: a passphrase may have reopened the
            // vault since the lock, and the person has left either way.
            (_, Input::SessionGone) => (State::Confirmed, Some(SystemEvent::ScreenLocked)),
            // Repeated while unconfirmed: the daemon may have cleared the
            // unconfirmed lock after a passphrase unlock, and this one is new.
            (State::Unlocked | State::Requested, Input::LockRequested) => {
                (State::Requested, Some(SystemEvent::ScreenLockRequested))
            }
            // Confirming a requested lock takes the whole lock path again: a
            // passphrase unlock may have cleared the request meanwhile, and the
            // daemon now holds the lock as confirmed.
            (State::Unlocked | State::Requested, Input::Hint(true)) => {
                (State::Confirmed, Some(SystemEvent::ScreenLocked))
            }
            (State::Confirmed, Input::Hint(false)) | (State::Requested, Input::UnlockRequested) => {
                (State::Unlocked, Some(SystemEvent::ScreenUnlocked))
            }
            (state, _) => (state, None),
        };
        self.state = next;
        event
    }
}

/// What a `PropertiesChanged` signal says about `LockedHint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::daemon) enum HintUpdate {
    /// Another interface or property changed.
    Unchanged,
    Value(bool),
    /// Invalidated, unreadable or not a boolean: read it again.
    Refetch,
}

/// Interface the session's `LockedHint` lives on.
pub(in crate::daemon) const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";

/// Reads a `PropertiesChanged(interface, changed, invalidated)` signal:
/// `hint` is `LockedHint` from `changed` (`Some(None)` when present but not a
/// boolean), `invalidated` whether `invalidated` names it.
pub(in crate::daemon) fn hint_update(
    interface: &str,
    hint: Option<Option<bool>>,
    invalidated: bool,
) -> HintUpdate {
    if interface != SESSION_INTERFACE {
        return HintUpdate::Unchanged;
    }
    match hint {
        Some(Some(value)) => HintUpdate::Value(value),
        Some(None) => HintUpdate::Refetch,
        None if invalidated => HintUpdate::Refetch,
        None => HintUpdate::Unchanged,
    }
}

/// Whether a D-Bus error name only says the user or session doesn't exist
/// (no session to watch), as opposed to a failure that must fail closed.
pub(in crate::daemon) fn absent_error(name: &str) -> bool {
    matches!(
        name,
        "org.freedesktop.login1.NoSuchUser"
            | "org.freedesktop.login1.NoSuchSession"
            | "org.freedesktop.login1.NoUserForPID"
            | "org.freedesktop.login1.NoSessionForPID"
            | "org.freedesktop.DBus.Error.UnknownObject"
    )
}

/// The session in a logind user's `Display` property, `("", "/")` when the
/// user has none.
pub(in crate::daemon) fn display_session<'a>(id: &str, path: &'a str) -> Option<&'a str> {
    (!id.is_empty() && path != "/" && path.starts_with('/')).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(tracker: &mut Tracker, inputs: &[Input]) -> Vec<SystemEvent> {
        inputs.iter().filter_map(|i| tracker.step(*i)).collect()
    }

    #[test]
    fn a_hinting_locker_locks_on_request_and_unlocks_only_on_the_hint() {
        let mut t = Tracker::default();
        assert_eq!(
            run(
                &mut t,
                &[
                    Input::Snapshot(false),
                    Input::LockRequested,
                    Input::Hint(true),
                    Input::UnlockRequested,
                    Input::LockRequested,
                    Input::Hint(false),
                ]
            ),
            [
                SystemEvent::ScreenState { locked: false },
                SystemEvent::ScreenLockRequested,
                SystemEvent::ScreenLocked,
                SystemEvent::ScreenUnlocked,
            ],
            "an Unlock request can't unlock a confirmed lock; only the hint can"
        );
    }

    #[test]
    fn a_locker_without_the_hint_stays_locked_until_an_unlock_request() {
        let mut t = Tracker::default();
        assert_eq!(
            run(
                &mut t,
                &[
                    Input::Snapshot(false),
                    Input::LockRequested,
                    Input::Hint(false),
                    Input::LockRequested,
                    Input::UnlockRequested,
                    Input::UnlockRequested,
                ]
            ),
            [
                SystemEvent::ScreenState { locked: false },
                SystemEvent::ScreenLockRequested,
                SystemEvent::ScreenLockRequested,
                SystemEvent::ScreenUnlocked,
            ],
            "a hint still false is no unlock, and repeated requests re-lock"
        );
    }

    #[test]
    fn a_hint_without_a_request_locks_and_requests_dedupe() {
        let mut t = Tracker::default();
        assert_eq!(
            run(
                &mut t,
                &[
                    Input::Hint(true),
                    Input::LockRequested,
                    Input::Hint(true),
                    Input::UnlockRequested,
                    Input::Hint(false),
                    Input::Hint(false),
                ]
            ),
            [SystemEvent::ScreenLocked, SystemEvent::ScreenUnlocked]
        );
    }

    #[test]
    fn a_locked_snapshot_unlocks_only_on_the_hint() {
        let mut t = Tracker::default();
        assert_eq!(
            run(
                &mut t,
                &[
                    Input::Snapshot(true),
                    Input::UnlockRequested,
                    Input::Hint(false)
                ]
            ),
            [
                SystemEvent::ScreenState { locked: true },
                SystemEvent::ScreenUnlocked,
            ]
        );
    }

    #[test]
    fn a_removed_session_always_takes_the_lock_path() {
        let mut t = Tracker::default();
        assert_eq!(t.step(Input::SessionGone), Some(SystemEvent::ScreenLocked));
        assert_eq!(
            t.step(Input::SessionGone),
            Some(SystemEvent::ScreenLocked),
            "even confirmed: a passphrase may have reopened the vault meanwhile"
        );
        assert_eq!(t.step(Input::UnlockRequested), None);

        let mut t = Tracker::default();
        t.step(Input::LockRequested);
        assert_eq!(
            t.step(Input::SessionGone),
            Some(SystemEvent::ScreenLocked),
            "a requested lock becomes one a passphrase unlock can't clear"
        );
    }

    #[test]
    fn a_reconnect_keeps_an_unconfirmed_lock() {
        let mut t = Tracker::default();
        t.step(Input::Snapshot(false));
        assert_eq!(
            t.step(Input::LockRequested),
            Some(SystemEvent::ScreenLockRequested)
        );
        // Watcher lost and reconnected to the same session, hint still false.
        assert_eq!(
            t.step(Input::Snapshot(false)),
            Some(SystemEvent::ScreenLockRequested),
            "a false hint on reconnect is no unlock"
        );
        assert_eq!(
            t.step(Input::UnlockRequested),
            Some(SystemEvent::ScreenUnlocked)
        );

        // A reconnect that finds the locker now confirms it locks for good.
        t.step(Input::LockRequested);
        assert_eq!(
            t.step(Input::Snapshot(true)),
            Some(SystemEvent::ScreenLocked)
        );
        assert_eq!(t.step(Input::UnlockRequested), None);
        // A reconnect after a real unlock resyncs as before.
        assert_eq!(
            t.step(Input::Hint(false)),
            Some(SystemEvent::ScreenUnlocked)
        );
        assert_eq!(
            t.step(Input::Snapshot(false)),
            Some(SystemEvent::ScreenState { locked: false })
        );
    }

    #[test]
    fn only_not_found_errors_mean_no_session() {
        for absent in [
            "org.freedesktop.login1.NoSuchUser",
            "org.freedesktop.login1.NoSuchSession",
            "org.freedesktop.login1.NoUserForPID",
            "org.freedesktop.login1.NoSessionForPID",
            "org.freedesktop.DBus.Error.UnknownObject",
        ] {
            assert!(absent_error(absent), "{absent}");
        }
        for failure in [
            "org.freedesktop.DBus.Error.NoReply",
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.AccessDenied",
            "org.freedesktop.DBus.Error.Timeout",
        ] {
            assert!(!absent_error(failure), "{failure}");
        }
    }

    #[test]
    fn properties_changed_is_read_only_for_the_session_hint() {
        let s = SESSION_INTERFACE;
        assert_eq!(
            hint_update("org.freedesktop.login1.User", Some(Some(true)), true),
            HintUpdate::Unchanged
        );
        assert_eq!(
            hint_update(s, Some(Some(true)), false),
            HintUpdate::Value(true)
        );
        assert_eq!(
            hint_update(s, Some(Some(false)), true),
            HintUpdate::Value(false)
        );
        assert_eq!(hint_update(s, Some(None), false), HintUpdate::Refetch);
        assert_eq!(hint_update(s, None, true), HintUpdate::Refetch);
        assert_eq!(hint_update(s, None, false), HintUpdate::Unchanged);
    }

    #[test]
    fn a_display_session_needs_an_id_and_a_path() {
        assert_eq!(display_session("", "/"), None);
        assert_eq!(display_session("4", "/"), None);
        assert_eq!(
            display_session("", "/org/freedesktop/login1/session/_34"),
            None
        );
        assert_eq!(
            display_session("4", "/org/freedesktop/login1/session/_34"),
            Some("/org/freedesktop/login1/session/_34")
        );
    }
}
