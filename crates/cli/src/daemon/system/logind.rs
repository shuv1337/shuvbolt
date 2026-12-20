//! The pure half of the Linux `systemd-logind` screen-lock observer: turns
//! what logind reports about one session into the shared [`SystemEvent`]s.
//! Compiled on every platform under test so the state machine and parsers are
//! exercised everywhere; the D-Bus worker lives in `linux.rs`.
//!
//! logind reports a lock two ways, and lockers differ in which they drive:
//!
//! - `Lock` / `Unlock` signals are *requests* (`loginctl lock-session`, an
//!   idle daemon) asking the screen locker to act. Unlocking by typing a
//!   password at the locker usually sends no `Unlock`.
//! - `LockedHint` is set by lockers that report their state (GNOME, KDE and
//!   others call `SetLockedHint`), true while locked and false once unlocked.
//!
//! So a `Lock` request locks at once, and the hint, when the locker keeps it,
//! says when the screen unlocks. A locker that never sets the hint within a
//! short grace after a `Lock` request (the worker's `HINT_GRACE`) leaves no way to see the unlock; rather
//! than hold `screen_locked` forever (refusing every later unlock prompt,
//! passkey and approval), the tracker resyncs it to unlocked without
//! broadcasting `ScreenUnlocked`. The vault itself stays locked.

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
    /// The grace after a `Lock` request passed without `LockedHint`.
    HintGraceExpired,
    /// The session was removed (logged out): the person left.
    SessionGone,
}

/// Screen-lock state of one watched logind session.
#[derive(Debug, Default)]
pub(in crate::daemon) struct Tracker {
    locked: bool,
    /// Locked by a `Lock` request the locker hasn't confirmed with `LockedHint`.
    awaiting_hint: bool,
}

impl Tracker {
    /// Whether a `Lock` request is waiting on the locker's `LockedHint`, so
    /// the worker should arm its grace timer.
    pub(in crate::daemon) fn awaiting_hint(&self) -> bool {
        self.awaiting_hint
    }

    /// Applies one input, returning the event to send, if any.
    pub(in crate::daemon) fn step(&mut self, input: Input) -> Option<SystemEvent> {
        match input {
            Input::Snapshot(locked) => {
                self.locked = locked;
                self.awaiting_hint = false;
                Some(SystemEvent::ScreenState { locked })
            }
            Input::LockRequested => self.lock(true),
            Input::Hint(true) => {
                self.awaiting_hint = false;
                self.lock(false)
            }
            // While a `Lock` request waits on the hint, a hint still false
            // says only that the locker hasn't caught up yet.
            Input::Hint(false) if self.awaiting_hint => None,
            Input::Hint(false) | Input::UnlockRequested => self.unlock(),
            Input::HintGraceExpired if self.awaiting_hint => {
                self.awaiting_hint = false;
                self.locked = false;
                Some(SystemEvent::ScreenState { locked: false })
            }
            Input::HintGraceExpired => None,
            Input::SessionGone => {
                self.awaiting_hint = false;
                self.lock(false)
            }
        }
    }

    fn lock(&mut self, requested: bool) -> Option<SystemEvent> {
        if self.locked {
            return None;
        }
        self.locked = true;
        self.awaiting_hint = requested;
        Some(SystemEvent::ScreenLocked)
    }

    fn unlock(&mut self) -> Option<SystemEvent> {
        if !self.locked {
            return None;
        }
        self.locked = false;
        self.awaiting_hint = false;
        Some(SystemEvent::ScreenUnlocked)
    }
}

/// What a `PropertiesChanged` signal says about `LockedHint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::daemon) enum HintUpdate {
    /// Another interface or property changed.
    Unchanged,
    Value(bool),
    /// Invalidated or not a boolean: read it again.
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
    fn a_hinting_locker_locks_on_request_and_unlocks_on_the_hint() {
        let mut t = Tracker::default();
        assert_eq!(
            run(
                &mut t,
                &[
                    Input::Snapshot(false),
                    Input::LockRequested,
                    Input::Hint(true),
                    Input::HintGraceExpired,
                    Input::Hint(false),
                ]
            ),
            [
                SystemEvent::ScreenState { locked: false },
                SystemEvent::ScreenLocked,
                SystemEvent::ScreenUnlocked,
            ]
        );
        assert!(!t.awaiting_hint());
    }

    #[test]
    fn a_locker_without_the_hint_resyncs_without_broadcasting_an_unlock() {
        let mut t = Tracker::default();
        assert_eq!(
            t.step(Input::Snapshot(false)),
            Some(SystemEvent::ScreenState { locked: false })
        );
        assert_eq!(
            t.step(Input::LockRequested),
            Some(SystemEvent::ScreenLocked)
        );
        assert!(t.awaiting_hint());
        assert_eq!(
            t.step(Input::LockRequested),
            None,
            "a repeated request is one lock"
        );
        assert_eq!(
            t.step(Input::Hint(false)),
            None,
            "the locker hasn't caught up"
        );
        assert_eq!(
            t.step(Input::HintGraceExpired),
            Some(SystemEvent::ScreenState { locked: false })
        );
        assert!(!t.awaiting_hint());
        assert_eq!(
            t.step(Input::LockRequested),
            Some(SystemEvent::ScreenLocked),
            "the next lock request still locks"
        );
        assert_eq!(
            t.step(Input::UnlockRequested),
            Some(SystemEvent::ScreenUnlocked)
        );
        assert_eq!(t.step(Input::HintGraceExpired), None);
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
                    Input::UnlockRequested,
                    Input::Hint(false),
                ]
            ),
            [SystemEvent::ScreenLocked, SystemEvent::ScreenUnlocked]
        );
    }

    #[test]
    fn a_locked_snapshot_unlocks_on_the_hint() {
        let mut t = Tracker::default();
        assert_eq!(
            run(&mut t, &[Input::Snapshot(true), Input::Hint(false)]),
            [
                SystemEvent::ScreenState { locked: true },
                SystemEvent::ScreenUnlocked,
            ]
        );
    }

    #[test]
    fn a_removed_session_counts_as_a_lock_once() {
        let mut t = Tracker::default();
        assert_eq!(t.step(Input::SessionGone), Some(SystemEvent::ScreenLocked));
        assert_eq!(t.step(Input::SessionGone), None);
        assert!(!t.awaiting_hint());

        let mut t = Tracker::default();
        t.step(Input::LockRequested);
        assert_eq!(t.step(Input::SessionGone), None, "already locked");
        assert!(!t.awaiting_hint(), "a gone session has no hint to wait on");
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
