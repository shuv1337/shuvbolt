//! Unix process hardening (`setrlimit`, `prctl`, `ptrace`) and `mlock`-backed
//! [`LockedSecret`].

#![expect(
    unsafe_code,
    reason = "setrlimit, prctl, ptrace, mlock and madvise, and the page-aligned allocation they act on"
)]

use std::alloc::{self, Layout};
use std::ffi::c_void;
use std::fmt;
use std::io;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::OnceLock;

use zeroize::Zeroize;

use super::{HardeningOptions, HardeningReport, Outcome, alloc_size};

fn outcome_of(status: libc::c_int) -> Outcome {
    if status == 0 {
        Outcome::Applied
    } else {
        Outcome::Failed(io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// Hardens this whole process: no core dumps, and on Linux non-GUI processes
/// refuse same-user attach-class access. A GUI under restrictive Yama may stay
/// dumpable so portals work: unrelated same-UID processes still cannot attach,
/// but can read its `/proc` metadata, and an ancestor can attach. The UI may
/// hold item values, a passphrase during entry, generated passwords, OTPs and
/// recovery material; that is the accepted cost. With
/// [`HardeningOptions::deny_debugger`], no debugger on macOS. Call it first
/// thing, before any key is in memory. Child processes inherit the core limit,
/// and none of the protections applied can be undone.
pub fn harden_process(options: HardeningOptions) -> HardeningReport {
    let core_dumps = no_core_dumps();
    HardeningReport {
        core_dumps,
        dumpable: if should_make_non_dumpable(
            yama_ptrace_scope(),
            core_dumps_suppressed(core_dumps),
            options.gui,
        ) {
            not_dumpable()
        } else {
            Outcome::Disabled
        },
        debugger: if options.deny_debugger {
            deny_debugger()
        } else {
            Outcome::Disabled
        },
    }
}

#[cfg(target_os = "linux")]
fn core_dumps_suppressed(core_dumps: Outcome) -> bool {
    core_dumps == Outcome::Applied
        && core_limit_suppresses_dumps(
            std::fs::read_to_string("/proc/sys/kernel/core_pattern")
                .ok()
                .as_deref(),
        )
}

#[cfg(not(target_os = "linux"))]
fn core_dumps_suppressed(core_dumps: Outcome) -> bool {
    core_dumps == Outcome::Applied
}

/// The kernel enforces `RLIMIT_CORE` for file patterns. Pipe handlers receive
/// dumps regardless of the limit; systemd-coredump is the verified exception,
/// checking the `%c` limit in its canonical argument position before it accepts
/// any process memory. Future `@`/`@@` socket patterns fail closed until their
/// limit handling is verified, which keeps the GUI non-dumpable and portals
/// unavailable on those systems.
#[cfg(target_os = "linux")]
fn core_limit_suppresses_dumps(core_pattern: Option<&str>) -> bool {
    let Some(pattern) = core_pattern else {
        return false;
    };
    if pattern.starts_with('@') {
        return false;
    }
    let Some(command) = pattern.strip_prefix('|') else {
        return true;
    };
    let mut args = command.split_ascii_whitespace();
    if !matches!(
        args.next(),
        Some("/usr/lib/systemd/systemd-coredump" | "/lib/systemd/systemd-coredump")
    ) || !matches!(args.next(), Some("%P" | "%p"))
    {
        return false;
    }
    args.by_ref().take(5).eq(["%u", "%g", "%s", "%t", "%c"])
}

#[cfg(target_os = "linux")]
fn yama_ptrace_scope() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(not(target_os = "linux"))]
fn yama_ptrace_scope() -> Option<u32> {
    None
}

/// A non-dumpable Linux process makes `/proc/<pid>/root` inaccessible to the
/// same-user desktop portal. Yama scope 1+ blocks attach-class access from
/// unrelated same-UID processes, but not readable `/proc` metadata, and an
/// ancestor can attach; keep non-dumpable everywhere else.
fn should_make_non_dumpable(
    yama_ptrace_scope: Option<u32>,
    core_dumps_suppressed: bool,
    gui: bool,
) -> bool {
    !gui || !core_dumps_suppressed || !yama_ptrace_scope.is_some_and(|scope| scope >= 1)
}

fn no_core_dumps() -> Outcome {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a valid `rlimit` that outlives the call, which only
    // reads it. Lowering a limit, the hard one included, needs no privilege.
    outcome_of(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) })
}

#[cfg(target_os = "linux")]
fn not_dumpable() -> Outcome {
    let off: libc::c_ulong = 0;
    // SAFETY: `PR_SET_DUMPABLE` reads one integer argument and touches no
    // memory of ours.
    outcome_of(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, off, off, off, off) })
}

#[cfg(not(target_os = "linux"))]
fn not_dumpable() -> Outcome {
    Outcome::Unsupported
}

#[cfg(target_os = "macos")]
fn deny_debugger() -> Outcome {
    // SAFETY: `PT_DENY_ATTACH` ignores its pid, address and data arguments
    // and touches no memory of ours.
    outcome_of(unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) })
}

#[cfg(not(target_os = "macos"))]
fn deny_debugger() -> Outcome {
    Outcome::Unsupported
}

/// The VM page size: `mlock` and `madvise` act on whole pages.
pub(super) fn page_size() -> usize {
    static PAGE: OnceLock<usize> = OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: `sysconf` reads a system constant and touches no memory of
        // ours.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(size)
            .ok()
            .filter(|size| size.is_power_of_two())
            .unwrap_or(4096)
    })
}

/// `N` secret bytes on the heap, in pages of their own, locked in RAM
/// (`mlock`, so never written to swap) and on Linux left out of core dumps
/// (`MADV_DONTDUMP`). Dropping it zeroes the bytes, then unlocks and frees
/// the pages.
///
/// The handle is a pointer, so moving it never copies the secret. Each
/// secret gets whole pages because locks aren't counted: unlocking one
/// secret on a shared page would unlock its neighbours. Locking is best
/// effort ([`is_locked`](Self::is_locked)): it fails once `RLIMIT_MEMLOCK`
/// is spent, and the secret is still wiped on drop. Not `Clone`;
/// [`try_clone`](Self::try_clone) makes a second locked copy on purpose.
pub struct LockedSecret<const N: usize> {
    bytes: NonNull<[u8; N]>,
    layout: Layout,
    locked: bool,
    undumped: bool,
}

// SAFETY: the pages belong to this handle alone, like a `Box<[u8; N]>`'s
// allocation, and are reached only through `&self` or `&mut self`.
unsafe impl<const N: usize> Send for LockedSecret<N> {}
// SAFETY: `&LockedSecret` only reads the bytes; writing needs `&mut`.
unsafe impl<const N: usize> Sync for LockedSecret<N> {}

impl<const N: usize> LockedSecret<N> {
    /// All zeroes, ready to be filled in place through `DerefMut`.
    pub fn new() -> Self {
        let page = page_size();
        let layout = alloc_size(N, page).and_then(|size| Layout::from_size_align(size, page).ok());
        let Some(layout) = layout else {
            panic!("a {N}-byte secret doesn't fit in memory");
        };
        let size = layout.size();
        // SAFETY: `layout` has a nonzero size.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let Some(bytes) = NonNull::new(raw.cast::<[u8; N]>()) else {
            alloc::handle_alloc_error(layout)
        };
        // SAFETY: `raw` is our own live allocation of `size` bytes.
        let locked = unsafe { libc::mlock(raw.cast::<c_void>(), size) } == 0;
        let mut secret = Self {
            bytes,
            layout,
            locked,
            undumped: false,
        };
        secret.undumped = secret.advise_dump(false);
        secret
    }

    /// A locked copy of `bytes`. The caller wipes its own copy.
    pub fn from_bytes(bytes: &[u8; N]) -> Self {
        let mut secret = Self::new();
        secret.copy_from_slice(bytes);
        secret
    }

    /// A second, independently locked copy.
    pub fn try_clone(&self) -> Self {
        Self::from_bytes(self)
    }

    /// Whether `mlock` took: the bytes can't be swapped out.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// `MADV_DONTDUMP` (`dump` false) or `MADV_DODUMP` (`dump` true) on our
    /// pages. Whether it took.
    #[cfg(target_os = "linux")]
    fn advise_dump(&mut self, dump: bool) -> bool {
        let advice = if dump {
            libc::MADV_DODUMP
        } else {
            libc::MADV_DONTDUMP
        };
        let start = self.bytes.as_ptr().cast::<c_void>();
        // SAFETY: `start` is the page-aligned start of our own live
        // allocation of `layout.size()` bytes; the advice only changes what a
        // core dump includes.
        unsafe { libc::madvise(start, self.layout.size(), advice) == 0 }
    }

    #[cfg(not(target_os = "linux"))]
    fn advise_dump(&mut self, _dump: bool) -> bool {
        false
    }
}

impl<const N: usize> Default for LockedSecret<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for LockedSecret<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        // SAFETY: `bytes` points to our own live, zero-initialized
        // allocation, aligned and big enough for `[u8; N]`, and `&self` rules
        // out a writer.
        unsafe { self.bytes.as_ref() }
    }
}

impl<const N: usize> DerefMut for LockedSecret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as in `deref`, and `&mut self` makes this the only
        // reference.
        unsafe { self.bytes.as_mut() }
    }
}

impl<const N: usize> AsRef<[u8]> for LockedSecret<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedSecret<{N}>([REDACTED])")
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        // Wiped while the pages are still locked and out of dumps.
        self.deref_mut().zeroize();
        #[cfg(test)]
        super::tests::record_drop(self);
        #[cfg(target_os = "linux")]
        if self.undumped {
            let _redumped: bool = self.advise_dump(true);
        }
        if self.locked {
            let start = self.bytes.as_ptr().cast::<c_void>();
            // SAFETY: `start` and `layout.size()` are the range `new` locked,
            // our own allocation, still live.
            let _status: libc::c_int = unsafe { libc::munlock(start, self.layout.size()) };
        }
        // SAFETY: `bytes` came from `alloc_zeroed` with `layout` and is freed
        // once, here; nothing refers to it after `drop`.
        unsafe { alloc::dealloc(self.bytes.as_ptr().cast::<u8>(), self.layout) };
    }
}

#[cfg(test)]
pub(super) fn tests_core_limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `rlimit` for the call to fill.
    let status = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    limit
}

#[cfg(test)]
pub(super) fn tests_memlock_limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `rlimit` for the call to fill.
    let status = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    assert_eq!(status, 0, "{}", io::Error::last_os_error());
    limit
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn tests_get_dumpable() -> libc::c_int {
    // SAFETY: `PR_GET_DUMPABLE` takes no arguments and touches no memory of ours.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn tests_yama_ptrace_scope() -> Option<u32> {
    yama_ptrace_scope()
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn tests_core_dumps_suppressed(core_dumps: Outcome) -> bool {
    core_dumps_suppressed(core_dumps)
}

#[cfg(test)]
mod decision_tests {
    use super::*;

    #[test]
    fn gui_uses_yama_only_after_core_dumps_are_suppressed() {
        for scope in [Some(1), Some(2), Some(3)] {
            assert!(!should_make_non_dumpable(scope, true, true));
            assert!(should_make_non_dumpable(scope, false, true));
        }
        for scope in [None, Some(0)] {
            assert!(should_make_non_dumpable(scope, true, true));
        }
    }

    #[test]
    fn non_gui_processes_stay_non_dumpable() {
        for scope in [None, Some(0), Some(1), Some(3)] {
            assert!(should_make_non_dumpable(scope, true, false));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn core_limit_is_trusted_only_for_files_and_systemd_coredump() {
        assert!(core_limit_suppresses_dumps(Some("core.%p\n")));
        assert!(core_limit_suppresses_dumps(Some(
            "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F %I"
        )));
        assert!(core_limit_suppresses_dumps(Some(
            "|/lib/systemd/systemd-coredump %p %u %g %s %t %c %h"
        )));
        for rejected in [
            "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t",
            "|/usr/lib/systemd/systemd-coredump %P %u %g %s %c %t",
            "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 9223372036854775808",
            "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 1073741824",
            "|/usr/lib/systemd/systemd-coredump %P %u",
            "|/usr/lib/systemd/systemd-coredump --pid=%P %u %g %s %t %c",
            "|/usr/lib/systemd/systemd-coredump --backtrace %P %u %g %s %t %c",
            "|systemd-coredump %P %u %g %s %t %c",
            "|/tmp/systemd-coredump %P %u %g %s %t %c",
            "|/usr/local/lib/systemd/systemd-coredump %P %u %g %s %t %c",
            "|/usr/bin/custom-handler %P %u %g %s %t %c",
        ] {
            assert!(!core_limit_suppresses_dumps(Some(rejected)), "{rejected}");
        }
        assert!(!core_limit_suppresses_dumps(Some(
            "@@/run/systemd/coredump"
        )));
        assert!(!core_limit_suppresses_dumps(Some(
            "@/run/systemd/coredumpd/kernel"
        )));
        assert!(!core_limit_suppresses_dumps(None));
    }
}
