//! Run same-user access checks without an elevated runner's DACL bypasses.

#![expect(unsafe_code, reason = "Win32 restricted token and process creation")]

use std::io::{self, Write};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_QUERY, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

use super::windows::{handle_or_null, is_elevated_administrator};
use crate::fs::acl::OwnedSid;
use crate::fs::windows::to_wide_nul;

/// Test support only. Run `check` inline or re-enter this exact libtest case with a restricted
/// primary token, so any helpers it spawns also run as the same ordinary user.
#[doc(hidden)]
pub fn run_dacl_test(name: &str, check: fn()) -> io::Result<()> {
    const CHILD_TIMEOUT_MS: u32 = 120_000;
    // Use argv[0] as a child marker; the executable path is passed separately.
    const CHILD: &str = "restricted-dacl-test";
    // libtest exits zero even if --exact matched nothing. Only the test body
    // can acknowledge completion, after all assertions and cleanup have run.
    const PASSED: i32 = 42;
    if std::env::args_os().next().is_some_and(|arg| arg == CHILD) {
        // Throwaway #29 negative control: replay the actual child panic in CI.
        std::panic::set_hook(Box::new(|info| {
            let _result = std::fs::write("planted-panic.txt", info.to_string());
        }));
        assert!(!is_elevated_administrator(), "DACL child still elevated");
        check();
        std::process::exit(PASSED);
    }
    if !is_elevated_administrator() {
        check();
        return Ok(());
    }

    let token = restricted_token()?;
    let exe = to_wide_nul(std::env::current_exe()?.as_os_str())?;
    let mut command = to_wide_nul(format!("{CHILD} --exact {name} --nocapture").as_ref())?;
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut child = PROCESS_INFORMATION::default();
    // SAFETY: live primary token, NUL-terminated path and writable command,
    // initialized startup info and valid process/thread handle outputs.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            exe.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            0,
            ptr::null(),
            ptr::null(),
            &raw const startup,
            &raw mut child,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful creation returned two owned, closeable handles.
    let process = unsafe { handle_or_null(child.hProcess) }?;
    // SAFETY: the initial thread handle is independent of the process handle.
    drop(unsafe { handle_or_null(child.hThread) }?);
    // SAFETY: the process handle stays live until after exit status retrieval.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), CHILD_TIMEOUT_MS) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            // SAFETY: we own the handle returned for this test child.
            if unsafe { TerminateProcess(process.as_raw_handle(), 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            return Err(io::ErrorKind::TimedOut.into());
        }
        _ => return Err(io::Error::last_os_error()),
    }
    let mut code = 0;
    // SAFETY: the process has exited and `code` is writable.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(
        code, PASSED as u32,
        "{name}: restricted child did not finish assertions"
    );
    writeln!(
        io::stderr().lock(),
        "{name}: restricted child passed DACL assertions"
    )
}

fn restricted_token() -> io::Result<OwnedHandle> {
    // SAFETY: returns the current process pseudo-handle.
    let process = unsafe { GetCurrentProcess() };
    let mut raw = ptr::null_mut();
    let rights = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY;
    // SAFETY: current process and writable output for its primary token.
    if unsafe { OpenProcessToken(process, rights, &raw mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned an owned handle.
    let token = unsafe { handle_or_null(raw) }?;
    let admins = OwnedSid::well_known(WinBuiltinAdministratorsSid)?;
    let deny_only = SID_AND_ATTRIBUTES {
        Sid: admins.as_psid(),
        Attributes: 0,
    };
    let mut restricted = ptr::null_mut();
    // SAFETY: live token and one valid SID; both omitted lists have length zero.
    let ok = unsafe {
        CreateRestrictedToken(
            token.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            1,
            &raw const deny_only,
            0,
            ptr::null(),
            0,
            ptr::null(),
            &raw mut restricted,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateRestrictedToken returned a new owned primary token.
    unsafe { handle_or_null(restricted) }
}
