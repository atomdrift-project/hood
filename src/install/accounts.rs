//! Account lookup and unprivileged cleanup of another user's installation.

// Display would let an invalid account argument put control bytes on a terminal.
#![allow(clippy::unnecessary_debug_formatting)]

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;

use anyhow::{Context, Result, bail};

use super::{Layout, Tool, print_uninstall_report, remove_wrapper, root, uninstall_at};

pub(super) struct Account {
    pub(super) uid: libc::uid_t,
    gid: libc::gid_t,
    pub(super) home: PathBuf,
}

#[allow(unsafe_code)]
pub(super) fn euid() -> libc::uid_t {
    // SAFETY: geteuid has no arguments or preconditions.
    unsafe { libc::geteuid() }
}

#[allow(unsafe_code)]
pub(super) fn lookup(user: &OsStr) -> Result<Account> {
    let name = CString::new(user.as_bytes()).context("invalid account name")?;
    let mut buffer = vec![0; 4096];
    loop {
        let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = ptr::null_mut();
        // SAFETY: the name is NUL-terminated. The result and record are writable,
        // and the caller-owned buffer backs the returned strings until copied.
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len().saturating_mul(2), 0);
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status))
                .with_context(|| format!("look up account {user:?}"));
        }
        if result.is_null() {
            bail!("unknown account {user:?}");
        }
        // SAFETY: success with a non-null result initialized the passwd record.
        let record = unsafe { record.assume_init() };
        if record.pw_dir.is_null() {
            bail!("account {user:?} has no home directory");
        }
        // SAFETY: getpwnam_r returned a NUL-terminated directory in buffer.
        let home = unsafe { CStr::from_ptr(record.pw_dir) };
        let home = Path::new(OsStr::from_bytes(home.to_bytes()));
        if !usable_home(home, record.pw_uid, user) {
            bail!("account {user:?} has no usable home directory");
        }
        return Ok(Account {
            uid: record.pw_uid,
            gid: record.pw_gid,
            home: home.to_owned(),
        });
    }
}

fn usable_home(home: &Path, uid: libc::uid_t, user: &OsStr) -> bool {
    home.is_absolute() && (home != Path::new("/") || (uid == 0 && user == "root"))
}

pub(super) fn uninstall(user: &OsStr, tool: Option<Tool>) -> Result<()> {
    let account = lookup(user)?;
    let uid = euid();
    if account.uid != uid {
        if uid != 0 {
            bail!("run as root to remove wrappers for {user:?}");
        }
        return uninstall_as(user, &account, tool);
    }
    if uid == 0 {
        if user != "root" {
            bail!("use --user root to remove UID 0 wrappers");
        }
        return root::uninstall(&account.home, tool);
    }
    let layout = Layout::at_home(account.home);
    if let Some(tool) = tool {
        remove_wrapper(&layout, tool)?;
    } else {
        print_uninstall_report(&uninstall_at(&layout)?);
    }
    Ok(())
}

#[allow(unsafe_code)]
fn uninstall_as(user: &OsStr, account: &Account, tool: Option<Tool>) -> Result<()> {
    let exe = root::trusted_current_exe()?;
    let mut child = Command::new(exe);
    child
        .env_clear()
        .current_dir("/")
        .arg("uninstall")
        .arg("--user")
        .arg(user);
    if let Some(tool) = tool {
        child.args(["--command", tool.name()]);
    }
    let (uid, gid) = (account.uid, account.gid);
    // SAFETY: the child calls only async-signal-safe credential syscalls and
    // obtains errno on failure. Drop inherited groups and IDs before exec.
    unsafe {
        child.pre_exec(move || {
            if libc::setgroups(0, ptr::null()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let status = child
        .status()
        .with_context(|| format!("run Hood as {user:?}"))?;
    if !status.success() {
        bail!("cleanup for {user:?} exited with {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_root_account_can_use_the_filesystem_root_as_home() {
        assert!(usable_home(Path::new("/"), 0, OsStr::new("root")));
        assert!(!usable_home(Path::new("/"), 0, OsStr::new("toor")));
        assert!(!usable_home(Path::new("/"), 1000, OsStr::new("alice")));
        assert!(usable_home(
            Path::new("/home/alice"),
            1000,
            OsStr::new("alice")
        ));
    }
}
