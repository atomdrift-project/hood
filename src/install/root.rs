//! Root shell shims use a trusted executable and system PATH.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::apt_hook;

use super::{
    InstallReport, Layout, ROOT_LAUNCHER_LINK, Tool, accounts, install_link, install_profiles,
    posix_quote, print_install_report, print_uninstall_report, shell_configs, uninstall_at,
};

const SYSTEM_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];
const LAUNCHER_HEADER: &str = "#!/bin/sh\n# Hood root shim launcher\n";
pub(crate) const TRUSTED_PATH_ENV: &str = "HOOD_ROOT_SHIM";

fn candidates() -> &'static [Tool] {
    match std::env::consts::OS {
        "linux" => &[
            Tool::Pacman,
            Tool::Dnf,
            Tool::Yum,
            Tool::Rpm,
            Tool::Apk,
            Tool::Zypper,
        ],
        "freebsd" | "illumos" => &[Tool::Pkg],
        "netbsd" | "openbsd" => &[Tool::PkgAdd],
        _ => &[],
    }
}

fn layout(home: &Path) -> Layout {
    let mut layout = Layout::at_home(home);
    layout.root = true;
    let directory = home.join(".hood/root");
    layout.shim_dir = directory.join("bin");
    layout.guard = directory.join("powershell-guard.ps1");
    layout
}

fn owned_by_root(metadata: &fs::Metadata) -> bool {
    metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}

fn trusted_path(path: &Path) -> Result<PathBuf> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    for parent in canonical.ancestors() {
        let metadata = fs::symlink_metadata(parent)
            .with_context(|| format!("inspect {}", parent.display()))?;
        if metadata.is_symlink() || !owned_by_root(&metadata) {
            bail!(
                "{} must be root-owned with no group or other write access",
                parent.display()
            );
        }
    }
    Ok(canonical)
}

fn trusted_binary(path: &Path) -> Option<PathBuf> {
    let canonical = trusted_path(path).ok()?;
    let metadata = canonical.metadata().ok()?;
    (metadata.is_file() && metadata.mode() & 0o111 != 0).then_some(canonical)
}

pub(crate) fn trusted_shim_binary(path: PathBuf) -> Option<PathBuf> {
    if std::env::var_os(TRUSTED_PATH_ENV).as_deref() == Some(OsStr::new("1"))
        && accounts::euid() == 0
    {
        trusted_binary(&path)
    } else {
        Some(path)
    }
}

pub(super) fn trusted_current_exe() -> Result<PathBuf> {
    trusted_exe(&std::env::current_exe().context("locate Hood executable")?)
}

fn trusted_exe(exe: &Path) -> Result<PathBuf> {
    let exe = trusted_path(exe)
        .context("use a root-owned Hood installation, such as /usr/local/bin/hood")?;
    if exe.metadata()?.mode() & 0o6000 != 0 {
        bail!("Hood must have no setuid or setgid bit");
    }
    Ok(exe)
}

fn system_search_paths(netbsd: bool) -> impl Iterator<Item = &'static str> {
    let pkgsrc: &[&str] = if netbsd {
        &["/usr/pkg/sbin", "/usr/pkg/bin"]
    } else {
        &[]
    };
    pkgsrc.iter().chain(SYSTEM_DIRS).copied()
}

fn system_dirs() -> Vec<PathBuf> {
    let mut directories = Vec::new();
    for path in system_search_paths(cfg!(target_os = "netbsd")) {
        if let Ok(dir) = trusted_path(Path::new(path))
            && !directories.contains(&dir)
        {
            directories.push(dir);
        }
    }
    directories
}

fn system_binary(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter().find_map(|dir| trusted_binary(&dir.join(name)))
}

fn check_directory(path: &Path, create: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && owned_by_root(&meta) => Ok(()),
        Ok(_) => bail!(
            "{} must be a root-owned directory with no group or other write access",
            path.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
            match fs::DirBuilder::new().mode(0o700).create(path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    check_directory(path, false)
                }
                result => result.with_context(|| format!("create {}", path.display())),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

pub(super) fn check_profile(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        check_directory(parent, false)?;
        trusted_path(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && owned_by_root(&metadata) => Ok(()),
        Ok(_) => bail!(
            "{} must be a regular root-owned file with no group or other write access",
            path.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn lock_home(home: &Path) -> Result<fs::File> {
    let directory = home.join(".hood");
    check_directory(&directory, true)?;
    // Keep a stable inode across uninstall and reinstall, including on systems
    // that cannot lock a directory.
    let path = directory.join(".root-lock");
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || !owned_by_root(&metadata) {
        bail!("{} must be a protected root-owned file", path.display());
    }
    lock.lock().context("lock root's Hood setup")?;
    Ok(lock)
}

pub(super) fn install(force: bool, tool: Option<Tool>) -> Result<()> {
    let supported = candidates();
    if supported.is_empty() {
        bail!("root wrapper setup is unavailable on this platform");
    }
    if let Some(tool) = tool
        && !supported.contains(&tool)
    {
        if matches!(tool, Tool::Apt | Tool::AptGet) {
            bail!("use hood install --apt for APT");
        }
        bail!("{} has no root wrapper on this system", tool.name());
    }
    if accounts::euid() != 0 {
        let exe = std::env::current_exe().context("locate Hood executable")?;
        let mut args = vec!["install", "--user", "root"];
        if let Some(tool) = tool {
            args.extend(["--command", tool.name()]);
        }
        if force {
            args.push("--force");
        }
        bail!(
            "root setup must run as root: {}",
            elevation_hint(&exe, &args)
        );
    }
    let exe = std::env::current_exe().context("locate Hood executable")?;
    let account = accounts::lookup(OsStr::new("root"))?;
    if account.uid != 0 {
        bail!("the root account must have UID 0");
    }
    let home = trusted_path(&account.home)?;
    let dirs = system_dirs();
    let requested = tool.as_ref().map_or(supported, std::slice::from_ref);
    let found: Vec<_> = requested
        .iter()
        .filter_map(|tool| system_binary(&dirs, tool.name()).map(|path| (tool.name(), path)))
        .collect();
    let Some((first, real)) = found.first() else {
        bail!("no requested package manager found in the trusted system PATH");
    };

    let layout = layout(&home);
    let system_path = std::env::join_paths(dirs).context("build root shim PATH")?;
    let report =
        root_exe(&exe).and_then(|exe| install_at(&layout, &exe, &system_path, &found, force));
    // Drop a copy this setup does not use, or failed to.
    let pruned = apt_hook::prune_root_copy();
    let report = report?;
    pruned?;
    let remove = format!("{} uninstall --user root", shell_path(&exe));
    let hints = [
        ("Bypass once", format!("HOOD_BYPASS=3 {first} ...")),
        ("or use exact path", format!("{} ...", shell_path(real))),
        ("Remove one wrapper", format!("{remove} --command {first}")),
        ("Remove all wrappers", remove),
    ];
    print_install_report(&layout, &report, &hints);
    Ok(())
}

fn install_at(
    layout: &Layout,
    exe: &Path,
    system_path: &OsStr,
    tools: &[(&'static str, PathBuf)],
    force: bool,
) -> Result<InstallReport> {
    let directory = layout.home.join(".hood/root");
    let _lock = lock_home(&layout.home)?;
    for profile in shell_configs(layout) {
        check_profile(&profile)?;
    }
    for path in [&directory, &layout.shim_dir] {
        check_directory(path, true)?;
    }
    for (name, _) in tools {
        let link = layout.shim_dir.join(name);
        match fs::symlink_metadata(&link) {
            Ok(_)
                if fs::read_link(&link)
                    .is_ok_and(|target| target == Path::new(ROOT_LAUNCHER_LINK)) => {}
            Ok(_) => bail!("refusing to replace unrelated file {}", link.display()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("inspect {}", link.display())),
        }
    }
    write_launcher(&directory.join("hood"), exe, &layout.home, system_path)?;

    let mut report = InstallReport::default();
    for (name, _) in tools {
        install_link(&layout.shim_dir, name, Path::new(ROOT_LAUNCHER_LINK), force)?;
        report.installed.push(name);
    }
    install_profiles(layout, exe, &mut report)?;
    Ok(report)
}

/// The Hood root's wrappers run: `exe` if only root can change it, otherwise
/// root's copy of it, which the APT check shares.
fn root_exe(exe: &Path) -> Result<PathBuf> {
    trusted_exe(exe).or_else(|_| trusted_exe(&apt_hook::install_root_copy(exe)?))
}

/// Whether root's installed wrappers run the Hood at `exe`. When that cannot be
/// told, assume they do.
pub(crate) fn root_wrappers_run(exe: &Path) -> bool {
    let Ok(account) = accounts::lookup(OsStr::new("root")) else {
        return true;
    };
    read_launcher(&account.home.join(".hood/root/hood")).map_or(true, |launcher| {
        launcher.is_some_and(|source| {
            String::from_utf8_lossy(&source).contains(&posix_quote(&exe.to_string_lossy()))
        })
    })
}

fn launcher_source(exe: &Path, home: &Path, path: &OsStr) -> Result<String> {
    let quote = |value: &OsStr| -> Result<String> {
        let value = value
            .to_str()
            .context("root wrapper paths must be valid UTF-8")?;
        Ok(posix_quote(value))
    };
    let (exe, home, path) = (
        quote(exe.as_os_str())?,
        quote(home.as_os_str())?,
        quote(path)?,
    );
    Ok(format!(
        "{LAUNCHER_HEADER}unset XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME\n\
         export HOME={home} PATH={path} {TRUSTED_PATH_ENV}=1\n\
         exec {exe} \"${{0##*/}}\" \"$@\"\n"
    ))
}

fn read_launcher(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && owned_by_root(&meta) => {
            let existing = fs::read(path).with_context(|| format!("read {}", path.display()))?;
            if existing.starts_with(LAUNCHER_HEADER.as_bytes()) {
                Ok(Some(existing))
            } else {
                bail!("{} is not a Hood launcher", path.display());
            }
        }
        Ok(_) => bail!("{} is not a root-owned Hood launcher", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn write_launcher(path: &Path, exe: &Path, home: &Path, system_path: &OsStr) -> Result<()> {
    let source = launcher_source(exe, home, system_path)?;
    if read_launcher(path)?.as_deref() == Some(source.as_bytes())
        && path.metadata()?.mode() & 0o7777 == 0o700
    {
        return Ok(());
    }
    let parent = path.parent().context("root launcher has no parent")?;
    let mut staged = tempfile::Builder::new()
        .prefix(".hood-launcher-")
        .tempfile_in(parent)?;
    staged.write_all(source.as_bytes())?;
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o700))?;
    staged.as_file().sync_all()?;
    staged
        .persist(path)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

pub(super) fn uninstall(home: &Path, tool: Option<Tool>) -> Result<()> {
    let home = trusted_path(home)?;
    let _lock = (!candidates().is_empty() && home.join(".hood").exists())
        .then(|| lock_home(&home))
        .transpose()?;
    let root = layout(&home);
    let legacy = Layout::at_home(&home);
    let directory = home.join(".hood/root");
    for path in [
        &home.join(".hood"),
        &directory,
        &root.shim_dir,
        &legacy.shim_dir,
    ] {
        check_directory(path, false)?;
    }
    if let Some(tool) = tool {
        let removed = super::unlink_shim(&root, &root.shim_dir.join(tool.name()))?
            | super::unlink_shim(&legacy, &legacy.shim_dir.join(tool.name()))?;
        super::print_remove_wrapper(tool, removed);
    } else {
        let mut report = uninstall_at(&root)?;
        let old = super::uninstall_at_with_profile_check(&legacy, true)?;
        report.removed_shims = report.removed_shims.saturating_add(old.removed_shims);
        report.cleaned_files.extend(old.cleaned_files);
        report.untouched_files.extend(old.untouched_files);
        let launcher = directory.join("hood");
        if read_launcher(&launcher)?.is_some() {
            fs::remove_file(&launcher).with_context(|| format!("remove {}", launcher.display()))?;
        }
        apt_hook::prune_root_copy()?;
        drop(fs::remove_dir(&directory));
        drop(fs::remove_dir(home.join(".hood")));
        print_uninstall_report(&report);
    }
    Ok(())
}

/// How to cover root's shells as well, if this system has a package manager
/// that only root runs and we are not root already.
pub(super) fn setup_command() -> Option<String> {
    let tools = candidates();
    if tools.is_empty() || accounts::euid() == 0 {
        return None;
    }
    let dirs = system_dirs();
    if !tools
        .iter()
        .any(|tool| system_binary(&dirs, tool.name()).is_some())
    {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    Some(elevation_hint(&exe, &["install", "--user", "root"]))
}

fn elevation_hint(exe: &Path, args: &[&str]) -> String {
    let command = format!("{} {}", shell_path(exe), args.join(" "));
    let requested: Vec<_> = std::iter::once(exe.as_os_str())
        .chain(args.iter().map(OsStr::new))
        .collect();
    let helper = elevation_for(&requested);
    let pfexec = Path::new("/usr/bin/pfexec");
    let has_pfexec = cfg!(target_os = "illumos") && trusted_binary(pfexec).is_some();
    format_elevation_hint(&command, helper.as_deref(), has_pfexec)
}

fn format_elevation_hint(command: &str, helper: Option<&Path>, has_pfexec: bool) -> String {
    if has_pfexec {
        let fallback = helper.map_or_else(|| "a root shell (su -)".to_owned(), shell_path);
        return format!(
            "/usr/bin/pfexec {command} if your RBAC profile grants root, otherwise use {fallback}"
        );
    }
    helper.map_or_else(
        || format!("run {command} after su -"),
        |helper| format!("{} {command}", shell_path(helper)),
    )
}

pub(super) fn shell_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
    {
        text.into_owned()
    } else {
        posix_quote(&text)
    }
}

pub(crate) fn elevation_for(args: &[&OsStr]) -> Option<PathBuf> {
    elevation(&system_dirs(), args)
}

fn elevation(dirs: &[PathBuf], args: &[&OsStr]) -> Option<PathBuf> {
    let config_dir = Path::new(match std::env::consts::OS {
        "freebsd" => "/usr/local/etc",
        "netbsd" => "/usr/pkg/etc",
        _ => "/etc",
    });
    if let Some(doas) = system_binary(dirs, "doas")
        && doas.metadata().is_ok_and(|meta| meta.mode() & 0o4000 != 0)
    {
        let config = config_dir.join("doas.conf");
        if config.is_file() {
            match fs::File::open(&config) {
                Ok(_) => {
                    let permitted = Command::new(&doas)
                        .arg("-C")
                        .arg(&config)
                        .args(args)
                        .stdin(Stdio::null())
                        .stderr(Stdio::null())
                        .output()
                        .is_ok_and(|output| {
                            output.status.success()
                                && matches!(
                                    output.stdout.as_slice(),
                                    b"permit\n" | b"permit nopass\n"
                                )
                        });
                    if permitted {
                        return Some(doas);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Some(doas),
                Err(_) => {}
            }
        }
    }
    let sudo = system_binary(dirs, "sudo")?;
    (config_dir.join("sudoers").is_file()
        && sudo.metadata().is_ok_and(|meta| meta.mode() & 0o4000 != 0))
    .then_some(sudo)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn netbsd_prefers_pkgsrc_to_base_package_tools() {
        let mut dirs = system_search_paths(true);
        assert_eq!(dirs.next(), Some("/usr/pkg/sbin"));
        assert_eq!(dirs.next(), Some("/usr/pkg/bin"));
        assert!(dirs.any(|dir| dir == "/usr/sbin"));
        assert!(!system_search_paths(false).any(|dir| dir.starts_with("/usr/pkg/")));
    }

    #[test]
    fn illumos_hint_conditions_pfexec_on_rbac_and_keeps_fallbacks() {
        let command = "/usr/local/bin/hood install --user root";
        assert_eq!(
            format_elevation_hint(command, Some(Path::new("/usr/bin/sudo")), true),
            "/usr/bin/pfexec /usr/local/bin/hood install --user root if your RBAC profile grants root, otherwise use /usr/bin/sudo"
        );
        assert!(
            format_elevation_hint(command, None, true)
                .ends_with("otherwise use a root shell (su -)")
        );
        assert_eq!(
            format_elevation_hint(command, Some(Path::new("/usr/pkg/bin/doas")), false),
            "/usr/pkg/bin/doas /usr/local/bin/hood install --user root"
        );
    }

    #[test]
    fn native_root_wrapper_round_trip() -> Result<()> {
        if accounts::euid() != 0 || !matches!(std::env::consts::OS, "illumos" | "netbsd") {
            return Ok(());
        }
        let root = accounts::lookup(OsStr::new("root"))?;
        let fixture = tempfile::tempdir_in(trusted_path(&root.home)?)?;
        let home = trusted_path(fixture.path())?;
        let layout = layout(&home);
        let profile = home.join(".profile");
        fs::write(&profile, "export TEST_PROFILE=1\n")?;
        let exe = home.join("hood");
        fs::write(&exe, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n")?;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700))?;
        let tool = candidates()
            .first()
            .copied()
            .context("native package tool")?;
        let dirs = system_dirs();
        let real = system_binary(&dirs, tool.name()).context("native package manager absent")?;
        let tools = [(tool.name(), real)];
        let system_path = std::env::join_paths(dirs)?;

        install_at(&layout, &exe, &system_path, &tools, false)?;
        install_at(&layout, &exe, &system_path, &tools, false)?;
        let shim = layout.shim_dir.join(tool.name());
        let output = Command::new(&shim).arg("wrapper check").output()?;
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            format!("{}\nwrapper check\n", tool.name()).as_bytes()
        );
        assert!(fs::read_to_string(&profile)?.contains(super::super::ROOT_MARK_BEGIN));

        uninstall(&home, Some(tool))?;
        assert!(shim.symlink_metadata().is_err());
        assert!(fs::read_to_string(&profile)?.contains(super::super::ROOT_MARK_BEGIN));
        uninstall(&home, None)?;
        assert_eq!(fs::read_to_string(profile)?, "export TEST_PROFILE=1\n");
        Ok(())
    }

    #[test]
    fn root_launcher_uses_fixed_paths_and_forwards_arguments() {
        let fixture = tempfile::tempdir().unwrap();
        let exe = fixture.path().join("Hood's binary");
        fs::write(
            &exe,
            "#!/bin/sh\nprintf '%s\\n' \"$HOME\" \"$PATH\" \"$HOOD_ROOT_SHIM\" \"${XDG_CACHE_HOME-unset}\" \"$@\"\n",
        ).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let home = fixture.path().join("root home");
        let source = launcher_source(&exe, &home, OsStr::new("/usr/bin:/bin")).unwrap();
        let launcher = fixture.path().join("hood");
        fs::write(&launcher, source).unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        let wrapper = fixture.path().join("pacman");
        symlink(&launcher, &wrapper).unwrap();
        let output = Command::new(wrapper)
            .args(["-S", "with space", "--flag"])
            .env("HOME", "/wrong-home")
            .env("PATH", "/wrong-path")
            .env("XDG_CACHE_HOME", "/wrong-cache")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!(
                "{}\n/usr/bin:/bin\n1\nunset\npacman\n-S\nwith space\n--flag\n",
                home.display()
            ),
        );
    }

    #[test]
    fn trusted_binaries_exclude_writable_files_and_ancestors() {
        let fixture = tempfile::tempdir().unwrap();
        let writable = fixture.path().join("bin");
        fs::write(&writable, "").unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_binary(&writable).is_none());
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_binary(&writable).is_none());
    }
}
