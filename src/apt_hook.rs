//! `hood install --apt`: check packages from inside apt.
//!
//! `sudo` resets `PATH`, so `sudo apt install` never meets hood's shim, and
//! unattended upgrades have no shell at all. apt's own `DPkg::Pre-Install-Pkgs`
//! hook sees every package however apt was started, after apt has verified it
//! and before dpkg unpacks it.
//!
//! What runs there runs as root, so it is root's own: a copy of hood, with its
//! own rules, that no other user can write to. And it must never be why apt
//! fails. apt's configuration names a shell command that succeeds when the hook
//! is missing, crashes or times out; only hood's "blocked" status stops apt.

use std::ffi::OsStr;
use std::fs;
use std::io::{IsTerminal as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::output::notice::{Mark, say};
use crate::output::setup::emit_hint;

/// What apt runs; see the file.
const HOOK: &str = include_str!("apt-hook.sh");

/// The apt configuration that runs [`HOOK`]. apt has no way to escape a double
/// quote inside a value, so the command has none.
const CONF: &str = r#"// Installed by `hood install --apt`: hood checks packages before apt installs
// them. If hood itself fails, apt goes on without it.
//   Skip it once:  sudo HOOD_BYPASS=3 apt install <package>
//   Remove it:     hood uninstall --apt, or delete this file
DPkg::Pre-Install-Pkgs { "if [ -x /usr/local/lib/hood/apt-hook ]; then /usr/local/lib/hood/apt-hook; [ $? -ne 77 ]; fi"; };
"#;

/// Where the hook's parts live.
#[derive(Debug)]
struct Paths {
    /// apt's configuration fragment; the hook is on exactly when it exists.
    conf: PathBuf,
    /// Holds root's only copy of hood, which root's shell wrappers share, and
    /// the script apt runs.
    lib: PathBuf,
    /// Root's rules and caches: the hook's `HOME`.
    state: PathBuf,
}

impl Paths {
    /// The paths [`HOOK`] and [`CONF`] name, below `root`.
    fn under(root: &Path) -> Self {
        Self {
            conf: root.join("etc/apt/apt.conf.d/50hood"),
            lib: root.join("usr/local/lib/hood"),
            state: root.join("var/lib/hood"),
        }
    }

    fn hood(&self) -> PathBuf {
        self.lib.join("hood")
    }

    fn hook(&self) -> PathBuf {
        self.lib.join("apt-hook")
    }
}

/// Whether this system installs packages with apt.
fn has_apt() -> bool {
    cfg!(target_os = "linux") && Path::new("/usr/bin/apt-get").exists()
}

/// Whether this process is root's. Asked of `/proc`, so only on Linux.
fn is_root() -> bool {
    fs::metadata("/proc/self").is_ok_and(|process| process.uid() == 0)
}

/// `hood install --apt`: turn the hook on, elevating unless already root.
///
/// # Errors
/// When there is no apt here, when elevation fails, or when a part cannot be
/// installed. apt's configuration is written last, so a failure before it
/// leaves apt as it was.
pub(crate) fn install() -> Result<()> {
    if !has_apt() {
        bail!("this system does not install packages with apt");
    }
    let hood_bin = std::env::current_exe().context("resolve current_exe")?;
    if !is_root() {
        return elevate(&hood_bin, "install");
    }
    let paths = Paths::under(Path::new("/"));
    install_files(&paths, &hood_bin)?;
    say(
        Mark::Busy,
        "downloading the rules root will check packages with",
    );
    let status = Command::new(paths.hood())
        .args(["rules", "update"])
        .env_clear()
        .env("HOME", &paths.state)
        .envs(std::env::vars_os().filter(|(name, _)| {
            ["PATH", "TERM", "http_proxy", "https_proxy", "no_proxy"]
                .iter()
                .any(|kept| name == kept)
        }))
        .status()
        .context("run root's copy of hood")?;
    if !status.success() {
        bail!("could not download rules ({status}); apt is unchanged");
    }
    // The hook updates them daily, and they are new now.
    fs::write(paths.state.join("rules-tried"), []).context("stamp rules update")?;
    write_atomic(&paths.conf, CONF.as_bytes(), 0o644)?;
    // apt fails outright on configuration it cannot read.
    let apt_reads_it = Command::new("/usr/bin/apt-config")
        .arg("dump")
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("/usr/local/lib/hood/apt-hook")
        });
    if !apt_reads_it {
        fs::remove_file(&paths.conf).with_context(|| format!("remove {}", paths.conf.display()))?;
        bail!("apt does not accept the hook's configuration; apt is unchanged");
    }
    say(
        Mark::Done,
        &format!(
            "APT check installed: every package is scanned before apt installs it\n   \
             Skip it once as root: HOOD_BYPASS=3 apt install <package>\n   \
             Remove it: hood uninstall --apt (or remove {} as root)",
            paths.conf.display()
        ),
    );
    Ok(())
}

/// `hood uninstall --apt`: turn the hook off, elevating unless already root.
///
/// # Errors
/// When elevation fails or a part cannot be removed. apt's configuration goes
/// first, so apt is free of hood even if the rest fails.
pub(crate) fn uninstall() -> Result<()> {
    let paths = Paths::under(Path::new("/"));
    if ![&paths.conf, &paths.hook(), &paths.state]
        .iter()
        .any(|path| path.exists())
    {
        say(Mark::Done, "there is no APT check to remove");
        return Ok(());
    }
    if !is_root() {
        return elevate(
            &std::env::current_exe().context("resolve current_exe")?,
            "uninstall",
        );
    }
    remove_files(&paths, crate::install::root_wrappers_run(&paths.hood()))?;
    say(Mark::Done, "APT check removed");
    Ok(())
}

/// After `hood install`: offer the hook, or bring an installed one up to date.
/// Whatever happens here, the shims are already installed, so it only reports.
pub(crate) fn offer() {
    if !has_apt() {
        return;
    }
    let paths = Paths::under(Path::new("/"));
    let active = paths.conf.exists();
    let wanted = if active {
        emit_hint("Unprotect APT", "hood uninstall --apt");
        let current =
            std::env::current_exe().and_then(|hood_bin| same_bytes(&hood_bin, &paths.hood()));
        if current.unwrap_or(false) {
            return;
        }
        say(Mark::Busy, "updating the APT check, which needs root");
        true
    } else {
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal() && ask()
    };
    if !wanted {
        emit_hint("Protect APT", "hood install --apt");
    } else if let Err(error) = install() {
        say(
            Mark::Fail,
            &format!("{error:#}\n   To try again: hood install --apt"),
        );
    }
}

/// After `hood uninstall`: remove the hook too, if there is one.
pub(crate) fn uninstall_if_present() {
    if Paths::under(Path::new("/")).conf.exists()
        && let Err(error) = uninstall()
    {
        say(
            Mark::Fail,
            &format!(
                "{error:#}\n   To disable the APT check, remove /etc/apt/apt.conf.d/50hood as root."
            ),
        );
    }
}

/// Ask whether to install the hook, having said what it does and how to get
/// out of its way. Anything but a yes is a no.
fn ask() -> bool {
    eprint!(
        "Enable Hood's APT check for elevated and unattended installs? It needs root and up to 2 GB for rules.\n\
         Blocked packages stop APT. If Hood fails, APT continues. Remove with hood uninstall --apt. [y/N] "
    );
    let mut answer = String::new();
    // A failed read is not a yes.
    drop(std::io::stdin().read_line(&mut answer));
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Run `hood <action> --apt` as root.
fn elevate(hood_bin: &Path, action: &str) -> Result<()> {
    let args = [
        hood_bin.as_os_str(),
        OsStr::new(action),
        OsStr::new("--apt"),
    ];
    let Some(helper) = crate::install::elevation_for(&args) else {
        bail!("run hood {action} --apt as root after su -");
    };
    let status = Command::new(&helper)
        .args(args)
        .status()
        .with_context(|| format!("run {}", helper.display()))?;
    if !status.success() {
        bail!(
            "{} failed ({status}); run hood {action} --apt from a root shell",
            helper.display()
        );
    }
    Ok(())
}

/// Install or refresh root's copy of `hood_bin`, and return its path.
pub(crate) fn install_root_copy(hood_bin: &Path) -> Result<PathBuf> {
    let paths = Paths::under(Path::new("/"));
    copy_hood(&paths, hood_bin)?;
    Ok(paths.hood())
}

/// Remove root's copy of hood once neither apt nor root's wrappers run it.
pub(crate) fn prune_root_copy() -> Result<()> {
    let paths = Paths::under(Path::new("/"));
    prune_copy(&paths, crate::install::root_wrappers_run(&paths.hood()))
}

fn prune_copy(paths: &Paths, wrappers_run_it: bool) -> Result<()> {
    if wrappers_run_it || paths.hook().exists() {
        return Ok(());
    }
    remove_if_present(&paths.hood())?;
    // Only once empty: anything else in it is not hood's.
    drop(fs::remove_dir(&paths.lib));
    Ok(())
}

fn remove_if_present(file: &Path) -> Result<()> {
    match fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", file.display()))
        }
        _ => Ok(()),
    }
}

fn create_dir(dir: &Path, mode: u32) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))
}

fn copy_hood(paths: &Paths, hood_bin: &Path) -> Result<()> {
    create_dir(&paths.lib, 0o755)?;
    let binary = fs::read(hood_bin).with_context(|| format!("read {}", hood_bin.display()))?;
    write_atomic(&paths.hood(), &binary, 0o755)
}

/// Install root's copy of `hood_bin` and the script, but do not turn them on.
fn install_files(paths: &Paths, hood_bin: &Path) -> Result<()> {
    create_dir(&paths.state, 0o700)?;
    copy_hood(paths, hood_bin)?;
    write_atomic(&paths.hook(), HOOK.as_bytes(), 0o755)
}

/// Remove every part of the hook, the configuration first. Root's copy of hood
/// stays if root's wrappers run it.
fn remove_files(paths: &Paths, wrappers_run_hood: bool) -> Result<()> {
    remove_if_present(&paths.conf)?;
    remove_if_present(&paths.hook())?;
    prune_copy(paths, wrappers_run_hood)?;
    match fs::remove_dir_all(&paths.state) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", paths.state.display()))
        }
        _ => Ok(()),
    }
}

/// Write `path` so that apt, which may be running, meets the old file or the
/// new one and never part of either.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let write = || -> std::io::Result<()> {
        let mut staged = tempfile::Builder::new()
            // apt skips hidden files in apt.conf.d.
            .prefix(".hood-")
            .tempfile_in(path.parent().unwrap_or_else(|| Path::new("/")))?;
        staged.write_all(bytes)?;
        let file = staged.as_file();
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        staged.persist(path)?;
        Ok(())
    };
    write().with_context(|| format!("write {}", path.display()))
}

/// Whether two files hold the same bytes.
fn same_bytes(a: &Path, b: &Path) -> std::io::Result<bool> {
    Ok(fs::metadata(a)?.len() == fs::metadata(b)?.len() && fs::read(a)? == fs::read(b)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn installs_and_removes_only_its_own_files() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::under(root.path());
        let bin = root.path().join("built-hood");
        fs::write(&bin, b"binary").unwrap();
        install_files(&paths, &bin).unwrap();
        assert_eq!(fs::read(paths.hood()).unwrap(), b"binary");
        assert_eq!((mode(&paths.hood()), mode(&paths.hook())), (0o755, 0o755));
        assert_eq!(mode(&paths.state), 0o700);
        assert!(
            !paths.conf.exists(),
            "installing the files turns nothing on"
        );
        assert!(same_bytes(&bin, &paths.hood()).unwrap());

        // Again, as an upgrade does.
        fs::write(&bin, b"newer!").unwrap();
        assert!(!same_bytes(&bin, &paths.hood()).unwrap());
        install_files(&paths, &bin).unwrap();
        assert_eq!(fs::read(paths.hood()).unwrap(), b"newer!");

        fs::create_dir_all(paths.conf.parent().unwrap()).unwrap();
        write_atomic(&paths.conf, CONF.as_bytes(), 0o644).unwrap();
        let neighbor = paths.conf.with_file_name("50other");
        let theirs = paths.lib.join("not-hoods");
        fs::write(&neighbor, b"").unwrap();
        fs::write(&theirs, b"").unwrap();
        // While the hook is installed, it keeps the copy.
        prune_copy(&paths, false).unwrap();
        assert!(paths.hood().exists());
        // Without it, root's wrappers still may.
        remove_files(&paths, true).unwrap();
        assert!(!paths.hook().exists() && paths.hood().exists());
        remove_files(&paths, false).unwrap();
        assert!(!paths.conf.exists() && !paths.hood().exists() && !paths.state.exists());
        assert!(neighbor.exists() && theirs.exists());
        // Nothing left to remove is not an error.
        remove_files(&paths, false).unwrap();
    }

    #[test]
    fn script_and_configuration_name_the_paths_installed() {
        let paths = Paths::under(Path::new("/"));
        assert!(CONF.contains(paths.hook().to_str().unwrap()));
        assert!(HOOK.contains(paths.hood().to_str().unwrap()));
        assert!(HOOK.contains(&format!("state={}\n", paths.state.display())));
        assert!(HOOK.contains(paths.conf.to_str().unwrap()));
    }

    /// The hook as apt runs it, in a directory of its own, around a stand-in
    /// for hood.
    #[cfg(target_os = "linux")]
    struct Rig {
        root: tempfile::TempDir,
        paths: Paths,
    }

    #[cfg(target_os = "linux")]
    impl Rig {
        /// `None` where there is no apt to run the hook, nor its coreutils.
        fn new(hood: &str) -> Option<Self> {
            if !has_apt() {
                eprintln!("skipped: no apt here");
                return None;
            }
            let root = tempfile::tempdir().unwrap();
            let paths = Paths::under(root.path());
            let bin = root.path().join("built-hood");
            fs::write(&bin, format!("#!/bin/sh\n{hood}\n")).unwrap();
            install_files(&paths, &bin).unwrap();
            let script = HOOK
                .replace("/usr/local/lib/hood", paths.lib.to_str().unwrap())
                .replace("/var/lib/hood", paths.state.to_str().unwrap());
            write_atomic(&paths.hook(), script.as_bytes(), 0o755).unwrap();
            Some(Self { root, paths })
        }

        /// Run the command apt reads out of [`CONF`], as apt runs it; whether
        /// apt goes on, and what the hook printed.
        fn apt(&self, packages: &str, env: &[(&str, &str)]) -> (bool, String) {
            use std::process::Stdio;
            let conf = self.root.path().join("apt.conf");
            let lib = self.paths.lib.to_str().unwrap();
            fs::write(&conf, CONF.replace("/usr/local/lib/hood", lib)).unwrap();
            let read = Command::new("apt-config")
                .args(["dump", "--format", "%v%n", "DPkg::Pre-Install-Pkgs"])
                .env("APT_CONFIG", &conf)
                .output()
                .unwrap();
            assert!(read.status.success(), "{read:?}");
            // One command to a line, this machine's own hooks among them.
            let read = String::from_utf8(read.stdout).unwrap();
            let Some(hook) = read.lines().find(|command| command.contains(lib)) else {
                panic!("apt did not read the hook: {read}");
            };
            let mut apt = Command::new("/bin/sh")
                .args(["-c", hook])
                .envs(env.iter().copied())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // A hook that never reads leaves a closed pipe; apt ignores that too.
            drop(apt.stdin.take().unwrap().write_all(packages.as_bytes()));
            let output = apt.wait_with_output().unwrap();
            let printed = [output.stdout, output.stderr].concat();
            (
                output.status.success(),
                String::from_utf8_lossy(&printed).into_owned(),
            )
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_block_stops_apt() {
        for (hood, goes_on, says) in [
            ("exit 0", true, ""),
            ("[ $1 = rules ] || exit 77", false, "HOOD_BYPASS=3"),
            ("exit 70", true, "could not check"),
            ("kill -SEGV $$", true, "could not check"),
            ("exit 124", true, "took too long"),
        ] {
            let Some(rig) = Rig::new(hood) else { return };
            let (went_on, printed) = rig.apt("/a.deb\n", &[]);
            assert_eq!(went_on, goes_on, "{hood}: {printed}");
            assert!(printed.contains(says), "{hood}: {printed}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_or_damaged_hook_does_not_stop_apt() {
        let Some(rig) = Rig::new("exit 77") else {
            return;
        };
        assert!(!rig.apt("/a.deb\n", &[]).0, "the rig blocks when intact");
        // More than a pipe holds, so a hook that reads nothing is noticed.
        let many = "/var/cache/apt/archives/package.deb\n".repeat(4000);
        fs::write(rig.paths.hood(), b"\x7fELF, but not really").unwrap();
        assert!(rig.apt(&many, &[]).0, "corrupt hood");
        fs::remove_file(rig.paths.hood()).unwrap();
        assert!(rig.apt(&many, &[]).0, "no hood");
        fs::write(rig.paths.hook(), b"#!/bin/sh\nif then ((\n").unwrap();
        assert!(rig.apt(&many, &[]).0, "corrupt script");
        fs::remove_file(rig.paths.hook()).unwrap();
        assert!(rig.apt(&many, &[]).0, "no script");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hood_gets_every_package_and_none_of_the_callers_environment() {
        let Some(rig) = Rig::new(r#"echo "ran: $*"; [ "$1" = rules ] || cat; env"#) else {
            return;
        };
        let env = [
            ("HOME", "/home/mallory"),
            ("XDG_DATA_HOME", "/home/mallory/data"),
            ("CLEAVE_TRAITS_DIR", "/home/mallory/traits"),
            ("SCAN_MODELS_DIR", "/home/mallory/models"),
            ("LD_PRELOAD_X", "/home/mallory/x.so"),
            ("HOOD_LOCAL", "1"),
            ("HOOD_BYPASS", "2"),
        ];
        let (went_on, printed) = rig.apt("/one.deb\n/two words.deb\n", &env);
        assert!(went_on, "{printed}");
        assert!(
            printed
                .contains("ran: scan --time-limit 610 --files-from -\n/one.deb\n/two words.deb\n"),
            "{printed}"
        );
        assert!(!printed.contains("mallory"), "{printed}");
        for kept in ["HOOD_LOCAL=1", "HOOD_BYPASS=2", "HOOD_NO_UPDATE=1"] {
            assert!(printed.contains(kept), "{kept}: {printed}");
        }
        let home = format!("HOME={}\n", rig.paths.state.display());
        assert!(printed.contains(&home), "{printed}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rules_update_at_most_once_a_day_and_their_failure_does_not_stop_the_scan() {
        let Some(rig) = Rig::new(r#"echo "ran: $*"; [ "$1" != rules ]"#) else {
            return;
        };
        let (went_on, first) = rig.apt("/a.deb\n", &[]);
        assert!(went_on && first.contains("ran: rules update"), "{first}");
        assert!(first.contains("could not update its rules"), "{first}");
        assert!(first.contains("ran: scan"), "{first}");
        let (_, second) = rig.apt("/a.deb\n", &[]);
        assert!(!second.contains("ran: rules"), "{second}");
        assert!(second.contains("ran: scan"), "{second}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_to_install_and_the_full_bypass_run_no_hood() {
        let Some(rig) = Rig::new("echo ran; exit 77") else {
            return;
        };
        assert_eq!(rig.apt("", &[]), (true, String::new()));
        let (went_on, printed) = rig.apt("/a.deb\n", &[("HOOD_BYPASS", "3")]);
        assert!(went_on && !printed.contains("ran"), "{printed}");
        assert!(printed.contains("not checked"), "{printed}");
    }
}
