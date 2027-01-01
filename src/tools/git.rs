//! git: which of its commands fetch, and when hood must stay out of the way.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command;

use super::resolve_real_binary;

/// Options before the verb that take the next argument as their value.
const VALUE_OPTIONS: [&str; 7] = [
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--attr-source",
];

/// Where the verb is in `args`, after git's own options; their number if there
/// is none.
fn verb_at(args: &[OsString]) -> usize {
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        if VALUE_OPTIONS.iter().any(|option| arg == option) {
            at += 1;
        } else if !arg.as_encoded_bytes().starts_with(b"-") {
            break;
        }
        at += 1;
    }
    at.min(args.len())
}

/// Whether a command downloads objects to check out. Not seen: an alias for one
/// that does, and a partial clone fetching files a later checkout needs.
pub(super) fn fetches(args: &[OsString]) -> bool {
    let Some((verb, rest)) = args[verb_at(args)..].split_first() else {
        return false;
    };
    let has = |wanted: &[&str]| rest.iter().any(|arg| wanted.iter().any(|want| arg == want));
    match verb.to_str() {
        Some("clone" | "fetch" | "pull") => true,
        Some("submodule") => has(&["add", "update"]),
        Some("subtree") => has(&["add", "pull"]),
        Some("remote") => has(&["update"]) || (has(&["add"]) && has(&["-f", "--fetch"])),
        Some("lfs") => has(&["clone", "fetch", "pull"]),
        _ => false,
    }
}

/// Whether this git runs for a command already behind hood, whose proxy and CA
/// it inherits. The CA file goes when that hood does.
pub(super) fn behind_hood() -> bool {
    std::env::var_os("GIT_SSL_CAINFO").is_some_and(|ca| {
        let ca = Path::new(&ca);
        ca.file_name() == Some(OsStr::new(super::env::CA_FILE)) && ca.is_file()
    })
}

/// Why git's downloads cannot go through hood: it is configured to reach a
/// server in a way that hood, connecting in its place, would not.
pub(super) fn unscanned_reason(args: &[OsString], shim_dir: Option<&Path>) -> Option<String> {
    const SETTINGS: &str =
        r"^(http\.(.*\.)?(proxy|sslcainfo|sslcapath|sslcert|sslverify)|remote\..*\.proxy)$";
    let output = Command::new(resolve_real_binary("git", shim_dir)?)
        .args(&args[..verb_at(args)])
        .args(["config", "--show-scope", "--get-regexp", SETTINGS])
        .output()
        .inspect_err(|error| tracing::debug!(%error, "could not read git's configuration"))
        .ok()?;
    let setting = own_transport(&String::from_utf8_lossy(&output.stdout))?;
    Some(format!("git is configured with its own {setting}"))
}

/// The first setting in `git config --show-scope --get-regexp` output that hood
/// cannot honor.
fn own_transport(config: &str) -> Option<String> {
    config.lines().find_map(|line| {
        let (scope, setting) = line.split_once('\t')?;
        let (key, value) = setting.split_once(' ').unwrap_or((setting, ""));
        let name = key.rsplit('.').next()?;
        let matters = match name {
            "sslverify" => ["false", "no", "off", "0"]
                .iter()
                .any(|no| value.eq_ignore_ascii_case(no)),
            // Git for Windows is installed with a CA bundle of its own.
            "sslcainfo" => scope != "system" && !value.is_empty(),
            _ => !value.is_empty(),
        };
        matters.then(|| key.to_owned())
    })
}

/// The commits at which the repository that a `submodule` command runs in, and
/// any submodule already there, will check out theirs.
#[must_use]
pub fn submodule_commits(args: &[OsString], shim_dir: Option<&Path>) -> Vec<String> {
    let (options, command) = args.split_at(verb_at(args));
    if command.first().is_none_or(|verb| verb != "submodule") {
        return Vec::new();
    }
    let Some(git) = resolve_real_binary("git", shim_dir) else {
        return Vec::new();
    };
    // Recursing lists what a submodule holds in place of its own commit.
    [&["--stage"][..], &["--stage", "--recurse-submodules"]]
        .iter()
        .filter_map(|flags| {
            Command::new(&git)
                .args(options)
                .arg("ls-files")
                .args(*flags)
                .args(["--", ":/"])
                .output()
                .inspect_err(|error| tracing::debug!(%error, "could not list submodules"))
                .ok()
        })
        .flat_map(|output| pinned(&String::from_utf8_lossy(&output.stdout)))
        .collect()
}

/// The submodules' commits in `git ls-files --stage` output.
fn pinned(index: &str) -> Vec<String> {
    index
        .lines()
        .filter_map(|line| line.strip_prefix("160000 ")?.split(' ').next())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<OsString> {
        line.split_whitespace().map(OsString::from).collect()
    }

    #[test]
    fn only_commands_that_download_objects_fetch() {
        for line in [
            "clone https://example.com/r",
            "-C /tmp/clone fetch",
            "-c core.pager=cat --no-pager pull --rebase",
            "--git-dir /r/.git fetch --all",
            "--git-dir=/r/.git fetch",
            "submodule update --init --recursive",
            "submodule --quiet add https://example.com/r",
            "subtree pull --prefix v https://example.com/r main",
            "remote update",
            "remote add -f up https://example.com/r",
            "lfs pull",
        ] {
            assert!(fetches(&args(line)), "{line}");
        }
        for line in [
            "",
            "--version",
            "-C",
            "status",
            "commit -m fetch",
            "checkout pull",
            "log clone",
            "-C fetch status",
            "-c clone.defaultRemoteName=fetch log",
            "push origin main",
            "submodule status",
            "remote add up https://example.com/r",
            "remote -v",
            "lfs status",
        ] {
            assert!(!fetches(&args(line)), "{line}");
        }
    }

    #[test]
    fn only_submodules_are_pinned() {
        let index = "100644 aaaa 0\tfile\n160000 bbbb 0\tsub\n100755 cccc 0\t160000 dddd\n";
        assert_eq!(pinned(index), ["bbbb"]);
    }

    #[test]
    fn a_transport_of_its_own_is_recognized() {
        for (config, want) in [
            ("", None),
            ("global\thttp.proxy http://corp:3128\n", Some("http.proxy")),
            ("global\thttp.proxy \n", None),
            (
                "local\thttp.https://git.corp/.sslcainfo /corp.pem\n",
                Some("http.https://git.corp/.sslcainfo"),
            ),
            ("system\thttp.sslcainfo C:/Git/ca-bundle.crt\n", None),
            ("global\thttp.sslverify true\n", None),
            ("global\thttp.sslverify false\n", Some("http.sslverify")),
            (
                "system\thttp.sslcainfo /ca\nlocal\tremote.origin.proxy socks5://h\n",
                Some("remote.origin.proxy"),
            ),
        ] {
            assert_eq!(own_transport(config).as_deref(), want, "{config:?}");
        }
    }
}
