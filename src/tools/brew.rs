//! Homebrew's taps: git checkouts of Ruby that brew runs.
//!
//! brew's git cannot be made to trust hood's CA, so hood cannot inspect a tap
//! on its way in; see [`Config::with_brew_clients`]. It inspects the checkout
//! instead, before brew loads it.
//!
//! [`Config::with_brew_clients`]: crate::proxy::Config::with_brew_clients

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

/// An installed tap.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tap {
    /// Its name as brew takes it: `user/repo`.
    pub name: String,
    /// Its checkout.
    pub path: PathBuf,
}

/// The taps installed under the Homebrew that `brew` runs, except Homebrew's
/// own. Those are reviewed, and tens of thousands of files.
///
/// # Errors
///
/// When brew does not say where it lives, or its taps cannot be listed.
pub async fn third_party_taps(brew: &Path) -> Result<Vec<Tap>> {
    let output = tokio::process::Command::new(brew)
        .arg("--repository")
        .output()
        .await
        .with_context(|| format!("run {}", brew.display()))?;
    ensure!(
        output.status.success(),
        "brew --repository: {}",
        output.status
    );
    let repository = String::from_utf8(output.stdout).context("brew --repository")?;
    let repository = Path::new(repository.trim_end());
    ensure!(
        repository.is_absolute(),
        "brew --repository named no directory: {}",
        repository.display()
    );
    taps_in(&repository.join("Library/Taps")).context("list taps")
}

fn taps_in(directory: &Path) -> std::io::Result<Vec<Tap>> {
    let mut taps = Vec::new();
    for user in directories(directory)? {
        if user.file_name().is_some_and(|name| name == "homebrew") {
            continue;
        }
        for path in directories(&user)? {
            if let (Some(user), Some(repo)) = (name_of(&user), name_of(&path)) {
                let repo = repo.strip_prefix("homebrew-").unwrap_or(repo);
                let name = format!("{user}/{repo}");
                taps.push(Tap { name, path });
            }
        }
    }
    taps.sort();
    Ok(taps)
}

fn name_of(path: &Path) -> Option<&str> {
    path.file_name()?.to_str()
}

/// The directories in `parent`, through symlinks: `brew tap` can be given one.
/// None when there is no `parent`, as before the first tap.
fn directories(parent: &Path) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(parent) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut found = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.is_dir() {
            found.push(path);
        }
    }
    Ok(found)
}

/// The third-party taps whose packages `args` names in full, as in
/// `brew install user/repo/package`. brew adds such a tap by itself.
#[must_use]
pub fn named_taps(args: &[OsString]) -> Vec<String> {
    let mut taps = Vec::new();
    for arg in args.iter().filter_map(|arg| arg.to_str()) {
        let &[user, repo, package] = arg.split('/').collect::<Vec<_>>().as_slice() else {
            continue;
        };
        // A path to a formula file can look the same.
        if user.is_empty() || user.starts_with(['-', '.', '~']) || repo.is_empty() {
            continue;
        }
        if package.is_empty() || Path::new(arg).exists() {
            continue;
        }
        let (user, repo) = (user.to_lowercase(), repo.to_lowercase());
        let repo = repo.strip_prefix("homebrew-").unwrap_or(&repo);
        let name = format!("{user}/{repo}");
        if user != "homebrew" && !taps.contains(&name) {
            taps.push(name);
        }
    }
    taps
}

/// Every file in a tap's checkout: a formula can load any of them, whatever it
/// is called. Git's own directory is left out, and symlinks are not followed
/// out of the checkout.
///
/// # Errors
///
/// When a directory cannot be read.
pub fn files(tap: &Tap) -> std::io::Result<Vec<PathBuf>> {
    let mut files = super::files(&tap.path, 0)?;
    files.retain(|file| {
        let inside = file.strip_prefix(&tap.path).unwrap_or(file);
        inside.components().all(|part| part.as_os_str() != ".git")
    });
    Ok(files)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn named(args: &[&str]) -> Vec<String> {
        named_taps(&args.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn only_full_names_outside_homebrew_name_a_tap() {
        assert_eq!(
            named(&["install", "--cask", "roypadina/tap/ntfybar"]),
            ["roypadina/tap"]
        );
        // brew ignores case and the repository's prefix.
        assert_eq!(
            named(&["install", "User/homebrew-Tools/a", "user/tools/b"]),
            ["user/tools"]
        );
        for arg in [
            "jq",
            "user/tap",
            "homebrew/core/jq",
            "Homebrew/cask/iterm2",
            "./Formula/jq.rb",
            "/tmp/jq.rb",
            "~/src/jq.rb",
            "--appdir=/a/b",
            "https://example.com/jq.rb",
            "src/tools/brew.rs",
        ] {
            assert!(named(&["install", arg]).is_empty(), "{arg}");
        }
    }

    #[test]
    fn taps_and_their_files_are_found() {
        let root = tempfile::tempdir().unwrap();
        for file in [
            "homebrew/homebrew-core/Formula/jq.rb",
            "user/homebrew-tap/Formula/a.rb",
            "user/homebrew-tap/cmd/brew-hello",
            "user/homebrew-tap/.git/config",
            "user/.DS_Store",
        ] {
            let path = root.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        let taps = taps_in(root.path()).unwrap();
        let tap = Tap {
            name: "user/tap".to_owned(),
            path: root.path().join("user/homebrew-tap"),
        };
        assert_eq!(taps, std::slice::from_ref(&tap));
        let mut found = files(&tap).unwrap();
        found.sort();
        assert_eq!(
            found,
            [
                tap.path.join("Formula/a.rb"),
                tap.path.join("cmd/brew-hello")
            ]
        );
        assert!(taps_in(&root.path().join("absent")).unwrap().is_empty());
    }
}
