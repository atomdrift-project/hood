//! Terraform and `OpenTofu` builds that cannot be told of hood's CA.
//!
//! On macOS and Windows, Go before 1.27 trusts only the system's certificates.
//! Downloads by such a build cannot be inspected on their way in, but `init`
//! and `get` only install: nothing runs until a later command. So hood judges
//! what they installed, and removes it if any of that is blocked.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// What is installed in the data directory, and how deep in it links are
/// followed: to a provider's `HOST/NAMESPACE/TYPE/VERSION/PLATFORM`, which the
/// user may keep in a cache shared between projects. Any deeper, and all in a
/// module, are whatever its author made them. Terraform before 0.14 has
/// `plugins` for `providers`.
const INSTALLED: [(&str, usize); 3] = [("providers", 5), ("plugins", 5), ("modules", 0)];

/// The data directory that a command installs into; `None` if the command does
/// anything else.
#[must_use]
pub fn data_dir(args: &[OsString]) -> Option<PathBuf> {
    let is_option = |arg: &&OsString| arg.as_encoded_bytes().starts_with(b"-");
    let verb = args.iter().find(|arg| !is_option(arg))?;
    // `-from-module` also copies a module to the working directory.
    let copies = args.iter().filter(is_option).any(|arg| {
        let option = arg.to_string_lossy();
        option.trim_start_matches('-').starts_with("from-module")
    });
    if copies || !(verb == "init" || verb == "get") {
        return None;
    }
    let directory = args
        .iter()
        .take_while(is_option)
        .find_map(|arg| arg.to_str()?.trim_start_matches('-').strip_prefix("chdir="))
        .unwrap_or_default();
    let data = std::env::var_os("TF_DATA_DIR").filter(|data| !data.is_empty());
    Some(Path::new(directory).join(data.unwrap_or_else(|| ".terraform".into())))
}

/// Every installed file, with the directory of `data` it is in.
///
/// # Errors
///
/// When a directory cannot be listed.
pub fn installed(data: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    for (name, links) in INSTALLED {
        let directory = data.join(name);
        if directory.is_dir() {
            let found = super::files(&directory, links)?;
            files.extend(found.into_iter().map(|file| (name.to_owned(), file)));
        }
    }
    Ok(files)
}

/// Remove everything installed, so that no command uses it. `init` installs it
/// anew. What a link leads to is not removed.
///
/// # Errors
///
/// When something cannot be removed.
pub fn remove(data: &Path) -> io::Result<()> {
    for (name, _) in INSTALLED {
        match std::fs::remove_dir_all(data.join(name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_commands_that_install_have_a_data_directory() {
        let data = |line: &str| {
            let args: Vec<OsString> = line.split(' ').map(OsString::from).collect();
            data_dir(&args)
        };
        if std::env::var_os("TF_DATA_DIR").is_none() {
            assert_eq!(data("init -upgrade"), Some(".terraform".into()));
            assert_eq!(data("get"), Some(".terraform".into()));
            let elsewhere = Path::new("prod").join(".terraform");
            assert_eq!(data("-chdir=prod init"), Some(elsewhere));
        }
        for line in [
            "plan",
            "providers mirror init",
            "init -from-module=x",
            "-help",
        ] {
            assert_eq!(data(line), None, "{line}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_cached_provider_is_found_but_only_its_link_removed() {
        use std::fs::{create_dir_all, write};
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let (data, cache) = (root.path().join("data"), root.path().join("cache"));
        let version = data.join("providers/host/namespace/type/1.0");
        let module = data.join("modules/m");
        for directory in [&version, &module, &cache] {
            create_dir_all(directory).unwrap();
        }
        write(cache.join("provider"), "x").unwrap();
        symlink(&cache, version.join("platform")).unwrap();
        // An archive can hold anything under the name of git's directory.
        create_dir_all(module.join(".git")).unwrap();
        write(module.join(".git/main.tf"), "x").unwrap();
        // Links that came with a package lead nowhere hood should go.
        symlink("/", cache.join("root")).unwrap();
        symlink("/", module.join("root")).unwrap();

        let mut files = installed(&data).unwrap();
        files.sort();
        let provider = version.join("platform/provider");
        assert_eq!(
            files,
            [
                ("modules".to_owned(), module.join(".git/main.tf")),
                ("providers".to_owned(), provider),
            ]
        );

        remove(&data).unwrap();
        assert!(installed(&data).unwrap().is_empty());
        assert!(cache.join("provider").exists());
        remove(&data).unwrap();
    }
}
