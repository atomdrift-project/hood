//! libzypp uses an OpenSSL CA directory configured in each remote URL.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

use super::{ChildEnv, Tool};

/// Refreshing services can rewrite repository definitions. Let zypper handle
/// that operation against the live definitions rather than a temporary copy.
pub(super) fn refreshes_services(args: &[OsString]) -> bool {
    let (command, _) = global_options(args);
    let Some((verb, options)) = args.get(command..).and_then(<[_]>::split_first) else {
        return false;
    };
    matches!(verb.to_str(), Some("refresh" | "ref"))
        && options.iter().take_while(|arg| *arg != "--").any(|arg| {
            let arg = arg.to_string_lossy();
            arg == "--services"
                || arg
                    .strip_prefix('-')
                    .is_some_and(|flags| !flags.starts_with('-') && flags.contains('s'))
        })
}

/// Export the repositories zypper actually sees, including those selected by
/// its global options. Preserve their aliases and settings in a temporary
/// repos.d so the child can verify the proxy without editing persistent repos.
pub(super) async fn args(
    binary: &Path,
    env: &ChildEnv,
    mut args: Vec<OsString>,
) -> Result<Vec<OsString>> {
    let (global_end, export_args) = global_options(&args);
    let ca_pem = env.ca_pem_path();
    let scratch = ca_pem.parent().context("locate hood's CA directory")?;
    let repos = tempfile::tempdir_in(scratch).context("create zypper repository directory")?;
    let exported = repos.path().join("hood.repo");
    fs::write(&exported, []).context("create zypper repository export")?;
    let status = Command::new(binary)
        .args(export_args)
        .args(["--non-interactive", "--no-refresh", "repos", "--export"])
        .arg(&exported)
        .envs(env.vars_for(Tool::Zypper))
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
        .context("export zypper repositories")?;
    ensure!(
        status.success(),
        "zypper repository export failed ({status})"
    );

    // Keep the repos alive with the CA for the duration of the child.
    let overlay = repos.keep();
    let repo_file = overlay.join("hood.repo");
    let content = fs::read_to_string(&repo_file).context("read zypper repository export")?;
    let needs_ca = content.contains("https://")
        || content.contains("http://")
        || args.iter().any(|arg| {
            let arg = arg.to_string_lossy();
            arg.contains("https://") || arg.contains("http://")
        });
    let ca_dir = scratch.join("zypp-certs");
    if needs_ca {
        create_ca_dir(ca_pem, &ca_dir).await?;
    }
    let ca = ca_dir
        .to_str()
        .context("zypper CA directory is not UTF-8")?;
    let encoded_ca: String = url::form_urlencoded::byte_serialize(ca.as_bytes()).collect();
    fs::write(&repo_file, rewrite_repo(&content, &encoded_ca))
        .context("write zypper repository overlay")?;

    for arg in &mut args {
        if let Some(text) = arg.to_str() {
            if let Some((option, uri)) = text.split_once('=')
                && matches!(option, "--plus-repo" | "-p" | "--from" | "--repo")
            {
                *arg = format!("{option}={}", rewrite_url(uri, &encoded_ca)).into();
            } else if let Some(uri) = text.strip_prefix("-p")
                && let Cow::Owned(rewritten) = rewrite_url(uri, &encoded_ca)
            {
                *arg = format!("-p{rewritten}").into();
            } else if let Cow::Owned(rewritten) = rewrite_url(text, &encoded_ca) {
                *arg = rewritten.into();
            }
        }
    }
    args.splice(
        ..0,
        [OsString::from("--reposd-dir"), overlay.into_os_string()],
    );
    // Replace the caller's repo directory option so it cannot supersede the
    // overlay. Only global options can name a repository directory.
    let mut options = args.drain(2..global_end + 2).peekable();
    let mut preserved = Vec::new();
    while let Some(arg) = options.next() {
        match arg.to_str() {
            Some("--reposd-dir" | "-D") => {
                options.next();
            }
            Some(text) if text.starts_with("--reposd-dir=") || text.starts_with("-D") => {}
            _ => preserved.push(arg),
        }
    }
    drop(options);
    args.splice(2..2, preserved);
    Ok(args)
}

/// Keep the global settings that determine repository selection. Temporary
/// repositories supplied on the command line are rewritten separately.
fn global_options(args: &[OsString]) -> (usize, Vec<&OsStr>) {
    let mut export = Vec::new();
    let mut iter = args.iter().enumerate();
    while let Some((index, arg)) = iter.next() {
        let Some(text) = arg.to_str() else {
            return (index, export);
        };
        if text == "--" || !text.starts_with('-') {
            return (index, export);
        }
        if matches!(text, "--plus-repo" | "-p" | "--plus-content") {
            iter.next();
            continue;
        }
        if text.starts_with("--plus-repo=")
            || text.starts_with("-p")
            || text.starts_with("--plus-content=")
        {
            continue;
        }
        export.push(arg.as_os_str());
        if matches!(
            text,
            "--root"
                | "-R"
                | "--installroot"
                | "--reposd-dir"
                | "-D"
                | "--servicesd-dir"
                | "--cache-dir"
                | "-C"
                | "--raw-cache-dir"
                | "--solv-cache-dir"
                | "--pkg-cache-dir"
                | "--config"
                | "-c"
                | "--releasever"
                | "--userdata"
        ) && let Some((_, value)) = iter.next()
        {
            export.push(value.as_os_str());
        }
    }
    (args.len(), export)
}

async fn create_ca_dir(pem: &Path, dir: &Path) -> Result<()> {
    fs::create_dir(dir).context("create zypper CA directory")?;
    let output = Command::new("/usr/bin/openssl")
        .args(["x509", "-subject_hash", "-noout", "-in"])
        .arg(pem)
        .kill_on_drop(true)
        .output()
        .await
        .context("run openssl for zypper's CA directory")?;
    let stdout = std::str::from_utf8(&output.stdout).context("read openssl subject hash")?;
    let hash = stdout.trim();
    ensure!(
        output.status.success() && hash.len() == 8 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "could not hash hood's CA for zypper"
    );
    fs::copy(pem, dir.join(format!("{hash}.0"))).context("copy CA into zypper directory")?;
    Ok(())
}

fn rewrite_repo(repo: &str, ca: &str) -> String {
    let mut rewritten = String::with_capacity(repo.len());
    for line in repo.lines() {
        if let Some((key, value)) = line.split_once('=')
            && matches!(key.trim(), "baseurl" | "mirrorlist" | "metalink" | "gpgkey")
        {
            rewritten.push_str(key);
            rewritten.push('=');
            for (index, url) in value.split_whitespace().enumerate() {
                if index != 0 {
                    rewritten.push(' ');
                }
                rewritten.push_str(&rewrite_url(url, ca));
            }
        } else {
            rewritten.push_str(line);
        }
        rewritten.push('\n');
    }
    rewritten
}

fn rewrite_url<'a>(uri: &'a str, ca: &str) -> Cow<'a, str> {
    if !uri.starts_with("https://") && !uri.starts_with("http://") {
        return Cow::Borrowed(uri);
    }
    let (uri, fragment) = uri.split_once('#').unwrap_or((uri, ""));
    let (base, query) = uri.split_once('?').unwrap_or((uri, ""));
    let mut params: Vec<_> = query
        .split('&')
        .filter(|part| {
            let key = url::form_urlencoded::parse(part.as_bytes())
                .next()
                .map_or(Cow::Borrowed(""), |(key, _)| key);
            !matches!(
                key.as_ref(),
                "" | "ssl_capath" | "proxy" | "proxyport" | "proxyuser" | "proxypass"
            )
        })
        .collect();
    let capath = format!("ssl_capath={ca}");
    params.push(&capath);
    let mut rewritten = base.to_owned();
    if !params.is_empty() {
        rewritten.push('?');
        rewritten.push_str(&params.join("&"));
    }
    if !fragment.is_empty() {
        rewritten.push('#');
        rewritten.push_str(fragment);
    }
    Cow::Owned(rewritten)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_overlay_keeps_signing_and_replaces_transport_settings() {
        let original = "[test]\ngpgcheck=1\nbaseurl=https://repo.invalid/$releasever?token=a%2Bb&%70roxy=_none_&ssl_verify=yes\ngpgkey=https://repo.invalid/key file:///local/key\n";
        assert_eq!(
            rewrite_repo(original, "%2Ftmp%2Fhood"),
            "[test]\ngpgcheck=1\nbaseurl=https://repo.invalid/$releasever?token=a%2Bb&ssl_verify=yes&ssl_capath=%2Ftmp%2Fhood\ngpgkey=https://repo.invalid/key?ssl_capath=%2Ftmp%2Fhood file:///local/key\n"
        );
    }

    #[test]
    fn export_keeps_root_and_repo_dir_but_omits_temporary_repos() {
        let args = [
            "--root",
            "/tmp/root",
            "-D",
            "/tmp/repos",
            "-p",
            "https://extra.invalid",
            "--plus-content=extra",
            "install",
            "fixture",
        ]
        .map(OsString::from);
        let (end, export) = global_options(&args);
        assert_eq!(end, 7);
        assert_eq!(export, ["--root", "/tmp/root", "-D", "/tmp/repos"]);
    }
}
