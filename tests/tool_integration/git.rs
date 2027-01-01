//! git over HTTP. That a hostile repository is withheld is proved in
//! `git_fetch_e2e`; here, that `hood git` puts real git behind the proxy.

use std::ffi::OsStr;
use std::fs;

use anyhow::Result;

use crate::{Invocation, ToolHarness, assert_success, git_server, helper, tool_binary};

pub(crate) const TOOLS: &[&str] = &["git"];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_clones_through_hood_and_runs_untouched_otherwise() -> Result<()> {
    let Some(git) = tool_binary("git")? else {
        return Ok(());
    };
    let harness = ToolHarness::new(&git)?;
    let work = harness.dir("git");
    fs::create_dir_all(&work)?;
    let url = format!("http://{}", git_server::serve(work.clone()).await?);
    let run = |args: Vec<String>| {
        let work = work.clone();
        async move {
            let config = ["-c", "user.name=t", "-c", "user.email=t@example.com"];
            let args = args.iter().map(String::as_str);
            let args = config.into_iter().chain(args).map(OsStr::new);
            let args = args.collect::<Vec<_>>();
            helper("git", &args, &work).await
        }
    };
    let run = |line: &str| run(line.split(' ').map(str::to_owned).collect());
    for name in ["library", "project"] {
        run(&format!("init -q {name}")).await?;
        fs::write(work.join(name).join("file"), name)?;
        run(&format!("-C {name} add .")).await?;
        run(&format!("-C {name} commit -q -m x")).await?;
    }
    run(&format!("-C project submodule add -q {url}/library sub")).await?;
    run("-C project commit -q -m submodule").await?;

    let hood = |line: String| {
        let args = line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let invocation = Invocation::new(&work)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        let harness = &harness;
        async move { harness.hood("git", &invocation, &harness.no_assets).await }
    };

    // A submodule is cloned by a git that git runs, which must be proxied too.
    let clone = format!("clone -q --recurse-submodules {url}/project clone");
    let (output, _) = hood(clone).await?;
    assert_success("git", &output);
    assert_eq!(fs::read_to_string(work.join("clone/sub/file"))?, "library");
    for name in ["project", "library"] {
        let judged = format!("url={url}/{name}");
        let stderr = strip_ansi(&output.stderr);
        let found = stderr
            .lines()
            .any(|line| line.contains("local analyzer unavailable") && line.contains(&judged));
        assert!(found, "{name} was not scanned:\n{stderr}");
    }

    let (output, _) = hood("-C clone fetch".to_owned()).await?;
    assert_success("git", &output);
    assert!(
        !output.stderr.contains("analyzer"),
        "a fetch of nothing was scanned:\n{}",
        output.stderr
    );

    let (output, _) = hood("-C clone status --short".to_owned()).await?;
    assert!(output.status.success(), "{}", output.stderr);
    assert_eq!(output.stderr, "", "a local command was proxied");

    // A server only the user's own settings can reach stays reachable.
    run("-C clone config http.sslVerify false").await?;
    let (output, _) = hood("-C clone fetch".to_owned()).await?;
    assert!(output.status.success(), "{}", output.stderr);
    let notice =
        "hood: git downloads are not scanned: git is configured with its own http.sslverify";
    assert!(output.stderr.contains(notice), "{}", output.stderr);
    Ok(())
}

/// Called as its shim, hood becomes the real git for a local command.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_git_shim_becomes_git() -> Result<()> {
    let Some(git) = tool_binary("git")? else {
        return Ok(());
    };
    let shims = tempfile::tempdir()?;
    let shim = shims.path().join("git");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_hood"), &shim)?;
    let harness = ToolHarness::new(&git)?;
    let invocation = Invocation::new(shims.path()).args(["--version"]);
    let (direct, _) = harness.direct(&git, &invocation).await?;
    let (shimmed, _) = harness.direct(&shim, &invocation).await?;
    assert!(shimmed.status.success(), "{}", shimmed.stderr);
    assert_eq!(shimmed.stdout, direct.stdout);
    assert_eq!(shimmed.stderr, "");
    Ok(())
}

/// `text` without the color codes of hood's log.
fn strip_ansi(text: &str) -> String {
    let mut plain = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\u{1b}') {
        plain.push_str(before);
        rest = after.split_once('m').map_or("", |(_, rest)| rest);
    }
    plain + rest
}
