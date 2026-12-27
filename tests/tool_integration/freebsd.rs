//! FreeBSD's `pkg`, run in CI's FreeBSD VM as root.

use std::ffi::OsStr;
use std::fs;

use anyhow::{Context, Result};

use crate::{
    Invocation, Payload, TOOL_MARKER, TestOrigin, ToolHarness, find_file, helper, is_root, skip,
    tool_binary,
};

pub(crate) const TOOLS: &[&str] = &["pkg"];

const MANIFEST: &str = r#"name: hoodfix
origin: misc/hoodfix
version: "1.0.0"
comment: "hood integration fixture"
desc: "hood integration fixture"
maintainer: "hood@example.invalid"
www: "https://example.invalid"
prefix: "/usr/local"
"#;

/// `pkg install` fetches from a fixture repository and installs into a temp root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pkg_installs_package_through_hood() -> Result<()> {
    if !cfg!(target_os = "freebsd") {
        return Ok(());
    }
    let Some(binary) = tool_binary("pkg")? else {
        return Ok(());
    };
    if !is_root() {
        skip::<()>("pkg", "requires root")?;
        return Ok(());
    }
    let harness = ToolHarness::new(&binary)?;
    let work = harness.dir("pkg-fixture");
    let repo = work.join("repo");
    let all = repo.join("All");
    fs::create_dir_all(&all)?;
    let stage = work.join("stage");
    fs::create_dir_all(stage.join("usr/local"))?;
    fs::write(stage.join("usr/local/hoodfix"), TOOL_MARKER)?;
    let plist = work.join("plist");
    fs::write(&plist, "hoodfix\n")?;
    let manifest = work.join("manifest.ucl");
    fs::write(&manifest, MANIFEST)?;
    helper(
        "pkg",
        &[
            OsStr::new("create"),
            OsStr::new("-M"),
            manifest.as_os_str(),
            OsStr::new("-r"),
            stage.as_os_str(),
            OsStr::new("-p"),
            plist.as_os_str(),
            OsStr::new("-o"),
            all.as_os_str(),
        ],
        &work,
    )
    .await?;
    helper("pkg", &[OsStr::new("repo"), repo.as_os_str()], &work).await?;
    let built = find_file(&all, &|name| name.starts_with("hoodfix-1.0.0"))
        .context("pkg create wrote no package")?;
    let package = fs::read(&built)?;
    let origin = TestOrigin::spawn().await?;
    origin.add_dir("/repo", &repo)?;
    let url = format!("{}/repo", origin.url());
    let package_url = format!("{url}/All/hoodfix-1.0.0");
    harness
        .exercise(
            "pkg",
            &binary,
            |dir| {
                let repos = dir.join("repos");
                fs::create_dir_all(&repos)?;
                fs::create_dir_all(dir.join("db"))?;
                let root = dir.join("root");
                fs::create_dir(&root)?;
                fs::write(
                    repos.join("hoodfix.conf"),
                    format!(
                        "hoodfix: {{ url: \"{url}\", signature_type: \"none\", mirror_type: \"none\", enabled: yes }}\n"
                    ),
                )?;
                Ok(Invocation::new(dir)
                    .arg("--rootdir")
                    .arg(root)
                    .args(["install", "-y", "-r", "hoodfix", "hoodfix"])
                    .env("REPOS_DIR", repos)
                    .env("PKG_CACHEDIR", dir.join("cache"))
                    .env("PKG_DBDIR", dir.join("db"))
                    .env("ASSUME_ALWAYS_YES", "yes"))
            },
            Payload {
                bytes: &package,
                url: &package_url,
            },
            |run| run.dir.join("root/usr/local/hoodfix").is_file(),
        )
        .await?;
    Ok(())
}
