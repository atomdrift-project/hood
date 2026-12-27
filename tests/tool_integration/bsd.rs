//! OpenBSD and NetBSD `pkg_add` against a local package and an isolated root.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::{
    Invocation, Payload, TOOL_MARKER, TestOrigin, ToolHarness, helper, is_root, skip, tool_binary,
};

pub(crate) const TOOLS: &[&str] = &["pkg_add"];
const FILENAME: &str = "hoodfix-1.0.tgz";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pkg_add_installs_package_through_hood() -> Result<()> {
    let openbsd = cfg!(target_os = "openbsd");
    if !openbsd && !cfg!(target_os = "netbsd") {
        return Ok(());
    }
    let Some(binary) = tool_binary("pkg_add")? else {
        return Ok(());
    };
    if !is_root() {
        skip::<()>("pkg_add", "requires root")?;
        return Ok(());
    }
    let harness = ToolHarness::new(&binary)?;
    let work = harness.dir("pkg-add-fixture");
    let prefix = if openbsd { "/usr/local" } else { "/usr/pkg" };
    let package = create_package(&work, prefix, openbsd).await?;
    let origin = TestOrigin::spawn().await?;
    let path = format!("/repo/{FILENAME}");
    origin.add_route(&path, "application/octet-stream", package.clone());
    origin.add_route(
        "/repo/",
        "text/html",
        format!("<a href=\"{FILENAME}\">{FILENAME}</a>\n").into_bytes(),
    );
    let url = format!("{}{path}", origin.url());
    let installed = format!("root{prefix}/hoodfix");
    harness
        .exercise(
            "pkg_add",
            &binary,
            |dir| {
                let root = dir.join("root");
                fs::create_dir_all(root.join(&prefix[1..]))?;
                let db = root.join("var/db/pkg");
                fs::create_dir_all(&db)?;
                let invocation = if openbsd {
                    Invocation::new(dir)
                        .args(["-I", "-D", "unsigned", "-B"])
                        .env("PKG_DBDIR", db)
                } else {
                    // NetBSD prepends its destination root to the configured DB.
                    Invocation::new(dir)
                        .args(["-I", "-P"])
                        .env("PKG_DBDIR", "/var/db/pkg")
                };
                Ok(invocation
                    .arg(root)
                    .arg(&url)
                    .env("PKG_PATH", format!("{}/repo/", origin.url()))
                    .env("TRUSTED_PKG_PATH", ""))
            },
            Payload {
                bytes: &package,
                url: &url,
            },
            |run| run.dir.join(&installed).is_file(),
        )
        .await?;
    Ok(())
}

async fn create_package(work: &Path, prefix: &str, openbsd: bool) -> Result<Vec<u8>> {
    let stage = work.join(&prefix[1..]);
    fs::create_dir_all(&stage)?;
    fs::write(stage.join("hoodfix"), TOOL_MARKER)?;
    fs::write(work.join("description"), "Hood integration fixture\n")?;
    fs::write(work.join("plist"), "hoodfix\n")?;
    let args: Vec<&OsStr> = if openbsd {
        let mut args = vec![OsStr::new("-B"), work.as_os_str()];
        args.extend(
            [
                "-p",
                prefix,
                "-d",
                "description",
                "-D",
                "COMMENT=Hood fixture",
                "-D",
                "FULLPKGPATH=misc/hoodfix",
                "-D",
                "PORTSDIR=/usr/ports",
                "-f",
                "plist",
                FILENAME,
            ]
            .into_iter()
            .map(OsStr::new),
        );
        args
    } else {
        vec![
            OsStr::new("-p"),
            stage.as_os_str(),
            OsStr::new("-I"),
            OsStr::new(prefix),
            OsStr::new("-c"),
            OsStr::new("description"),
            OsStr::new("-d"),
            OsStr::new("description"),
            OsStr::new("-f"),
            OsStr::new("plist"),
            OsStr::new(FILENAME),
        ]
    };
    helper("pkg_create", &args, work).await?;
    Ok(fs::read(work.join(FILENAME))?)
}
