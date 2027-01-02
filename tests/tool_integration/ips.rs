//! IPS installs on `OmniOS` from a loopback depot into a disposable image.

use std::ffi::OsStr;
use std::fs;
use std::net::TcpListener;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpStream;
use tokio::process::Command;

use crate::{Invocation, Payload, TOOL_MARKER, ToolHarness, find_file, helper, tool_binary};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ips_installs_package_through_hood() -> Result<()> {
    if !cfg!(target_os = "illumos") {
        return Ok(());
    }
    let Some(binary) = tool_binary("pkg")? else {
        return Ok(());
    };
    let harness = ToolHarness::new(&binary)?;
    let work = harness.dir("ips-fixture");
    fs::create_dir(&work)?;
    fs::write(work.join("hoodfix"), TOOL_MARKER)?;
    fs::write(
        work.join("manifest.p5m"),
        "set name=pkg.fmri value=pkg://hoodtest/hoodfix@1.0\n\
         set name=pkg.summary value=\"Hood integration fixture\"\n\
         file hoodfix path=hoodfix owner=root group=bin mode=0444\n",
    )?;
    for (program, args) in [
        ("pkgrepo", &["create", "repo"][..]),
        ("pkgrepo", &["add-publisher", "-s", "repo", "hoodtest"]),
        (
            "pkgsend",
            &["-s", "repo", "publish", "-d", ".", "manifest.p5m"],
        ),
    ] {
        let args: Vec<_> = args.iter().map(OsStr::new).collect();
        helper(program, &args, &work).await?;
    }
    let blob = find_file(&work.join("repo/publisher/hoodtest/file"), &|_| true)
        .context("IPS repository has no package payload")?;
    let name = blob.file_name().context("IPS payload has no name")?;
    let package = fs::read(&blob)?;

    let socket = TcpListener::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    let port = addr.port().to_string();
    drop(socket);
    // The depot resolves a relative -d against its pkg_root, which is /, not
    // against its working directory, and creates an empty repository there.
    let _depot = Command::new("/usr/lib/pkg.depotd")
        .args(["-a", "127.0.0.1", "-p", &port, "-d"])
        .arg(work.join("repo"))
        .env("PKGDEPOT_CONTROLLER", "1")
        .current_dir(&work)
        .kill_on_drop(true)
        .spawn()
        .context("start IPS depot")?;
    tokio::time::timeout(Duration::from_secs(15), async {
        while TcpStream::connect(addr).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("wait for IPS depot")?;
    let publisher = format!("hoodtest=http://{addr}");
    harness
        .exercise(
            "pkg",
            &binary,
            |dir| {
                let image = dir.join("image");
                let output = std::process::Command::new(&binary)
                    .args(["image-create", "--no-refresh", "-p", &publisher])
                    .arg(&image)
                    .output()?;
                anyhow::ensure!(
                    output.status.success(),
                    "create IPS image: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                Ok(Invocation::new(dir)
                    .arg("-R")
                    .arg(image)
                    .args(["install", "hoodfix"]))
            },
            Payload {
                bytes: &package,
                url: &name.to_string_lossy(),
            },
            |run| run.dir.join("image/hoodfix").is_file(),
        )
        .await?;
    Ok(())
}
