//! Debian's `apt` and `apt-get`. Every directory apt writes is the test's own,
//! so these run anywhere both exist, as root or not.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::{
    Invocation, Payload, TOOL_MARKER, TestOrigin, ToolHarness, assert_forwarded, assert_success,
    helper, path_binary, sha256_hex, skip, tool_binary,
};

pub(crate) const TOOLS: &[&str] = &["apt", "apt-get"];

const DEB: &str = "hoodfix_1.0.0_all.deb";

const CONTROL: &str = "Package: hoodfix
Version: 1.0.0
Architecture: all
Maintainer: hood <hood@example.invalid>
Description: hood integration fixture
";

/// Build the fixture package, and a flat repository's `Packages` index naming
/// it, under `work`. Returns the package.
async fn build_repo(work: &Path) -> Result<Vec<u8>> {
    let tree = work.join("tree");
    let docs = tree.join("usr/share/hoodfix");
    fs::create_dir_all(tree.join("DEBIAN"))?;
    fs::create_dir_all(&docs)?;
    fs::write(tree.join("DEBIAN/control"), CONTROL)?;
    fs::write(docs.join("README"), TOOL_MARKER)?;
    let repo = work.join("repo");
    fs::create_dir_all(&repo)?;
    let deb = repo.join(DEB);
    helper(
        "dpkg-deb",
        &[
            OsStr::new("--root-owner-group"),
            OsStr::new("--build"),
            tree.as_os_str(),
            deb.as_os_str(),
        ],
        work,
    )
    .await?;
    let package = fs::read(&deb)?;
    fs::write(
        repo.join("Packages"),
        format!(
            "{CONTROL}Filename: repo/{DEB}\nSize: {}\nSHA256: {}\n\n",
            package.len(),
            sha256_hex(&package),
        ),
    )?;
    Ok(package)
}

/// Options that confine apt to `state` and to the repository `origin` serves,
/// reached directly and trusted through `origin_ca`. Both of those are the
/// user's to set, and hood has to outrank them: were the proxy exemption to
/// survive, the download would go around hood unseen.
fn options(state: &Path, origin: &str, origin_ca: &Path) -> Result<Vec<OsString>> {
    fs::create_dir_all(state.join("lists/partial"))?;
    fs::create_dir_all(state.join("cache/archives/partial"))?;
    fs::write(state.join("status"), "")?;
    fs::write(
        state.join("sources.list"),
        format!("deb [trusted=yes] {origin} repo/\n"),
    )?;
    let conf = state.join("user.conf");
    fs::write(
        &conf,
        format!(
            r#"Dir::State "{state}";
Dir::State::status "{state}/status";
Dir::Cache "{state}/cache";
Dir::Etc::sourcelist "{state}/sources.list";
Dir::Etc::sourceparts "/dev/null";
Acquire::Languages "none";
Acquire::https::Proxy::127.0.0.1 "DIRECT";
Acquire::https::127.0.0.1::Proxy "DIRECT";
Acquire::https::127.0.0.1::CaInfo "{ca}";
Acquire::https::CaInfo "{ca}";
"#,
            state = state.display(),
            ca = origin_ca.display(),
        ),
    )?;
    Ok(vec![OsString::from("-c"), conf.into_os_string()])
}

/// `update` reads an HTTPS repository's index and `download` fetches a package
/// from it, both through hood.
///
/// hood's upstream verifier is given the origin's root through `SSL_CERT_FILE`,
/// which apt ignores.
async fn downloads_package(tool: &str) -> Result<()> {
    let Some(binary) = tool_binary(tool)? else {
        return Ok(());
    };
    if path_binary("dpkg-deb").is_none() {
        skip::<()>(tool, "dpkg-deb unavailable to build the fixture")?;
        return Ok(());
    }
    let harness = ToolHarness::new(&binary)?;
    let work = harness.dir("deb-fixture");
    let package = build_repo(&work).await?;
    let origin = TestOrigin::spawn_tls().await?;
    origin.add_dir("/repo", &work.join("repo"))?;
    let origin_ca = harness.dir("origin-ca.pem");
    fs::write(&origin_ca, origin.ca_pem.as_deref().unwrap_or_default())?;
    let package_url = format!("{}/repo/{DEB}", origin.url());

    let state = harness.dir("state");
    let options = options(&state, &origin.url(), &origin_ca)?;
    let update = Invocation::new(&work)
        .args(options.clone())
        .arg("update")
        .env("SSL_CERT_FILE", &origin_ca);
    let (output, _) = harness.hood(tool, &update, &harness.no_models).await?;
    assert_success(tool, &output);
    assert_forwarded(tool, &output, "/repo/Packages");

    harness
        .exercise(
            tool,
            &binary,
            |dir| {
                Ok(Invocation::new(dir)
                    .args(options.clone())
                    .args(["download", "hoodfix"])
                    .env("SSL_CERT_FILE", &origin_ca))
            },
            Payload {
                bytes: &package,
                url: &package_url,
            },
            |run| run.dir.join(DEB).is_file(),
        )
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apt_downloads_package_through_hood() -> Result<()> {
    downloads_package("apt").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apt_get_downloads_package_through_hood() -> Result<()> {
    downloads_package("apt-get").await
}
