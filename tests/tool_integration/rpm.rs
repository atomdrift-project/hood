//! RPM-family package managers. `dnf`, `yum`, and `zypper` run in CI
//! containers as root; `rpm` runs anywhere `rpmbuild` exists.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

use crate::{
    Invocation, Payload, TestOrigin, ToolHarness, helper, is_root, path_binary, skip, tool_binary,
};

pub(crate) const TOOLS: &[&str] = &["rpm", "dnf", "yum", "zypper"];

const RPM: &str = "hoodfix-1.0.0-1.noarch.rpm";

const SPEC: &str = "Name: hoodfix
Version: 1.0.0
Release: 1
Summary: hood integration fixture
License: Apache-2.0
BuildArch: noarch

%description
hood integration fixture

%install
mkdir -p %{buildroot}/usr/share
echo hoodfix > %{buildroot}/usr/share/hoodfix-marker

%files
/usr/share/hoodfix-marker
";

/// Build the fixture RPM under `work` and return the directory holding it.
/// With `repo`, also generate repository metadata alongside it.
async fn build_rpm(tool: &str, work: &Path, repo: bool) -> Result<Option<PathBuf>> {
    if path_binary("rpmbuild").is_none() {
        return skip(tool, "rpmbuild unavailable to build the fixture");
    }
    if repo && path_binary("createrepo_c").is_none() {
        return skip(tool, "createrepo_c unavailable to build the fixture");
    }
    let out = work.join("repo");
    fs::create_dir_all(&out)?;
    let spec = work.join("hoodfix.spec");
    fs::write(&spec, SPEC)?;
    let define = |name: &str, value: &Path| format!("{name} {}", value.display());
    let topdir = define("_topdir", &work.join("rpmbuild"));
    let tmppath = define("_tmppath", &work.join("tmp"));
    let rpmdir = define("_rpmdir", &out);
    let name_fmt = format!("_build_name_fmt {RPM}");
    helper(
        "rpmbuild",
        &[
            OsStr::new("-bb"),
            OsStr::new("--define"),
            OsStr::new(&topdir),
            OsStr::new("--define"),
            OsStr::new(&tmppath),
            OsStr::new("--define"),
            OsStr::new(&rpmdir),
            OsStr::new("--define"),
            OsStr::new(&name_fmt),
            spec.as_os_str(),
        ],
        work,
    )
    .await?;
    if repo {
        helper("createrepo_c", &[out.as_os_str()], work).await?;
    }
    Ok(Some(out))
}

/// The fixture RPM served at `/repo` (with repository metadata if `repo`).
struct RpmRepo {
    /// For an HTTPS origin, the file holding the root it chains to.
    origin_ca: Option<PathBuf>,
    _origin: TestOrigin,
    url: String,
    package: Vec<u8>,
    package_url: String,
}

impl RpmRepo {
    async fn spawn(tool: &str, harness: &ToolHarness, repo: bool) -> Result<Option<Self>> {
        Self::serve(tool, harness, repo, false).await
    }

    /// Served over HTTPS, under a root no client trusts unless given
    /// [`Self::origin_ca`].
    async fn spawn_tls(tool: &str, harness: &ToolHarness) -> Result<Option<Self>> {
        Self::serve(tool, harness, true, true).await
    }

    async fn serve(
        tool: &str,
        harness: &ToolHarness,
        repo: bool,
        tls: bool,
    ) -> Result<Option<Self>> {
        let Some(out) = build_rpm(tool, &harness.dir("rpm-fixture"), repo).await? else {
            return Ok(None);
        };
        let origin = if tls {
            TestOrigin::spawn_tls().await?
        } else {
            TestOrigin::spawn().await?
        };
        let origin_ca = match &origin.ca_pem {
            Some(pem) => {
                let path = harness.dir("origin-ca.pem");
                fs::write(&path, pem)?;
                Some(path)
            }
            None => None,
        };
        origin.add_dir("/repo", &out)?;
        let url = format!("{}/repo", origin.url());
        Ok(Some(Self {
            origin_ca,
            package: fs::read(out.join(RPM))?,
            package_url: format!("{url}/{RPM}"),
            url,
            _origin: origin,
        }))
    }

    fn payload(&self) -> Payload<'_> {
        Payload {
            bytes: &self.package,
            url: &self.package_url,
        }
    }
}

/// `rpm -qp` queries a package straight from a URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpm_queries_remote_package_through_hood() -> Result<()> {
    let Some(binary) = tool_binary("rpm")? else {
        return Ok(());
    };
    let harness = ToolHarness::new(&binary)?;
    let Some(repo) = RpmRepo::spawn("rpm", &harness, false).await? else {
        return Ok(());
    };
    harness
        .exercise(
            "rpm",
            &binary,
            |dir| {
                Ok(Invocation::new(dir)
                    .arg("--define")
                    .arg(format!("_dbpath {}", dir.join("rpmdb").display()))
                    .args(["-qp", "--qf", "%{NAME}-%{VERSION}\\n", &repo.package_url]))
            },
            repo.payload(),
            |run| run.output.stdout.contains("hoodfix-1.0.0"),
        )
        .await?;
    Ok(())
}

/// `dnf download` (and `yum`, its alias on current Fedora) fetches a package
/// from a repository given on the command line, over HTTPS.
///
/// librepo hands libcurl a CA only from `sslcacert`, never from a CA
/// variable, so this is what proves dnf is made to trust hood. The direct run
/// trusts the origin through the repository's own `sslcacert`, which hood's
/// later `*.sslcacert` must outrank; hood's upstream verifier is given the
/// origin's root through `SSL_CERT_FILE`, which dnf ignores.
async fn dnf_downloads(tool: &str) -> Result<()> {
    let Some(binary) = tool_binary(tool)? else {
        return Ok(());
    };
    if !is_root() {
        skip::<()>(tool, "requires root")?;
        return Ok(());
    }
    let harness = ToolHarness::new(&binary)?;
    let Some(repo) = RpmRepo::spawn_tls(tool, &harness).await? else {
        return Ok(());
    };
    let origin_ca = repo.origin_ca.clone().unwrap_or_default();
    harness
        .exercise(
            tool,
            &binary,
            |dir| {
                let cache = dir.join("cache");
                Ok(Invocation::new(dir)
                    .arg("download")
                    .arg(format!("--repofrompath=hoodfix,{}", repo.url))
                    .args(["--repo=hoodfix", "--setopt=hoodfix.gpgcheck=0"])
                    .arg(format!(
                        "--setopt=hoodfix.sslcacert={}",
                        origin_ca.display()
                    ))
                    .arg(format!("--setopt=cachedir={}", cache.display()))
                    .arg(format!("--setopt=system_cachedir={}", cache.display()))
                    .arg(format!("--destdir={}", dir.join("dl").display()))
                    .arg("hoodfix")
                    .env("SSL_CERT_FILE", &origin_ca))
            },
            repo.payload(),
            |run| run.dir.join("dl").join(RPM).is_file(),
        )
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dnf_downloads_package_through_hood() -> Result<()> {
    dnf_downloads("dnf").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn yum_downloads_package_through_hood() -> Result<()> {
    dnf_downloads("yum").await
}

/// Install from an HTTPS repository into an isolated root. A direct run
/// trusts the fixture origin; the wrapped run trusts hood's proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zypper_installs_through_hood() -> Result<()> {
    let Some(binary) = tool_binary("zypper")? else {
        return Ok(());
    };
    if !is_root() {
        skip::<()>("zypper", "requires root")?;
        return Ok(());
    }
    let harness = ToolHarness::new(&binary)?;
    let Some(repo) = RpmRepo::spawn_tls("zypper", &harness).await? else {
        return Ok(());
    };
    let origin_ca = repo
        .origin_ca
        .as_ref()
        .context("missing HTTPS fixture CA")?;
    let ca_dir = harness.dir("origin-cas");
    fs::create_dir(&ca_dir)?;
    let hash = helper(
        "openssl",
        &[
            OsStr::new("x509"),
            OsStr::new("-subject_hash"),
            OsStr::new("-noout"),
            OsStr::new("-in"),
            origin_ca.as_os_str(),
        ],
        &ca_dir,
    )
    .await?;
    fs::copy(origin_ca, ca_dir.join(format!("{}.0", hash.trim())))?;
    let conf = format!(
        "[hoodfix]\nname=hoodfix\nbaseurl={}?ssl_capath={}\nenabled=1\nautorefresh=1\ngpgcheck=0\ntype=rpm-md\n",
        repo.url,
        ca_dir.display()
    );
    harness
        .exercise(
            "zypper",
            &binary,
            |dir| {
                let repos = dir.join("repos.d");
                fs::create_dir(&repos)?;
                fs::create_dir(dir.join("root"))?;
                fs::write(repos.join("hoodfix.repo"), &conf)?;
                Ok(Invocation::new(dir)
                    .args(["--non-interactive", "--root"])
                    .arg(dir.join("root"))
                    .arg("--reposd-dir")
                    .arg(repos)
                    .arg("--cache-dir")
                    .arg(dir.join("cache"))
                    .args(["install", "--no-recommends", "hoodfix"])
                    .env("SSL_CERT_FILE", origin_ca))
            },
            repo.payload(),
            |run| run.dir.join("root/usr/share/hoodfix-marker").is_file(),
        )
        .await?;
    let saved = fs::read_to_string(harness.dir("zypper-known-good-0/repos.d/hoodfix.repo"))?;
    ensure!(saved == conf, "zypper changed the caller's repository");
    Ok(())
}
