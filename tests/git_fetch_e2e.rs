//! Real git fetches through the proxy: the scanner must be shown the files a
//! client asked for, and a blocked repository must never be checked out.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};
use tokio::process::Command;

mod git_server;

use hood::proxy::{Config, Handle, Proxy};
use hood::scanner::{BlockReason, DiskScanRequest, ScanRequest, Scanner, Verdict};

/// Records the files of each repository it is shown, and blocks one that holds
/// the word HOSTILE.
#[derive(Debug, Default)]
struct Recorder {
    seen: Mutex<Vec<(String, BTreeMap<String, String>)>>,
}

impl Recorder {
    /// What was shown since the last call, by file name.
    fn take(&self) -> Vec<BTreeMap<String, String>> {
        let seen = std::mem::take(&mut *self.seen.lock().unwrap());
        seen.into_iter().map(|(_, files)| files).collect()
    }
}

#[async_trait::async_trait]
impl Scanner for Recorder {
    async fn scan(&self, _req: ScanRequest) -> Verdict {
        Verdict::Allow
    }
    async fn scan_disk(&self, req: DiskScanRequest) -> Verdict {
        let mut files = BTreeMap::new();
        let mut tar = tar::Archive::new(std::fs::File::open(req.path).unwrap());
        for entry in tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            let name = entry.path().unwrap().display().to_string();
            let mut content = String::new();
            entry.read_to_string(&mut content).unwrap();
            files.insert(name, content);
        }
        let hostile = files.values().any(|content| content.contains("HOSTILE"));
        self.seen.lock().unwrap().push((req.url, files));
        if hostile {
            Verdict::Block(BlockReason::Hostile)
        } else {
            Verdict::Allow
        }
    }
    fn scan_limit(&self, _url: &str, _limit: u64, _size: Option<u64>) -> Verdict {
        panic!("nothing here is large");
    }
    fn uninspectable(&self, url: &str, why: &str) -> Verdict {
        let seen = (url.to_owned(), files(&[("uninspectable", why)]));
        self.seen.lock().unwrap().push(seen);
        Verdict::Block(BlockReason::Hostile)
    }
}

/// Run git with no configuration but the test's own.
async fn git(directory: &Path, proxy: Option<SocketAddr>, args: &[&str]) -> Result<bool> {
    let mut command = Command::new("git");
    command
        .current_dir(directory)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "protocol.file.allow=always"])
        .args(args);
    if let Some(proxy) = proxy {
        command.env("http_proxy", format!("http://{proxy}"));
    }
    let output = command.output().await?;
    if !output.status.success() {
        eprintln!("{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    }
    Ok(output.status.success())
}

/// A repository, git's smart HTTP protocol in front of it, and hood in front
/// of that.
struct Fixture {
    root: tempfile::TempDir,
    url: String,
    recorder: Arc<Recorder>,
    hood: Handle,
}

impl Fixture {
    async fn new() -> Result<Self> {
        Self::with(false).await
    }

    async fn with(git_clients: bool) -> Result<Self> {
        let root = tempfile::tempdir()?;
        let origin = root.path().join("origin");
        std::fs::create_dir(&origin)?;
        assert!(git(&origin, None, &["init", "-q", "-b", "main"]).await?);
        for option in ["uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"] {
            assert!(git(&origin, None, &["config", option, "true"]).await?);
        }
        let addr = git_server::serve(root.path().to_owned()).await?;
        let recorder = Arc::new(Recorder::default());
        let config = Config::default().with_git_clients(git_clients);
        let hood = Proxy::new(Arc::clone(&recorder) as _, config)?
            .spawn()
            .await?;
        Ok(Self {
            root,
            url: format!("http://{addr}/origin"),
            recorder,
            hood,
        })
    }

    async fn commit(&self, files: &[(&str, &str)]) -> Result<()> {
        let origin = self.root.path().join("origin");
        for (name, content) in files {
            let path = origin.join(name);
            std::fs::create_dir_all(path.parent().context("parent")?)?;
            std::fs::write(path, content)?;
        }
        assert!(git(&origin, None, &["add", "."]).await?);
        assert!(git(&origin, None, &["commit", "-q", "-m", "x"]).await?);
        Ok(())
    }

    /// Clone to `name` through hood.
    async fn clone_to(&self, name: &str, options: &[&str]) -> Result<bool> {
        let args = [options, &["clone", "-q", &self.url, name][..]].concat();
        git(self.root.path(), Some(self.hood.addr), &args).await
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
}

fn files(files: &[(&str, &str)]) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|&(name, content)| (name.to_owned(), content.to_owned()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clone_is_scanned_as_the_files_it_checks_out() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .commit(&[("a.rb", "one"), ("lib/b.rb", "two")])
        .await?;
    fixture.commit(&[("a.rb", "three")]).await?;
    let current = files(&[("a.rb", "three"), ("lib/b.rb", "two")]);
    for (name, options) in [
        ("v2", &["-c", "protocol.version=2"][..]),
        ("v0", &["-c", "protocol.version=0"]),
    ] {
        assert!(fixture.clone_to(name, options).await?);
        assert_eq!(fixture.recorder.take(), std::slice::from_ref(&current));
        let checkout = fixture.path(name).join("a.rb");
        assert_eq!(std::fs::read_to_string(checkout)?, "three");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_repository_is_never_checked_out() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.commit(&[("a.rb", "HOSTILE")]).await?;
    assert!(!fixture.clone_to("clone", &[]).await?);
    assert!(!fixture.path("clone").join("a.rb").exists());

    // A branch whose child looks innocent is still wanted in its own right.
    let origin = fixture.path("origin");
    assert!(git(&origin, None, &["checkout", "-q", "-b", "decoy"]).await?);
    fixture.commit(&[("a.rb", "innocent")]).await?;
    fixture.recorder.take();
    assert!(!fixture.clone_to("decoy", &[]).await?);
    let seen = fixture.recorder.take();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].len(), 2, "both branches' files: {seen:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_is_scanned_without_the_objects_it_builds_on() -> Result<()> {
    let fixture = Fixture::new().await?;
    // Long enough that the server would send the change as a delta.
    let long = (0..2000)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    fixture.commit(&[("a.rb", &long), ("b.rb", "same")]).await?;
    assert!(fixture.clone_to("clone", &[]).await?);
    fixture.recorder.take();

    let changed = format!("{long}\nmore");
    fixture.commit(&[("a.rb", &changed)]).await?;
    let clone = fixture.path("clone");
    let proxy = Some(fixture.hood.addr);
    assert!(git(&clone, proxy, &["pull", "-q"]).await?);
    assert_eq!(fixture.recorder.take(), [files(&[("a.rb", &changed)])]);

    fixture
        .commit(&[("a.rb", &format!("{long}\nHOSTILE"))])
        .await?;
    assert!(!git(&clone, proxy, &["pull", "-q"]).await?);
    assert_eq!(std::fs::read_to_string(clone.join("a.rb"))?, changed);
    Ok(())
}

/// Ways a server can answer that git accepts and a naive reader of its protocol
/// does not recognize. Each must still be seen for what it is.
async fn cannot_hide(case: &str) -> Result<()> {
    for git_clients in [false, true] {
        let mut fixture = Fixture::with(git_clients).await?;
        fixture.commit(&[("a.rb", "HOSTILE")]).await?;
        let origin = fixture.path("origin");
        match case {
            "ref-in-want" => {
                let option = ["config", "uploadpack.allowRefInWant", "true"];
                assert!(git(&origin, None, &option).await?);
            }
            "query" => fixture.url = fixture.url.replace("/origin", "/?repository=origin"),
            marker => std::fs::write(origin.join(marker), "")?,
        }
        let options = ["-c", "protocol.version=2"];
        let cloned = fixture.clone_to("clone", &options).await?;
        assert!(!cloned, "{case}: cloned, git_clients={git_clients}");
        let seen = fixture.recorder.take();
        assert_eq!(seen.len(), 1, "{case}: {seen:?}, git_clients={git_clients}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_branch_wanted_by_name_is_scanned() -> Result<()> {
    cannot_hide("ref-in-want").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repository_named_by_a_query_is_scanned() -> Result<()> {
    cannot_hide("query").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bytes_after_the_response_do_not_prevent_its_scan() -> Result<()> {
    cannot_hide("untidy").await
}

/// The old protocol serves a repository's files as they are on its disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_of_the_old_protocol_is_reported() -> Result<()> {
    cannot_hide("dumb").await
}

/// A submodule is checked out at the commit its parent names, which need not be
/// where any of its branches are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_submodule_is_scanned_at_the_commit_it_is_pinned_to() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture.commit(&[("a.rb", "HOSTILE")]).await?;
    let parent = fixture.path("parent");
    std::fs::create_dir(&parent)?;
    assert!(git(&parent, None, &["init", "-q"]).await?);
    assert!(
        git(
            &parent,
            None,
            &["submodule", "add", "-q", &fixture.url, "sub"]
        )
        .await?
    );
    assert!(git(&parent, None, &["commit", "-q", "-m", "x"]).await?);
    fixture.commit(&[("a.rb", "innocent")]).await?;

    let url = fixture.url.replace("/origin", "/parent");
    let proxy = Some(fixture.hood.addr);
    let clone = ["clone", "-q", "--recurse-submodules", &url, "clone"];
    let cloned = git(&fixture.path(""), proxy, &clone).await?;
    let pinned = fixture.path("clone").join("sub/a.rb");
    assert!(!pinned.exists(), "checked out unscanned");
    assert!(!cloned);

    // The parent may have come by way of an earlier command.
    let mut fixture = fixture;
    fixture.hood = Proxy::new(Arc::clone(&fixture.recorder) as _, Config::default())?
        .spawn()
        .await?;
    let update = ["submodule", "update", "--init"].map(std::ffi::OsString::from);
    assert!(git(&fixture.path(""), None, &["clone", "-q", &url, "later"]).await?);
    let later = fixture.path("later");
    let options = [&["-C".into(), later.clone().into()], &update[..]].concat();
    let commits = hood::tools::git::submodule_commits(&options, None);
    assert_eq!(commits.len(), 2, "listed with and without recursing");
    fixture.hood.pin_submodules(commits);
    let proxy = Some(fixture.hood.addr);
    assert!(!git(&later, proxy, &["submodule", "update", "--init"]).await?);
    assert!(!later.join("sub/a.rb").exists(), "checked out unscanned");
    Ok(())
}

/// pip clones this way: commits and trees first, then, at checkout, the files
/// it needs by object name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_clone_is_scanned_when_its_files_arrive() -> Result<()> {
    let fixture = Fixture::new().await?;
    // Enough files that git compresses its request for them.
    let many = (0..100).map(|n| (format!("f{n}.rb"), format!("file {n}")));
    let many = many.collect::<Vec<_>>();
    let borrowed = many.iter().map(|(n, c)| (n.as_str(), c.as_str()));
    fixture.commit(&borrowed.collect::<Vec<_>>()).await?;
    let clone = ["clone", "-q", "--filter=blob:none", &fixture.url];
    let proxy = Some(fixture.hood.addr);
    let clone_to = |name| [&clone[..], &[name]].concat();
    assert!(git(fixture.root.path(), proxy, &clone_to("clone")).await?);
    let seen = fixture.recorder.take();
    assert_eq!(seen.len(), 1);
    let mut contents = seen[0].values().collect::<Vec<_>>();
    contents.sort();
    let mut expected = many.iter().map(|(_, content)| content).collect::<Vec<_>>();
    expected.sort();
    assert_eq!(contents, expected);

    fixture.commit(&[("f7.rb", "HOSTILE")]).await?;
    assert!(!git(fixture.root.path(), proxy, &clone_to("hostile")).await?);
    assert!(!fixture.path("hostile").join("f7.rb").exists());
    Ok(())
}
