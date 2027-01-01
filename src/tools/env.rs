//! The environment that routes a child's traffic through hood and makes it
//! trust hood's CA.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tempfile::TempDir;

use super::{Program, Tool};
use crate::go_bridge::GoChildEnv;

/// TLS/proxy behavior shared by command aliases and tools built on the same
/// network stack. Keeping this separate from [`Tool`] prevents aliases such as
/// `pip3` and `uvx` from accumulating subtly different environment overlays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TrustProfile {
    Curl,
    Wget,
    Git,
    Node,
    Pip,
    Uv,
    Requests,
    Pdm,
    Go,
    GoTool,
    Cargo,
    Brew,
    SystemCurl,
    Yay,
    Pulumi,
    Exec,
}

/// npm's `noproxy` for hood's children. A project's `.npmrc` can set
/// `noproxy` to send the registry around hood unscanned; the environment
/// outranks it, but npm ignores an empty variable, so the value is a name no
/// real host has (`.invalid` is reserved by RFC 6761).
const NPM_NOPROXY: &str = "invalid";

/// The name of the file holding hood's CA.
pub(super) const CA_FILE: &str = "hood-ca.pem";

/// Universal proxy env vars, in both cases — some clients only consult one.
const PROXY_VARS: [&str; 6] = [
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
];

/// Per-tool runtime context: where the proxy listens, where the CA file lives.
#[derive(Debug)]
pub struct ChildEnv {
    /// Proxy listen address as `http://host:port`.
    proxy_url: String,
    /// Path the child process can pass to its TLS verifier.
    ca_pem_path: PathBuf,
    /// curl config carrying the proxy and CA to Homebrew's curl.
    brew_curlrc_path: PathBuf,
    /// curl config carrying the proxy and CA alone, for pacman's
    /// `XferCommand`.
    curlrc_path: PathBuf,
    /// The private directory holding the files above, and pacman's or apt's
    /// config.
    dir: PathBuf,
    /// macOS Go module/sumdb bridge settings, when enabled for this run.
    go: Option<GoChildEnv>,
    /// Variables set for this run alone, over any the tool's profile sets.
    extra: BTreeMap<&'static str, OsString>,
}

/// Child environment coupled to the temporary CA file it references.
///
/// Keeping both values under one owner prevents the CA file from being
/// deleted while a child still depends on it.
#[derive(Debug)]
pub struct PreparedChildEnv {
    pub(super) env: ChildEnv,
    _ca_dir: TempDir,
}

impl PreparedChildEnv {
    /// Add macOS Go bridge settings to the environment.
    pub fn set_go_bridge(&mut self, go: GoChildEnv) {
        self.env.go = Some(go);
    }

    /// Set a variable for every command run from now on.
    pub fn set(&mut self, name: &'static str, value: &str) {
        self.env.extra.insert(name, OsString::from(value));
    }
}

impl ChildEnv {
    pub(super) fn ca_pem_path(&self) -> &Path {
        &self.ca_pem_path
    }

    /// OpenBSD `pkg_add` runs its fetcher as `_pkgfetch` with a restricted
    /// environment. Pass the CA to `ftp` explicitly through its fetch command.
    #[cfg(target_os = "openbsd")]
    pub(super) fn pkg_add_fetcher(&self) -> Result<PathBuf> {
        use std::os::unix::fs::PermissionsExt as _;

        let fetcher = self.dir.join("hood-ftp");
        // pkg_add uses both word splitting and shell execution for FETCH_CMD.
        anyhow::ensure!(
            fetcher
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .all(|byte| { byte.is_ascii_alphanumeric() || b"/._-".contains(byte) }),
            "pkg_add cannot use the fetcher path {}",
            fetcher.display()
        );
        std::fs::write(
            &fetcher,
            b"#!/bin/sh\nexec /usr/bin/ftp -S \"cafile=${0%/*}/hood-ca.pem\" \"$@\"\n",
        )
        .context("write pkg_add fetcher")?;
        std::fs::set_permissions(&fetcher, std::fs::Permissions::from_mode(0o755))
            .context("chmod pkg_add fetcher")?;
        Ok(fetcher)
    }

    /// git's arguments, with hood's proxy configured ahead of the user's own.
    /// git passes such settings on to the git commands it runs, as for
    /// submodules, and to nothing else.
    pub(super) fn git_args(&self, args: Vec<OsString>) -> Vec<OsString> {
        let mut settings = vec![format!("http.proxy={}", self.proxy_url)];
        if cfg!(windows) {
            // Schannel ignores a CA file unless told otherwise, then rejects
            // hood's certificate for lacking a revocation endpoint.
            settings.push("http.schannelUseSSLCAInfo=true".to_owned());
            settings.push("http.schannelCheckRevoke=false".to_owned());
        }
        settings
            .into_iter()
            .flat_map(|setting| [OsString::from("-c"), OsString::from(setting)])
            .chain(args)
            .collect()
    }

    /// IPS reads its HTTPS CA from a global transport option.
    pub(super) fn ips_args(&self, mut args: Vec<OsString>) -> Vec<OsString> {
        let mut ca = OsString::from("ssl_ca_file=");
        ca.push(&self.ca_pem_path);
        args.splice(..0, [OsString::from("-D"), ca]);
        args
    }

    /// Build the env-var overlay for a given tool.
    #[must_use]
    pub fn vars_for(&self, tool: Tool) -> BTreeMap<&'static str, OsString> {
        self.vars_for_profile(tool.trust_profile())
    }

    /// Command-line arguments appended for tools whose trust settings cannot
    /// be reached through the environment. Windows curl is Schannel: it
    /// ignores `CURL_CA_BUNDLE` and `SSL_CERT_FILE`, honors `--cacert`, and
    /// then fails hood's certificate for lacking a revocation endpoint unless
    /// told to tolerate that.
    pub(super) fn args_for_program(&self, program: &Program) -> Vec<OsString> {
        if cfg!(windows) && program.is_curl() {
            return vec![
                OsString::from("--cacert"),
                self.ca_pem_path.clone().into_os_string(),
                OsString::from("--ssl-revoke-best-effort"),
            ];
        }
        Vec::new()
    }

    pub(super) fn vars_for_program(&self, program: &Program) -> BTreeMap<&'static str, OsString> {
        self.vars_for_profile(program.trust_profile())
    }

    fn vars_for_profile(&self, profile: TrustProfile) -> BTreeMap<&'static str, OsString> {
        let mut out = BTreeMap::new();
        let proxy = OsString::from(&self.proxy_url);
        let ca = OsString::from(&self.ca_pem_path);

        // git is told by configuration instead; see `ChildEnv::git_args`.
        if profile != TrustProfile::Git {
            for k in PROXY_VARS {
                out.insert(k, proxy.clone());
            }
        }

        // Neutralize any inherited NO_PROXY exclusion list. A curl/Go/Node child
        // that inherits `NO_PROXY=*.internal` (or `NO_PROXY=*`) would route
        // matching hosts straight to the origin, bypassing the proxy entirely and
        // leaving those downloads unscanned. Setting it empty (both cases, since
        // clients differ on which they read) excludes no host, so everything is
        // forced through hood.
        for k in ["no_proxy", "NO_PROXY"] {
            out.insert(k, OsString::new());
        }

        // Any of these tools may run git: npm and pip for git dependencies,
        // go for a module its proxy lacks, makepkg for sources. git takes its
        // CA from no variable the profiles below set, so without this every
        // such fetch fails on hood's certificate. (brew scrubs this one too;
        // see `Config::with_brew_clients`.)
        out.insert("GIT_SSL_CAINFO", ca.clone());

        match profile {
            TrustProfile::Git => {}
            TrustProfile::Curl => {
                out.insert("CURL_CA_BUNDLE", ca.clone());
                out.insert("SSL_CERT_FILE", ca);
            }
            TrustProfile::Wget => {
                out.insert("SSL_CERT_FILE", ca);
            }
            TrustProfile::Node => {
                out.insert("NODE_EXTRA_CA_CERTS", ca.clone());
                out.insert("npm_config_proxy", proxy.clone());
                out.insert("npm_config_https_proxy", proxy);
                out.insert("npm_config_noproxy", OsString::from(NPM_NOPROXY));
                out.insert("npm_config_cafile", ca);
            }
            TrustProfile::Pip => {
                // pip uses certifi by default; PIP_CERT is the supported override.
                out.insert("PIP_CERT", ca);
            }
            TrustProfile::Uv => {
                // uv (Astral) honors SSL_CERT_FILE and also its own UV_CA_CERT.
                out.insert("UV_CA_CERT", ca.clone());
                out.insert("SSL_CERT_FILE", ca);
            }
            TrustProfile::Requests => {
                // poetry uses requests under the hood and honors
                // POETRY_REQUESTS_CA_BUNDLE per-repo, but supports the bundled
                // env at runtime as well. Set both to be safe.
                out.insert("POETRY_REQUESTS_CA_BUNDLE", ca.clone());
                out.insert("REQUESTS_CA_BUNDLE", ca);
            }
            TrustProfile::Pdm => {
                // PDM and ansible-galaxy honor standard OpenSSL/requests CA
                // overrides. Keep the user's index and credential configuration
                // untouched.
                out.insert("REQUESTS_CA_BUNDLE", ca.clone());
                out.insert("CURL_CA_BUNDLE", ca.clone());
                out.insert("SSL_CERT_FILE", ca);
            }
            TrustProfile::Go => {
                if let Some(go) = &self.go {
                    out.insert("GOPROXY", OsString::from(&go.goproxy));
                    out.insert("GOSUMDB", OsString::from(&go.gosumdb));
                    // The Go bridge is an origin server on loopback. Make the
                    // bypass explicit so inherited proxy behavior cannot feed
                    // that request recursively back into this same listener.
                    let loopback = OsString::from("127.0.0.1,localhost");
                    out.insert("no_proxy", loopback.clone());
                    out.insert("NO_PROXY", loopback);
                } else {
                    // Go honors this on Unix systems other than macOS; macOS
                    // and Windows use the bridge instead.
                    out.insert("SSL_CERT_FILE", ca);
                }
            }
            TrustProfile::GoTool => {
                // Standalone Go CLIs (terraform, tofu) read SSL_CERT_FILE on
                // Unix and, starting with Go 1.27, on macOS and Windows. Set
                // `x509sslcertoverrideplatform=1` so Go 1.27+ binaries whose
                // `go.mod` still targets an older Go version also honor it.
                out.insert("SSL_CERT_FILE", ca);
                out.insert(
                    "GODEBUG",
                    OsString::from("x509usefallbackroots=1,x509sslcertoverrideplatform=1"),
                );
            }
            TrustProfile::Cargo => {
                // CARGO_HTTP_CAINFO is the documented cargo override.
                // SSL_CERT_FILE covers git+https fetches that cargo invokes.
                out.insert("CARGO_HTTP_CAINFO", ca.clone());
                // Outranks `http.proxy` from a project's `.cargo/config.toml`.
                out.insert("CARGO_HTTP_PROXY", proxy);
                out.insert("SSL_CERT_FILE", ca);
                if cfg!(windows) {
                    // Schannel rejects hood's per-run certificate for lacking a
                    // revocation endpoint. Upstream verification is hood's own.
                    out.insert("CARGO_HTTP_CHECK_REVOKE", OsString::from("false"));
                }
            }
            TrustProfile::Brew => {
                // brew re-executes itself under `env -i`, keeping only the
                // proxy and `HOMEBREW_*` variables, so its curl never sees
                // the CA variables below; the curl config is what reaches it.
                out.insert("HOMEBREW_CURLRC", self.brew_curlrc_path.clone().into());
                // For `HOMEBREW_NO_ENV_FILTERING` and builds from source.
                out.insert("CURL_CA_BUNDLE", ca.clone());
                out.insert("SSL_CERT_FILE", ca);
            }
            // System package managers reach the network through one of a few
            // TLS backends: libfetch (FreeBSD pkg, Alpine apk-tools) reads
            // SSL_CA_CERT_FILE; makepkg shells out to curl DLAGENTs, which
            // read CURL_CA_BUNDLE/SSL_CERT_FILE. We set every CA-file var
            // these backends honor — each tool consults the one matching its
            // stack and ignores the rest, which keeps the overlay
            // backend-agnostic. libcurl itself reads none of them, nor does
            // apt, so pacman, dnf and apt are pointed at hood's CA through
            // their own settings instead (`ChildEnv::pacman_args`,
            // `ChildEnv::dnf_args`, `ChildEnv::apt_args`).
            // Zypper uses a per-repository CA directory via `ssl_capath`.
            TrustProfile::SystemCurl => {
                out.insert("CURL_CA_BUNDLE", ca.clone());
                out.insert("SSL_CERT_FILE", ca.clone());
                out.insert("SSL_CA_CERT_FILE", ca);
            }
            TrustProfile::Yay => {
                // yay is Go: its AUR RPC uses crypto/tls (SSL_CERT_FILE, plus
                // the macOS fallback-roots knob), while package and source
                // downloads delegate to pacman and makepkg (libcurl / curl).
                out.insert("CURL_CA_BUNDLE", ca.clone());
                out.insert("SSL_CERT_FILE", ca.clone());
                out.insert("SSL_CA_CERT_FILE", ca);
                out.insert("GODEBUG", OsString::from("x509usefallbackroots=1"));
            }
            TrustProfile::Pulumi => {
                // Pulumi spawns language runtimes, package managers, and
                // providers, so give children every trust variable. Exempt
                // loopback so local gRPC IPC between the CLI engine, language
                // host, and providers never routes through hood's HTTP/1.1 proxy.
                self.insert_exec_trust(&mut out, &ca, &proxy);
                let loopback = OsString::from("127.0.0.1,localhost,::1");
                out.insert("no_proxy", loopback.clone());
                out.insert("NO_PROXY", loopback);
            }
            TrustProfile::Exec => {
                self.insert_exec_trust(&mut out, &ca, &proxy);
            }
        }
        out.extend(self.extra.clone());
        out
    }

    /// Set every CA and proxy variable hood knows so arbitrary child tools
    /// (build scripts, language runtimes, package managers) trust hood.
    fn insert_exec_trust(
        &self,
        out: &mut BTreeMap<&'static str, OsString>,
        ca: &OsString,
        proxy: &OsString,
    ) {
        out.insert("CURL_CA_BUNDLE", ca.clone());
        out.insert("SSL_CERT_FILE", ca.clone());
        out.insert("SSL_CA_CERT_FILE", ca.clone());
        out.insert("NODE_EXTRA_CA_CERTS", ca.clone());
        out.insert("PIP_CERT", ca.clone());
        out.insert("UV_CA_CERT", ca.clone());
        out.insert("REQUESTS_CA_BUNDLE", ca.clone());
        out.insert("POETRY_REQUESTS_CA_BUNDLE", ca.clone());
        out.insert("CARGO_HTTP_CAINFO", ca.clone());
        out.insert("CARGO_HTTP_PROXY", proxy.clone());
        if cfg!(windows) {
            // As for the cargo shim: Schannel has no revocation
            // endpoint to check for hood's per-run certificate.
            out.insert("CARGO_HTTP_CHECK_REVOKE", OsString::from("false"));
        }
        out.insert("npm_config_cafile", ca.clone());
        out.insert("npm_config_proxy", proxy.clone());
        out.insert("npm_config_https_proxy", proxy.clone());
        out.insert("npm_config_noproxy", OsString::from(NPM_NOPROXY));
        // A script under `hood exec` may well call brew.
        out.insert("HOMEBREW_CURLRC", self.brew_curlrc_path.clone().into());
        // Go reads SSL_CERT_FILE on Unix and from Go 1.27 on macOS/Windows;
        // enabling `x509sslcertoverrideplatform=1` covers Go 1.27+ binaries
        // compiled against an older `go.mod` (such as pulumi).
        out.insert(
            "GODEBUG",
            OsString::from("x509usefallbackroots=1,x509sslcertoverrideplatform=1"),
        );
    }
}

impl ChildEnv {
    /// pacman's arguments, with `--config` naming a copy of the user's
    /// pacman.conf whose downloads go through hood.
    ///
    /// libalpm downloads with libcurl, which reads no CA variable at all:
    /// `CURL_CA_BUNDLE` and `SSL_CERT_FILE` are the curl tool's, and libcurl
    /// trusts only the bundle it was built with, so every mirror fails on
    /// hood's certificate. pacman's `XferCommand` hands each download to a
    /// command instead; the copy sets it to the real `curl`, given the proxy
    /// and CA by a config file rather than the environment, which `sudo` may
    /// strip. pacman 7 runs that command as its `DownloadUser` (`alpm`), so
    /// those files are readable by every user (see `write_shared`). An
    /// `XferCommand` of the user's own comes later in the copy and so still
    /// wins.
    ///
    /// The arguments come back untouched when pacman reads its config inside
    /// a `--sysroot`, when the config cannot be read (pacman reports that
    /// itself), or when a path cannot be spelled in `XferCommand`.
    ///
    /// # Errors
    ///
    /// Returns an error if the copy cannot be written.
    pub(super) fn pacman_args(&self, args: Vec<OsString>, curl: &Path) -> Result<Vec<OsString>> {
        let Some((config, rest)) = split_pacman_config(&args) else {
            return Ok(args);
        };
        let user_conf = match std::fs::read(&config) {
            Ok(conf) => conf,
            Err(error) => {
                tracing::debug!(config = %config.display(), %error, "pacman config unreadable");
                return Ok(args);
            }
        };
        let Some(conf) = pacman_conf(&user_conf, curl, &self.curlrc_path) else {
            tracing::warn!(
                curl = %curl.display(),
                curlrc = %self.curlrc_path.display(),
                "path unusable in pacman's XferCommand; pacman will not trust hood"
            );
            return Ok(args);
        };
        let path = self.dir.join("pacman.conf");
        std::fs::write(&path, conf).context("write pacman config")?;
        let mut out = vec![OsString::from("--config"), path.into_os_string()];
        out.extend(rest);
        Ok(out)
    }
}

impl ChildEnv {
    /// dnf's (and yum's) arguments, with hood's CA as every repository's
    /// `sslcacert`.
    ///
    /// librepo downloads with libcurl and hands it a CA only from that
    /// option, so the CA variables never reach it. The main option is what
    /// repositories inherit, including those from `--repofrompath`; the
    /// `*.` one outranks a repository's own, such as subscription-manager's
    /// CDN CA. dnf applies equal command-line settings in order, so these go
    /// last, ahead of any `--` that ends the options.
    pub(super) fn dnf_args(&self, mut args: Vec<OsString>) -> Vec<OsString> {
        let setopt = |key: &str| {
            let mut opt = OsString::from(format!("--setopt={key}="));
            opt.push(&self.ca_pem_path);
            opt
        };
        let end = args
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(args.len());
        args.splice(end..end, [setopt("sslcacert"), setopt("*.sslcacert")]);
        args
    }
}

impl ChildEnv {
    /// apt's (and apt-get's) arguments, with a `--config-file` that sends its
    /// `http` and `https` methods through hood.
    ///
    /// apt reads a CA only from `Acquire::https::CaInfo`, and lets a proxy in
    /// its configuration outrank the proxy variables. apt reads this file after
    /// the system's configuration and any options before it, so it goes last,
    /// ahead of any `--` that ends the options.
    ///
    /// Only `http` and `https` go through hood. `tor+http` keeps to Tor, which
    /// hood cannot dial and must not bypass, and `file` and `cdrom` never
    /// reach the network.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written, or cannot name hood's CA.
    pub(super) fn apt_args(&self, mut args: Vec<OsString>) -> Result<Vec<OsString>> {
        let conf = apt_conf(&self.proxy_url, &self.ca_pem_path).with_context(|| {
            format!(
                "apt.conf cannot spell the path {}",
                self.ca_pem_path.display()
            )
        })?;
        let path = self.dir.join("apt.conf");
        write_shared(&path, conf.as_bytes()).context("write apt config")?;
        let end = args
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(args.len());
        args.splice(end..end, [OsString::from("-c"), path.into_os_string()]);
        Ok(args)
    }
}

/// The apt.conf handed to apt: hood's transport settings in place of the
/// user's. `None` when the CA's path cannot be quoted.
///
/// Both trees are cleared whole because a proxy, or `DIRECT`, hides in several
/// places (`Proxy`, `Proxy::<host>`, `<host>::Proxy`, `Proxy-Auto-Detect`), any
/// of which would carry downloads around hood. What else they hold describes
/// a connection to the origin, which is hood's to make.
///
/// hood is silent while it holds a download, and apt drops a connection that is
/// silent for thirty seconds, so the timeout is a day; hood itself gives up on
/// a stalled origin far sooner. Without ranges apt refetches a partial file
/// whole, rather than have hood judge only its tail.
fn apt_conf(proxy_url: &str, ca_pem_path: &Path) -> Option<String> {
    let ca = quoted_word(ca_pem_path)?;
    Some(format!(
        r#"// Written by hood: downloads go through its proxy.
#clear Acquire::http;
#clear Acquire::https;
Acquire::http::Proxy "{proxy_url}";
Acquire::http::Timeout "86400";
Acquire::http::AllowRanges "false";
Acquire::https::Proxy "{proxy_url}";
Acquire::https::Timeout "86400";
Acquire::https::AllowRanges "false";
Acquire::https::CaInfo {ca};
"#
    ))
}

/// The config pacman reads, and the arguments without the `--config` that
/// named it: pacman keeps the last `--config`, and hood's must be the one.
/// `None` when a `--sysroot` makes pacman read its config inside the guest,
/// where hood's copy is not.
fn split_pacman_config(args: &[OsString]) -> Option<(PathBuf, Vec<OsString>)> {
    let mut config = PathBuf::from("/etc/pacman.conf");
    let mut rest = Vec::with_capacity(args.len());
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let text = arg.to_string_lossy();
        if text == "--" {
            rest.push(arg.clone());
            rest.extend(iter.cloned());
            break;
        }
        if text == "--sysroot" || text.starts_with("--sysroot=") {
            return None;
        }
        if text == "--config" {
            match iter.next() {
                Some(value) => config = PathBuf::from(value),
                // pacman reports the missing value.
                None => rest.push(arg.clone()),
            }
        } else if let Some(value) = text.strip_prefix("--config=") {
            // A path that is not UTF-8 would not survive the lossy text.
            arg.to_str()?;
            config = PathBuf::from(value);
        } else {
            rest.push(arg.clone());
        }
    }
    Some((config, rest))
}

/// `user_conf` led by an `[options]` section whose `XferCommand` downloads
/// with `curl` under the curl config `curlrc`. pacman accepts any number of
/// `[options]` sections and keeps the last `XferCommand`, so the user's own
/// settings, an `XferCommand` among them, all still apply. `None` when a path
/// cannot be one `XferCommand` word.
fn pacman_conf(user_conf: &[u8], curl: &Path, curlrc: &Path) -> Option<Vec<u8>> {
    let curl = quoted_word(curl)?;
    let curlrc = quoted_word(curlrc)?;
    // pacman.conf(5)'s own curl example, plus hood's config.
    let mut out = format!(
        "# Written by hood: downloads go through its proxy.\n[options]\nXferCommand = {curl} -K {curlrc} -L -C - -f -o %o %u\n\n"
    )
    .into_bytes();
    out.extend_from_slice(user_conf);
    Some(out)
}

/// `path` as one double-quoted word of a pacman `XferCommand` or an apt.conf.
/// apt has no escape for a quote and pacman's is a backslash, so a path holding
/// either is refused, as is a line break, which would end the directive.
fn quoted_word(path: &Path) -> Option<String> {
    let path = path.to_str()?;
    (!path.contains(['"', '\\', '\n', '\r'])).then(|| format!("\"{path}\""))
}

/// The curl config handed to Homebrew as `HOMEBREW_CURLRC`.
///
/// brew scrubs its environment down to the proxy and `HOMEBREW_*` variables,
/// so a config file is the only way to make its curl trust hood's CA. brew
/// then loads this file alone, so a config the user already chose is loaded
/// from it first; the proxy settings after it keep that config from routing
/// downloads around hood.
fn brew_curlrc(proxy_url: &str, ca_pem_path: &Path, user_curlrc: Option<&OsStr>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut option = |name: &str, value: &[u8]| {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b" = \"");
        for &byte in value {
            // The only characters special to curl inside a quoted value.
            if matches!(byte, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.extend_from_slice(b"\"\n");
    };
    // brew reads only an absolute path as a file. Any other value asks for
    // curl's default config, which is not carried over.
    if let Some(user) = user_curlrc.filter(|path| Path::new(path).is_absolute()) {
        option("config", user.as_encoded_bytes());
    }
    option("proxy", proxy_url.as_bytes());
    option("noproxy", b"");
    option("cacert", ca_pem_path.as_os_str().as_encoded_bytes());
    out
}

/// Write a file every user may read. A child can run as another user than
/// hood: pacman 7 runs its `XferCommand` as its `DownloadUser` (`alpm`),
/// with no capabilities, so the curl it starts must be able to read the CA and
/// curl config of a root hood. Nothing here is secret: the CA file holds the
/// certificate alone, its key never leaves hood's memory. The mode is set
/// after writing because creation honors the umask, and a strict one would
/// lock that user out again.
fn write_shared(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Build a child environment whose owner keeps its temporary CA file alive.
///
/// The directory and its files are readable by every user, for children
/// that drop to another user (see `write_shared`); only their owner can
/// change them.
///
/// # Errors
///
/// Returns an error if the CA file or a curl config cannot be created or
/// written.
pub fn prepare_child_env(proxy_addr: SocketAddr, ca_pem: &str) -> Result<PreparedChildEnv> {
    let dir = tempfile::Builder::new()
        .prefix("hood-ca-")
        .tempdir()
        .context("create CA tempdir")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .context("chmod CA tempdir")?;
    }
    let pem_path = dir.path().join(CA_FILE);
    write_shared(&pem_path, ca_pem.as_bytes()).context("write CA pem")?;

    let proxy_url = format!("http://{proxy_addr}");
    let brew_curlrc_path = dir.path().join("brew-curlrc");
    let user_curlrc = std::env::var_os("HOMEBREW_CURLRC");
    write_shared(
        &brew_curlrc_path,
        &brew_curlrc(&proxy_url, &pem_path, user_curlrc.as_deref()),
    )
    .context("write Homebrew curl config")?;
    let curlrc_path = dir.path().join("curlrc");
    write_shared(&curlrc_path, &brew_curlrc(&proxy_url, &pem_path, None))
        .context("write curl config")?;
    Ok(PreparedChildEnv {
        env: ChildEnv {
            proxy_url,
            ca_pem_path: pem_path,
            brew_curlrc_path,
            curlrc_path,
            dir: dir.path().to_path_buf(),
            go: None,
            extra: BTreeMap::new(),
        },
        _ca_dir: dir,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn fake_env() -> ChildEnv {
        ChildEnv {
            proxy_url: "http://127.0.0.1:12345".into(),
            ca_pem_path: PathBuf::from("/tmp/hood.pem"),
            brew_curlrc_path: PathBuf::from("/tmp/brew-curlrc"),
            curlrc_path: PathBuf::from("/tmp/curlrc"),
            dir: PathBuf::from("/tmp"),
            go: None,
            extra: BTreeMap::new(),
        }
    }

    /// pacman 7 runs `XferCommand` as `alpm`, which must reach the CA and
    /// curl config of a root hood, whatever the umask.
    #[cfg(unix)]
    #[test]
    fn child_trust_files_are_readable_by_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let prepared = prepare_child_env("127.0.0.1:1".parse().unwrap(), "PEM").unwrap();
        let env = &prepared.env;
        assert_eq!(mode(&env.dir), 0o755);
        for file in [&env.ca_pem_path, &env.curlrc_path, &env.brew_curlrc_path] {
            assert_eq!(mode(file), 0o644, "{}", file.display());
        }
        assert_eq!(std::fs::read_to_string(&env.ca_pem_path).unwrap(), "PEM");
    }

    #[test]
    fn curl_env_includes_curl_ca_bundle() {
        let v = fake_env().vars_for(Tool::Curl);
        assert!(v.contains_key("CURL_CA_BUNDLE"));
        assert!(v.contains_key("SSL_CERT_FILE"));
        assert!(v.contains_key("http_proxy"));
    }

    #[test]
    fn npm_env_includes_node_extra_ca() {
        let v = fake_env().vars_for(Tool::Npm);
        assert!(v.contains_key("NODE_EXTRA_CA_CERTS"));
        assert!(v.contains_key("npm_config_https_proxy"));
    }

    #[test]
    fn command_aliases_share_their_ecosystem_trust_profile() {
        let node = fake_env().vars_for(Tool::Npm);
        for tool in [Tool::Npx, Tool::Pnpx, Tool::Rush, Tool::Rushx, Tool::Bunx] {
            assert_eq!(fake_env().vars_for(tool), node, "{tool:?}");
        }

        assert_eq!(
            fake_env().vars_for(Tool::Pip3),
            fake_env().vars_for(Tool::Pip)
        );
        assert_eq!(
            fake_env().vars_for(Tool::Uvx),
            fake_env().vars_for(Tool::Uv)
        );
    }

    #[test]
    fn pdm_env_uses_documented_ca_bundle_overrides() {
        let v = fake_env().vars_for(Tool::Pdm);
        assert!(v.contains_key("REQUESTS_CA_BUNDLE"));
        assert!(v.contains_key("CURL_CA_BUNDLE"));
        assert!(v.contains_key("SSL_CERT_FILE"));
    }

    #[test]
    fn pip_env_uses_pip_cert_not_ssl_cert_file() {
        let v = fake_env().vars_for(Tool::Pip);
        assert!(v.contains_key("PIP_CERT"));
        assert!(!v.contains_key("SSL_CERT_FILE"));
    }

    #[test]
    fn cargo_env_uses_cargo_http_cainfo() {
        let v = fake_env().vars_for(Tool::Cargo);
        assert!(v.contains_key("CARGO_HTTP_CAINFO"));
        assert!(v.contains_key("SSL_CERT_FILE"));
    }

    #[test]
    fn brew_env_uses_curl_ca_bundle() {
        let v = fake_env().vars_for(Tool::Brew);
        assert!(v.contains_key("CURL_CA_BUNDLE"));
    }

    /// brew drops every CA variable but honors `HOMEBREW_CURLRC`.
    #[test]
    fn brew_env_points_homebrew_curl_at_hood_config() {
        let v = fake_env().vars_for(Tool::Brew);
        assert_eq!(
            v.get("HOMEBREW_CURLRC"),
            Some(&OsString::from("/tmp/brew-curlrc"))
        );
    }

    #[test]
    fn brew_curlrc_trusts_hood_and_pins_the_proxy() {
        let rc = brew_curlrc("http://127.0.0.1:1", Path::new("/t/hood.pem"), None);
        assert_eq!(
            String::from_utf8(rc).unwrap(),
            "proxy = \"http://127.0.0.1:1\"\nnoproxy = \"\"\ncacert = \"/t/hood.pem\"\n"
        );
    }

    /// The user's own config loads first, so hood's settings outrank it. A
    /// relative value names no file. Homebrew runs only on Unix, where
    /// `/home/u/...` is absolute; on Windows it lacks a drive and is not.
    #[cfg(unix)]
    #[test]
    fn brew_curlrc_loads_the_users_absolute_config_first() {
        let ca = Path::new("/t/hood.pem");
        let user = OsString::from("/home/u/my \"curl\\rc");
        let rc = String::from_utf8(brew_curlrc("http://p", ca, Some(&user))).unwrap();
        assert!(
            rc.starts_with("config = \"/home/u/my \\\"curl\\\\rc\"\nproxy = "),
            "{rc}"
        );
        let relative = brew_curlrc("http://p", ca, Some(OsStr::new("1")));
        assert_eq!(relative, brew_curlrc("http://p", ca, None));
    }

    fn osv(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn pacman_config_defaults_and_the_last_one_named_wins() {
        let (config, rest) = split_pacman_config(&osv(&["-Syu"])).unwrap();
        assert_eq!(config, Path::new("/etc/pacman.conf"));
        assert_eq!(rest, osv(&["-Syu"]));

        let args = osv(&["--config", "/a.conf", "-S", "--config=/b.conf", "vim"]);
        let (config, rest) = split_pacman_config(&args).unwrap();
        assert_eq!(config, Path::new("/b.conf"));
        assert_eq!(rest, osv(&["-S", "vim"]));
    }

    /// After `--`, a `--config` is a package name, not an option.
    #[test]
    fn pacman_config_after_double_dash_is_a_target() {
        let args = osv(&["-S", "--", "--config", "x"]);
        let (config, rest) = split_pacman_config(&args).unwrap();
        assert_eq!(config, Path::new("/etc/pacman.conf"));
        assert_eq!(rest, args);
    }

    #[test]
    fn pacman_sysroot_keeps_its_own_config() {
        assert!(split_pacman_config(&osv(&["--sysroot", "/mnt", "-S", "vim"])).is_none());
        assert!(split_pacman_config(&osv(&["--sysroot=/mnt", "-S", "vim"])).is_none());
    }

    #[test]
    fn pacman_conf_leads_with_hoods_xfercommand() {
        let conf = pacman_conf(
            b"[options]\nXferCommand = /mine %u %o\n",
            Path::new("/usr/bin/curl"),
            Path::new("/tmp/hood ca/curlrc"),
        )
        .unwrap();
        let conf = String::from_utf8(conf).unwrap();
        let hood = conf
            .find(
                "XferCommand = \"/usr/bin/curl\" -K \"/tmp/hood ca/curlrc\" -L -C - -f -o %o %u\n",
            )
            .unwrap();
        // The user's own comes after, so pacman keeps theirs.
        assert!(conf.find("XferCommand = /mine").unwrap() > hood, "{conf}");
        assert!(conf.contains("\n[options]\nXferCommand"), "{conf}");
    }

    #[test]
    fn pacman_conf_refuses_paths_xfercommand_cannot_spell() {
        let curlrc = Path::new("/tmp/curlrc");
        for bad in ["/odd\"dir/curl", "/odd\\dir/curl", "/odd\ndir/curl"] {
            assert!(
                pacman_conf(b"", Path::new(bad), curlrc).is_none(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn pacman_args_point_pacman_at_a_copy_of_its_config() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.conf");
        std::fs::write(&user, "[core]\nServer = https://example.invalid\n").unwrap();
        let mut env = fake_env();
        env.dir = dir.path().to_path_buf();
        let args = vec![
            OsString::from("--config"),
            user.into_os_string(),
            OsString::from("-Syw"),
        ];
        let out = env.pacman_args(args, Path::new("/usr/bin/curl")).unwrap();
        let ours = dir.path().join("pacman.conf");
        assert_eq!(
            out,
            vec![
                OsString::from("--config"),
                ours.clone().into(),
                "-Syw".into()
            ]
        );
        let conf = std::fs::read_to_string(ours).unwrap();
        assert!(conf.contains("-K \"/tmp/curlrc\""), "{conf}");
        assert!(
            conf.ends_with("[core]\nServer = https://example.invalid\n"),
            "{conf}"
        );

        // A config pacman cannot read is left for pacman to report.
        let missing = osv(&["--config", "/nonexistent/pacman.conf", "-S", "vim"]);
        assert_eq!(
            env.pacman_args(missing.clone(), Path::new("/usr/bin/curl"))
                .unwrap(),
            missing
        );
    }

    #[test]
    fn dnf_args_set_hoods_ca_for_every_repository_last() {
        let env = fake_env();
        let ours = osv(&[
            "--setopt=sslcacert=/tmp/hood.pem",
            "--setopt=*.sslcacert=/tmp/hood.pem",
        ]);
        let args = osv(&["download", "--setopt=fedora.sslcacert=/mine.pem", "vim"]);
        let mut want = args.clone();
        want.extend(ours.clone());
        assert_eq!(env.dnf_args(args), want);

        // After `--`, an argument is a package name.
        let out = env.dnf_args(osv(&["install", "--", "-odd"]));
        let mut want = osv(&["install"]);
        want.extend(ours);
        want.extend(osv(&["--", "-odd"]));
        assert_eq!(out, want);
    }

    /// The clears come first, so nothing of the user's survives to send a
    /// download around hood and nothing of hood's is cleared.
    #[test]
    fn apt_conf_replaces_the_users_transport_settings() {
        let conf = apt_conf("http://127.0.0.1:1", Path::new("/tmp/hood ca/ca.pem")).unwrap();
        for scheme in ["http", "https"] {
            let (before, after) = conf
                .split_once(&format!("#clear Acquire::{scheme};\n"))
                .unwrap();
            assert!(!before.contains("\nAcquire::"), "{conf}");
            for setting in [
                r#"Proxy "http://127.0.0.1:1""#,
                r#"Timeout "86400""#,
                r#"AllowRanges "false""#,
            ] {
                let line = format!("\nAcquire::{scheme}::{setting};\n");
                assert!(after.contains(&line), "{line:?} not in {conf}");
            }
        }
        assert!(
            conf.contains("\nAcquire::https::CaInfo \"/tmp/hood ca/ca.pem\";\n"),
            "{conf}"
        );
        assert!(apt_conf("http://127.0.0.1:1", Path::new("/odd\"dir/ca.pem")).is_none());
    }

    #[test]
    fn apt_args_end_the_options_with_hoods_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = fake_env();
        env.dir = dir.path().to_path_buf();
        let path = dir.path().join("apt.conf");
        let ours = [OsString::from("-c"), path.clone().into_os_string()];

        let args = osv(&["install", "-o", "Acquire::http::Proxy=DIRECT", "vim"]);
        let mut want = args.clone();
        want.extend(ours.clone());
        assert_eq!(env.apt_args(args).unwrap(), want);
        let conf = std::fs::read_to_string(&path).unwrap();
        assert!(conf.contains("CaInfo \"/tmp/hood.pem\""), "{conf}");

        // After `--`, an argument is a package name.
        let mut want = osv(&["install"]);
        want.extend(ours);
        want.extend(osv(&["--", "vim"]));
        assert_eq!(env.apt_args(osv(&["install", "--", "vim"])).unwrap(), want);
    }

    #[test]
    fn go_env_uses_ssl_cert_file_without_bridge() {
        let v = fake_env().vars_for(Tool::Go);
        assert!(v.contains_key("SSL_CERT_FILE"));
        assert!(!v.contains_key("GODEBUG"));
        assert!(!v.contains_key("GOPROXY"));
    }

    #[test]
    fn go_bridge_replaces_ca_override_and_exempts_loopback() {
        let mut env = fake_env();
        env.go = Some(GoChildEnv {
            goproxy: "http://127.0.0.1:12345/__hood_go/token/proxy".into(),
            gosumdb: "sum.golang.org http://127.0.0.1:12345/__hood_go/token/sumdb".into(),
        });
        let v = env.vars_for(Tool::Go);
        assert_eq!(
            v.get("GOPROXY"),
            Some(&OsString::from(
                "http://127.0.0.1:12345/__hood_go/token/proxy"
            )),
        );
        assert!(v.contains_key("GOSUMDB"));
        assert!(!v.contains_key("SSL_CERT_FILE"));
        assert_eq!(
            v.get("NO_PROXY"),
            Some(&OsString::from("127.0.0.1,localhost")),
        );
    }

    /// `hood exec` may run any of the tools, so it carries every variable any
    /// tool's profile sets. Derived from the profiles, so a variable added to
    /// one cannot be forgotten here.
    #[test]
    fn exec_env_is_superset() {
        let env = fake_env();
        let exec = env.vars_for_program(&Program::command("/tmp/example").unwrap());
        for &tool in Tool::SHIMMABLE {
            for key in env.vars_for(tool).keys() {
                assert!(
                    exec.contains_key(key),
                    "exec env lacks {key}, which {tool:?} sets"
                );
            }
        }
    }

    #[test]
    fn wget_env_uses_ssl_cert_file_only() {
        let v = fake_env().vars_for(Tool::Wget);
        assert!(v.contains_key("SSL_CERT_FILE"));
        // wget doesn't use NODE/PIP variants.
        assert!(!v.contains_key("NODE_EXTRA_CA_CERTS"));
        assert!(!v.contains_key("PIP_CERT"));
    }

    #[test]
    fn yarn_and_bun_share_npm_env() {
        for tool in [Tool::Yarn, Tool::Bun, Tool::Pnpm] {
            let v = fake_env().vars_for(tool);
            assert!(
                v.contains_key("NODE_EXTRA_CA_CERTS"),
                "{tool:?} should set NODE_EXTRA_CA_CERTS",
            );
            assert!(v.contains_key("npm_config_https_proxy"));
        }
    }

    #[test]
    fn uv_env_uses_uv_ca_cert_and_ssl_cert_file() {
        let v = fake_env().vars_for(Tool::Uv);
        assert!(v.contains_key("UV_CA_CERT"));
        assert!(v.contains_key("SSL_CERT_FILE"));
    }

    #[test]
    fn poetry_env_uses_poetry_and_requests_bundles() {
        let v = fake_env().vars_for(Tool::Poetry);
        assert!(v.contains_key("POETRY_REQUESTS_CA_BUNDLE"));
        assert!(v.contains_key("REQUESTS_CA_BUNDLE"));
    }

    #[test]
    fn pipx_env_matches_pip() {
        let v = fake_env().vars_for(Tool::Pipx);
        assert!(v.contains_key("PIP_CERT"));
    }

    #[test]
    fn zig_env_trusts_hood_for_any_build_step_tool() {
        let program = Program::command("/tmp/example").unwrap();
        let exec = fake_env().vars_for_program(&program);
        assert_eq!(fake_env().vars_for(Tool::Zig), exec);
    }

    #[test]
    fn project_config_cannot_route_around_the_proxy() {
        let npm = fake_env().vars_for(Tool::Npm);
        assert_eq!(
            npm.get("npm_config_noproxy"),
            Some(&OsString::from("invalid"))
        );
        let cargo = fake_env().vars_for(Tool::Cargo);
        assert_eq!(
            cargo.get("CARGO_HTTP_PROXY"),
            Some(&OsString::from("http://127.0.0.1:12345"))
        );
        let exec = fake_env().vars_for_program(&Program::command("/tmp/example").unwrap());
        assert!(exec.contains_key("CARGO_HTTP_PROXY") && exec.contains_key("npm_config_noproxy"));
    }

    /// Every tool can end up running git, which reads no other CA variable.
    #[test]
    fn every_child_is_told_where_git_finds_hoods_ca() {
        let env = fake_env();
        let exec = env.vars_for_program(&Program::command("/tmp/example").unwrap());
        let tools = Tool::SHIMMABLE.iter().map(|&tool| env.vars_for(tool));
        for vars in tools.chain([exec]) {
            assert_eq!(
                vars.get("GIT_SSL_CAINFO"),
                Some(&OsString::from("/tmp/hood.pem"))
            );
        }
    }

    #[test]
    fn no_proxy_is_neutralized_in_env() {
        // The overlay must blank out any inherited NO_PROXY so the child can't
        // route matching hosts around the proxy unscanned.
        let v = fake_env().vars_for(Tool::Curl);
        assert_eq!(v.get("NO_PROXY"), Some(&OsString::new()));
        assert_eq!(v.get("no_proxy"), Some(&OsString::new()));
    }

    #[test]
    fn libcurl_package_managers_set_curl_and_ssl_ca() {
        for tool in [
            Tool::Pacman,
            Tool::Paru,
            Tool::Makepkg,
            Tool::Dnf,
            Tool::Yum,
            Tool::Zypper,
            Tool::Rpm,
            Tool::Pkg,
            Tool::Apk,
            Tool::Apt,
            Tool::AptGet,
        ] {
            let v = fake_env().vars_for(tool);
            assert!(v.contains_key("CURL_CA_BUNDLE"), "{tool:?} CURL_CA_BUNDLE");
            assert!(v.contains_key("SSL_CERT_FILE"), "{tool:?} SSL_CERT_FILE");
            assert!(
                v.contains_key("SSL_CA_CERT_FILE"),
                "{tool:?} SSL_CA_CERT_FILE (libfetch)",
            );
            assert!(v.contains_key("https_proxy"), "{tool:?} proxy");
        }
    }

    #[test]
    fn iac_tools_configure_appropriate_trust_and_loopback_bypass() {
        let env = fake_env();

        let galaxy = env.vars_for(Tool::AnsibleGalaxy);
        assert_eq!(galaxy, env.vars_for(Tool::Pdm));

        for tool in [Tool::Terraform, Tool::Tofu] {
            let v = env.vars_for(tool);
            assert!(v.contains_key("SSL_CERT_FILE"), "{tool:?}");
            assert!(v.contains_key("GIT_SSL_CAINFO"), "{tool:?}");
            assert_eq!(v.get("NO_PROXY"), Some(&OsString::new()), "{tool:?}");
        }

        let pulumi = env.vars_for(Tool::Pulumi);
        assert!(pulumi.contains_key("SSL_CERT_FILE"));
        assert!(pulumi.contains_key("NODE_EXTRA_CA_CERTS"));
        assert!(pulumi.contains_key("PIP_CERT"));
        assert_eq!(
            pulumi.get("NO_PROXY"),
            Some(&OsString::from("127.0.0.1,localhost,::1"))
        );
        assert_eq!(
            pulumi.get("no_proxy"),
            Some(&OsString::from("127.0.0.1,localhost,::1"))
        );
    }

    #[test]
    fn yay_sets_go_fallback_roots_and_ca() {
        let v = fake_env().vars_for(Tool::Yay);
        assert!(v.contains_key("SSL_CERT_FILE"));
        assert!(v.contains_key("CURL_CA_BUNDLE"));
        assert!(v.contains_key("SSL_CA_CERT_FILE"));
        assert!(
            v.get("GODEBUG")
                .is_some_and(|g| g.to_string_lossy().contains("x509usefallbackroots=1"))
        );
    }

    #[test]
    fn exec_superset_includes_libfetch_ca() {
        let program = Program::command("/tmp/example").unwrap();
        let v = fake_env().vars_for_program(&program);
        assert!(v.contains_key("SSL_CA_CERT_FILE"));
    }

    #[test]
    fn curl_args_follow_the_platform() {
        let env = fake_env();
        let shim = env.args_for_program(&Program::Tool(Tool::Curl));
        // `hood exec -- curl.exe` is curl too and needs the same flags, since
        // the exec env vars never reach Schannel.
        let exec_curl = env.args_for_program(&Program::command("curl.exe").unwrap());
        if cfg!(windows) {
            assert_eq!(shim[0], "--cacert");
            assert_eq!(shim[1], env.ca_pem_path.as_os_str());
            assert_eq!(shim[2], "--ssl-revoke-best-effort");
            assert_eq!(exec_curl, shim);
            assert!(
                env.vars_for(Tool::Cargo)
                    .contains_key("CARGO_HTTP_CHECK_REVOKE")
            );
        } else {
            assert!(shim.is_empty());
            assert!(exec_curl.is_empty());
            assert!(
                !env.vars_for(Tool::Cargo)
                    .contains_key("CARGO_HTTP_CHECK_REVOKE")
            );
        }
        assert!(env.args_for_program(&Program::Tool(Tool::Npm)).is_empty());
        // A non-curl exec target gets nothing, even on Windows.
        assert!(
            env.args_for_program(&Program::command("node.exe").unwrap())
                .is_empty()
        );
    }
}
