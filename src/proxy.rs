//! HTTP/1.1 forward proxy with transparent TLS interception.
//!
//! The proxy binds an ephemeral port on `127.0.0.1` (never any other
//! interface) and handles two request shapes:
//!
//! - Absolute-form requests like `GET http://example.com/path HTTP/1.1`
//!   (plaintext HTTP). The proxy opens a fresh upstream TCP connection,
//!   forwards the request, buffers the response body, scans it, and either
//!   forwards the response or returns a synthetic 451 to the client.
//!
//! - `CONNECT host:port` (TLS tunnels). The proxy answers `200 Connection
//!   Established`, terminates TLS on the upgraded stream using a leaf cert
//!   minted by the ephemeral `Ca`, and serves HTTP/1.1 on the decrypted
//!   side — feeding requests through the same forward-and-scan path as the
//!   plaintext branch.
//!
//! - Absolute-form `https://` requests, accepted only when
//!   [`Config::with_zig_clients`] is enabled. Zig's HTTP client cannot trust
//!   hood's CA, so its CONNECT is refused with 405 and it falls back to
//!   absolute form; hood performs the verified upstream TLS handshake itself.
//!   The plaintext leg never leaves loopback.
//!
//! - Homebrew, when [`Config::with_brew_clients`] is enabled. brew gives up
//!   on a download that is silent for five seconds, so a body held longer
//!   than a second is kept alive with a trickle of its own first bytes; and
//!   brew's git, which cannot be handed hood's CA, is tunnelled uninspected.
//!
//! - Git fetches (`POST …/git-upload-pack`), by any other client. The answer is
//!   a pack no scanner can read, so the files in it are unpacked and scanned in
//!   its place.
//!
//! Hop-by-hop headers are stripped on both legs and `Accept-Encoding` is forced
//! to `identity` on outbound so bodies rarely need decoding. Some origins store
//! only gzip and send it regardless (`NuGet`'s `registration5-gz-*`). Whatever
//! arrives, the bytes scanned are the bytes delivered, with no
//! `Content-Encoding` left for the client to apply: a client that accepts gzip
//! gets the decoded body, any other the gzip file itself. Other codings are
//! uninspectable.
//!
//! Response bodies are held until assessment. A body within the configured
//! in-memory limit is buffered and scanned in RAM; a larger one spills to a
//! temp file and is scanned from disk (cleave memory-maps it) up to the
//! configured scan limit. Past that limit nothing more is written, and the
//! scanner decides the download unscanned ([`Scanner::scan_limit`]). Forwarded
//! large bodies stream back from the spill file, so a multi-gigabyte transfer
//! never materializes whole in RAM.

use std::convert::Infallible;
use std::io::Write as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, Bytes};
use flate2::write::MultiGzDecoder;
use futures_util::{StreamExt, TryStreamExt};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, BodyStream, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue, IF_RANGE, LOCATION, RANGE, USER_AGENT,
};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;

use crate::ca::{Ca, CaResolver};
use crate::git_fetch::{self, FetchRequest, Fetched};
use crate::go_bridge;
use crate::output::ShownUrl;
use crate::scanner::{
    Anticipated, BlockReason, Disclosure, DiskScanRequest, ScanRequest, Scanner, Verdict, hash_file,
};
use crate::tools::resolve_real_binary;

/// The proxy's response body. A [`BoxBody`] so one return type covers three
/// shapes: a fully-buffered small response ([`full_body`]), an upstream body
/// streamed straight through ([`passthrough_body`]), and a large payload
/// streamed back from its on-disk spill file.
type ProxyBody = BoxBody<Bytes, std::io::Error>;

/// Wrap fully-buffered bytes as a [`ProxyBody`].
fn full_body(bytes: Bytes) -> ProxyBody {
    // `Full`'s error type is `Infallible`; widen it to the boxed error type.
    Full::new(bytes).map_err(|e| match e {}).boxed()
}

/// An upstream body as it arrives, unbuffered.
fn passthrough_body(body: Incoming) -> ProxyBody {
    body.map_err(std::io::Error::other).boxed()
}

/// The most compressed input decoded into one frame. Gzip expands at most
/// about 1000 to 1, so a frame stays under 17 MiB however hostile the body, and
/// the size policy sees each frame before the next is decoded.
const GUNZIP_STEP: usize = 16 * 1024;

/// Headers that describe a body as encoded, and so are wrong once it is decoded.
const DESCRIBES_ENCODED_BODY: &[&str] = &[
    "content-encoding",
    "content-length",
    "content-md5",
    "content-digest",
    "repr-digest",
    "digest",
];

/// Decode a gzip-encoded upstream body as it arrives. A corrupt or truncated
/// one ends in an error. An empty one is empty: servers label those too. The
/// response's `headers` lose whatever [`DESCRIBES_ENCODED_BODY`].
fn gunzip_body(headers: &mut HeaderMap, body: Incoming) -> ProxyBody {
    for stale in DESCRIBES_ENCODED_BODY {
        headers.remove(*stale);
    }
    let start = Some((body, Bytes::new(), None));
    let frames = futures_util::stream::try_unfold(start, |state| async move {
        let Some((mut body, mut input, mut decoder)) = state else {
            return Ok::<_, std::io::Error>(None);
        };
        if input.is_empty() {
            let Some(frame) = body.frame().await else {
                let rest = decoder.map_or_else(|| Ok(Vec::new()), MultiGzDecoder::finish)?;
                return Ok(Some((Frame::data(Bytes::from(rest)), None)));
            };
            input = frame
                .map_err(std::io::Error::other)?
                .into_data()
                .unwrap_or_default();
        }
        let step = input.split_to(input.len().min(GUNZIP_STEP));
        let output = if step.is_empty() {
            Vec::new()
        } else {
            let decoder = decoder.get_or_insert_with(|| MultiGzDecoder::new(Vec::new()));
            decoder.write_all(&step)?;
            std::mem::take(decoder.get_mut())
        };
        let frame = Frame::data(Bytes::from(output));
        Ok(Some((frame, Some((body, input, decoder)))))
    });
    BodyExt::boxed(StreamBody::new(frames))
}

/// Upper bound on a response body buffered *in memory* for scanning. Larger
/// responses spill to a temp file and are scanned from there; cleave
/// memory-maps it, so scanning costs no more either way. Enough for nearly every
/// package, and small enough that a burst of parallel downloads stays cheap.
const MAX_BODY_BYTES_DEFAULT: u64 = 64 * 1024 * 1024;

/// How long reaching an origin may take: TCP connect, then TLS handshake, each.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an origin may take to send response headers. Registries that
/// build an archive on request answer slowly, so this is generous.
const UPSTREAM_RESPONSE_TIMEOUT: Duration = Duration::from_mins(2);

/// How long an origin may leave a response body idle. Per frame, so a slow
/// but moving multi-gigabyte download is never cut off.
const UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_mins(2);

/// How long a Homebrew download is held in silence, and then how often a
/// little of it is released. brew's curl runs with `--speed-limit 100
/// --speed-time 5`: five seconds under 100 bytes a second and it gives up.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// Bytes of a held body released each [`KEEPALIVE_INTERVAL`]: a few times
/// the rate brew's curl insists on.
const KEEPALIVE_BYTES: usize = 256;

/// The most of a held body's start kept for release as keepalive, enough for
/// a hold of over four minutes.
const KEEPALIVE_HEAD: usize = 64 * 1024;

/// The shortest body worth assessing. `rm *` is four bytes; nothing shorter
/// does harm even handed straight to a shell, and what servers do send that
/// short is `OK`, `{}` and `1`. Such bytes are shared by unrelated servers, so
/// a verdict on them is a verdict on some other download.
const MIN_PAYLOAD_BYTES: usize = 4;

/// Hop-by-hop headers per RFC 7230 §6.1. These never propagate end-to-end.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Configuration for a new proxy instance.
#[derive(Debug, Clone)]
pub struct Config {
    /// Maximum response body buffered in RAM for scanning. Larger responses
    /// spill to disk and are scanned from there.
    max_body_bytes: u64,
    /// Maximum response body inspected; `u64::MAX`, the default, inspects
    /// everything. Larger responses are decided by [`Scanner::scan_limit`].
    max_scan_bytes: u64,
    /// Bind address. Forced to a loopback address for safety.
    bind: SocketAddr,
    /// Additional roots used to verify upstream TLS. Intended for private PKI
    /// and deterministic tests; native platform roots are always loaded too.
    extra_upstream_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// Refuse CONNECT from Zig's HTTP client; accept absolute-form `https://`.
    zig_clients: bool,
    /// Take git at its word; see [`Config::with_git_clients`].
    git_clients: bool,
    /// Keep Homebrew's held downloads alive; tunnel its git uninspected.
    brew_clients: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_body_bytes: MAX_BODY_BYTES_DEFAULT,
            max_scan_bytes: u64::MAX,
            // 127.0.0.1:0 → kernel-assigned ephemeral port.
            bind: ([127, 0, 0, 1], 0).into(),
            extra_upstream_roots: Vec::new(),
            zig_clients: false,
            git_clients: false,
            brew_clients: false,
        }
    }
}

impl Config {
    /// Set the in-memory and total scan limits.
    ///
    /// # Errors
    ///
    /// Returns an error if `max_body_bytes` is zero or exceeds
    /// `max_scan_bytes`.
    pub fn with_scan_limits(mut self, max_body_bytes: u64, max_scan_bytes: u64) -> Result<Self> {
        if max_body_bytes == 0 {
            bail!("max_body_bytes must be greater than zero");
        }
        if max_scan_bytes < max_body_bytes {
            bail!(
                "max_scan_bytes ({max_scan_bytes}) must be at least max_body_bytes ({max_body_bytes})",
            );
        }
        self.max_body_bytes = max_body_bytes;
        self.max_scan_bytes = max_scan_bytes;
        Ok(self)
    }

    /// Inspect at most `limit` bytes of a response, deciding anything larger
    /// with [`Scanner::scan_limit`]; `None` inspects everything.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit` is below the in-memory buffer size.
    pub fn with_scan_limit(self, limit: Option<u64>) -> Result<Self> {
        let max_body_bytes = self.max_body_bytes;
        self.with_scan_limits(max_body_bytes, limit.unwrap_or(u64::MAX))
    }

    /// Set the listener address.
    ///
    /// # Errors
    ///
    /// Returns an error unless `bind` is loopback-only.
    pub fn with_bind(mut self, bind: SocketAddr) -> Result<Self> {
        if !bind.ip().is_loopback() {
            bail!("refusing to bind on non-loopback address: {}", bind.ip());
        }
        self.bind = bind;
        Ok(self)
    }

    /// Add roots used to verify private upstream TLS endpoints.
    #[must_use]
    pub fn with_extra_upstream_roots(
        mut self,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Self {
        self.extra_upstream_roots = roots;
        self
    }

    /// Serve Zig's `std.http` client, which trusts only fixed system stores.
    ///
    /// CONNECT requests with Zig's default user agent are refused, so Zig
    /// falls back to absolute-form requests; those `https://` requests are
    /// accepted and fetched over verified upstream TLS. Every other client
    /// keeps the CONNECT/MITM path. A client misreporting its user agent only
    /// chooses which scanned path it takes, and fails closed on the wrong one.
    #[must_use]
    pub const fn with_zig_clients(mut self, enabled: bool) -> Self {
        self.zig_clients = enabled;
        self
    }

    /// Relay what git servers say besides packs without judging it.
    ///
    /// git parses a list of refs; it never runs or saves one. Skipping it
    /// spares a fetch with nothing new the cost of loading the scanner. Any
    /// client may claim to be git, and another might run what it is sent, so
    /// this is enabled only when git is what hood runs.
    #[must_use]
    pub const fn with_git_clients(mut self, enabled: bool) -> Self {
        self.git_clients = enabled;
        self
    }

    /// Serve Homebrew, whose two clients each need an accommodation.
    ///
    /// brew's curl abandons a download that stays silent for five seconds,
    /// sooner than a large one can be fetched and assessed. A body held
    /// longer than a second is therefore answered with the upstream headers
    /// and a trickle of its own first bytes, the rest following only once
    /// it is cleared; a blocked one is cut off instead. brew keeps a file
    /// only when its transfer completes, and it is never offered a resume
    /// (`Range` is dropped, `Accept-Ranges: none` sent), so what a blocked
    /// transfer leaves behind cannot be finished later from a fragment hood
    /// has no way to judge.
    ///
    /// brew's git cannot be made to trust hood's CA: brew scrubs every git
    /// setting from its environment. Its CONNECT tunnels are relayed without
    /// interception, so what git fetches is not inspected;
    /// [`Handle::take_git_tunnelled`] says whether any were.
    ///
    /// Both are chosen by user agent (`Homebrew/…`, `git/…`). Any client may
    /// claim either, which is why this is enabled only when brew is what
    /// hood runs.
    #[must_use]
    pub const fn with_brew_clients(mut self, enabled: bool) -> Self {
        self.brew_clients = enabled;
        self
    }
}

/// A ready-to-bind proxy. Cheap to clone (everything is `Arc` inside).
#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}

struct Inner {
    scanner: Arc<dyn Scanner>,
    ca: Ca,
    /// Built on first use: loading platform roots takes ~130 ms on macOS,
    /// longer than many child commands run. See [`Inner::upstream_tls`].
    upstream_tls: tokio::sync::OnceCell<Arc<ClientConfig>>,
    go_bridge_token: String,
    /// Whether brew's git has fetched anything; see
    /// [`Handle::take_git_tunnelled`].
    git_tunnelled: Arc<AtomicBool>,
    /// See [`Handle::pin_submodules`].
    git_pins: Arc<git_fetch::Pins>,
    /// Whether this run has yet warned that a client rejects hood's CA.
    ca_rejection_reported: AtomicBool,
    config: Config,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("config", &self.inner.config)
            .field("scanner", &self.inner.scanner)
            .finish()
    }
}

impl Proxy {
    /// Build a proxy. Generates an ephemeral CA; native TLS roots for
    /// verifying upstream servers load in the background once it is spawned.
    ///
    /// # Errors
    ///
    /// Returns an error if certificate or route-token generation fails.
    pub fn new(scanner: Arc<dyn Scanner>, config: Config) -> Result<Self> {
        let ca = Ca::generate()?;
        // An independent 128-bit route token for the loopback Go bridge. It
        // must not be derived from the CA certificate, which is deliberately
        // shared with the child process and is not secret key material.
        let mut random = [0_u8; 16];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut random)
            .map_err(|error| anyhow!("generate Go bridge route token: {error:?}"))?;
        let go_bridge_token = crate::scanner::hex(&random);

        Ok(Self {
            inner: Arc::new(Inner {
                scanner,
                ca,
                upstream_tls: tokio::sync::OnceCell::new(),
                go_bridge_token,
                git_tunnelled: Arc::default(),
                git_pins: Arc::default(),
                ca_rejection_reported: AtomicBool::new(false),
                config,
            }),
        })
    }

    /// PEM of the ephemeral root CA — write this to a file and point child
    /// processes at it via the tool-specific env var.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        self.inner.ca.root_pem()
    }

    /// Unpredictable per-run token protecting the loopback Go bridge route.
    #[must_use]
    pub fn go_bridge_token(&self) -> &str {
        &self.inner.go_bridge_token
    }

    /// Bind the listener and start accepting. Returns a handle for shutdown.
    ///
    /// # Errors
    ///
    /// Returns an error if the listener cannot bind or report its address.
    pub async fn spawn(self) -> Result<Handle> {
        let listener = TcpListener::bind(self.inner.config.bind)
            .await
            .with_context(|| format!("bind {}", self.inner.config.bind))?;
        let addr = listener.local_addr().context("local_addr")?;
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(accept_loop(listener, self.clone(), shutdown.clone()));
        // Load upstream roots while the child starts rather than delaying it.
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            if let Err(e) = inner.upstream_tls().await {
                tracing::warn!(error = %format!("{e:#}"), "upstream TLS unavailable");
            }
        });
        Ok(Handle {
            addr,
            git_tunnelled: Arc::clone(&self.inner.git_tunnelled),
            git_pins: Arc::clone(&self.inner.git_pins),
            shutdown,
            task: Some(task),
        })
    }
}

impl Inner {
    /// Upstream TLS client configuration, built once off the async workers.
    /// Every HTTPS forward waits for it; a failure fails that forward closed
    /// and is retried on the next one.
    async fn upstream_tls(&self) -> Result<Arc<ClientConfig>> {
        self.upstream_tls
            .get_or_try_init(|| async {
                let extra = self.config.extra_upstream_roots.clone();
                let (tx, rx) = tokio::sync::oneshot::channel();
                // A detached thread, not `spawn_blocking`: runtime shutdown
                // waits for blocking tasks, which would charge this load to
                // runs that finish without needing it.
                std::thread::Builder::new()
                    .name("hood-tls-roots".to_owned())
                    .spawn(move || drop(tx.send(upstream_tls_config(&extra))))
                    .context("spawn upstream TLS loader")?;
                rx.await.context("upstream TLS loader exited")?
            })
            .await
            .cloned()
    }
}

/// Shared rustls crypto provider, built once per process.
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

/// Platform trust roots, loaded once per process and shared by the proxy's
/// upstream verifier and the Beamline client. Loading takes ~130 ms on macOS,
/// so it runs on background threads; [`Proxy::spawn`] starts it while the
/// child process starts.
pub(crate) fn native_roots() -> &'static RootCertStore {
    static ROOTS: std::sync::OnceLock<RootCertStore> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        let native = rustls_native_certs::load_native_certs();
        for error in &native.errors {
            tracing::debug!(%error, "native trust store partly unreadable");
        }
        let mut roots = RootCertStore::empty();
        // Platform stores routinely hold roots rustls cannot use (expired,
        // unsupported algorithms); skipping them is expected, so only counted.
        let (added, ignored) = roots.add_parsable_certificates(native.certs);
        tracing::debug!(added, ignored, "native trust roots loaded");
        roots
    })
}

/// Build the verifier for upstream servers from the platform roots plus any
/// configured extras. Unlike the platform's, a configured root that rustls
/// rejects is an error: someone chose it, and expects it to be trusted.
fn upstream_tls_config(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<Arc<ClientConfig>> {
    let mut roots = native_roots().clone();
    for cert in extra_roots {
        roots
            .add(cert.clone())
            .context("add configured upstream TLS root")?;
    }
    if roots.is_empty() {
        bail!("no native TLS roots found; cannot verify upstream servers");
    }
    let mut config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .context("configure upstream TLS")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Running-proxy handle. Drop or `stop()` to terminate.
#[derive(Debug)]
pub struct Handle {
    /// Bound address (with the kernel-assigned port resolved).
    pub addr: SocketAddr,
    git_tunnelled: Arc<AtomicBool>,
    git_pins: Arc<git_fetch::Pins>,
    shutdown: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Handle {
    /// Whether brew's git fetched anything, uninspected, since this was last
    /// asked; see [`Config::with_brew_clients`].
    #[must_use]
    pub fn take_git_tunnelled(&self) -> bool {
        self.git_tunnelled.swap(false, Ordering::Relaxed)
    }

    /// Scan a submodule at each of these commits too, if it is fetched: its
    /// parent, which names them, was fetched by an earlier command.
    pub fn pin_submodules(&self, commits: impl IntoIterator<Item = String>) {
        self.git_pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(commits);
    }

    /// Signal shutdown and wait for the accept loop to exit.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            // Best-effort: connection failures are logged at their source.
            drop(task.await);
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// How long the accept loop pauses after a failed accept. Running out of file
/// descriptors fails every accept at once; retrying immediately would spin.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

async fn accept_loop(listener: TcpListener, proxy: Proxy, shutdown: CancellationToken) {
    loop {
        tokio::select! {
            biased;
            // Cancellation is sticky, so a stop issued before this loop first
            // polls is still seen.
            () = shutdown.cancelled() => {
                tracing::debug!("proxy shutdown");
                return;
            }
            acc = listener.accept() => match acc {
                Ok((stream, peer)) => {
                    tracing::trace!(%peer, "accept");
                    // A TLS answer goes out in several small writes. Nagle's
                    // algorithm would hold each until the client acknowledged
                    // the last, which Linux delays by 40 ms. Advisory, as in
                    // `upstream_request`.
                    drop(stream.set_nodelay(true));
                    tokio::spawn(serve_inbound_plain(stream, proxy.clone()));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                }
            }
        }
    }
}

/// Serve an inbound plaintext connection. Handles both plain HTTP forwarding
/// and CONNECT upgrades (which transition into the TLS-MITM path).
async fn serve_inbound_plain(stream: TcpStream, proxy: Proxy) {
    let svc = service_fn(move |req| {
        let proxy = proxy.clone();
        async move { Ok::<_, Infallible>(proxy.dispatch_inbound(req, None).await) }
    });
    if let Err(e) = server_http1::Builder::new()
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades()
        .await
    {
        tracing::trace!(error = %e, "inbound connection ended");
    }
}

/// Serve the inside of a CONNECT tunnel. `origin` (`https://host:port` for
/// decrypted TLS, `http://host:port` for plaintext) comes from the original
/// CONNECT and tells us how to reach upstream.
async fn serve_inbound_tunnel<IO>(stream: IO, proxy: Proxy, origin: String)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let origin = Arc::<str>::from(origin);
    let svc = service_fn(move |req| {
        let proxy = proxy.clone();
        let origin = Arc::clone(&origin);
        async move { Ok::<_, Infallible>(proxy.dispatch_inbound(req, Some(origin)).await) }
    });
    if let Err(e) = server_http1::Builder::new()
        .serve_connection(TokioIo::new(stream), svc)
        .await
    {
        tracing::trace!(error = %e, "tunnel connection ended");
    }
}

impl Proxy {
    /// Top-level request dispatcher. `tunnel_origin` is `Some(scheme://host:port)`
    /// when we're handling the inside of a CONNECT tunnel.
    async fn dispatch_inbound(
        &self,
        mut req: Request<Incoming>,
        tunnel_origin: Option<Arc<str>>,
    ) -> Response<ProxyBody> {
        // CONNECT only ever arrives on the plaintext side.
        if req.method() == Method::CONNECT && tunnel_origin.is_none() {
            // Zig's CONNECT never carries caller headers, so it always sends
            // the default `zig/<version> (std.http)` user agent.
            let agent = user_agent(req.headers());
            if self.inner.config.brew_clients && agent.starts_with("git/") {
                return self.tunnel_git(req).await;
            }
            if self.inner.config.zig_clients && agent.starts_with("zig/") {
                // A 4xx, not 5xx: Zig treats a server error as possibly
                // transient and keeps trying to tunnel.
                tracing::debug!(authority = ?req.uri().authority(), "refuse Zig CONNECT; expecting absolute-form https");
                return error_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "send absolute-form requests instead of CONNECT",
                );
            }
            return self.handle_connect(req);
        }

        // Go on macOS cannot trust hood's ephemeral CA from SSL_CERT_FILE.
        // Its module and sumdb requests instead arrive as authenticated,
        // origin-form loopback HTTP requests. Restore the encoded upstream URL
        // before feeding them into the normal verified+scanned forward path.
        let mut go_bridge_request = false;
        if tunnel_origin.is_none() && req.uri().path().starts_with(go_bridge::ROUTE_PREFIX) {
            if !matches!(*req.method(), Method::GET | Method::HEAD) {
                return error_response(StatusCode::METHOD_NOT_ALLOWED, "Go bridge requires GET");
            }
            match go_bridge::resolve_request(req.uri(), &self.inner.go_bridge_token) {
                Ok(Some(target)) => match target.as_str().parse::<Uri>() {
                    Ok(uri) => {
                        *req.uri_mut() = uri;
                        go_bridge_request = true;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "invalid Go bridge target URI");
                        return error_response(StatusCode::BAD_REQUEST, "invalid Go bridge target");
                    }
                },
                Ok(None) => {
                    return error_response(StatusCode::NOT_FOUND, "unknown Go bridge route");
                }
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "invalid Go bridge request");
                    return error_response(StatusCode::BAD_REQUEST, "invalid Go bridge request");
                }
            }
        }

        match self
            .handle_forward(req, tunnel_origin, go_bridge_request)
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "forward failed");
                error_response(StatusCode::BAD_GATEWAY, "upstream error")
            }
        }
    }

    /// Relay git's CONNECT tunnel to its origin without interception; see
    /// [`Config::with_brew_clients`]. The origin is dialed before the tunnel
    /// is confirmed, so git hears of an unreachable one as a proxy error.
    async fn tunnel_git(&self, mut req: Request<Incoming>) -> Response<ProxyBody> {
        let Some(authority) = req.uri().authority().cloned() else {
            return error_response(StatusCode::BAD_REQUEST, "CONNECT requires authority");
        };
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = authority.port_u16().unwrap_or(443);
        let dial = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)));
        let mut upstream = match dial.await {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(error)) => {
                tracing::warn!(%authority, %error, "git tunnel connect failed");
                return error_response(StatusCode::BAD_GATEWAY, "upstream error");
            }
            Err(_) => {
                tracing::warn!(%authority, "git tunnel connect timed out");
                return error_response(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
            }
        };
        self.inner.git_tunnelled.store(true, Ordering::Relaxed);
        tracing::debug!(%authority, "tunnel git (uninspected)");
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let relayed = match on_upgrade.await {
                Ok(upgraded) => {
                    tokio::io::copy_bidirectional(&mut TokioIo::new(upgraded), &mut upstream)
                        .await
                        .map(drop)
                        .map_err(|error| error.to_string())
                }
                Err(error) => Err(error.to_string()),
            };
            if let Err(error) = relayed {
                tracing::debug!(%authority, error, "git tunnel ended");
            }
        });
        Response::new(full_body(Bytes::new()))
    }

    fn handle_connect(&self, mut req: Request<Incoming>) -> Response<ProxyBody> {
        let Some(authority) = req.uri().authority().cloned() else {
            return error_response(StatusCode::BAD_REQUEST, "CONNECT requires authority");
        };
        // The leaf's name when the client sends no SNI: the bare host, since
        // an IPv6 literal is bracketed in an authority but not in a SAN.
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let proxy = self.clone();
        // Take the OnUpgrade future before spawning so the spawned task does
        // not need to hold the Request<Incoming> across .await.
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(run_mitm_after_upgrade(
            proxy,
            on_upgrade,
            authority.to_string(),
            host,
        ));
        Response::new(full_body(Bytes::new()))
    }
}

async fn run_mitm_after_upgrade(
    proxy: Proxy,
    on_upgrade: hyper::upgrade::OnUpgrade,
    authority: String,
    host: String,
) {
    let upgraded = match on_upgrade.await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(authority, error = %e, "upgrade failed");
            return;
        }
    };
    let mut io = TokioIo::new(upgraded);
    // Some clients (pnpm, Zig) tunnel plain HTTP for `http://` URLs. A TLS
    // stream opens with a handshake record; anything else is served as HTTP.
    let mut first = [0_u8; 1];
    match io.read(&mut first).await {
        Ok(0) => return,
        Ok(_) => {}
        Err(e) => {
            if is_client_hangup(&e) {
                tracing::debug!(authority, error = %e, "tunnel read failed");
            } else {
                tracing::warn!(authority, error = %e, "tunnel read failed");
            }
            return;
        }
    }
    let io = Prefixed {
        first: Some(first[0]),
        io,
    };
    if first[0] != TLS_HANDSHAKE {
        tracing::debug!(authority, "plaintext HTTP tunnel");
        serve_inbound_tunnel(io, proxy, format!("http://{authority}")).await;
        return;
    }
    let resolver = CaResolver::new(proxy.inner.ca.clone(), host);
    let mut server_config = match ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
    {
        Ok(builder) => builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver)),
        Err(e) => {
            tracing::warn!(authority, error = %e, "tls config failed");
            return;
        }
    };
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = match TlsAcceptor::from(Arc::new(server_config)).accept(io).await {
        Ok(s) => s,
        Err(e) => {
            if is_client_hangup(&e) {
                tracing::debug!(authority, error = %e, "tls accept failed");
            } else if !rejects_hood_ca(&e) {
                tracing::warn!(authority, error = %e, "tls accept failed");
            } else if !proxy
                .inner
                .ca_rejection_reported
                .swap(true, Ordering::Relaxed)
            {
                tracing::warn!(
                    authority,
                    error = %e,
                    "tls accept failed: client does not trust hood's CA; repeats are logged at debug"
                );
            } else {
                tracing::debug!(authority, error = %e, "tls accept failed");
            }
            return;
        }
    };
    // From this point on, traffic is plaintext HTTP/1.1 inside our TLS server.
    serve_inbound_tunnel(tls, proxy, format!("https://{authority}")).await;
}

/// Whether `e` means the client hung up or stalled rather than that hood
/// failed. Browsers and tools routinely open speculative connections and
/// drop them mid-handshake, so these are not worth a warning.
fn is_client_hangup(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{
        BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof,
    };
    matches!(
        e.kind(),
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe | TimedOut
    )
}

/// Whether the client aborted the handshake because it does not trust the
/// leaf hood minted. Go on macOS and Windows sends `bad_certificate`; other
/// TLS stacks send `unknown_ca` or `certificate_unknown`.
fn rejects_hood_ca(e: &std::io::Error) -> bool {
    use rustls::AlertDescription::{BadCertificate, CertificateUnknown, UnknownCA};
    matches!(
        e.get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::AlertReceived(
            BadCertificate | CertificateUnknown | UnknownCA
        ))
    )
}

/// TLS record content type of a handshake, the first byte of every TLS stream.
const TLS_HANDSHAKE: u8 = 0x16;

/// A stream that yields one already-read byte before the rest of `io`.
struct Prefixed<IO> {
    first: Option<u8>,
    io: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Prefixed<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() > 0
            && let Some(byte) = this.first.take()
        {
            buf.put_slice(&[byte]);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Prefixed<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl Proxy {
    async fn handle_forward(
        &self,
        mut req: Request<Incoming>,
        tunnel_origin: Option<Arc<str>>,
        go_bridge_request: bool,
    ) -> Result<Response<ProxyBody>> {
        let (mut target_url, host_header) = resolve_target(
            &req,
            tunnel_origin.as_deref(),
            go_bridge_request || self.inner.config.zig_clients,
        )?;
        // A Go bridge redirect resolves against the request as configured,
        // credentials included; see `take_url_authorization`.
        let redirect_base = go_bridge_request.then(|| target_url.clone());
        let disclosure = disclosure(req.method(), req.headers(), &target_url);
        let url_authorization = take_url_authorization(&mut target_url)?;
        // Captured before `req` is consumed by the upstream call: a HEAD request
        // never carries a response body to scan.
        let method = req.method().clone();
        let brew_curl =
            self.inner.config.brew_clients && user_agent(req.headers()).starts_with("Homebrew/");
        let scan_url = target_url.to_string();
        let (git, advertisement) = git_request(&req, &scan_url);
        // A cut-off transfer is only detectable under HTTP/1.1 framing. Cargo's
        // git gives up on silence too, and unpacking a repository takes longer
        // than scanning a file; a pack cut short fails its checksum.
        let keepalive = (brew_curl || git) && req.version() == Version::HTTP_11;
        // The bare address to dial and verify: `host_str()` brackets an IPv6
        // literal, a form neither the socket nor the TLS server name accepts.
        let host = bare_host(&target_url)?;
        let is_https = target_url.scheme() == "https";
        let port = target_url.port().unwrap_or(if is_https { 443 } else { 80 });

        // Rewrite request: switch to origin-form URI, drop hop-by-hop, force identity encoding.
        let mut origin_form = target_url.path().to_owned();
        if let Some(q) = target_url.query() {
            origin_form.push('?');
            origin_form.push_str(q);
        }
        let new_uri: Uri = origin_form.parse().context("rebuild origin-form uri")?;
        *req.uri_mut() = new_uri;

        let headers = req.headers_mut();
        strip_hop_by_hop(headers)?;
        // Some clients send Proxy-Connection; hop-by-hop strip covers it. Reset Host.
        headers.insert(HOST, HeaderValue::try_from(host_header.as_str())?);
        if let Some(authorization) = url_authorization {
            headers.insert(AUTHORIZATION, authorization);
        }
        // Ask for identity, so there is rarely anything to decode for scanning.
        let gzip_accepted = accepts_gzip(headers);
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        if brew_curl {
            // No resuming: see `Config::with_brew_clients`.
            headers.remove(RANGE);
            headers.remove(IF_RANGE);
        }

        let (req, wants) = upstream_body(req, git).await?;
        let git_talk = self.inner.config.git_clients && (advertisement || git && wants.is_none());
        // Whatever the scanner can do without the response starts with the
        // request, so that it and the download overlap.
        let early = if method == Method::HEAD || git_talk {
            Anticipated::default()
        } else {
            Arc::clone(&self.inner.scanner).anticipate(&scan_url, disclosure)
        };

        // One upstream connection per request: nothing is pooled, so nothing
        // one request did can be reused by another.
        let response = upstream_request(&self.inner, &host, port, is_https, req).await?;
        let (mut parts, body) = response.into_parts();
        if let Some(base) = &redirect_base {
            rewrite_go_bridge_location(&mut parts.headers, base, &self.inner.go_bridge_token)?;
        }
        if brew_curl {
            parts
                .headers
                .insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
        }

        // A response with no body — a HEAD reply, a 204/304, or an explicit zero
        // length — has nothing to scan; handing an empty buffer to the analyzer
        // just yields a spurious "unexpected end of file" block. Its headers are
        // kept (a HEAD's echoed Content-Length), but its body is sent empty, not
        // streamed: whatever upstream framing might still deliver is unscanned.
        if is_bodiless(&method, &parts) {
            tracing::debug!(url = %ShownUrl(&scan_url), "forward (no body to scan)");
            drop(body);
            return build_response(parts.status, parts.headers, full_body(Bytes::new()), None);
        }

        let old_git =
            advertisement && parts.status == StatusCode::OK && !is_git_talk(&parts.headers);
        if git_talk || old_git {
            return self.relay_git_talk(&scan_url, parts, body, old_git);
        }

        let disk_cap = spill_cap(self.inner.config.max_scan_bytes);

        // The request asked for `identity`, but some servers encode anyway. Were
        // the encoding left for the client to undo, it would run bytes hood
        // never saw, so hood settles it here or calls the body uninspectable.
        let body = match content_encoding(&parts.headers) {
            None => passthrough_body(body),
            // A client that never asked for gzip keeps what it is sent: for a
            // mislabelled `.tar.gz`, the very file whose checksum it knows.
            Some(encoding) if is_gzip(&encoding) && !gzip_accepted => {
                parts.headers.remove(CONTENT_ENCODING);
                passthrough_body(body)
            }
            // A range of a gzip stream cannot be decoded on its own.
            Some(encoding) if is_gzip(&encoding) && parts.status != StatusCode::PARTIAL_CONTENT => {
                tracing::debug!(url = %ShownUrl(&scan_url), "decoding unrequested gzip");
                gunzip_body(&mut parts.headers, body)
            }
            Some(encoding) => {
                let why = format!("response is {encoding}-encoded despite an identity request");
                let verdict = self.inner.scanner.uninspectable(&scan_url, &why);
                return uninspected(verdict, &scan_url, parts.status, || {
                    Ok(passthrough_body(body))
                })?
                .into_response(parts.status, parts.headers);
            }
        };

        // A declared oversized download is never buffered whole. Only its
        // head is, in case it is a model whose header can be judged alone.
        if let Some(len) = content_length(&parts.headers).filter(|&len| len > disk_cap) {
            return self
                .gate_on_model_header(body, &scan_url, len, disk_cap, parts)
                .await;
        }

        // An error page is not the package its URL names.
        let disclosure = if parts.status.is_success() {
            disclosure
        } else {
            disclosure.min(Disclosure::Digest)
        };
        let provenance = (disclosure, early);
        self.hold_until_assessed(body, scan_url, provenance, wants, keepalive, parts)
            .await
    }

    /// Answer a download too large to inspect whole. A GGUF model keeps what
    /// can harm in its header (a chat template rendered into every turn,
    /// metadata no runtime reads), so the first [`MODEL_HEAD_BYTES`] are held
    /// and scanned as a header-only model first; anything else, and the rest
    /// of a model, is forwarded unscanned as before.
    async fn gate_on_model_header(
        &self,
        mut body: ProxyBody,
        scan_url: &str,
        len: u64,
        limit: u64,
        parts: hyper::http::response::Parts,
    ) -> Result<Response<ProxyBody>> {
        let mut head = Vec::new();
        let mut overflow = Bytes::new();
        while head.len() < MODEL_HEAD_BYTES {
            let Some(mut chunk) = next_data(&mut body).await? else {
                break;
            };
            let room = MODEL_HEAD_BYTES - head.len();
            if chunk.len() > room {
                overflow = chunk.split_off(room);
            }
            head.extend_from_slice(&chunk);
        }
        let head = Bytes::from(head);
        let verdict = if head.starts_with(b"GGUF") {
            let sha256 = Sha256::digest(&head).into();
            // A prefix is not the file: nothing about it is worth a lookup.
            let request = ScanRequest {
                url: scan_url.to_owned(),
                disclosure: Disclosure::Nothing,
                early: Anticipated::default(),
                body: head.clone(),
                sha256,
            };
            match self.inner.scanner.scan(request).await {
                Verdict::Allow => self.inner.scanner.scan_limit(scan_url, limit, Some(len)),
                block @ Verdict::Block(_) => block,
            }
        } else {
            self.inner.scanner.scan_limit(scan_url, limit, Some(len))
        };
        uninspected(verdict, scan_url, parts.status, || {
            let body =
                futures_util::stream::iter([Ok(Frame::data(head)), Ok(Frame::data(overflow))])
                    .chain(BodyStream::new(body));
            Ok(BodyExt::boxed(StreamBody::new(body)))
        })?
        .into_response(parts.status, parts.headers)
    }

    /// Buffer and assess a response body, then answer with it or a block.
    ///
    /// With `keepalive`, an assessment that takes longer than
    /// [`KEEPALIVE_INTERVAL`] is answered before it finishes; see
    /// [`Config::with_brew_clients`].
    async fn hold_until_assessed(
        &self,
        body: ProxyBody,
        scan_url: String,
        provenance: (Disclosure, Anticipated),
        wants: Option<Vec<u8>>,
        keepalive: bool,
        parts: hyper::http::response::Parts,
    ) -> Result<Response<ProxyBody>> {
        let ram_cap = self.inner.config.max_body_bytes;
        let disk_cap = spill_cap(self.inner.config.max_scan_bytes);
        let size_hint = content_length(&parts.headers);
        let status = parts.status;
        let head = keepalive.then(|| Arc::new(Mutex::new(Vec::new())));
        let is_git = wants.is_some();
        let assess = {
            let proxy = self.clone();
            let url = scan_url.clone();
            let head = head.clone();
            async move {
                let buffered =
                    collect_or_spill(body, &url, size_hint, ram_cap, disk_cap, head.as_deref())
                        .await?;
                if status == StatusCode::OK
                    && let Some(wants) = wants
                    && let Some(verdict) = proxy.scan_git(&buffered, wants, &url).await
                {
                    return match verdict {
                        Verdict::Allow => buffered.forward(),
                        Verdict::Block(reason) => Ok(Assessed::Withhold(reason)),
                    };
                }
                proxy.assess(buffered, &url, provenance, status).await
            }
        };
        let Some(head) = head else {
            return assess.await?.into_response(status, parts.headers);
        };
        // A prompt assessment is answered like any other. Past that, the
        // client is one that gives up on silence: commit to the upstream
        // headers and keep the transfer alive while the body is held.
        let mut assess = Box::pin(assess);
        if let Ok(assessed) = tokio::time::timeout(KEEPALIVE_INTERVAL, &mut assess).await {
            return assessed?.into_response(status, parts.headers);
        }
        tracing::debug!(url = %ShownUrl(&scan_url), "holding download; keeping client alive");
        if is_git {
            crate::output::receipt::emit_holding(
                scan_url.strip_suffix(GIT_FETCH).unwrap_or(&scan_url),
            );
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            if let Err(error) = release_held(assess, &head, &tx).await {
                tracing::warn!(url = %ShownUrl(&scan_url), error = %format!("{error:#}"), "forward failed");
                drop(tx.send(Err(std::io::Error::other("upstream error"))).await);
            }
        });
        let body = StreamBody::new(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
        build_response(status, parts.headers, BodyExt::boxed(body), None)
    }

    /// Send on what a git server says without sending objects. One of the `old`
    /// kind says nothing of git: the client goes on to fetch the repository's
    /// own files, packs among them, which hood does not unpack.
    fn relay_git_talk(
        &self,
        url: &str,
        parts: hyper::http::response::Parts,
        body: Incoming,
        old: bool,
    ) -> Result<Response<ProxyBody>> {
        if old {
            let why = "its server only offers git's old HTTP protocol";
            tracing::warn!(url = %ShownUrl(url), "git repository passes unscanned: {why}");
            let verdict = self.inner.scanner.uninspectable(url, why);
            return uninspected(verdict, url, parts.status, || Ok(passthrough_body(body)))?
                .into_response(parts.status, parts.headers);
        }
        tracing::debug!(url = %ShownUrl(url), status = parts.status.as_u16(), "forward (git refs)");
        build_response(parts.status, parts.headers, passthrough_body(body), None)
    }

    /// Judge a git response by the files in its pack. `None` when it has none
    /// and is to be judged as it is.
    async fn scan_git(
        &self,
        response: &Buffered,
        wants: Vec<u8>,
        scan_url: &str,
    ) -> Option<Verdict> {
        let response: std::io::Result<Box<dyn std::io::Read + Send>> = match response {
            Buffered::Memory { bytes, .. } => Ok(Box::new(bytes.clone().reader())),
            Buffered::Spilled { tmp, .. } => tmp.reopen().map(|file| Box::new(file) as _),
            Buffered::Oversized { .. } => return None,
        };
        let limit = spill_cap(self.inner.config.max_scan_bytes);
        let inner = Arc::clone(&self.inner);
        let unpacked = tokio::task::spawn_blocking(move || {
            let shims = crate::install::shim_dir().ok();
            let git =
                resolve_real_binary("git", shims.as_deref()).context("no git to unpack it with")?;
            let response = std::io::BufReader::new(response.context("reopen spill file")?);
            Ok(
                match git_fetch::unpack(&git, response, wants, &inner.git_pins, limit)? {
                    Fetched::Nothing => None,
                    Fetched::NoFiles => Some(None),
                    Fetched::Files(tar) => {
                        let (sha256, _) = hash_file(tar.path())?;
                        Some(Some((tar, sha256)))
                    }
                },
            )
        })
        .await
        .context("unpack task")
        .flatten();

        let repository = scan_url.strip_suffix(GIT_FETCH).unwrap_or(scan_url);
        match unpacked {
            // Still negotiating.
            Ok(None) => self.inner.config.git_clients.then_some(Verdict::Allow),
            Ok(Some(None)) => Some(Verdict::Allow),
            Ok(Some(Some((tar, sha256)))) => {
                let request = DiskScanRequest {
                    url: repository.to_owned(),
                    // A tar of hood's own making: nobody else knows its digest.
                    disclosure: Disclosure::Nothing,
                    early: Anticipated::default(),
                    path: tar.path().to_path_buf(),
                    sha256,
                };
                Some(self.inner.scanner.scan_disk(request).await)
            }
            Err(error) => {
                let why = format!("{error:#}");
                tracing::warn!(url = %ShownUrl(repository), error = why, "could not unpack git fetch to scan it");
                Some(self.inner.scanner.uninspectable(repository, &why))
            }
        }
    }

    /// Assess a buffered body: scan it, log the decision, and hand back the
    /// body to forward or the reason it is withheld.
    async fn assess(
        &self,
        buffered: Buffered,
        scan_url: &str,
        (disclosure, early): (Disclosure, Anticipated),
        status: StatusCode,
    ) -> Result<Assessed> {
        Ok(match buffered {
            Buffered::Memory { bytes, .. } if bytes.len() < MIN_PAYLOAD_BYTES => {
                let len = bytes.len() as u64;
                tracing::debug!(
                    url = %ShownUrl(scan_url),
                    bytes = len,
                    "forward (too short to hold a payload)"
                );
                Assessed::Forward(full_body(bytes), Some(len))
            }
            Buffered::Memory { bytes, sha256 } => {
                let verdict = self
                    .inner
                    .scanner
                    .scan(ScanRequest {
                        url: scan_url.to_owned(),
                        disclosure,
                        early,
                        body: bytes.clone(),
                        sha256,
                    })
                    .await;
                match verdict {
                    Verdict::Allow => {
                        let len = bytes.len() as u64;
                        tracing::debug!(
                            url = %ShownUrl(scan_url),
                            status = status.as_u16(),
                            bytes = len,
                            "forward"
                        );
                        Assessed::Forward(full_body(bytes), Some(len))
                    }
                    Verdict::Block(reason) => {
                        // The scanner's panel already told the user; this is for -v.
                        tracing::debug!(url = %ShownUrl(scan_url), verdict = reason.label(), "block");
                        Assessed::Withhold(reason)
                    }
                }
            }
            Buffered::Spilled { tmp, sha256, len } => {
                let verdict = self
                    .inner
                    .scanner
                    .scan_disk(DiskScanRequest {
                        url: scan_url.to_owned(),
                        disclosure,
                        early,
                        path: tmp.path().to_path_buf(),
                        sha256,
                    })
                    .await;
                match verdict {
                    Verdict::Allow => {
                        tracing::debug!(
                            url = %ShownUrl(scan_url),
                            status = status.as_u16(),
                            bytes = len,
                            "forward (from disk)"
                        );
                        Buffered::Spilled { tmp, sha256, len }.forward()?
                    }
                    Verdict::Block(reason) => {
                        tracing::debug!(
                            url = %ShownUrl(scan_url),
                            bytes = len,
                            verdict = reason.label(),
                            "block"
                        );
                        Assessed::Withhold(reason)
                    }
                }
            }
            oversized @ Buffered::Oversized { .. } => {
                let limit = self.inner.config.max_scan_bytes;
                match self.inner.scanner.scan_limit(scan_url, limit, None) {
                    Verdict::Allow => {
                        tracing::debug!(url = %ShownUrl(scan_url), status = status.as_u16(), "forward (unscanned)");
                        oversized.forward()?
                    }
                    Verdict::Block(reason) => {
                        tracing::debug!(url = %ShownUrl(scan_url), verdict = reason.label(), "block");
                        Assessed::Withhold(reason)
                    }
                }
            }
        })
    }
}

/// What assessment made of a held body.
enum Assessed {
    /// Cleared: the body to forward and, when known exactly, its length.
    Forward(ProxyBody, Option<u64>),
    /// Withheld, and why.
    Withhold(BlockReason),
}

impl Assessed {
    /// The answer for a client that has been sent nothing yet: the upstream
    /// response with the cleared body, or hood's own 451.
    fn into_response(self, status: StatusCode, headers: HeaderMap) -> Result<Response<ProxyBody>> {
        match self {
            Self::Forward(body, len) => build_response(status, headers, body, len),
            Self::Withhold(reason) => Ok(blocked_response(&reason)),
        }
    }
}

/// The decision for a body hood does not scan, as the scanner made it:
/// withheld, or streamed through as `body` builds it.
fn uninspected(
    verdict: Verdict,
    scan_url: &str,
    status: StatusCode,
    body: impl FnOnce() -> Result<ProxyBody>,
) -> Result<Assessed> {
    match verdict {
        Verdict::Block(reason) => {
            tracing::debug!(url = %ShownUrl(scan_url), verdict = reason.label(), "block");
            Ok(Assessed::Withhold(reason))
        }
        Verdict::Allow => {
            tracing::debug!(url = %ShownUrl(scan_url), status = status.as_u16(), "forward (unscanned)");
            Ok(Assessed::Forward(body()?, None))
        }
    }
}

/// Feed a client that was already sent the upstream headers: a trickle of
/// the body's `head` while `assess` runs, then the rest of a cleared body.
/// A withheld body ends in an error instead, which cuts the transfer short.
///
/// The final byte of `head` is never trickled, so however short the body, a
/// transfer hood does not clear never completes.
///
/// # Errors
///
/// Returns the assessment's own failure, or one reading back a cleared body.
async fn release_held(
    mut assess: impl Future<Output = Result<Assessed>> + Unpin,
    head: &Mutex<Vec<u8>>,
    tx: &tokio::sync::mpsc::Sender<std::io::Result<Frame<Bytes>>>,
) -> Result<()> {
    let mut sent = 0;
    let mut tick = tokio::time::interval(KEEPALIVE_INTERVAL);
    let assessed = loop {
        tokio::select! {
            assessed = &mut assess => break assessed?,
            _ = tick.tick() => {
                let chunk = {
                    let head = head.lock().unwrap_or_else(PoisonError::into_inner);
                    let end = head.len().saturating_sub(1).min(sent + KEEPALIVE_BYTES);
                    Bytes::copy_from_slice(head.get(sent..end).unwrap_or_default())
                };
                sent += chunk.len();
                // A failed send is the client hanging up: nothing left to do.
                if !chunk.is_empty() && tx.send(Ok(Frame::data(chunk))).await.is_err() {
                    return Ok(());
                }
            }
        }
    };
    let mut body = match assessed {
        Assessed::Forward(body, _) => body,
        Assessed::Withhold(_) => {
            drop(tx.send(Err(std::io::Error::other("blocked"))).await);
            return Ok(());
        }
    };
    // The client already has the first `sent` bytes.
    let mut skip = sent;
    while let Some(frame) = body.frame().await {
        let Ok(mut data) = frame.context("read held body")?.into_data() else {
            continue;
        };
        let skipped = skip.min(data.len());
        data.advance(skipped);
        skip -= skipped;
        if !data.is_empty() && tx.send(Ok(Frame::data(data))).await.is_err() {
            return Ok(());
        }
    }
    Ok(())
}

/// A request's `User-Agent`, or the empty string when it has none readable.
fn user_agent(headers: &HeaderMap) -> &str {
    headers
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

/// Stream a spill file back out. It is reopened through the temp file's own
/// handle, which refuses a file swapped in at its path since it was written;
/// the open descriptor keeps it alive after the path is unlinked.
fn spill_stream(
    tmp: &tempfile::NamedTempFile,
) -> Result<impl futures_util::Stream<Item = std::io::Result<Frame<Bytes>>> + use<>> {
    let file = tmp.reopen().context("reopen spill file for forwarding")?;
    Ok(ReaderStream::new(tokio::fs::File::from_std(file)).map_ok(Frame::data))
}

/// The codings a response's `Content-Encoding` applies beyond `identity`, if
/// any. A value that is not ASCII is one hood cannot read, so it counts too.
fn content_encoding(headers: &HeaderMap) -> Option<String> {
    let mut codings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let Ok(value) = value.to_str() else {
            return Some("unreadably".to_owned());
        };
        codings.extend(
            value
                .split(',')
                .map(str::trim)
                .filter(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity")),
        );
    }
    (!codings.is_empty()).then(|| codings.join("+"))
}

/// Whether `coding` names gzip; RFC 9110 §8.4.1.3 keeps `x-gzip` as an alias.
const fn is_gzip(coding: &str) -> bool {
    coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip")
}

/// Whether a request's `Accept-Encoding` names gzip, and not to refuse it
/// (`q=0`).
fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|offer| {
            let (coding, weight) = offer.split_once(';').unwrap_or((offer, ""));
            let refused = weight
                .trim()
                .strip_prefix("q=")
                .and_then(|q| q.parse::<f32>().ok())
                .is_some_and(|q| q <= 0.0);
            is_gzip(coding.trim()) && !refused
        })
}

/// Build the upstream URL and Host header value for a request.
///
/// - In the plaintext-forward case, the request URI is absolute and the URL
///   is taken from it directly.
/// - Inside a CONNECT tunnel, the URI is origin-form; the scheme and
///   authority come from the tunnel.
fn resolve_target(
    req: &Request<Incoming>,
    tunnel_origin: Option<&str>,
    allow_absolute_https: bool,
) -> Result<(url::Url, String)> {
    if let Some(origin) = tunnel_origin {
        let path = req
            .uri()
            .path_and_query()
            .map_or_else(|| "/".to_owned(), ToString::to_string);
        let url = url::Url::parse(&format!("{origin}{path}")).context("build tunnel url")?;
        // RFC 7230 §5.4: the Host header should match the request target.
        let host_header = authority_header(&url)?;
        return Ok((url, host_header));
    }
    let uri = req.uri();
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("missing scheme in absolute URI"))?;
    if scheme != "http" && !(allow_absolute_https && scheme == "https") {
        bail!("plaintext proxy only accepts http://; got {scheme}");
    }
    let url = url::Url::parse(&uri.to_string()).context("parse absolute uri")?;
    let host_header = authority_header(&url)?;
    Ok((url, host_header))
}

/// Render an HTTP Host value: the host as a URL writes it, IPv6 literals in
/// brackets, plus any explicit port.
fn authority_header(url: &url::Url) -> Result<String> {
    let host = url
        .host()
        .ok_or_else(|| anyhow!("absolute URI missing host"))?;
    Ok(url
        .port()
        .map_or_else(|| host.to_string(), |port| format!("{host}:{port}")))
}

async fn upstream_request(
    inner: &Inner,
    host: &str,
    port: u16,
    is_https: bool,
    req: Request<ProxyBody>,
) -> Result<Response<Incoming>> {
    let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .with_context(|| format!("connect {host} port {port}: timed out"))?
        .with_context(|| format!("connect {host} port {port}"))?;
    // TCP_NODELAY is advisory — some platforms reject; not fatal.
    drop(tcp.set_nodelay(true));

    if is_https {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|e| anyhow!("invalid SNI {host}: {e}"))?;
        let connector = TlsConnector::from(inner.upstream_tls().await?);
        let tls = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            connector.connect(server_name, tcp),
        )
        .await
        .context("upstream TLS handshake timed out")?
        .context("upstream TLS handshake")?;
        send_one(tls, req).await
    } else {
        send_one(tcp, req).await
    }
}

async fn send_one<IO>(io: IO, req: Request<ProxyBody>) -> Result<Response<Incoming>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(io))
        .await
        .context("http1 handshake")?;
    // The connection driver must be polled for I/O to progress. Spawn it.
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::trace!(error = %e, "upstream connection driver");
        }
    });
    tokio::time::timeout(UPSTREAM_RESPONSE_TIMEOUT, sender.send_request(req))
        .await
        .context("upstream response timed out")?
        .context("send_request")
}

/// What Beamline may be told about the response to this request. Captured
/// before URL credentials are moved into headers.
fn disclosure(method: &Method, headers: &HeaderMap, url: &url::Url) -> Disclosure {
    if headers.contains_key(AUTHORIZATION)
        || headers.contains_key("cookie")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        Disclosure::Nothing
    } else if method == Method::GET {
        Disclosure::Coordinate
    } else {
        Disclosure::Digest
    }
}

/// Outcome of reading an upstream body under the size policy.
enum Buffered {
    /// Fit within the in-RAM cap — buffered whole and scanned in memory.
    Memory { bytes: Bytes, sha256: [u8; 32] },
    /// Fit within the disk-scan cap — spilled whole to a temporary file
    /// (dropping `tmp` unlinks it) and scanned from there.
    Spilled {
        tmp: tempfile::NamedTempFile,
        sha256: [u8; 32],
        len: u64,
    },
    /// Crossed the disk-scan cap. Reading stopped there, so a hostile server
    /// cannot fill the disk: `tmp` holds what came before `overflow`, the frame
    /// that crossed, and `rest` is the upstream body not yet read. The scanner
    /// decides it unscanned ([`Scanner::scan_limit`]).
    Oversized {
        tmp: tempfile::NamedTempFile,
        overflow: Bytes,
        rest: ProxyBody,
    },
}

impl Buffered {
    /// The body as it arrived, cleared to forward.
    fn forward(self) -> Result<Assessed> {
        Ok(match self {
            Self::Memory { bytes, .. } => {
                let len = bytes.len() as u64;
                Assessed::Forward(full_body(bytes), Some(len))
            }
            Self::Spilled { tmp, len, .. } => {
                let body = BodyExt::boxed(StreamBody::new(spill_stream(&tmp)?));
                Assessed::Forward(body, Some(len))
            }
            // What was spilled, then the frame that crossed the limit, then
            // the rest of the upstream body, unread by hood.
            Self::Oversized {
                tmp,
                overflow,
                rest,
            } => {
                let body = spill_stream(&tmp)?
                    .chain(futures_util::stream::iter([Ok(Frame::data(overflow))]))
                    .chain(BodyStream::new(rest));
                Assessed::Forward(BodyExt::boxed(StreamBody::new(body)), None)
            }
        })
    }
}

/// How the path of every git fetch over HTTP ends.
const GIT_FETCH: &str = "/git-upload-pack";

/// How the URL of a git server's list of refs ends; the second when the
/// repository's own holds a query.
const GIT_REFS: [&str; 2] = [
    "/info/refs?service=git-upload-pack",
    "/info/refs&service=git-upload-pack",
];

/// The type of a request to a git server for refs or objects.
const GIT_REQUEST: &str = "application/x-git-upload-pack-request";

/// Whether a request is one to a git server for refs or objects, and whether it
/// is the `GET` before those, for the server to advertise itself. The first is
/// known by its type, which git always states: a repository's URL may end in a
/// query, and then so does the request's.
fn git_request(req: &Request<Incoming>, url: &str) -> (bool, bool) {
    let headers = req.headers();
    let git = req.method() == Method::POST
        && headers
            .get(CONTENT_TYPE)
            .is_some_and(|kind| kind == GIT_REQUEST);
    let advertisement = req.method() == Method::GET
        && GIT_REFS.iter().any(|refs| url.ends_with(refs))
        && user_agent(headers).starts_with("git/");
    (git, advertisement)
}

/// Whether a response is in git's own protocol, and not a file off a server
/// that knows nothing of it.
fn is_git_talk(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"application/x-git-"))
}

/// Whether the response to a `method` request has no body.
fn is_bodiless(method: &Method, response: &hyper::http::response::Parts) -> bool {
    method == Method::HEAD
        || response.status == StatusCode::NO_CONTENT
        || response.status == StatusCode::NOT_MODIFIED
        || content_length(&response.headers) == Some(0)
}

/// A URL's host as a socket or TLS server name takes it: an IPv6 literal
/// without its brackets.
fn bare_host(url: &url::Url) -> Result<String> {
    Ok(match url.host().ok_or_else(|| anyhow!("no host"))? {
        url::Host::Domain(domain) => domain.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    })
}

/// The most a git fetch request may hold, decoded. Each object it names takes
/// 50 bytes, so this is over a million.
const GIT_REQUEST_LIMIT: u64 = 64 << 20;

/// The request to send upstream, streamed on as it arrives unless it is a `git`
/// fetch: that is read first, for the objects it wants. See [`FetchRequest`].
///
/// # Errors
///
/// When the client fails to send it, or it exceeds [`GIT_REQUEST_LIMIT`].
async fn upstream_body(
    req: Request<Incoming>,
    git: bool,
) -> Result<(Request<ProxyBody>, Option<Vec<u8>>)> {
    use std::io::Read as _;
    if !git {
        return Ok((req.map(passthrough_body), None));
    }
    let (mut parts, body) = req.into_parts();
    let limit = usize::try_from(GIT_REQUEST_LIMIT).unwrap_or(usize::MAX);
    let body = http_body_util::Limited::new(body, limit)
        .collect()
        .await
        .map_err(|error| anyhow!("read git request: {error}"))?
        .to_bytes();
    // Git compresses a long request.
    let fetch = match content_encoding(&parts.headers) {
        None => FetchRequest::parse(&body),
        Some(encoding) if is_gzip(&encoding) => {
            let mut decoded = Vec::new();
            flate2::read::MultiGzDecoder::new(&body[..])
                .take(GIT_REQUEST_LIMIT)
                .read_to_end(&mut decoded)
                .context("decode git request")?;
            FetchRequest::parse(&decoded)
        }
        Some(_) => None,
    };
    let (body, wants) = match fetch {
        Some(fetch) => {
            parts.headers.remove(CONTENT_ENCODING);
            (Bytes::from(fetch.body), Some(fetch.wants))
        }
        None => (body, None),
    };
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    Ok((Request::from_parts(parts, full_body(body)), wants))
}

/// The next data frame of an upstream body, skipping trailers.
async fn next_data(body: &mut ProxyBody) -> Result<Option<Bytes>> {
    while let Some(frame) = tokio::time::timeout(UPSTREAM_IDLE_TIMEOUT, body.frame())
        .await
        .context("upstream body stalled")?
    {
        if let Ok(data) = frame.context("read upstream frame")?.into_data() {
            return Ok(Some(data));
        }
    }
    Ok(None)
}

/// Read an upstream body, buffering it in RAM up to `ram_cap`, then spilling the
/// remainder to a temp file up to `disk_cap`. The SHA-256 is computed frame by
/// frame as the body streams, so nothing is ever re-read just to hash it.
/// `size_hint`, the declared length, only sizes the buffer. `head`, when
/// given, receives a copy of the body's first [`KEEPALIVE_HEAD`] bytes as
/// they arrive; it fills while the body is still within any sane `ram_cap`.
async fn collect_or_spill(
    mut body: ProxyBody,
    url: &str,
    size_hint: Option<u64>,
    ram_cap: u64,
    disk_cap: u64,
    head: Option<&Mutex<Vec<u8>>>,
) -> Result<Buffered> {
    let capacity = usize::try_from(size_hint.unwrap_or(0).min(ram_cap)).unwrap_or(0);
    let mut buf = Vec::with_capacity(capacity);
    let mut hasher = Sha256::new();
    while let Some(data) = next_data(&mut body).await? {
        if let Some(head) = head {
            let mut head = head.lock().unwrap_or_else(PoisonError::into_inner);
            let room = KEEPALIVE_HEAD.saturating_sub(head.len()).min(data.len());
            head.extend_from_slice(&data[..room]);
        }
        if buf.len() as u64 + data.len() as u64 > ram_cap {
            // Cross into spill mode, carrying the RAM prefix (already hashed)
            // and the frame that tipped us over the cap.
            return spill_to_disk(body, url, hasher, buf, data, disk_cap).await;
        }
        hasher.update(&data);
        buf.extend_from_slice(&data);
    }
    Ok(Buffered::Memory {
        bytes: Bytes::from(buf),
        sha256: hasher.finalize().into(),
    })
}

/// Drain the rest of a body too large for RAM to a temp file, hashing as we
/// go, and stop at `disk_cap`. `hasher` has already seen `prefix`.
async fn spill_to_disk(
    mut body: ProxyBody,
    url: &str,
    mut hasher: Sha256,
    prefix: Vec<u8>,
    overflow: Bytes,
    disk_cap: u64,
) -> Result<Buffered> {
    let tmp = tempfile::Builder::new()
        .prefix("hood-")
        .suffix(&temp_suffix(url))
        .tempfile()
        .context("create spill file")?;
    let mut file = tokio::fs::File::from_std(tmp.reopen().context("reopen spill file")?);

    file.write_all(&prefix).await.context("write spill file")?;
    let mut len = prefix.len() as u64;
    let mut chunk = overflow;
    loop {
        if len + chunk.len() as u64 > disk_cap {
            file.flush().await.context("flush spill file")?;
            return Ok(Buffered::Oversized {
                tmp,
                overflow: chunk,
                rest: body,
            });
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.context("write spill file")?;
        len += chunk.len() as u64;
        match next_data(&mut body).await? {
            Some(next) => chunk = next,
            None => break,
        }
    }
    file.flush().await.context("flush spill file")?;
    drop(file); // close the write handle before the file is read back for scanning

    let sha256: [u8; 32] = hasher.finalize().into();
    Ok(Buffered::Spilled { tmp, sha256, len })
}

/// Derive a filename suffix from a URL so a spill file carries the payload's real
/// extension — cleave's type detection keys on it. Empty when there's no clean,
/// short, alphanumeric extension to copy.
///
/// A compressed name keeps the extension under the codec's, so `feed.json.gz`
/// is scanned as JSON whether it is in RAM or on disk. A tar needs no such help:
/// its contents identify it.
fn temp_suffix(url: &str) -> String {
    fn split(name: &str) -> Option<(&str, &str)> {
        name.rsplit_once('.').filter(|(_, ext)| {
            (1..=16).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    }

    // The query and fragment go first: a `/` inside one (`?r=/a.txt`) must not
    // let the server choose the extension cleave sees.
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let basename = path.rsplit('/').next().unwrap_or_default();
    let Some((stem, ext)) = split(basename) else {
        return String::new();
    };
    let codec = ["gz", "bz2", "xz", "zst"]
        .iter()
        .any(|codec| ext.eq_ignore_ascii_case(codec));
    match split(stem) {
        Some((_, inner)) if codec && !inner.eq_ignore_ascii_case("tar") => {
            format!(".{inner}.{ext}")
        }
        _ => format!(".{ext}"),
    }
}

/// Bytes of an oversized download held to judge a GGUF model by its header:
/// the header cleave reads, at most 64 MiB even with a large vocabulary.
const MODEL_HEAD_BYTES: usize = 64 << 20;

/// Free space a spill always leaves on the temp volume.
const SPILL_RESERVE: u64 = 1 << 30;

/// The most a download may spill: the configured cap, but never more than the
/// temp volume can hold with [`SPILL_RESERVE`] to spare. A model larger than the
/// free space then takes the over-limit path (forwarded unscanned, with a
/// warning) instead of failing mid-write, which would block it as a scan error
/// and leave the disk full.
fn spill_cap(configured: u64) -> u64 {
    free_space(&std::env::temp_dir()).map_or(configured, |free| {
        configured.min(free.saturating_sub(SPILL_RESERVE))
    })
}

/// Bytes available to this user on the volume holding `dir`.
#[cfg(unix)]
fn free_space(dir: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is a NUL-terminated string that outlives the call, and
    // `stat` points to writable memory for one `statvfs`, which the call
    // fills when it returns 0; it is read only then.
    #[allow(unsafe_code)]
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return None;
        }
        stat.assume_init()
    };
    #[allow(
        clippy::useless_conversion,
        reason = "statvfs field widths differ by platform; u64 on some already"
    )]
    let (blocks, block_size) = (u64::from(stat.f_bavail), u64::from(stat.f_frsize));
    blocks.checked_mul(block_size)
}

/// Free space is not measured off Unix; the configured cap stands.
#[cfg(not(unix))]
const fn free_space(_dir: &std::path::Path) -> Option<u64> {
    None
}

/// Parse a `Content-Length` header into a byte count, if present and well-formed.
fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Build a forwarded response from the upstream status and headers, minus
/// hop-by-hop ones. When the body length is known exactly (a buffered or
/// disk-forwarded body) it replaces any inherited `Content-Length`; `None`
/// streams through with the upstream framing.
fn build_response(
    status: StatusCode,
    mut headers: HeaderMap,
    body: ProxyBody,
    content_length: Option<u64>,
) -> Result<Response<ProxyBody>> {
    strip_hop_by_hop(&mut headers).context("sanitize upstream response headers")?;
    if let Some(len) = content_length {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    }
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

/// Convert credentials embedded in a configured GOPROXY/GOSUMDB URL into an
/// Authorization header, then remove them from the URL before scanning or
/// logging it. Relative redirects retain credentials through `redirect_base`.
fn take_url_authorization(target: &mut url::Url) -> Result<Option<HeaderValue>> {
    if target.username().is_empty() && target.password().is_none() {
        return Ok(None);
    }
    let username = percent_encoding::percent_decode_str(target.username()).collect::<Vec<_>>();
    let password = target.password().map_or_else(Vec::new, |password| {
        percent_encoding::percent_decode_str(password).collect::<Vec<_>>()
    });
    let mut credentials = Vec::with_capacity(username.len() + password.len() + 1);
    credentials.extend_from_slice(&username);
    credentials.push(b':');
    credentials.extend_from_slice(&password);
    let value = HeaderValue::try_from(format!("Basic {}", STANDARD.encode(credentials)))
        .context("encode upstream URL credentials")?;
    target
        .set_username("")
        .map_err(|()| anyhow!("remove upstream URL username"))?;
    target
        .set_password(None)
        .map_err(|()| anyhow!("remove upstream URL password"))?;
    Ok(Some(value))
}

/// Keep redirects from escaping the Go loopback bridge. Module proxies
/// commonly redirect zip payloads to object storage; an absolute HTTPS
/// Location would otherwise send Go back through the CA path it cannot trust.
///
/// # Errors
///
/// An HTTPS origin redirecting to plain HTTP. Go refuses that downgrade
/// itself, but behind the bridge it only ever sees loopback HTTP, so hood
/// refuses it on Go's behalf.
fn rewrite_go_bridge_location(
    headers: &mut HeaderMap,
    request_url: &url::Url,
    token: &str,
) -> Result<()> {
    let Some(raw) = headers.get(LOCATION).and_then(|value| value.to_str().ok()) else {
        return Ok(());
    };
    let Ok(mut target) = request_url.join(raw) else {
        tracing::warn!(location = raw, "invalid upstream Go bridge redirect");
        return Ok(());
    };
    match (request_url.scheme(), target.scheme()) {
        ("https", "http") => bail!("refusing Go bridge redirect from HTTPS to HTTP"),
        (_, "http" | "https") => {}
        (_, scheme) => {
            tracing::warn!(location = raw, scheme, "unsupported Go bridge redirect");
            return Ok(());
        }
    }
    target.set_fragment(None);
    let local = go_bridge::redirect_location(token, &target);
    match HeaderValue::try_from(local) {
        Ok(value) => {
            headers.insert(LOCATION, value);
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not encode Go bridge redirect");
        }
    }
    Ok(())
}

fn strip_hop_by_hop(headers: &mut HeaderMap) -> Result<()> {
    // RFC 7230 also makes every field named by `Connection` hop-by-hop. Merely
    // removing the standard list can forward attacker-selected connection
    // metadata and enables request-smuggling differentials between hops.
    let mut to_remove = Vec::<HeaderName>::new();
    for value in headers.get_all(CONNECTION) {
        let value = value
            .to_str()
            .context("Connection header contains non-ASCII bytes")?;
        for token in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            to_remove.push(
                HeaderName::from_bytes(token.as_bytes())
                    .with_context(|| format!("invalid Connection header token {token:?}"))?,
            );
        }
    }
    to_remove.extend(headers.keys().filter(|k| is_hop_by_hop(k)).cloned());
    for k in to_remove {
        headers.remove(k);
    }
    Ok(())
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    // Header names are stored lowercase, as the list is.
    HOP_BY_HOP.contains(&name.as_str())
}

/// A plain-text response hood writes itself.
fn text_response(status: StatusCode, text: String) -> Response<ProxyBody> {
    let mut response = Response::new(full_body(Bytes::from(text)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn error_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    text_response(status, format!("{msg}\n"))
}

/// hood's answer in place of a withheld body: a 451 with no body at all.
/// The panel on stderr explains the block; anything here would land in the
/// tool's output — a `curl -O` file, or a shell the download was piped to.
fn blocked_response(reason: &BlockReason) -> Response<ProxyBody> {
    // RFC 7725: 451 Unavailable for Legal Reasons. We bend the semantics — it's
    // closer to "withheld by middleware policy" — but no closer code exists,
    // and it's distinctive enough that tools and humans can spot it.
    let mut response = Response::new(full_body(Bytes::new()));
    *response.status_mut() = StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS;
    response.headers_mut().insert(
        HeaderName::from_static("x-hood-block-reason"),
        HeaderValue::from_static(reason.label()),
    );
    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    #[test]
    fn client_hangups_are_told_apart_from_hood_failures() {
        use std::io::{Error, ErrorKind};
        let eof = Error::new(ErrorKind::UnexpectedEof, "tls handshake eof");
        assert!(is_client_hangup(&eof));
        assert!(is_client_hangup(&Error::from(ErrorKind::TimedOut)));
        assert!(is_client_hangup(&Error::from(ErrorKind::ConnectionReset)));
        assert!(!is_client_hangup(&Error::new(
            ErrorKind::InvalidData,
            "bad certificate"
        )));
    }

    #[test]
    fn ca_rejections_are_told_apart_from_other_tls_failures() {
        use std::io::{Error, ErrorKind};
        let alert = |a| Error::new(ErrorKind::InvalidData, rustls::Error::AlertReceived(a));
        assert!(rejects_hood_ca(&alert(
            rustls::AlertDescription::BadCertificate
        )));
        assert!(rejects_hood_ca(&alert(rustls::AlertDescription::UnknownCA)));
        assert!(!rejects_hood_ca(&alert(
            rustls::AlertDescription::HandshakeFailure
        )));
        assert!(!rejects_hood_ca(&Error::new(
            ErrorKind::InvalidData,
            "bad certificate"
        )));
    }

    #[test]
    fn spill_cap_never_exceeds_the_configured_cap_or_the_free_space() {
        assert!(spill_cap(1 << 20) <= 1 << 20);
        let free = free_space(&std::env::temp_dir());
        #[cfg(unix)]
        assert!(free.is_some_and(|free| free > 0), "statvfs on the temp dir");
        if let Some(free) = free {
            assert!(spill_cap(u64::MAX) <= free.saturating_sub(SPILL_RESERVE));
        }
    }

    use super::*;

    #[test]
    fn credentialed_requests_disclose_nothing() {
        let url = url::Url::parse("https://registry.npmjs.org/demo/-/demo-1.tgz").unwrap();
        let empty = HeaderMap::new();
        assert_eq!(
            disclosure(&Method::GET, &empty, &url),
            Disclosure::Coordinate
        );
        assert_eq!(disclosure(&Method::POST, &empty, &url), Disclosure::Digest);
        for header in ["authorization", "cookie"] {
            let mut headers = HeaderMap::new();
            headers.insert(header, HeaderValue::from_static("private"));
            for method in [Method::GET, Method::POST] {
                assert_eq!(disclosure(&method, &headers, &url), Disclosure::Nothing);
            }
        }
        for credentialed in [
            "https://user:secret@registry.npmjs.org/demo/-/demo-1.tgz",
            "https://user@registry.npmjs.org/demo/-/demo-1.tgz",
        ] {
            let url = url::Url::parse(credentialed).unwrap();
            assert_eq!(disclosure(&Method::GET, &empty, &url), Disclosure::Nothing);
        }
    }

    #[test]
    fn rejects_non_loopback_bind() {
        assert!(
            Config::default()
                .with_bind(([0, 0, 0, 0], 0).into())
                .is_err()
        );
    }

    #[test]
    fn rejects_invalid_scan_limits() {
        assert!(Config::default().with_scan_limits(0, 1).is_err());
        assert!(Config::default().with_scan_limits(2, 1).is_err());
    }

    #[test]
    fn strip_hop_by_hop_removes_listed_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", "close".parse().unwrap());
        headers.insert("keep-alive", "timeout=5".parse().unwrap());
        headers.insert("content-type", "text/plain".parse().unwrap());
        strip_hop_by_hop(&mut headers).unwrap();
        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(headers.contains_key("content-type"));
    }

    #[test]
    fn strip_hop_by_hop_removes_connection_nominated_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", "x-internal, keep-alive".parse().unwrap());
        headers.insert("x-internal", "do-not-forward".parse().unwrap());
        headers.insert("content-type", "text/plain".parse().unwrap());
        strip_hop_by_hop(&mut headers).unwrap();
        assert!(!headers.contains_key("x-internal"));
        assert!(!headers.contains_key("connection"));
        assert!(headers.contains_key("content-type"));
    }

    #[test]
    fn hop_by_hop_check_is_case_insensitive() {
        assert!(is_hop_by_hop(&HeaderName::from_static("transfer-encoding")));
        assert!(is_hop_by_hop(&HeaderName::from_static("upgrade")));
        assert!(!is_hop_by_hop(&HeaderName::from_static("content-type")));
    }

    #[test]
    fn only_identity_content_encoding_is_inspectable() {
        let mut headers = HeaderMap::new();
        assert_eq!(content_encoding(&headers), None);
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("Identity"));
        assert_eq!(content_encoding(&headers), None);
        headers.append(CONTENT_ENCODING, HeaderValue::from_static("gzip, br"));
        assert_eq!(content_encoding(&headers).as_deref(), Some("gzip+br"));
        let mut opaque = HeaderMap::new();
        opaque.insert(
            CONTENT_ENCODING,
            HeaderValue::from_bytes(b"\xffzip").unwrap(),
        );
        assert!(content_encoding(&opaque).is_some());
    }

    #[test]
    fn gzip_is_accepted_only_when_offered() {
        let accepts = |value| {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_static(value));
            accepts_gzip(&headers)
        };
        assert!(!accepts_gzip(&HeaderMap::new()));
        assert!(accepts("deflate, GZIP;q=0.5, br"));
        assert!(accepts("x-gzip"));
        assert!(!accepts("identity"));
        assert!(!accepts("br, gzip; q=0.0"));
    }

    #[test]
    fn bridge_url_credentials_become_basic_auth_and_leave_logs() {
        let mut target = url::Url::parse("https://user:p%40ss@proxy.example/base").unwrap();
        let authorization = take_url_authorization(&mut target).unwrap().unwrap();
        assert_eq!(authorization, "Basic dXNlcjpwQHNz");
        assert_eq!(target.as_str(), "https://proxy.example/base");
    }

    /// On a current-thread runtime the accept loop has not run when `spawn`
    /// returns; a stop issued then must still end it.
    #[tokio::test]
    async fn stop_before_the_accept_loop_runs_still_stops() {
        drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
        let proxy = Proxy::new(Arc::new(crate::scanner::AllowAll), Config::default()).unwrap();
        let handle = proxy.spawn().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle.stop())
            .await
            .unwrap();
    }

    #[test]
    fn go_bridge_redirects_stay_on_the_bridge_and_never_downgrade() {
        let origin = url::Url::parse("https://proxy.golang.org/m/@v/v1.zip").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            LOCATION,
            HeaderValue::from_static("https://storage.example/m.zip"),
        );
        rewrite_go_bridge_location(&mut headers, &origin, "token").unwrap();
        let location = headers.get(LOCATION).unwrap().to_str().unwrap();
        assert!(location.starts_with(go_bridge::ROUTE_PREFIX), "{location}");

        let mut headers = HeaderMap::new();
        headers.insert(
            LOCATION,
            HeaderValue::from_static("http://storage.example/m.zip"),
        );
        assert!(rewrite_go_bridge_location(&mut headers, &origin, "token").is_err());
    }

    #[test]
    fn spill_suffix_comes_from_the_path_alone() {
        for (url, suffix) in [
            ("https://x/pkg-1.0.tgz", ".tgz"),
            ("https://x/pkg.tgz?r=/a.txt", ".tgz"),
            ("https://x/pkg.tgz#/a.txt", ".tgz"),
            ("https://x/download?file=a.exe", ""),
            ("https://x/archive.tar.gz", ".gz"),
            ("https://x/feed.stix.json.gz", ".json.gz"),
            ("https://x/feed.json.ZST?r=/a.txt", ".json.ZST"),
            ("https://x/odd.j-n.gz", ".gz"),
            ("https://x/feed.gz", ".gz"),
            ("https://x/a.json.exe", ".exe"),
            ("https://x/odd.t-z", ""),
            ("https://x/", ""),
        ] {
            assert_eq!(temp_suffix(url), suffix, "{url}");
        }
    }
}
