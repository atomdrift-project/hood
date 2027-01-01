//! git's smart HTTP protocol over a directory of repositories.

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;

/// Serve the repositories under `root` as `git http-backend` would.
pub(crate) async fn serve(root: PathBuf) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let root = root.clone();
            let service = service_fn(move |req| upload_pack(root.clone(), req));
            tokio::spawn(async move {
                let http = hyper::server::conn::http1::Builder::new();
                drop(http.serve_connection(TokioIo::new(stream), service).await);
            });
        }
    });
    Ok(addr)
}

async fn upload_pack(root: PathBuf, req: Request<Incoming>) -> Result<Response<Full<Bytes>>> {
    // A repository URL may hold a query, to which git appends the rest.
    let path = req.uri().to_string();
    let path = path.trim_start_matches('/');
    let path = path.strip_prefix("?repository=").unwrap_or(path);
    let path = path.split("?service=").next().unwrap_or(path);
    let path = path.split("&service=").next().unwrap_or(path);
    let advertise = path.ends_with("/info/refs");
    let repository = path
        .strip_suffix("/info/refs")
        .or_else(|| path.strip_suffix("/git-upload-pack"))
        .context("not a git request")?;
    let repository = root.join(repository);
    let untidy = !advertise && repository.join("untidy").exists();
    if repository.join("dumb").exists() {
        let file = std::fs::read(repository.join(".git").join("HEAD"))?;
        return Ok(Response::new(Full::new(Bytes::from(file))));
    }
    let protocol = req.headers().get("git-protocol").cloned();
    let gzipped = req.headers().contains_key("content-encoding");
    let mut input = req.into_body().collect().await?.to_bytes().to_vec();
    if gzipped {
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&input[..]).read_to_end(&mut decoded)?;
        input = decoded;
    }
    let mut command = Command::new("git");
    command.args(["upload-pack", "--stateless-rpc"]);
    if advertise {
        command.arg("--advertise-refs");
    }
    if let Some(protocol) = protocol {
        command.env("GIT_PROTOCOL", protocol.to_str()?);
    }
    let mut child = command
        .arg(repository)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().context("stdin")?;
    let write = async move {
        drop(stdin.write_all(&input).await);
        drop(stdin);
    };
    let ((), output) = tokio::join!(write, child.wait_with_output());
    let mut body = Vec::new();
    if advertise {
        body.extend_from_slice(b"001e# service=git-upload-pack\n0000");
    }
    body.extend(output?.stdout);
    if untidy && body.windows(8).any(|window| window == b"packfile") {
        // git stops reading at the packet that ends the response.
        body.extend_from_slice(b"trailing");
    }
    let kind = if advertise { "advertisement" } else { "result" };
    Ok(Response::builder()
        .header(
            "content-type",
            format!("application/x-git-upload-pack-{kind}"),
        )
        .body(Full::new(Bytes::from(body)))?)
}
