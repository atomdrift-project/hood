//! Infrastructure-as-code tools: Ansible Galaxy, Terraform, `OpenTofu`, and Pulumi.

use std::fs;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::{
    Beamline, Invocation, Payload, RUN_TIMEOUT, TIMING, TOOL_MARKER, TestOrigin, ToolHarness,
    find_file, sha256_hex, skip, tar_gz, tool_binary,
};

pub(crate) const TOOLS: &[&str] = &["ansible-galaxy", "terraform", "tofu", "pulumi"];

/// `ansible-galaxy collection install` downloads and extracts a built collection
/// tarball through hood.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ansible_galaxy_installs_collection_through_hood() -> Result<()> {
    let Some(binary) = tool_binary("ansible-galaxy")? else {
        return Ok(());
    };
    let harness = ToolHarness::new(&binary)?;

    // Build a genuine collection tarball via `ansible-galaxy collection build`
    // so MANIFEST.json and FILES.json match whatever ansible-core version runs.
    let src = harness.dir("ansible-collection-src");
    fs::create_dir_all(src.join("plugins").join("modules"))?;
    fs::write(
        src.join("galaxy.yml"),
        "namespace: hood_integration\n\
         name: fixture\n\
         version: 1.0.0\n\
         readme: README.md\n\
         authors:\n\
           - Hood Integration\n\
         description: hood integration fixture\n\
         license:\n\
           - Apache-2.0\n",
    )?;
    fs::write(src.join("README.md"), "# hood_integration.fixture\n")?;
    fs::write(
        src.join("plugins").join("modules").join("hello.py"),
        format!("MARKER = \"{TOOL_MARKER}\"\n"),
    )?;
    let built = harness.dir("ansible-collection-built");
    fs::create_dir_all(&built)?;
    let build_cfg = built.join("ansible.cfg");
    fs::write(&build_cfg, "")?;
    let build_out = {
        let _shared = TIMING.read().await;
        tokio::time::timeout(
            RUN_TIMEOUT,
            Command::new(&binary)
                .args(["collection", "build"])
                .arg(&src)
                .arg("--output-path")
                .arg(&built)
                .current_dir(&built)
                .env("ANSIBLE_CONFIG", &build_cfg)
                .env("ANSIBLE_HOME", built.join("ansible-home"))
                .env("ANSIBLE_LOCAL_TEMP", built.join("ansible-tmp"))
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("ansible-galaxy collection build timed out")?
        .context("run ansible-galaxy collection build")?
    };
    if !build_out.status.success() {
        bail!(
            "ansible-galaxy collection build failed:\n{}{}",
            String::from_utf8_lossy(&build_out.stdout),
            String::from_utf8_lossy(&build_out.stderr),
        );
    }
    let filename = "hood_integration-fixture-1.0.0.tar.gz";
    let archive = fs::read(built.join(filename))?;

    let origin = TestOrigin::spawn_tls().await?;
    let route = format!("/{filename}");
    origin.add_route(route.clone(), "application/gzip", archive.clone());
    let url = format!("{}{route}", origin.url());
    let origin_ca = harness.dir("origin-ca.pem");
    fs::write(&origin_ca, origin.ca_pem.as_deref().unwrap_or_default())?;

    harness
        .exercise(
            "ansible-galaxy",
            &binary,
            |dir| {
                let config = dir.join("ansible.cfg");
                fs::write(&config, "")?;
                let collections = dir.join("collections");
                Ok(Invocation::new(dir)
                    .args(["collection", "install", "--no-deps", "-p"])
                    .arg(&collections)
                    .arg(&url)
                    .env("SSL_CERT_FILE", &origin_ca)
                    .env("ANSIBLE_CONFIG", config)
                    .env("ANSIBLE_HOME", dir.join("ansible-home"))
                    .env("ANSIBLE_LOCAL_TEMP", dir.join("ansible-tmp"))
                    .env("ANSIBLE_GALAXY_CACHE_DIR", dir.join("ansible-cache"))
                    .env("ANSIBLE_COLLECTIONS_PATH", &collections))
            },
            Payload {
                bytes: &archive,
                url: &url,
            },
            |run| {
                let module = run
                    .dir
                    .join("collections")
                    .join("ansible_collections")
                    .join("hood_integration")
                    .join("fixture")
                    .join("plugins")
                    .join("modules")
                    .join("hello.py");
                fs::read_to_string(module).is_ok_and(|body| body.contains(TOOL_MARKER))
            },
        )
        .await?;
    Ok(())
}

/// Go's `http.ProxyFromEnvironment` skips loopback regardless of `NO_PROXY`, so
/// Go-based CLI tests address the local fixture through `0.0.0.0` (which only
/// Linux and macOS route back to the local listener).
fn go_proxy_fixture_supported(tool: &str) -> Result<bool> {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        return Ok(true);
    }
    skip::<()>(
        tool,
        "Go HTTP proxy fixture requires 0.0.0.0 loopback routing",
    )?;
    Ok(false)
}

async fn terraform_inits_module(tool: &str) -> Result<()> {
    let Some(binary) = tool_binary(tool)? else {
        return Ok(());
    };
    if !go_proxy_fixture_supported(tool)? {
        return Ok(());
    }
    let harness = ToolHarness::new(&binary)?;
    let origin = TestOrigin::spawn().await?;
    let module_tf = format!("output \"marker\" {{\n  value = \"{TOOL_MARKER}\"\n}}\n");
    let archive = tar_gz(&[("main.tf", 0o644, module_tf.as_bytes())])?;
    let route = "/hood-module-1.0.0.tar.gz";
    origin.add_route(route, "application/gzip", archive.clone());
    let url = format!("{}{route}", origin.go_url());

    let prepare = |dir: &std::path::Path| -> Result<Invocation> {
        let cli_cfg = dir.join("cli.tfrc");
        fs::write(&cli_cfg, "")?;
        fs::write(
            dir.join("main.tf"),
            format!("module \"fixture\" {{\n  source = \"{url}\"\n}}\n"),
        )?;
        Ok(Invocation::new(dir)
            .args(["init", "-input=false", "-no-color"])
            .env("TF_IN_AUTOMATION", "1")
            .env("CHECKPOINT_DISABLE", "1")
            .env("TF_CLI_CONFIG_FILE", cli_cfg)
            .env("TF_DATA_DIR", dir.join(".terraform")))
    };
    let extracted_ok = |dir: &std::path::Path| {
        let extracted = dir
            .join(".terraform")
            .join("modules")
            .join("fixture")
            .join("main.tf");
        fs::read_to_string(extracted).is_ok_and(|body| body.contains(TOOL_MARKER))
    };

    // On macOS and Windows, binaries compiled with Go < 1.27 ignore
    // `SSL_CERT_FILE`, so rather than break every HTTPS registry request, hood
    // scans what they installed. Verify that when the installed binary predates
    // Go 1.27.
    let shims = hood::install::shim_dir().ok();
    if hood::tools::Tool::from_name(tool)
        .and_then(|t| t.unscanned_here(&[], shims.as_deref()))
        .is_some()
    {
        let hostile = Some(sha256_hex(module_tf.as_bytes()));
        for (label, rated, status) in [("benign", None, 0), ("hostile", hostile, 77)] {
            harness.beamline.set(Beamline::Assesses, rated);
            let dir = harness.dir(&format!("{tool}-{label}"));
            fs::create_dir_all(&dir)?;
            let invocation = prepare(&dir)?;
            let (output, _) = harness.hood(tool, &invocation, &harness.no_assets).await?;
            let stderr = &output.stderr;
            assert_eq!(output.status.code(), Some(status), "{label}: {stderr}");
            assert!(
                stderr.contains("hood: scanning what was installed in"),
                "{label}: {stderr}"
            );
            assert_eq!(extracted_ok(&dir), status == 0, "{label}: {stderr}");
            assert_eq!(
                stderr.contains("hood: removed the providers and modules in"),
                status != 0,
                "{label}: {stderr}"
            );
        }
        return Ok(());
    }

    harness
        .exercise(
            tool,
            &binary,
            prepare,
            Payload {
                bytes: &archive,
                url: &url,
            },
            |run| extracted_ok(&run.dir),
        )
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terraform_init_downloads_module_through_hood() -> Result<()> {
    terraform_inits_module("terraform").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tofu_init_downloads_module_through_hood() -> Result<()> {
    terraform_inits_module("tofu").await
}

fn pulumi_platform() -> Result<(&'static str, &'static str)> {
    let goos = match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        "windows" => "windows",
        "freebsd" => "freebsd",
        other => bail!("unsupported Pulumi test OS {other}"),
    };
    let goarch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => bail!("unsupported Pulumi test arch {other}"),
    };
    Ok((goos, goarch))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pulumi_installs_plugin_through_hood() -> Result<()> {
    let Some(binary) = tool_binary("pulumi")? else {
        return Ok(());
    };
    if !go_proxy_fixture_supported("pulumi")? {
        return Ok(());
    }
    let (goos, goarch) = pulumi_platform()?;
    let harness = ToolHarness::new(&binary)?;
    let origin = TestOrigin::spawn().await?;

    let plugin_bin = format!("pulumi-resource-hoodfix{}", std::env::consts::EXE_SUFFIX);
    let body = format!("#!/bin/sh\necho {TOOL_MARKER}\n");
    let archive = tar_gz(&[(&plugin_bin, 0o755, body.as_bytes())])?;
    let route = format!("/plugins/pulumi-resource-hoodfix-v1.0.0-{goos}-{goarch}.tar.gz");
    origin.add_route(route.clone(), "application/gzip", archive.clone());
    let server_url = format!("{}/plugins", origin.go_url());
    let url = format!("{}{route}", origin.go_url());

    harness
        .exercise(
            "pulumi",
            &binary,
            |dir| {
                let home = dir.join("home");
                fs::create_dir_all(&home)?;
                Ok(Invocation::new(dir)
                    .args([
                        "plugin",
                        "install",
                        "resource",
                        "hoodfix",
                        "1.0.0",
                        "--exact",
                        "--server",
                        &server_url,
                    ])
                    .env("HOME", home)
                    .env("PULUMI_HOME", dir.join("pulumi-home"))
                    .env("PULUMI_SKIP_UPDATE_CHECK", "true")
                    .env("PULUMI_AUTOMATION_API_SKIP_VERSION_CHECK", "true"))
            },
            Payload {
                bytes: &archive,
                url: &url,
            },
            |run| {
                find_file(&run.dir.join("pulumi-home").join("plugins"), &|name| {
                    name == plugin_bin
                })
                .is_some_and(|path| {
                    fs::read_to_string(path).is_ok_and(|content| content.contains(TOOL_MARKER))
                })
            },
        )
        .await?;
    Ok(())
}
