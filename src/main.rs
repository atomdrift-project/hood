//! `hood` — run a command behind a short-lived HTTPS-intercepting proxy that
//! scans every downloaded payload before it reaches the tool.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{IsTerminal as _, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use futures_util::{Stream, StreamExt as _};
use hood::go_bridge::GoBridge;
use hood::output::notice::{LogFormat, Mark, say, speak_beside};
use hood::proxy::{Config, Proxy};
use hood::scanner::{
    Anticipated, AtomScanner, Disclosure, ScanPolicy, ScanRequest, Scanner, Verdict,
};
use hood::tools::{
    Dispatch, PreparedChildEnv, Program, Tool, brew, dispatch, prepare_child_env,
    resolve_real_binary, run_tool, terraform,
};
use sha2::{Digest, Sha256};

/// Local analysis parses a ~125 MB rule cache and builds large automata before
/// it judges a download, which musl's allocator in particular makes slow. hood
/// uses the allocator scan and cleave are tuned around wherever Cargo.toml
/// selects it.
#[cfg(all(
    unix,
    not(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris",
    ))
))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Parser, Debug)]
#[command(name = "hood")]
#[command(version)]
#[command(about = "Scan HTTP(S) payloads before they reach package managers and installers")]
struct Cli {
    /// Rule feed: auto (the best your plan opens), zero-day, supporter, or
    /// oss. A shimmed tool takes it from `HOOD_FEED`. A named paid feed asks
    /// you to sign in on a terminal when this computer is not signed in; a
    /// refused one is a warning, never a failed install.
    #[arg(
        long,
        value_enum,
        env = "HOOD_FEED",
        default_value_t,
        value_name = "FEED"
    )]
    feed: cleave::feed::Choice,
    /// Keep analysis on this machine: never ask Beamline, the cloud tier.
    /// Rules and filters still update. A shimmed tool takes it from
    /// `HOOD_LOCAL`.
    #[arg(long, env = "HOOD_LOCAL", value_parser = clap::builder::BoolishValueParser::new())]
    local: bool,
    #[command(subcommand)]
    command: Command,
}

/// hood's options, `--feed` and `--local`, go before a tool's name; every
/// argument after the name goes to the tool verbatim, so a shimmed `npm -v` or
/// `curl --help` reaches npm or curl, not hood.
#[derive(Subcommand, Debug)]
enum Command {
    /// Run a supported tool through hood, as in `hood npm install`.
    /// Everything after the tool's name goes to it untouched.
    #[command(external_subcommand)]
    Tool(Vec<OsString>),
    /// Run an arbitrary command; hood injects every env var it knows.
    Exec {
        /// Binary to run, followed by its args.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true, num_args = 1..)]
        argv: Vec<OsString>,
    },
    /// Install PATH shims for supported tools and wire them into your shell.
    Install(InstallArgs),
    /// Remove hood shims, shell-rc entries and the apt check.
    Uninstall(UninstallArgs),
    /// Sign in to Atomdrift: approve this computer at the link shown.
    /// Afterwards hood checks downloads with the best feed your plan opens,
    /// and asks Beamline as a subscriber. Shared with cleave and atomscan.
    Login,
    /// Show hood's version and which rules it checks downloads with.
    Version,
    /// Install, list and inspect the rules hood checks downloads with.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Judge a script read from stdin before it runs: exit 0 to run it, 77
    /// when blocked. hood's PowerShell guard calls this; see POWERSHELL.md.
    Check {
        /// Where the script came from, which names it in the verdict.
        #[arg(long, value_enum, default_value_t = ScriptOrigin::Command)]
        origin: ScriptOrigin,
    },
    /// Scan files already on this computer, such as a package before you
    /// install it: exit 0 when all pass, 77 when any is blocked, and 70 when
    /// none is but one could not be checked.
    Scan(ScanArgs),
}

#[derive(Debug, clap::Args)]
struct InstallArgs {
    /// Re-run setup even if shims already exist.
    #[arg(long)]
    force: bool,
    /// Set up system package shims for root on supported Unix systems.
    #[arg(long, value_name = "USER", value_parser = ["root"])]
    user: Option<String>,
    /// Install just this wrapper.
    #[arg(long, value_name = "NAME", value_parser = parse_wrapper)]
    command: Option<Tool>,
    /// Check packages installed by APT, including unattended upgrades.
    #[arg(long, conflicts_with_all = ["force", "user", "command"])]
    apt: bool,
}

impl InstallArgs {
    fn run(self) -> Result<()> {
        if self.apt {
            hood::install::install_apt()
        } else if self.user.is_some() {
            hood::install::install_root(self.force, self.command)
        } else {
            hood::install::install_wrappers(self.force, self.command)
        }
    }
}

#[derive(Debug, clap::Args)]
struct UninstallArgs {
    /// Remove wrappers for a Unix account. Root can select another user.
    #[arg(long, value_name = "USER")]
    user: Option<OsString>,
    /// Remove just this wrapper.
    #[arg(long, value_name = "NAME", value_parser = parse_wrapper)]
    command: Option<Tool>,
    /// Remove only the apt check.
    #[arg(long, conflicts_with_all = ["user", "command"])]
    apt: bool,
}

impl UninstallArgs {
    fn run(self) -> Result<()> {
        if self.apt {
            hood::install::uninstall_apt()
        } else if let Some(user) = self.user {
            hood::install::uninstall_for_user(&user, self.command)
        } else if let Some(command) = self.command {
            hood::install::uninstall_wrapper(command)
        } else {
            hood::install::uninstall()
        }
    }
}

fn parse_wrapper(name: &str) -> Result<Tool, String> {
    Tool::from_name(name).ok_or_else(|| format!("unknown wrapper {name:?}"))
}

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// Files to scan.
    #[arg(required_unless_present = "files_from", value_name = "FILE")]
    files: Vec<PathBuf>,
    /// Also scan the files named in LIST, one path per line; `-` reads the
    /// list from stdin.
    #[arg(long, value_name = "LIST")]
    files_from: Option<PathBuf>,
    /// Stop after SECONDS. Files not judged by then could not be checked; one
    /// already blocked still makes the exit status 77.
    #[arg(long, value_name = "SECONDS")]
    time_limit: Option<u64>,
}

/// `hood rules` actions. Rules are every source a check reads: cleave's traits,
/// the classifier models and the known-file filters.
#[derive(Subcommand, Debug, Clone, Copy, PartialEq, Eq)]
enum RulesAction {
    /// Bring every rule source up to date now.
    Update,
    /// Show how many rules are in use, and how recent they are.
    List,
    /// Show which rules hood checks downloads with (as `hood version`).
    Version,
}

/// Where a script judged by `hood check` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScriptOrigin {
    /// The command line a shell was started with, as a Run-dialog paste.
    Command,
    /// Text handed to `Invoke-Expression`, as a downloaded second stage.
    Expression,
}

impl ScriptOrigin {
    /// The name the verdict shows; the extension tells cleave it is PowerShell.
    const fn name(self) -> &'static str {
        match self {
            Self::Command => "powershell-command.ps1",
            Self::Expression => "invoke-expression.ps1",
        }
    }
}

/// `sysexits.h`'s internal software error: hood itself failed, as opposed to
/// the tool it ran, whose own exit code is passed through.
const EX_SOFTWARE: u8 = 70;

/// `sysexits.h`'s permission denied: `hood check` blocked the script, or `hood
/// scan` a file. Distinct from [`EX_SOFTWARE`], so a caller can tell a verdict
/// from a failure.
const EX_BLOCKED: u8 = 77;

/// The most of a script `hood check` reads. A longer one gets hood's
/// over-limit verdict, as an oversized download does.
const SCRIPT_LIMIT: u64 = 16 << 20;

/// How many files `hood scan` judges at once. Most are settled by a lookup;
/// the ones that need analysis share one set of rules and the same cores.
const SCAN_JOBS: usize = 8;

fn main() {
    let code = hood_main();
    // End without C exit handlers. Once Security.framework has loaded trust
    // settings (macOS), CoreAnalytics registers one that waits up to ~300 ms
    // for analyticsd, which a busy machine starves. Everything hood owns has
    // dropped by now; only stdout may still hold buffered bytes.
    drop(std::io::stdout().flush());
    #[cfg(unix)]
    // SAFETY: `_exit` has no preconditions. What it skips, C exit handlers
    // and Rust destructors, is the point: hood's own state has dropped, and
    // stdout was flushed above.
    #[allow(unsafe_code)]
    unsafe {
        libc::_exit(code.into());
    };
    #[cfg(not(unix))]
    std::process::exit(code.into());
}

/// Run hood and return its exit status. The runtime, proxy and temporary
/// files all drop before this returns.
fn hood_main() -> u8 {
    // CI supplies a sign-in as `HOOD_TOKEN`, hood's own variable.
    cleave::feed::set_token_env("HOOD_TOKEN");
    let argv: Vec<OsString> = std::env::args_os().collect();
    #[cfg(unix)]
    if let Some(error) = exec_local_git(&argv) {
        say(Mark::Fail, &format!("run git: {error}"));
        return EX_SOFTWARE;
    }
    let cli = Cli::command()
        .after_help(format!("Tools: {}", tool_names()))
        .get_matches_from(rewrite_argv_for_shim(argv));
    let cli = Cli::from_arg_matches(&cli).unwrap_or_else(|e| e.exit());
    let verbose = verbose_from_env();
    init_logging(verbose);
    // Read when a check first needs them, never for a pass-through.
    hood::scanner::configure(hood::scanner::Options {
        feed: cli.feed,
        local: cli.local,
    });

    // Install aws-lc-rs before rustls needs default crypto. An existing process-wide
    // provider is already usable.
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());

    // Hood proxies one command's traffic; scans and model loads run on the
    // blocking pool and rayon, not on async workers. Tokio's default of one
    // worker per core cost ~35 ms of thread start-up per run on 128 cores.
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            say(Mark::Fail, &format!("failed to start tokio runtime: {e:#}"));
            return EX_SOFTWARE;
        }
    };

    let code = match rt.block_on(run(cli.command, verbose)) {
        Ok(code) => u8::try_from(code).unwrap_or(1),
        Err(e) => {
            say(Mark::Fail, &format!("{e:#}"));
            EX_SOFTWARE
        }
    };
    // The command is done. An analyzer still loading for a download that
    // turned out not to need it must not hold up the exit.
    rt.shutdown_background();
    code
}

/// Become the real git when called as its shim for a command that fetches
/// nothing. Prompts, editors and build tools run git many times over, so this
/// comes before everything else hood does to start. Returns only on failure.
#[cfg(unix)]
fn exec_local_git(command_line: &[OsString]) -> Option<std::io::Error> {
    use std::os::unix::process::CommandExt as _;
    let (called_as, args) = command_line.split_first()?;
    if Path::new(called_as).file_name()? != Tool::Git.name() {
        return None;
    }
    let Dispatch::Passthrough(args) = dispatch(Tool::Git, args.to_vec(), true) else {
        return None;
    };
    let shim_dir = hood::install::shim_dir().ok();
    let git = resolve_real_binary(Tool::Git.name(), shim_dir.as_deref())?;
    Some(std::process::Command::new(git).args(args).exec())
}

/// If `argv[0]` is a known tool shim, prepend `hood` and the canonical tool
/// name before clap parses it. Otherwise return the arguments unchanged.
fn rewrite_argv_for_shim(argv: Vec<OsString>) -> Vec<OsString> {
    let Some(argv0) = argv.first() else {
        return argv;
    };
    let basename = std::path::Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let Some(tool) = hood::install::tool_from_argv0(basename) else {
        return argv;
    };
    let mut synth: Vec<OsString> = Vec::with_capacity(argv.len().saturating_add(1));
    synth.push(OsString::from("hood"));
    synth.push(OsString::from(tool.name()));
    synth.extend(argv.into_iter().skip(1));
    synth
}

async fn run(command: Command, verbose: bool) -> Result<i32> {
    let (program, initial_args) = match Action::try_from(command)? {
        Action::Run { program, argv } => (program, argv),
        Action::Install(args) => return args.run().map(|()| 0),
        Action::Uninstall(args) => return args.run().map(|()| 0),
        Action::Login => {
            // Blocking HTTP and a terminal read: off the async runtime. The
            // feed is decided first: it picks the console the sign-in uses.
            tokio::task::spawn_blocking(|| {
                hood::scanner::resolve_feed();
                cleave::rule_update::login()
            })
            .await??;
            return Ok(0);
        }
        Action::Version => return print_version().await,
        Action::UpdateRules => {
            // Blocking downloads: off the async runtime.
            return Ok(tokio::task::spawn_blocking(update_rules).await?);
        }
        Action::ListRules => {
            return list_rules().await;
        }
        Action::Check { origin } => return check_script(origin).await,
        Action::Scan(args) => return scan_files(args, verbose).await,
    };
    speak_beside(&program.name());
    let shim_dir = hood::install::shim_dir().ok();
    let shim_dir = shim_dir.as_deref();
    let invocation = format_invocation(&program, &initial_args);

    // Pass-through: skip proxy startup entirely for `npm test`, `cargo build`,
    // `go run`, etc. Hot path; no model load, no listener, no env injection.
    let dispatched = match program.tool() {
        Some(tool) => dispatch(tool, initial_args, scripts_chosen_in_env()),
        None => Dispatch::Intercept(initial_args),
    };
    let child_args = match dispatched {
        Dispatch::Passthrough(child_args) => {
            return run_tool(&program, child_args, None, shim_dir).await;
        }
        Dispatch::Unscanned(child_args, reason) => {
            warn_unscanned(&program, reason);
            return run_tool(&program, child_args, None, shim_dir).await;
        }
        Dispatch::Intercept(child_args) => child_args,
    };

    if let Some(tool) = program.tool()
        && let Some(reason) = tool.unscanned_here(&child_args, shim_dir)
    {
        return run_unproxied(&program, child_args, &reason, verbose, shim_dir).await;
    }

    let policy = resolve_policy();
    // Go reads SSL_CERT_FILE only on Unix systems other than macOS; macOS and
    // Windows consult the system store alone, so they get the loopback bridge.
    let go_bridge = cfg!(any(target_os = "macos", windows)) && program.tool() == Some(Tool::Go);

    let setup_result = async {
        let go_bridge = if go_bridge {
            let go = resolve_real_binary("go", shim_dir)
                .context("no real `go` found on PATH (only the hood shim)")?;
            Some(
                GoBridge::query(&go)
                    .await
                    .context("read effective Go network settings")?,
            )
        } else {
            None
        };
        setup_proxy(
            policy,
            invocation.clone(),
            go_bridge,
            program.scan_limit(),
            program.tool(),
            verbose,
        )
        .await
    }
    .await;
    // Only the top bypass tier (`HOOD_BYPASS=3`) tolerates a startup failure
    // by forwarding unscanned — that level already forwards every verdict.
    // Levels 1 and 2 promise to keep *blocking* hostile/suspicious payloads;
    // the scanner being down makes that impossible, so an infrastructure
    // failure fails closed like Strict rather than silently downgrading to
    // "download everything unscanned."
    let mut proxy_setup = match setup_result {
        Ok(setup) => setup,
        Err(e) if matches!(policy, ScanPolicy::Bypass) => {
            hood::output::emit_failsafe(&invocation, policy, &format!("{e:#}"));
            return run_tool(&program, child_args, None, shim_dir).await;
        }
        Err(e) => return Err(e),
    };

    if program.tool() == Some(Tool::Git) {
        let commits = hood::tools::git::submodule_commits(&child_args, shim_dir);
        proxy_setup.handle.pin_submodules(commits);
    }

    let exit_code = if program.tool() == Some(Tool::Brew) {
        run_brew(&program, child_args, &mut proxy_setup, shim_dir).await?
    } else {
        run_tool(&program, child_args, Some(&proxy_setup.env), shim_dir).await?
    };
    proxy_setup.handle.stop().await;
    // Interrupted, the user has moved on. Git's own failures exit 128.
    if exit_code <= EX_SIGNALLED {
        let summary = proxy_setup.scanner.stats().snapshot();
        hood::output::receipt::emit(&summary, "tap file", verbose);
    }
    Ok(exit_code)
}

/// Everything `run` needs once the proxy is up.
struct ProxySetup {
    handle: hood::proxy::Handle,
    env: PreparedChildEnv,
    scanner: Arc<AtomScanner>,
}

/// Build the scanner, construct the proxy, spawn it, and prepare the child
/// env. Returns one struct holding everything the run loop needs.
async fn setup_proxy(
    policy: ScanPolicy,
    invocation: String,
    go_bridge: Option<GoBridge>,
    scan_limit: Option<u64>,
    tool: Option<Tool>,
    show_passes: bool,
) -> Result<ProxySetup> {
    let scanner = build_scanner(policy, Some(invocation), show_passes).await?;
    let config = Config::default()
        .with_scan_limit(scan_limit)?
        // Zig cannot trust hood's CA on any platform; see `Tool::Zig`.
        .with_zig_clients(tool == Some(Tool::Zig))
        .with_git_clients(tool == Some(Tool::Git))
        // brew's curl gives up on a held download, and its git cannot trust
        // hood's CA at all; see `Config::with_brew_clients`.
        .with_brew_clients(tool == Some(Tool::Brew));
    let scanner = Arc::new(scanner);
    let proxy = Proxy::new(Arc::clone(&scanner) as _, config).context("build proxy")?;
    let ca_pem = proxy.ca_pem().to_owned();
    let go_bridge_token = proxy.go_bridge_token().to_owned();
    let handle = proxy.spawn().await.context("start proxy")?;
    tracing::debug!(addr = %handle.addr, "hood proxy listening");
    let mut env = match prepare_child_env(handle.addr, &ca_pem) {
        Ok(env) => env,
        Err(error) => {
            handle.stop().await;
            return Err(error).context("prepare child trust environment");
        }
    };
    if let Some(go_bridge) = go_bridge {
        env.set_go_bridge(go_bridge.child_env(handle.addr, &go_bridge_token));
    }
    Ok(ProxySetup {
        handle,
        env,
        scanner,
    })
}

/// Build a scanner, off the async threads: it may fetch what local analysis
/// lacks, and reads much of it from disk.
async fn build_scanner(
    policy: ScanPolicy,
    invocation: Option<String>,
    show_passes: bool,
) -> Result<AtomScanner> {
    tokio::task::spawn_blocking(move || {
        hood::scanner::prepare();
        AtomScanner::new(policy, invocation, show_passes)
    })
    .await
    .context("build scanner task")
}

/// Exit codes from here up are a child ended by a signal, 128 and its number.
const EX_SIGNALLED: i32 = 128;

/// Run brew, with its third-party taps checked before it loads them.
///
/// brew adds and updates taps in the course of other commands, over a git
/// connection hood cannot inspect, then runs the Ruby they hold. So hood has
/// brew do that first: `brew tap`, for a tap already there, only updates what
/// is due, and brew runs nothing from a new tap until a package in it is
/// named. What is checked is then exactly what the command loads.
///
/// Taps that a command still fetches by itself, which for `brew tap` and
/// `brew update` is the point, are checked once it is done.
async fn run_brew(
    program: &Program,
    args: Vec<OsString>,
    proxy: &mut ProxySetup,
    shim_dir: Option<&Path>,
) -> Result<i32> {
    let binary = resolve_real_binary("brew", shim_dir)
        .context("no real `brew` found on PATH (only the hood shim)")?;
    let verb = args
        .iter()
        .filter_map(|arg| arg.to_str())
        .find(|arg| !arg.starts_with('-'))
        .unwrap_or_default();
    let fetches_taps = matches!(verb, "tap" | "update" | "up");

    if !fetches_taps {
        let installed = brew::third_party_taps(&binary).await?;
        let is_installed = |name: &String| installed.iter().any(|tap| tap.name == *name);
        // The commands before which brew updates its taps. Only `install` also
        // adds one; the others leave that to the user, and so does hood.
        let updates = matches!(verb, "install" | "upgrade" | "bundle");
        let mut taps = brew::named_taps(&args);
        taps.retain(|name| verb == "install" || (updates && is_installed(name)));
        if !taps.is_empty() && std::env::var_os("HOMEBREW_AUTO_UPDATE_SECS").is_none() {
            // What brew itself does for a package named with its tap.
            proxy.env.set("HOMEBREW_AUTO_UPDATE_SECS", "300");
        }
        // Any tap serves to have brew update them all. Without one there is
        // nothing to check.
        if taps.is_empty() && updates {
            taps.extend(installed.first().map(|tap| tap.name.clone()));
        }
        for tap in &taps {
            let args = vec![OsString::from("tap"), OsString::from(tap)];
            let code = run_tool(program, args, Some(&proxy.env), shim_dir).await?;
            // brew has said why. An update that fails is no reason to stop.
            if code >= EX_SIGNALLED || (code != 0 && !is_installed(tap)) {
                return Ok(code);
            }
        }
        if !taps.is_empty() {
            // Not again once they are checked.
            proxy.env.set("HOMEBREW_AUTO_UPDATE_CHECKED", "1");
        }
        if let Some(code) = check_taps(&binary, &proxy.scanner).await? {
            return Ok(code);
        }
        // Only what the command itself fetches is left to answer for.
        let _: bool = proxy.handle.take_git_tunnelled();
    }

    let code = run_tool(program, args, Some(&proxy.env), shim_dir).await?;
    if code >= EX_SIGNALLED || !proxy.handle.take_git_tunnelled() {
        return Ok(code);
    }
    if !fetches_taps {
        proxy.scanner.stats().record_unscanned("git");
        say(
            Mark::Warn,
            "brew also fetched with git; only its taps are scanned",
        );
    }
    Ok(check_taps(&binary, &proxy.scanner).await?.unwrap_or(code))
}

/// Judge every file in brew's third-party taps. Returns the status to exit
/// with if any is blocked, or the check is interrupted.
///
/// A file that cannot be judged is reported and let through, like a download.
async fn check_taps(brew: &Path, scanner: &AtomScanner) -> Result<Option<i32>> {
    let mut files = Vec::new();
    for tap in brew::third_party_taps(brew).await? {
        match brew::files(&tap) {
            Ok(found) => files.extend(found.into_iter().map(|file| (tap.name.clone(), file))),
            Err(error) => {
                scanner.stats().record_unscanned(&tap.name);
                hood::output::emit_unchecked(&tap.path, &error.to_string());
            }
        }
    }
    tracing::debug!(files = files.len(), "checking Homebrew taps");
    let Some(blocked) = blocked_among(files, scanner).await else {
        return Ok(Some(EX_SIGNALLED + 2));
    };
    for tap in &blocked {
        say(
            Mark::Fail,
            &format!("Homebrew tap {tap} holds a blocked file; to remove it: brew untap {tap}"),
        );
    }
    Ok((!blocked.is_empty()).then(|| i32::from(EX_BLOCKED)))
}

/// Judge files already on disk, each named with what it belongs to. Returns
/// whatever holds a blocked one, or `None` if interrupted.
///
/// A file that cannot be judged is reported and let through, like a download.
async fn blocked_among(
    files: Vec<(String, PathBuf)>,
    scanner: &AtomScanner,
) -> Option<BTreeSet<String>> {
    let mut verdicts = futures_util::stream::iter(files)
        .map(|(owner, file)| async move { (scanner.scan_path(&file).await, owner, file) })
        .buffer_unordered(SCAN_JOBS);
    let mut blocked = BTreeSet::new();
    loop {
        tokio::select! {
            // Waiting for the tool has replaced the signal's default action.
            _ = tokio::signal::ctrl_c() => return None,
            next = verdicts.next() => match next {
                Some((Ok(Verdict::Allow), ..)) => {}
                Some((Ok(Verdict::Block(_)), owner, _)) => {
                    blocked.insert(owner);
                }
                Some((Err(error), _, file)) => {
                    hood::output::emit_unchecked(&file, &format!("{error:#}"));
                }
                None => return Some(blocked),
            }
        }
    }
}

/// Say that nothing `program` downloads is scanned, and why.
fn warn_unscanned(program: &Program, reason: &str) {
    let name = program.tool().map_or("this command", Tool::name);
    say(
        Mark::Warn,
        &format!("{name} downloads are not scanned: {reason}"),
    );
}

/// Run a tool whose downloads hood cannot inspect, for the `reason` given. What
/// Terraform or `OpenTofu` installs is judged afterwards, whether or not the
/// command succeeded; see [`terraform`].
async fn run_unproxied(
    program: &Program,
    args: Vec<OsString>,
    reason: &str,
    verbose: bool,
    shim_dir: Option<&Path>,
) -> Result<i32> {
    let data = match program.tool() {
        Some(Tool::Terraform | Tool::Tofu) => terraform::data_dir(&args),
        _ => None,
    };
    let name = program.tool().map_or("this command", Tool::name);
    let Some(data) = data else {
        warn_unscanned(program, reason);
        return run_tool(program, args, None, shim_dir).await;
    };
    tracing::debug!(reason, "scanning what {name} installs, not its downloads");
    let code = run_tool(program, args, None, shim_dir).await?;
    let files = terraform::installed(&data)
        .with_context(|| format!("list what was installed in {}", data.display()))?;
    if files.is_empty() {
        return Ok(code);
    }
    say(
        Mark::Busy,
        &format!("scanning what was installed in {}", data.display()),
    );
    let scanner = build_scanner(resolve_policy(), None, verbose).await?;
    let (why, status) = match blocked_among(files, &scanner).await {
        Some(blocked) if blocked.is_empty() => {
            hood::output::receipt::emit(&scanner.stats().snapshot(), "file", verbose);
            return Ok(code);
        }
        Some(_) => ("a file in them is blocked", i32::from(EX_BLOCKED)),
        None => ("their scan was interrupted", EX_SIGNALLED + 2),
    };
    terraform::remove(&data)
        .with_context(|| format!("{why}, but {} could not be emptied", data.display()))?;
    say(
        Mark::Fail,
        &format!(
            "removed the providers and modules in {}: {why}",
            data.display()
        ),
    );
    Ok(status)
}

/// Judge the script on stdin and return `hood check`'s exit status.
///
/// Beamline is told nothing, not even a digest: a pasted command or an
/// `Invoke-Expression` string can hold anything, secrets included. The Bloom
/// gate and the verdict cache still apply, so a known-bad script is caught by
/// its digest and a repeated clean one costs no analysis.
async fn check_script(origin: ScriptOrigin) -> Result<i32> {
    let body = tokio::task::spawn_blocking(|| {
        let mut body = Vec::new();
        std::io::stdin()
            .lock()
            .take(SCRIPT_LIMIT + 1)
            .read_to_end(&mut body)
            .map(|_| body)
    })
    .await
    .context("read script task")?
    .context("read script from stdin")?;
    if body.trim_ascii().is_empty() {
        return Ok(0);
    }
    let name = origin.name();
    let scanner = build_scanner(resolve_policy(), Some(String::new()), false).await?;
    let verdict = if body.len() as u64 > SCRIPT_LIMIT {
        scanner.scan_limit(name, SCRIPT_LIMIT, None)
    } else {
        let sha256 = Sha256::digest(&body).into();
        scanner
            .scan(ScanRequest {
                url: name.to_owned(),
                disclosure: Disclosure::Nothing,
                early: Anticipated::default(),
                body: body.into(),
                sha256,
            })
            .await
    };
    tracing::debug!(origin = name, ?verdict, "script checked");
    Ok(match verdict {
        Verdict::Allow => 0,
        Verdict::Block(_) => i32::from(EX_BLOCKED),
    })
}

/// `hood rules list`: atomscan's table, under hood's name.
async fn list_rules() -> Result<i32> {
    hood::scanner::select_rules();
    scan::traits_repo::prepare_runtime_env();
    // Loads the rule engines to count them: off the async runtime.
    tokio::task::spawn_blocking(|| {
        scan::settings::configure(scan::settings::Settings {
            theme: Some(scan::output::detect_theme()),
            ..scan::settings::Settings::default()
        })?;
        scan::rules::print_list(concat!("Atomdrift Hood v", env!("CARGO_PKG_VERSION")))?;
        Ok(0)
    })
    .await?
}

/// `hood version`: hood's version, and the rules a check would use right now, as
/// a check decides them. It does not refresh them: this reports, not fetches.
async fn print_version() -> Result<i32> {
    hood::scanner::select_rules();
    scan::traits_repo::prepare_runtime_env();
    // Loads the rule engines to count them: off the async runtime.
    let report =
        tokio::task::spawn_blocking(|| cleave::version_report("hood", env!("CARGO_PKG_VERSION")))
            .await?;
    println!("{report}");
    Ok(0)
}

/// Judge the files `args` names, and return `hood scan`'s exit status.
///
/// Beamline is told only each file's SHA-256, never its name.
async fn scan_files(args: ScanArgs, verbose: bool) -> Result<i32> {
    // The clock starts here, so that loading the rules counts too.
    let limit = args.time_limit.map_or(Duration::MAX, Duration::from_secs);
    let out_of_time = tokio::time::sleep(limit);
    let mut files = args.files;
    if let Some(list) = args.files_from {
        let bytes = tokio::task::spawn_blocking(move || {
            if list.as_os_str() == "-" {
                let mut bytes = Vec::new();
                std::io::stdin().lock().read_to_end(&mut bytes)?;
                Ok(bytes)
            } else {
                std::fs::read(&list)
            }
        })
        .await
        .context("read file list task")?
        .context("read file list")?;
        files.extend(listed_files(&bytes)?);
    }
    // Nothing to scan needs no rules, and must not wait for any.
    if files.is_empty() {
        return Ok(0);
    }
    let total = files.len();
    let scanner = build_scanner(resolve_policy(), None, verbose).await?;
    let verdicts = futures_util::stream::iter(files)
        .map(|file| {
            let scanner = &scanner;
            async move { (scanner.scan_path(&file).await, file) }
        })
        .buffer_unordered(SCAN_JOBS);
    let (allowed, blocked) = tally(verdicts, out_of_time).await;
    let unchecked = total.saturating_sub(allowed + blocked);
    hood::output::emit_files_scanned(total, blocked, unchecked);
    Ok(i32::from(match (blocked, unchecked) {
        (0, 0) => 0,
        (0, _) => EX_SOFTWARE,
        _ => EX_BLOCKED,
    }))
}

/// Count the files `verdicts` allows and blocks until it ends or `out_of_time`
/// does. A block found before then must not be lost with the files after it.
async fn tally(
    verdicts: impl Stream<Item = (Result<Verdict>, PathBuf)>,
    out_of_time: impl Future<Output = ()>,
) -> (usize, usize) {
    tokio::pin!(verdicts, out_of_time);
    let (mut allowed, mut blocked) = (0_usize, 0_usize);
    loop {
        tokio::select! {
            biased;
            next = verdicts.next() => match next {
                Some((Ok(Verdict::Allow), _)) => allowed += 1,
                Some((Ok(Verdict::Block(_)), _)) => blocked += 1,
                Some((Err(error), file)) => {
                    hood::output::emit_unchecked(&file, &format!("{error:#}"));
                }
                None => break,
            },
            () = &mut out_of_time => {
                say(Mark::Warn, "out of time");
                break;
            }
        }
    }
    (allowed, blocked)
}

/// The paths in a `--files-from` list: one per line, blank lines ignored.
fn listed_files(list: &[u8]) -> Result<Vec<PathBuf>> {
    list.split(|&byte| byte == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .map(|line| {
            // Unix paths are bytes, and need not be text.
            #[cfg(unix)]
            let path = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(line);
            #[cfg(not(unix))]
            let path = std::str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line))
                .context("the file list is not UTF-8")?;
            Ok(PathBuf::from(path))
        })
        .collect()
}

/// Build a single-line shell command that reproduces what the user typed.
/// Used inside the bypass hint so the user can copy/paste a working command.
fn format_invocation(program: &Program, args: &[OsString]) -> String {
    let mut out = match program {
        Program::Tool(tool) => tool.name().to_owned(),
        Program::Command(path) => sh_quote(&path.to_string()),
    };
    let curl = program.is_curl();
    let mut redact_next = false;
    for a in args {
        out.push(' ');
        if redact_next {
            out.push_str("'<redacted>'");
            redact_next = false;
            continue;
        }
        let (safe, takes_secret_value) = redact_invocation_arg(&a.to_string_lossy(), curl);
        redact_next = takes_secret_value;
        out.push_str(&sh_quote(&safe));
    }
    out
}

/// Flags, in any tool, whose next argument is a credential.
const SECRET_VALUE_FLAGS: &[&str] = &[
    "--header",
    "--user",
    "--proxy-user",
    "--oauth2-bearer",
    "--password",
    "--token",
    "--secret",
    "--auth",
];

/// curl's short spellings of `--header` and `--user`. Only curl's: to go and
/// apk, `-u` means update.
const CURL_SECRET_SHORT_FLAGS: [&str; 2] = ["-H", "-u"];

/// Redact a credential-bearing argument before an invocation is retained for
/// diagnostics, and say whether the argument after it is a credential too.
/// The real child argv is untouched. Deliberately broad: a less-copyable bypass
/// hint beats a registry token or Authorization header in terminal and CI logs.
fn redact_invocation_arg(arg: &str, curl: bool) -> (String, bool) {
    if SECRET_VALUE_FLAGS.contains(&arg) || (curl && CURL_SECRET_SHORT_FLAGS.contains(&arg)) {
        return (arg.to_owned(), true);
    }
    // curl also takes the value attached: `-uuser:pass`, `-HAuthorization: …`.
    if curl
        && let Some(flag) = CURL_SECRET_SHORT_FLAGS
            .into_iter()
            .find(|flag| arg.len() > flag.len() && arg.starts_with(flag))
    {
        return (format!("{flag}<redacted>"), false);
    }
    // Before `key=value`: a URL's query has `=` in it, but its userinfo
    // would survive redacting only the query.
    if let Some(url) = parse_http_url(arg) {
        return (redact_url(url).unwrap_or_else(|| arg.to_owned()), false);
    }
    if let Some((key, value)) = arg.split_once('=') {
        if is_sensitive_name(key) || SECRET_VALUE_FLAGS.contains(&key) {
            return (format!("{key}=<redacted>"), false);
        }
        // `--index-url=https://__token__:…@host/simple`
        if let Some(url) = parse_http_url(value).and_then(redact_url) {
            return (format!("{key}={url}"), false);
        }
    }
    (arg.to_owned(), false)
}

fn parse_http_url(raw: &str) -> Option<url::Url> {
    url::Url::parse(raw)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
}

/// `url` without its userinfo and with sensitive query values replaced, or
/// `None` when it carried neither.
fn redact_url(mut url: url::Url) -> Option<String> {
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    let has_secret_query = url.query_pairs().any(|(key, _)| is_sensitive_name(&key));
    if !has_userinfo && !has_secret_query {
        return None;
    }
    // An http(s) URL always has a host, so these cannot fail; if they ever
    // did, show nothing of it rather than its credentials.
    if url.set_username("").is_err() || url.set_password(None).is_err() {
        return Some("<redacted>".to_owned());
    }
    if has_secret_query {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| {
                let value = if is_sensitive_name(&key) {
                    "<redacted>".to_owned()
                } else {
                    value.into_owned()
                };
                (key.into_owned(), value)
            })
            .collect();
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    Some(url.into())
}

fn is_sensitive_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "authorization",
        // git's `http.extraHeader`, which carries one.
        "extraheader",
        "cookie",
        "password",
        "passwd",
        "secret",
        "token",
        "_auth",
        "api-key",
        "api_key",
        "apikey",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

/// Minimal POSIX-shell quoter: wrap in single quotes when the value contains
/// anything outside `[A-Za-z0-9_./:@%+,=-]`. Embedded single quotes are
/// escaped as `'\''`.
fn sh_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_owned();
    }
    let safe = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_./:@%+,=-".contains(&b));
    if safe {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[derive(Debug)]
enum Action {
    Run {
        program: Program,
        argv: Vec<OsString>,
    },
    Install(InstallArgs),
    Uninstall(UninstallArgs),
    Login,
    Version,
    UpdateRules,
    ListRules,
    Check {
        origin: ScriptOrigin,
    },
    Scan(ScanArgs),
}

impl TryFrom<Command> for Action {
    type Error = anyhow::Error;

    fn try_from(command: Command) -> Result<Self> {
        match command {
            Command::Tool(argv) => {
                let mut argv = argv.into_iter();
                let name = argv.next().unwrap_or_default();
                let tool = name.to_str().and_then(Tool::from_name).with_context(|| {
                    format!(
                        "unknown command {}; hood runs: {}",
                        name.to_string_lossy(),
                        tool_names()
                    )
                })?;
                Ok(Self::Run {
                    program: tool.into(),
                    argv: argv.collect(),
                })
            }
            Command::Exec { argv } => {
                let mut argv = argv.into_iter();
                let program = argv.next().context("hood exec requires a command to run")?;
                Ok(Self::Run {
                    program: Program::command(program)?,
                    argv: argv.collect(),
                })
            }
            Command::Install(args) => Ok(Self::Install(args)),
            Command::Uninstall(args) => Ok(Self::Uninstall(args)),
            Command::Login => Ok(Self::Login),
            Command::Version
            | Command::Rules {
                action: RulesAction::Version,
            } => Ok(Self::Version),
            Command::Rules {
                action: RulesAction::Update,
            } => Ok(Self::UpdateRules),
            Command::Rules {
                action: RulesAction::List,
            } => Ok(Self::ListRules),
            Command::Check { origin } => Ok(Self::Check { origin }),
            Command::Scan(args) => Ok(Self::Scan(args)),
        }
    }
}

/// `hood rules update`: bring every rule source up to date, as `atomscan rules
/// update` does. Traits and models failing is an error; the filters only let
/// a check skip work, so their failure is a warning.
fn update_rules() -> i32 {
    hood::scanner::resolve_feed();
    let mut code = 0;
    for (source, error) in
        scan::rules::refresh(&scan::rules::Source::ALL, None, false, false).failures()
    {
        if source.optional() {
            say(
                Mark::Warn,
                &format!("{} update failed (non-fatal): {error:#}", source.name()),
            );
        } else {
            say(
                Mark::Fail,
                &format!("updating {} failed: {error:#}", source.name()),
            );
            code = i32::from(EX_SOFTWARE);
        }
    }
    code
}

/// Every tool hood runs, comma-separated, for help and errors.
fn tool_names() -> String {
    Tool::SHIMMABLE
        .iter()
        .map(|tool| tool.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Map the `HOOD_BYPASS` env var to a policy:
///
/// - unset or empty → `Standard` (forward suspicious beyond S6)
/// - `0` or `1` → `Strict` (block suspicious and hostile)
/// - `2` → `AllowSuspicious` (forward suspicious; block hostile)
/// - `3` → `Bypass` (forward everything)
///
/// `1` once forwarded payloads hood could not scan. Those are now always
/// forwarded, so it is read as `0`, and scripts that set it keep working.
///
/// Any other value falls back to `Strict` with a WARN so typos don't silently
/// downgrade protection.
fn resolve_policy() -> ScanPolicy {
    let Some(value) = std::env::var_os("HOOD_BYPASS") else {
        return ScanPolicy::default();
    };
    match value.to_str() {
        Some("") => ScanPolicy::default(),
        Some("0" | "1") => ScanPolicy::Strict,
        Some("2") => ScanPolicy::AllowSuspicious,
        Some("3") => ScanPolicy::Bypass,
        _ => {
            tracing::warn!(
                ?value,
                "HOOD_BYPASS set to unrecognized value; defaulting to strict",
            );
            ScanPolicy::Strict
        }
    }
}

/// `HOOD_VERBOSE=1` prints a verdict per download and a summary. Any value but
/// `0` or `1` is reported and read as off.
fn verbose_from_env() -> bool {
    match std::env::var_os("HOOD_VERBOSE") {
        Some(value) if value == "1" => true,
        Some(value) if value != "0" => {
            say(
                Mark::Warn,
                "invalid HOOD_VERBOSE value ignored (expected 0 or 1)",
            );
            false
        }
        _ => false,
    }
}

/// Whether the user already chose, in their own environment, whether package
/// lifecycle scripts run. hood then leaves `--ignore-scripts` to them; npm reads
/// its `npm_config_*` variables case-insensitively.
fn scripts_chosen_in_env() -> bool {
    std::env::vars_os().any(|(name, _)| {
        name.to_str().is_some_and(|name| {
            name.eq_ignore_ascii_case("npm_config_ignore_scripts") || name == "YARN_ENABLE_SCRIPTS"
        })
    })
}

fn init_logging(verbose: bool) {
    let filter = if verbose {
        tracing_subscriber::EnvFilter::new("hood=debug,scan=info,cleave=warn")
    } else {
        // cleave and filefacts warn about slow or partly parsed files. Those are
        // notes for whoever tunes the analyzers, and they tear the progress line.
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            tracing_subscriber::EnvFilter::new("hood=info,warn,cleave=error,filefacts=error")
        })
    };
    // Fails only if a global subscriber is already set, and nothing else in
    // hood sets one.
    drop(
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_ansi(std::io::stderr().is_terminal())
            .event_format(LogFormat { targets: verbose })
            .try_init(),
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn rules_actions_parse_ahead_of_tools() {
        for (word, want) in [
            ("update", RulesAction::Update),
            ("list", RulesAction::List),
            ("version", RulesAction::Version),
        ] {
            let cli = Cli::try_parse_from(["hood", "rules", word]).unwrap();
            assert!(
                matches!(cli.command, Command::Rules { action } if action == want),
                "{word}"
            );
        }
    }

    #[test]
    fn scan_takes_files_a_list_or_both_but_not_neither() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["hood", "scan"], args].concat());
        let cli = parse(&["a.deb", "b c.deb"]).unwrap();
        let Command::Scan(args) = cli.command else {
            panic!("scan")
        };
        assert_eq!(
            args.files,
            [PathBuf::from("a.deb"), PathBuf::from("b c.deb")]
        );
        assert_eq!(args.files_from, None);
        let cli = parse(&["--files-from", "-"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Scan(ScanArgs { files, files_from: Some(list), .. })
                if files.is_empty() && list.as_os_str() == "-"
        ));
        assert!(parse(&["a.deb", "--files-from", "list"]).is_ok());
        assert!(parse(&[]).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_block_outlives_the_time_limit() {
        let verdicts = |seconds: &'static [u64]| {
            futures_util::stream::iter(seconds).then(|&seconds| async move {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                let verdict = match seconds {
                    2 => Ok(Verdict::Block(hood::scanner::BlockReason::Hostile)),
                    3 => Err(anyhow::anyhow!("unreadable")),
                    _ => Ok(Verdict::Allow),
                };
                (verdict, PathBuf::from("a.deb"))
            })
        };
        let limit = || tokio::time::sleep(Duration::from_secs(10));
        assert_eq!(tally(verdicts(&[1, 2, 3, 1]), limit()).await, (2, 1));
        // The third file never finishes in time, and hides nothing before it.
        assert_eq!(tally(verdicts(&[1, 2, 600, 1]), limit()).await, (1, 1));
    }

    #[test]
    fn listed_files_keep_spaces_and_skip_blank_lines() {
        let files = listed_files(b"/a/one.deb\n\n/b/two words.deb\n").unwrap();
        assert_eq!(
            files,
            [
                PathBuf::from("/a/one.deb"),
                PathBuf::from("/b/two words.deb")
            ]
        );
        assert!(listed_files(b"\n").unwrap().is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let files = listed_files(b"/not/\xffutf-8").unwrap();
            assert_eq!(files[0].as_os_str().as_bytes(), b"/not/\xffutf-8");
        }
    }

    #[test]
    fn apt_check_flags_parse() {
        let cli = Cli::try_parse_from(["hood", "install", "--apt"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Install(InstallArgs { apt: true, .. })
        ));
        let cli = Cli::try_parse_from(["hood", "uninstall", "--apt"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Uninstall(UninstallArgs { apt: true, .. })
        ));
        let cli = Cli::try_parse_from(["hood", "uninstall"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Uninstall(UninstallArgs { apt: false, .. })
        ));
    }

    #[test]
    fn login_parses() {
        let cli = Cli::try_parse_from(["hood", "login"]).unwrap();
        assert!(matches!(cli.command, Command::Login));
    }

    #[test]
    fn feed_goes_before_the_tool_and_defaults_to_auto() {
        use cleave::feed::Choice;
        // A developer's own HOOD_FEED would be the default here.
        let unset = std::env::var_os("HOOD_FEED").is_none();
        let cli = Cli::try_parse_from(["hood", "npm", "install"]).unwrap();
        assert!(!unset || cli.feed == Choice::Auto, "{:?}", cli.feed);
        let cli = Cli::try_parse_from(["hood", "--feed", "supporter", "npm", "install"]).unwrap();
        assert_eq!(cli.feed, Choice::Supporter);
        assert!(matches!(cli.command, Command::Tool(_)));
        // After the tool's name it is the tool's argument, untouched.
        let cli = Cli::try_parse_from(["hood", "npm", "--feed", "oss"]).unwrap();
        assert!(!unset || cli.feed == Choice::Auto, "{:?}", cli.feed);
        let Command::Tool(argv) = cli.command else {
            panic!("a tool")
        };
        assert_eq!(argv, ["npm", "--feed", "oss"]);
        for gone in ["oss-delayed", "nightly"] {
            assert!(Cli::try_parse_from(["hood", "--feed", gone, "npm"]).is_err());
        }
    }

    #[test]
    fn local_goes_before_the_tool() {
        let cli = Cli::try_parse_from(["hood", "--local", "npm", "install"]).unwrap();
        assert!(cli.local);
        // After the tool's name it is the tool's argument, untouched.
        let cli = Cli::try_parse_from(["hood", "curl", "--local"]).unwrap();
        assert!(!cli.local || std::env::var_os("HOOD_LOCAL").is_some());
        let Command::Tool(argv) = cli.command else {
            panic!("a tool")
        };
        assert_eq!(argv, ["curl", "--local"]);
    }

    #[test]
    fn curl_passes_hyphen_args() {
        let cli = Cli::try_parse_from(["hood", "curl", "-fsSL", "https://example.com"]).unwrap();
        match cli.command {
            Command::Tool(argv) => {
                assert_eq!(argv, vec!["curl", "-fsSL", "https://example.com"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn tool_flags_reach_the_tool_not_hood() {
        // A shim rewrites `npm -v` to `hood npm -v`; npm must receive it.
        for flag in ["-v", "--verbose", "--help", "-h", "--version", "-V"] {
            let cli = Cli::try_parse_from(["hood", "npm", flag, "x"]).unwrap();
            match cli.command {
                Command::Tool(argv) => assert_eq!(argv, vec!["npm", flag, "x"]),
                other => panic!("unexpected command: {other:?}"),
            }
        }
    }

    #[test]
    fn hood_takes_no_flags_before_the_tool() {
        for flag in ["-v", "--verbose", "--enable-scripts", "--model-dir"] {
            assert!(Cli::try_parse_from(["hood", flag, "npm", "install"]).is_err());
        }
    }

    #[test]
    fn exec_requires_argv() {
        let result = Cli::try_parse_from(["hood", "exec"]);
        assert!(result.is_err());
    }

    #[test]
    fn exec_takes_full_command() {
        let cli = Cli::try_parse_from(["hood", "exec", "--", "ls", "-la"]).unwrap();
        match cli.command {
            Command::Exec { argv } => {
                assert_eq!(argv, vec![OsString::from("ls"), OsString::from("-la")]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn npm_with_install_args() {
        let cli = Cli::try_parse_from(["hood", "npm", "install", "lodash", "--save"]).unwrap();
        match cli.command {
            Command::Tool(argv) => {
                assert_eq!(argv, vec!["npm", "install", "lodash", "--save"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn safe_chain_gap_commands_parse_to_their_distinct_tools() {
        for (name, expected) in [
            ("npx", Tool::Npx),
            ("pnpx", Tool::Pnpx),
            ("rush", Tool::Rush),
            ("rushx", Tool::Rushx),
            ("bunx", Tool::Bunx),
            ("pip3", Tool::Pip3),
            ("uvx", Tool::Uvx),
            ("pdm", Tool::Pdm),
        ] {
            let cli = Cli::try_parse_from(["hood", name, "fixture"]).unwrap();
            let action = Action::try_from(cli.command).unwrap();
            let Action::Run { program, argv } = action else {
                panic!("{name} did not produce a run action");
            };
            assert_eq!(program, Program::Tool(expected), "{name}");
            assert_eq!(argv, vec![OsString::from("fixture")], "{name}");
        }
    }

    #[test]
    fn every_tool_parses_and_others_do_not() {
        for &tool in Tool::SHIMMABLE {
            let cli = Cli::try_parse_from(["hood", tool.name()]).unwrap();
            let Action::Run { program, .. } = Action::try_from(cli.command).unwrap() else {
                panic!("{tool} did not produce a run action");
            };
            assert_eq!(program, Program::Tool(tool));
        }
        let cli = Cli::try_parse_from(["hood", "rsync", "-a"]).unwrap();
        assert!(Action::try_from(cli.command).is_err());
    }

    #[test]
    fn install_subcommand_parses() {
        let cli = Cli::try_parse_from(["hood", "install"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Install(InstallArgs { force: false, .. })
        ));
        let cli = Cli::try_parse_from(["hood", "install", "--force"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Install(InstallArgs { force: true, .. })
        ));
    }

    #[test]
    fn uninstall_subcommand_parses() {
        let cli = Cli::try_parse_from(["hood", "uninstall"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Uninstall(UninstallArgs { .. })
        ));
    }

    #[test]
    fn scoped_wrapper_flags_parse_without_accepting_paths_or_apt_combinations() {
        let cli = Cli::try_parse_from(["hood", "install", "--user", "root", "--command", "pacman"])
            .unwrap();
        assert!(
            matches!(cli.command, Command::Install(InstallArgs { user: Some(user), command: Some(Tool::Pacman), .. }) if user == "root")
        );
        let cli = Cli::try_parse_from([
            "hood",
            "uninstall",
            "--command",
            "zypper",
            "--user",
            "alice",
        ])
        .unwrap();
        assert!(
            matches!(cli.command, Command::Uninstall(UninstallArgs { user: Some(user), command: Some(Tool::Zypper), .. }) if user == "alice")
        );
        for args in [
            ["hood", "install", "--user", "alice", "--force"],
            ["hood", "uninstall", "--user", "alice", "--apt"],
            ["hood", "uninstall", "--command", "../npm", "--apt"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
        assert!(Cli::try_parse_from(["hood", "uninstall", "--command", "../npm"]).is_err());
        assert!(Cli::try_parse_from(["hood", "uninstall", "--command", "apt", "--apt"]).is_err());
    }

    // ----- argv[0] busybox dispatch ---------------------------------------

    fn os_vec(strs: &[&str]) -> Vec<OsString> {
        strs.iter().map(|s| OsString::from(*s)).collect()
    }

    #[test]
    fn rewrite_argv_passthrough_when_argv0_is_hood() {
        let argv = os_vec(&["hood", "curl", "https://x"]);
        assert_eq!(rewrite_argv_for_shim(argv.clone()), argv);
    }

    #[test]
    fn rewrite_argv_prepends_hood_and_tool_when_shimmed() {
        let argv = os_vec(&["/home/user/.hood/bin/npm", "install", "lodash"]);
        let out = rewrite_argv_for_shim(argv);
        assert_eq!(out, os_vec(&["hood", "npm", "install", "lodash"]));
    }

    #[test]
    fn rewrite_argv_works_for_every_shimmable_tool() {
        for tool in hood::tools::Tool::SHIMMABLE {
            let argv = vec![OsString::from(tool.name()), OsString::from("--help")];
            let out = rewrite_argv_for_shim(argv);
            let expected = vec![
                OsString::from("hood"),
                OsString::from(tool.name()),
                OsString::from("--help"),
            ];
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn rewrite_argv_leaves_unknown_argv0_alone() {
        let argv = os_vec(&["rsync", "-a", "src", "dst"]);
        assert_eq!(rewrite_argv_for_shim(argv.clone()), argv);
    }

    #[test]
    fn rewrite_argv_handles_empty_input() {
        assert_eq!(rewrite_argv_for_shim(Vec::new()), Vec::<OsString>::new());
    }

    #[test]
    fn rewrite_argv_strips_path_components() {
        let argv = os_vec(&["./bin/cargo", "install", "ripgrep"]);
        let out = rewrite_argv_for_shim(argv);
        assert_eq!(out, os_vec(&["hood", "cargo", "install", "ripgrep"]));
    }

    #[test]
    fn rewrite_argv_strips_exe_suffix() {
        let argv = os_vec(&["npm.exe", "install"]);
        let out = rewrite_argv_for_shim(argv);
        assert_eq!(out, os_vec(&["hood", "npm", "install"]));
    }

    // ----- invocation rendering -------------------------------------------

    #[test]
    fn format_invocation_uses_tool_name_for_named_tools() {
        let argv = os_vec(&["-fsSL", "https://example.com"]);
        let s = format_invocation(&Program::Tool(Tool::Curl), &argv);
        assert_eq!(s, "curl -fsSL https://example.com");
    }

    #[test]
    fn format_invocation_uses_explicit_binary_for_exec() {
        let argv = os_vec(&["./bootstrap.sh"]);
        let program = Program::command("/usr/local/bin/bash").unwrap();
        let s = format_invocation(&program, &argv);
        assert!(s.starts_with("/usr/local/bin/bash"));
        assert!(s.contains("./bootstrap.sh"));
    }

    #[test]
    fn format_invocation_quotes_args_with_spaces() {
        let argv = vec![OsString::from("install"), OsString::from("name with space")];
        let s = format_invocation(&Program::Tool(Tool::Npm), &argv);
        assert_eq!(s, "npm install 'name with space'");
    }

    #[test]
    fn redaction_covers_every_spelling_of_a_credential() {
        let pip = |args: &[&str]| format_invocation(&Program::Tool(Tool::Pip), &os_vec(args));
        let curl = |args: &[&str]| format_invocation(&Program::Tool(Tool::Curl), &os_vec(args));
        assert_eq!(
            pip(&[
                "install",
                "--index-url=https://__token__:SECRET@pypi.corp/simple",
                "x"
            ]),
            "pip install --index-url=https://pypi.corp/simple x"
        );
        assert_eq!(
            curl(&["https://u:p@[::1]:8080/a?token=t&v=1"]),
            // The URL's own serialization percent-encodes the marker.
            "curl 'https://[::1]:8080/a?token=%3Credacted%3E&v=1'"
        );
        assert_eq!(curl(&["-uuser:pass", "x"]), "curl '-u<redacted>' x");
        assert_eq!(curl(&["-u", "user:pass", "x"]), "curl -u '<redacted>' x");
        // `-u` is update to go: its argument is a module, not a secret.
        assert_eq!(
            format_invocation(&Program::Tool(Tool::Go), &os_vec(&["get", "-u", "m"])),
            "go get -u m"
        );
    }

    #[test]
    fn format_invocation_redacts_credentials() {
        let (safe_url, _) =
            redact_invocation_arg("https://user:password@example.com/pkg?token=secret", false);
        assert!(!safe_url.contains("password"), "{safe_url}");
        let argv = os_vec(&[
            "-H",
            "Authorization: Bearer nation-state",
            "https://user:password@example.com/pkg?token=secret",
            "--registry-token=also-secret",
        ]);
        let rendered = format_invocation(&Program::Tool(Tool::Curl), &argv);
        assert!(!rendered.contains("nation-state"));
        assert!(!rendered.contains("password"), "{rendered}");
        assert!(!rendered.contains("secret"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn sh_quote_leaves_safe_input_alone() {
        assert_eq!(sh_quote("install"), "install");
        assert_eq!(sh_quote("/usr/local/bin/foo"), "/usr/local/bin/foo");
        assert_eq!(sh_quote("v1.2.3-rc.4"), "v1.2.3-rc.4");
    }

    #[test]
    fn sh_quote_escapes_special_input() {
        assert_eq!(sh_quote("with space"), "'with space'");
        assert_eq!(sh_quote("a$b"), "'a$b'");
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
        assert_eq!(sh_quote(""), "''");
    }
}
