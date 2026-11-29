//! hood's PowerShell guard (`src/powershell-guard.ps1`) in Windows PowerShell,
//! against a stand-in for `hood check`: a batch file that blocks any text
//! holding [`MARKER`] and logs each call. Verdicts are the scanner's business;
//! these tests cover what the guard does with them.
//!
//! Each command assembles the marker at runtime, so only the text under test
//! carries it, never the command line that starts PowerShell.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const GUARD: &str = include_str!("../src/powershell-guard.ps1");

/// What the stand-in blocks.
const MARKER: &str = "hood-test-block";

/// The marker, as PowerShell that builds it.
const BUILD_MARKER: &str = "('hood-test-' + 'block')";

struct Guard {
    dir: tempfile::TempDir,
    script: PathBuf,
}

impl Guard {
    /// A guard asking the stand-in, or `hood` at a path that does not exist.
    fn new(working_hood: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let stand_in = dir.path().join("hood.cmd");
        fs::write(
            &stand_in,
            format!(
                "@echo off\r\necho %*>>\"%~dp0calls.txt\"\r\nmore >\"%~dp0input.txt\"\r\nfindstr /c:\"{MARKER}\" \"%~dp0input.txt\" >nul && exit /b 77\r\nexit /b 0\r\n"
            ),
        )
        .unwrap();
        let exe = if working_hood {
            stand_in
        } else {
            dir.path().join("missing").join("hood.exe")
        };
        let script = dir.path().join("powershell-guard.ps1");
        fs::write(
            &script,
            format!("$global:HoodGuardExe = '{}'\n{GUARD}", exe.display()),
        )
        .unwrap();
        Self { dir, script }
    }

    /// Run `command` after loading the guard, as `-EncodedCommand`.
    fn run(&self, command: &str) -> Output {
        let script = format!(". '{}'\n{command}", self.script.display());
        let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        self.powershell(&["-EncodedCommand", &base64(&utf16)])
    }

    fn powershell(&self, args: &[&str]) -> Output {
        Command::new("powershell.exe")
            .args(["-NoLogo", "-NoProfile", "-NonInteractive"])
            .args(["-ExecutionPolicy", "Bypass"])
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .unwrap()
    }

    /// The stand-in's calls, one argument line each.
    fn calls(&self) -> String {
        fs::read_to_string(self.dir.path().join("calls.txt")).unwrap_or_default()
    }

    /// The text the stand-in was last asked to judge.
    fn last_input(&self) -> String {
        fs::read_to_string(self.dir.path().join("input.txt")).unwrap_or_default()
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn an_allowed_command_runs_after_a_check() {
    let guard = Guard::new(true);
    let output = guard.run("'ran' # https://example.com/");
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("ran"));
    assert!(
        guard.calls().contains("check --origin command"),
        "{}",
        guard.calls()
    );
}

/// Rules key on a command as it was pasted: the executable and its quoted
/// argument, not the arguments re-joined.
#[test]
fn hood_judges_the_launch_command_as_written() {
    let guard = Guard::new(true);
    let command = format!(
        ". '{}'; 'ran' # https://example.com/",
        guard.script.display()
    );
    let output = guard.powershell(&["-Command", &command]);
    assert!(output.status.success(), "{output:?}");
    let judged = guard.last_input();
    assert!(judged.to_lowercase().contains("powershell"), "{judged}");
    assert!(
        judged.contains("\". '"),
        "the argument keeps its quotes: {judged}"
    );
}

#[test]
fn a_blocked_command_never_runs() {
    let guard = Guard::new(true);
    // The marker in the command PowerShell starts with, as a paste puts it.
    let command = format!(
        ". '{}'; 'ran' # https://example.com/ {MARKER}",
        guard.script.display()
    );
    let output = guard.powershell(&["-Command", &command]);
    assert_eq!(output.status.code(), Some(77), "{output:?}");
    assert!(!stdout(&output).contains("ran"));
}

#[test]
fn an_encoded_command_is_judged_decoded() {
    let guard = Guard::new(true);
    let output = guard.run(&format!("'ran' # https://example.com/ {MARKER}"));
    assert_eq!(output.status.code(), Some(77), "{output:?}");
    assert!(!stdout(&output).contains("ran"));
}

#[test]
fn invoke_expression_is_checked_under_every_name() {
    let guard = Guard::new(true);
    let output = guard.run(&format!(
        "$text = \"'ran' # https://example.com/ \" + {BUILD_MARKER}
        $calls = {{ $text | iex }}, {{ iex $text }}, {{ Invoke-Expression -Command $text }},
            {{ Microsoft.PowerShell.Utility\\Invoke-Expression $text }}
        foreach ($call in $calls) {{ try {{ & $call }} catch {{ 'blocked' }} }}"
    ));
    let out = stdout(&output);
    assert_eq!(out.matches("blocked").count(), 4, "{out}");
    assert!(!out.contains("ran"), "{out}");
    assert!(guard.calls().contains("check --origin expression"));
}

#[test]
fn every_nested_layer_is_checked() {
    let guard = Guard::new(true);
    // The outer text is clean; the layer it evaluates is not.
    let output = guard.run(&format!(
        "$inner = \"'ran' # https://example.com/ \" + {BUILD_MARKER}
        try {{ iex 'iex $inner # https://example.com/' }} catch {{ 'blocked' }}"
    ));
    let out = stdout(&output);
    assert!(out.contains("blocked") && !out.contains("ran"), "{out}");
}

#[test]
fn invoke_expression_keeps_the_callers_scope() {
    let guard = Guard::new(true);
    let output = guard.run(
        "iex '$x = 5; function Get-Hood { ''fn'' } # https://example.com/'
        \"x=$x\"; Get-Hood",
    );
    let out = stdout(&output);
    assert!(out.contains("x=5") && out.contains("fn"), "{out}");
}

#[test]
fn a_check_leaves_last_exit_code_alone() {
    let guard = Guard::new(true);
    let output = guard.run(
        "cmd /c exit 3
        iex '$null # https://example.com/'
        \"code=$LASTEXITCODE\"",
    );
    assert!(stdout(&output).contains("code=3"), "{output:?}");
}

#[test]
fn unremarkable_text_never_starts_hood() {
    let guard = Guard::new(true);
    // The launch command names `iex`, so it is checked; `1 + 1` is not.
    let output = guard.run("iex '1 + 1'");
    assert!(stdout(&output).contains('2'), "{output:?}");
    assert!(
        !guard.calls().contains("--origin expression"),
        "{}",
        guard.calls()
    );
}

#[test]
fn a_missing_hood_leaves_powershell_working() {
    let guard = Guard::new(false);
    let output = guard.run("iex '''ran'' # https://example.com/'");
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("ran"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("no verdict"));
}
