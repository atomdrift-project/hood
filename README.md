# Atomdrift Hood

[![CI](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml/badge.svg)](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/github/license/atomdrift-project/hood)](LICENSE)

Atomdrift Hood is a local supply-chain firewall that catches malware nobody has reported yet. Before a package manager installs a download or your shell runs it, [Atomdrift Scan](https://github.com/atomdrift-project/scan) inspects the scripts, unpacks the archives, and analyzes the binaries on your machine.

<p align="center"><img src="media/hood.jpg" alt="Handle chemicals under a fume hood" width="392"></p>

Hood protects [31 commands](#protected-commands) — including npm, Cargo, curl, and wget — blocking malicious installers before you or an AI agent runs them, and catching ClickFix paste attacks (including on Windows PowerShell, with [limitations](POWERSHELL.md)). Keep using your usual commands on Linux, macOS, FreeBSD, illumos, and Windows.

## Install

macOS, Linux, FreeBSD, and illumos:

```sh
curl -fsSL https://install.atomdrift.org/hood.sh | sh
hood install
```

Windows PowerShell:

```powershell
irm https://install.atomdrift.org/hood.ps1 | iex
hood install
```

Restart your shell to activate the shims; `hood uninstall` removes them.

From source (Rust 1.97+): run `make install` (`gmake` on FreeBSD) or `cargo build --release` on Windows, then `hood install`.

## Protected commands

| Ecosystem | Commands |
| --- | --- |
| Download tools | `curl`, `wget` |
| Linux packages and source builds | `pacman`, `yay`, `paru`, `makepkg`, `dnf`, `yum`, `rpm`, `apk` |
| FreeBSD packages | `pkg` |
| Homebrew | `brew` |
| JavaScript | `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`, `rush`, `rushx` |
| Python | `pip`, `pip3`, `pipx`, `uv`, `uvx`, `poetry`, `pdm` |
| Go, Rust, and Zig | `go`, `cargo`, `zig` |

Only fetches are inspected; `npm test` and `cargo build` run untouched. npm, pnpm, Yarn, and Bun installs skip lifecycle scripts unless you opt in. `zypper` runs untouched with a warning because libzypp trusts only system certificates.

In CI, prefix the command (`hood npm ci`), or wrap any proxy-aware tool with `hood exec -- <command>`. Use `hood rules` to inspect or update rules, and `hood check` to scan a script from stdin.

## How Hood decides

Hood checks local filters, then queries [Atomdrift OpenHash](https://sha256.is/) by public package or SHA-256. Anything undecided is scanned on your machine. By default, Hood warns and forwards suspicious downloads beyond S6, one step past the model’s recommended hostile cutoff. Hood blocks suspicious verdicts at S6 or stronger, suspicious verdicts without a calibrated score, hostile verdicts, and known malware. Downloads Hood cannot inspect are forwarded.

Set `HOOD_BYPASS=0` to block all suspicious verdicts, `HOOD_BYPASS=2` to forward all suspicious verdicts with a warning, or `HOOD_BYPASS=3` to forward all verdicts.

File contents never leave your machine, authenticated downloads stay local, and Hood sends no telemetry; set `HOOD_LOCAL=1` to skip OpenHash entirely. Each command gets an ephemeral proxy and a per-process CA, leaving your system trust store untouched.
