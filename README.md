# Atomdrift Hood

[![Status: experimental](https://img.shields.io/badge/status-experimental-E5A50A)](CHANGELOG.md)
[![CI](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml/badge.svg)](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/github/license/atomdrift-project/hood)](LICENSE)

Atomdrift Hood is a supply-chain firewall. It checks the code your tools download and blocks suspicious files before your package manager can install them or your shell can run them. You keep using the same commands on your laptop and in CI.

Hood can detect malware even when nobody has reported the file. It uses [Atomdrift Scan](https://github.com/atomdrift-project/scan) to inspect scripts, unpack archives, and reverse-engineer binaries on your machine. A standalone executable or private tarball needs no package name or known hash to be checked for malicious behavior.

Hood covers more package managers than any other local supply-chain firewall we’ve found, from npm and Cargo to Linux’s dnf and FreeBSD’s pkg. Its [32 supported commands](#protected-commands) also include `curl` and `wget`.

Wrapping those fetch tools lets Hood block a malicious installer fetched by a local AI agent or an implant downloaded after a break-in. If a fake verification prompt tells you to paste `curl … | sh`, Hood checks the script before the shell receives it. This ClickFix protection covers Linux, macOS, and FreeBSD.

<p align="center"><img src="media/hood.jpg" alt="Handle chemicals under a fume hood" width="392"></p>

## Install

```sh
curl -fsSL https://install.atomdrift.org/hood.sh | sh
hood install
```

Restart your shell to activate the wrappers. Each wrapped command gets its own proxy and trusted certificate. Run `hood uninstall` to remove the wrappers.

In a Rust checkout, fetch dependencies with local analysis and print each download’s verdict.

```sh
HOOD_VERBOSE=1 hood --local cargo fetch
```

## Protected commands

| Ecosystem | Commands |
| --- | --- |
| Download tools | `curl`, `wget` |
| Linux packages and source builds | `pacman`, `yay`, `paru`, `makepkg`, `dnf`, `yum`, `zypper`, `rpm`, `apk` |
| FreeBSD packages | `pkg` |
| Homebrew | `brew` |
| JavaScript | `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`, `rush`, `rushx` |
| Python | `pip`, `pip3`, `pipx`, `uv`, `uvx`, `poetry`, `pdm` |
| Go, Rust, and Zig | `go`, `cargo`, `zig` |

Hood wraps fetch operations such as `pkg install`. Commands such as `npm test` and `cargo build` run as usual. For npm, pnpm, Yarn, and Bun installs, Hood disables lifecycle scripts unless you explicitly configure them.

In CI, run `hood npm ci` with your existing registry and lockfile. For other tools that honor HTTP proxy and certificate settings, use `hood exec -- <command>`.

## How Hood decides

Hood checks local filters and can query a cloud service by public package identifier or content hash. If neither yields a verdict, Hood scans the bytes locally. By default, suspicious verdicts, hostile verdicts, and scan errors all block the download.

File contents stay on your machine. Hood checks authenticated downloads locally and sends no telemetry. Set `HOOD_LOCAL=1` to skip cloud lookups for all wrapped commands. Rule updates still run.

## Build from source

Requires Rust 1.97 or later. On FreeBSD, use `gmake`.

```sh
git clone https://github.com/atomdrift-project/hood.git
cd hood
make install
hood install
```

On Windows, run `cargo build --release` from the checkout, then `.\target\release\hood.exe install` in PowerShell. Restart PowerShell to activate the wrappers.
