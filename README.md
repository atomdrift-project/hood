# Atomdrift Hood

[![Status: experimental](https://img.shields.io/badge/status-experimental-E5A50A)](CHANGELOG.md)
[![CI](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml/badge.svg)](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/github/license/atomdrift-project/hood)](LICENSE)

Atomdrift Hood is a supply-chain firewall for your shell and CI jobs. It blocks suspicious downloads before your package manager can install them or your shell can run them.

Hood can analyze unfamiliar code on your machine, even when it has no package name or known hash. That includes install scripts, GitHub release binaries, and tarballs from private servers. Local scans use the same static analysis and machine learning as [Atomdrift Scan](https://github.com/atomdrift-project/scan).

<p align="center"><img src="media/hood.jpg" alt="Handle chemicals under a fume hood" width="392"></p>

## What it protects

- **ClickFix attacks.** If a fake verification prompt tells you to paste `curl … | sh`, Hood checks the script before a single line reaches the shell. It also wraps `wget`. PowerShell’s built-in downloader runs outside Hood.
- **System packages.** Hood works with `dnf`, `zypper`, `apk`, and `pacman` on Linux, plus FreeBSD’s `pkg` and Homebrew. On Arch it also checks the source archives `makepkg` fetches.
- **Project dependencies.** Keep your registries, lockfiles, and familiar commands, including `npm ci`, `pip install`, and `cargo fetch`. Hood disables install scripts by default for npm, pnpm, Yarn, and Bun.

Downloads over 1 GiB through `curl`, `wget`, or `hood exec` pass through unscanned with a warning. Package-manager downloads have no size cutoff. Homebrew’s Git fetches also pass through unscanned.

## Install

Build from source with Rust 1.97 or later. On Linux and macOS, use `make`. On FreeBSD, use `gmake`.

```sh
git clone https://github.com/atomdrift-project/hood.git
cd hood
make install
hood install
```

On Windows, run `cargo build --release` from the checkout, then `.\target\release\hood.exe install` in PowerShell.

Restart your shell and use your usual commands. Hood installs wrappers for your user and scopes proxy settings and certificate trust to each wrapped command. Run `hood uninstall` to remove the wrappers.

## Local analysis

```sh
hood --local cargo fetch       # Keep analysis on this machine for one command
export HOOD_LOCAL=1            # Use local analysis for every wrapped command
```

By default, Hood can look up a public package identifier or a content hash. File contents stay on your machine, and downloads requested with credentials are checked locally. Local mode skips cloud lookups and still receives rule updates. Hood sends no telemetry.
