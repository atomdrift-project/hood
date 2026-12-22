# Atomdrift Hood

[![CI](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml/badge.svg)](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/github/license/atomdrift-project/hood)](LICENSE)

Atomdrift Hood is a local supply-chain firewall that catches malware nobody has reported yet.

During curl or your favorite package manager fetch, [Atomdrift Scan](https://github.com/atomdrift-project/scan) inspects the payload for anything sus.

<p align="center"><img src="media/hood.jpg" alt="Handle chemicals under a fume hood" width="392"></p>

## Protected commands

hood is not like the others - it protects arbitrary execution venues like `curl` and Linux package managers like `pacman`. Oh, and all of the software package managers you are already used to. We even block ClickFix attacks!

| Ecosystem | Commands |
| --- | --- |
| Download tools | `curl`, `wget` |
| Linux packages and source builds | `pacman`, `yay`, `paru`, `makepkg`, `dnf`, `yum`, `rpm`, `apk` |
| FreeBSD packages | `pkg` |
| Homebrew | `brew` |
| JavaScript | `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`, `rush`, `rushx` |
| Python | `pip`, `pip3`, `pipx`, `uv`, `uvx`, `poetry`, `pdm` |
| Go, Rust, and Zig | `go`, `cargo`, `zig` |

NOTE: npm, pnpm, Yarn, and Bun  also skips lifecycle scripts unless you opt in. `

In CI, prefix the command (`hood npm ci`), or wrap any proxy-aware tool with `hood exec -- <command>`. Use `hood rules` to inspect or update rules, and `hood check` to scan a script from stdin.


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

From source (Rust 1.97+): run `make install` (`gmake` on FreeBSD) or `cargo build --release` on Windows, then `hood install`.

Once installed: restart your shell to activate the shims; `hood uninstall` removes them. Then, keep using your usual commands on Linux, macOS, FreeBSD, illumos, and Windows.


## How Hood decides

Hood queries [Atomdrift OpenHash](https://sha256.is/) by public package or SHA-256. If the hash isn't known, it scans locally.

`HOOD_LOCAL=1` to skip OpenHash entirely. 
