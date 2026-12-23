# Atomdrift Hood - The Open-Source Developer Firewall

[![CI](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml/badge.svg)](https://github.com/atomdrift-project/hood/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/github/license/atomdrift-project/hood)](LICENSE)

Atomdrift Hood is a local supply-chain firewall that keeps software engineers (and their AI agents) from shooting themselves in the foot, by adding a layer of protection around tools that commonly fetch code. Here are example attacks it prevents:

- Hostile dependency installations within `npm`, `pypi`, `go`, `crate`, and other ecosystems
- Malicious `curl | bash` pipelines
- ClickFix attacks
- Poisoned Homebrew or Linux (apt, rpm, pacman) packages

<p align="center"><img src="media/hood.jpg" alt="Handle chemicals under a fume hood" width="392"></p>

To do this, hood adds a tiny wrapper around the subset of commands most likely to cause malware to be dropped, blocking anything it deems as hostile, using ML, threat-feeds, and a database of >200,000 heuristical rules from the [Atomdrift Scan](https://github.com/atomdrift-project/scan) project. Your files never leave your machine.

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

## Protected commands

| Ecosystem | Commands |
| --- | --- |
| Download tools | `curl`, `wget` |
| Linux packages and source builds | `apt`, `apt-get`, `pacman`, `yay`, `paru`, `makepkg`, `dnf`, `yum`, `rpm`, `apk` |
| FreeBSD packages | `pkg` |
| Homebrew | `brew` |
| JavaScript | `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`, `rush`, `rushx` |
| Python | `pip`, `pip3`, `pipx`, `uv`, `uvx`, `poetry`, `pdm` |
| Go, Rust, and Zig | `go`, `cargo`, `zig` |

Only fetches are inspected; `npm test` and `cargo build` run untouched. npm, pnpm, Yarn, and Bun installs skip lifecycle scripts unless you opt in.

Where `sudo` resets `PATH`, as it does on Debian, `sudo apt install` skips these wrappers. `hood install --apt` has apt itself check packages with Hood, unattended upgrades included. To skip it once: `sudo HOOD_BYPASS=3 apt install <package>`.

In CI, prefix the command (`hood npm ci`), or wrap any proxy-aware tool with `hood exec -- <command>`. Use `hood rules` to inspect or update rules, and `hood check` to scan a script from stdin.

## How Hood decides

Hood queries [Atomdrift OpenHash](https://sha256.is/) by public package or SHA-256. If the hash isn't known, it scans locally.

Set `HOOD_LOCAL=1` to skip OpenHash entirely.

## Missing Integrations

Tools we'd like to integrate with but still haven't found the ideal UX for are:

- Zypper (OpenSUSE)
- git
- VSCode
- JetBrains
- vim

Pull requests are welcome - this is open-source, after all!
