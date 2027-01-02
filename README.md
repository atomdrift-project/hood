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

Restart your shell to activate the wrappers. Use `hood uninstall --command npm` to remove one, or `hood uninstall` to remove your wrappers and shell setup.

On Unix, root can remove another account's wrappers with `hood uninstall --user alice`. Add `--command npm` to remove one wrapper and keep that account's shell setup.

## Protected commands

| Ecosystem | Commands |
| --- | --- |
| Download tools | `curl`, `wget`, `git` |
| Linux packages and source builds | `apt`, `apt-get`, `pacman`, `yay`, `paru`, `makepkg`, `dnf`, `yum`, `rpm`, `apk`, `zypper` |
| FreeBSD packages | `pkg` |
| OpenBSD and NetBSD packages | `pkg_add` |
| OmniOS IPS packages | `pkg` |
| Homebrew | `brew` |
| JavaScript | `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`, `rush`, `rushx` |
| Python | `pip`, `pip3`, `pipx`, `uv`, `uvx`, `poetry`, `pdm` |
| Go, Rust, and Zig | `go`, `cargo`, `zig` |
| Infrastructure as Code | `ansible-galaxy`, `terraform`, `tofu`, `pulumi` |

Only fetches are inspected; `npm test` and `cargo build` run untouched. npm, pnpm, Yarn, and Bun installs skip lifecycle scripts unless you opt in. On macOS and Windows, downloads by `terraform`, `tofu`, and `pulumi` can only be inspected in a Go 1.27+ build. With an older `terraform` or `tofu`, Hood instead scans what `init` or `get` installed, and removes it if anything is blocked; an older `pulumi` runs unscanned.

In CI, prefix the command (`hood npm ci`), or wrap any proxy-aware tool with `hood exec -- <command>`. Use `hood rules` to inspect or update rules, and `hood check` to scan a script from stdin.

### System package managers

Run `hood install --user root` as root to wrap supported package managers in root's shell. Root may not have Hood on its PATH, so `hood install` prints the full command. Pass `--command pacman` to install a single wrapper. Use `doas` if configured for the command, otherwise `sudo` if configured, or run the command in a root login shell opened with `su -`.

Root shell setup covers `pacman`, `dnf`, `yum`, remote downloads made by `rpm`, `apk`, and `zypper` on Linux, `pkg_add` on OpenBSD and NetBSD, and `pkg` on FreeBSD and OmniOS. Run `hood uninstall --user root --command pacman` as root to roll back one wrapper, or `hood uninstall --user root` to remove all of root's wrappers and shell setup. Each wrapper uses a trusted system PATH and a Hood binary only root can change: if the one you ran is not, such as one in your home directory, setup copies it to `/usr/local/lib/hood/hood`, which the APT check shares. Run setup again after upgrading to refresh that copy. For a one-off recovery, invoke the package manager by its full system path.

Direct commands such as `sudo pacman` may resolve the package manager through sudo's `secure_path`. To scan those downloads explicitly, run `sudo /usr/local/bin/hood pacman -Syu`, or use the equivalent `doas` command with a root-owned Hood binary.

- **Git.** `hood` scans the files a `clone`, `fetch`, `pull`, `submodule`, or `lfs` command checks out over HTTP(S). Submodules are scanned at the commit they are pinned to. It does not see SSH remotes, git aliases, or older commits checked out later, and it warns about servers that only offer git's old HTTP protocol. If you configured git with its own proxy or certificates, downloads run unscanned, with a notice.
- **Homebrew.** Hood scans the files of third-party taps before `brew` loads them. Formulae that fetch their source with git are not scanned, and Hood says so when that happens.
- **Debian and Ubuntu.** `hood install --apt` checks packages before installation, including unattended upgrades. `hood uninstall --apt` removes the system hook. To skip a check once, run `HOOD_BYPASS=3 apt install <package>` from a root shell.
- **Arch Linux.** Hood supplies a temporary pacman config that lets pacman 7's download user reach the proxy. A custom `XferCommand` takes precedence, and `--sysroot` uses the guest's config. Install wrappers for `yay`, `paru`, and `makepkg` under your regular account.
- **openSUSE.** Hood supplies a temporary repository configuration for HTTP and HTTPS downloads and uses `openssl` to prepare the proxy CA for libzypp. Service refreshes use Zypper's live configuration and run unscanned.
- **NetBSD.** Root setup prefers pkgsrc's `pkg_add` in `/usr/pkg/sbin` when installed. Use `hood uninstall --user root --command pkg_add` as root to remove it. Coverage is for `pkg_add`. The `pkgin` frontend has no Hood wrapper.
- **OmniOS.** With an RBAC profile that runs Hood as root, use `pfexec /usr/local/bin/hood install --user root --command pkg`. Roll back with `pfexec /usr/local/bin/hood uninstall --user root --command pkg`. A configured `sudo` or a root login shell also works. [OmniOS administration guide](https://omnios.org/info/getstarted)
- **Nix and NixOS.** `hood exec -- nix …` can proxy HTTP(S) requests made by the Nix client. With a multi-user Nix install, the daemon uses its own proxy and CA settings. This leaves daemon downloads during commands such as `nix profile install` and `nixos-rebuild` outside the wrapper's coverage.

## How Hood decides

Hood queries [Atomdrift OpenHash](https://sha256.is/) by public package or SHA-256. If the hash isn't known, it scans locally.

Set `HOOD_LOCAL=1` to skip OpenHash entirely.

When a command you type downloads anything, Hood says in one line that it was checked:

```
✓ hood[git:express] · scanned clean in 2.3s
✓ hood[npm] · 212 downloads · all clean in 1.8s
```

Commands run by scripts and other tools print only what Hood blocks or flags. Set `HOOD_QUIET=1` to drop the line everywhere.

## Missing Integrations

Tools we'd like to integrate with but still haven't found the ideal UX for are:

- VSCode
- JetBrains
- vim

Pull requests are welcome - this is open-source, after all!
