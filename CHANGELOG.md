# Changelog

All notable changes to hood. Versions follow [semantic versioning](https://semver.org/spec/v2.0.0.html).

## 1.6.0 (2027-01-02)

### Features

- Commands you type now end with one line saying what was checked and whether it was clean; `HOOD_QUIET=1` silences it.
- Blocks and warnings now show the file and source line each rule matched, whenever local analysis made the call.
- Suspicious downloads that are let through now get a plain warning explaining why, instead of a panel resembling a block.
- Hood now admits when it is the one holding up your command to download rules or models.
- `hood install` now lists what it protects, the one step left, and how to bypass or remove it.
- Text compressed into a PNG's `zTXt` chunks is now read, so zipping a script no longer hides it.

### Fixes

- Linux builds for LoongArch and little-endian POWER are back; 1.5.0 shipped without either because LLVM choked on them.
- Gzip layers inside archives now take their contents' verdict; the model once condemned a container image over the wrapping.
- Warnings from hood's libraries now carry hood's name, instead of looking like complaints from the tool you ran.

## 1.5.0 (2027-01-01)

### Features

- `git` is now wrapped: clones, fetches, pulls and submodules over HTTP(S) are scanned before anything is checked out.
- Git dependencies fetched over HTTPS are now unpacked and scanned, not waved through as an opaque pack.
- Third-party Homebrew taps are now scanned before `brew` runs their Ruby, and again whenever an update changes them.
- Older `terraform` builds on macOS and Windows now have installed providers and modules scanned, and removed if blocked.
- `hood install --user root` now makes its own root-owned copy of hood, instead of demanding you already have one.
- Code embedded in YAML is now analyzed as code, including ConfigMaps, Tekton steps, inline Lambdas, and Nuclei templates.

### Fixes

- `brew` auto-updates again under hood, which had been switching that off by accident.
- PowerShell in packages is now recognized under any filename, and `-EncodedCommand` is decoded however it is abbreviated or capitalized.
- Tarballs split into several compressed streams are now read to the end; everything after the first used to go unscanned.
- Compressing a lone file no longer softens its verdict; gzip is not an alibi.
- Resembling well-known software no longer earns leniency on hostile findings; only a verified signature does.
- The analysis cache now stays under its size cap; eviction used to lose the race, once by a full terabyte.

## 1.4.0 (2026-12-29)

### Features

- `ansible-galaxy` collection and role installs are now inspected before malicious Python plugins ever land on your controller.
- `terraform` and OpenTofu provider and module fetches are now scanned while leaving plan and apply cloud traffic untouched.
- `pulumi` plugin, package, and stack runs are now protected, exempting loopback so local gRPC IPC never breaks.

### Fixes

- Ephemeral proxy certificates now include Authority Key Identifiers, stopping Python 3.13+ strict `ssl` validation from rejecting hood.
- Go 1.27+ binaries targeting older Go releases now honor `SSL_CERT_FILE` on macOS and Windows via GODEBUG.
- Older Go IaC binaries on macOS and Windows now warn and run unscanned instead of failing `x509` handshakes.

## 1.3.0 (2026-12-27)

### Features

- `zypper` downloads on openSUSE are finally scanned, using a temporary repository export so libzypp accepts hood's proxy CA.
- `pkg_add` on OpenBSD and NetBSD is now protected, passing hood's proxy CA cleanly through OpenBSD's restricted fetcher.
- OmniOS IPS `pkg` joins the protected list, passing hood's CA through its transport options instead of guessing environment variables.
- `hood install --user root` wraps system package managers for root shells, refusing anything outside a trusted root-owned PATH.
- Install or remove a single wrapper with `--command` instead of ripping out your entire shell setup every time.
- Root can remove another account's wrappers via `hood uninstall --user`, dropping privileges before touching their files.

### Fixes

- APT hook setup now respects `doas` when configured instead of blindly assuming sudo is installed everywhere.
- APT hook verification now invokes `/usr/bin/apt-config` directly instead of trusting whatever sits first on PATH.

### Optimizations

- First-run setup now compiles YARA rule sets lazily as scans need them instead of burning time upfront.

## 1.2.0 (2026-12-26)

### Features

- `apt` and apt-get are now protected, so Debian and Ubuntu downloads are inspected like everyone else's.
- `hood install --apt` hooks apt itself, covering sudo and unattended upgrades, which never see the shims.
- `hood scan` judges files already on disk, exiting 77 on a block and 70 when one went unchecked.
- The embedded scanner moves to atomscan 3.4, which takes patches apart and analyzes each changed file in its own language.

### Fixes

- A malicious script could pass as benign merely by sitting inside an archive; the graver reading now stands.
- A few dozen stray asterisks in C source could stall the scanner for billions of steps; matching is linear now.
- Every rule source now refreshes once a day; before, only Bloom filters and paid feeds did.

## 1.1.0 (2026-12-22)

### Security

- A crafted NSIS installer could overflow the scanner's stack; string expansion no longer recurses.
- An encrypted Office file could demand an absurd allocation through `keyBits`; only real AES key sizes are accepted now.
- Small hostile PyInstaller, Nuitka, PDF, pickle and Mach-O files could burn excessive time or memory; that work is now bounded.

### Features

- The embedded scanner moves to atomscan 3.2, unpacking compressed JavaScript payloads and carving crontab, systemd and desktop scripts.
- Base64, hex and Base85 blobs hidden in SVG and JSON files are now exposed to detection rules.

### Fixes

- Warn and forward low-grade suspicious downloads past the S6 cutoff by default; `HOOD_BYPASS=0` still blocks them.
- Withhold only malware: unparseable downloads pass through untouched instead of returning 451 and stalling `pacman` mirrors.
- Judge downloads by content rather than filename, so a script named `x.tar.zst` cannot dodge analysis.
- `HOOD_BYPASS=1` now matches zero, since scan errors are always forwarded anyway.
- PHP and batch files can no longer hide behind a forged signature or leading binary junk.
- Pickle payloads hidden behind octal escapes, surplus arguments or piles of decoys are now found.
- Multi-line UTF-16 strings in Windows and .NET binaries are no longer dropped, so embedded scripts surface.

## 1.0.0 (2026-12-20)

### Security

- A tiny hostile SquashFS image could exhaust memory through `ruzstd` (RUSTSEC-2026-0344); the new decoder enforces limits.

### Features

- Hood is `1.0.0`: the beta label is gone, and releases are no longer prereleases.
- The embedded scanner is now atomscan 3.1, a real release, not another release candidate.
- Package install hooks that reach a suspicious script, even through imports, are now flagged.
- Perl packages get real data-flow tracing, from `%ENV` reads into dangerous calls.

### Fixes

- Gzip that servers send unasked is now decoded and scanned, not blocked, so NuGet metadata works.
- Verdicts that can block are cached for five minutes, not thirty days, so corrected false positives stop hurting.
- Large compressed downloads such as `feed.json.gz` are scanned as what they contain, not just as gzip.
- Nuitka 4 one-file programs are now unpacked; their bundled code went unscanned.
- With `GOPROXY=direct`, hood now warns at startup that vanity import paths such as golang.org/x will fail.
- A client that rejects hood's CA is now reported once, not on every request.

## 0.9.0 (2026-12-15)

### Features

- Add `hood check` and a Windows PowerShell guard to inspect pasted launch commands and Invoke-Expression scripts locally.
- Add `hood rules` to update, list, and inspect installed rules without guessing what the scanner loaded.
- Raise the scan ceiling for curl, wget, and `hood exec` to 32 GiB so local models get inspected.
- Inspect the first 64 MiB of oversized GGUF models for hostile chat templates instead of blindly forwarding them.
- Print verdicts as one plain sentence calibrated to each bundle's cutoff, dropping hardcoded `L25` thresholds and opaque tags.
- Emit clickable OSC 8 rescan links on their own line so 80-column terminals stop mangling them.
- Breaking: drop 32-bit ARM builds because `stng` refuses to compile on anything narrower than 64 bits.

### Fixes

- Work around libcurl ignoring CA variables in `pacman` by using a curl XferCommand readable by pacman 7.
- Work around librepo's broken CA handling in dnf and yum by passing Hood's certificate via `sslcacert`.
- Breaking: stop proxying `zypper` because libzypp refuses non-system CAs, running it untouched with a warning.
- Cap download spills at free space minus 1 GiB instead of filling the temp volume and failing.
- Warn once and skip local analysis when models fail to load rather than blocking every download.
- Double cloud analysis and lookup timeouts so slow Go module scans stop giving up early.
- Keep query strings in displayed URLs while still stripping userinfo credentials, so signed downloads stay recognizable.
- Shut up benign client disconnects and noisy analyzer warnings that kept wrecking the terminal progress line.

### Optimizations

- Use `jemalloc` on non-BSD Unix builds, drastically speeding up local scan startup on musl systems like Alpine.
- Switch TLS crypto to `aws-lc-rs` with OS entropy, killing a useless 20 ms CPU-jitter stall at startup.

## 0.3.0 (2026-11-29)

Hood is a supply-chain firewall unlike any other: it judges what a download does, not whether someone already reported it. No account needed; 0.3.0 never mentions your authenticated downloads to anyone, and decides faster.

### Security

- Treat responses compressed despite an identity request as uninspectable, so encoded payloads cannot pass as scanned.
- Refuse HTTPS-to-HTTP redirects through the Go loopback bridge, since Go cannot see the downgrade itself.
- Load rules only from the installed tree, so a checkout's own traits directory cannot supply detection rules.
- Strip userinfo credentials from URLs in panels and logs.
- Replace Unicode bidi overrides in panels, blocking Trojan Source-style display spoofing.
- Breaking: never tell Beamline about downloads requested with credentials or cookies, not even by SHA-256.
- Analyze bodies under 20 bytes locally, since their hashes are guessable and shared by unrelated servers.

### Features

- Breaking: optional `hood login` replaces the uplink and feed subcommands, unlocking fresher rule feeds.
- Choose a rule feed per run with `--feed` or HOOD_FEED; the default picks the best your plan opens.
- Breaking: rename ISOTOPE13_TOKEN to `HOOD_TOKEN` for supplying a sign-in token in CI.
- Redraw verdict panels to fit the terminal, with the evidence and a `sha256.is` report link.
- Explain a block with the threat-feed citations Beamline holds, even when local analysis made the call.
- Leave lifecycle scripts alone when the user already chose, by flag or npm and yarn environment variables.
- Breaking: forward downloads over 2 GB, such as ISOs, unscanned with a warning instead of blocking them.
- Breaking: drop hood's -v, --model-dir and --enable-scripts flags; set `HOOD_VERBOSE=1` for verbose output.
- Breaking: rename SCAN_NO_UPDATE to `HOOD_NO_UPDATE`, which now skips Bloom filter downloads too.
- Breaking: remove the HOOD_MAX_SCAN_MB, HOOD_MAX_BODY_MB, HOOD_HOME, HOOD_NO_SCAN, HOOD_NO_BLOOM and cache TTL settings.

### Fixes

- Answer blocked downloads with an empty 451, so hood's message never lands in a piped shell or saved file.
- Insert `--ignore-scripts` before a double dash, so it reaches the package manager instead of the script.
- Fetch models, rules and Bloom filters before the command starts, so pacman and others don't abandon silent transfers.
- Reach origins addressed by IPv6 literals, including HTTPS tunnels whose clients send no SNI.
- Make Homebrew's curl trust hood through `HOMEBREW_CURLRC`, since brew discards the CA environment variables.
- Let Homebrew's git through uninspected with a notice, so `brew update` and brew tap stop failing.
- Give git hood's CA through `GIT_SSL_CAINFO`, so git dependencies and hood exec no longer fail.
- Scan locally when Beamline's only suspicion is one threat feed's citation, instead of blocking every `OK` response.

### Optimizations

- Ask Beamline about a public package when it is requested, so its analysis overlaps the download.
- Start local analysis beside a Beamline lookup still unanswered after 250 ms, instead of after it times out.
- Remember local passes by SHA-256 and URL until the rules, models or build change, skipping repeat analysis.
- Stop asking Beamline once its quota is spent, until the reset time it gave, across runs.
- Queue Beamline requests past eight in flight; the fifth parallel download used to fall to local analysis.

## 0.2.0 (2026-10-23)

### Security

- A known-good package name no longer skips scanning; name and content hash must both be known good.
- Downloads larger than `HOOD_MAX_SCAN_MB` are now blocked by default instead of forwarded unscanned.
- A hash with outside malware reports now forces a local scan, even under a known-good package name.
- Authenticated, cookie-bearing, and non-GET downloads are looked up by hash only, never disclosing the package URL.
- The isotope13 token is sent only to `api.isotope13.ai`, never to a custom `HOOD_BEAMLINE_URL`.
- Beamline requests require HTTPS outside loopback and refuse redirects, so identifiers and tokens cannot leak elsewhere.
- Server messages are stripped of control characters, so a hostile endpoint cannot inject terminal escapes.

### Features

- Beamline cloud assessment checks public packages by package URL and everything else by SHA-256.
- Beamline verdicts are cached on disk for 30 days; `HOOD_BEAMLINE_CACHE_TTL_SECS` adjusts or disables the cache.
- `HOOD_LOCAL=1` disables Beamline for fully offline operation.
- `hood login` enables isotope13 Enriched rules; a lapsed token falls back to the open-source rules.
- Bloom filters and rules refresh once a day; `SCAN_NO_UPDATE=1` turns refresh off.
- Known-bad blocks now show Beamline's reason and top findings when Beamline confirms the verdict.
- Windows support adds PowerShell 5.1 and 7 profiles, `PATHEXT` lookup, and Schannel-compatible curl and cargo.
- Go module downloads on Windows use the loopback bridge, because Go ignores `SSL_CERT_FILE` there.
- Zig support scans dependencies fetched by `zig build` and `zig fetch`.
- `zypper download` and `zypper source-download` are now intercepted.

### Fixes

- Flags after the tool name now reach the tool, so `npm -v` and `curl --help` work through shims.
- Plain `http://` requests tunneled through CONNECT, as pnpm and Zig send them, are now forwarded and scanned.
- Rerunning `hood install` on Windows now relinks hard-linked or copied shims after a hood upgrade.
- ARMv6 musl and illumos builds now link correctly.

### Optimizations

- The ML model loads only when local analysis is needed, so Bloom and Beamline verdicts skip it.
- Bloom filters load on the first download rather than at startup.
- TLS trust roots load in the background while the child starts, saving about 130 ms on macOS.
- Async worker threads are capped at four, saving about 35 ms of startup on many-core hosts.
- Hood exits without running C exit handlers, skipping a macOS analytics hook that could stall for 300 ms.
- The Go bridge skips running `go env` when `GOPROXY` and `GOSUMDB` are set, saving about 50 ms.

## 0.1.1 (2026-08-14)

- Fix rcget update breakage.

## 0.1.0 (2026-08-14)

Publish our supply-chain firewall experiment - look out for spectacular failures.
