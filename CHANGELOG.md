# Changelog

All notable changes to hood. Versions follow [semantic versioning](https://semver.org/spec/v2.0.0.html).

## 0.3.1 (unreleased)

### Features

- State each verdict in one plain sentence, without bullet separators or the opaque level tag.
- Make the report link a clickable, underlined hyperlink in terminals that support OSC 8.
- Guard PowerShell on Windows: `hood install` has your profiles check a pasted launch command and every `Invoke-Expression` script with the new `hood check`. See POWERSHELL.md for its gaps.

### Fixes

- Fix pacman downloads failing with "self-signed certificate in certificate chain": libcurl ignores `CURL_CA_BUNDLE` and `SSL_CERT_FILE`, so pacman now downloads with curl through an `XferCommand` in a copy of its config. Downloads run one at a time.
- Fix dnf and yum downloads failing on Hood's certificate the same way: Hood now passes its CA as every repository's `sslcacert`.
- Breaking: stop proxying zypper, whose HTTPS downloads failed on Hood's certificate: libzypp trusts only the system's. It runs untouched, with a warning that its downloads are not scanned.
- Print the report link on its own line without its scheme, so an 80-column terminal stops wrapping it.
- Use jemalloc, the allocator the scanner is tuned for, instead of the system's; local scans start faster, most of all on musl systems such as Alpine.
- Inspect curl, wget and `hood exec` downloads up to 32 GiB instead of 1 GiB, so local model files such as GGUF weights are scanned rather than forwarded unscanned.
- Judge a GGUF model too large to inspect whole by its first 64 MiB, where its chat template and metadata live, instead of forwarding it unscanned.
- Never spill a download past the temp volume's free space (less 1 GiB): one that would not fit is forwarded unscanned with a warning, as an oversized one is, instead of filling the disk and blocking on the write error.

### Platforms

- Breaking: drop the 32-bit ARM builds (ARMv6 and ARMv7 musl); the string extractor now requires a 64-bit target.

## 0.3.0 (2026-11-29)

Hood is a supply-chain firewall unlike any other: it judges what a download does, not whether someone already reported it. No account needed; 0.3.0 never mentions your authenticated downloads to anyone, and decides faster.

### Security

- Treat responses compressed despite an identity request as uninspectable, so encoded payloads cannot pass as scanned.
- Refuse HTTPS-to-HTTP redirects through the Go loopback bridge, since Go cannot see the downgrade itself.
- Load rules only from the installed tree, so a checkout's own traits directory cannot supply detection rules.
- Strip credentials, queries and fragments from URLs in panels and logs, keeping presigned tokens out of CI.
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
