//! The line that says hood did its job.
//!
//! A command gets one, however much it fetched, once it is done: `npm install`
//! and `pacman -Syu` fetch hundreds of things and draw their own progress.
//! Nothing here says "safe". It says what was checked, and what came of it.

use std::io::IsTerminal as _;
use std::time::Duration;

use super::notice::{Mark, line, quiet};
use super::{Palette, artifact_label, fg, print};
use crate::scanner::ScanSummary;

/// The longest name a receipt gives. Homebrew's bottles are named by digest,
/// which tells a person nothing.
const MAX_NAME: usize = 48;

/// Whether to speak up unasked: on a terminal, unless `HOOD_QUIET=1`, and only
/// for a command the user typed, not each one a script or another tool runs.
fn welcome() -> bool {
    std::io::stderr().is_terminal() && !quiet() && typed()
}

/// Whether an interactive shell started this process itself. Job control makes
/// each command typed the leader of a process group; what a script runs stays
/// in the script's.
#[cfg(unix)]
#[allow(unsafe_code)]
fn typed() -> bool {
    // SAFETY: both only return this process's own ids, and cannot fail.
    unsafe { libc::getpgrp() == libc::getpid() }
}

/// Windows has no such groups to tell by.
#[cfg(not(unix))]
const fn typed() -> bool {
    true
}

/// Say what came of a command's downloads, if it made any. `files` names what
/// was judged on disk rather than downloaded. `always` is for verbose runs.
pub fn emit(summary: &ScanSummary, files: &str, always: bool) {
    if always || welcome() {
        // A tool may leave its last line open, as curl does with a body that
        // has no final newline.
        let start = terminal_size::terminal_size_of(std::io::stderr())
            .map(|(width, _)| fresh_line(width.0.into()))
            .unwrap_or_default();
        print(|c| {
            receipt(c, summary, files)
                .map(|line| start + &line)
                .unwrap_or_default()
        });
    }
}

/// Moves to the start of an empty line without erasing anything, wherever the
/// cursor is, as zsh does before its prompt: a screen's width of spaces wraps
/// from any column but the first, where the return undoes them.
fn fresh_line(width: usize) -> String {
    format!("{}\r", " ".repeat(width))
}

/// Say why git has gone quiet: a large repository is held for as long as it
/// takes to download whole and scan, its progress reports with it. Once per
/// command, which may fetch any number of submodules.
pub(crate) fn emit_holding(url: &str) {
    static SAID: std::sync::Once = std::sync::Once::new();
    if welcome() {
        SAID.call_once(|| {
            print(|c| {
                line(
                    c,
                    &Mark::Busy.paint(c),
                    name(url).as_deref(),
                    &[fg(c.dim, "scanning...")],
                )
            });
        });
    }
}

/// What to call the download at `url`, if it has a name worth reading.
fn name(url: &str) -> Option<String> {
    let label = artifact_label(url);
    let name = label.strip_suffix(".git").unwrap_or(&label);
    (name.chars().count() <= MAX_NAME).then(|| name.to_owned())
}

/// `None` when nothing was downloaded, or a panel has just told the whole
/// story. Anything else gets its line, even what hood knew without a scan:
/// silence would not say whether hood was there at all.
fn receipt(c: Palette, s: &ScanSummary, files: &str) -> Option<String> {
    let total = s.total();
    let blocked = s.blocked();
    let flagged = s.suspicious_forwarded + s.hostile_forwarded;
    let unscanned = s.errors_forwarded;
    if total == 0 || (total == 1 && blocked + flagged == 1) {
        return None;
    }

    let downloads = total.saturating_sub(s.files);
    let count = |n: u64, one: &str, many: &str| match n {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    };
    let only = s
        .first
        .as_deref()
        .filter(|_| total == 1 && s.files == 0)
        .and_then(name);
    let counts = [
        count(downloads, "download", "downloads"),
        count(s.files, files, &format!("{files}s")),
    ];
    let say = |mark: Mark, outcome: String| {
        let mut parts = vec![outcome];
        // The tag has already named a lone download.
        if only.is_none() {
            let counts: Vec<_> = counts.iter().flatten().map(String::as_str).collect();
            parts.insert(0, fg(c.text, &counts.join(", ")));
        }
        Some(line(c, &mark.paint(c), only.as_deref(), &parts))
    };

    if s.passed == total {
        let outcome = match (total, s.known_good) {
            (1, 0) => format!("scanned clean{}", took(s.elapsed)),
            (1, _) => "clean".to_owned(),
            _ => format!("all clean{}", took(s.elapsed)),
        };
        return say(Mark::Done, fg(c.dim, &outcome));
    }
    if total == 1 {
        return say(Mark::Warn, fg(c.suspicious, "not scanned"));
    }
    let outcomes = [
        (blocked, "blocked", c.hostile),
        (flagged, "flagged but allowed", c.suspicious),
        (unscanned, "not scanned", c.suspicious),
        (s.passed, "clean", c.dim),
    ];
    let outcome = outcomes
        .into_iter()
        .filter(|&(n, ..)| n > 0)
        .map(|(n, what, color)| fg(color, &format!("{n} {what}")))
        .collect::<Vec<_>>()
        .join(", ");
    let mark = if blocked > 0 { Mark::Fail } else { Mark::Warn };
    say(mark, outcome)
}

/// ` in 1.4s`, or nothing for a wait nobody noticed.
fn took(elapsed: Duration) -> String {
    match elapsed.as_secs() {
        0 if elapsed.as_millis() < 100 => String::new(),
        0..60 => format!(" in {:.1}s", elapsed.as_secs_f64()),
        secs => format!(" in {}m {:02}s", secs / 60, secs % 60),
    }
}

#[cfg(test)]
mod tests {
    use super::super::without_escapes;
    use super::*;

    fn plain(s: &ScanSummary) -> Option<String> {
        receipt(Palette::dark(), s, "tap file").map(|line| without_escapes(&line))
    }

    fn passed(passed: u64, known_good: u64) -> ScanSummary {
        ScanSummary {
            first: Some("https://github.com/expressjs/express.git?token=x".to_owned()),
            elapsed: Duration::from_millis(1_440),
            passed,
            known_good,
            ..ScanSummary::default()
        }
    }

    #[test]
    fn one_download_is_named_and_many_are_counted() {
        for (summary, expected) in [
            (passed(1, 0), "✓ hood[express] · scanned clean in 1.4s\n"),
            (passed(1, 1), "✓ hood[express] · clean\n"),
            (
                passed(212, 209),
                "✓ hood · 212 downloads · all clean in 1.4s\n",
            ),
            (
                ScanSummary {
                    files: 387,
                    ..passed(389, 0)
                },
                "✓ hood · 2 downloads, 387 tap files · all clean in 1.4s\n",
            ),
            (
                ScanSummary {
                    first: Some(format!(
                        "https://ghcr.io/v2/blobs/sha256:{}",
                        "d".repeat(64)
                    )),
                    ..passed(1, 0)
                },
                "✓ hood · 1 download · scanned clean in 1.4s\n",
            ),
        ] {
            assert_eq!(plain(&summary).as_deref(), Some(expected));
        }
    }

    #[test]
    fn a_checkmark_means_everything_was_checked_and_clean() {
        let one = |s: ScanSummary| ScanSummary { passed: 0, ..s };
        let unscanned = ScanSummary {
            errors_forwarded: 1,
            ..passed(140, 0)
        };
        assert_eq!(
            plain(&unscanned).as_deref(),
            Some("⚠ hood · 141 downloads · 1 not scanned, 140 clean\n")
        );
        assert_eq!(
            plain(&one(unscanned)).as_deref(),
            Some("⚠ hood[express] · not scanned\n")
        );
        let mixed = ScanSummary {
            hostile_blocked: 1,
            suspicious_forwarded: 2,
            ..passed(138, 0)
        };
        assert_eq!(
            plain(&mixed).as_deref(),
            Some("✗ hood · 141 downloads · 1 blocked, 2 flagged but allowed, 138 clean\n")
        );
    }

    #[test]
    fn nothing_is_said_of_nothing_or_twice() {
        assert_eq!(plain(&ScanSummary::default()), None);
        // Its panel was the whole story.
        let blocked = ScanSummary {
            hostile_blocked: 1,
            ..ScanSummary::default()
        };
        assert_eq!(plain(&blocked), None);
    }

    #[test]
    fn times_are_short() {
        for (millis, expected) in [(99, ""), (1_440, " in 1.4s"), (65_000, " in 1m 05s")] {
            assert_eq!(took(Duration::from_millis(millis)), expected);
        }
    }
}
