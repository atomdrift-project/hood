//! What `hood install` reports: atomscan's banner, whether it worked, and
//! the one thing left to do.

use std::fmt::Write as _;
use std::io::{self, Write as _};

use super::{Palette, columns, fg, fg_bold, sanitize, without_escapes, wrap};
use crate::install::InstallReport;

/// The widest the list of commands is drawn.
const LIST_WIDTH: usize = 72;

/// Columns a hint's label takes, so that hints printed apart still line up.
const LABEL_WIDTH: usize = 19;

/// What is left for the user to do before the wrappers take effect.
#[derive(Debug)]
pub(crate) enum NextStep {
    /// Open this, such as `a new terminal`.
    Open(&'static str),
    /// No shell config was updated: add this line to one.
    AddLine(String),
}

/// Report an install. Each hint is a label and the command it describes.
pub(crate) fn emit_installed(report: &InstallReport, next: &NextStep, hints: &[(&str, String)]) {
    let width = columns().saturating_sub(4).min(LIST_WIDTH);
    emit(|c| installed(c, report, next, hints, width));
}

/// Print one more hint under those of [`emit_installed`].
#[cfg(unix)]
pub(crate) fn emit_hint(label: &str, command: &str) {
    emit(|c| hint(c, label, command));
}

/// Write to stderr, in color only on a terminal. Write errors are dropped:
/// the install itself is already done.
fn emit(render: impl FnOnce(Palette) -> String) {
    let text = render(Palette::from(scan::output::detect_theme()));
    let mut stderr = io::stderr().lock();
    let text = if io::IsTerminal::is_terminal(&stderr) {
        text
    } else {
        without_escapes(&text)
    };
    drop(stderr.write_all(text.as_bytes()));
}

fn installed(
    c: Palette,
    report: &InstallReport,
    next: &NextStep,
    hints: &[(&str, String)],
    width: usize,
) -> String {
    let warning = fg(c.suspicious, "⚠");
    let mut out = format!(
        "\n ⚛️ {}\n\n",
        fg_bold(
            c.text,
            concat!("Atomdrift Hood v", env!("CARGO_PKG_VERSION"))
        )
    );

    let commands = match report.installed.len() {
        1 => "1 command".to_owned(),
        n => format!("{n} commands"),
    };
    let _ = match (report.installed.as_slice(), next) {
        ([], _) => writeln!(
            out,
            " {warning} {}",
            fg_bold(c.suspicious, "No supported commands found on PATH")
        ),
        (_, NextStep::Open(_)) => writeln!(
            out,
            " {} {} {}",
            fg_bold(c.benign, "✓"),
            fg_bold(c.benign, "Hood installed"),
            fg(c.text, &format!("· {commands} protected"))
        ),
        (_, NextStep::AddLine(_)) => writeln!(
            out,
            " {warning} {} {}",
            fg_bold(c.suspicious, "One step left"),
            fg(c.text, &format!("· {commands} ready to protect"))
        ),
    };

    if !report.installed.is_empty() {
        out.push('\n');
        for line in wrap(&report.installed.join(", "), width) {
            let _ = writeln!(out, "   {}", fg_bold(c.text, &line));
        }
    }
    if !report.untouched_files.is_empty() {
        out.push('\n');
    }
    for (file, why) in &report.untouched_files {
        let file = file.to_string_lossy();
        let skipped = format!("Skipped {}: {why}", sanitize(&file));
        let _ = writeln!(out, " {warning} {}", fg(c.text, &skipped));
    }
    if report.installed.is_empty() {
        return out;
    }

    let arrow = fg_bold(c.accent, "→");
    let _ = match next {
        NextStep::Open(what) => writeln!(
            out,
            "\n {arrow} {}",
            fg_bold(c.text, &format!("Open {what} to activate"))
        ),
        NextStep::AddLine(line) => writeln!(
            out,
            "\n {arrow} {}\n\n   {}",
            fg_bold(
                c.text,
                "Add this line to your shell's startup file, then open a new terminal:"
            ),
            fg(c.accent, line)
        ),
    };
    out.push('\n');
    for (label, command) in hints {
        out.push_str(&hint(c, label, command));
    }
    out
}

fn hint(c: Palette, label: &str, command: &str) -> String {
    format!(
        "   {}  {}\n",
        fg(c.dim, &format!("{label:<LABEL_WIDTH$}")),
        fg(c.accent, command)
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn plain(report: &InstallReport, next: &NextStep) -> String {
        let hints = [("Remove all wrappers", "hood uninstall".to_owned())];
        without_escapes(&installed(Palette::dark(), report, next, &hints, 20))
    }

    #[test]
    fn success_leads_with_a_checkmark_and_ends_with_the_way_out() {
        let report = InstallReport {
            installed: vec!["curl", "wget", "git", "npm", "ansible-galaxy"],
            ..InstallReport::default()
        };
        let expected = format!(
            "
 ⚛️ Atomdrift Hood v{}

 ✓ Hood installed · 5 commands protected

   curl, wget, git,
   npm, ansible-galaxy

 → Open a new terminal to activate

   Remove all wrappers  hood uninstall
",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(plain(&report, &NextStep::Open("a new terminal")), expected);
    }

    #[test]
    fn unfinished_installs_do_not_claim_success() {
        let line = "export PATH=/home/u/.hood/bin:\"$PATH\"";
        let report = InstallReport {
            installed: vec!["curl"],
            untouched_files: vec![(PathBuf::from("/home/u/.zshrc"), "it is read-only")],
            ..InstallReport::default()
        };
        let s = plain(&report, &NextStep::AddLine(line.to_owned()));
        assert!(!s.contains('✓'), "{s}");
        assert!(
            s.contains(" ⚠ One step left · 1 command ready to protect\n\n   curl\n"),
            "{s}"
        );
        assert!(
            s.contains(" ⚠ Skipped /home/u/.zshrc: it is read-only\n"),
            "{s}"
        );
        assert!(s.contains(&format!("\n   {line}\n")), "{s}");

        let s = plain(&InstallReport::default(), &NextStep::Open("a new terminal"));
        assert!(!s.contains('✓'), "{s}");
        assert!(s.contains("No supported commands found on PATH"), "{s}");
        assert!(!s.contains("hood uninstall"), "{s}");
    }
}
