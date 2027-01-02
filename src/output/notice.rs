//! Hood's voice: `✓ hood[git:express] · what happened`.
//!
//! Every line hood prints amid another tool's output says whose it is, in that
//! one form. The brackets hold the tool hood runs and, when the line is about
//! one thing, what that is.
//!
//! Off a terminal the same line is `hood: what happened`, for logs and scripts.

use std::fmt;
use std::io::{self, IsTerminal as _, Write as _};
use std::sync::OnceLock;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::{FmtContext, FormattedFields};
use tracing_subscriber::registry::LookupSpan;

use super::{Palette, columns, fg, fg_bold, print, sanitize, visible_width};

/// The tool hood is running, once it is known.
static TOOL: OnceLock<String> = OnceLock::new();

/// Name the tool that hood speaks beside from here on.
pub fn speak_beside(tool: &str) {
    // A process runs one tool; the first is the one typed.
    TOOL.get_or_init(|| sanitize(tool).into_owned());
}

/// What a line reports, and so the mark it opens with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Something is under way.
    Busy,
    /// Something worked.
    Done,
    /// Something needs attention, and the command goes on.
    Warn,
    /// Something failed or was stopped.
    Fail,
}

impl Mark {
    pub(super) fn paint(self, c: Palette) -> String {
        match self {
            Self::Busy => fg(c.accent, "*"),
            Self::Done => fg_bold(c.benign, "✓"),
            Self::Warn => fg(c.suspicious, "⚠"),
            Self::Fail => fg_bold(c.hostile, "✗"),
        }
    }
}

/// Print one line, or a first line and the indented ones that explain it.
pub fn say(mark: Mark, text: &str) {
    if io::stderr().is_terminal() {
        print(|c| line(c, &mark.paint(c), None, &[fg(c.text, text)]));
    } else {
        drop(writeln!(io::stderr().lock(), "hood: {text}"));
    }
}

/// `✓ hood[tool:subject] · part · part`, tagged as syslog tags a process.
/// `mark` and `parts` are already colored.
pub(super) fn line(c: Palette, mark: &str, subject: Option<&str>, parts: &[String]) -> String {
    let dot = fg(c.chrome, " · ");
    let tag = tag(c, TOOL.get().map(String::as_str), subject);
    format!("{mark} {tag}{dot}{}\n", parts.join(&dot))
}

fn tag(c: Palette, tool: Option<&str>, subject: Option<&str>) -> String {
    let hood = fg_bold(c.text, "hood");
    let about: Vec<_> = tool.into_iter().chain(subject).collect();
    if about.is_empty() {
        return hood;
    }
    format!("{hood}{}", fg(c.dim, &format!("[{}]", about.join(":"))))
}

/// Whether the user asked hood to keep to what matters.
pub(super) fn quiet() -> bool {
    std::env::var_os("HOOD_QUIET").is_some_and(|value| value == "1")
}

/// How long work goes unmentioned: most updates find nothing new and are over
/// before anyone wonders.
const BUSY_AFTER: Duration = Duration::from_millis(300);
const FRAME: Duration = Duration::from_millis(100);
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Run `work`, and on a terminal show what it is `doing` to `subject` and for
/// how long, on a line that is gone when it is done.
pub(crate) fn busy<T>(subject: &str, doing: &str, work: impl FnOnce() -> T) -> T {
    if !io::stderr().is_terminal() || quiet() {
        return work();
    }
    let (done, finished) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let started = Instant::now();
            let mut wait = BUSY_AFTER;
            let mut frames = SPINNER.iter().cycle();
            let mut drawn = false;
            while finished.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
                wait = FRAME;
                let c = Palette::from(scan::output::detect_theme());
                let spinner = fg(c.accent, frames.next().unwrap_or(&"*"));
                let text = format!("{doing}... {}s", started.elapsed().as_secs());
                let frame = line(c, &spinner, Some(subject), &[fg(c.dim, &text)]);
                // A line that wraps cannot be redrawn in place.
                if visible_width(frame.trim_end()) >= columns() {
                    say(Mark::Busy, &format!("{doing} {subject}"));
                    return;
                }
                drawn = true;
                redraw(frame.trim_end());
            }
            if drawn {
                redraw("");
            }
        });
        let result = work();
        drop(done);
        result
    })
}

/// Replace the cursor's line with `text`. A failed redraw is only cosmetic.
fn redraw(text: &str) {
    let mut stderr = io::stderr().lock();
    drop(write!(stderr, "\r\x1b[2K{text}").and_then(|()| stderr.flush()));
}

/// Writes log events in hood's voice, whichever library they come from: on a
/// terminal as [`say`] would, and elsewhere as `hood: warn: …`.
#[derive(Debug)]
pub struct LogFormat {
    /// Name the module each event comes from.
    pub targets: bool,
}

impl<S, N> FormatEvent<S, N> for LogFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        context: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let level = *event.metadata().level();
        if writer.has_ansi_escapes() {
            let c = Palette::from(scan::output::detect_theme());
            let mark = match level {
                Level::ERROR => Mark::Fail.paint(c),
                Level::WARN => Mark::Warn.paint(c),
                _ => fg(c.dim, "·"),
            };
            write!(
                writer,
                "{}",
                line(c, &mark, None, &[String::new()]).trim_end_matches('\n')
            )?;
        } else {
            write!(writer, "hood: {}: ", level.as_str().to_ascii_lowercase())?;
        }
        if self.targets {
            write!(writer, "{}: ", event.metadata().target())?;
        }
        context
            .field_format()
            .format_fields(writer.by_ref(), event)?;
        // What the spans around it say, such as the file being scanned.
        for span in context.event_scope().into_iter().flatten() {
            if let Some(fields) = span.extensions().get::<FormattedFields<N>>()
                && !fields.is_empty()
            {
                write!(writer, " {fields}")?;
            }
        }
        writeln!(writer)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::super::without_escapes;
    use super::*;

    #[test]
    fn the_tag_names_hood_the_tool_it_runs_and_the_subject() {
        for (tool, subject, expected) in [
            (Some("git"), Some("express"), "hood[git:express]"),
            (Some("git"), None, "hood[git]"),
            (None, Some("rules"), "hood[rules]"),
            (None, None, "hood"),
        ] {
            let tag = tag(Palette::dark(), tool, subject);
            assert_eq!(without_escapes(&tag), expected);
        }
    }

    #[test]
    fn busy_returns_what_the_work_does() {
        assert_eq!(busy("sums", "adding", || 2 + 2), 4);
    }

    /// What a warning raised by a library looks like.
    fn logged(ansi: bool, targets: bool) -> String {
        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(ansi)
            .with_writer(move || writer.clone())
            .event_format(LogFormat { targets })
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "scan::fetch", host = "x", "no answer");
        });
        let bytes = sink.0.lock().unwrap().clone();
        without_escapes(&String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn a_library_s_warning_is_hood_s() {
        assert_eq!(logged(false, false), "hood: warn: no answer host=\"x\"\n");
        assert_eq!(
            logged(false, true),
            "hood: warn: scan::fetch: no answer host=\"x\"\n"
        );
        assert_eq!(logged(true, false), "⚠ hood · no answer host=\"x\"\n");
    }
}
