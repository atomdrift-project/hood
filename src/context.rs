//! Where in a download each rule behind a local verdict matched, and the
//! source line there, read back from the download itself.
//!
//! An analysis says where a rule matched, not what is there. Only a verdict
//! that will be shown is worth reading the download again for.

use std::cell::OnceCell;
use std::path::Path;

use cleave::ArchiveMembers;
use scan::engine::ScanResult;
use scan::lookup::Hit;
use scan::model::Classification;

/// Most rules a verdict shows, and so most places worth reading.
pub(crate) const MAX_EVIDENCE: usize = 3;

/// Largest download read whole for a line. Past it the file is only named.
const MAX_READ: u64 = 256 << 20;

/// Most characters of a line shown: with its indent and number, it fits an
/// 80-column terminal.
const MAX_LINE: usize = 64;

/// Bytes kept before a match in a line too long to show whole.
const LEAD: usize = 20;

/// Where a rule matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// The rule.
    pub(crate) id: String,
    /// The file's path inside the download; empty for the download itself.
    pub(crate) file: String,
    /// The line's number and text, when the match is in text hood can read.
    pub(crate) line: Option<(u64, String)>,
}

/// Where the leading rules of `result`, the analysis of the file at `path`,
/// matched. None for a benign result, which shows no rules.
pub(crate) fn places(path: &Path, result: &ScanResult) -> Vec<Place> {
    if result.classification == Classification::Benign {
        return Vec::new();
    }
    let hits = result
        .cleave
        .as_ref()
        .map(|report| report.hits(None))
        .unwrap_or_default();
    let ids = result
        .top_findings
        .iter()
        .map(|finding| finding.id.as_str());
    locate(path, &hits, ids.take(MAX_EVIDENCE))
}

fn locate<'a>(path: &Path, hits: &[Hit], ids: impl Iterator<Item = &'a str>) -> Vec<Place> {
    let whole = OnceCell::new();
    let members = OnceCell::new();
    let read = |file: &str, offset: usize, line: u64| {
        if file.is_empty() {
            let data = whole.get_or_init(|| {
                let len = std::fs::metadata(path).ok()?.len();
                (len <= MAX_READ).then(|| std::fs::read(path).ok())?
            });
            return line_at(data.as_deref()?, offset, line);
        }
        let members = members.get_or_init(|| ArchiveMembers::open(path).ok().flatten());
        line_at(&members.as_ref()?.member_view(file).ok()??, offset, line)
    };
    let mut places: Vec<Place> = Vec::new();
    for id in ids {
        // A file copied throughout an archive matches in every copy. Show the
        // one already named, so its rules read together.
        let named = places.first().map(|place| place.file.as_str());
        let Some(hit) = hits
            .iter()
            .filter(|hit| hit.id == id)
            .min_by_key(|hit| Some(hit.file.as_str()) != named)
        else {
            continue;
        };
        let line = hit.line.zip(hit.off).and_then(|(number, offset)| {
            let text = read(&hit.file, usize::try_from(offset).ok()?, number)?;
            Some((number, text))
        });
        places.push(Place {
            id: id.to_owned(),
            file: hit.file.clone(),
            line,
        });
    }
    places
}

/// The text of line `number` of `data`, around the match at `offset`, with
/// runs of whitespace closed up. `None` when `offset` is not on that line:
/// these are not the bytes the rule matched, such as a compressed file's.
fn line_at(data: &[u8], offset: usize, number: u64) -> Option<String> {
    let (before, after) = data.split_at_checked(offset)?;
    let found = before.split(|&byte| byte == b'\n').count();
    if u64::try_from(found).ok()? != number {
        return None;
    }
    let begin = before
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |at| at + 1);
    let end = offset
        + after
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(after.len());
    let line = data.get(begin..end)?;
    let indent = line.len() - line.trim_ascii_start().len();
    let begin = begin + indent;

    let mut from = begin;
    if end - begin > MAX_LINE && offset > begin + LEAD {
        from = offset - LEAD;
        // Not from the middle of a character.
        while data.get(from).is_some_and(|byte| byte & 0xC0 == 0x80) {
            from += 1;
        }
    }
    // No character takes more than four bytes.
    let shown = data.get(from..end.min(from + 4 * (MAX_LINE + 1)))?;
    let text = String::from_utf8_lossy(shown);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        return None;
    }
    let lead = if from > begin { "…" } else { "" };
    let room = MAX_LINE - lead.chars().count();
    Some(if text.chars().count() > room {
        let cut: String = text.chars().take(room - 1).collect();
        format!("{lead}{cut}…")
    } else {
        format!("{lead}{text}")
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hit(id: &str, file: &str, off: u64, line: Option<u64>) -> Hit {
        Hit {
            id: id.into(),
            crit: 5,
            file: file.into(),
            pkg: String::new(),
            desc: String::new(),
            off: Some(off),
            line,
        }
    }

    #[test]
    fn a_line_is_shown_without_its_indent() {
        let source = b"first\n    const  x\t= eval(y);\nlast";
        assert_eq!(line_at(source, 21, 2).unwrap(), "const x = eval(y);");
        assert_eq!(line_at(source, 0, 1).unwrap(), "first");
        assert_eq!(line_at(source, 33, 3).unwrap(), "last");
    }

    #[test]
    fn a_place_that_does_not_hold_up_is_not_shown() {
        assert_eq!(line_at(b"one\ntwo\n", 5, 1), None, "another line");
        assert_eq!(line_at(b"one", 9, 1), None, "past the end");
        assert_eq!(line_at(b"one\n  \n", 4, 2), None, "a blank line");
    }

    #[test]
    fn a_long_line_is_cut_around_its_match() {
        let source = format!("{}eval(payload){}", "é".repeat(300), "z".repeat(300));
        let line = line_at(source.as_bytes(), 600, 1).unwrap();
        assert_eq!(line.chars().count(), MAX_LINE, "{line}");
        assert!(line.starts_with("…é") && line.ends_with("z…"), "{line}");
        assert!(line.contains("eval(payload)"), "{line}");
        assert!(!line.contains('\u{fffd}'), "{line}");
    }

    #[test]
    fn rules_are_placed_in_one_copy_of_an_archived_file() {
        let mut tar = tar::Builder::new(tempfile::NamedTempFile::new().unwrap());
        for name in ["a/index.js", "b/index.js"] {
            let source = b"// fine\nrun(blob)\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(source.len() as u64);
            header.set_mode(0o644);
            tar.append_data(&mut header, name, &source[..]).unwrap();
        }
        let file = tar.into_inner().unwrap();
        let hits = [
            hit("x::first", "b/index.js", 8, Some(2)),
            hit("x::second", "a/index.js", 8, Some(2)),
            hit("x::second", "b/index.js", 8, Some(2)),
            hit("x::binary", "b/index.js", 8, None),
        ];
        let ids = ["x::first", "x::second", "x::binary", "x::unplaced"];
        let places = locate(file.path(), &hits, ids.into_iter());
        let line = Some((2, "run(blob)".to_owned()));
        assert_eq!(
            places,
            [
                ("x::first", &line),
                ("x::second", &line),
                ("x::binary", &None)
            ]
            .map(|(id, line)| {
                Place {
                    id: id.into(),
                    file: "b/index.js".into(),
                    line: line.clone(),
                }
            })
        );
    }

    #[test]
    fn a_download_that_cannot_be_read_still_names_the_file() {
        let hits = [hit("x::first", "a.js", 0, Some(1))];
        let places = locate(Path::new("/nonexistent"), &hits, ["x::first"].into_iter());
        assert_eq!(places.len(), 1);
        assert_eq!((places[0].file.as_str(), &places[0].line), ("a.js", &None));
    }
}
