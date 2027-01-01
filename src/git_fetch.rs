//! What git fetches over HTTP, unpacked so that it can be scanned.
//!
//! A clone or fetch arrives as one *pack*: objects compressed one by one, many
//! of them as deltas of another, in which a scanner recognizes nothing. Git
//! itself unpacks it here, in a repository of hood's own, and the files the
//! client asked for become a tar like the one a forge would serve for the same
//! commit.
//!
//! Only what was asked for is judged: the files of each wanted commit, and of
//! each that a parent repository pins a submodule to, not the other versions
//! that a full clone also brings. A later checkout of such an older commit is
//! therefore not covered.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::{self, BufReader, Read, Seek as _, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, bail, ensure};
use tempfile::NamedTempFile;

/// The sideband that carries the pack; the others are progress and errors.
const PACK_BAND: u8 = 1;

/// One pkt-line, git's framing: four hex digits of length, themselves
/// included, then the payload. Lengths under four are delimiters without one.
struct Packet {
    header: [u8; 4],
    payload: Vec<u8>,
}

/// Read the next packet, or `None` at the end of `input`. A pack sent without
/// framing is returned as the empty packet its magic number looks like.
fn read_packet(input: &mut impl Read) -> io::Result<Option<Packet>> {
    let mut header = Vec::with_capacity(4);
    input.by_ref().take(4).read_to_end(&mut header)?;
    if header.is_empty() {
        return Ok(None);
    }
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "malformed git packet");
    let header: [u8; 4] = header.try_into().map_err(|_short: Vec<u8>| invalid())?;
    let mut payload = Vec::new();
    if &header != b"PACK" {
        let len = std::str::from_utf8(&header)
            .ok()
            .and_then(|digits| u16::from_str_radix(digits, 16).ok())
            .ok_or_else(invalid)?
            .saturating_sub(4);
        input.by_ref().take(len.into()).read_to_end(&mut payload)?;
        if payload.len() != usize::from(len) {
            return Err(invalid());
        }
    }
    Ok(Some(Packet { header, payload }))
}

/// A client's request for objects.
pub(crate) struct FetchRequest {
    /// The request to send on: the client's, but never for a *thin* pack, whose
    /// deltas build on objects that only the client has.
    pub(crate) body: Vec<u8>,
    /// The object names asked for, one per line. A branch asked for by name is
    /// not here: the response tells which object that is.
    pub(crate) wants: Vec<u8>,
}

impl FetchRequest {
    /// Read the body of a `git-upload-pack` request. `None` when it only lists
    /// refs, or is not one git would send.
    pub(crate) fn parse(mut request: &[u8]) -> Option<Self> {
        const THIN: &[u8] = b" thin-pack";
        let (mut body, mut wants) = (Vec::with_capacity(request.len()), Vec::new());
        while let Some(mut packet) = read_packet(&mut request).ok()? {
            // Protocol 2 asks for a thin pack in a packet of its own; earlier
            // ones among the capabilities that follow the first want.
            match packet.payload.trim_ascii_end() {
                b"command=ls-refs" => return None,
                b"thin-pack" => continue,
                _ => {}
            }
            if let Some(want) = packet.payload.strip_prefix(b"want ") {
                wants.extend(want.iter().take_while(|byte| byte.is_ascii_hexdigit()));
                wants.push(b'\n');
                if let Some(at) = packet.payload.windows(THIN.len()).position(|w| w == THIN) {
                    packet.payload.drain(at..at + THIN.len());
                    write!(&mut packet.header[..], "{:04x}", packet.payload.len() + 4).ok()?;
                }
            }
            body.extend_from_slice(&packet.header);
            body.extend_from_slice(&packet.payload);
        }
        (!body.is_empty()).then_some(Self { body, wants })
    }
}

/// What the response to a [`FetchRequest`] holds.
pub(crate) enum Fetched {
    /// No pack: the server is still negotiating, or refused.
    Nothing,
    /// A pack without files. A partial clone fetches those separately.
    NoFiles,
    /// The wanted files, as a tar.
    Files(NamedTempFile),
}

/// The commits that the repositories fetched so far pin their submodules to.
pub(crate) type Pins = Mutex<HashSet<String>>;

/// Unpack `response` with the `git` binary and collect the files reachable
/// from `wants` and `pins`, at most `limit` bytes of them, adding to `pins`
/// those found. Blocking.
///
/// # Errors
///
/// When git cannot be run or rejects the pack, or the files exceed `limit`.
pub(crate) fn unpack(
    git: &Path,
    mut response: impl Read,
    mut wants: Vec<u8>,
    pins: &Pins,
    limit: u64,
) -> Result<Fetched> {
    let mut pack = tempfile::tempfile().context("create pack file")?;
    if !write_pack(&mut response, &mut pack, &mut wants).context("read git response")? {
        return Ok(Fetched::Nothing);
    }
    pack.rewind()?;
    ensure!(!wants.is_empty(), "it holds objects nobody asked for");

    let repository = tempfile::Builder::new()
        .prefix("hood-git-")
        .tempdir()
        .context("create git repository")?;
    let git = |args: &[&str]| {
        let mut command = Command::new(git);
        // Nothing the user's git is told, by configuration or by a hook hood
        // runs under, applies to this repository.
        for (name, _) in std::env::vars_os() {
            if name.as_encoded_bytes().starts_with(b"GIT_") {
                command.env_remove(name);
            }
        }
        command
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .arg("--git-dir")
            .arg(repository.path())
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        command
    };
    // SHA-256 object names are 64 digits long.
    let sha256 = wants.split(|&byte| byte == b'\n').next().map(<[u8]>::len) == Some(64);
    let (format, id_len) = if sha256 { ("sha256", 32) } else { ("sha1", 20) };
    let init = [
        "init",
        "--quiet",
        "--bare",
        "--template=",
        "--object-format",
    ];
    let mut init = git(&init);
    run(init.arg(format))?;
    run(git(&["index-pack", "--stdin"]).stdin(pack))?;

    let mut wanted = tempfile::tempfile().context("create list of wanted objects")?;
    // Any submodule's pin may be in this pack; git passes over the others.
    for pin in pins.lock().unwrap_or_else(PoisonError::into_inner).iter() {
        wants.extend_from_slice(pin.as_bytes());
        wants.push(b'\n');
    }
    wanted.write_all(&wants)?;
    wanted.rewind()?;
    // The files of each wanted commit, or the files themselves when those are
    // wanted by name. The client already has whatever the pack leaves out.
    let mut list = git(&[
        "rev-list",
        "--objects",
        "--no-walk",
        "--missing=allow-any",
        "--ignore-missing",
        "--stdin",
    ])
    .stdin(wanted)
    .stdout(Stdio::piped())
    .spawn()
    .context("run git rev-list")?;
    let mut contents = git(&[
        "cat-file",
        "--buffer",
        "--batch=%(objecttype) %(objectsize) %(rest)",
    ])
    .stdin(list.stdout.take().map_or_else(Stdio::null, Stdio::from))
    .stdout(Stdio::piped())
    .spawn()
    .context("run git cat-file")?;
    let files = contents
        .stdout
        .take()
        .context("git cat-file has no output")
        .and_then(|objects| write_tar(BufReader::new(objects), pins, id_len, limit));
    // Reap both before reporting either's failure.
    let (list, contents) = (list.wait()?, contents.wait()?);
    let files = files?;
    ensure!(list.success(), "git rev-list: {list}");
    ensure!(contents.success(), "git cat-file: {contents}");
    Ok(files.map_or(Fetched::NoFiles, Fetched::Files))
}

/// Run a git command to completion.
fn run(command: &mut Command) -> Result<()> {
    let output = command
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("run {}", command.get_program().display()))?;
    let name = command
        .get_args()
        .nth(2)
        .unwrap_or_else(|| OsStr::new("git"));
    ensure!(
        output.status.success(),
        "git {}: {}",
        name.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Copy the pack in `response` to `pack`; `false` when there is none. Add to
/// `wants` the objects that the response says the branches asked for name.
fn write_pack(
    response: &mut impl Read,
    pack: &mut impl Write,
    wants: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut found = false;
    while let Some(packet) = read_packet(response)? {
        if &packet.header == b"PACK" {
            pack.write_all(&packet.header)?;
            io::copy(response, pack)?;
            return Ok(true);
        }
        if let Some((&PACK_BAND, data)) = packet.payload.split_first() {
            pack.write_all(data)?;
            found = true;
        } else if found && &packet.header == b"0000" {
            break; // The end, to git; whatever follows, it does not read.
        } else if let Some(at) = packet.payload.iter().position(|&byte| byte == b' ')
            && matches!(at, 40 | 64)
            && packet.payload[..at].iter().all(u8::is_ascii_hexdigit)
        {
            wants.extend_from_slice(&packet.payload[..at]);
            wants.push(b'\n');
        }
    }
    Ok(found)
}

/// Write the files among `objects`, the output of `git cat-file --batch`, to a
/// tar, and the submodules' commits among them to `pins`. `None` when there
/// are no files.
fn write_tar(
    mut objects: impl io::BufRead,
    pins: &Pins,
    id_len: usize,
    limit: u64,
) -> Result<Option<NamedTempFile>> {
    let file = tempfile::Builder::new()
        .prefix("hood-git-")
        .suffix(".tar")
        .tempfile()
        .context("create tar")?;
    let mut tar = tar::Builder::new(io::BufWriter::new(file));
    let mut names = HashSet::new();
    let mut total = 0_u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        if objects.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        // `<type> <size> <path>`, or `<name> missing`.
        let header = String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(&line));
        let mut fields = header.splitn(3, ' ');
        let (kind, size) = (fields.next(), fields.next().unwrap_or_default());
        if size == "missing" {
            continue;
        }
        let size: u64 = size.parse().context("unexpected git cat-file output")?;
        let mut content = objects.by_ref().take(size);
        if kind == Some("blob") {
            total = total.saturating_add(size);
            if total > limit {
                bail!("its files exceed {limit} bytes");
            }
            let mut entry = tar::Header::new_gnu();
            entry.set_size(size);
            entry.set_mode(0o644);
            let name = entry_name(fields.next().unwrap_or_default(), &mut names);
            tar.append_data(&mut entry, name, &mut content)
                .context("write tar")?;
        } else if kind == Some("tree") {
            let found = submodules(&mut content, id_len)?;
            pins.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(found);
        } else {
            io::copy(&mut content, &mut io::sink())?;
        }
        ensure!(content.limit() == 0, "git cat-file ended early");
        objects.read_exact(&mut [0])?; // the newline after each object
    }
    if names.is_empty() {
        return Ok(None);
    }
    let file = tar
        .into_inner()
        .and_then(|file| file.into_inner().map_err(io::IntoInnerError::into_error))
        .context("finish tar")?;
    Ok(Some(file))
}

/// The commits `tree` pins submodules to. Each of its entries is a mode, a
/// name that ends in a NUL, and an object name of `id_len` bytes.
fn submodules(tree: &mut impl io::BufRead, id_len: usize) -> io::Result<Vec<String>> {
    let (mut found, mut entry, mut id) = (Vec::new(), Vec::new(), vec![0; id_len]);
    while tree.read_until(0, &mut entry)? != 0 {
        tree.read_exact(&mut id)?;
        if entry.starts_with(b"160000 ") {
            found.push(crate::scanner::hex(&id));
        }
        entry.clear();
    }
    Ok(found)
}

/// The name in the tar for the file at `path`. Commits wanted together can
/// each have their own, and a path is whatever a hostile tree says, or empty
/// for a file wanted by its object name: every entry still gets one name, its
/// alone, that stays inside the archive.
fn entry_name(path: &str, taken: &mut HashSet<PathBuf>) -> PathBuf {
    let path = Path::new(path);
    let mut components = path.components().peekable();
    let plain = components.peek().is_some()
        && components.all(|component| matches!(component, Component::Normal(_)));
    let name = if plain && !taken.contains(path) {
        path.to_owned()
    } else {
        let directory = PathBuf::from(format!("object-{}", taken.len()));
        directory.join(path.file_name().unwrap_or_else(|| OsStr::new("file")))
    };
    taken.insert(name.clone());
    name
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn packet(payload: &[u8]) -> Vec<u8> {
        let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
        out.extend_from_slice(payload);
        out
    }

    const OID: &str = "6dc87aeece3c4d3151ebe0414124bcae8cdeca73";

    #[test]
    fn a_protocol_2_fetch_is_sent_on_without_thin_pack() {
        let want = packet(format!("want {OID}\n").as_bytes());
        let request = |thin: &[u8]| {
            [
                &packet(b"command=fetch")[..],
                b"0001",
                thin,
                &packet(b"ofs-delta"),
                &want,
                &packet(b"done\n"),
                b"0000",
            ]
            .concat()
        };
        let fetch = FetchRequest::parse(&request(&packet(b"thin-pack"))).unwrap();
        assert_eq!(fetch.body, request(b""));
        assert_eq!(fetch.wants, format!("{OID}\n").into_bytes());
    }

    #[test]
    fn an_older_fetch_loses_only_the_thin_pack_capability() {
        let first = format!("want {OID} side-band-64k thin-pack ofs-delta\n");
        let request = [&packet(first.as_bytes())[..], b"0000", &packet(b"done\n")].concat();
        let fetch = FetchRequest::parse(&request).unwrap();
        let first = format!("want {OID} side-band-64k ofs-delta\n");
        let expected = [&packet(first.as_bytes())[..], b"0000", &packet(b"done\n")].concat();
        assert_eq!(fetch.body, expected);
        assert_eq!(fetch.wants, format!("{OID}\n").into_bytes());
    }

    #[test]
    fn a_request_for_no_objects_is_left_alone() {
        let list = [&packet(b"command=ls-refs\n")[..], b"0001", b"0000"].concat();
        assert!(FetchRequest::parse(&list).is_none());
        assert!(FetchRequest::parse(b"").is_none());
        assert!(FetchRequest::parse(b"nonsense").is_none());
        // Cut off inside a packet.
        assert!(FetchRequest::parse(b"0032want 6dc8").is_none());
    }

    #[test]
    fn a_pack_is_found_with_and_without_sidebands() {
        let framed = [
            &packet(b"packfile\n")[..],
            &packet(b"\x02Counting objects"),
            &packet(b"\x01PACK-one"),
            &packet(b"\x01-two"),
            b"0000",
        ]
        .concat();
        let bare = [&packet(b"NAK\n")[..], b"PACK-one-two"].concat();
        for response in [framed, bare] {
            let mut pack = Vec::new();
            assert!(write_pack(&mut &response[..], &mut pack, &mut Vec::new()).unwrap());
            assert_eq!(pack, b"PACK-one-two");
        }
        let mut pack = Vec::new();
        assert!(!write_pack(&mut &packet(b"NAK\n")[..], &mut pack, &mut Vec::new()).unwrap());
        assert!(pack.is_empty());
    }

    #[test]
    fn a_branch_asked_for_by_name_is_wanted_as_the_object_it_names() {
        let response = [
            &packet(b"wanted-refs\n")[..],
            &packet(format!("{OID} refs/heads/main\n").as_bytes()),
            b"0001",
            &packet(b"packfile\n"),
            &packet(b"\x01PACK"),
            b"0000what git does not read",
        ]
        .concat();
        let (mut pack, mut wants) = (Vec::new(), Vec::new());
        assert!(write_pack(&mut &response[..], &mut pack, &mut wants).unwrap());
        assert_eq!(pack, b"PACK");
        assert_eq!(wants, format!("{OID}\n").into_bytes());
    }

    #[test]
    fn only_submodules_in_a_tree_are_pins() {
        let tree = [
            &b"100644 a.rb\0"[..],
            &[1; 20],
            b"160000 sub\0",
            &[0xab; 20],
            b"40000 lib\0",
            &[2; 20],
        ]
        .concat();
        assert_eq!(submodules(&mut &tree[..], 20).unwrap(), ["ab".repeat(20)]);
        assert!(submodules(&mut &tree[..50], 20).is_err());
    }

    #[test]
    fn entry_names_are_unique_and_stay_inside_the_archive() {
        let mut taken = HashSet::new();
        let mut name = |path| entry_name(path, &mut taken);
        assert_eq!(name("src/a.rb"), Path::new("src/a.rb"));
        assert_eq!(name("src/a.rb"), Path::new("object-1/a.rb"));
        assert_eq!(name("../../etc/passwd"), Path::new("object-2/passwd"));
        assert_eq!(name("/etc/passwd"), Path::new("object-3/passwd"));
        assert_eq!(name(""), Path::new("object-4/file"));
        assert_eq!(name(".."), Path::new("object-5/file"));
    }

    #[test]
    fn files_past_the_limit_are_an_error() {
        let pins = Pins::default();
        let objects = b"blob 5 a\nhello\nblob 5 b\nworld\n";
        assert!(write_tar(&objects[..], &pins, 20, 10).unwrap().is_some());
        assert!(write_tar(&objects[..], &pins, 20, 9).is_err());
        let no_files = b"commit 2 \nxx\nabc missing\n";
        assert!(write_tar(&no_files[..], &pins, 20, 9).unwrap().is_none());
        assert!(write_tar(&b"blob 9 a\nhello"[..], &pins, 20, 10).is_err());
    }
}
