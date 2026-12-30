//! Fast Go toolchain version lookup from Mach-O and PE executables.
//!
//! Go's `crypto/x509` began honoring `SSL_CERT_FILE` on macOS and Windows in
//! Go 1.27. Standalone Go CLIs (`terraform`, `tofu`, `pulumi`) compiled with an
//! older Go toolchain ignore hood's ephemeral CA on those platforms and fail
//! every HTTPS request. Reading the `debug/buildinfo` header directly from the
//! binary's section table lets hood warn and run them unscanned instead of
//! breaking the user's command, and automatically start protecting them once
//! upgraded to a Go 1.27+ build.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Magic prefix of Go's `debug/buildinfo` header (Go 1.12+).
const BUILDINFO_MAGIC: &[u8; 14] = b"\xff Go buildinf:";

/// Go 1.18+ sets bit 1 of the flags byte to store the version string inline.
const BUILDINFO_INLINE_STRINGS: u8 = 0x2;

/// Cap load-command / section-table reads so a malformed binary cannot cause a
/// large allocation.
const MAX_HEADER_BYTES: usize = 256 * 1024;

/// Bytes read from a PE `.data`/`.rdata` section when locating the magic.
const PE_SCAN_BYTES: usize = 64 * 1024;

/// Minimum Go version that honors `SSL_CERT_FILE` on macOS and Windows.
const MIN_SSL_CERT_FILE_GO: (u32, u32) = (1, 27);

/// If `path` is a Go executable compiled with Go < 1.27, return a human-readable
/// explanation of why hood cannot intercept its HTTPS traffic on macOS/Windows.
///
/// Returns `None` for Go 1.27+ binaries, non-Go executables (such as shell
/// scripts), or unreadable files.
#[must_use]
pub(crate) fn ssl_cert_file_unsupported_reason(path: &Path) -> Option<String> {
    let (major, minor) = go_toolchain_version(path)?;
    if (major, minor) < MIN_SSL_CERT_FILE_GO {
        return Some(format!(
            "built with Go {major}.{minor}, which ignores SSL_CERT_FILE on this OS (requires Go 1.27+)"
        ));
    }
    None
}

/// Extract `(major, minor)` from a Go Mach-O or PE executable's buildinfo
/// header, reading only the section table and the buildinfo record itself.
#[must_use]
pub(crate) fn go_toolchain_version(path: &Path) -> Option<(u32, u32)> {
    let mut file = File::open(path).ok()?;
    let mut head = [0_u8; 4];
    file.read_exact(&mut head).ok()?;
    match head {
        // 64-bit little-endian Mach-O (`MH_MAGIC_64`).
        [0xcf, 0xfa, 0xed, 0xfe] => read_macho64(&mut file, 0),
        // Universal / fat Mach-O (`FAT_MAGIC`, big-endian).
        [0xca, 0xfe, 0xba, 0xbe] => read_macho_fat(&mut file),
        // PE / DOS executable (`MZ`).
        [b'M', b'Z', _, _] => read_pe(&mut file),
        _ => None,
    }
}

fn read_macho_fat(file: &mut File) -> Option<(u32, u32)> {
    let mut count_bytes = [0_u8; 4];
    file.read_exact(&mut count_bytes).ok()?;
    let nfat = usize::try_from(u32::from_be_bytes(count_bytes)).ok()?;
    if nfat == 0 || nfat > 16 {
        return None;
    }
    let mut entries = vec![0_u8; nfat * 20];
    file.read_exact(&mut entries).ok()?;
    for entry in entries.as_chunks::<20>().0 {
        let offset = u64::from(u32::from_be_bytes(entry.get(8..12)?.try_into().ok()?));
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut magic = [0_u8; 4];
        if file.read_exact(&mut magic).is_ok()
            && magic == [0xcf, 0xfa, 0xed, 0xfe]
            && let Some(ver) = read_macho64(file, offset)
        {
            return Some(ver);
        }
    }
    None
}

fn read_macho64(file: &mut File, slice_offset: u64) -> Option<(u32, u32)> {
    // Remaining 28 bytes of the 32-byte `mach_header_64` after the 4-byte magic.
    let mut hdr = [0_u8; 28];
    file.read_exact(&mut hdr).ok()?;
    let ncmds = u32::from_le_bytes(hdr.get(12..16)?.try_into().ok()?);
    let sizeofcmds = usize::try_from(u32::from_le_bytes(hdr.get(16..20)?.try_into().ok()?)).ok()?;
    if sizeofcmds > MAX_HEADER_BYTES {
        return None;
    }
    let mut cmds = vec![0_u8; sizeofcmds];
    file.read_exact(&mut cmds).ok()?;

    let mut pos = 0_usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(cmds.get(pos..pos + 4)?.try_into().ok()?);
        let cmdsize = usize::try_from(u32::from_le_bytes(
            cmds.get(pos + 4..pos + 8)?.try_into().ok()?,
        ))
        .ok()?;
        if cmdsize < 8 || pos.checked_add(cmdsize)? > cmds.len() {
            return None;
        }
        // `LC_SEGMENT_64` (0x19), 72-byte header followed by 80-byte `section_64` entries.
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = usize::try_from(u32::from_le_bytes(
                cmds.get(pos + 64..pos + 68)?.try_into().ok()?,
            ))
            .ok()?;
            let mut spos = pos + 72;
            for _ in 0..nsects {
                let end = spos.checked_add(80)?;
                if end > pos + cmdsize {
                    break;
                }
                let sectname = cmds.get(spos..spos + 16)?;
                if sectname.starts_with(b"__go_buildinfo\0") {
                    let offset = u64::from(u32::from_le_bytes(
                        cmds.get(spos + 48..spos + 52)?.try_into().ok()?,
                    ));
                    file.seek(SeekFrom::Start(slice_offset.checked_add(offset)?))
                        .ok()?;
                    let mut buf = [0_u8; 128];
                    let n = file.read(&mut buf).ok()?;
                    return parse_buildinfo_header(buf.get(..n)?);
                }
                spos = end;
            }
        }
        pos += cmdsize;
    }
    None
}

fn read_pe(file: &mut File) -> Option<(u32, u32)> {
    file.seek(SeekFrom::Start(0x3c)).ok()?;
    let mut lfanew = [0_u8; 4];
    file.read_exact(&mut lfanew).ok()?;
    let pe_offset = u64::from(u32::from_le_bytes(lfanew));
    file.seek(SeekFrom::Start(pe_offset)).ok()?;

    let mut pe_hdr = [0_u8; 24];
    file.read_exact(&mut pe_hdr).ok()?;
    if pe_hdr.get(..4)? != b"PE\0\0" {
        return None;
    }
    let nsects = usize::from(u16::from_le_bytes(pe_hdr.get(6..8)?.try_into().ok()?));
    let opt_size = u64::from(u16::from_le_bytes(pe_hdr.get(20..22)?.try_into().ok()?));
    let table_len = nsects.checked_mul(40)?;
    if table_len > MAX_HEADER_BYTES {
        return None;
    }
    file.seek(SeekFrom::Start(
        pe_offset.checked_add(24)?.checked_add(opt_size)?,
    ))
    .ok()?;
    let mut table = vec![0_u8; table_len];
    file.read_exact(&mut table).ok()?;

    for section in table.as_chunks::<40>().0 {
        let name = section.get(..8)?;
        if name != b".data\0\0\0" && name != b".rdata\0\0" {
            continue;
        }
        let raw_size =
            usize::try_from(u32::from_le_bytes(section.get(16..20)?.try_into().ok()?)).ok()?;
        let raw_ptr = u64::from(u32::from_le_bytes(section.get(20..24)?.try_into().ok()?));
        let to_read = raw_size.min(PE_SCAN_BYTES);
        if to_read < 34 {
            continue;
        }
        file.seek(SeekFrom::Start(raw_ptr)).ok()?;
        let mut buf = vec![0_u8; to_read];
        let n = file.read(&mut buf).ok()?;
        if let Some(pos) = buf
            .get(..n)?
            .windows(BUILDINFO_MAGIC.len())
            .position(|w| w == BUILDINFO_MAGIC)
        {
            return parse_buildinfo_header(buf.get(pos..n)?);
        }
    }
    None
}

/// Parse the Go version `(major, minor)` from bytes beginning with
/// [`BUILDINFO_MAGIC`].
fn parse_buildinfo_header(buf: &[u8]) -> Option<(u32, u32)> {
    if buf.len() < 34 || !buf.starts_with(BUILDINFO_MAGIC) {
        return None;
    }
    let flags = *buf.get(15)?;
    if flags & BUILDINFO_INLINE_STRINGS == 0 {
        // Go 1.12–1.17 stored string pointers instead of inline varint strings;
        // every such binary predates Go 1.27.
        return Some((1, 17));
    }
    let (len, rest) = decode_uvarint(buf.get(32..)?)?;
    let ver = std::str::from_utf8(rest.get(..len)?).ok()?;
    parse_go_version_string(ver)
}

fn decode_uvarint(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for (idx, &byte) in bytes.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((usize::try_from(value).ok()?, bytes.get(idx + 1..)?));
        }
        shift += 7;
    }
    None
}

/// Parse `"go1.26.11"`, `"go1.27"`, `"go1.27rc1"`, or `"devel go1.27-..."`.
fn parse_go_version_string(raw: &str) -> Option<(u32, u32)> {
    let ver = raw
        .strip_prefix("devel ")
        .unwrap_or(raw)
        .strip_prefix("go")?;
    let (major, rest) = ver.split_once('.')?;
    let minor_digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if minor_digits.is_empty() {
        return None;
    }
    Some((major.parse().ok()?, minor_digits.parse().ok()?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn fake_buildinfo(version: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(BUILDINFO_MAGIC);
        out.push(8); // pointer size
        out.push(BUILDINFO_INLINE_STRINGS);
        out.extend_from_slice(&[0_u8; 16]); // reserved
        out.push(u8::try_from(version.len()).unwrap());
        out.extend_from_slice(version.as_bytes());
        out
    }

    fn fake_macho64(version: &str) -> Vec<u8> {
        let buildinfo = fake_buildinfo(version);
        let cmdsize: u32 = 72 + 80;
        let payload_offset: u32 = 32 + cmdsize;
        let mut out = Vec::new();
        // mach_header_64 (32 bytes)
        out.extend_from_slice(&0xfeed_facf_u32.to_le_bytes());
        out.extend_from_slice(&[0_u8; 12]);
        out.extend_from_slice(&1_u32.to_le_bytes()); // ncmds
        out.extend_from_slice(&cmdsize.to_le_bytes()); // sizeofcmds
        out.extend_from_slice(&[0_u8; 8]);
        // LC_SEGMENT_64 (72 bytes)
        out.extend_from_slice(&0x19_u32.to_le_bytes());
        out.extend_from_slice(&cmdsize.to_le_bytes());
        out.extend_from_slice(&[0_u8; 56]);
        out.extend_from_slice(&1_u32.to_le_bytes()); // nsects
        out.extend_from_slice(&[0_u8; 4]);
        // section_64 (80 bytes)
        let mut sectname = [0_u8; 16];
        sectname[..14].copy_from_slice(b"__go_buildinfo");
        out.extend_from_slice(&sectname);
        out.extend_from_slice(&[0_u8; 32]);
        out.extend_from_slice(&payload_offset.to_le_bytes());
        out.extend_from_slice(&[0_u8; 28]);
        out.extend_from_slice(&buildinfo);
        out
    }

    fn fake_pe(version: &str) -> Vec<u8> {
        let buildinfo = fake_buildinfo(version);
        let pe_offset: u32 = 0x40;
        let raw_ptr: u32 = pe_offset + 24 + 40;
        let mut out = vec![0_u8; pe_offset as usize];
        out[0] = b'M';
        out[1] = b'Z';
        out[0x3c..0x40].copy_from_slice(&pe_offset.to_le_bytes());
        // PE header (24 bytes)
        out.extend_from_slice(b"PE\0\0");
        out.extend_from_slice(&[0_u8; 2]);
        out.extend_from_slice(&1_u16.to_le_bytes()); // number_of_sections
        out.extend_from_slice(&[0_u8; 12]);
        out.extend_from_slice(&0_u16.to_le_bytes()); // size_of_optional_header
        out.extend_from_slice(&[0_u8; 2]);
        // .data section header (40 bytes)
        out.extend_from_slice(b".data\0\0\0");
        out.extend_from_slice(&[0_u8; 8]);
        out.extend_from_slice(&u32::try_from(buildinfo.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&raw_ptr.to_le_bytes());
        out.extend_from_slice(&[0_u8; 16]);
        out.extend_from_slice(&buildinfo);
        out
    }

    #[test]
    fn parses_macho64_and_pe_go_versions() {
        let dir = tempfile::tempdir().unwrap();
        let old_macho = dir.path().join("old-macho");
        let new_macho = dir.path().join("new-macho");
        let old_pe = dir.path().join("old.exe");
        let new_pe = dir.path().join("new.exe");
        let script = dir.path().join("script.sh");

        std::fs::write(&old_macho, fake_macho64("go1.26.11")).unwrap();
        std::fs::write(&new_macho, fake_macho64("go1.27.5")).unwrap();
        std::fs::write(&old_pe, fake_pe("go1.26.11")).unwrap();
        std::fs::write(&new_pe, fake_pe("go1.27.0")).unwrap();
        std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();

        assert_eq!(go_toolchain_version(&old_macho), Some((1, 26)));
        assert_eq!(go_toolchain_version(&new_macho), Some((1, 27)));
        assert_eq!(go_toolchain_version(&old_pe), Some((1, 26)));
        assert_eq!(go_toolchain_version(&new_pe), Some((1, 27)));
        assert_eq!(go_toolchain_version(&script), None);

        assert!(ssl_cert_file_unsupported_reason(&old_macho).is_some());
        assert!(ssl_cert_file_unsupported_reason(&old_pe).is_some());
        assert!(ssl_cert_file_unsupported_reason(&new_macho).is_none());
        assert!(ssl_cert_file_unsupported_reason(&new_pe).is_none());
        assert!(ssl_cert_file_unsupported_reason(&script).is_none());
    }

    #[test]
    fn parses_version_variants() {
        assert_eq!(parse_go_version_string("go1.26.11"), Some((1, 26)));
        assert_eq!(parse_go_version_string("go1.27"), Some((1, 27)));
        assert_eq!(parse_go_version_string("go1.27rc1"), Some((1, 27)));
        assert_eq!(parse_go_version_string("devel go1.28-abc"), Some((1, 28)));
        assert_eq!(parse_go_version_string("not-go"), None);
    }
}
