//! Persistent, byte-specific Beamline assessments. Cache failures are always misses.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::beamline::Assessment;

pub(crate) const TTL: Duration = Duration::from_hours(30 * 24);
const UNMEASURED_TTL: Duration = Duration::from_mins(1);
/// How long a verdict that can block is kept: briefly, so that a false
/// positive corrected at Beamline does not go on blocking here.
const BLOCK_TTL: Duration = Duration::from_mins(5);
const MAX_ENTRY_BYTES: u64 = 128 * 1024;
/// Not a `.json` name, so pruning leaves it alone.
const QUOTA_STAMP: &str = "quota-reset";

#[derive(Debug)]
pub(crate) struct Cache {
    directory: PathBuf,
    cleanup: Once,
}

#[derive(Deserialize, Serialize)]
struct Entry {
    stored_at: u64,
    assessment: Assessment,
}

impl Cache {
    pub(crate) fn new(mut root: PathBuf, base: &str, token: Option<&str>) -> Self {
        // Keep different endpoints, credentials, and assessment policies isolated.
        // Neither credentials nor PURLs appear in paths or stored cache metadata.
        let scope = serde_json::json!([base, token, crate::beamline::FOLLOW]).to_string();
        let digest: [u8; 32] = Sha256::digest(scope.as_bytes()).into();
        let namespace = crate::scanner::hex(&digest);
        root.push(namespace);
        Self {
            directory: root,
            cleanup: Once::new(),
        }
    }

    /// The key an analysis of `purl` is stored under: a digest, so that the
    /// cache names no package.
    fn coordinate_key(purl: &str) -> String {
        let digest: [u8; 32] = Sha256::digest(format!("coordinate\0{purl}")).into();
        crate::scanner::hex(&digest)
    }

    /// When a spent quota resets, in seconds since the epoch, if recorded.
    pub(crate) fn quota_reset(&self) -> Option<u64> {
        let stamp = std::fs::read_to_string(self.directory.join(QUOTA_STAMP)).ok()?;
        stamp.trim().parse().ok()
    }

    pub(crate) fn set_quota_reset(&self, reset: u64) -> Result<()> {
        publish(
            &self.directory,
            &self.directory.join(QUOTA_STAMP),
            reset.to_string().as_bytes(),
        )
    }

    fn path(&self, sha: &str) -> Option<PathBuf> {
        entry_path(&self.directory, sha)
    }

    /// The stored verdict on exactly the bytes `sha` names.
    pub(crate) fn get(&self, sha: &str) -> Option<Assessment> {
        let assessment = self
            .read(sha)
            .filter(|assessment| assessment.classification(sha).is_some());
        if assessment.is_none() {
            self.cleanup.call_once(|| prune(&self.directory));
        }
        assessment
    }

    /// The stored analysis of the package `purl` names: a verdict on the
    /// bytes it says it judged, which may not be the bytes a download brings.
    pub(crate) fn coordinate(&self, purl: &str) -> Option<Assessment> {
        self.read(&Self::coordinate_key(purl))
            .filter(Assessment::is_verdict)
    }

    pub(crate) fn put_coordinate(&self, purl: &str, assessment: Assessment) -> Result<()> {
        if !assessment.is_verdict() {
            return Ok(());
        }
        self.write(&Self::coordinate_key(purl), assessment)
    }

    fn read(&self, sha: &str) -> Option<Assessment> {
        let entry: Entry = serde_json::from_slice(&load(&self.path(sha)?)?).ok()?;
        if !Self::fresh(&entry, SystemTime::now()) {
            // Leave removal to pruning: another process may have replaced this entry.
            return None;
        }
        Some(entry.assessment)
    }

    fn fresh(entry: &Entry, now: SystemTime) -> bool {
        let measured = entry
            .assessment
            .engine_version
            .as_ref()
            .is_some_and(|version| !version.is_empty());
        let ttl = if !measured {
            UNMEASURED_TTL
        } else if entry.assessment.is_benign() {
            TTL
        } else {
            BLOCK_TTL
        };
        now.duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|now| now.as_secs().checked_sub(entry.stored_at))
            .is_some_and(|age| Duration::from_secs(age) < ttl)
    }

    pub(crate) fn put(&self, sha: &str, assessment: Assessment) -> Result<()> {
        if assessment.classification(sha).is_none() {
            return Ok(());
        }
        self.write(sha, assessment)
    }

    fn write(&self, key: &str, assessment: Assessment) -> Result<()> {
        let Some(path) = self.path(key) else {
            return Ok(());
        };
        let entry = Entry {
            stored_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            assessment,
        };
        let bytes = serde_json::to_vec(&entry)?;
        if bytes.len() as u64 > MAX_ENTRY_BYTES {
            return Ok(());
        }
        publish(&self.directory, &path, &bytes)
    }
}

/// Where the entry for the SHA-256 `sha` lives in `directory`; `None` for
/// anything else, so that no key can name a path outside it.
pub(crate) fn entry_path(directory: &Path, sha: &str) -> Option<PathBuf> {
    (sha.len() == 64 && sha.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| directory.join(format!("{}.json", sha.to_ascii_lowercase())))
}

/// The contents of the entry at `path`, if it is there and of a sane size.
pub(crate) fn load(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_ENTRY_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_ENTRY_BYTES).then_some(bytes)
}

/// Write `bytes` to `path` in the cache `directory`, creating it private.
pub(crate) fn publish(directory: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(directory)
        .context("create cache directory")?;
    // A reader sees the old entry or the complete replacement, never a partial write.
    // NamedTempFile also creates private (0600) files on Unix.
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    staged.write_all(bytes)?;
    staged.persist(path).context("publish cache entry")?;
    Ok(())
}

/// Reclaim the expired entries of `directory`. Callers do this on their first
/// miss; cache hits never walk the directory.
pub(crate) fn prune(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .path()
            .extension()
            .is_none_or(|extension| extension != "json")
        {
            continue;
        }
        if entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= TTL)
        {
            drop(std::fs::remove_file(entry.path()));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use scan::model::Classification;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn assessment() -> Assessment {
        serde_json::from_value(serde_json::json!({
            "status": "analyzed", "severity": "benign", "sha256": SHA,
            "engine_version": "test-engine", "findings": []
        }))
        .unwrap()
    }

    fn cache(root: &std::path::Path) -> Cache {
        Cache::new(root.into(), "https://api.example", None)
    }

    #[test]
    fn a_benign_verdict_lives_thirty_days_and_rejects_future_timestamps() {
        let entry = Entry {
            stored_at: 1_000,
            assessment: assessment(),
        };
        assert_eq!(TTL.as_secs(), 2_592_000);
        for (now, expected) in [
            (999, false),
            (1000, true),
            (2_592_999, true),
            (2_593_000, false),
        ] {
            assert_eq!(
                Cache::fresh(&entry, UNIX_EPOCH + Duration::from_secs(now)),
                expected
            );
        }
    }

    #[test]
    fn a_blocking_verdict_is_asked_about_again_after_five_minutes() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = cache(tmp.path());
        let purl = "pkg:npm/demo@1";
        for severity in ["suspicious", "hostile"] {
            let blocking: Assessment = serde_json::from_value(serde_json::json!({
                "status": "analyzed", "severity": severity, "sha256": SHA,
                "engine_version": "test-engine", "findings": []
            }))
            .unwrap();
            let mut entry = Entry {
                stored_at: 1_000,
                assessment: blocking.clone(),
            };
            for (now, expected) in [(1_299, true), (1_300, false)] {
                assert_eq!(
                    Cache::fresh(&entry, UNIX_EPOCH + Duration::from_secs(now)),
                    expected,
                    "{severity} at {now}"
                );
            }

            // Both by digest and by package, on disk.
            cache.put(SHA, blocking.clone()).unwrap();
            cache.put_coordinate(purl, blocking).unwrap();
            assert!(cache.get(SHA).is_some());
            assert!(cache.coordinate(purl).is_some());
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            entry.stored_at = now.as_secs() - BLOCK_TTL.as_secs();
            let expired = serde_json::to_vec(&entry).unwrap();
            for key in [SHA, &Cache::coordinate_key(purl)] {
                std::fs::write(cache.path(key).unwrap(), &expired).unwrap();
            }
            assert!(cache.get(SHA).is_none());
            assert!(cache.coordinate(purl).is_none());
        }
    }

    #[test]
    fn unmeasured_evidence_has_short_lifetime() {
        let mut entry = Entry {
            stored_at: 1_000,
            assessment: assessment(),
        };
        entry.assessment.engine_version = None;
        assert!(Cache::fresh(&entry, UNIX_EPOCH + Duration::from_secs(1059)));
        assert!(!Cache::fresh(
            &entry,
            UNIX_EPOCH + Duration::from_secs(1060)
        ));
    }

    #[test]
    fn survives_new_instances_without_refreshing_timestamp_and_is_scoped() {
        let tmp = tempfile::tempdir().unwrap();
        let writer = cache(tmp.path());
        writer.put(SHA, assessment()).unwrap();
        let path = writer.path(SHA).unwrap();
        let before = std::fs::read(&path).unwrap();
        let modified = path.metadata().unwrap().modified().unwrap();
        let reader = cache(tmp.path());
        assert_eq!(
            reader.get(SHA).unwrap().classification(SHA),
            Some(Classification::Benign)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(path.metadata().unwrap().modified().unwrap(), modified);
        for (base, token) in [
            ("https://other.example", None),
            ("https://api.example", Some("secret-token")),
        ] {
            let isolated = Cache::new(tmp.path().into(), base, token);
            assert!(isolated.get(SHA).is_none());
            assert!(
                !isolated
                    .directory
                    .to_string_lossy()
                    .contains("secret-token")
            );
        }
        assert!(reader.get(&"b".repeat(64)).is_none());
        assert!(reader.get("../../untrusted").is_none());
    }

    #[test]
    fn corrupt_expired_and_mismatched_entries_are_misses() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = cache(tmp.path());
        cache.put(SHA, assessment()).unwrap();
        let path = cache.path(SHA).unwrap();
        for bytes in [
            b"partial json".to_vec(),
            vec![b'x'; usize::try_from(MAX_ENTRY_BYTES + 1).unwrap()],
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert!(cache.get(SHA).is_none());
        }
        let expired = Entry {
            stored_at: 1,
            assessment: assessment(),
        };
        std::fs::write(&path, serde_json::to_vec(&expired).unwrap()).unwrap();
        assert!(cache.get(SHA).is_none());
        cache.put(SHA, assessment()).unwrap();
        let other = "b".repeat(64);
        std::fs::copy(&path, cache.path(&other).unwrap()).unwrap();
        assert!(cache.get(&other).is_none());
    }

    #[test]
    fn pruning_reclaims_expired_files() {
        let tmp = tempfile::tempdir().unwrap();
        let writer = cache(tmp.path());
        writer.put(SHA, assessment()).unwrap();
        let path = writer.path(SHA).unwrap();
        let expired = Entry {
            stored_at: 1,
            assessment: assessment(),
        };
        std::fs::write(&path, serde_json::to_vec(&expired).unwrap()).unwrap();
        // Windows grants SetFileTime only to a handle opened for writing.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH)
            .unwrap();
        let reader = cache(tmp.path());
        assert!(reader.get(SHA).is_none());
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cache_entries_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let cache = cache(tmp.path());
        cache.put(SHA, assessment()).unwrap();
        assert_eq!(
            cache.directory.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            cache
                .path(SHA)
                .unwrap()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
