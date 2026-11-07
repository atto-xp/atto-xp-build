//! Versioned, unambiguous AttoLang source manifest hashing.
//! Hashes filenames AND explicit file/byte boundaries; rejects symlink sources.
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::sha256;

pub fn digest_entries(entries: &[(String, Vec<u8>)]) -> Result<String, String> {
    if entries.is_empty() { return Err("empty AttoLang source manifest".into()); }
    let mut ordered = entries.to_vec();
    ordered.sort_by(|(a,_),(b,_)| a.cmp(b));
    let mut payload = b"atto-xp-source-set-v2\0".to_vec();
    payload.extend_from_slice(&(ordered.len() as u64).to_le_bytes());
    let mut prev: Option<&str> = None;
    for (path, content) in &ordered {
        if !crate::vendor_policy::safe_relative_file(path) ||
            prev == Some(path.as_str()) {
            return Err(format!("invalid or duplicate AttoLang source: {path}"));
        }
        prev = Some(path);
        payload.extend_from_slice(&(path.len() as u64).to_le_bytes());
        payload.extend_from_slice(path.as_bytes());
        payload.extend_from_slice(&(content.len() as u64).to_le_bytes());
        payload.extend_from_slice(content);
    }
    Ok(sha256::hex(&payload))
}

/// Hash the exact bytes supplied to the verifier, never re-opening files
/// after a Git-byte check. The captured data, not a later filesystem read,
/// becomes the source-set digest in a provenance admission decision.
pub fn digest_files_with<F>(root: &Path, sources: &[PathBuf], mut verify: F) -> Result<String, String>
where F: FnMut(&Path, &[u8]) -> Result<(), String> {
    let mut entries = Vec::new();
    for source in sources {
        let meta = fs::symlink_metadata(source).map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(format!("source is not an ordinary file: {}", source.display()));
        }
        let rel = source.strip_prefix(root).map_err(|e| e.to_string())?;
        let mut parts = Vec::new();
        for component in rel.components() {
            match component {
                Component::Normal(c) =>
                    parts.push(c.to_str().ok_or("non-UTF8 source filename")?.to_string()),
                _ => return Err(format!("invalid source component: {}", rel.display()))
            }
        }
        let data = fs::read(source).map_err(|e| e.to_string())?;
        verify(source, &data)?;
        entries.push((parts.join("/"), data));
    }
    digest_entries(&entries)
}

/// Regular compilation requires only a canonical source-set digest. Plan
/// validation uses digest_files_with to verify Git identity and hash the same
/// immutable in-memory byte snapshot.
pub fn digest_files(root: &Path, sources: &[PathBuf]) -> Result<String, String> {
    digest_files_with(root, sources, |_, _| Ok(()))
}

#[cfg(test)]
mod tests {
    use super::digest_entries;

    #[test]
    fn old_unframed_concatenation_collision_is_now_distinguished() {
        // Both formerly hashed the raw concatenation "abc".
        let a = vec![("a.atto".into(), b"ab".to_vec()),("b.atto".into(), b"c".to_vec())];
        let b = vec![("a.atto".into(), b"a".to_vec()),("b.atto".into(), b"bc".to_vec())];
        assert_ne!(digest_entries(&a).unwrap(),digest_entries(&b).unwrap());
    }
    #[test]
    fn renames_alter_digest_even_if_source_bytes_are_identical() {
        let a = vec![("a.atto".into(), b"same".to_vec())];
        let b = vec![("b.atto".into(), b"same".to_vec())];
        assert_ne!(digest_entries(&a).unwrap(),digest_entries(&b).unwrap());
    }
    #[test]
    fn canonical_order_is_independent_of_enumeration_order() {
        let a = vec![("a.atto".into(), b"1".to_vec()),("z.atto".into(), b"2".to_vec())];
        let b = vec![a[1].clone(),a[0].clone()];
        assert_eq!(digest_entries(&a).unwrap(),digest_entries(&b).unwrap());
    }
    #[test]
    fn validated_bytes_are_exactly_the_bytes_hashed_even_after_mutation() {
        use super::digest_files_with;
        use std::{fs, path::PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!(
            "attoxp-source-snapshot-{}-{stamp}-{}",
            std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let file: PathBuf = root.join("main.atto");
        fs::write(&file, b"original").unwrap();

        let mut checks = 0usize;
        let observed = digest_files_with(&root, &[file.clone()], |path, verified| {
            checks += 1;
            assert_eq!(path, file.as_path());
            assert_eq!(verified, b"original");
            // Mutate the source after the verifier accepted these bytes.
            // The admitted digest must never reflect a second filesystem read.
            fs::write(path, b"changed").unwrap();
            Ok(())
        }).unwrap();
        assert_eq!(checks, 1);
        assert_eq!(observed, digest_entries(&[
            ("main.atto".into(), b"original".to_vec())
        ]).unwrap());
        assert_ne!(observed, digest_entries(&[
            ("main.atto".into(), b"changed".to_vec())
        ]).unwrap());

        let refused = digest_files_with(&root, &[file], |_, _| {
            Err("Git source bytes mismatch".into())
        });
        assert!(refused.is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn duplicate_and_empty_sources_fail_closed() {
        assert!(digest_entries(&[]).is_err());
        assert!(digest_entries(&[("a.atto".into(),b"1".to_vec()),
            ("a.atto".into(),b"2".to_vec())]).is_err());
        assert!(digest_entries(&[("../evil.atto".into(),b"1".to_vec())]).is_err());
    }
}
