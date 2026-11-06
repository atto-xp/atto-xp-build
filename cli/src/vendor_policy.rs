//! Fail-closed lexical policy for provenance manifest paths.
//! No filesystem access: a lexical gate is necessary but not sufficient for
//! preventing symlink escape (callers must enforce canonical path containment).
use std::path::{Component, Path};

pub fn safe_relative_file(value: &str) -> bool {
    if value.is_empty() || value.contains('\\') || value.contains(':')
        || value.bytes().any(|x| x < 0x20 || x == 0x7f)
        || value.split('/').any(|p| p.is_empty() || p == "." || p == "..")
    {
        return false;
    }
    Path::new(value).components().all(|c| matches!(c, Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::safe_relative_file;

    #[test]
    fn bounded_path_component_model() {
        let components = ["lib", "foo.atto", ".", "..", "", "a\\b", "C:evil"];
        let mut cases = 0;
        for a in components {
            for b in components {
                let candidate = format!("{a}/{b}");
                let expected = [a, b].iter().all(|s| {
                    !s.is_empty() && *s != "." && *s != ".."
                        && !s.contains('\\') && !s.contains(':')
                });
                assert_eq!(safe_relative_file(&candidate), expected, "{candidate}");
                cases += 1;
            }
        }
        assert_eq!(cases, 49);
    }

    #[test]
    fn mutation_controls_reject_traversal_and_ambiguous_paths() {
        for hostile in [
            "../secret", "foo/../../secret", "foo//bar", "/etc/passwd",
            "C:\\secret", "foo\\bar", "./ok", "foo/.", "foo/..",
            "foo/\0bar", "foo/\nbar", "foo/../foo", ""
        ] {
            assert!(!safe_relative_file(hostile), "accepted: {hostile:?}");
        }
        for valid in ["lib/worker.atto", "app/main.atto", "src/lib/abi_v1.h"] {
            assert!(safe_relative_file(valid), "rejected: {valid}");
        }
    }
}
