//! Fail-closed reader for the *generated* AttoXP guest provenance v2 format.
//! This is lexical/source-integrity admission, NOT compiler authenticity or an
//! executed guest receipt. Deliberately accepts only axp's canonical JSON layout.
//! No loosely matched JSON substring may become a release build-plan assertion.

#[derive(Debug, PartialEq, Eq)]
pub struct GuestProvenance {
    pub compiler_source_commit: String,
    pub compiler_binary_sha256: String,
    pub source_sha256: String,
    pub ir_sha256: String,
}

fn field(line: &str, key: &str, last: bool) -> Result<String, String> {
    let prefix = format!("  \"{key}\": \"");
    let suffix = if last { "\"" } else { "\"," };
    let value = line
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(suffix))
        .ok_or_else(|| format!("noncanonical provenance field {key}"))?;
    if value.chars().any(|c| c == '"' || c == '\\') || value.bytes().any(|b| b < 0x20 || b >= 0x7f) {
        return Err(format!("unsafe provenance value {key}"));
    }
    Ok(value.to_owned())
}

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Reject /1, reordered/duplicated/missing/unknown fields, escaped or injected
/// strings, noncanonical whitespace and malformed digests. An accepted /2
/// record is still just untrusted self-reported metadata until its artifacts
/// and compiler chain are independently checked.
pub fn parse_generated(raw: &str, expected_app: &str) -> Result<GuestProvenance, String> {
    if raw.len() > 8192 || raw.contains('\r') || !raw.ends_with("}\n") {
        return Err("noncanonical guest provenance text".into());
    }
    let lines: Vec<_> = raw.lines().collect();
    if lines.len() != 10 || lines[0] != "{" || lines[9] != "}" {
        return Err("guest provenance fields missing or injected".into());
    }
    let schema = field(lines[1], "schema", false)?;
    let app = field(lines[2], "app", false)?;
    let backend = field(lines[3], "compilerBackend", false)?;
    let source_commit = field(lines[4], "compilerSourceCommit", false)?;
    let compiler_sha = field(lines[5], "compilerBinarySha256", false)?;
    let hash_format = field(lines[6], "sourceHashFormat", false)?;
    let source_sha = field(lines[7], "sourceSha256", false)?;
    let ir_sha = field(lines[8], "irSha256", true)?;
    if schema != "attolang.atto-xp.guest-provenance/2"
        || backend != "llvm"
        || hash_format != "atto-xp-source-set-v2"
        || app != expected_app
        || app.is_empty()
        || app.len() > 128
        || !app.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || !lowercase_hex(&source_commit, 40)
        || !lowercase_hex(&compiler_sha, 64)
        || !lowercase_hex(&source_sha, 64)
        || !lowercase_hex(&ir_sha, 64)
    {
        return Err("missing, stale or mismatched v2 guest provenance".into());
    }
    Ok(GuestProvenance {
        compiler_source_commit: source_commit,
        compiler_binary_sha256: compiler_sha,
        source_sha256: source_sha,
        ir_sha256: ir_sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> String {
        [
            "{".to_string(),
            "  \"schema\": \"attolang.atto-xp.guest-provenance/2\",".into(),
            "  \"app\": \"counter\",".into(),
            "  \"compilerBackend\": \"llvm\",".into(),
            format!("  \"compilerSourceCommit\": \"{}\",", "a".repeat(40)),
            format!("  \"compilerBinarySha256\": \"{}\",", "b".repeat(64)),
            "  \"sourceHashFormat\": \"atto-xp-source-set-v2\",".into(),
            format!("  \"sourceSha256\": \"{}\",", "c".repeat(64)),
            format!("  \"irSha256\": \"{}\"", "d".repeat(64)),
            "}".into()
        ].join("\n") + "\n"
    }

    #[test]
    fn canonical_v2_is_admitted_only_as_metadata() {
        let p = parse_generated(&valid(), "counter").unwrap();
        assert_eq!(p.compiler_source_commit, "a".repeat(40));
        assert_eq!(p.compiler_binary_sha256, "b".repeat(64));
        assert_eq!(p.source_sha256, "c".repeat(64));
        assert_eq!(p.ir_sha256, "d".repeat(64));
    }

    #[test]
    fn reject_legacy_and_wrong_app_and_backend() {
        let p = valid();
        for changed in [
            p.replace("guest-provenance/2", "guest-provenance/1"),
            p.replace("atto-xp-source-set-v2", "raw-concatenation"),
            p.replace("  \"app\": \"counter\",", "  \"app\": \"navigation\","),
            p.replace("  \"compilerBackend\": \"llvm\",", "  \"compilerBackend\": \"fake\","),
        ] {
            assert!(parse_generated(&changed, "counter").is_err());
        }
        assert!(parse_generated(&p, "navigation").is_err());
    }

    #[test]
    fn reject_forged_or_ambiguous_json_shapes() {
        let p = valid();
        let tests = [
            p.replacen("{\n", "{\"schema\":\"attacker\",\n", 1),
            p.replace("\"schema\":", "\"other\":"),
            p.replace("  \"app\": \"counter\",\n", ""),
            p.replace("  \"app\": \"counter\",", "  \"app\": \"counter\",\n  \"app\": \"counter\","),
            p.replace("  \"app\": \"counter\",", " \"app\": \"counter\","),
            p.replace("  \"app\": \"counter\",", "  \"app\": \"counter\\\\x\","),
            p.replace("  \"app\": \"counter\",", "  \"app\": \"counter\\\"evil\","),
            p.replace("  \"irSha256\":", "  \"extra\": \"evil\",\n  \"irSha256\":"),
            p.replace("\n", "\r\n"),
            p.trim_end().to_string(),
            format!("{p}\n"),
        ];
        for input in tests {
            assert!(parse_generated(&input, "counter").is_err(), "admitted malicious input: {input:?}");
        }
    }

    #[test]
    fn reject_noncanonical_hashes() {
        let p = valid();
        let a = "a".repeat(40);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let d = "d".repeat(64);
        for changed in [
            p.replace(a.as_str(), "a"),
            p.replace(b.as_str(), "B"),
            p.replace(c.as_str(), "g"),
            p.replace(d.as_str(), ""),
        ] {
            assert!(parse_generated(&changed, "counter").is_err());
        }
    }
}
