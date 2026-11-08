// Integration tests for the real axp plan entrypoint. These fixtures deliberately
// use invented provenance: a valid host-side plan is NOT compiler attestation.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicU64 = AtomicU64::new(0);
const SRC: &str = "pub fnc main(): int { return 0; }\n";
const IR: &str = "; committed IR fixture, NOT official compiler output\n";
const SOURCE_SHA: &str = "c572d21fa78241970f88f53b4519f942f4d596810336a5b76f3951a47ef1efc4";
const IR_SHA: &str = "1255ff8c5edaa59b934f535718e58aa923124581f58557719c40f27e70bc66af";

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git").arg("-C").arg(root).args(args).output().unwrap();
    assert!(output.status.success(), "git {:?}: {}", args,
        String::from_utf8_lossy(&output.stderr));
}

fn commit(root: &Path) {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "test snapshot"]);
}

fn provenance() -> String {
    [
        "{".to_string(),
        "  \"schema\": \"attolang.atto-xp.guest-provenance/2\",".into(),
        "  \"app\": \"counter\",".into(),
        "  \"compilerBackend\": \"llvm\",".into(),
        format!("  \"compilerSourceCommit\": \"{}\",", "a".repeat(40)),
        format!("  \"compilerBinarySha256\": \"{}\",", "b".repeat(64)),
        "  \"sourceHashFormat\": \"atto-xp-source-set-v2\",".into(),
        format!("  \"sourceSha256\": \"{SOURCE_SHA}\","),
        format!("  \"irSha256\": \"{IR_SHA}\""),
        "}".into(),
    ].join("\n") + "\n"
}

fn fixture() -> (PathBuf, PathBuf, PathBuf) {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!(
        "attoxp-plan-v2-{}-{stamp}-{}", std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)));
    let app = root.join("apps/counter");
    let guest = root.join("guest");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&guest).unwrap();
    fs::write(app.join("main.atto"), SRC).unwrap();
    fs::write(guest.join("counter.ll"), IR).unwrap();
    fs::write(guest.join("counter.provenance.json"), provenance()).unwrap();
    git(&root, &["init", "-q"]);
    git(&root, &["config", "user.email", "test@example.invalid"]);
    git(&root, &["config", "user.name", "AttoXP Tests"]);
    commit(&root);
    (root, app, guest)
}

fn plan(app: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_axp"))
        .args(["plan", "--target", "ios-sim", "--app"])
        .arg(app).output().unwrap()
}

fn rejected(output: &Output) {
    assert!(!output.status.success(), "unexpected plan admission: {}",
        String::from_utf8_lossy(&output.stdout));
}

#[test]
fn generated_v2_requires_matching_committed_source_and_ir() {
    let (root, app, _) = fixture();
    let p = plan(&app);
    assert!(p.status.success(), "{}", String::from_utf8_lossy(&p.stderr));
    let s = String::from_utf8_lossy(&p.stdout);
    assert!(s.contains("attolang.atto-xp.build-plan/1"));
    assert!(s.contains(SOURCE_SHA));
    // A host plan is still not an authenticated compiler execution receipt.
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_duplicate_unknown_reordered_or_forged_metadata_is_denied() {
    let original = provenance();
    let variants = [
        original.replace("guest-provenance/2", "guest-provenance/1"),
        original.replace("atto-xp-source-set-v2", "raw-concatenation"),
        original.replace("\"compilerBackend\": \"llvm\"", "\"compilerBackend\": \"forged\""),
        original.replace("\"app\": \"counter\"", "\"app\": \"another\""),
        original.replace("\"irSha256\":", "\"extra\": \"false claim\",\n  \"irSha256\":"),
        original.replace("  \"app\": \"counter\",\n", ""),
        original.replace("  \"app\": \"counter\",", "  \"app\": \"counter\",\n  \"app\": \"counter\","),
        original.replace("  \"sourceSha256\":", "  \"untrusted\": \"x\",\n  \"sourceSha256\":"),
        original.replace(SOURCE_SHA, &"c".repeat(64)),
    ];
    for mutated in variants {
        let (root, app, guest) = fixture();
        fs::write(guest.join("counter.provenance.json"), mutated).unwrap();
        commit(&root);
        rejected(&plan(&app));
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn git_status_failure_with_empty_stdout_must_not_approve_build_plan() {
    // A broken index causes git status --porcelain to exit nonzero with empty
    // stdout, while rev-parse HEAD can still succeed. No fail-open plans.
    let (root, app, _) = fixture();
    let broken_index = root.join("unreadable-index-directory");
    fs::create_dir_all(&broken_index).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_axp"))
        .args(["plan", "--target", "ios-sim", "--app"])
        .arg(&app)
        .env("GIT_INDEX_FILE", &broken_index)
        .output().unwrap();
    rejected(&output);
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("clean committed app and provenance tree"),
        "a failed git status must fail closed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn git_environment_cannot_redirect_plan_identity() {
    // These overrides are syntactically valid and still allow git status to
    // succeed, yet would let an attacker choose repository metadata externally.
    let (root, app, _) = fixture();
    for (key, val) in [
        ("GIT_DIR", root.join(".git")),
        ("GIT_WORK_TREE", root.clone()),
        ("GIT_INDEX_FILE", root.join(".git/index")),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_axp"))
            .args(["plan", "--target", "ios-sim", "--app"])
            .arg(&app)
            .env(key, val)
            .output().unwrap();
        rejected(&output);
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("forbids Git identity environment override"),
            "{key} was not denied as an identity override: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn app_nested_under_a_different_git_root_cannot_claim_parent_tree() {
    // git -C <nested> walks up to the parent .git directory. The old
    // relative Git-show path could coincidentally match the parent's source
    // and label a nested checkout as a different commit tree.
    let (root, original, guest) = fixture();
    let nested = root.join("nested");
    let app = nested.join("apps/counter");
    let nested_guest = nested.join("guest");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&nested_guest).unwrap();
    fs::copy(original.join("main.atto"), app.join("main.atto")).unwrap();
    fs::copy(guest.join("counter.ll"), nested_guest.join("counter.ll")).unwrap();
    fs::copy(guest.join("counter.provenance.json"),
        nested_guest.join("counter.provenance.json")).unwrap();
    commit(&root);

    let status = Command::new("git").arg("-C").arg(&nested)
        .args(["status", "--porcelain"]).output().unwrap();
    assert!(status.status.success());
    assert!(status.stdout.is_empty());
    let output = plan(&app);
    rejected(&output);
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("app repository root does not match Git worktree root"),
        "nested Git checkout falsely accepted: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn executable_git_source_mode_is_not_admitted_as_canonical_regular_blob() {
    use std::os::unix::fs::PermissionsExt;
    let (root, app, _) = fixture();
    let source = app.join("main.atto");
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    commit(&root);
    let status = Command::new("git").arg("-C").arg(&root)
        .args(["status", "--porcelain"]).output().unwrap();
    assert!(status.status.success());
    assert!(status.stdout.is_empty(), "test requires clean executable-file index");

    let output = plan(&app);
    rejected(&output);
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("input is not an ordinary committed 100644 Git blob"),
        "unexpected Git mode admission: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn ignored_untracked_inputs_cannot_claim_the_committed_git_tree() {
    // Git status --porcelain is empty for ignored untracked files. The exact
    // committed Git blob must exist for every input to an evidence claim.
    for relative in [
        "apps/counter/main.atto",
        "guest/counter.ll",
        "guest/counter.provenance.json",
    ] {
        let (root, app, _) = fixture();
        fs::write(root.join(".gitignore"), format!("{relative}\n")).unwrap();
        git(&root, &["rm", "--cached", "--quiet", "--", relative]);
        commit(&root);

        let status = Command::new("git").arg("-C").arg(&root)
            .args(["status", "--porcelain"]).output().unwrap();
        assert!(status.status.success());
        assert!(status.stdout.is_empty(),
            "the ignored input should not be seen by git status: {relative}");
        let output = plan(&app);
        rejected(&output);
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("input is ignored, untracked, or differs from HEAD"),
            "an ignored/untracked file was not rejected: {relative}, {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn tampered_source_ir_or_dirty_worktree_cannot_reuse_valid_receipt() {
    let (root, app, guest) = fixture();
    fs::write(app.join("main.atto"), b"pub fnc main(): int { return 41; }\n").unwrap();
    rejected(&plan(&app)); // Dirty after original commit
    commit(&root);
    rejected(&plan(&app)); // Now clean, but source-set digest mismatch
    fs::write(app.join("main.atto"), SRC).unwrap();
    fs::write(guest.join("counter.ll"), b"; tampered IR\n").unwrap();
    commit(&root);
    rejected(&plan(&app)); // Source matches again; IR digest must fail
    fs::remove_dir_all(root).unwrap();
}
