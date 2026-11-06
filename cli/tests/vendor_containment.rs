// Black-box test of real axp vendor check against symlink and traversal attacks.
// Host filesystem only; not proof of release artifact authenticity.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn sandbox() -> PathBuf {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("axp-vendor-security-{}-{stamp}", std::process::id()));
    fs::create_dir_all(path.join("vendor/attoxp")).unwrap();
    path
}

fn check(root: &PathBuf) -> bool {
    Command::new(env!("CARGO_BIN_EXE_axp"))
        .arg("vendor").arg("check").arg("--repo").arg(root)
        .status().unwrap().success()
}

#[test]
fn relative_manifest_is_required() {
    let root = sandbox();
    fs::write(root.join("vendor/attoxp/SHA256SUMS"),
        format!("{}  ../../outside\n", "a".repeat(64))).unwrap();
    assert!(!check(&root));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn outside_symlink_cannot_mint_a_matching_vendor_digest() {
    use std::os::unix::fs::symlink;
    let root = sandbox();
    let outside = root.join("outside.atto");
    fs::write(&outside, b"abc").unwrap();
    symlink(&outside, root.join("vendor/attoxp/bridge.atto")).unwrap();
    fs::write(root.join("vendor/attoxp/SHA256SUMS"),
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  bridge.atto\n"
    ).unwrap();
    assert!(!check(&root));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn normal_vendored_file_still_validates() {
    let root = sandbox();
    fs::write(root.join("vendor/attoxp/worker.atto"), b"abc").unwrap();
    fs::write(root.join("vendor/attoxp/SHA256SUMS"),
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  worker.atto\n"
    ).unwrap();
    assert!(check(&root));
    fs::remove_dir_all(root).unwrap();
}


#[test]
fn empty_manifest_is_not_sufficient_evidence() {
    let root = sandbox();
    fs::write(root.join("vendor/attoxp/SHA256SUMS"), b"").unwrap();
    assert!(!check(&root));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn duplicate_and_malformed_hashes_are_not_sufficient_evidence() {
    const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let root = sandbox();
    fs::write(root.join("vendor/attoxp/worker.atto"), b"abc").unwrap();
    for entry in [
        format!("{HASH}  worker.atto\n{HASH}  worker.atto\n"),
        format!("{}  worker.atto\n", "A".repeat(64)),
        format!("{}  worker.atto\n", "b".repeat(63)),
        format!("{HASH}  ./worker.atto\n"),
    ] {
        fs::write(root.join("vendor/attoxp/SHA256SUMS"), entry).unwrap();
        assert!(!check(&root));
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn symlink_inside_root_does_not_pass_as_distinct_provenance_file() {
    use std::os::unix::fs::symlink;
    let root = sandbox();
    let vendor = root.join("vendor/attoxp");
    fs::create_dir_all(vendor.join("real")).unwrap();
    fs::write(vendor.join("real/worker.atto"), b"abc").unwrap();
    symlink("real", vendor.join("alias")).unwrap();
    fs::write(vendor.join("SHA256SUMS"),
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  alias/worker.atto\n").unwrap();
    assert!(!check(&root));
    fs::remove_dir_all(root).unwrap();
}
