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
