//! Linux CLI contract test. Compiler and platform boundaries are test doubles.
#![cfg(target_os = "linux")]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn starter_lifecycle() {
    let ws = std::env::temp_dir().join(format!("axp commands {}", std::process::id()));
    fs::create_dir(&ws).unwrap();
    let app = ws.join("starter/apps/starter");
    let compiler = ws.join("compiler");
    let driver = ws.join("atto-xp-desktop/scripts/build-unix.sh");
    let ui = ws.join("atto-xp-ui/src/ui.atto");
    fs::create_dir_all(ui.parent().unwrap()).unwrap();
    fs::create_dir_all(driver.parent().unwrap()).unwrap();
    fs::write(&ui, "define module ui as\nend\n").unwrap();
    fs::write(&compiler, r#"#!/bin/bash
set -eu
test "$1" = --tree-shake
test "$#" = 13
test "${12}" = --target=host
test -f "${13}"
test -f "$(dirname "${13}")/strings.atto"
for arg in "${@:2:10}"; do
    name=${arg#--tree-shake-root=}
    case "$name" in
        *_major|*_minor|*_init) params="" ;;
        *_count) params=i64 ;;
        *_byte) params="i64, i64, i64" ;;
        *) params="i64, i64" ;;
    esac
    echo "define i64 @$name($params) { ret i64 0 }"
done
"#).unwrap();
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&driver, r#"set -eu
test "$AXP_APP_NAME" = starter
test "$AXP_TARGET" = linux
test -s "$AXP_GUEST_LL"
test "$AXP_OUT" = "$PWD/apps/starter/.axp/linux"
grep -q ebf1d6004e0b2a74 "$AXP_SMOKE_C"
echo "$AXP_ACTION"
"#).unwrap();
    let run = |args: &[&str], ok: bool| {
        let dir = if args[0] == "new" { ws.clone() } else { ws.join("starter") };
        let out = Command::new(env!("CARGO_BIN_EXE_axp")).args(args).current_dir(dir)
            .env("ATTOXP_WORKSPACE", &ws).env_remove("ATTOXP_COMPILER")
            .output().unwrap();
        assert_eq!(out.status.success(), ok, "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    run(&["new"], true);
    run(&["new"], false);
    assert!(run(&["doctor"], true).contains("compiler"));
    run(&["compile"], false);
    let compiled = Command::new(env!("CARGO_BIN_EXE_axp")).arg("compile")
        .current_dir(ws.join("starter")).env("ATTOXP_COMPILER", &compiler).output().unwrap();
    assert!(compiled.status.success(), "{compiled:?}");
    // Compile publishes an immutable generation under .axp; resolve the
    // selected generation through its atomic pointer.
    let pointer = fs::read_to_string(app.join(".axp/starter.current")).unwrap();
    let id = pointer.strip_prefix("atto-xp-generation-v1\n")
        .and_then(|s| s.strip_suffix('\n')).unwrap();
    assert!(app.join(format!(".axp/generations/starter/{id}/starter.provenance.json")).is_file());
    assert!(run(&["plan"], true).contains("local-preview/1"));
    run(&["plan", "--target", "android"], false);
    for (cmd, action) in [("run","run"), ("test","smoke"), ("smoke","smoke"), ("build","build")] {
        assert_eq!(run(&[cmd], true).trim(), action);
    }
    run(&["test", "--target", "bad"], false);
    run(&["test", "--target", "linux", "--target", "linux"], false);
    fs::write(&driver, "exit 19\n").unwrap();
    run(&["test"], false);
    fs::remove_dir_all(ws).unwrap();
}
