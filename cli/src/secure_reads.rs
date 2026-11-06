//! Descriptor-relative vendor reads on Linux (openat2, no symlinks).
//! The supplied root directory is the caller's *trusted anchor*; it must be
//! held by a trusted caller. Non-Linux fallback is explicitly not race-proof.
//! This module does NOT make destination writes or git worktree checks atomic.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use crate::vendor_policy;

#[cfg(target_os="linux")]
mod linux {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::raw::{c_long, c_int};

    // Linux x86_64/aarch64/riscv64 openat2 syscall number (Linux 5.6+).
    const SYS_OPENAT2: c_long = 437;
    const O_CLOEXEC: u64 = 0o2000000;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    #[repr(C)]
    struct OpenHow { flags: u64, mode: u64, resolve: u64 }
    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }

    pub(super) fn read(root: &Path, relative: &str) -> Result<Vec<u8>, String> {
        let directory = File::open(root).map_err(|e| format!("{}: {e}",root.display()))?;
        if !directory.metadata().map_err(|e| e.to_string())?.is_dir() {
            return Err("trusted anchor is not a directory".into());
        }
        let name = CString::new(relative).map_err(|e| e.to_string())?;
        let how = OpenHow {
            flags: O_CLOEXEC, mode: 0, resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
        };
        // Descriptor relative: no path component can traverse a symlink,
        // including magic links, even during a concurrent symlink swap.
        let opened = unsafe {
            syscall(SYS_OPENAT2, directory.as_raw_fd() as c_int,
                    name.as_ptr(), &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>())
        };
        if opened < 0 {
            return Err(format!("openat2 rejected {relative}: {}",std::io::Error::last_os_error()));
        }
        let mut file = unsafe { File::from_raw_fd(opened as c_int) };
        if !file.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err(format!("vendor source is not a regular file: {relative}"));
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(|e| e.to_string())?;
        Ok(data)
    }
}

/// Read an ordinary regular file only after lexical containment checks.
///
/// On Linux this pins the trusted root FD and resolves with openat2
/// RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS. On other systems a documented
/// non-race-proof fallback retains ordinary CLI compatibility.
pub fn read_beneath(root: &Path, relative: &str) -> Result<Vec<u8>, String> {
    if !vendor_policy::safe_relative_file(relative) {
        return Err(format!("invalid relative vendor path: {relative}"));
    }
    #[cfg(target_os="linux")]
    { linux::read(root,relative) }
    #[cfg(not(target_os="linux"))]
    {
        vendor_policy::reject_symlink_components(root,relative)?;
        let canonical_root=fs::canonicalize(root).map_err(|e|e.to_string())?;
        let canonical=fs::canonicalize(root.join(relative)).map_err(|e|e.to_string())?;
        if !canonical.starts_with(&canonical_root) || !canonical.is_file() {
            return Err(format!("vendor path escapes trusted anchor: {relative}"));
        }
        fs::read(&canonical).map_err(|e|e.to_string())
    }
}
