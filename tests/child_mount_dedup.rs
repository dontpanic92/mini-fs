use mini_fs::prelude::*;
use mini_fs::{EntryKind, LocalFs, MiniFs, RamFs};
use std::ffi::OsStr;
use std::fs;
use std::io::Result;

/// Regression: a real `LocalFs` directory that is *also* the parent of a
/// child mount must appear exactly once when listing its parent.
///
/// `LocalFs` reports entry names relative to the store root (e.g. listing
/// `/gamedata` yields `gamedata/PALWorld`), while a synthesized child-mount
/// entry uses the bare component (`PALWorld`). The dedup in
/// `MiniFs::entries_path` must collapse these into one entry. This mirrors the
/// PAL4 asset layout, where `gamedata/PALWorld` is a real directory holding
/// nested `*.cpk` packages that get mounted underneath it.
#[test]
fn real_dir_and_child_mount_dedup_by_basename() {
    let root = std::env::temp_dir().join(format!(
        "mini_fs_child_mount_dedup_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("gamedata/PALWorld")).unwrap();
    fs::write(root.join("gamedata/PALWorld/loose.txt"), b"loose").unwrap();

    // LocalFs at "/" exposes the real `gamedata/PALWorld` directory, and a
    // RAM store is mounted as a child *inside* it (standing in for a packaged
    // `m01.cpk` mounted at `/gamedata/PALWorld/m01`).
    let mut pkg = RamFs::new();
    pkg.touch("packed.txt", b"packed".to_vec());
    let vfs = MiniFs::new(false)
        .mount("/", LocalFs::new(&root))
        .mount("/gamedata/PALWorld/m01", pkg);

    let entries = vfs
        .entries("/gamedata")
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();

    let palworld_count = entries
        .iter()
        .filter(|e| {
            std::path::Path::new(&e.name)
                .file_name()
                .map(|n| n.eq_ignore_ascii_case(OsStr::new("PALWorld")))
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        palworld_count, 1,
        "expected a single PALWorld entry, got {palworld_count}: {entries:?}"
    );

    // The surviving entry is still a directory whose loose + packaged children
    // remain reachable through the merged path.
    let palworld = entries
        .iter()
        .find(|e| {
            std::path::Path::new(&e.name)
                .file_name()
                .map(|n| n.eq_ignore_ascii_case(OsStr::new("PALWorld")))
                .unwrap_or(false)
        })
        .unwrap();
    assert_eq!(palworld.kind, EntryKind::Dir);
    assert!(vfs.open("/gamedata/PALWorld/loose.txt").is_ok());
    assert!(vfs.open("/gamedata/PALWorld/m01/packed.txt").is_ok());

    let _ = fs::remove_dir_all(&root);
}
