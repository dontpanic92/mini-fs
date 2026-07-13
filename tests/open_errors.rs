use std::io;
use std::path::Path;

use mini_fs::prelude::*;
use mini_fs::{File, MiniFs, RamFs, Store};

struct BrokenStore;

impl Store for BrokenStore {
    type File = File;

    fn open_path(&self, _path: &Path) -> io::Result<Self::File> {
        Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt"))
    }
}

#[test]
fn overlay_errors_do_not_fall_through_to_lower_priority_mounts() {
    let mut base = RamFs::new();
    base.touch("asset.bin", b"base".to_vec());
    let fs = MiniFs::new(true)
        .mount("/files", base)
        .mount("/files", BrokenStore);

    let error = fs.open("/files/asset.bin").err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}
