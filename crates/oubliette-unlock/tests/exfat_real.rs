//! The exFAT reader against volumes a real implementation wrote.
//!
//! The unit tests in `src/exfat.rs` build volumes by hand, which pins the reader to
//! the specification as this project reads it. This pins it to what exFAT writers
//! actually produce: `mkfs.exfat` formats, an exFAT driver -- the kernel's where it
//! has one, `exfat-fuse` where it does not -- writes the files, and the bytes found at
//! the offset `locate` returns are compared with what was written.
//!
//! Needs root, `losetup`, `mkfs.exfat`, and a way to mount exFAT. Skips otherwise,
//! saying so, unless OUBLIETTE_REQUIRE_EXFAT=1.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use oubliette_unlock::exfat::{locate, ExfatError};

fn have(program: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {program}")])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
        })
        .unwrap_or(false)
}

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().expect(program);
    assert!(
        out.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A loop device over an exFAT image, mounted, detached and removed on drop.
struct Volume {
    dir: PathBuf,
    image: PathBuf,
    mount: PathBuf,
    loop_dev: Option<String>,
    mounted: bool,
}

impl Volume {
    fn new(tag: &str, mib: u64) -> Option<Self> {
        let dir =
            std::env::temp_dir().join(format!("oubliette-exfat-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("mnt")).unwrap();
        let image = dir.join("payload.img");
        std::fs::File::create(&image)
            .unwrap()
            .set_len(mib * 1024 * 1024)
            .unwrap();
        run("mkfs.exfat", &["-q", image.to_str().unwrap()]);
        let loop_dev = run("losetup", &["--find", "--show", image.to_str().unwrap()]);
        let mount = dir.join("mnt");
        let mut v = Self {
            dir,
            image,
            mount,
            loop_dev: Some(loop_dev),
            mounted: false,
        };
        // The kernel's driver first, which is what a stick written on Linux gets;
        // exfat-fuse when the kernel has none.
        let dev = v.loop_dev.clone().unwrap();
        let mnt = v.mount.to_str().unwrap().to_string();
        let kernel = Command::new("mount")
            .args(["-t", "exfat", &dev, &mnt])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let fuse = !kernel
            && have("mount.exfat-fuse")
            && Command::new("mount.exfat-fuse")
                .args([&dev, &mnt])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        if !kernel && !fuse {
            return None;
        }
        v.mounted = true;
        Some(v)
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        let p = self.mount.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
    }

    fn unmount(&mut self) {
        if self.mounted {
            run("sync", &[]);
            run("umount", &[self.mount.to_str().unwrap()]);
            self.mounted = false;
        }
        if let Some(dev) = self.loop_dev.take() {
            run("losetup", &["--detach", &dev]);
        }
    }

    fn image(&self) -> &Path {
        &self.image
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        if self.mounted {
            let _ = Command::new("umount").arg(&self.mount).status();
        }
        if let Some(dev) = self.loop_dev.take() {
            let _ = Command::new("losetup").args(["--detach", &dev]).status();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Bytes that differ from one position to the next, so an offset that is off by a
/// cluster reads as a mismatch rather than as more of the same.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[i % 4] ^ seed)
        .collect()
}

#[test]
fn images_written_by_a_real_exfat_driver_are_found_where_their_bytes_are() {
    let required = std::env::var("OUBLIETTE_REQUIRE_EXFAT").as_deref() == Ok("1");
    let missing: Vec<&str> = ["losetup", "mkfs.exfat", "mount", "umount"]
        .into_iter()
        .filter(|p| !have(p))
        .collect();
    if !is_root() || !missing.is_empty() {
        assert!(
            !required,
            "OUBLIETTE_REQUIRE_EXFAT=1, but this is not root or lacks {missing:?}"
        );
        eprintln!("skipping: needs root, and {missing:?} are missing");
        return;
    }
    let Some(mut vol) = Volume::new("real", 96) else {
        assert!(
            !required,
            "OUBLIETTE_REQUIRE_EXFAT=1, but nothing here mounts exFAT"
        );
        eprintln!("skipping: nothing here mounts exFAT");
        return;
    };

    // A large image, a small one written after it, and one in a second directory
    // level, the way a stick's payload looks after `copy-images`.
    let big = pattern(23 * 1024 * 1024 + 517, 0x5A);
    let small = pattern(300_001, 0xA5);
    let nested = pattern(1_000_000, 0x3C);
    vol.write("/isos/ubuntu-26.04.1-desktop-amd64.iso", &big);
    vol.write("/isos/small.iso", &small);
    vol.write("/isos/more/nested.iso", &nested);
    vol.write("/oubliette.toml", b"format_version = 1\n");
    vol.unmount();

    let file = std::fs::File::open(vol.image()).unwrap();
    for (path, want) in [
        ("/isos/ubuntu-26.04.1-desktop-amd64.iso", &big),
        ("/isos/small.iso", &small),
        ("/isos/more/nested.iso", &nested),
    ] {
        let e = locate(&file, path).unwrap_or_else(|err| panic!("{path}: {err}"));
        assert_eq!(e.length, want.len() as u64, "{path}");
        let mut got = vec![0u8; want.len()];
        std::os::unix::fs::FileExt::read_exact_at(&file, &mut got, e.offset).unwrap();
        assert!(
            got == *want,
            "{path}: the bytes at offset {} are not the file's",
            e.offset
        );
    }
    assert!(matches!(
        locate(&file, "/isos/absent.iso"),
        Err(ExfatError::NotFound(_))
    ));
}
