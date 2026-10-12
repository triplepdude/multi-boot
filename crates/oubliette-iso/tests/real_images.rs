//! Probe real ISO9660 images, built by `xorriso` at test time.
//!
//! The unit tests use images synthesized in Rust, which proves the parser against the
//! structure as this code understands it. That is exactly the weakness: if the
//! understanding is wrong, the synthesizer and the parser are wrong together and agree.
//! These tests build images with a real ISO producer instead.
//!
//! Images are generated rather than committed: CI rejects binary artifacts in the tree,
//! and a committed `.iso` would be both large and opaque.
//!
//! Skipped when `xorriso` is absent. Set `OUBLIETTE_REQUIRE_XORRISO=1` to make that an
//! error, which CI does.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use oubliette_iso::{probe, FileImage};
use oubliette_manifest::BootRecipe;

fn have_xorriso() -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join("xorriso").is_file()))
        .unwrap_or(false)
}

fn skip() -> bool {
    if have_xorriso() {
        return false;
    }
    if std::env::var("OUBLIETTE_REQUIRE_XORRISO").as_deref() == Ok("1") {
        panic!("OUBLIETTE_REQUIRE_XORRISO=1 but xorriso is not installed");
    }
    eprintln!("skipping: xorriso not installed");
    true
}

/// A temporary directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("oubliette-iso-real-{tag}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("create scratch");
        Self(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Create `files` (relative paths, each with trivial content) under `root`.
fn populate(root: &Path, files: &[&str]) {
    for f in files {
        let p = root.join(f);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create dirs");
        }
        std::fs::write(&p, b"placeholder\n").expect("write file");
    }
}

/// Build an ISO with xorriso. `extra` are additional arguments, e.g. El Torito flags.
fn build_iso(
    scratch: &Scratch,
    tag: &str,
    volume_id: &str,
    files: &[&str],
    extra: &[&str],
) -> PathBuf {
    let tree = scratch.path().join(format!("{tag}-tree"));
    std::fs::create_dir_all(&tree).expect("create tree");
    populate(&tree, files);

    let iso = scratch.path().join(format!("{tag}.iso"));
    let mut cmd = Command::new("xorriso");
    cmd.args(["-as", "mkisofs", "-quiet", "-V", volume_id, "-o"])
        .arg(&iso)
        .args(extra)
        .arg(&tree);
    let out = cmd.output().expect("run xorriso");
    assert!(
        out.status.success(),
        "xorriso failed for {tag}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    iso
}

#[test]
fn a_real_image_declares_the_volume_it_has() {
    // The probe refuses an image shorter than the volume its descriptor declares,
    // because that is what an interrupted download looks like and it is otherwise
    // indistinguishable from a good image. That check is only safe if a real producer's
    // output does not trip it, so the claim is measured here against xorriso rather
    // than reasoned about.
    if skip() {
        return;
    }
    let s = Scratch::new("declared-size");

    // A plain image, and one with the GPT a hybrid distribution image carries. Both
    // declared exactly their own length when this was measured against xorriso 1.5.6.
    for (tag, extra) in [
        ("plain", vec![]),
        (
            "hybrid",
            vec!["-isohybrid-gpt-basdat", "-e", "boot.img", "-no-emul-boot"],
        ),
    ] {
        let iso = build_iso(&s, tag, "DECLARED", &["casper/vmlinuz", "boot.img"], &extra);
        let actual = std::fs::metadata(&iso).expect("stat").len();
        let mut image = FileImage::open(&iso).expect("open");
        let p = probe(&mut image).expect("a real image must probe");
        let declared = u64::from(p.volume_blocks) * u64::from(p.logical_block_size);
        assert!(
            declared <= actual,
            "{tag}: declares {declared} bytes and the file is {actual}, so the check \
             that refuses a truncated image would refuse this one"
        );
    }
}

#[test]
fn a_real_image_with_an_appended_partition_is_accepted() {
    // Why the truncation check is one-sided. `-append_partition` writes data after the
    // ISO9660 volume, so the file is far larger than the volume the descriptor declares
    // -- 507904 bytes of file for 69632 declared, measured with xorriso 1.5.6. Several
    // distributions ship images built this way, so a check on "the file is not the size
    // it says" rather than "the file is shorter than it says" would reject them all.
    if skip() {
        return;
    }
    let s = Scratch::new("appended");
    let extra_img = s.path().join("extra.img");
    std::fs::write(&extra_img, vec![0x5au8; 256 * 1024]).expect("write appended partition");

    let iso = build_iso(
        &s,
        "appended",
        "APPENDED",
        &["casper/vmlinuz", "casper/filesystem.squashfs"],
        &[
            "-append_partition",
            "2",
            "0x83",
            extra_img.to_str().expect("utf-8 path"),
        ],
    );

    let actual = std::fs::metadata(&iso).expect("stat").len();
    let mut image = FileImage::open(&iso).expect("open");
    let p = probe(&mut image).expect("an appended image must still probe");
    let declared = u64::from(p.volume_blocks) * u64::from(p.logical_block_size);
    assert!(
        actual > declared,
        "the appended partition did not make the file longer than the volume: \
         {actual} vs {declared}"
    );
    assert_eq!(p.recipe, BootRecipe::Casper, "markers were {:?}", p.markers);
}

#[test]
fn a_real_image_truncated_is_refused() {
    // The same image, whole and then with its tail removed, through a real producer
    // rather than the synthesizer -- because the synthesizer was itself declaring a
    // volume size it did not have until this check was added, which is exactly the
    // class of agreement these tests exist to break.
    if skip() {
        return;
    }
    let s = Scratch::new("truncated");
    let iso = build_iso(
        &s,
        "whole",
        "WHOLE",
        &[
            "casper/vmlinuz",
            "casper/initrd",
            "casper/filesystem.squashfs",
        ],
        &[],
    );
    let bytes = std::fs::read(&iso).expect("read");
    let mut image = FileImage::open(&iso).expect("open");
    assert_eq!(
        probe(&mut image).expect("whole").recipe,
        BootRecipe::Casper,
        "the whole image must probe as casper, or the truncated case proves nothing"
    );

    let cut = s.path().join("cut.iso");
    std::fs::write(&cut, &bytes[..bytes.len() - 8 * 1024]).expect("write truncated");
    let mut image = FileImage::open(&cut).expect("open");
    let err = probe(&mut image).expect_err("a truncated real image must be refused");
    let text = err.to_string();
    assert!(text.contains("incomplete"), "{text}");
    assert!(text.contains("Fetch it again"), "{text}");
}

#[test]
fn probes_a_real_ubuntu_shaped_image() {
    if skip() {
        return;
    }
    let s = Scratch::new("ubuntu");
    let iso = build_iso(
        &s,
        "ubuntu",
        "UBUNTU_24_04",
        &[
            "casper/vmlinuz",
            "casper/initrd",
            "casper/filesystem.squashfs",
            "EFI/BOOT/BOOTX64.EFI",
        ],
        &[],
    );

    let mut image = FileImage::open(&iso).expect("open");
    let p = probe(&mut image).expect("probe");

    assert_eq!(p.volume_id, "UBUNTU_24_04");
    assert_eq!(p.logical_block_size, 2048);
    assert!(p.volume_blocks > 0);
    assert!(p.markers.contains(&"CASPER".to_string()), "{:?}", p.markers);
    assert!(
        p.markers.contains(&"EFI/BOOT".to_string()),
        "{:?}",
        p.markers
    );
    assert_eq!(p.recipe, BootRecipe::Casper, "markers were {:?}", p.markers);
}

#[test]
fn each_real_family_image_gets_its_recipe() {
    if skip() {
        return;
    }
    let s = Scratch::new("families");
    let cases: &[(&str, &[&str], BootRecipe)] = &[
        (
            "casper",
            &["casper/vmlinuz", "EFI/BOOT/BOOTX64.EFI"],
            BootRecipe::Casper,
        ),
        (
            "liveboot",
            &["live/vmlinuz", "live/filesystem.squashfs"],
            BootRecipe::LiveBoot,
        ),
        (
            "dracut",
            &["LiveOS/squashfs.img", "images/pxeboot/vmlinuz"],
            BootRecipe::Dracut,
        ),
        (
            "archiso",
            &["arch/boot/x86_64/vmlinuz-linux"],
            BootRecipe::Archiso,
        ),
        (
            "windows",
            &["sources/install.wim", "bootmgr", "EFI/BOOT/BOOTX64.EFI"],
            BootRecipe::EfiChainload,
        ),
        (
            "bare-efi",
            &["EFI/BOOT/BOOTX64.EFI"],
            BootRecipe::EfiChainload,
        ),
    ];

    for (tag, files, want) in cases {
        let iso = build_iso(&s, tag, &tag.to_ascii_uppercase(), files, &[]);
        let mut image = FileImage::open(&iso).expect("open");
        let p = probe(&mut image).unwrap_or_else(|e| panic!("probing {tag} failed: {e}"));
        assert_eq!(
            p.recipe, *want,
            "{tag}: got {:?} from markers {:?}",
            p.recipe, p.markers
        );
    }
}

#[test]
fn detects_a_real_el_torito_efi_entry() {
    if skip() {
        return;
    }
    let s = Scratch::new("eltorito");
    // xorriso needs a real boot image to point at; its contents are irrelevant here.
    let tree = s.path().join("et-tree");
    std::fs::create_dir_all(tree.join("EFI/BOOT")).expect("mkdir");
    std::fs::write(tree.join("EFI/BOOT/BOOTX64.EFI"), vec![0u8; 64 * 1024]).expect("write");

    let iso = s.path().join("et.iso");
    let out = Command::new("xorriso")
        .args(["-as", "mkisofs", "-quiet", "-V", "ELTORITO"])
        .args(["-e", "EFI/BOOT/BOOTX64.EFI", "-no-emul-boot", "-o"])
        .arg(&iso)
        .arg(&tree)
        .output()
        .expect("run xorriso");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut image = FileImage::open(&iso).expect("open");
    let p = probe(&mut image).expect("probe");
    assert!(p.el_torito, "El Torito boot record not found");
    assert!(
        p.has_efi_boot(),
        "EFI platform (0xEF) not found in {:?}",
        p.boot_platforms
    );
}

#[test]
fn a_real_image_without_boot_entries_reports_none() {
    if skip() {
        return;
    }
    let s = Scratch::new("noboot");
    let iso = build_iso(&s, "noboot", "PLAIN", &["readme.txt"], &[]);
    let mut image = FileImage::open(&iso).expect("open");
    let p = probe(&mut image).expect("probe");
    assert!(!p.el_torito);
    assert!(p.boot_platforms.is_empty());
    assert_eq!(p.recipe, BootRecipe::Unknown, "markers {:?}", p.markers);
}

#[test]
fn the_recorded_digest_matches_the_file_on_disk() {
    if skip() {
        return;
    }
    let s = Scratch::new("digest");
    let iso = build_iso(&s, "digest", "DIGEST", &["a/b.txt"], &[]);

    let ours = oubliette_iso::sha256_file(&iso).expect("hash");
    // Cross-check against sha256sum where available, so a bug in our chunked reader
    // cannot agree with itself.
    if let Ok(out) = Command::new("sha256sum").arg(&iso).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let theirs = text.split_whitespace().next().unwrap_or("");
            assert_eq!(ours, theirs, "our digest disagrees with sha256sum");
        }
    }
    assert_eq!(ours.len(), 64);
    assert!(ours.bytes().all(|b| b.is_ascii_hexdigit()));
}

/// A deliberately corrupted real image must be rejected, not misparsed.
#[test]
fn a_corrupted_real_image_is_rejected() {
    if skip() {
        return;
    }
    let s = Scratch::new("corrupt");
    let iso = build_iso(&s, "corrupt", "CORRUPT", &["casper/vmlinuz"], &[]);

    let mut bytes = std::fs::read(&iso).expect("read");
    // Clobber the standard identifier in the PVD.
    let at = 16 * 2048 + 1;
    bytes[at..at + 5].copy_from_slice(b"XXXXX");
    let broken = s.path().join("broken.iso");
    std::fs::write(&broken, &bytes).expect("write");

    let mut image = FileImage::open(&broken).expect("open");
    let err = probe(&mut image).expect_err("should reject a clobbered PVD");
    assert!(
        matches!(err, oubliette_iso::IsoError::NotIso9660 { .. }),
        "{err:?}"
    );
}
