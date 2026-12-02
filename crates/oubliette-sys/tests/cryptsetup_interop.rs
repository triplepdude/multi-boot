//! `Sys`'s cryptsetup calls, against the real binary.
//!
//! The unit tests in `lib.rs` record argument vectors on a dry runner, which proves what
//! was asked and nothing about what cryptsetup does with it. This asks. It formats a
//! LUKS2 container with a detached header on a plain file through [`Sys::luks_format`]
//! and then opens it through [`Sys::luks_test_passphrase`], which is the pair of calls
//! provisioning and unlocking make, with the one input that told the two apart.
//!
//! No privileges are needed: `--test-passphrase` checks a passphrase against a header
//! without creating a device-mapper node, which is what lets this run in an unprivileged
//! container. The vault crate's interop test uses the same arrangement and says why.
//!
//! The test skips itself when `cryptsetup` is unavailable rather than failing, so the
//! suite still runs on machines without it. Set `OUBLIETTE_REQUIRE_CRYPTSETUP=1` to turn
//! a missing binary into a failure; CI sets that so a skip cannot hide a regression.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oubliette_sys::{Live, Sys};
use oubliette_vault::LUKS2_HEADER_SIZE;

fn cryptsetup_available() -> bool {
    Command::new("cryptsetup")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Honor the skip only when CI has not demanded the real thing.
fn skip_unless_required() -> bool {
    if cryptsetup_available() {
        return false;
    }
    if std::env::var("OUBLIETTE_REQUIRE_CRYPTSETUP").as_deref() == Ok("1") {
        panic!("OUBLIETTE_REQUIRE_CRYPTSETUP=1 but cryptsetup is not installed");
    }
    eprintln!("skipping: cryptsetup not installed");
    true
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("oubliette-sys-interop-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sparse_file(path: &Path, bytes: u64) {
    let f = std::fs::File::create(path).expect("create backing file");
    f.set_len(bytes).expect("set length");
}

/// The LUKS2 keyslot KDF at a cost this test can afford. These are the three numbers
/// `luks_format` pins so that provisioning does not depend on the machine doing it;
/// what they are set to is immaterial here, what matters is that formatting and
/// opening agree about the bytes they derive from.
const PBKDF_MEMORY_KIB: u32 = 32 * 1024;
const PBKDF_ITERATIONS: u32 = 4;
const PBKDF_PARALLEL: u32 = 1;

/// A container formatted from bytes with a line break in them is opened by those bytes.
///
/// cryptsetup has two readers for a secret on stdin. A key file -- `--key-file -`, and
/// luksFormat's positional `<key file>` -- is read to end of file. A passphrase -- what
/// `open` reads when handed a bare `-` -- stops at the first newline, as a prompt would.
/// `luks_format` used the first and `luks_test_passphrase` and `luks_open` the second,
/// so a passphrase with a line break in it sealed a container whose own bytes could not
/// open it. Measured with cryptsetup 2.7.0 before the change, formatting from
/// `printf 'first line\nsecond line'`:
///
/// ```text
/// cryptsetup open --header hdr --test-passphrase data -             -> exit 2
///   No key available with this passphrase.
/// cryptsetup open --header hdr --test-passphrase data --key-file -  -> exit 0
/// ```
///
/// Put the bare `-` back in `luks_test_passphrase` and the first assertion below fails
/// with "cryptsetup refused the bytes it was formatted with".
#[test]
fn a_passphrase_with_a_line_break_opens_what_it_formatted() {
    if skip_unless_required() {
        return;
    }
    let scratch = Scratch::new("line-break");
    let header = scratch.path("line-break.hdr");
    let data = scratch.path("line-break.img");
    sparse_file(&header, LUKS2_HEADER_SIZE as u64);
    sparse_file(&data, 48 * 1024 * 1024);

    // Not a typo for two passphrases: one `&[u8]`, with 0x0a in the middle of it, which
    // is what a passphrase file with a Windows line ending, or a JSON string with an
    // escaped newline, hands the layer below.
    let passphrase: &[u8] = b"first line\nsecond line";

    let mut sys = Sys::new(Live);
    sys.luks_format(
        &header,
        &data,
        passphrase,
        PBKDF_MEMORY_KIB,
        PBKDF_ITERATIONS,
        PBKDF_PARALLEL,
        None,
    )
    .expect("luksFormat on a detached header over a plain file");

    let opens = sys
        .luks_test_passphrase(&header, &data, passphrase)
        .expect("cryptsetup ran");
    assert!(
        opens,
        "cryptsetup refused the bytes it was formatted with: luks_format handed them \
         over as a key file, read to the end, and luks_test_passphrase is handing them \
         over as a passphrase, read to the first newline"
    );

    // The controls. The first line alone is not the passphrase -- so luksFormat took
    // every byte, not just the first line, and a test that passed because both sides
    // stopped at the newline would fail here. And bytes that share nothing with the
    // passphrase are still refused, so the positive above is not cryptsetup saying yes
    // to everything.
    let first_line_only = sys
        .luks_test_passphrase(&header, &data, b"first line")
        .expect("cryptsetup ran");
    assert!(
        !first_line_only,
        "the first line alone opened the container, so luksFormat stopped reading at \
         the newline and the container was never sealed under the whole passphrase"
    );
    let unrelated = sys
        .luks_test_passphrase(&header, &data, b"nothing like it")
        .expect("cryptsetup ran");
    assert!(!unrelated, "an unrelated passphrase opened the container");
}

/// A passphrase with no line break in it, which is every passphrase the tools accept
/// today, still round-trips. The change above must not have cost the ordinary case.
#[test]
fn an_ordinary_passphrase_still_opens_what_it_formatted() {
    if skip_unless_required() {
        return;
    }
    let scratch = Scratch::new("ordinary");
    let header = scratch.path("ordinary.hdr");
    let data = scratch.path("ordinary.img");
    sparse_file(&header, LUKS2_HEADER_SIZE as u64);
    sparse_file(&data, 48 * 1024 * 1024);
    let passphrase: &[u8] = b"correct horse battery staple";

    let mut sys = Sys::new(Live);
    sys.luks_format(
        &header,
        &data,
        passphrase,
        PBKDF_MEMORY_KIB,
        PBKDF_ITERATIONS,
        PBKDF_PARALLEL,
        None,
    )
    .expect("luksFormat");
    assert!(sys
        .luks_test_passphrase(&header, &data, passphrase)
        .expect("cryptsetup ran"));
    // A trailing newline is part of the passphrase now, on both sides, rather than
    // something one side strips and the other keeps. The callers that read a line
    // strip it before the bytes get here; this pins that the layer below does not do
    // so on its own, so the two cannot disagree about who did.
    assert!(!sys
        .luks_test_passphrase(&header, &data, b"correct horse battery staple\n")
        .expect("cryptsetup ran"));
}

/// What `luksDump` shows of a header that could tell one apart from another: its
/// epoch, and the numbers of the keyslots it holds.
fn shape(header: &Path) -> (String, Vec<u32>) {
    let out = Command::new("cryptsetup")
        .args(["luksDump"])
        .arg(header)
        .output()
        .expect("luksDump ran");
    assert!(out.status.success(), "luksDump {}", header.display());
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let epoch = text
        .lines()
        .find_map(|l| l.strip_prefix("Epoch:"))
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    let keyslots = text
        .lines()
        .filter_map(|l| l.trim().strip_suffix(": luks2"))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    (epoch, keyslots)
}

/// The volume key a header unwraps with a passphrase.
fn volume_key(header: &Path, data: &Path, passphrase: &[u8], out: &Path) -> Vec<u8> {
    use std::io::Write;
    let mut child = Command::new("cryptsetup")
        .args(["luksDump", "--dump-volume-key", "--volume-key-file"])
        .arg(out)
        .arg("--header")
        .arg(header)
        .arg(data)
        .args(["--key-file", "-", "--batch-mode"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("cryptsetup ran");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(passphrase)
        .expect("passphrase written");
    assert!(
        child.wait().expect("waited").success(),
        "the volume key was not dumped"
    );
    std::fs::read(out).expect("the dumped key")
}

/// A second passphrase gets a header of its own, formatted from the volume key the
/// first one was, and neither header can be told from a lone container's.
///
/// This is how provisioning gives a container a duress or read-only passphrase. It
/// used to add a keyslot and then kill the other one in each copy of the header, which
/// left epoch 5 in both copies and the second passphrase alone in keyslot 1 -- so
/// luksDump of either told its holder that a second passphrase existed, against a
/// lone container's epoch 3 and keyslot 0. Measured with cryptsetup 2.7.0.
///
/// Put `luksAddKey` and the two `luksKillSlot`s back and the shape assertions fail.
#[test]
fn two_headers_from_one_volume_key_open_one_volume_and_look_like_any_other() {
    if skip_unless_required() {
        return;
    }
    let scratch = Scratch::new("two-headers");
    let own = scratch.path("own.hdr");
    let second = scratch.path("second.hdr");
    let lone = scratch.path("lone.hdr");
    let data = scratch.path("data.img");
    let key = scratch.path("volume.key");
    for h in [&own, &second, &lone] {
        sparse_file(h, LUKS2_HEADER_SIZE as u64);
    }
    sparse_file(&data, 48 * 1024 * 1024);
    std::fs::write(&key, [0x5au8; 64]).expect("volume key");

    let mut sys = Sys::new(Live);
    for (header, passphrase, from) in [
        (&own, &b"cover"[..], Some(key.as_path())),
        (&second, &b"panic"[..], Some(key.as_path())),
        (&lone, &b"solo"[..], None),
    ] {
        sys.luks_format(
            header,
            &data,
            passphrase,
            PBKDF_MEMORY_KIB,
            PBKDF_ITERATIONS,
            PBKDF_PARALLEL,
            from,
        )
        .expect("luksFormat");
    }

    // Each opens with its own passphrase and not the other's.
    for (header, mine, theirs) in [(&own, b"cover", b"panic"), (&second, b"panic", b"cover")] {
        assert!(sys.luks_test_passphrase(header, &data, mine).expect("ran"));
        assert!(!sys
            .luks_test_passphrase(header, &data, theirs)
            .expect("ran"));
    }
    // Both unwrap the key they were given, so both open the same volume.
    assert_eq!(
        volume_key(&own, &data, b"cover", &scratch.path("own.key")),
        vec![0x5au8; 64]
    );
    assert_eq!(
        volume_key(&second, &data, b"panic", &scratch.path("second.key")),
        vec![0x5au8; 64]
    );
    // And neither differs from a lone container's header in what luksDump shows.
    let alone = shape(&lone);
    assert_eq!(alone, ("3".to_string(), vec![0]), "a fresh header");
    assert_eq!(shape(&own), alone, "the first passphrase's header");
    assert_eq!(shape(&second), alone, "the second passphrase's header");
}
