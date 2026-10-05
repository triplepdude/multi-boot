//! End-to-end interoperability with real `cryptsetup`.
//!
//! The unit tests in `lib.rs` use a synthetic header fixture, which proves the vault's
//! own arithmetic but not that the thing we sealed is something `cryptsetup` will
//! actually accept back. This test closes that gap: it formats a genuine LUKS2
//! detached header, seals it, confirms the vault leaks no magic, recovers it by
//! probing, and then has `cryptsetup` unlock the data device using the recovered
//! header.
//!
//! The test skips itself when `cryptsetup` is unavailable rather than failing, so the
//! suite still runs on machines without it. Set `OUBLIETTE_REQUIRE_CRYPTSETUP=1` to turn a
//! missing binary into a failure; CI sets that so a skip cannot hide a regression.
//!
//! No privileges are needed: `cryptsetup --test-passphrase` verifies a passphrase
//! against a header without creating a device-mapper node, which is what makes this
//! runnable in an unprivileged container.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oubliette_vault::{
    create_vault, find_luks_magic, generate_vault_salt, probe, seal_slot, DataExtent, KdfParams,
    Keying, Role, Unlocker, LUKS2_CIPHER, LUKS2_HEADER_SIZE, LUKS2_KEYSLOTS_SIZE, LUKS2_KEY_BITS,
    LUKS2_METADATA_SIZE, LUKS2_USABLE_KEYSLOTS,
};

/// A distinct extent per slot, so a mis-binding would be visible.
fn extent_for(slot: usize) -> DataExtent {
    DataExtent::new(
        (slot as u64 + 1) * 4 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    )
    .expect("valid extent")
}

/// Read a header's LUKS2 UUID. Each `luksFormat` mints a fresh one, which gives us a
/// cheap, meaningful identity for "is this the header I sealed for this slot?".
fn luks_uuid(header_path: &Path) -> String {
    let out = Command::new("cryptsetup")
        .args([
            "luksUUID",
            "--header",
            header_path.to_str().expect("utf-8 path"),
        ])
        .arg(header_path)
        .output()
        .expect("run cryptsetup luksUUID");
    assert!(
        out.status.success(),
        "luksUUID failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Everything `luksDump` reports about a header, as text.
fn luks_dump(header_path: &Path) -> String {
    let out = Command::new("cryptsetup")
        .args([
            "luksDump",
            "--header",
            header_path.to_str().expect("utf-8 path"),
        ])
        .arg(header_path)
        .output()
        .expect("run cryptsetup luksDump");
    assert!(
        out.status.success(),
        "luksDump failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Cheap KDF: this test is about cryptsetup interop, not KDF cost.
fn fast_kdf() -> KdfParams {
    KdfParams {
        m_cost_kib: 32,
        t_cost: 1,
        p_cost: 1,
    }
}

/// Keying for the cheap test parameters.
fn keying(salt: &[u8]) -> Keying<'_> {
    Keying::new(salt, fast_kdf()).expect("valid salt")
}

/// Derive an unlocker with the cheap test parameters.
fn unlock(passphrase: &[u8], salt: &[u8]) -> Unlocker {
    Unlocker::derive(passphrase, keying(salt)).expect("derive")
}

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
        // Unique per test name; no randomness needed and none available in a
        // reproducible way here.
        let dir = std::env::temp_dir().join(format!("oubliette-vault-interop-{tag}"));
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

/// Run a cryptsetup subcommand, feeding the passphrase on stdin.
fn cryptsetup(args: &[&str], passphrase: &[u8]) -> std::process::Output {
    let mut child = Command::new("cryptsetup")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cryptsetup");
    child
        .stdin
        .as_mut()
        .expect("stdin is piped")
        .write_all(passphrase)
        .expect("write passphrase");
    child.wait_with_output().expect("wait for cryptsetup")
}

/// Format a LUKS2 container with a detached header and return the header bytes.
///
/// The header file is allocated at exactly [`LUKS2_HEADER_SIZE`] so that what we seal
/// is exactly what the vault's layout arithmetic expects.
fn make_real_header(header_path: &Path, data_path: &Path, passphrase: &[u8]) -> Vec<u8> {
    sparse_file(header_path, LUKS2_HEADER_SIZE as u64);
    sparse_file(data_path, 48 * 1024 * 1024);

    let meta_arg = format!("{}k", LUKS2_METADATA_SIZE / 1024);
    let keyslots_arg = format!("{}k", LUKS2_KEYSLOTS_SIZE / 1024);
    let key_bits_arg = LUKS2_KEY_BITS.to_string();
    let out = cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--header",
            header_path.to_str().expect("utf-8 path"),
            // The same cipher and key size the CLI pins, so this exercises the headers
            // we actually ship rather than whatever this host would have defaulted to.
            // The key size in particular decides the keyslot cost that the geometry
            // constants below are measured against.
            "--cipher",
            LUKS2_CIPHER,
            "--key-size",
            &key_bits_arg,
            "--luks2-metadata-size",
            &meta_arg,
            "--luks2-keyslots-size",
            &keyslots_arg,
            // Keep the LUKS2 keyslot KDF cheap so the test is fast. Production
            // defaults are set by the CLI, not here.
            "--pbkdf",
            "argon2id",
            "--pbkdf-memory",
            "32768",
            "--pbkdf-force-iterations",
            "4",
            "--batch-mode",
            data_path.to_str().expect("utf-8 path"),
            "-",
        ],
        passphrase,
    );
    assert!(
        out.status.success(),
        "luksFormat failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(header_path).expect("read formatted header")
}

fn unlocks(header_path: &Path, data_path: &Path, passphrase: &[u8]) -> bool {
    cryptsetup(
        &[
            "open",
            "--header",
            header_path.to_str().expect("utf-8 path"),
            "--test-passphrase",
            data_path.to_str().expect("utf-8 path"),
            "-",
        ],
        passphrase,
    )
    .status
    .success()
}

/// The full loop: real header in, sealed, probed back out, accepted by cryptsetup.
#[test]
fn real_luks2_header_survives_a_vault_round_trip() {
    if skip_unless_required() {
        return;
    }
    let scratch = Scratch::new("roundtrip");
    let hdr = scratch.path("real.hdr");
    let data = scratch.path("data.img");
    let passphrase = b"correct horse battery staple";

    let header = make_real_header(&hdr, &data, passphrase);
    assert_eq!(
        header.len(),
        LUKS2_HEADER_SIZE,
        "header file should be the size we allocated"
    );

    // Sanity: a real header really does carry both magics in the clear. If cryptsetup
    // ever stops doing this, the deniability assertion below becomes vacuous, so
    // assert it rather than assume it.
    let magic_offsets = find_luks_magic(&header);
    assert!(
        magic_offsets.contains(&0) && magic_offsets.contains(&16384),
        "expected LUKS magic at 0 and SKUL magic at 16384, found {magic_offsets:?}"
    );

    // Seal it into a vault, alongside slots that are nothing but random fill.
    let salt = generate_vault_salt();
    let mut vault = create_vault(4).expect("create vault");
    seal_slot(
        &mut vault,
        2,
        &unlock(passphrase, &salt),
        Role::Normal,
        &header,
        extent_for(2),
    )
    .expect("seal real header");

    // The claim the documentation makes.
    assert_eq!(
        find_luks_magic(&vault),
        Vec::<usize>::new(),
        "sealed vault leaked LUKS2 magic; the count-deniability claim is false"
    );

    // Recover by probing, exactly as the unlock path does.
    let found = probe(&vault, &unlock(passphrase, &salt))
        .expect("probe")
        .expect("passphrase should open a slot");
    assert_eq!(found.slot, 2);
    assert_eq!(found.role, Role::Normal);
    assert_eq!(
        &found.header[..],
        &header[..],
        "recovered header differs from the original"
    );
    assert_eq!(
        found.extent,
        extent_for(2),
        "recovered extent differs from the sealed one"
    );

    // The real test: hand the recovered bytes to cryptsetup as a detached header.
    let recovered = scratch.path("recovered.hdr");
    std::fs::write(&recovered, &found.header[..]).expect("write recovered header");
    assert!(
        unlocks(&recovered, &data, passphrase),
        "cryptsetup refused the header recovered from the vault"
    );
    assert!(
        !unlocks(&recovered, &data, b"wrong passphrase"),
        "cryptsetup accepted a wrong passphrase"
    );
}

/// Three passphrases, three containers, one vault — and each passphrase recovers the
/// header and extent belonging to *its* container. This is the property a single LUKS2
/// container cannot provide, because all of its keyslots unwrap the same volume key.
///
/// Note what this test deliberately does *not* assert. An earlier version checked that
/// a header recovered from one slot would refuse to unlock a different slot's data
/// file, and that assertion failed — correctly. `cryptsetup --test-passphrase` reads
/// only the header; it never looks at the data device, so it cannot distinguish a
/// correctly-paired header from a mismatched one. That is precisely why the extent is
/// sealed alongside the header, and why the real check here is attribution: each
/// passphrase must recover the exact header (by LUKS2 UUID) and the exact extent that
/// were sealed for it.
#[test]
fn three_roles_reach_three_distinct_containers() {
    if skip_unless_required() {
        return;
    }
    let scratch = Scratch::new("roles");
    let salt = generate_vault_salt();
    let mut vault = create_vault(8).expect("create vault");

    // (slot, passphrase, role) — slots deliberately non-contiguous.
    let entries: [(usize, &[u8], Role); 3] = [
        (5, b"real-volume-passphrase", Role::Normal),
        (1, b"decoy-volume-passphrase", Role::Decoy),
        (6, b"duress-volume-passphrase", Role::Duress),
    ];

    let mut built = Vec::new();
    for (slot, passphrase, role) in entries {
        let hdr = scratch.path(&format!("h{slot}.hdr"));
        let data = scratch.path(&format!("d{slot}.img"));
        let header = make_real_header(&hdr, &data, passphrase);
        let uuid = luks_uuid(&hdr);
        seal_slot(
            &mut vault,
            slot,
            &unlock(passphrase, &salt),
            role,
            &header,
            extent_for(slot),
        )
        .expect("seal header");
        built.push((slot, passphrase, role, data, uuid, header));
    }

    // Every container is distinct.
    let uuids: Vec<&String> = built.iter().map(|e| &e.4).collect();
    assert_eq!(
        uuids.len(),
        uuids
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        "luksFormat produced duplicate UUIDs; the attribution check below is vacuous"
    );

    assert_eq!(
        find_luks_magic(&vault),
        Vec::<usize>::new(),
        "vault holding three real headers leaked magic"
    );

    for (slot, passphrase, role, data, uuid, original) in &built {
        let found = probe(&vault, &unlock(passphrase, &salt))
            .expect("probe")
            .expect("passphrase should match a slot");
        assert_eq!(found.slot, *slot);
        assert_eq!(found.role, *role);
        assert_eq!(
            found.extent,
            extent_for(*slot),
            "slot {slot} recovered the wrong extent"
        );
        assert_eq!(
            &found.header[..],
            &original[..],
            "slot {slot} recovered the wrong header"
        );

        // Byte equality is the strong claim; UUID identity makes a failure legible,
        // and confirms cryptsetup agrees this is the header we created for this slot.
        let recovered = scratch.path(&format!("r{slot}.hdr"));
        std::fs::write(&recovered, &found.header[..]).expect("write header");
        assert_eq!(
            &luks_uuid(&recovered),
            uuid,
            "slot {slot} recovered another container's header"
        );
        assert!(
            unlocks(&recovered, data, passphrase),
            "slot {slot} failed to unlock"
        );
        assert!(
            !unlocks(&recovered, data, b"definitely-not-the-passphrase"),
            "slot {slot} accepted a wrong passphrase"
        );
    }
}

/// After scrubbing the duress slot, the duress passphrase opens nothing and the real
/// passphrase is untouched. This is what a `scrub` must actually accomplish at the
/// vault layer, independent of whether flash media honors the overwrite physically.
#[test]
fn scrubbing_a_slot_revokes_only_that_passphrase() {
    if skip_unless_required() {
        return;
    }
    let scratch = Scratch::new("scrub");
    let salt = generate_vault_salt();
    let mut vault = create_vault(4).expect("create vault");

    let keep_pass: &[u8] = b"keep-this-one";
    let kill_pass: &[u8] = b"revoke-this-one";

    let keep_hdr = scratch.path("keep.hdr");
    let keep_data = scratch.path("keep.img");
    let keep_header = make_real_header(&keep_hdr, &keep_data, keep_pass);
    seal_slot(
        &mut vault,
        0,
        &unlock(keep_pass, &salt),
        Role::Normal,
        &keep_header,
        extent_for(0),
    )
    .expect("seal keep");

    let kill_hdr = scratch.path("kill.hdr");
    let kill_data = scratch.path("kill.img");
    let kill_header = make_real_header(&kill_hdr, &kill_data, kill_pass);
    seal_slot(
        &mut vault,
        3,
        &unlock(kill_pass, &salt),
        Role::Duress,
        &kill_header,
        extent_for(3),
    )
    .expect("seal kill");

    assert!(probe(&vault, &unlock(kill_pass, &salt))
        .expect("probe")
        .is_some());

    oubliette_vault::scrub_slot(&mut vault, 3).expect("scrub");

    assert!(
        probe(&vault, &unlock(kill_pass, &salt))
            .expect("probe")
            .is_none(),
        "scrubbed slot still opens"
    );
    let still = probe(&vault, &unlock(keep_pass, &salt))
        .expect("probe")
        .expect("untouched slot must still open");
    let recovered = scratch.path("keep-recovered.hdr");
    std::fs::write(&recovered, &still.header[..]).expect("write header");
    assert!(
        unlocks(&recovered, &keep_data, keep_pass),
        "surviving container stopped unlocking"
    );
}

/// The advertised keyslot capacity must be real: a stick promises room for a
/// passphrase, a FIDO2 enrollment, a recovery key and spares, and
/// [`LUKS2_USABLE_KEYSLOTS`] is the number the documentation quotes.
#[test]
fn the_header_records_the_cipher_and_key_size_we_pinned() {
    if skip_unless_required() {
        return;
    }
    // Asserting the argument vector only proves we asked. This proves cryptsetup
    // agreed and wrote it down, which is the part a reader of docs/THREAT-MODEL.md is
    // being promised. It would also catch a cryptsetup that silently clamped the key
    // size -- which would change the keyslot cost and make LUKS2_USABLE_KEYSLOTS wrong.
    let scratch = Scratch::new("cipher");
    let hdr = scratch.path("cipher.hdr");
    let data = scratch.path("cipher.img");
    make_real_header(&hdr, &data, b"passphrase-1");

    let dump = luks_dump(&hdr);
    assert!(
        dump.contains(LUKS2_CIPHER),
        "header does not record {LUKS2_CIPHER}:\n{dump}"
    );
    assert!(
        dump.contains(&format!("{LUKS2_KEY_BITS} bits")),
        "header does not record a {LUKS2_KEY_BITS}-bit key:\n{dump}"
    );
}

#[test]
fn header_geometry_holds_the_advertised_keyslots() {
    if skip_unless_required() {
        return;
    }
    let scratch = Scratch::new("keyslots");
    let hdr = scratch.path("caps.hdr");
    let data = scratch.path("caps.img");
    let first: &[u8] = b"passphrase-1";
    make_real_header(&hdr, &data, first);

    let mut added = 1usize;
    for n in 2..=(LUKS2_USABLE_KEYSLOTS + 2) {
        let extra = format!("passphrase-{n}");
        // luksAddKey wants the existing passphrase, then the new one twice.
        let stdin = format!("passphrase-1\n{extra}\n{extra}");
        let out = cryptsetup(
            &[
                "luksAddKey",
                "--header",
                hdr.to_str().expect("utf-8 path"),
                "--pbkdf",
                "argon2id",
                "--pbkdf-memory",
                "32768",
                "--pbkdf-force-iterations",
                "4",
                "--batch-mode",
                data.to_str().expect("utf-8 path"),
            ],
            stdin.as_bytes(),
        );
        if out.status.success() {
            added += 1;
        } else {
            break;
        }
    }
    assert_eq!(
        added, LUKS2_USABLE_KEYSLOTS,
        "header geometry yields {added} keyslots but LUKS2_USABLE_KEYSLOTS says {LUKS2_USABLE_KEYSLOTS}"
    );
    assert_eq!(
        std::fs::metadata(&hdr).expect("stat header").len() as usize,
        LUKS2_HEADER_SIZE
    );
}
