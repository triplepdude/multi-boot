//! Provision and unlock a real stick, on a loop device, with real `cryptsetup`.
//!
//! The unit tests prove the arithmetic and the dry-run command vectors. This proves
//! the thing actually works: a GPT is written, filesystems are created, the
//! persistence partition is filled with random bytes, LUKS2 containers are formatted
//! through bounded loop devices, their headers are sealed into the vault, the vault is
//! written to the device — and then a passphrase typed against that device recovers
//! the right header and `cryptsetup` accepts it.
//!
//! Requires root (loop devices, `sgdisk`) and is skipped otherwise rather than failing.
//! Set `OUBLIETTE_REQUIRE_E2E=1` to make a skip an error, which CI does.
//!
//! `cryptsetup open` proper needs device-mapper, which is often absent in containers,
//! so the final check uses `--test-passphrase`: it validates the passphrase against
//! the recovered header without mapping anything.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use oubliette_cli::{device, disks, payload, provision, scratch, unlock};
use oubliette_manifest::{ContainerSpec, Recipe, RoleSpec};
use oubliette_sys::{Live, Sys};
use oubliette_vault::Role;
use zeroize::Zeroizing;

const MIB: u64 = 1024 * 1024;

/// Is `program` on PATH?
///
/// Looked up by walking PATH rather than by running it with `--version`: `mkfs.vfat`
/// and `mkfs.exfat` both exit non-zero for that, so a `--version` probe silently
/// skipped this entire test.
fn have(program: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(program);
        // Anything that exists and is a file will do; if it is not executable the
        // command will fail loudly later, which is the right place to find out.
        candidate.is_file()
    })
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

/// Can a container actually be mapped here?
///
/// Provisioning needs it: every container has a filesystem created inside it, and that
/// can only be written through the mapping. A container usually cannot, so this is a
/// skip rather than a failure -- the same judgement the rest of this file already makes
/// about root and the provisioning tools.
///
/// Opening `/dev/mapper/control` rather than grepping `/proc/devices`, which is the
/// same test `provision::check_device_mapper` makes and for the same reasons: the two
/// disagree in both directions, and a test that skipped on a different condition than
/// the code refuses on would either skip where provisioning works or run where it
/// cannot.
fn have_device_mapper() -> bool {
    use std::os::unix::fs::FileTypeExt;
    let is_node = std::fs::metadata("/dev/mapper/control")
        .map(|m| m.file_type().is_char_device())
        .unwrap_or(false);
    // Read-only and no create, exactly as provision::check_device_mapper does it: the
    // read-write form of this probe in shell creates the node, and a check that
    // fabricates the thing it is testing for is worse than no check.
    is_node
        && std::fs::OpenOptions::new()
            .read(true)
            .open("/dev/mapper/control")
            .is_ok()
}

/// Skip unless a loop device can be attached, without requiring device-mapper.
///
/// For the one test that refuses before anything is mapped. Gating it on
/// `have_device_mapper` too would have been gating it on something it does not use,
/// and the cost of that is not theoretical: it skipped on the machine it was written
/// on, so the assertion inside it had never once run.
fn skip_without_a_loop_device() -> bool {
    let reason = if !is_root() {
        Some("not root".to_string())
    } else if !have("losetup") {
        Some("losetup is not installed".to_string())
    } else if !have("sgdisk") {
        Some("sgdisk is not installed".to_string())
    } else {
        None
    };
    match reason {
        None => false,
        Some(r) => {
            if std::env::var("OUBLIETTE_REQUIRE_E2E").as_deref() == Ok("1") {
                panic!("OUBLIETTE_REQUIRE_E2E=1 but cannot run: {r}");
            }
            eprintln!("skipping: {r}");
            true
        }
    }
}

fn skip() -> bool {
    let missing: Vec<&str> = [
        "cryptsetup",
        "sgdisk",
        "mkfs.vfat",
        "mkfs.exfat",
        "mkfs.ext4",
        "losetup",
    ]
    .into_iter()
    .filter(|p| !have(p))
    .collect();
    let reason = if !is_root() {
        Some("not root".to_string())
    } else if !missing.is_empty() {
        Some(format!("missing tools: {missing:?}"))
    } else if !have_device_mapper() {
        Some("device-mapper is not usable (/dev/mapper/control cannot be opened)".to_string())
    } else {
        None
    };
    match reason {
        None => false,
        Some(r) => {
            if std::env::var("OUBLIETTE_REQUIRE_E2E").as_deref() == Ok("1") {
                panic!("OUBLIETTE_REQUIRE_E2E=1 but cannot run: {r}");
            }
            eprintln!("skipping end-to-end test: {r}");
            true
        }
    }
}

/// A loop device over a sparse image, with partition scanning, detached on drop.
struct LoopDevice {
    path: PathBuf,
    image: PathBuf,
}

impl LoopDevice {
    fn new(tag: &str, bytes: u64) -> Self {
        Self::attach(tag, bytes, &[])
    }

    /// As [`LoopDevice::new`], with the kernel told to present `sector` bytes per
    /// logical sector instead of the 512 a loop device defaults to.
    ///
    /// `losetup --sector-size`, which is `LOOP_SET_BLOCK_SIZE` underneath: from then
    /// on sysfs reports that size in `queue/logical_block_size`, and `sgdisk`, `mkfs`
    /// and the kernel's own partition scan all address the device in it. That is what
    /// a 4Kn stick looks like to every program that asks, on a host that has none.
    fn with_sector_size(tag: &str, bytes: u64, sector: u64) -> Self {
        let sector = sector.to_string();
        Self::attach(tag, bytes, &["--sector-size", &sector])
    }

    fn attach(tag: &str, bytes: u64, extra: &[&str]) -> Self {
        let image = std::env::temp_dir().join(format!("oubliette-e2e-{tag}.img"));
        let f = std::fs::File::create(&image).expect("create image");
        f.set_len(bytes).expect("size image");
        drop(f);

        let out = Command::new("losetup")
            .args(["--find", "--show", "--partscan"])
            .args(extra)
            .arg(&image)
            .output()
            .expect("run losetup");
        assert!(
            out.status.success(),
            "losetup failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim().to_string());
        assert!(
            path.exists(),
            "losetup returned {path:?} which does not exist"
        );
        // Let the attach's own uevents finish before the test touches the device. See
        // `settle`.
        settle();
        Self { path, image }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Re-read the partition table so the `pN` nodes appear after partitioning.
    ///
    /// `partx`, delete then add, and no settle -- the same two calls as
    /// `Sys::reread_partition_table`, for the reasons given there and on `DeviceClaim`:
    /// this runs right after a provisioning run whose claim the result still holds,
    /// udevd cannot handle the disk's events while it does, and a settle only spends
    /// its timeout. It used to run `partprobe`, whose own internal `udevadm settle` has
    /// no timeout, and that cost each test here two minutes the moment the claim
    /// outlived the run. The nodes are the kernel's and are there when the ioctls
    /// return; the short sleep is for the loop driver's own bookkeeping.
    fn rescan(&self) {
        let _ = Command::new("partx")
            .args(["--delete", "--nr", "1-128"])
            .arg(&self.path)
            .status();
        let _ = Command::new("partx").arg("--add").arg(&self.path).status();
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

/// Wait for udev to finish with whatever was just done to a device.
///
/// Attaching and detaching a loop device both queue uevents, and a udev worker holds a
/// shared `flock` on the whole disk for as long as it is processing one. These tests
/// attach and detach back to back, and `losetup --find` hands back the lowest free
/// number -- the same node, with the same inode, that the previous test just gave up.
///
/// Without draining the queue in between, the next test's claim raced the previous
/// test's teardown. That is not a guess: in both red CI runs every failure landed
/// within ten milliseconds of the preceding test's final line, and every test that got
/// past its claim then ran for minutes and passed. `rescan` was the only thing here
/// that settled, and it runs mid-test, before the detach.
///
/// The provisioner waits such a holder out on its own now, so this is not what makes
/// the suite correct -- it is what keeps it from spending that wait, and from timing
/// udev instead of testing provisioning. Best effort, like `partprobe` above: a host
/// without `udevadm` is one where there is nothing to settle.
fn settle() {
    // With a bound, like the provisioner's own: `udevadm settle` defaults to two
    // minutes, and a suite that can spend two minutes per teardown on a hung udev rule
    // is a suite that reads as hung. Ten seconds is far more than draining a handful of
    // block events needs, and anything longer than that is not going to help.
    let _ = Command::new("udevadm")
        .arg("settle")
        .arg("--timeout=10")
        .status();
}

impl Drop for LoopDevice {
    fn drop(&mut self) {
        let _ = Command::new("losetup")
            .arg("--detach")
            .arg(&self.path)
            .status();
        // Before the number is recycled by the next test. See `settle`.
        settle();
        let _ = std::fs::remove_file(&self.image);
    }
}

/// The inode of a device node: what changes when devtmpfs makes the node anew.
fn inode_of(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .ino()
}

fn recipe(device_bytes: u64) -> Recipe {
    let mut r = Recipe::new("e2e", device_bytes);
    // Cheap vault KDF: this test is about the plumbing, not KDF cost.
    r.kdf = oubliette_vault::KdfParams {
        m_cost_kib: 1024,
        t_cost: 1,
        p_cost: 1,
    }
    .into();
    r.vault_slots = 4;
    r.layout.esp_bytes = 64 * MIB;
    // A real stick gets a freshly generated salt; fix it here so the test is
    // deterministic and the same recipe reproduces the same vault layout.
    r.vault_salt = Some(hex::encode(oubliette_vault::generate_vault_salt()));
    r.containers = vec![
        ContainerSpec {
            name: "work".into(),
            bytes: 64 * MIB,
            slot: 2,
            role: RoleSpec::Normal,
            opens: None,
        },
        ContainerSpec {
            name: "cover".into(),
            bytes: 64 * MIB,
            slot: 0,
            role: RoleSpec::Decoy,
            opens: None,
        },
        // The duress passphrase opens the decoy, which is the whole point of it: no
        // volume of its own, no extent, no size.
        ContainerSpec {
            name: "panic".into(),
            bytes: 0,
            slot: 3,
            role: RoleSpec::Duress,
            opens: Some("cover".into()),
        },
        // And the read-only passphrase opens the real volume, which is the whole point
        // of that one: the same bytes as `work`, mapped read-only, for a machine that
        // is not trusted to write. Also no volume of its own.
        ContainerSpec {
            name: "view".into(),
            bytes: 0,
            slot: 1,
            role: RoleSpec::ReadOnly,
            opens: Some("work".into()),
        },
    ];
    r
}

fn secrets() -> Vec<provision::ContainerSecret> {
    [
        ("work", "work-passphrase"),
        ("cover", "cover-passphrase"),
        ("panic", "panic-passphrase"),
        ("view", "view-passphrase"),
    ]
    .into_iter()
    .map(|(n, p)| provision::ContainerSecret {
        name: n.into(),
        passphrase: Zeroizing::new(p.as_bytes().to_vec()),
    })
    .collect()
}

fn provision_stick(loop_dev: &LoopDevice, r: &Recipe, tag: &str) -> provision::Provisioned {
    let scratch = scratch::Scratch::namespaced(tag).expect("scratch");
    // A stand-in for the statically linked unlock helper. Provisioning refuses without
    // one, because a stick whose persistence entries cannot unlock anything is not a
    // stick anyone should be handed. Enough of an ELF file to satisfy the check in
    // oubliette_boot::initramfs; nothing here executes it, and what these tests are
    // about is the medium -- the partition table, the containers, the vault and the ESP.
    let helper = scratch
        .put("fake-unlock", b"\x7fELF stand-in for the real helper")
        .expect("fake helper");
    let mut log = Vec::new();
    let out = {
        let mut say = |s: &str| log.push(s.to_string());
        let mut opts = provision::Options {
            overwrite_installer: false,
            device: loop_dev.path().to_path_buf(),
            secrets: secrets(),
            // Keep the LUKS2 keyslot KDF cheap too, or three containers take minutes.
            keyslot_cost: provision::KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut say,
            fill_persistence: true,
            on_first_write: None,
            unlock_helper: Some(helper.path().to_path_buf()),
        };
        let mut sys = Sys::new(Live);
        // Partition nodes have to exist before mkfs; provisioning creates the table
        // first, so rescan between. Provisioning does the whole sequence in one call,
        // so prime the nodes by partitioning once via the planner's own commands.
        let res = provision::run(&mut sys, r, &mut opts);
        match res {
            Ok(o) => o,
            Err(e) => panic!("provisioning failed: {e}\nlog:\n{}", log.join("\n")),
        }
    };
    drop(helper);
    loop_dev.rescan();
    out
}

#[test]
fn a_run_refuses_a_device_another_run_already_holds() {
    /* Provisioning takes an exclusive claim on the device and holds it for the whole
     * run. Nothing in this workspace locked anything before, so two runs against one
     * disk both proceeded -- each rewriting the partition table and formatting over
     * the other's work. The kernel intervenes only once one of them has mounted
     * something, which is after both have already repartitioned and formatted.
     *
     * This is the one test that covers the call site rather than the lock. The unit
     * tests in device.rs prove `claim` excludes a second caller and releases on drop;
     * dropping the guard immediately at the call site left every one of them passing,
     * because none of them went through `run`. So this holds the claim first and
     * asserts `run` refuses -- which can only be true if `run` takes one too, and
     * takes it before it writes anything. Both of those were checked by breaking them:
     * removing the claim, and moving it below `wipe_partition_table`, each fail here.
     *
     * What this does NOT establish is that `run` *holds* the claim for its duration
     * rather than dropping it on the spot. Replacing the binding with
     * `drop(claim(..)?)` leaves this test passing, because the claim is already held
     * from out here and `run` is refused either way. Proving it would take a second
     * run starting while a first is genuinely in flight -- minutes of provisioning and
     * a thread -- and the property itself rests on one `let` binding plus Rust's drop
     * order, with `a_second_run_cannot_claim_a_device_the_first_holds` covering the
     * release semantics in isolation. Written down rather than papered over, because a
     * mutation that survives and is not mentioned reads as one nobody tried.
     */
    // Not `skip()`: this refuses before anything is mapped, so device-mapper is not
    // one of its requirements and gating on it only hid the test.
    //
    // This case takes about ten seconds, on purpose and not because anything is stuck:
    // a claim waits that long for a competing holder to let go before reporting the
    // device busy, because the system's own device manager takes a shared lock on a
    // disk while it processes an event and refusing instantly blamed this tool for it.
    // The holder here never lets go, so the wait runs its course. See `CLAIM_WAIT`.
    if skip_without_a_loop_device() {
        return;
    }
    let r = recipe(1024 * MIB);
    let loop_dev = LoopDevice::new("claimed", 1024 * MIB);

    // What the first run holds for its whole duration.
    let held = oubliette_cli::device::claim(loop_dev.path()).expect("claim the device");

    // The first 4 MiB: the partition table and everything before the first partition,
    // which is what a run touches first. Reading the whole gigabyte twice to say the
    // same thing would be slower for no more certainty.
    //
    // Filled with something first. The image is sparse, so it reads as zeros, and the
    // first thing a run does to a device -- `sgdisk --zap-all` -- writes zeros: a run
    // that zapped the table before it was refused left these bytes exactly as they
    // were, and this test passed with the claim moved below the wipe, which is the one
    // thing it is here to catch.
    const HEAD: usize = 4 * 1024 * 1024;
    let seed: Vec<u8> = (0..HEAD).map(|i| (i % 251) as u8 | 0x80).collect();
    oubliette_cli::device::write_at(loop_dev.path(), 0, &seed).expect("seed the head");
    let before = oubliette_cli::device::read_at(loop_dev.path(), 0, HEAD).expect("read before");
    assert!(before == seed, "the seed did not reach the device");

    let scratch = scratch::Scratch::namespaced("e2e-claimed").expect("scratch");
    let helper = scratch
        .put("fake-unlock", b"\x7fELF stand-in for the real helper")
        .expect("fake helper");
    let mut log = Vec::new();
    let mut say = |s: &str| log.push(s.to_string());
    let mut opts = provision::Options {
        overwrite_installer: false,
        device: loop_dev.path().to_path_buf(),
        secrets: secrets(),
        keyslot_cost: provision::KeyslotCost {
            memory_kib: 32768,
            iterations: 4,
            parallel: 1,
        },
        scratch: &scratch,
        progress: &mut say,
        fill_persistence: false,
        on_first_write: None,
        unlock_helper: Some(helper.path().to_path_buf()),
    };
    let mut sys = Sys::new(Live);
    let why = provision::run(&mut sys, &r, &mut opts)
        .expect_err("a device another run holds must be refused");
    let said = why.to_string();
    assert!(
        said.contains("another oubliette run"),
        "refused for the wrong reason: {said}"
    );

    // And refused before writing: the image is byte for byte what it was. This is the
    // half that says the claim is taken early rather than somewhere after the
    // partition table has gone.
    let after = oubliette_cli::device::read_at(loop_dev.path(), 0, HEAD).expect("read after");
    assert!(before == after, "a refused run wrote to the device anyway");

    // Released with the guard, so the device is usable again afterwards.
    drop(held);
    oubliette_cli::device::claim(loop_dev.path()).expect("claimable once released");
}

#[test]
fn provisions_a_stick_and_unlocks_every_role() {
    if skip() {
        return;
    }
    // 1 GiB is enough for a 64 MiB ESP, a payload above the 256 MiB minimum, and a
    // persistence partition holding a 4-slot vault plus three 64 MiB containers.
    let loop_dev = LoopDevice::new("roles", 1024 * MIB);
    let r = recipe(1024 * MIB);

    let provisioned = provision_stick(&loop_dev, &r, "e2e-roles");

    // The run hands its device claim out in the result rather than releasing it.
    // Released, the close of the written-to disk makes udevd re-read the partition
    // table, and the partition nodes vanish for a moment -- which the installer's mount
    // of the payload, issued right after the run, lost a race to (see
    // `Provisioned::claim`). So while this result lives, a second claim must be refused
    // -- after the claim's own ten-second wait for a udev holder, which is what the
    // time this takes is -- and once the result is dropped, at the end of this test,
    // granted. Mutation: a `run` that drops the claim before returning makes the first
    // of those two claims succeed.
    //
    // First, the consequence itself, measured where udev runs. udevd answers the close
    // of a disk that was open for writing by re-reading its partition table, which
    // tears every partition device down and creates it again -- devtmpfs unlinks the
    // node and makes a new one, so its inode changes. The trigger is provoked here on
    // purpose: open the whole disk for writing and close it, which is to udev exactly
    // what dropping the claim was. While the result holds the claim, udevd's
    // non-blocking lock on the disk fails and it leaves the table alone, so two seconds
    // later -- far longer than udevd takes to react -- the first partition is the same
    // device it was. Without the claim it is not: a `run` that drops its claim fails
    // here before it fails the two assertions below, with the partition re-created
    // under us, which is the installer's lost mount in miniature. On a host with no
    // udevd this holds trivially; the machine suite and GitHub's runner are where it
    // means something.
    //
    // udev's backlog first. A re-read is refused with EBUSY while any partition is
    // open, and udev opens each partition to probe it after a re-read -- including the
    // one a `run` that dropped its claim provoked on its own, a moment before this.
    // Measured on GitHub's runner: without the settle, the mutant's own re-read was
    // still being probed when the trigger below fired, the second re-read was refused,
    // and this assertion passed on the very code it is meant to catch. Under the claim
    // the queue cannot drain and the settle spends its ten seconds; that is the cost
    // of a measurement that means the same thing on both sides of the fix.
    settle();
    let first_partition = provision::partition_path(loop_dev.path(), 1);
    let inode_before = inode_of(&first_partition);
    drop(
        std::fs::OpenOptions::new()
            .write(true)
            .open(loop_dev.path())
            .expect("open the disk for writing"),
    );
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(
        inode_of(&first_partition),
        inode_before,
        "the partition devices were re-created while the provisioning result still held \
         the claim: udev re-read the table under us"
    );
    assert!(
        provisioned.claim.is_some(),
        "a live run returned no device claim"
    );
    assert!(
        device::claim(loop_dev.path()).is_err(),
        "the device could be claimed while the provisioning result still held it"
    );

    let layout = &provisioned.layout;
    let persistence_dev = provision::partition_path(loop_dev.path(), layout.persistence().number);

    // The partition table really was written.
    let out = Command::new("sgdisk")
        .arg("-p")
        .arg(loop_dev.path())
        .output()
        .expect("sgdisk");
    let table = String::from_utf8_lossy(&out.stdout);
    assert!(table.contains("EF00"), "no ESP in the table:\n{table}");
    assert!(
        table.contains("oubliette-persistence"),
        "no persistence partition:\n{table}"
    );

    // The vault on the device matches what provisioning built, and announces nothing.
    let on_device =
        device::read_at(&persistence_dev, 0, provisioned.vault.len()).expect("read the vault back");
    // Not `assert_eq!`, which would print both 16 MiB vaults on failure.
    assert!(
        on_device == provisioned.vault,
        "the vault on the device differs from the plan"
    );
    assert!(
        oubliette_vault::find_luks_magic(&on_device).is_empty(),
        "the vault on the device leaks LUKS2 magic"
    );

    // Space past the containers is random, not zeroes: the fill really covered it.
    let tail_offset = layout.persistence().bytes - 4096;
    let tail = device::read_at(&persistence_dev, tail_offset, 4096).expect("read tail");
    let zeros = tail.iter().filter(|&&b| b == 0).count();
    assert!(
        zeros < 100,
        "{zeros}/4096 zero bytes at the end of persistence; fill missed it"
    );

    // Now unlock each role and check the right thing happens.
    let manifest = r.public_manifest().expect("public manifest");
    let scratch = scratch::Scratch::namespaced("e2e-roles-verify").expect("scratch");

    for (pass, want_role, want_container) in [
        ("work-passphrase", Role::Normal, "work"),
        // Sealed as an ordinary volume: see RoleSpec::sealed_as.
        ("cover-passphrase", Role::Normal, "cover"),
        // The role this test's name has always claimed to cover and did not. A
        // `read-only` entry used to be an ordinary container with an extent of its own,
        // so this row would have recovered an empty volume rather than `work`.
        ("view-passphrase", Role::ReadOnly, "work"),
    ] {
        let vault = unlock::read_vault(&persistence_dev, &manifest).expect("read vault");
        let salt = manifest.salt_bytes().expect("salt");
        let keying = oubliette_vault::Keying::new(&salt, manifest.kdf_params()).expect("keying");
        let unlocker = oubliette_vault::Unlocker::derive(pass.as_bytes(), keying).expect("derive");
        let found = oubliette_vault::probe_all(&vault, &unlocker)
            .expect("probe")
            .expect("passphrase should open a slot");

        assert_eq!(found.role, want_role, "{pass} opened the wrong role");
        let expected = layout.container(want_container).expect("planned container");
        assert_eq!(
            found.extent, expected.extent,
            "{pass} recovered the wrong extent"
        );

        // The recovered header must be one cryptsetup accepts for that extent.
        let header = scratch.put("e2e.hdr", &found.header).expect("write header");

        // And one that looks like any other: a fresh header, keyslot 0, epoch 3,
        // whether or not its volume has a second passphrase. The decoy's and the
        // read-only passphrase's headers were copies of a two-keyslot header with the
        // other keyslot killed, and luksDump showed epoch 5 in both and the second
        // passphrase alone in keyslot 1 -- evidence, to whoever held either, that a
        // second passphrase existed.
        assert_eq!(
            luks_shape(header.path()),
            ("3".to_string(), vec![0]),
            "the header {pass} recovers does not look like a lone container's"
        );
        let mut sys = Sys::new(Live);
        let bounded = sys
            .loop_attach(
                &persistence_dev,
                found.extent.offset,
                found.extent.length,
                true,
            )
            .expect("attach the container");
        let ok = sys
            .luks_test_passphrase(header.path(), &bounded, pass.as_bytes())
            .expect("test passphrase");
        let wrong = sys
            .luks_test_passphrase(header.path(), &bounded, b"not-the-passphrase")
            .expect("test passphrase");
        sys.loop_detach(&bounded).expect("detach");

        assert!(
            ok,
            "cryptsetup rejected the header recovered for {want_container}"
        );
        assert!(
            !wrong,
            "cryptsetup accepted a wrong passphrase for {want_container}"
        );
    }

    // The two passphrases for the real volume recover *different* headers, each
    // formatted for its own passphrase from the volume's one key. That is what makes a
    // second passphrase deniable: an examiner who extracts either and runs `luksDump`
    // on it sees a volume with one passphrase, not evidence that another exists.
    // Checked by having cryptsetup reject each passphrase against the other's header,
    // the shape of each having been checked above.
    {
        let vault = unlock::read_vault(&persistence_dev, &manifest).expect("read vault");
        let salt = manifest.salt_bytes().expect("salt");
        let keying = oubliette_vault::Keying::new(&salt, manifest.kdf_params()).expect("keying");
        let recover = |pass: &str| {
            let unlocker =
                oubliette_vault::Unlocker::derive(pass.as_bytes(), keying).expect("derive");
            oubliette_vault::probe_all(&vault, &unlocker)
                .expect("probe")
                .expect("passphrase should open a slot")
        };
        let rw = recover("work-passphrase");
        let ro = recover("view-passphrase");
        assert_eq!(
            rw.extent, ro.extent,
            "the two passphrases must open the same volume"
        );
        // Not `assert_ne!`, which would print both headers, megabytes each, on failure.
        assert!(
            rw.header != ro.header,
            "both slots sealed the same header, so each copy names both passphrases"
        );

        let mut sys = Sys::new(Live);
        let bounded = sys
            .loop_attach(&persistence_dev, rw.extent.offset, rw.extent.length, true)
            .expect("attach the container");
        for (whose, header, own, other) in [
            (
                "the read-write copy",
                &rw.header,
                "work-passphrase",
                "view-passphrase",
            ),
            (
                "the read-only copy",
                &ro.header,
                "view-passphrase",
                "work-passphrase",
            ),
        ] {
            let file = scratch.put("e2e-split.hdr", header).expect("write header");
            let takes_own = sys
                .luks_test_passphrase(file.path(), &bounded, own.as_bytes())
                .expect("test passphrase");
            let takes_other = sys
                .luks_test_passphrase(file.path(), &bounded, other.as_bytes())
                .expect("test passphrase");
            assert!(takes_own, "{whose} rejected {own}");
            assert!(
                !takes_other,
                "{whose} also accepts {other}, so it names both"
            );
        }
        sys.loop_detach(&bounded).expect("detach");
    }

    // An unrelated passphrase opens nothing.
    let vault = unlock::read_vault(&persistence_dev, &manifest).expect("read vault");
    let salt = manifest.salt_bytes().expect("salt");
    let keying = oubliette_vault::Keying::new(&salt, manifest.kdf_params()).expect("keying");
    assert!(
        oubliette_vault::probe_all(
            &vault,
            &oubliette_vault::Unlocker::derive(b"wrong-entirely", keying).expect("derive")
        )
        .expect("probe")
        .is_none(),
        "an unrelated passphrase opened a slot"
    );

    // And the claim goes with the result, so the device is usable again.
    drop(provisioned);
    device::claim(loop_dev.path()).expect("the device is claimable once the result is dropped");

    // Reading the payload leaves the table alone. `status` and `unlock` read the
    // stick's manifest through the payload mount, which claims the disk; `unlock` then
    // opens the persistence partition at once to read the vault. The mount's claim was
    // the read-write one for a while, and its release is the close-after-write udevd
    // answers by re-reading the table -- deleting and re-creating the very partition
    // `unlock` was about to open. So: a payload mount and its release, a pause far
    // longer than udevd takes to react, and the first partition must be the same
    // device it was. The read-write claim just taken and dropped above starts a
    // re-read of its own, so that one is let finish before the baseline is read.
    //
    // Mutation: `PayloadMount::open` taking `device::claim` again re-creates the
    // partitions here, where udevd runs (the device-mapper machine), and fails this.
    // Where nothing can mount exFAT the check is skipped, unless
    // OUBLIETTE_REQUIRE_EXFAT=1 says it must not be.
    if payload::exfat_mount_method().is_none() {
        if std::env::var("OUBLIETTE_REQUIRE_EXFAT").as_deref() == Ok("1") {
            panic!("OUBLIETTE_REQUIRE_EXFAT=1 but nothing here can mount exFAT");
        }
        eprintln!("skipping the payload-mount check: nothing here can mount exFAT");
        return;
    }
    std::thread::sleep(std::time::Duration::from_secs(2));
    settle();
    let first_partition = provision::partition_path(loop_dev.path(), 1);
    let before = inode_of(&first_partition);
    let mount_scratch = scratch::Scratch::namespaced("e2e-roles-payload").expect("scratch");
    let mount = payload::PayloadMount::open(loop_dev.path(), mount_scratch.dir())
        .expect("mount the payload the way status and unlock do");
    mount.release().expect("unmount the payload");
    std::thread::sleep(std::time::Duration::from_secs(2));
    settle();
    assert_eq!(
        inode_of(&first_partition),
        before,
        "reading the payload made udev re-read the partition table: the payload mount's \
         claim was released as a close-after-write"
    );
}

/// The boot chain really lands on the ESP: a GRUB binary built from source at the
/// firmware's fallback path, and a parseable config where the binary's prefix says.
#[test]
fn provisioning_installs_a_bootable_esp() {
    if skip() {
        return;
    }
    if !have("grub-mkimage") || !have("mcopy") || !have("mdir") {
        if std::env::var("OUBLIETTE_REQUIRE_E2E").as_deref() == Ok("1") {
            panic!("OUBLIETTE_REQUIRE_E2E=1 but grub-mkimage or mtools is missing");
        }
        eprintln!("skipping: grub-mkimage or mtools not installed");
        return;
    }

    let loop_dev = LoopDevice::new("esp", 1024 * MIB);
    let mut r = recipe(1024 * MIB);
    // One cataloged image, so the menu has an entry to generate.
    r.isos = vec![oubliette_manifest::IsoEntry {
        path: "fedora.iso".into(),
        bytes: 1024,
        sha256: "d".repeat(64),
        recipe: oubliette_manifest::BootRecipe::Dracut,
        volume_id: Some("Fedora-WS-Live-43".into()),
        has_loopback_cfg: false,
        label: Some("Fedora 43".into()),
        extra_cmdline: None,
    }];

    let provisioned = provision_stick(&loop_dev, &r, "e2e-esp");
    let esp = provision::partition_path(loop_dev.path(), provisioned.layout.esp().number);

    // mtools needs to be told not to fuss about a loop device's geometry.
    let mdir = |path: &str| -> String {
        let out = Command::new("mdir")
            .env("MTOOLS_SKIP_CHECK", "1")
            .args(["-i", esp.to_str().expect("utf-8"), "-/"])
            .arg(format!("::{path}"))
            .output()
            .expect("run mdir");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let listing = mdir("/EFI");
    assert!(
        listing.to_uppercase().contains("BOOTX64"),
        "no BOOTX64.EFI on the ESP. Firmware is only required to look for \
         /EFI/BOOT/BOOTX64.EFI on removable media.\n{listing}"
    );
    assert!(
        listing.to_lowercase().contains("grub.cfg") || !mdir("/EFI/oubliette").is_empty(),
        "no grub.cfg on the ESP:\n{listing}"
    );

    // The EFI binary must be a real PE image, not an empty or truncated file.
    let out = Command::new("mtype")
        .env("MTOOLS_SKIP_CHECK", "1")
        .args(["-i", esp.to_str().expect("utf-8")])
        .arg("::/EFI/BOOT/BOOTX64.EFI")
        .output()
        .expect("run mtype");
    assert!(out.status.success(), "could not read back BOOTX64.EFI");
    assert!(
        out.stdout.len() > 100_000,
        "BOOTX64.EFI is only {} bytes; grub-mkimage probably produced nothing useful",
        out.stdout.len()
    );
    assert_eq!(&out.stdout[..2], b"MZ", "BOOTX64.EFI is not a PE image");

    // And the config GRUB will load must parse, checked with GRUB's own parser.
    let cfg = Command::new("mtype")
        .env("MTOOLS_SKIP_CHECK", "1")
        .args(["-i", esp.to_str().expect("utf-8")])
        .arg("::/EFI/oubliette/grub.cfg")
        .output()
        .expect("run mtype");
    assert!(cfg.status.success(), "could not read back grub.cfg");
    let cfg_text = String::from_utf8_lossy(&cfg.stdout);
    assert!(
        cfg_text.contains("menuentry 'Fedora 43'"),
        "menu entry missing:\n{cfg_text}"
    );
    assert!(
        cfg_text.contains(&format!("--set=payload {}", provisioned.payload_uuid)),
        "the menu must search for the payload UUID provisioning reported:\n{cfg_text}"
    );

    // The initramfs archive that carries the unlock helper has to be on the ESP, at
    // exactly the path the generated menu names in its initrd line. If it is not, every
    // persistence entry refuses to boot -- deliberately, because dmsquash-live swallows
    // a failed overlay mount and the session then looks like working persistence until
    // the next boot throws the work away.
    let archive_path = oubliette_boot::initramfs::ARCHIVE_ESP_PATH;
    assert!(
        cfg_text.contains(&format!("($esp){archive_path}")),
        "the menu does not append the unlock archive to any initrd:\n{cfg_text}"
    );
    let img = Command::new("mtype")
        .env("MTOOLS_SKIP_CHECK", "1")
        .args(["-i", esp.to_str().expect("utf-8")])
        .arg(format!("::{archive_path}"))
        .output()
        .expect("run mtype");
    assert!(
        img.status.success(),
        "no {archive_path} on the ESP, so the persistence entries cannot unlock anything"
    );
    // `070701` is the newc magic the kernel's initramfs unpacker looks for, and the
    // helper's path has to appear as a filename inside it.
    assert_eq!(
        &img.stdout[..6],
        b"070701",
        "{archive_path} is not a newc cpio archive"
    );
    let bytes = img.stdout.clone();
    let needle = oubliette_boot::initramfs::HELPER_PATH.as_bytes();
    assert!(
        bytes.windows(needle.len()).any(|w| w == needle),
        "{archive_path} does not contain {}",
        oubliette_boot::initramfs::HELPER_PATH
    );

    if have("grub-script-check") {
        let dir = std::env::temp_dir().join("oubliette-e2e-esp-cfg");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("grub.cfg");
        std::fs::write(&path, cfg.stdout.as_slice()).expect("write");
        let check = Command::new("grub-script-check")
            .arg(&path)
            .output()
            .expect("run grub-script-check");
        assert!(
            check.status.success(),
            "the grub.cfg installed on the stick does not parse: {}",
            String::from_utf8_lossy(&check.stderr)
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// The duress passphrase, against a real device: it opens its own volume and leaves
/// the real passphrase opening nothing.
#[test]
fn a_duress_unlock_revokes_the_other_passphrases_on_the_device() {
    if skip() {
        return;
    }
    let loop_dev = LoopDevice::new("duress", 1024 * MIB);
    let r = recipe(1024 * MIB);
    let provisioned = provision_stick(&loop_dev, &r, "e2e-duress");
    let persistence_dev =
        provision::partition_path(loop_dev.path(), provisioned.layout.persistence().number);
    let manifest = r.public_manifest().expect("public manifest");
    let salt = manifest.salt_bytes().expect("salt");
    let keying = oubliette_vault::Keying::new(&salt, manifest.kdf_params()).expect("keying");

    // Before: the real passphrase works.
    let vault = unlock::read_vault(&persistence_dev, &manifest).expect("read vault");
    assert!(
        oubliette_vault::probe_all(
            &vault,
            &oubliette_vault::Unlocker::derive(b"work-passphrase", keying).expect("derive")
        )
        .expect("probe")
        .is_some(),
        "the real passphrase should work before duress"
    );

    let found = oubliette_vault::probe_all(
        &vault,
        &oubliette_vault::Unlocker::derive(b"panic-passphrase", keying).expect("derive"),
    )
    .expect("probe")
    .expect("duress passphrase should open a slot");
    assert_eq!(found.role, Role::Duress);

    // The duress unlock itself: `oubliette unlock`'s own code, with a real runner, which
    // scrubs the other slots, writes the vault back and opens the volume. This test
    // used to apply the action by hand -- plan_action, revoke, write_at -- "exactly as
    // unlock() would", so a change that stopped `unlock` writing the scrubbed vault
    // back, or that called a write that never happened durable, passed every test, and
    // the real passphrase kept working after a coerced unlock from a running system.
    let scratch = scratch::Scratch::namespaced("e2e-duress-unlock").expect("scratch");
    let mapper = format!("oubliette-e2e-duress-{}", std::process::id());
    let mut said = Vec::new();
    let mut progress = |s: &str| said.push(s.to_string());
    let mut opts = unlock::Options {
        mapper_name: mapper.clone(),
        force_read_only: false,
        scratch: &scratch,
        progress: &mut progress,
    };
    let outcome = unlock::unlock(
        &mut Sys::new(Live),
        &manifest,
        &Zeroizing::new(b"panic-passphrase".to_vec()),
        &persistence_dev,
        &mut opts,
    );
    // Closed before anything is asserted, so a failure below leaves no mapping behind:
    // what is under test is what the unlock left on the device.
    let _ = Sys::new(Live).luks_close(&mapper);
    let outcome = outcome.expect("the duress passphrase unlocks its volume");
    assert_eq!(outcome.slot, found.slot, "{said:?}");
    assert!(outcome.mapper.is_some(), "duress must still open a volume");
    assert!(
        !outcome.scrubbed.is_empty(),
        "a duress unlock scrubbed nothing"
    );
    assert!(
        !outcome.scrubbed.contains(&found.slot),
        "duress scrubbed its own slot"
    );
    assert_eq!(
        outcome.scrub_durable,
        Some(true),
        "the scrubbed vault was not written back and synced"
    );

    // After: re-read from the device, not from memory.
    let after = unlock::read_vault(&persistence_dev, &manifest).expect("re-read vault");
    // `assert!` and not `assert_ne!`, which on failure prints both 16 MiB vaults in
    // Debug form: seventy megabytes of numbers that flooded the VM's serial console
    // and drowned the test result the harness reads.
    assert!(
        after != vault,
        "the scrubbed vault did not reach the device"
    );
    assert!(
        oubliette_vault::probe_all(
            &after,
            &oubliette_vault::Unlocker::derive(b"work-passphrase", keying).expect("derive")
        )
        .expect("probe")
        .is_none(),
        "the real passphrase still opens a slot after duress"
    );
    assert!(
        oubliette_vault::probe_all(
            &after,
            &oubliette_vault::Unlocker::derive(b"cover-passphrase", keying).expect("derive")
        )
        .expect("probe")
        .is_none(),
        "the decoy's own passphrase should also be revoked"
    );
    assert!(
        oubliette_vault::probe_all(
            &after,
            &oubliette_vault::Unlocker::derive(b"view-passphrase", keying).expect("derive")
        )
        .expect("probe")
        .is_none(),
        "the read-only passphrase for the real volume should be revoked too"
    );
    // The duress passphrase keeps working, so repeating it looks unremarkable.
    let still = oubliette_vault::probe_all(
        &after,
        &oubliette_vault::Unlocker::derive(b"panic-passphrase", keying).expect("derive"),
    )
    .expect("probe")
    .expect("the duress passphrase must still open its own volume");
    assert_eq!(still.slot, found.slot);
    // As an ordinary passphrase for the same volume: a slot that still said `Duress`
    // would be proof, for whoever is given this passphrase afterwards, that a wipe ran.
    assert_eq!(
        still.role,
        Role::Normal,
        "the surviving slot still says it was duress"
    );
    assert_eq!(still.extent, found.extent);
    assert!(
        oubliette_vault::find_luks_magic(&after).is_empty(),
        "scrubbing left magic behind"
    );
}

/// A stick with 4096-byte logical sectors, once provisioned, is no longer taken for the
/// installer medium -- on a real device, where `sgdisk` decides where the header goes.
#[test]
fn a_provisioned_4kn_stick_is_told_apart_from_the_medium() {
    /* The installer's disk list refuses the disk it booted from, and it recognises
     * that disk by two reads: the ISO9660 volume identifier at byte 32768, which
     * survives provisioning because nothing writes the gap before the first partition,
     * and the absence of a GPT header at LBA 1, which is what separates the medium
     * from a stick that was written from it and has since been provisioned. LBA 1 is
     * one logical sector in. That read used to be at byte 512 regardless, so on a 4Kn
     * device -- where sgdisk, like the kernel, puts the header at byte 4096 -- a
     * provisioned stick kept reading as the medium, for good, with no way to
     * re-provision it and a message that was false.
     *
     * The unit test in disks.rs proves the read moves with the sector size, over
     * fixture files it wrote itself. What it cannot prove is the premise: that on a
     * device with 4096-byte logical sectors the GPT provisioning writes really has its
     * header at byte 4096 and nothing a 512-byte reader would take for one at byte
     * 512, and that the identifier at byte 32768 really does survive a provisioning
     * run at that sector size -- the gap before the first partition is measured in
     * sectors too, and a run that cleared it would drop the stick from the list for a
     * reason that has nothing to do with the header. Both are claims about what sgdisk
     * and mkfs do, and this is where they are checked: a loop device told to present
     * 4096-byte sectors, which every program that asks sees as a 4Kn disk.
     *
     * The scan skips loop devices by name, since on a real machine they are never
     * media, so the device is offered to it under a disk's name: a sysfs tree and a
     * dev directory holding one symlink each to the real entries. Nothing else is
     * staged. The size, the sector size and every byte read are the kernel's.
     *
     * Mutation: `has_gpt` seeking to 512 instead of to `sector` leaves the device
     * listed after provisioning, and the last assertion fails. The identifier check
     * just before it is what keeps that assertion honest -- a run that had wiped byte
     * 32768 would also empty the list, for the wrong reason, and a mutated `has_gpt`
     * would pass unnoticed behind it.
     */
    if skip() {
        return;
    }
    const SECTOR: u64 = 4096;
    const VOLID: &str = "OUBLIETTE-E2E-4KN";
    let loop_dev = LoopDevice::with_sector_size("4kn", 1024 * MIB, SECTOR);
    assert_eq!(
        device::logical_sector_size(loop_dev.path()),
        SECTOR,
        "the kernel did not take the sector size, so nothing below would be about 4Kn"
    );

    // A Primary Volume Descriptor where an ISO9660 image keeps it: sector 16 of 2048
    // bytes, type 1 and `CD001` and version 1 at its head, the identifier space-padded
    // at offset 40. The same bytes `iso_volume_id` in disks.rs measures against an
    // image xorriso built; all the scan reads of a descriptor is these fields.
    let mut pvd = vec![b' '; 2048];
    pvd[..8].copy_from_slice(b"\x01CD001\x01\x00");
    pvd[40..40 + VOLID.len()].copy_from_slice(VOLID.as_bytes());
    {
        use std::io::{Seek, Write};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(loop_dev.path())
            .expect("open the device for writing");
        f.seek(std::io::SeekFrom::Start(16 * 2048))
            .expect("seek to the descriptor");
        f.write_all(&pvd).expect("write the descriptor");
        f.sync_all().expect("flush the descriptor");
    }

    // The two symlinks that let the scan see a loop device as a disk.
    let fixture = scratch::Scratch::namespaced("e2e-4kn-fixture").expect("scratch");
    let sys = fixture.dir().join("sys");
    let dev = fixture.dir().join("dev");
    std::fs::create_dir_all(sys.join("block")).expect("fixture sysfs");
    std::fs::create_dir_all(&dev).expect("fixture dev");
    let kernel_name = loop_dev
        .path()
        .file_name()
        .expect("a loop device has a name")
        .to_owned();
    std::os::unix::fs::symlink(
        Path::new("/sys/block").join(&kernel_name),
        sys.join("block/sdz"),
    )
    .expect("link the sysfs entry");
    std::os::unix::fs::symlink(loop_dev.path(), dev.join("sdz")).expect("link the node");

    // Unprovisioned, it is the medium: the identifier is there and no table is.
    let before = disks::media_by_volume_id(&sys, &dev, VOLID);
    assert_eq!(
        before,
        vec!["sdz".to_string()],
        "an unprovisioned 4Kn disk carrying the identifier must read as the medium"
    );

    let r = recipe(1024 * MIB);
    let provisioned = provision_stick(&loop_dev, &r, "e2e-4kn");
    assert!(
        provisioned.layout.persistence().bytes > 0,
        "provisioning planned no persistence"
    );

    // The premise, on the device itself: the header is one 4096-byte sector in, and
    // byte 512 holds nothing a reader of 512-byte sectors would take for one.
    let at_lba1 = device::read_at(loop_dev.path(), SECTOR, 8).expect("read LBA 1");
    assert!(
        &at_lba1[..] == b"EFI PART",
        "no GPT header at byte 4096 on a 4Kn device: {at_lba1:?}"
    );
    let at_512 = device::read_at(loop_dev.path(), 512, 8).expect("read byte 512");
    assert!(
        &at_512[..] != b"EFI PART",
        "a header at byte 512 of a 4Kn device is a 512-byte-sector table"
    );

    // The identifier survived the run: the gap before the first partition is untouched
    // at this sector size as at 512. Without this the assertion below could pass for
    // the wrong reason.
    let descriptor = device::read_at(loop_dev.path(), 16 * 2048, 2048).expect("read the PVD");
    assert_eq!(
        &descriptor[..6],
        b"\x01CD001",
        "provisioning overwrote the volume descriptor"
    );
    assert_eq!(
        String::from_utf8_lossy(&descriptor[40..72]).trim_end(),
        VOLID,
        "provisioning changed the volume identifier"
    );

    // Provisioned, it is a stick: the identifier is still there and the table is too.
    let after = disks::media_by_volume_id(&sys, &dev, VOLID);
    assert!(
        after.is_empty(),
        "a provisioned 4Kn stick is still taken for the medium: {after:?}"
    );
}

/// What `cryptsetup luksDump` shows of a header that could tell it from another: its
/// epoch and the numbers of the keyslots it holds.
fn luks_shape(header: &Path) -> (String, Vec<u32>) {
    let out = std::process::Command::new("cryptsetup")
        .arg("luksDump")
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
