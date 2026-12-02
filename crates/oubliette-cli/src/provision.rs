//! Provisioning a stick from a recipe.
//!
//! The order of operations here is load-bearing, so it is written down once:
//!
//! 1. Plan and validate. Nothing is touched until the whole plan is known good.
//! 2. Write the partition table and create the ESP and payload filesystems.
//! 3. Fill the **entire** persistence partition with CSPRNG output. This is the slow
//!    step and it is not optional — see `oubliette_layout`'s module docs.
//! 4. For each container: attach a bounded loop device over its extent, format a LUKS2
//!    container with a detached header into RAM, create the filesystem the initramfs
//!    families expect *inside* it, then seal that header into its vault slot together
//!    with its role and extent.
//! 5. Write the vault over the start of the persistence partition.
//! 6. Write the public manifest.
//!
//! Step 3 must precede step 5 or the fill would erase the vault. Step 3 must also
//! precede step 4 in the sense that matters: a LUKS2 container with a detached header
//! writes *nothing* to its data device at format time, so the container's ciphertext
//! region stays exactly as the fill left it — uniformly random, and indistinguishable
//! from the slack around it. That is the property the whole design depends on, and it
//! comes for free only if the fill happens first.

use std::path::{Path, PathBuf};

use oubliette_layout::{Filesystem, Layout};
use oubliette_manifest::{ContainerSpec, Recipe, RoleSpec};
use oubliette_sys::{Runner, Sys};
use oubliette_vault::{DataExtent, Keying, Unlocker};
use zeroize::Zeroizing;

/// Why provisioning stopped.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    /// The recipe was rejected.
    #[error("recipe: {0}")]
    Manifest(#[from] oubliette_manifest::ManifestError),
    /// device-mapper is unavailable, so no container's filesystem can be created.
    #[error(
        "device-mapper is not usable on this machine, and each container needs a \
         filesystem created inside it before any live system can use it as \
         persistence. Opening /dev/mapper/control failed: {0}. On a normal machine \
         try `modprobe dm_mod`; in a container, device-mapper usually needs \
         --privileged or CAP_SYS_ADMIN and a /dev/mapper/control of its own. Nothing \
         has been written to the device."
    )]
    NoDeviceMapper(String),
    /// A program provisioning will run is not on PATH.
    #[error(
        "{0} is not on PATH, and provisioning runs it after the device has been \
         repartitioned and filled. Refusing now, while the device is untouched, \
         rather than failing then. Nothing has been written to the device."
    )]
    MissingTool(&'static str),
    /// Something went wrong inside a container's own filesystem.
    #[error("furnishing a container's filesystem: {what}: {source}")]
    Furnish {
        /// What was being done.
        what: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The layout could not be planned.
    #[error("layout: {0}")]
    Layout(#[from] oubliette_layout::LayoutError),
    /// A command failed.
    #[error(transparent)]
    Sys(#[from] oubliette_sys::SysError),
    /// A vault operation failed.
    #[error("vault: {0}")]
    Vault(#[from] oubliette_vault::VaultError),
    /// Raw device access failed.
    #[error(transparent)]
    Device(#[from] crate::device::DeviceError),
    /// Scratch space for a transient header was unavailable.
    #[error("could not prepare scratch space for a header: {0}")]
    Scratch(std::io::Error),
    /// The device is smaller than the recipe assumes.
    #[error("recipe is for a {recipe}-byte device but {path} is {actual} bytes")]
    DeviceSizeMismatch {
        /// Size the recipe was written for.
        recipe: u64,
        /// Actual device size.
        actual: u64,
        /// Device path.
        path: String,
    },
    /// The device is one the running system is using -- usually the stick this is
    /// running from.
    #[error(
        "{path} is in use by the running system: {why}\n  \
         Provisioning rewrites the partition table from the first sector, so this \
         would destroy it while it is being read.\n  \
         If that is the stick this installer booted from, it is the wrong one: \
         installing takes two sticks, one to run from and one to make, and `lsblk` \
         lists both. If something of yours is mounted from it instead, unmount it \
         and try again.\n  \
         Nothing was written."
    )]
    DiskInUse {
        /// What was given.
        path: String,
        /// Why it must not be written, as the disk enumerator puts it.
        why: String,
    },
    /// The device cannot be written by anyone: the kernel has it read-only, or it is one
    /// of an eMMC's hardware areas.
    ///
    /// Its own variant rather than [`ProvisionError::DiskInUse`], whose text goes on to
    /// explain which of two sticks to name and what to unmount -- advice that is wrong
    /// for a write-protect switch, which no unmounting moves.
    #[error("{path} cannot be written: {why}\n  Nothing was written.")]
    NotWritable {
        /// What was given.
        path: String,
        /// Why, as the disk enumerator puts it.
        why: String,
    },
    /// The device is the disk the installer booted from, which is free but is still
    /// the installer.
    #[error(
        "{path}: {cost}\n  \
         Pass --overwrite-installer to do it anyway. Nothing was written."
    )]
    WouldOverwriteInstaller {
        /// What was given.
        path: String,
        /// What writing it costs, as the disk enumerator puts it.
        cost: String,
    },
    /// The device given is a partition, not a whole disk.
    #[error(
        "{path} is a partition of {disk}, not a whole disk. Provisioning rewrites the \
         partition table of whatever it is given, so it needs the disk: pass \
         /dev/{disk}.\n  \
         Nothing was written."
    )]
    NotAWholeDisk {
        /// What was given.
        path: String,
        /// The disk it belongs to.
        disk: String,
    },
    /// A container in the recipe has no passphrase supplied.
    #[error("no passphrase supplied for container '{0}'")]
    MissingPassphrase(String),
    /// Two containers were given one passphrase. See [`shared_passphrase`].
    #[error(
        "the '{first}' and '{second}' containers were given the same passphrase. They \
         must differ, or one will silently open the other's volume.\n  \
         Nothing was written."
    )]
    SharedPassphrase {
        /// One of them.
        first: String,
        /// The other.
        second: String,
    },
    /// Installing the boot chain failed.
    #[error("boot chain: {0}")]
    Boot(String),
    /// The kernel never came to agree with the partition table that was written.
    #[error(
        "the partition table was written to {device}, but within {seconds}s the kernel \
         still did not show it:\n  {missing:?}\n  \
         Try `partx --update {device}`, or unplug and replug the device. Provisioning stops \
         here rather than formatting at the previous table's offsets."
    )]
    PartitionNodesMissing {
        /// Device path.
        device: String,
        /// What is missing, or still showing the previous table's geometry.
        missing: Vec<String>,
        /// How long we waited.
        seconds: u64,
    },
}

/// The first two containers, by name, that were given the same passphrase.
///
/// Never intended, and dangerous in a way nothing at unlock time can see: probing
/// returns the lowest matching slot, so a duress passphrase equal to the real one
/// opens the real volume -- or the reverse -- silently. The command-line tool and the
/// installer each refused it before they called [`run`], in two copies of one loop
/// that no test reached; `run` refuses it itself now, and both ask this.
pub fn shared_passphrase(secrets: &[ContainerSecret]) -> Option<(&str, &str)> {
    secrets.iter().enumerate().find_map(|(i, a)| {
        secrets
            .iter()
            .skip(i + 1)
            .find(|b| a.passphrase.as_slice() == b.passphrase.as_slice())
            .map(|b| (a.name.as_str(), b.name.as_str()))
    })
}

/// A passphrase for one container, supplied by the caller.
pub struct ContainerSecret {
    /// Which container, by name.
    pub name: String,
    /// Its passphrase. Used for both the vault wrapping layer and the LUKS2 keyslot.
    ///
    /// One passphrase, two independent KDFs over different salts. Reusing it is safe
    /// and is what makes a single prompt unlock a container; deriving the LUKS2
    /// passphrase from the vault key instead would mean losing the vault locks you out
    /// even when you know the passphrase.
    pub passphrase: Zeroizing<Vec<u8>>,
}

/// Argon2id cost for the LUKS2 keyslots themselves.
///
/// Distinct from the vault's wrapping KDF: this one is evaluated once, after a slot has
/// been identified, and is the parameter that actually resists offline brute force on
/// the volume key. It can therefore be far more expensive than the vault's.
///
/// The ceiling is not taste, it is a hard failure mode. Argon2's memory cost is stored
/// per keyslot and is **required** at unlock time: if the opening machine cannot
/// allocate it, `cryptsetup` does not fall back or run slower, it refuses outright with
///
/// ```text
/// Not enough available memory to open a keyslot.
/// ```
///
/// That was confirmed by formatting a keyslot at 2 GiB and then opening it under
/// `ulimit -v 524288`: the unlock failed rather than merely taking longer. For a stick
/// whose entire purpose is to boot on whatever machine is in front of you — including a
/// 2 GiB netbook running a live ISO, where the squashfs and tmpfs have already taken
/// their share — a high memory cost is a stick that will not open when you need it.
///
/// 256 MiB and 4 iterations is the deliberate middle: comfortably above cryptsetup's
/// 32 KiB floor, far enough below a plausible worst-case machine to open there, and
/// roughly 2^31 times the work of a single hash guess. `cryptsetup`'s own default is
/// 1 GiB, chosen for a fixed internal disk, which is not this situation.
///
/// Parallelism is set explicitly rather than left to cryptsetup's benchmark. It is
/// baked into the keyslot and reused at unlock regardless of the opening machine's core
/// count, so pinning it keeps provisioning reproducible.
#[derive(Debug, Clone, Copy)]
pub struct KeyslotCost {
    /// Memory cost in KiB. See the type docs before raising this.
    pub memory_kib: u32,
    /// Iterations. cryptsetup enforces a minimum of 4 for argon2id.
    pub iterations: u32,
    /// Lanes, baked into the keyslot.
    pub parallel: u32,
}

impl Default for KeyslotCost {
    fn default() -> Self {
        Self {
            memory_kib: 256 * 1024,
            iterations: 4,
            parallel: 4,
        }
    }
}

impl KeyslotCost {
    /// Peak memory an unlock will need, in bytes.
    pub fn unlock_memory_bytes(&self) -> u64 {
        u64::from(self.memory_kib) * 1024
    }

    /// Whether this cost is likely to open on a machine with `available_bytes` of
    /// usable memory, leaving headroom for the rest of early boot.
    ///
    /// Deliberately conservative: the figure that matters is memory *available* to a
    /// live environment, not memory installed.
    pub fn plausible_on(&self, available_bytes: u64) -> bool {
        self.unlock_memory_bytes().saturating_mul(2) <= available_bytes
    }
}

/// Everything provisioning needs beyond the recipe.
pub struct Options<'a> {
    /// The whole-device path, e.g. `/dev/sdb`.
    pub device: PathBuf,
    /// Per-container passphrases.
    pub secrets: Vec<ContainerSecret>,
    /// LUKS2 keyslot cost.
    pub keyslot_cost: KeyslotCost,
    /// Where transient headers may live.
    pub scratch: &'a crate::scratch::Scratch,
    /// Called with a line of human-readable progress.
    ///
    /// Some lines also carry a machine-readable form, so a graphical caller can draw
    /// a progress bar for the operations slow enough to need one. See
    /// [`parse_progress`], which is the only place that format is defined.
    pub progress: &'a mut dyn FnMut(&str),
    /// Overwrite the whole persistence partition with CSPRNG output before anything
    /// is written into it.
    ///
    /// `true` performs the fill, `false` skips it. The documentation here said "Skip
    /// the random fill" -- the opposite of what the code does with it -- and pointed
    /// at this same field for the explanation, so a reader following the reference
    /// arrived back at the inverted sentence. The `--no-random-fill` flag it was
    /// copied from is the one that means skip.
    ///
    /// Skipping is dishonest unless the caller says so, because the fill is what makes
    /// the vault's count-deniability mean anything: a LUKS2 container's data area is
    /// already indistinguishable from random, but unallocated space is not, so an
    /// unfilled partition shows where the written containers end and the number of
    /// real ones can be read off the disk whatever the vault claims. The crate-level
    /// documentation in `oubliette-layout` has the full reasoning and the cost.
    ///
    /// The tests skip it to stay fast; a user who skips it has been told what it buys.
    pub fill_persistence: bool,
    /// The statically linked `oubliette-unlock`, for the initramfs archive.
    ///
    /// `None` means look in the conventional places; see
    /// [`crate::boot::find_unlock_helper`]. Provisioning fails rather than writing a
    /// stick whose persistence entries cannot boot, which is what a missing helper
    /// would produce.
    pub unlock_helper: Option<PathBuf>,
    /// Allow writing the disk the installer booted from, once it has been released.
    ///
    /// Only ever true because someone asked for it. The disk is a legitimate target
    /// when the medium has been copied into RAM and unmounted -- that is what makes a
    /// one-stick install possible -- but it costs the installer, so it is not something
    /// to arrive at by accident. [`crate::disks::medium_released`] decides whether it is
    /// even allowed to be considered; this decides whether the caller meant to.
    pub overwrite_installer: bool,
    /// Called once, immediately before the first write to the device.
    ///
    /// Everything [`run`] does before it is pre-flight -- the disk-in-use and
    /// partition refusals, the device claim, the size, device-mapper, the tools, the
    /// boot menu, the unlock helper, GRUB's modules -- and an error from any of that
    /// leaves the device exactly as it was. An error after it may leave the device
    /// partly written. A caller that has to tell the two apart cannot do it from the
    /// error: an I/O failure can come from either side.
    ///
    /// The installer is that caller. It used to mark its job as having written just
    /// before calling `run`, so every refusal from this pre-flight -- each of which
    /// ends "Nothing was written." -- reached the page as a partly provisioned disk,
    /// and the one-install latch stayed set with nothing written, which on the kiosk
    /// image costs a reboot.
    pub on_first_write: Option<&'a mut dyn FnMut()>,
}

/// Marks a progress line as machine-readable. See [`parse_progress`].
pub const PROGRESS_PREFIX: &str = "\u{1}oubliette-progress ";

/// Read a machine-readable progress line, if that is what this is.
///
/// Returns `(what, done, total)`. Anything else returns `None` and should be shown to
/// the user as ordinary text.
///
/// # Why a line format rather than a second callback
///
/// A separate `FnMut(u64, u64)` in [`Options`] would be better typed, and would also
/// mean every caller — the command-line tool, the installer, and six test harnesses —
/// had to supply one in order for one of them to draw a bar. This keeps the single
/// progress channel and gives the format one definition, in the same way `boot.conf`
/// has exactly one definition in `oubliette_unlock::config` rather than one per reader.
///
/// The prefix is `U+0001`, which cannot appear in any message meant for a person, so
/// a human-readable line can never be mistaken for a machine-readable one.
pub fn parse_progress(line: &str) -> Option<(&str, u64, u64)> {
    let rest = line.strip_prefix(PROGRESS_PREFIX)?;
    let mut parts = rest.split(' ');
    let what = parts.next()?;
    let done = parts.next()?.parse().ok()?;
    let total = parts.next()?.parse().ok()?;
    // A trailing field would mean the format changed under a reader that does not
    // know about it, which is worth refusing rather than half-interpreting.
    if parts.next().is_some() || what.is_empty() {
        return None;
    }
    Some((what, done, total))
}

/// Derive the device path of partition `number` on `device`.
///
/// `/dev/sdb` → `/dev/sdb1`, but `/dev/nvme0n1` → `/dev/nvme0n1p1` and `/dev/loop0`
/// → `/dev/loop0p1`. The rule is the kernel's: insert `p` when the device name already
/// ends in a digit, or the partition number would run into it.
pub fn partition_path(device: &Path, number: u32) -> PathBuf {
    let s = device.as_os_str().to_string_lossy();
    let ends_in_digit = s.chars().last().is_some_and(|c| c.is_ascii_digit());
    if ends_in_digit {
        PathBuf::from(format!("{s}p{number}"))
    } else {
        PathBuf::from(format!("{s}{number}"))
    }
}

/// Refuse a device the running system is using.
///
/// A separate function with its roots as parameters, so the refusal itself is tested
/// over a fixture rather than only on a machine that happens to have a live medium
/// attached. The rule is [`crate::disks::why_not`]: one module, shared with the
/// graphical installer, which grays the same disk out of the list it offers.
///
/// `allow_the_medium` is the one-stick case. When the installer's medium has been
/// copied into RAM and unmounted it is a legitimate target -- nothing is reading it --
/// but writing it destroys the installer, so it takes an explicit yes.
pub fn refuse_a_disk_in_use(
    sysfs: &Path,
    in_use: crate::disks::InUse<'_>,
    device: &Path,
    allow_the_medium: bool,
) -> Result<(), ProvisionError> {
    // What cannot be written by anyone, first: `why_not` answers it too, with the same
    // words, but under this function's "in use by the running system" framing, and a
    // locked stick is in use by nothing.
    if let Some(why) = crate::disks::not_writable(sysfs, device) {
        return Err(ProvisionError::NotWritable {
            path: device.display().to_string(),
            why,
        });
    }
    if let Some(why) = crate::disks::why_not(sysfs, in_use, device) {
        return Err(ProvisionError::DiskInUse {
            path: device.display().to_string(),
            // The reason is written for the list the interface shows, where "in use:
            // something is mounted from it at /" is a complete sentence on its own.
            // Here it follows "is in use by the running system:", which said it twice.
            why: why.strip_prefix("in use: ").unwrap_or(&why).to_string(),
        });
    }
    // Not blocked, but it may still be the disk this is running from. `why_not` answers
    // only about blocks -- a released medium is deliberately not one -- so the caution
    // is asked for separately rather than inferred from silence.
    match crate::disks::what_it_costs(sysfs, in_use, device) {
        Some(cost) if !allow_the_medium => Err(ProvisionError::WouldOverwriteInstaller {
            path: device.display().to_string(),
            cost,
        }),
        _ => Ok(()),
    }
}

/// The whole disk `device` is a partition of, or `None` if it is not a partition.
///
/// sysfs marks a partition with a `partition` file and puts it inside its disk's
/// directory, which is how [`crate::disks`] recognizes one too. The root is a parameter
/// so this is testable over a fixture.
fn partition_of(sysfs_class_block: &Path, device: &Path) -> Option<String> {
    let name = device.file_name()?;
    let entry = sysfs_class_block.join(name);
    if !entry.join("partition").exists() {
        return None;
    }
    Some(
        std::fs::canonicalize(entry.join(".."))
            .ok()?
            .file_name()?
            .to_string_lossy()
            .into_owned(),
    )
}

/// Wait for the kernel to show the partitions the plan just wrote.
///
/// The re-read is advisory -- the kernel refuses to change a partition that is in use
/// -- and the nodes can lag behind it, so poll rather than sleep-and-hope. A timeout here reports which partition is wrong
/// and how, because "mkfs: No such file or directory" three lines later does not.
///
/// # Why existence is not the question
///
/// A node existing proves nothing about *which* table it belongs to. Provisioning
/// rewrites the GPT of a device that almost always had one before, and the previous
/// table's nodes -- `/dev/sdb1` and friends -- are still there the instant `sgdisk`
/// returns, because the kernel has not re-read anything yet. An existence check is
/// therefore satisfied immediately, by the old geometry, and provisioning proceeds to
/// `mkfs` and to the random fill at the *previous* layout's offsets and sizes.
///
/// That is a quiet way to destroy a stick: the filesystems land in the wrong places,
/// the vault is written at an offset the layout does not agree with, and nothing fails
/// until the stick will not boot or will not unlock.
///
/// So each partition's start and length are read back from sysfs and compared against
/// what was planned. `/sys/class/block/<part>/{start,size}` are in 512-byte sectors
/// whatever the device's own logical block size is -- the same unit `/sys/block/*/size`
/// uses, and the reason `SYSFS_SECTOR` exists in this crate's disk enumeration
/// (`disks.rs`). Matching geometry is what proves the kernel is looking at the new
/// table rather than the one that was there a moment ago.
pub fn wait_for_partition_nodes(
    device: &Path,
    expected: &[(u32, u64, u64)],
    timeout: std::time::Duration,
) -> Result<(), ProvisionError> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let wrong: Vec<String> = expected
            .iter()
            .filter_map(|(number, start, bytes)| {
                partition_mismatch(SYSFS_BLOCK.as_ref(), device, *number, *start, *bytes)
            })
            .collect();
        if wrong.is_empty() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(ProvisionError::PartitionNodesMissing {
                device: device.display().to_string(),
                missing: wrong,
                seconds: timeout.as_secs(),
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Where the kernel publishes each block device's geometry.
const SYSFS_BLOCK: &str = "/sys/class/block";

/// How partition `number` differs from the plan, or `None` when it matches.
///
/// `sysfs_block` is a parameter so the tests can run it over a fixture directory,
/// which is the only way to check the stale-table case without repartitioning a real
/// disk. [`crate::disks::enumerate`] takes its sysfs root for the same
/// reason.
fn partition_mismatch(
    sysfs_block: &Path,
    device: &Path,
    number: u32,
    start: u64,
    bytes: u64,
) -> Option<String> {
    let path = partition_path(device, number);
    if !path.exists() {
        return Some(format!("{} is missing", path.display()));
    }
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Some(format!("{} has no device name", path.display()));
    };
    let sysfs = sysfs_block.join(&name);

    // Absent sysfs is not a mismatch to wait out. A device node without a sysfs entry
    // is not a partition the kernel is tracking -- a device-mapper name, say, or a
    // test fixture -- and spinning until the deadline would turn that into a ten-second
    // pause and a misleading error. The existence check above is all such a path gets.
    if !sysfs.is_dir() {
        return None;
    }

    let read = |what: &str| -> Option<u64> {
        std::fs::read_to_string(sysfs.join(what))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    };
    let (Some(got_start), Some(got_size)) = (read("start"), read("size")) else {
        return Some(format!("{} has no start or size in sysfs", path.display()));
    };

    let want_start = start / SYSFS_SECTOR;
    let want_size = bytes / SYSFS_SECTOR;
    if got_start != want_start || got_size != want_size {
        return Some(format!(
            "{} is the previous table's partition: the kernel shows start {got_start}, \
             {got_size} sectors, and the new layout wants start {want_start}, \
             {want_size} sectors",
            path.display()
        ));
    }
    None
}

/// The unit sysfs always reports partition offsets and lengths in, whatever the
/// device's own logical block size is.
const SYSFS_SECTOR: u64 = 512;

/// Directory on the payload partition that holds the images.
pub const DEFAULT_ISO_DIR: &str = "/isos";

/// What provisioning produced.
#[derive(Debug)]
pub struct Provisioned {
    /// The layout that was written.
    pub layout: Layout,
    /// The public manifest, ready to be written to the payload partition.
    pub public_manifest: String,
    /// The vault bytes, as written.
    pub vault: Vec<u8>,
    /// Filesystem UUID of the payload partition, which the boot menu searches for.
    pub payload_uuid: String,
    /// The generated `grub.cfg`, as installed.
    pub grub_cfg: String,
    /// The claim on the device, held since before the first write and handed to the
    /// caller rather than released here, for as long as the caller keeps this value.
    ///
    /// Releasing it is not a quiet act. The device node was open for writing, and
    /// systemd's block rules watch exactly that -- `60-block.rules`, "watch metadata
    /// changes, caused by tools closing the device node which was opened for
    /// writing", `OPTIONS+="watch"` on `sd*`, `vd*`, `nvme*`, `mmcblk*` and the rest --
    /// so the close makes udevd synthesize a change event for the disk, and udevd's
    /// handling of that event takes this very lock, `flock(LOCK_EX|LOCK_NB)` on the
    /// whole disk, and if it gets it asks the kernel to re-read the partition table
    /// (its log line for the other case is "Failed to re-read partition table,
    /// ignoring"). The kernel then deletes and re-creates every partition device. A
    /// caller that released the claim at the end of provisioning and mounted the
    /// payload partition next raced that re-read, and lost often enough on a slow
    /// machine to fail an install after everything had been written: the graphical
    /// installer's "could not mount the payload partition: mount /dev/vda2 at
    /// /var/lib/oubliette/payload failed: mount exited with status 32", reproduced
    /// on this project's own boot test with the machine held to two processors.
    /// While this is held, udevd's non-blocking lock fails and it leaves the table
    /// alone; the re-read happens when the caller is done, which is when it should.
    ///
    /// `None` under a dry runner, which claims nothing.
    pub claim: Option<crate::device::DeviceClaim>,
}

/// Bytes of volume key a container's headers wrap: aes-xts-plain64 at the pinned key
/// size, which is what `cryptsetup --volume-key-file` expects to read.
const VOLUME_KEY_BYTES: usize = oubliette_vault::LUKS2_KEY_BITS / 8;

/// The detached header a dry run works from, since no cryptsetup ran to make one.
///
/// Written to the scratch file the real header would occupy, so a dry run splits,
/// reads and seals it exactly as a real run does its own.
///
/// Shaped like the real thing -- both LUKS2 signatures, at the offsets cryptsetup puts
/// them at -- so that a dry run exercises sealing against something that would be
/// recognizable if sealing failed to hide it. A fixture that does not contain what the
/// check looks for is a check that cannot fail.
fn dry_run_header() -> Vec<u8> {
    oubliette_vault::luks2_header_shape(oubliette_vault::LUKS2_HEADER_SIZE)
}

/// Provision a stick.
///
/// `recipe` must already carry a vault salt; the caller generates one if absent so
/// that it can be recorded before anything destructive happens.
pub fn run<R: Runner>(
    sys: &mut Sys<R>,
    recipe: &Recipe,
    opts: &mut Options<'_>,
) -> Result<Provisioned, ProvisionError> {
    // Resolved before anything reads it, because every later use of it is by string.
    //
    // `/dev/disk/by-id/...` is the habit a careful person brings to destructive disk
    // work, and nothing was resolving one. `logical_sector_size` looked for its
    // basename in sysfs, found nothing and silently assumed 512 -- eight times wrong
    // on a 4Kn device, which makes every `sgdisk` LBA wrong -- and `partition_path`
    // appended to the literal string, producing `/dev/disk/by-id/usb-...-0:0p1`, which
    // does not exist (and because such names commonly end in a digit, with a `p`
    // inserted as well). `size_of` follows the link and succeeds, so the size
    // pre-flight passed: the run wiped the partition table, wrote three partitions and
    // then failed in `wait_for_partition_nodes`, naming a path the user never typed.
    //
    // Through `device::resolve`, which every other command that composes a partition
    // path from `--device` also uses: this was the one place that resolved, and the
    // same link handed to `boot-install`, `unlock`, `status` or `copy-images` failed on
    // the same invented node.
    let resolved = crate::device::resolve(&opts.device);
    if resolved != opts.device {
        let note = format!(
            "{} is {}, which is what will be written",
            opts.device.display(),
            resolved.display()
        );
        (opts.progress)(&note);
        opts.device = resolved;
    }

    recipe.validate()?;
    let layout = oubliette_layout::plan(&recipe.layout_request())?;
    let salt = {
        let hex = recipe
            .vault_salt
            .as_deref()
            .ok_or(oubliette_manifest::ManifestError::MissingVaultSalt)?;
        oubliette_manifest::parse_vault_salt(hex)?
    };
    let keying = Keying::new(&salt, recipe.kdf.into())?;

    // Every container must have a passphrase before we touch the device, and no two
    // the same one.
    for c in &recipe.containers {
        if !opts.secrets.iter().any(|s| s.name == c.name) {
            return Err(ProvisionError::MissingPassphrase(c.name.clone()));
        }
    }
    if let Some((first, second)) = shared_passphrase(&opts.secrets) {
        return Err(ProvisionError::SharedPassphrase {
            first: first.to_string(),
            second: second.to_string(),
        });
    }

    // Refuse the disk the running system is using. On a live boot that is the stick
    // this is running from, and nothing here checked for it: the graphical installer
    // grays that row out and says why, while this path wrote whatever it was pointed
    // at. Which matters most on exactly the machine where the graphical installer did
    // not start, because the text it falls back to tells the reader to run
    // `oubliette provision --device /dev/sdX --yes` -- and two identical sticks in two
    // identical ports give no way to tell which is which.
    //
    // Asked of one module with `disks::enumerate`, not reimplemented, so the two paths
    // cannot come to disagree about which disk is off limits. Gated on a live runner
    // like the checks below: a dry run writes nothing, and the real run is refused
    // before it does.
    if sys.runner().is_live() {
        let committed = crate::disks::committed_here();
        refuse_a_disk_in_use(
            Path::new("/sys"),
            committed.in_use(),
            &opts.device,
            opts.overwrite_installer,
        )?;
    }

    /* And claim the device against another run of this tool, for the rest of this
     * function and then for as long as the caller keeps the result -- it is handed
     * back in `Provisioned::claim`, and that field says why releasing it early cost an
     * install. Nothing held a lock of any kind before, so two runs against one disk
     * both proceeded: each rewriting the partition table and formatting over the
     * other's work. The kernel stops that only once one of them has mounted something,
     * which is after both have already repartitioned and formatted.
     *
     * Bound to a name rather than discarded: `let _ = claim(..)` would drop the guard
     * immediately and release the lock on the spot, which is the whole value gone and
     * nothing to show it. */
    let device_claim = if sys.runner().is_live() {
        Some(crate::device::claim(&opts.device)?)
    } else {
        None
    };

    // Refuse a partition. Everything below rewrites the partition table of whatever
    // it is given, and given `/dev/sdb1` it would compose `/dev/sdb1p1` -- the trailing
    // digit also triggers the `p` -- and find out only once the table was gone.
    if sys.runner().is_live() {
        if let Some(disk) = partition_of(Path::new("/sys/class/block"), &opts.device) {
            return Err(ProvisionError::NotAWholeDisk {
                path: opts.device.display().to_string(),
                disk,
            });
        }
    }

    // Refuse to proceed if the device is not the size the recipe was planned for.
    // Partitioning a smaller device from a larger plan would silently truncate.
    if sys.runner().is_live() {
        let actual = crate::device::size_of(&opts.device)?;
        if actual < recipe.layout.device_bytes {
            return Err(ProvisionError::DeviceSizeMismatch {
                recipe: recipe.layout.device_bytes,
                actual,
                path: opts.device.display().to_string(),
            });
        }
    }

    // Everything the *last* steps need, checked before the first destructive one.
    //
    // Provisioning repartitions, formats, and then fills the whole persistence
    // partition with CSPRNG output -- tens of minutes on a real stick -- before it
    // ever opens a container to create the filesystem inside it. Anything missing that
    // only that stage needs would therefore surface after the disk is gone. So the
    // device-mapper capability and every program that will be run are both established
    // here, while the device is still untouched.
    if sys.runner().is_live() {
        check_device_mapper()?;
        check_tools()?;
    }

    // And the boot menu itself, generated and discarded. The generator is the final
    // step of provisioning and refuses an image name, volume identifier or extra
    // kernel parameter it cannot put on a command line -- see
    // `boot::check_menu_generates` for why it is asked here by generating rather than
    // by a parallel list of the same checks. This one is not gated on `is_live`: it
    // touches nothing, and a dry run that skipped it would be a dry run that could not
    // tell you the recipe is unbootable.
    let public_preflight = recipe.public_manifest()?;
    crate::boot::check_menu_generates(&public_preflight, DEFAULT_ISO_DIR)
        .map_err(|e| ProvisionError::Boot(e.to_string()))?;

    // And the unlock helper, resolved and turned into an archive and thrown away, for
    // the same reason and in the same spirit. It is read at the very end of
    // provisioning; a machine without it wiped the disk, filled it, sealed the vault
    // and only then found out. The resolved path is kept and handed to `boot::install`
    // below rather than resolved again, so the thing that was checked is the thing that
    // is used.
    let unlock_helper = crate::boot::check_unlock_helper(
        opts.unlock_helper.as_deref(),
        &public_preflight,
        layout.persistence().number,
    )
    .map_err(|e| ProvisionError::Boot(e.to_string()))?;

    // And that GRUB can actually be built here, which the tool list cannot establish:
    // it looks for the `grub-mkimage` binary, and the modules that binary needs are a
    // separate package. See `crate::boot::check_grub_modules`. Thirteen milliseconds,
    // and it is the difference between finding out now and finding out after the fill.
    //
    // Gated on a live runner, like the tool and device-mapper checks beside it. A dry
    // runner executes nothing, so there is nothing for this to establish under one --
    // and recording it would put a second `grub-mkimage` line in the dry-run plan
    // ahead of the real build, which is the line `the_boot_chain_is_installed_after_
    // the_filesystems_exist` looks for.
    if sys.runner().is_live() {
        crate::boot::check_grub_modules(sys, opts.scratch)
            .map_err(|e| ProvisionError::Boot(e.to_string()))?;
    }

    // sgdisk speaks in sectors, so find out how big one is on this device rather
    // than assuming 512.
    //
    // Asked unconditionally. This was gated on a live runner, which made a dry run
    // print sgdisk LBAs that the real run would not use -- eight times out on a 4Kn
    // device -- and a dry run is exactly the plan an operator reads before letting
    // this touch a disk. The function needs no runner: it reads sysfs and falls back
    // to 512 for anything it cannot describe, which covers an image file and a device
    // that is not attached.
    let sector_size = crate::device::logical_sector_size(&opts.device);

    // The point of no return: nothing above this line has written to the device, and
    // the line after it erases its partition table. See `Options::on_first_write`.
    if let Some(first_write) = opts.on_first_write.take() {
        first_write();
    }
    (opts.progress)("writing a fresh GPT");
    sys.wipe_partition_table(&opts.device)?;
    for part in &layout.partitions {
        (opts.progress)(&format!(
            "creating partition {} ({})",
            part.number, part.name
        ));
        sys.create_partition(&opts.device, part, sector_size)?;
    }

    // The kernel will not show /dev/sdb1 until it re-reads the table.
    (opts.progress)("asking the kernel to re-read the partition table");
    sys.reread_partition_table(&opts.device)?;
    if sys.runner().is_live() {
        let expected: Vec<(u32, u64, u64)> = layout
            .partitions
            .iter()
            .map(|p| (p.number, p.start, p.bytes))
            .collect();
        wait_for_partition_nodes(&opts.device, &expected, std::time::Duration::from_secs(10))?;
    }

    for part in &layout.partitions {
        if part.filesystem == Filesystem::None {
            continue;
        }
        let dev = partition_path(&opts.device, part.number);
        let label = match part.filesystem {
            Filesystem::Fat32 => "OUBL-ESP",
            Filesystem::ExFat => "OUBL-DATA",
            // No partition on this layout carries one; it goes inside a container.
            Filesystem::Ext4 => unreachable!("no partition is formatted ext4"),
            Filesystem::None => unreachable!("skipped above"),
        };
        // `as_str`, not `{:?}`: this line said "creating Fat32 on /dev/sdb1" and
        // "creating ExFat on /dev/sdb2" -- Rust type names, spelled the way no
        // filesystem is and matching no `mkfs` name or document an operator could look
        // it up in. `as_str` exists for that reason and was applied to `plan`'s table
        // only, leaving the two user-facing sites disagreeing; this is the one a person
        // actually watches while a stick is being written, and the installer's log
        // shows the same text.
        (opts.progress)(&format!(
            "creating {} on {}",
            part.filesystem.as_str(),
            dev.display()
        ));
        sys.make_filesystem(&dev, part.filesystem, label)?;
    }

    let persistence = layout.persistence();
    let persistence_dev = partition_path(&opts.device, persistence.number);

    if opts.fill_persistence {
        (opts.progress)(&format!(
            "filling {} with random bytes ({:.1} GiB) -- this is the slow part",
            persistence_dev.display(),
            persistence.bytes as f64 / (1024.0 * 1024.0 * 1024.0)
        ));
        if sys.runner().is_live() {
            // Two cadences. The human line is every 10% because a console log of 100
            // near-identical lines is worse than one of 10; the machine line is every
            // 1% because a progress bar that moves in tenths does not look like
            // progress on an operation that takes most of an hour.
            let mut last_pct = u64::MAX;
            crate::device::random_fill(&persistence_dev, 0, persistence.bytes, |done, total| {
                let pct = done * 100 / total.max(1);
                if pct == last_pct {
                    return;
                }
                last_pct = pct;
                (opts.progress)(&format!("{PROGRESS_PREFIX}random-fill {done} {total}"));
                if pct % 10 == 0 {
                    (opts.progress)(&format!("  random fill {pct}%"));
                }
            })?;
        }
    } else {
        (opts.progress)(
            "SKIPPING the random fill. Unused regions will not look like ciphertext, \
             so the number of real containers is observable. The vault's \
             count-deniability does not hold on this stick.",
        );
    }

    // Build the vault in memory, then write it once.
    let mut vault = oubliette_vault::create_vault(recipe.vault_slots)?;

    // The second passphrase, if any, for each container's volume: a `duress` entry for
    // a decoy, or a `read-only` entry for any volume. Validation guarantees at most one
    // per target, since a detached header here carries two keyslots.
    //
    // Such an entry has no volume of its own, so it is not iterated below; it is dealt
    // with inside its target's turn, where the bounded loop device is still attached and
    // both passphrases are in scope. See `ContainerSpec::opens` for why it works this
    // way: a duress passphrase that opened a volume of its own opened one nobody had
    // prepared, and the duress unlock destroyed the decoy that had been -- and a
    // read-only passphrase that opened a volume of its own opened an empty container,
    // read-only, rather than the real volume every document says it opens.
    let second_for: std::collections::BTreeMap<&str, &ContainerSpec> = recipe
        .containers
        .iter()
        .filter_map(|c| c.opens.as_deref().map(|target| (target, c)))
        .collect();

    for spec in recipe.containers.iter().filter(|c| c.opens.is_none()) {
        let planned = layout
            .container(&spec.name)
            .unwrap_or_else(|| unreachable!("planner emits every recipe container"));
        let secret = opts
            .secrets
            .iter()
            .find(|s| s.name == spec.name)
            .unwrap_or_else(|| unreachable!("checked above"));

        (opts.progress)(&format!(
            "creating container '{}' ({:.1} GiB at offset {})",
            spec.name,
            planned.extent.length as f64 / (1024.0 * 1024.0 * 1024.0),
            planned.extent.offset
        ));

        // A second passphrase for this container, if one is declared: a `duress` entry
        // for a decoy, or a `read-only` entry for any volume.
        let second = second_for.get(spec.name.as_str()).copied();

        // Its volume key, drawn here when there is a second passphrase, so that both
        // passphrases' headers can be formatted from it. Each is then an ordinary fresh
        // header -- one keyslot, keyslot 0, epoch 3 -- exactly like a container with
        // one passphrase. They used to be one header given a second keyslot with
        // `luksAddKey` and then copied, each copy losing the other's keyslot to
        // `luksKillSlot`; that left both copies at epoch 5 and the second passphrase
        // alone in keyslot 1, and `cryptsetup luksDump` showed it to anyone holding
        // either passphrase -- the decoy's included, which is the one a person is told
        // to hand over. Measured with cryptsetup 2.7.0: a lone container's header dumps
        // as epoch 3 with keyslot 0, the decoy's copy as epoch 5 with keyslot 0, and the
        // duress copy as epoch 5 with keyslot 1.
        //
        // Drawn before the attach, so a failure to write it returns before there is a
        // loop device to leak. It lives in the same RAM-backed scratch as the headers,
        // and is scrubbed and unlinked once the second header is made.
        let volume_key = match second {
            Some(_) => {
                let mut key = Zeroizing::new([0u8; VOLUME_KEY_BYTES]);
                rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, key.as_mut());
                Some(
                    opts.scratch
                        .put(&format!("{}.key", spec.name), key.as_ref())
                        .map_err(ProvisionError::Scratch)?,
                )
            }
            None => None,
        };

        // Bound the container with a loop device, so LUKS2's "whole device" data
        // segment is exactly this extent and cannot reach the next container.
        let loop_dev = sys.loop_attach(
            &persistence_dev,
            planned.extent.offset,
            planned.extent.length,
            false,
        )?;

        let header_file = opts.scratch.reserve(&format!("{}.hdr", spec.name), 0);
        let format_result = sys.luks_format(
            header_file.path(),
            &loop_dev,
            &secret.passphrase,
            opts.keyslot_cost.memory_kib,
            opts.keyslot_cost.iterations,
            opts.keyslot_cost.parallel,
            volume_key.as_ref().map(|k| k.path()),
        );

        // A dry run ran no cryptsetup, so nothing created the header file. One of the
        // right shape is written here, before anything reads it, so that everything
        // below -- the second passphrase's header, the seal -- takes the same path on
        // a dry run as on a real one.
        //
        // The right *shape*, which this used to get wrong: it was filler of the right
        // length and nothing else. A header with no LUKS2 signature in it made
        // `the_finished_vault_never_contains_luks_magic` vacuous -- it searched a vault
        // built from bytes that never held the magic, so the only way it could fail was
        // the stream cipher producing those six bytes by accident. The one deniability
        // property this project actually has was covered by a test that could not fail.
        //
        // And it used to be synthesized further down, at the point of sealing, which
        // left the second passphrase's header out of every dry run, and out of the
        // list of commands a dry run exists to print.
        // Captured rather than propagated, like every other fallible step between the
        // attach above and the detach below. A `?` here returns from `run` without
        // reaching `sys.loop_detach`, which is the one call this whole block is
        // structured around; see the detach's own comment.
        let dry_header = if format_result.is_ok() && !sys.runner().is_live() {
            std::fs::write(header_file.path(), dry_run_header()).map_err(ProvisionError::Scratch)
        } else {
            Ok(())
        };

        // The filesystem inside the container, while the bounded loop device and the
        // header are both still to hand. Done here rather than left to the user
        // because an unlocked container with no filesystem in it is not persistence:
        // every one of the three families looks for a POSIX filesystem and none of
        // them will create one, so the result is a live session that silently saves
        // nothing. See furnish_container.
        let furnish_result = if format_result.is_ok() {
            // The fields are passed individually rather than as `opts`: `secret`
            // borrows `opts.secrets` and is still needed below, so handing the whole
            // struct over mutably here would not borrow-check.
            furnish_container(
                sys,
                &spec.name,
                header_file.path(),
                &loop_dev,
                &secret.passphrase,
                opts.scratch,
                opts.progress,
            )
        } else {
            Ok(())
        };

        // The second passphrase's header, formatted from the same volume key while the
        // bounded loop device is still attached. It is a header of its own, not a
        // keyslot added to this one: see where the volume key is drawn.
        //
        // Both wrap the same volume key, so both passphrases open this same volume
        // and read the same data. That is the entire point in both directions: what
        // opens under coercion has to be the plausible content the user put here, and
        // a read-only unlock has to be the real volume rather than an empty container
        // of its own. A detached-header format writes nothing to the data device, so
        // the filesystem just made inside it survives: measured with cryptsetup 2.7.0
        // on a loop device carrying an ext4 signature, unchanged byte for byte.
        let second_header_file = opts
            .scratch
            .reserve(&format!("{}.second.hdr", spec.name), 0);
        let second_result = match (second, &volume_key) {
            (Some(d), Some(key)) if format_result.is_ok() && furnish_result.is_ok() => {
                let d_secret = opts
                    .secrets
                    .iter()
                    .find(|s| s.name == d.name)
                    .unwrap_or_else(|| unreachable!("checked above"));
                (opts.progress)(&format!(
                    "  adding '{}' to this container as {}",
                    d.name,
                    role_name(d.role)
                ));
                let formatted = sys
                    .luks_format(
                        second_header_file.path(),
                        &loop_dev,
                        &d_secret.passphrase,
                        opts.keyslot_cost.memory_kib,
                        opts.keyslot_cost.iterations,
                        opts.keyslot_cost.parallel,
                        Some(key.path()),
                    )
                    .map_err(ProvisionError::from);
                // The same stand-in a dry run gets for the first header, and for the
                // same reason.
                if formatted.is_ok() && !sys.runner().is_live() {
                    std::fs::write(second_header_file.path(), dry_run_header())
                        .map_err(ProvisionError::Scratch)
                } else {
                    formatted
                }
            }
            _ => Ok(()),
        };

        // Detach before propagating, or a failure leaks a loop device. Everything
        // above that can fail is captured for this reason and raised below -- and
        // `nothing_between_the_attach_and_the_detach_can_return` is what keeps the next
        // `?` from being added inside the block instead.
        let detach = sys.loop_detach(&loop_dev);
        format_result?;
        dry_header?;
        furnish_result?;
        second_result?;
        detach?;
        // Not needed past the second header; scrubbed and unlinked here rather than at
        // the end of the turn.
        drop(volume_key);

        let header = header_file.read().map_err(ProvisionError::Scratch)?;
        let second_header = match second {
            Some(_) => Some(second_header_file.read().map_err(ProvisionError::Scratch)?),
            None => None,
        };

        let extent = DataExtent::new(planned.extent.offset, planned.extent.length)?;

        // This container's own slot, and below it the second passphrase's, each with
        // the header formatted for it.
        let own_header = header.as_slice();
        let second_header = second_header.as_deref();

        // A decoy is sealed as `Normal`: see `RoleSpec::sealed_as`.
        let role = spec.role.sealed_as();
        // One Argon2id evaluation per container, not per slot.
        let unlocker = Unlocker::derive(&secret.passphrase, keying)?;
        oubliette_vault::seal_slot(&mut vault, spec.slot, &unlocker, role, own_header, extent)?;
        (opts.progress)(&format!(
            "  sealed into vault slot {} as {}",
            spec.slot,
            role_name(spec.role)
        ));

        // And the second passphrase's slot, sealing **this container's** extent. That
        // is the fix: the duress slot used to carry an extent of its own, so the duress
        // passphrase opened a volume nobody had put anything in, while the duress
        // unlock scrubbed every other slot -- including this one, destroying the decoy
        // the user had prepared. A `read-only` entry had the same shape of defect with
        // a different consequence: its own extent, its own empty filesystem, and a
        // passphrase that opened that rather than the real volume read-only.
        //
        // The role is the entry's own, so what the vault records is what the entry
        // asked for: `Role::Duress`, which `plan_action` answers with a scrub of every
        // other slot, or `Role::ReadOnly`, which it answers with a read-only mapping and
        // no scrub.
        if let Some(d) = second {
            let d_secret = opts
                .secrets
                .iter()
                .find(|s| s.name == d.name)
                .unwrap_or_else(|| unreachable!("checked above"));
            let d_unlocker = Unlocker::derive(&d_secret.passphrase, keying)?;
            // `second_header` is set whenever the split ran, which is whenever a second
            // passphrase was added -- on a dry run too, against the synthesized header.
            // The fallback is for the shape of the types rather than a case that
            // happens.
            let header_for_second = second_header.unwrap_or(own_header);
            oubliette_vault::seal_slot(
                &mut vault,
                d.slot,
                &d_unlocker,
                d.role.sealed_as(),
                header_for_second,
                extent,
            )?;
            (opts.progress)(&format!(
                "  sealed into vault slot {} as {}, opening '{}'",
                d.slot,
                role_name(d.role),
                spec.name
            ));
        }
    }

    // A sanity check worth paying for: the thing we are about to write must not
    // announce itself. If this ever trips, the deniability claim is false on this stick.
    //
    // Before the write, not after it, which is how this was. "The user needs to know
    // immediately" was the stated reason for the check, and they did find out
    // immediately -- from a panic, with the deniability-breaking bytes already on the
    // device. A vault that announces itself is the one thing this project exists to
    // prevent; it should not reach the stick at all.
    let magic = oubliette_vault::find_luks_magic(&vault);
    assert!(
        magic.is_empty(),
        "internal error: the vault we just built contains LUKS magic at {magic:?}"
    );

    // The vault goes down after the fill, never before.
    (opts.progress)("writing the vault");
    if sys.runner().is_live() {
        crate::device::write_at(&persistence_dev, layout.vault_offset, &vault)?;
    }

    let public = recipe.public_manifest()?;
    let public_toml = public.to_toml()?;

    // The boot chain. It needs the payload filesystem's UUID, which mkfs generated, so
    // it has to be read back rather than chosen: the whole menu locates the payload by
    // UUID because the stick is a different device number on every machine.
    let esp_dev = partition_path(&opts.device, layout.esp().number);
    let payload_dev = partition_path(&opts.device, layout.payload().number);
    let payload_uuid = sys.fs_uuid(&payload_dev)?;
    (opts.progress)(&format!("payload filesystem UUID is {payload_uuid}"));

    let grub_cfg = crate::boot::install(
        sys,
        &esp_dev,
        &public,
        &payload_uuid,
        DEFAULT_ISO_DIR,
        layout.persistence().number,
        Some(unlock_helper.as_path()),
        opts.scratch,
        opts.progress,
    )
    .map_err(|e| ProvisionError::Boot(e.to_string()))?;

    sys.sync()?;
    Ok(Provisioned {
        layout,
        public_manifest: public_toml,
        vault,
        payload_uuid,
        grub_cfg,
        claim: device_claim,
    })
}

/// Refuse early unless device-mapper is actually usable.
///
/// Opening `/dev/mapper/control` rather than grepping `/proc/devices`, because the two
/// answer different questions and the easy one is wrong in both directions.
///
/// **A host where it works can still have no `device-mapper` line.** kmod ships
/// `dm_mod mapper/control c10:236` in `modules.devname`, and systemd-kmod-static-nodes
/// creates that node at boot precisely so the first `open()` autoloads the module. On
/// an ordinary machine with a plain root filesystem -- no LVM, no LUKS -- nothing has
/// loaded `dm_mod` yet, so `/proc/devices` says nothing while `cryptsetup` would work
/// perfectly. Grepping it refused to provision on exactly the machines most likely to
/// be doing the provisioning.
///
/// **A host where it does not work can still have the line.** `/proc/devices` is
/// global kernel state and is not namespaced, so inside an unprivileged container on
/// an LVM or LUKS host it lists `device-mapper` while the container has no
/// `/dev/mapper/control` and no `CAP_SYS_ADMIN`. The check passed, the disk was wiped
/// and filled, and only then did `cryptsetup open` fail -- the precise outcome this
/// check exists to prevent, delivered by the check itself.
///
/// Opening the node tests the capability: it autoloads where autoloading works, and it
/// fails where device-mapper is genuinely out of reach. Measured in this project's own
/// development container, where the node exists, `/proc/devices` is silent, and the
/// open fails with `ENODEV`.
fn check_device_mapper() -> Result<(), ProvisionError> {
    check_device_mapper_at(Path::new(DM_CONTROL))
}

/// [`check_device_mapper`] against a given control node.
///
/// The path is a parameter so the three shapes a host can be in -- a character device,
/// a regular file, and nothing at all -- can each be tested. None of them were: both
/// this and [`check_tools`] are reached only inside `if sys.runner().is_live()`, and
/// every unit test in this module uses a dry runner, so the two lines that keep a host
/// without device-mapper or without cryptsetup from losing its disk had no coverage in
/// a file that asserts the same property three times over for the boot menu.
fn check_device_mapper_at(dm_control: &Path) -> Result<(), ProvisionError> {
    // A character device, specifically. Opening a path that happens to exist is not the
    // question: a regular file at /dev/mapper/control opens perfectly and means
    // device-mapper is broken, not present. An earlier version of the shell probe in
    // tests/lib-device-mapper.sh created exactly such a file, so this is a shape a real
    // machine can be in.
    use std::os::unix::fs::FileTypeExt;
    match std::fs::metadata(dm_control) {
        Ok(m) if m.file_type().is_char_device() => {}
        Ok(_) => {
            return Err(ProvisionError::NoDeviceMapper(format!(
                "{} exists but is not a character device",
                dm_control.display()
            )));
        }
        Err(e) => return Err(ProvisionError::NoDeviceMapper(e.to_string())),
    }

    // Then open it, which is what faults the module in on a host where nothing has
    // needed device-mapper yet. No `create`: a missing node must stay missing rather
    // than become a regular file that the next run would happily open.
    match std::fs::OpenOptions::new().read(true).open(dm_control) {
        Ok(_) => Ok(()),
        Err(e) => Err(ProvisionError::NoDeviceMapper(e.to_string())),
    }
}

/// The device-mapper control node, whose openability is the real requirement.
const DM_CONTROL: &str = "/dev/mapper/control";

/// Every program provisioning will run, in the order it needs them.
///
/// `partx` is absent on purpose, and that is not an oversight to tidy up:
/// `Sys::reread_partition_table` runs it with `let _ = run(...)` rather than `checked`,
/// and says why -- the caller waits for the nodes and reports honestly if they do not
/// appear, so requiring it would refuse to provision on a host the code is written to
/// cope with. `udevadm` is not run by provisioning at all any more: every settle it
/// tried waited on a queue the whole-disk claim keeps from draining. `curl` is absent
/// because it belongs to the installer's download path, not this one.
///
/// Everything that remains is run with `checked`, so a miss is fatal -- and
/// `mkfs.ext4`, `mount` and `umount` are reached only at the very end, after the fill,
/// which is why this list exists rather than just the device-mapper check.
///
/// `tests::the_pre_flight_covers_every_program_provisioning_runs` checks this against
/// the plan a dry run actually produces, in both directions.
const REQUIRED_TOOLS: &[&str] = &[
    "sgdisk",
    "mkfs.vfat",
    "mkfs.exfat",
    "mkfs.ext4",
    "losetup",
    "cryptsetup",
    "blkid",
    "mount",
    "umount",
    "sync",
    "grub-mkimage",
    "mmd",
    "mcopy",
];

/// Refuse early if any of [`REQUIRED_TOOLS`] is missing.
fn check_tools() -> Result<(), ProvisionError> {
    let paths: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    match missing_tool(&paths) {
        Some(tool) => Err(ProvisionError::MissingTool(tool)),
        None => Ok(()),
    }
}

/// The first of [`REQUIRED_TOOLS`] not found in `paths`.
///
/// Split out from [`check_tools`] so the failure path can be tested without changing
/// this process's `PATH`, which is global and would race every other test.
fn missing_tool(paths: &[PathBuf]) -> Option<&'static str> {
    REQUIRED_TOOLS
        .iter()
        .find(|tool| !paths.iter().any(|dir| dir.join(tool).is_file()))
        .copied()
}

/// A container mapped for furnishing, closed when it goes out of scope.
///
/// What it does and does not cover, because the difference matters:
///
/// - **Covered: an error or a panic between the open and the close.** Any `?` that
///   returns early, and any unwind, runs this. That is the common case and the reason
///   the guard is here. `crate::payload::PayloadMount` does the same for its mount.
/// - **Not covered: a signal.** Rust destructors do not run on SIGINT or SIGKILL, and
///   nothing in this repository installs a handler, so a Ctrl-C or an OOM kill between
///   the open and the close still leaks the mapping. Saying otherwise would be worse
///   than not having the guard, because it would stop someone looking.
///
/// What makes that residual leak survivable is [`furnish_mapper_name`], not this: the
/// name is unique per container, process and run, so a leaked mapping collides with
/// nothing and the next run is unaffected. `cryptsetup status` on it names the loop
/// device, and `dmsetup ls` lists it; it costs a stale entry, not a destroyed disk.
struct FurnishMapping {
    name: String,
    path: PathBuf,
    /// False under a dry runner, where nothing was really mapped.
    live: bool,
    closed: bool,
}

impl FurnishMapping {
    /// Map `loop_dev` through `header` under a name nothing else is using.
    fn open<R: Runner>(
        sys: &mut Sys<R>,
        header: &Path,
        loop_dev: &Path,
        passphrase: &[u8],
        name: String,
    ) -> Result<Self, ProvisionError> {
        let live = sys.runner().is_live();
        let path = sys.luks_open(header, loop_dev, &name, passphrase, false)?;
        Ok(Self {
            name,
            path,
            live,
            closed: false,
        })
    }

    /// The `/dev/mapper/...` path.
    fn path(&self) -> &Path {
        &self.path
    }

    /// Close now, reporting failure, rather than swallowing it at drop.
    fn close<R: Runner>(mut self, sys: &mut Sys<R>) -> Result<(), ProvisionError> {
        sys.luks_close(&self.name)?;
        // Only after it succeeded, so a close that fails because the filesystem is
        // still busy still gets the drop handler's warning and its recovery line.
        self.closed = true;
        Ok(())
    }
}

impl Drop for FurnishMapping {
    fn drop(&mut self) {
        if self.closed || !self.live {
            return;
        }
        // Best effort, and never a panic: a drop that panics while another error is
        // unwinding aborts the process and loses the error that mattered.
        let mut sys = Sys::new(oubliette_sys::Live);
        if let Err(e) = sys.luks_close(&self.name) {
            eprintln!(
                "warning: could not close the temporary mapping {}: {e}\n  \
                 Run `cryptsetup close {}` before provisioning again, or the next run \
                 will fail after the device has been written.",
                self.name, self.name
            );
        }
    }
}

/// A mount of a furnished container, released even if the thread unwinds.
///
/// [`furnish_container`] documents the mount as torn down "on every path that reached
/// them, including a panic". [`FurnishMapping`] made that true of the mapping; the
/// unmount was a plain call, which an unwind between the mount and it skips by
/// construction -- an explicit call is not panic-safe, whatever the sentence asserted.
///
/// And it does not stop at a leaked mount. `FurnishMapping::drop` then runs
/// `luks_close` against a filesystem that is still mounted, which fails, so it prints
/// a `cryptsetup close` line that cannot succeed until someone unmounts; and the
/// `loop_detach` further up is never reached either. One unwind left a mount, an open
/// mapping and an attached loop device over a byte range of the stick, with a warning
/// naming only the middle one.
///
/// Modeled on `FurnishMapping` down to the detail of not holding `sys`: the drop makes
/// its own live one, so the guard costs nothing at the call site.
struct FurnishMount {
    mountpoint: PathBuf,
    /// False under a dry runner, where nothing was really mounted.
    live: bool,
    unmounted: bool,
}

impl FurnishMount {
    /// Mount `mapper` at `mountpoint`.
    fn mount<R: Runner>(
        sys: &mut Sys<R>,
        mapper: &Path,
        mountpoint: PathBuf,
    ) -> Result<Self, ProvisionError> {
        let live = sys.runner().is_live();
        sys.mount(mapper, &mountpoint, "ext4")?;
        Ok(Self {
            mountpoint,
            live,
            unmounted: false,
        })
    }

    /// Unmount now, reporting failure, rather than swallowing it at drop.
    fn unmount<R: Runner>(mut self, sys: &mut Sys<R>) -> Result<(), ProvisionError> {
        sys.unmount(&self.mountpoint)?;
        // Only after it succeeded, so an unmount that fails because something is still
        // holding the filesystem still gets the drop handler's warning.
        self.unmounted = true;
        Ok(())
    }
}

impl Drop for FurnishMount {
    fn drop(&mut self) {
        if self.unmounted || !self.live {
            return;
        }
        // Best effort, and never a panic, for the same reason as above.
        let mut sys = Sys::new(oubliette_sys::Live);
        if let Err(e) = sys.unmount(&self.mountpoint) {
            eprintln!(
                "warning: could not unmount {}: {e}\n  \
                 Run `umount {}` before provisioning again. Until it is unmounted the \
                 temporary mapping over it cannot be closed either.",
                self.mountpoint.display(),
                self.mountpoint.display()
            );
        }
    }
}

/// A mapper name no other container, run, or process is using.
///
/// The name is machine-global, so a fixed one collides three ways: with a mapping left
/// behind by an interrupted run, with a second `provision` running on another stick,
/// and with this project's own end-to-end tests, which call `provision` from parallel
/// threads (`Scratch::namespaced` and `LoopDevice::new(tag)` exist to make exactly
/// that safe, and a fixed name here would have undone both).
fn furnish_mapper_name(container: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let safe: String = container
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        // Bounded, because the prefix below is already around 30 characters and
        // device-mapper's DM_NAME_LEN leaves 127 usable. Container names are checked
        // for emptiness and duplication and nothing else, so a long one would
        // otherwise fail `cryptsetup open` in the post-wipe window this whole function
        // exists to keep clear. The name only has to be unique and recognizable, and
        // the counter below is what makes it unique.
        .take(64)
        .collect();
    format!("oubliette-furnish-{}-{n}-{safe}", std::process::id())
}

/// Create and populate the filesystem inside a freshly formatted container.
///
/// ## Why this is provisioning's job
///
/// None of the three initramfs families creates anything. Each was read rather than
/// assumed, and each wants something different in the same filesystem:
///
/// - **casper** accepts any block device at `/dev/disk/by-label/writable`, mounts it at
///   `/cow`, and then moves everything at its root into `upper/` unless that directory
///   already exists -- see [`oubliette_boot::CASPER_UPPER_DIR`], which is why one of
///   the directories created here belongs to casper and not to us.
/// - **dracut** is pointed at the device by name, but `do_live_overlay()` requires the
///   overlay to exist already -- a writable regular file, or a directory with a sibling
///   `ovlwork`. If neither is there it warns "All root filesystem changes will be lost
///   on shutdown" and uses RAM.
/// - **live-boot** matches the label (told to look for `writable` rather than its
///   default) and then wants a readable `persistence.conf`, or it closes the overlay it
///   just found.
///
/// So one ext4 labeled [`oubliette_boot::PERSISTENCE_LABEL`] carrying an overlay
/// directory, its work directory, casper's `upper` and `work`, and a
/// `persistence.conf` satisfies all three *and* survives a casper boot. The
/// alternative is a stick that unlocks correctly and saves nothing, which is the
/// failure this project goes out of its way not to ship.
///
/// ## What this costs
///
/// Device-mapper, on the machine doing the provisioning. There is no way around it: a
/// filesystem can only be written into a LUKS container through the mapping, so
/// "usable encrypted persistence" and "provisioning needs device-mapper" are the same
/// statement. [`check_device_mapper`] establishes it before anything is written.
///
/// The mount is released first and the mapping second -- that order and not the other,
/// because closing a mapping whose filesystem is still mounted fails. Both are torn
/// down on every path that reached them, including a panic, via [`FurnishMount`] and
/// [`FurnishMapping`]. The mount's half of that was an explicit call until recently,
/// which this sentence already claimed was panic-safe and which is not: see
/// [`FurnishMount`] for what an unwind between the mount and the unmount left behind.
fn furnish_container<R: Runner>(
    sys: &mut Sys<R>,
    container: &str,
    header: &Path,
    loop_dev: &Path,
    passphrase: &[u8],
    scratch: &crate::scratch::Scratch,
    progress: &mut dyn FnMut(&str),
) -> Result<(), ProvisionError> {
    progress("  creating the filesystem inside it");
    let mapping = FurnishMapping::open(
        sys,
        header,
        loop_dev,
        passphrase,
        furnish_mapper_name(container),
    )?;

    let result = furnish_open_container(sys, mapping.path(), scratch);
    let closed = mapping.close(sys);

    // Both errors reach the operator. Reporting only the first hid the fact that a
    // busy unmount leaves the mapping open too, which is what then holds the bounded
    // loop device and makes the detach fail with a third error about something else
    // again.
    match (result, closed) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(e)) => Err(e),
        (Err(e), Err(close_err)) => {
            progress(&format!(
                "  warning: the mapping could not be closed either: {close_err}"
            ));
            Err(e)
        }
    }
}

/// The part that runs with the container mapped: format, populate, unmount.
fn furnish_open_container<R: Runner>(
    sys: &mut Sys<R>,
    mapper: &Path,
    scratch: &crate::scratch::Scratch,
) -> Result<(), ProvisionError> {
    sys.make_filesystem(mapper, Filesystem::Ext4, oubliette_boot::PERSISTENCE_LABEL)?;

    let mountpoint = scratch.dir().join("furnish");
    if sys.runner().is_live() {
        std::fs::create_dir_all(&mountpoint).map_err(|source| ProvisionError::Furnish {
            what: format!("creating the mount point {}", mountpoint.display()),
            source,
        })?;
    }

    // Recorded under a dry runner as well as executed under a live one. A dry run is
    // the plan an operator reads before letting this touch a disk, so leaving the
    // mount and the unmount out of it under-reported the plan by two commands of five
    // -- and it meant no unit test could notice the unmount going missing, because
    // there was nothing in the recorded list to assert about.
    let mount = FurnishMount::mount(sys, mapper, mountpoint.clone())?;

    let populated = if sys.runner().is_live() {
        populate_container(&mountpoint)
    } else {
        Ok(())
    };
    let unmounted = mount.unmount(sys);
    if sys.runner().is_live() {
        let _ = std::fs::remove_dir(&mountpoint);
    }
    populated?;
    unmounted?;
    Ok(())
}

/// Write what each family looks for into a mounted container filesystem.
///
/// Five entries, three families, and only two of them are ours. See
/// [`oubliette_boot::CASPER_UPPER_DIR`] for why casper's `upper` is created by us: its
/// absence is what triggers the migration that would move the other two families'
/// markers out from under them on the first casper boot.
fn populate_container(root: &Path) -> Result<(), ProvisionError> {
    // The constants carry a leading slash because that is how dracut's and casper's
    // own parameters spell them, and `Path::join` would treat them as absolute.
    for dir in [
        oubliette_boot::OVERLAY_DIR,
        oubliette_boot::OVERLAY_WORK_DIR,
        oubliette_boot::CASPER_UPPER_DIR,
        oubliette_boot::CASPER_WORK_DIR,
    ] {
        let path = root.join(dir.trim_start_matches('/'));
        std::fs::create_dir_all(&path).map_err(|source| ProvisionError::Furnish {
            what: format!("creating {dir} inside the container"),
            source,
        })?;
    }
    std::fs::write(
        root.join(oubliette_boot::PERSISTENCE_CONF),
        oubliette_boot::PERSISTENCE_CONF_BODY,
    )
    .map_err(|source| ProvisionError::Furnish {
        what: format!(
            "writing {} inside the container",
            oubliette_boot::PERSISTENCE_CONF
        ),
        source,
    })?;
    Ok(())
}

fn role_name(r: RoleSpec) -> &'static str {
    match r {
        RoleSpec::Normal => "the real volume",
        RoleSpec::Decoy => "a decoy",
        RoleSpec::Duress => "a duress passphrase",
        RoleSpec::ReadOnly => "a read-only unlock",
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "assertions are the point in tests"
)]
mod tests {
    use super::*;
    use oubliette_manifest::ContainerSpec;
    use oubliette_sys::DryRun;
    use oubliette_vault::Role;

    const GIB: u64 = 1024 * 1024 * 1024;
    const SALT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn recipe() -> Recipe {
        let mut r = Recipe::new("test", 64 * GIB);
        r.vault_salt = Some(SALT.into());
        r.kdf = oubliette_vault::KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        }
        .into();
        r.containers = vec![
            ContainerSpec {
                name: "real".into(),
                bytes: 8 * GIB,
                slot: 4,
                role: RoleSpec::Normal,
                opens: None,
            },
            ContainerSpec {
                name: "cover".into(),
                bytes: 2 * GIB,
                slot: 1,
                role: RoleSpec::Decoy,
                opens: None,
            },
        ];
        r
    }

    fn secrets() -> Vec<ContainerSecret> {
        vec![
            ContainerSecret {
                name: "real".into(),
                passphrase: Zeroizing::new(b"real-pass".to_vec()),
            },
            ContainerSecret {
                name: "cover".into(),
                passphrase: Zeroizing::new(b"cover-pass".to_vec()),
            },
        ]
    }

    fn dry_run(r: &Recipe, fill: bool) -> (Vec<String>, Provisioned) {
        // A directory of this call's own: see Scratch::unique_for_test. These cases run
        // in parallel and the helper below is a real file that is unlinked on drop.
        let scratch = crate::scratch::Scratch::unique_for_test("provision-test").expect("scratch");
        // A stand-in for the statically linked helper, because provisioning now
        // refuses without one: a stick whose persistence entries cannot unlock
        // anything is not a stick anyone should be handed. Enough of an ELF file to
        // satisfy the check in oubliette_boot::initramfs, and the dry runner never
        // executes it.
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: secrets(),
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: fill,
            on_first_write: None,
            unlock_helper: Some(helper.path().to_path_buf()),
        };
        let mut sys = Sys::new(DryRun::default());
        let out = run(&mut sys, r, &mut opts).expect("dry run should succeed");
        let lines = sys.into_runner().lines();
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();
        (lines, out)
    }

    #[test]
    fn nothing_between_the_attach_and_the_detach_can_return() {
        /* The container loop is written so that every fallible step between
         * `sys.loop_attach` and `sys.loop_detach` is captured into a result and raised
         * afterwards, because a `?` inside it returns from `run` with a loop device
         * still bound over the container -- on a disk that has by then been
         * repartitioned, formatted and random-filled. The kernel then refuses to
         * re-read the partition table, so the retry dies waiting for partition nodes,
         * and nothing on screen mentions `losetup -d`.
         *
         * Two of them were not captured: the dry-run header write, and the scratch
         * write for a second passphrase -- which is reached on exactly the runs this
         * project exists for, a decoy with a duress entry or a read-only one.
         *
         * Asserted on the source because there is nothing else to ask. The leak is only
         * observable with a real block device and a real `losetup`, and the end-to-end
         * suite cannot make the scratch write fail. The test module is cut off first,
         * or the `?` in this very comment and in the assertion below would satisfy it.
         */
        let me = include_str!("provision.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let after = code
            .split_once("let loop_dev = sys.loop_attach(")
            .map(|(_, rest)| rest)
            .expect("run attaches a bounded loop device per container");
        // Past the attach's own `?`, which is right: a failed attach leaves nothing to
        // detach.
        let body = after
            .split_once(")?;")
            .map(|(_, rest)| rest)
            .expect("the attach propagates its own failure")
            .split_once("let detach = sys.loop_detach(")
            .map(|(body, _)| body)
            .expect("the block ends by detaching the loop device");
        let runnable: Vec<&str> = body
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .filter(|l| l.contains('?'))
            .collect();
        assert!(
            runnable.is_empty(),
            "these lines between the loop attach and the loop detach can return from \
             `run`, which leaks the loop device: {runnable:?}. Capture the failure into \
             a result and raise it after the detach, as the steps around it do."
        );
    }

    #[test]
    fn every_container_gets_a_filesystem_inside_it() {
        // Without one there is nothing for a live system to use as persistence: all
        // three initramfs families look for a POSIX filesystem on the unlocked device
        // and none of them creates one. The symptom is a stick that asks for a
        // passphrase, accepts it, and then saves nothing.
        let r = recipe();
        let (lines, _) = dry_run(&r, true);
        let mkfs: Vec<&String> = lines
            .iter()
            .filter(|l| l.starts_with("mkfs.ext4"))
            .collect();
        assert_eq!(
            mkfs.len(),
            r.containers.len(),
            "expected one ext4 per container, got {mkfs:?}"
        );
        for line in &mkfs {
            assert!(
                line.contains(&format!("-L {}", oubliette_boot::PERSISTENCE_LABEL)),
                "casper finds the overlay by label and has no parameter to change it: \
                 {line}"
            );
            assert!(
                line.contains("/dev/mapper/oubliette-furnish-"),
                "the filesystem must go inside the mapping, not onto the raw extent: \
                 {line}"
            );
        }

        // Distinct names, not one shared one. A fixed name collides with a mapping an
        // interrupted run left behind, with a second provision on another stick, and
        // with this crate's own end-to-end tests, which provision from parallel
        // threads.
        let mut names: Vec<&str> = lines
            .iter()
            .filter(|l| l.starts_with("cryptsetup open"))
            .filter_map(|l| {
                // Not the last token: the recorded form ends with the redaction
                // marker standing in for the passphrase on stdin.
                l.split_whitespace()
                    .find(|w| w.starts_with("oubliette-furnish-"))
            })
            .collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(
            names.len(),
            before,
            "two containers were mapped under the same name: {names:?}"
        );
    }

    #[test]
    fn the_device_mapper_check_tells_the_three_host_shapes_apart() {
        // Untested until now, like `check_tools`: both are reached only inside
        // `if sys.runner().is_live()`, and every unit test in this module uses a dry
        // runner. These two lines are what keeps a host without device-mapper from
        // losing its disk at the very end of a provisioning run.
        let dir = std::env::temp_dir().join("oubliette-dm-check");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Nothing there.
        let absent = dir.join("absent");
        let err = check_device_mapper_at(&absent).expect_err("a missing node is not usable");
        assert!(matches!(err, ProvisionError::NoDeviceMapper(_)), "{err:?}");

        // A regular file, which opens perfectly and means device-mapper is broken
        // rather than present. The comment on the check says a real machine has been
        // in this shape -- an earlier version of tests/lib-device-mapper.sh created
        // exactly such a file.
        let plain = dir.join("plain");
        std::fs::write(&plain, b"").unwrap();
        let err = check_device_mapper_at(&plain).expect_err("a regular file is not a dm node");
        let text = err.to_string();
        assert!(text.contains("not a character device"), "{text}");
        assert!(
            text.contains("plain"),
            "the path belongs in the message: {text}"
        );

        // And a real character device is accepted. /dev/null is one on any host this
        // runs on, which is what makes this half assertable without root.
        let real = Path::new("/dev/null");
        if real.exists() {
            assert!(
                check_device_mapper_at(real).is_ok(),
                "a readable character device must be accepted"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_released_medium_takes_an_explicit_yes() {
        /* The one-stick install. After the menu's "copy to RAM first" entry, the stick
         * the installer booted from is mounted nowhere and writing it is safe -- it is
         * the only way to provision a stick when you have exactly one. What it costs is
         * the installer, so `--yes` is not enough on its own: that one means "yes, erase
         * the disk I named", and this is a different question. */
        let root = std::env::temp_dir().join("oubliette-overwrite-installer");
        let _ = std::fs::remove_dir_all(&root);
        let disk = |name: &str| {
            let d = root.join("block").join(name);
            std::fs::create_dir_all(d.join("queue")).unwrap();
            std::fs::write(d.join("size"), "2097152\n").unwrap();
            std::fs::write(d.join("removable"), "1\n").unwrap();
            std::fs::write(d.join("queue/rotational"), "0\n").unwrap();
            std::fs::create_dir_all(root.join("class/block")).unwrap();
            let _ = std::os::unix::fs::symlink(&d, root.join("class/block").join(name));
        };
        disk("sda");
        disk("sdb");

        // A completed toram: the tmpfs live-boot moved onto the medium's mountpoint,
        // and sda -- which carries the image -- mounted nowhere.
        let released = "tmpfs /run/live/medium tmpfs ro 0 0\n";
        assert!(
            crate::disks::medium_released(released),
            "the fixture should read as released"
        );
        let media = vec!["sda".to_string()];
        let in_use = || crate::disks::InUse {
            mounts: released,
            swaps: "",
            media: &media,
            unread: &[],
            medium_free: true,
            zfs_imported: false,
        };

        // Without the flag: refused, and the refusal is the cost, not a bare "no".
        let said = refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/sda"), false)
            .expect_err("the installer's own stick must take an explicit yes")
            .to_string();
        assert!(said.contains("overwrites the installer itself"), "{said}");
        assert!(said.contains("--overwrite-installer"), "{said}");
        assert!(said.contains("Nothing was written"), "{said}");

        // With it: allowed.
        refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/sda"), true)
            .expect("--overwrite-installer is what makes a one-stick install possible");

        // The other disk needs no such thing either way.
        for ack in [false, true] {
            refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/sdb"), ack)
                .expect("an ordinary target is unaffected");
        }

        /* And the flag does not reach past its own question. A medium that was NOT
         * released is still blocked outright -- it is mounted, something is reading it
         * -- and no amount of asking makes that safe. This is the assertion that keeps
         * the flag from becoming a general-purpose override. */
        let mounted = "/dev/sda1 /run/live/medium iso9660 ro 0 0\n";
        let part = root.join("block/sda/sda1");
        std::fs::create_dir_all(&part).unwrap();
        std::fs::write(part.join("partition"), "1\n").unwrap();
        let _ = std::os::unix::fs::symlink(&part, root.join("class/block/sda1"));
        let still = crate::disks::InUse {
            mounts: mounted,
            swaps: "",
            media: &media,
            unread: &[],
            medium_free: crate::disks::medium_released(mounted),
            zfs_imported: false,
        };
        let said = refuse_a_disk_in_use(&root, still, Path::new("/dev/sda"), true)
            .expect_err("a mounted medium must be refused whatever was passed")
            .to_string();
        assert!(said.contains("booted from"), "{said}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_disk_the_installer_is_running_from_is_refused() {
        /* The graphical installer has always grayed that disk out of the list it
         * offers. This path had no such check at all, so `oubliette provision --device
         * /dev/sdX --yes` wrote whatever it was pointed at -- and it is the path the
         * text on a machine whose interface failed to start tells the reader to use,
         * with two identical sticks in two identical ports and no way to tell which
         * is which. */
        let root = std::env::temp_dir().join("oubliette-refuse-in-use");
        let _ = std::fs::remove_dir_all(&root);
        let disk = |name: &str| {
            let d = root.join("block").join(name);
            std::fs::create_dir_all(d.join("queue")).unwrap();
            std::fs::write(d.join("size"), "2097152\n").unwrap();
            std::fs::write(d.join("removable"), "1\n").unwrap();
            std::fs::write(d.join("queue/rotational"), "0\n").unwrap();
            std::fs::create_dir_all(root.join("class/block")).unwrap();
            let _ = std::os::unix::fs::symlink(&d, root.join("class/block").join(name));
        };
        let partition = |of: &str, name: &str| {
            let p = root.join("block").join(of).join(name);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("partition"), "1\n").unwrap();
            let _ = std::os::unix::fs::symlink(&p, root.join("class/block").join(name));
        };
        disk("sda");
        disk("sdb");
        partition("sda", "sda1");
        let mounts = "/dev/sda1 /run/live/medium iso9660 ro 0 0\n";
        let in_use = || crate::disks::InUse::mounted(mounts);

        let refused = refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/sda"), false)
            .expect_err("the disk the installer booted from must be refused");
        let said = refused.to_string();
        assert!(said.contains("booted from"), "{said}");
        // The message has to answer the question the reader actually has, which is
        // which of the two sticks in front of them to name.
        assert!(said.contains("two sticks"), "{said}");
        assert!(said.contains("Nothing was written"), "{said}");

        // The one they mean is not refused. A check that said no to everything would
        // pass the half above and be useless.
        refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/sdb"), false)
            .expect("the other stick must still be usable");

        // And an image file, which is how provisioning is tested and exercised.
        refuse_a_disk_in_use(&root, in_use(), Path::new("/tmp/stick.img"), false)
            .expect("an image file is not a disk the system is using");

        // A mounted filesystem is the other way this fires, and its reason is written
        // for the interface's list, where it stands alone. Spliced into a sentence it
        // said "is in use by the running system: in use: something is mounted...".
        partition("sdb", "sdb2");
        let also_mounted = format!("{mounts}/dev/sdb2 /home ext4 rw 0 0\n");
        let said = refuse_a_disk_in_use(
            &root,
            crate::disks::InUse::mounted(&also_mounted),
            Path::new("/dev/sdb"),
            false,
        )
        .expect_err("a disk with a mounted filesystem must be refused")
        .to_string();
        assert!(
            said.starts_with("/dev/sdb is in use by the running system: something is mounted"),
            "{said}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_disk_the_kernel_will_not_write_is_refused_as_such_and_not_as_in_use() {
        // The in-use refusal goes on to say which of two sticks to name and what to
        // unmount. Neither moves a write-protect switch, and an eMMC's boot area is
        // nobody's stick, so each gets the plain reason and nothing else.
        let root = std::env::temp_dir().join("oubliette-refuse-not-writable");
        let _ = std::fs::remove_dir_all(&root);
        let disk = |name: &str, ro: &str| {
            let d = root.join("block").join(name);
            std::fs::create_dir_all(d.join("queue")).unwrap();
            std::fs::write(d.join("size"), "8192\n").unwrap();
            std::fs::write(d.join("removable"), "1\n").unwrap();
            std::fs::write(d.join("ro"), format!("{ro}\n")).unwrap();
            std::fs::create_dir_all(root.join("class/block")).unwrap();
            let _ = std::os::unix::fs::symlink(&d, root.join("class/block").join(name));
        };
        disk("sdb", "1");
        disk("sdc", "0");
        disk("mmcblk0boot0", "1");
        let in_use = crate::disks::InUse::default;

        let err = refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/sdb"), false)
            .expect_err("a read-only disk must be refused");
        assert!(
            matches!(err, ProvisionError::NotWritable { .. }),
            "a read-only disk was reported as in use: {err}"
        );
        let said = err.to_string();
        assert!(
            said.starts_with("/dev/sdb cannot be written: read-only:"),
            "{said}"
        );
        assert!(said.contains("Nothing was written"), "{said}");
        assert!(!said.contains("two sticks"), "{said}");

        let err = refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/mmcblk0boot0"), false)
            .expect_err("an eMMC boot area must be refused");
        assert!(matches!(err, ProvisionError::NotWritable { .. }), "{err}");
        assert!(err.to_string().contains("eMMC mmcblk0"), "{err}");

        refuse_a_disk_in_use(&root, in_use(), Path::new("/dev/sdc"), false)
            .expect("a writable, unused disk is not refused");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_partition_is_refused_and_names_the_disk_to_use_instead() {
        // Everything below the pre-flight rewrites the partition table of whatever it
        // is handed. Given `/dev/sdb1` it would compose `/dev/sdb1p1` -- the trailing
        // digit also triggers the `p` -- and find out only once the table was gone.
        let root = std::env::temp_dir().join("oubliette-partition-of");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sdb/sdb1")).unwrap();
        std::fs::write(root.join("sdb/sdb1/partition"), "1\n").unwrap();
        std::os::unix::fs::symlink(root.join("sdb/sdb1"), root.join("sdb1")).unwrap();

        assert_eq!(
            partition_of(&root, Path::new("/dev/sdb1")).as_deref(),
            Some("sdb"),
            "a partition has to be recognized, and name its disk"
        );
        assert_eq!(
            partition_of(&root, Path::new("/dev/sdb")),
            None,
            "a whole disk is not a partition"
        );
        assert_eq!(
            partition_of(&root, Path::new("/dev/sdz9")),
            None,
            "something sysfs has never heard of is not a partition either"
        );

        // And the message says what to do instead, which is the point of refusing
        // rather than failing later.
        let err = ProvisionError::NotAWholeDisk {
            path: "/dev/sdb1".into(),
            disk: "sdb".into(),
        };
        let text = err.to_string();
        assert!(text.contains("pass /dev/sdb"), "{text}");
        assert!(text.contains("Nothing was written"), "{text}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_tool_is_caught_before_anything_is_written() {
        // The whole point of the pre-flight: mkfs.ext4, mount and umount are reached
        // only at the very end, after the partition table has been rewritten and the
        // persistence partition filled. Discovering one is absent then costs the disk.
        assert_eq!(
            missing_tool(&[]),
            Some(REQUIRED_TOOLS[0]),
            "an empty PATH should fail on the first required tool"
        );

        // And a directory holding one of them satisfies that one and no other.
        let scratch = crate::scratch::Scratch::unique_for_test("tool-check").expect("scratch");
        let stand_in = scratch.put(REQUIRED_TOOLS[0], b"#!/bin/sh\n").expect("put");
        let found = missing_tool(std::slice::from_ref(&scratch.dir().to_path_buf()));
        assert_eq!(
            found,
            Some(REQUIRED_TOOLS[1]),
            "only {} was on the path, so the next tool should be the one reported",
            REQUIRED_TOOLS[0]
        );
        drop(stand_in);
        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    /// Upstream casper's first-boot migration, replayed over a directory.
    ///
    /// Transcribed from `scripts/casper`: if `upper/` is absent it is created and
    /// everything else at the root is moved into it, except the five names casper
    /// excludes. See [`oubliette_boot::CASPER_UPPER_DIR`] for the original.
    fn replay_casper_migration(root: &std::path::Path) {
        const EXCLUDED: &[&str] = &["lost+found", "upper", "log", "crash"];
        if !root.join("upper").is_dir() {
            std::fs::create_dir_all(root.join("upper")).expect("mkdir upper");
            for entry in std::fs::read_dir(root).expect("read_dir").flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if EXCLUDED.contains(&name.as_str()) || name.starts_with("install-logs-") {
                    continue;
                }
                std::fs::rename(entry.path(), root.join("upper").join(&name))
                    .expect("the move casper does");
            }
        }
        std::fs::create_dir_all(root.join("work")).expect("mkdir work");
    }

    #[test]
    fn a_furnished_container_survives_caspers_first_boot() {
        // The check for the bug this crate's furnishing was rewritten to fix, and the
        // one that was missing: the only coverage was the sandbox's device-mapper
        // tier, which needs root and a mappable kernel, so deleting casper's two
        // directories from populate_container left `cargo test` entirely green on the
        // machine most people would run it on.
        //
        // populate_container writes plain directories and one file, so it can be
        // pointed at a scratch directory and the migration replayed over the result.
        let scratch = crate::scratch::Scratch::unique_for_test("furnish-layout").expect("scratch");
        let root = scratch.dir().join("container");
        std::fs::create_dir_all(&root).expect("mkdir");
        populate_container(&root).expect("populate");

        let needed = [
            oubliette_boot::OVERLAY_DIR,
            oubliette_boot::OVERLAY_WORK_DIR,
            oubliette_boot::CASPER_UPPER_DIR,
            oubliette_boot::CASPER_WORK_DIR,
        ];
        for dir in needed {
            assert!(
                root.join(dir.trim_start_matches('/')).is_dir(),
                "{dir} is missing from a freshly furnished container"
            );
        }
        let conf = std::fs::read_to_string(root.join(oubliette_boot::PERSISTENCE_CONF))
            .expect("persistence.conf");
        assert_eq!(conf, oubliette_boot::PERSISTENCE_CONF_BODY);

        // Now the part that matters. casper moves everything at the root into upper/
        // unless upper/ is already there, and its exclusion list does not cover the
        // other two families' markers -- so without CASPER_UPPER_DIR this relocates
        // them and dracut and live-boot find nothing on the next boot.
        replay_casper_migration(&root);

        for dir in [
            oubliette_boot::OVERLAY_DIR,
            oubliette_boot::OVERLAY_WORK_DIR,
        ] {
            assert!(
                root.join(dir.trim_start_matches('/')).is_dir(),
                "casper's migration moved {dir} into upper/, so dracut would fall back \
                 to a RAM overlay and say nothing about it"
            );
        }
        assert!(
            root.join(oubliette_boot::PERSISTENCE_CONF).is_file(),
            "casper's migration moved persistence.conf into upper/, so live-boot would \
             close the overlay it just found"
        );

        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    #[test]
    fn the_pre_flight_covers_every_program_provisioning_runs() {
        // Checked against the plan, in both directions.
        //
        // The first version of this test asserted only that each entry of
        // REQUIRED_TOOLS appeared somewhere in oubliette-sys's source. That is the
        // harmless direction: dropping a tool from the list -- the drift that costs
        // somebody a disk, because the miss then surfaces after the fill -- left it
        // green. It also could not tell a `checked` invocation from a best-effort one,
        // and waved `partprobe` through for exactly that reason.
        //
        // A dry run records every command provisioning would issue, so the list can be
        // compared against the real thing instead of against a substring search.
        let (lines, _) = dry_run(&recipe(), true);
        let mut ran: Vec<&str> = lines
            .iter()
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        ran.sort_unstable();
        ran.dedup();

        // The one the plan contains that the pre-flight deliberately does not require.
        // See REQUIRED_TOOLS: it is invoked with `let _ = run(...)`, so provisioning
        // continues without it.
        const BEST_EFFORT: &[&str] = &["partx"];

        for program in &ran {
            assert!(
                REQUIRED_TOOLS.contains(program) || BEST_EFFORT.contains(program),
                "{program} is in the plan but neither required nor listed as \
                 best-effort, so a host without it loses its disk before finding out"
            );
        }
        for tool in REQUIRED_TOOLS {
            assert!(
                ran.contains(tool),
                "{tool} is required up front but provisioning never runs it, so this \
                 refuses on hosts that would have worked"
            );
        }

        // And the best-effort one must stay out of the list. Without this the test
        // passes when it is added back, because both directions above are satisfied
        // by a program that is in the plan -- which is how `partprobe`, which this step
        // used to run, came to be required, refusing on any host without parted for a
        // command whose failure provisioning is written to shrug off.
        for program in BEST_EFFORT {
            assert!(
                !REQUIRED_TOOLS.contains(program),
                "{program} is invoked with `let _ = run(...)`, so requiring it up front \
                 refuses on hosts that would have worked"
            );
        }
    }

    #[test]
    fn the_container_filesystem_is_mounted_and_unmounted_in_the_plan() {
        // A dry run is the plan an operator reads before letting this touch a disk, so
        // it has to carry every step. It also makes the unmount assertable: with the
        // mount missing from the recorded list, deleting the unmount from the code
        // broke nothing that any test could see.
        let r = recipe();
        let (lines, _) = dry_run(&r, true);
        let mounts = lines.iter().filter(|l| l.starts_with("mount ")).count();
        let unmounts = lines.iter().filter(|l| l.starts_with("umount ")).count();
        assert_eq!(
            mounts,
            r.containers.len(),
            "expected one mount per container:\n{lines:#?}"
        );
        assert_eq!(
            unmounts, mounts,
            "{mounts} mounts and {unmounts} unmounts:\n{lines:#?}"
        );
        // And in that order, per container: closing a mapping whose filesystem is
        // still mounted fails.
        let first_mount = lines.iter().position(|l| l.starts_with("mount ")).unwrap();
        let first_unmount = lines.iter().position(|l| l.starts_with("umount ")).unwrap();
        let first_close = lines
            .iter()
            .position(|l| l.starts_with("cryptsetup close"))
            .unwrap();
        assert!(
            first_mount < first_unmount && first_unmount < first_close,
            "mount {first_mount}, umount {first_unmount}, close {first_close}:\n{lines:#?}"
        );
    }

    #[test]
    fn every_container_opened_for_formatting_is_closed_again() {
        // A leaked mapping holds the bounded loop device open, so the detach that
        // follows fails too and the error reported is about a loop device rather than
        // about whatever actually went wrong.
        let (lines, _) = dry_run(&recipe(), true);
        let opens = lines
            .iter()
            .filter(|l| l.starts_with("cryptsetup open"))
            .count();
        let closes = lines
            .iter()
            .filter(|l| l.starts_with("cryptsetup close"))
            .count();
        assert_eq!(
            opens, closes,
            "{opens} opens and {closes} closes:\n{lines:#?}"
        );
        assert!(opens > 0, "nothing was opened at all:\n{lines:#?}");
    }

    #[test]
    fn a_container_is_formatted_while_its_loop_device_is_still_bounded() {
        // The mapping has to sit on the bounded loop device, not on the whole
        // partition: a detached header's data segment is "whole device", so a mapping
        // made after the detach would reach into the next container.
        let (lines, _) = dry_run(&recipe(), true);
        let first_attach = lines
            .iter()
            .position(|l| l.starts_with("losetup"))
            .expect("a losetup");
        let first_open = lines
            .iter()
            .position(|l| l.starts_with("cryptsetup open"))
            .expect("a cryptsetup open");
        let first_detach = lines
            .iter()
            .position(|l| l.contains("losetup") && l.contains("--detach"))
            .expect("a detach");
        assert!(
            first_attach < first_open && first_open < first_detach,
            "attach at {first_attach}, open at {first_open}, detach at \
             {first_detach}:\n{lines:#?}"
        );
    }

    #[test]
    fn the_boot_chain_is_installed_after_the_filesystems_exist() {
        // grub-mkimage and the mtools copies must come after mkfs, or there is no
        // filesystem to write into.
        let (lines, _) = dry_run(&recipe(), true);
        let last_mkfs = lines
            .iter()
            .rposition(|l| l.starts_with("mkfs."))
            .expect("mkfs");
        let mkimage = lines
            .iter()
            .position(|l| l.starts_with("grub-mkimage"))
            .expect("grub-mkimage");
        let first_copy = lines
            .iter()
            .position(|l| l.starts_with("mcopy"))
            .expect("mcopy");
        assert!(
            last_mkfs < mkimage,
            "built the bootloader before formatting: {lines:?}"
        );
        assert!(
            last_mkfs < first_copy,
            "copied onto an unformatted ESP: {lines:?}"
        );
    }

    #[test]
    fn provisioning_produces_a_boot_menu() {
        let (_, out) = dry_run(&recipe(), true);
        assert!(
            out.grub_cfg.contains("menuentry "),
            "no menu entries generated"
        );
        assert!(
            out.grub_cfg
                .contains(&format!("--set=payload {}", out.payload_uuid)),
            "the menu must search for the payload UUID it was given"
        );
    }

    /// A recipe carrying one image, so the menu generator has something to refuse.
    fn recipe_with_iso(path: &str) -> Recipe {
        let mut r = recipe();
        r.isos = vec![oubliette_manifest::IsoEntry {
            path: path.into(),
            bytes: 2 * GIB,
            sha256: "b".repeat(64),
            recipe: oubliette_manifest::BootRecipe::Casper,
            volume_id: Some("UBUNTU".into()),
            has_loopback_cfg: false,
            label: None,
            extra_cmdline: None,
        }];
        r
    }

    /// Like `dry_run`, but for a recipe expected to be refused: the error, and every
    /// command that reached the runner before it.
    fn dry_run_err(r: &Recipe) -> (Vec<String>, ProvisionError) {
        let scratch =
            crate::scratch::Scratch::unique_for_test("provision-refused").expect("scratch");
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: secrets(),
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: false,
            on_first_write: None,
            unlock_helper: Some(helper.path().to_path_buf()),
        };
        let mut sys = Sys::new(DryRun::default());
        let err = run(&mut sys, r, &mut opts).expect_err("this recipe must be refused");
        let lines = sys.into_runner().lines();
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();
        (lines, err)
    }

    #[test]
    fn the_first_write_is_announced_before_it_happens_and_a_refused_run_announces_none() {
        /* The installer counts its job as having written from `on_first_write`, and
         * that decides whether a failure reaches the page as "Nothing was written",
         * with the latch given back so the person can start again, or as a partly
         * provisioned disk with no way back. So it has to come before every command
         * that touches the device, and not at all from a run its pre-flight refused.
         *
         * A runner that writes into the same log as the callback, so the order between
         * them can be read: the dry runner keeps a list of its own, which cannot say
         * what happened before what.
         *
         * Mutation: announcing after the partition-table wipe fails the first
         * assertion; announcing at the top of `run`, ahead of the pre-flight, fails
         * the last. */
        type Log = std::rc::Rc<std::cell::RefCell<Vec<String>>>;
        struct Logged(Log);
        impl Runner for Logged {
            fn run(
                &mut self,
                inv: oubliette_sys::Invocation,
            ) -> Result<oubliette_sys::Output, oubliette_sys::SysError> {
                self.0.borrow_mut().push(inv.redacted());
                Ok(oubliette_sys::Output {
                    code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            fn is_live(&self) -> bool {
                false
            }
        }
        let attempt = |secrets: Vec<ContainerSecret>| {
            let log: Log = Log::default();
            let scratch =
                crate::scratch::Scratch::unique_for_test("provision-first-write").expect("scratch");
            let helper = scratch
                .put("fake-unlock", b"\x7fELF stand-in for the real helper")
                .expect("fake helper");
            let mut noise = |_: &str| {};
            let marks = std::rc::Rc::clone(&log);
            let mut first_write = move || marks.borrow_mut().push("<first write>".into());
            let mut opts = Options {
                overwrite_installer: false,
                device: PathBuf::from("/dev/sdx"),
                secrets,
                keyslot_cost: KeyslotCost {
                    memory_kib: 32768,
                    iterations: 4,
                    parallel: 1,
                },
                scratch: &scratch,
                progress: &mut noise,
                fill_persistence: false,
                unlock_helper: Some(helper.path().to_path_buf()),
                on_first_write: Some(&mut first_write),
            };
            let mut sys = Sys::new(Logged(std::rc::Rc::clone(&log)));
            let outcome = run(&mut sys, &recipe(), &mut opts).map(|_| ());
            drop(helper);
            std::fs::remove_dir_all(scratch.dir()).ok();
            let lines = log.borrow().clone();
            (outcome, lines)
        };

        let (outcome, lines) = attempt(secrets());
        assert!(outcome.is_ok(), "the dry run failed: {outcome:?}");
        assert_eq!(
            lines.first().map(String::as_str),
            Some("<first write>"),
            "a command was run before the first write was announced: {lines:?}"
        );
        assert!(
            lines
                .get(1)
                .is_some_and(|l| l.starts_with("sgdisk --zap-all")),
            "the first command after the announcement should be the wipe: {lines:?}"
        );
        assert_eq!(
            lines.iter().filter(|l| *l == "<first write>").count(),
            1,
            "announced more than once: {lines:?}"
        );

        // A run the pre-flight refuses -- here for a container with no passphrase --
        // runs nothing and announces nothing.
        let (outcome, lines) = attempt(Vec::new());
        assert!(
            matches!(outcome, Err(ProvisionError::MissingPassphrase(_))),
            "{outcome:?}"
        );
        assert!(
            lines.is_empty(),
            "a refused run announced or ran something: {lines:?}"
        );
    }

    #[test]
    fn an_image_name_the_menu_cannot_carry_is_refused_before_the_disk_is_touched() {
        // The generator runs at the very end of provisioning, so it used to refuse
        // `Windows 11 Pro.iso` after the GPT had been rewritten, every filesystem made
        // and the persistence partition filled with random bytes. Correct, and far too
        // late: by then the disk the person wanted to keep is gone.
        let (lines, err) = dry_run_err(&recipe_with_iso("Windows 11 Pro.iso"));
        assert!(
            matches!(err, ProvisionError::Boot(_)),
            "the refusal should name the boot menu: {err}"
        );
        assert!(
            err.to_string().contains("whitespace"),
            "the message should say what is wrong with the name: {err}"
        );
        // The real assertion. Not "an error was returned" -- it was returned before,
        // too -- but that nothing was run first.
        assert!(
            lines.is_empty(),
            "the disk was touched before the refusal: {lines:?}"
        );
    }

    #[test]
    fn an_apostrophe_in_an_image_name_is_refused_before_the_disk_is_touched() {
        // A separate refusal in the generator, from `grub_single_quote` rather than
        // `check_path_usable`, and the reason the pre-flight generates the menu instead
        // of repeating one character test: both arrive, and so would a third.
        let (lines, err) = dry_run_err(&recipe_with_iso("Andy's build.iso"));
        assert!(matches!(err, ProvisionError::Boot(_)), "{err}");
        assert!(
            lines.is_empty(),
            "the disk was touched before the refusal: {lines:?}"
        );
    }

    #[test]
    fn a_volume_id_the_kernel_line_cannot_carry_is_refused_before_the_disk_is_touched() {
        // Not a name anyone chose -- it is recorded inside the image -- and the only
        // thing to do about it is to say so before the wipe rather than after.
        let mut r = recipe_with_iso("ubuntu.iso");
        r.isos[0].recipe = oubliette_manifest::BootRecipe::Dracut;
        r.isos[0].volume_id = Some("Fedora 42 Workstation".into());
        let (lines, err) = dry_run_err(&r);
        assert!(matches!(err, ProvisionError::Boot(_)), "{err}");
        assert!(
            lines.is_empty(),
            "the disk was touched before the refusal: {lines:?}"
        );
    }

    #[test]
    fn a_missing_unlock_helper_is_refused_before_the_disk_is_touched() {
        // The helper is read at the very end of provisioning, to build the archive the
        // persistence entries append to the distribution's initrd. On a machine where it
        // is not installed, provisioning used to wipe the partition table, make every
        // filesystem, format both containers, fill the persistence partition with random
        // bytes -- most of an hour on a real stick -- seal the vault, and only then stop.
        //
        // The installer already resolved it early, with a comment saying exactly this.
        // The command-line path did not.
        let scratch =
            crate::scratch::Scratch::unique_for_test("provision-no-helper").expect("scratch");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: secrets(),
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: false,
            on_first_write: None,
            // Explicitly a path that is not there, rather than None: None would fall
            // back to searching the usual places, and on a machine that happens to have
            // the helper installed this test would quietly stop testing anything.
            unlock_helper: Some(PathBuf::from("/nonexistent/oubliette-unlock")),
        };
        let mut sys = Sys::new(DryRun::default());
        let err = run(&mut sys, &recipe(), &mut opts).expect_err("a missing helper must refuse");
        let lines = sys.into_runner().lines();
        std::fs::remove_dir_all(scratch.dir()).ok();

        assert!(matches!(err, ProvisionError::Boot(_)), "{err}");
        assert!(
            lines.is_empty(),
            "the disk was touched before the refusal: {lines:?}"
        );
    }

    #[test]
    fn a_helper_that_is_not_an_elf_binary_is_refused_before_the_disk_is_touched() {
        // `initramfs::archive` refuses a helper that is not an ELF binary, because an
        // archive carrying something that cannot execute will not unlock anything. That
        // refusal was also at the end, after the wipe.
        let scratch =
            crate::scratch::Scratch::unique_for_test("provision-bad-helper").expect("scratch");
        let bogus = scratch
            .put("not-elf", b"#!/bin/sh\necho this is not an ELF binary\n")
            .expect("write");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: secrets(),
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: false,
            on_first_write: None,
            unlock_helper: Some(bogus.path().to_path_buf()),
        };
        let mut sys = Sys::new(DryRun::default());
        let err = run(&mut sys, &recipe(), &mut opts).expect_err("a non-ELF helper must refuse");
        let lines = sys.into_runner().lines();
        drop(bogus);
        std::fs::remove_dir_all(scratch.dir()).ok();

        assert!(matches!(err, ProvisionError::Boot(_)), "{err}");
        assert!(
            lines.is_empty(),
            "the disk was touched before the refusal: {lines:?}"
        );
    }

    #[test]
    fn a_recipe_the_menu_accepts_still_provisions() {
        // The pre-flight must not refuse a good recipe: a check that says no to
        // everything passes the three cases above and is useless.
        let (lines, _) = dry_run(&recipe_with_iso("ubuntu-24.04-desktop-amd64.iso"), false);
        assert!(
            lines.iter().any(|l| l.starts_with("sgdisk --zap-all")),
            "a good recipe should still provision: {lines:?}"
        );
    }

    #[test]
    fn the_partition_table_is_written_before_anything_else() {
        let (lines, _) = dry_run(&recipe(), true);
        assert!(lines[0].starts_with("sgdisk --zap-all"), "{:?}", lines[0]);
        let first_mkfs = lines
            .iter()
            .position(|l| l.starts_with("mkfs."))
            .expect("mkfs");
        let last_newpart = lines
            .iter()
            .rposition(|l| l.contains("--new="))
            .expect("new");
        assert!(
            last_newpart < first_mkfs,
            "formatted a partition before creating all of them"
        );
    }

    #[test]
    fn every_container_is_attached_with_an_explicit_size_limit() {
        // Without --sizelimit, container 'real' would reach into 'cover'.
        let (lines, out) = dry_run(&recipe(), true);
        let attaches: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("losetup") && l.contains("--sizelimit"))
            .collect();
        assert_eq!(
            attaches.len(),
            2,
            "expected one bounded attach per container: {lines:?}"
        );
        for c in &out.layout.containers {
            assert!(
                attaches
                    .iter()
                    .any(|l| l.contains(&format!("--offset {}", c.extent.offset))
                        && l.contains(&format!("--sizelimit {}", c.extent.length))),
                "no bounded attach for container {}: {attaches:?}",
                c.name
            );
        }
    }

    #[test]
    fn every_attached_loop_device_is_detached() {
        let (lines, _) = dry_run(&recipe(), true);
        let attach = lines
            .iter()
            .filter(|l| l.contains("losetup --find"))
            .count();
        let detach = lines
            .iter()
            .filter(|l| l.contains("losetup --detach"))
            .count();
        assert_eq!(attach, detach, "leaked a loop device: {lines:?}");
    }

    #[test]
    fn no_passphrase_appears_in_any_command_line() {
        let (lines, _) = dry_run(&recipe(), true);
        for l in &lines {
            assert!(!l.contains("real-pass"), "passphrase leaked: {l}");
            assert!(!l.contains("cover-pass"), "passphrase leaked: {l}");
        }
    }

    /// A recipe whose duress passphrase opens the decoy, the way one is meant to.
    fn recipe_with_duress() -> Recipe {
        let mut r = recipe();
        r.containers.push(ContainerSpec {
            name: "panic".into(),
            bytes: 0,
            slot: 3,
            role: RoleSpec::Duress,
            opens: Some("cover".into()),
        });
        r
    }

    fn secrets_with_duress() -> Vec<ContainerSecret> {
        let mut s = secrets();
        s.push(ContainerSecret {
            name: "panic".into(),
            passphrase: Zeroizing::new(b"panic-pass".to_vec()),
        });
        s
    }

    #[test]
    fn two_containers_with_one_passphrase_are_refused_before_anything_is_written() {
        /* Probing returns the lowest matching slot, so a duress passphrase equal to the
         * decoy's -- or the real volume's -- opens one silently in place of the other.
         * The CLI and the installer each refused it in a loop of their own, and no test
         * reached either; disabling both left every test green. `run` refuses it
         * itself now, in the pre-flight, so nothing is written.
         *
         * Mutation: dropping the check from `run` lets the dry run below succeed. */
        let mut same = secrets_with_duress();
        let cover = same
            .iter()
            .find(|s| s.name == "cover")
            .map(|s| s.passphrase.clone())
            .expect("the decoy has a passphrase");
        if let Some(panic) = same.iter_mut().find(|s| s.name == "panic") {
            panic.passphrase = cover;
        }
        assert_eq!(shared_passphrase(&same), Some(("cover", "panic")));
        assert_eq!(shared_passphrase(&secrets_with_duress()), None);

        let scratch =
            crate::scratch::Scratch::unique_for_test("shared-passphrase").expect("scratch");
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut noise = |_: &str| {};
        let mut wrote = false;
        let mut first_write = || wrote = true;
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: same,
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: false,
            unlock_helper: Some(helper.path().to_path_buf()),
            on_first_write: Some(&mut first_write),
        };
        let mut sys = Sys::new(DryRun::default());
        // Not `expect_err`, which would print the whole `Provisioned` -- a 16 MiB vault
        // as a list of numbers -- when the refusal is missing.
        let Err(err) = run(&mut sys, &recipe_with_duress(), &mut opts) else {
            panic!("two containers with one passphrase were provisioned");
        };
        drop(opts);
        assert!(
            matches!(
                err,
                ProvisionError::SharedPassphrase { ref first, ref second }
                    if first == "cover" && second == "panic"
            ),
            "{err}"
        );
        assert!(err.to_string().contains("Nothing was written"), "{err}");
        assert!(!wrote, "the refusal came after the first write");
        assert!(
            sys.into_runner().lines().is_empty(),
            "a refused run ran commands"
        );
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    /// A recipe whose read-only passphrase opens the real volume, as the docs describe.
    fn recipe_with_read_only() -> Recipe {
        let mut r = recipe();
        r.containers.push(ContainerSpec {
            name: "view".into(),
            bytes: 0,
            slot: 6,
            role: RoleSpec::ReadOnly,
            opens: Some("real".into()),
        });
        r
    }

    fn secrets_with_read_only() -> Vec<ContainerSecret> {
        let mut s = secrets();
        s.push(ContainerSecret {
            name: "view".into(),
            passphrase: Zeroizing::new(b"view-pass".to_vec()),
        });
        s
    }

    #[test]
    fn a_read_only_passphrase_opens_the_volume_it_names() {
        // What four places promise: "`read-only` -- opens the real volume, mapped
        // read-only -- a machine you do not trust to write". What happened: nothing
        // gave any container a second read-only passphrase, so a `read-only` entry was
        // provisioned as an ordinary container of its own -- an extent of its own, a
        // LUKS2 header of its own, an empty filesystem of its own. The passphrase
        // opened a volume with nothing in it, read-only, on a stick that had quietly
        // spent the space. The role byte, the helper's read-only mapping and
        // `plan_action` were all in place; the provisioner was not.
        let r = recipe_with_read_only();
        let scratch = crate::scratch::Scratch::unique_for_test("read-only").expect("scratch");
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: secrets_with_read_only(),
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: false,
            on_first_write: None,
            unlock_helper: Some(helper.path().to_path_buf()),
        };
        let mut sys = Sys::new(DryRun::default());
        let out = run(&mut sys, &r, &mut opts).expect("dry run should succeed");
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();

        let real = out.layout.container("real").expect("real").extent;
        let salt = oubliette_manifest::parse_vault_salt(SALT).expect("salt");
        let keying = Keying::new(&salt, r.kdf.into()).expect("keying");
        let opened = |pass: &[u8]| {
            oubliette_vault::probe(&out.vault, &Unlocker::derive(pass, keying).expect("derive"))
                .expect("probe")
        };

        let view = opened(b"view-pass").expect("the read-only passphrase must open a slot");
        assert_eq!(view.role, Role::ReadOnly, "it must be sealed as read-only");
        assert_eq!(view.slot, 6, "it must be in the slot the recipe gave it");
        assert_eq!(
            (view.extent.offset, view.extent.length),
            (real.offset, real.length),
            "the read-only passphrase must open the real volume, not one of its own"
        );

        // The read-write passphrase still opens the same bytes: one volume, two
        // passphrases, and only one of them able to write.
        let rw = opened(b"real-pass").expect("the real passphrase must still open");
        assert_eq!(rw.role, Role::Normal);
        assert_eq!(
            (rw.extent.offset, rw.extent.length),
            (view.extent.offset, view.extent.length)
        );

        // And it costs nothing on the stick: the layout knows no container by that
        // name, because the entry has no volume of its own.
        assert!(out.layout.container("view").is_none());
        assert_eq!(
            out.layout.container("real").map(|c| c.extent.length),
            recipe().containers.first().map(|c| c.bytes),
            "a read-only entry must not take space from the volume it opens"
        );
    }

    #[test]
    fn the_duress_slot_seals_the_decoy_extent_and_not_one_of_its_own() {
        // The property the whole duress feature rests on, and the one it did not have.
        //
        // A duress entry used to be an ordinary container: its own extent, its own LUKS2
        // header, its own empty filesystem. So the duress passphrase opened a volume
        // nobody had put anything in, and `plan_action` -- which scrubs every slot
        // except the one that opened -- destroyed the decoy that had been prepared.
        // Under coercion that is the worst available outcome: the plausible volume is
        // gone, and what opens is visibly empty.
        let r = recipe_with_duress();
        let scratch = crate::scratch::Scratch::unique_for_test("duress-extent").expect("scratch");
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: secrets_with_duress(),
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: false,
            on_first_write: None,
            unlock_helper: Some(helper.path().to_path_buf()),
        };
        let mut sys = Sys::new(DryRun::default());
        let out = run(&mut sys, &r, &mut opts).expect("dry run should succeed");
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();

        // The decoy's extent, and the duress slot must seal exactly it.
        let cover = out.layout.container("cover").expect("cover").extent;
        let salt = oubliette_manifest::parse_vault_salt(SALT).expect("salt");
        let keying = Keying::new(&salt, r.kdf.into()).expect("keying");

        let opened = |pass: &[u8]| {
            oubliette_vault::probe(&out.vault, &Unlocker::derive(pass, keying).expect("derive"))
                .expect("probe")
        };

        let duress = opened(b"panic-pass").expect("the duress passphrase must open a slot");
        assert_eq!(duress.role, Role::Duress, "it must be sealed as duress");
        assert_eq!(duress.slot, 3, "it must be in the slot the recipe gave it");
        assert_eq!(
            (duress.extent.offset, duress.extent.length),
            (cover.offset, cover.length),
            "the duress passphrase must open the decoy's volume, not one of its own"
        );

        // And the decoy's own passphrase opens the same bytes, as a second passphrase
        // for one volume rather than two volumes.
        let decoy = opened(b"cover-pass").expect("the decoy passphrase must still open");
        assert_eq!(
            decoy.role,
            Role::Normal,
            "a decoy must be sealed as an ordinary volume, or its passphrase tells whoever \
             it is handed to that there is a real one"
        );
        assert_eq!(
            (decoy.extent.offset, decoy.extent.length),
            (duress.extent.offset, duress.extent.length),
            "the decoy and its duress passphrase must open the same volume"
        );

        // The real volume is somewhere else entirely, and the duress passphrase must
        // not be anywhere near it.
        let real = out.layout.container("real").expect("real").extent;
        assert_ne!(
            (duress.extent.offset, duress.extent.length),
            (real.offset, real.length)
        );
    }

    #[test]
    fn a_duress_entry_consumes_no_space_on_the_stick() {
        // It is a second passphrase, not a volume. It used to be given `decoy_bytes` of
        // the device to hold an empty filesystem nobody would ever see.
        let with = recipe_with_duress();
        let without = recipe();
        let a = oubliette_layout::plan(&with.layout_request()).expect("plan");
        let b = oubliette_layout::plan(&without.layout_request()).expect("plan");
        assert_eq!(
            a.persistence().bytes,
            b.persistence().bytes,
            "adding a duress passphrase must not grow the persistence partition"
        );
        assert!(
            a.container("panic").is_none(),
            "a duress entry must get no extent"
        );
    }

    #[test]
    fn the_decoy_and_its_duress_passphrase_get_headers_formatted_from_one_key() {
        /* The mechanism. Both passphrases must open the same volume, so their headers
         * must wrap one volume key -- and each must be an ordinary fresh header, so an
         * examiner who extracts either sees a volume with one passphrase rather than
         * evidence that a second exists. That is two `luksFormat`s from one
         * `--volume-key-file`. It was one header given a second keyslot and then
         * copied, each copy losing the other's keyslot, which left epoch 5 in both and
         * the duress passphrase alone in keyslot 1 for `luksDump` to show; the
         * real-cryptsetup half of this is in oubliette-sys's interop tests.
         *
         * Mutation: formatting the second header without the key file -- a volume of
         * its own -- fails the shared-key assertion; going back to `luksAddKey` fails
         * the count. */
        let r = recipe_with_duress();
        let scratch = crate::scratch::Scratch::unique_for_test("duress-keyslots").expect("scratch");
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: secrets_with_duress(),
            keyslot_cost: KeyslotCost {
                memory_kib: 32768,
                iterations: 4,
                parallel: 1,
            },
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: false,
            on_first_write: None,
            unlock_helper: Some(helper.path().to_path_buf()),
        };
        let mut sys = Sys::new(DryRun::default());
        run(&mut sys, &r, &mut opts).expect("dry run should succeed");
        let lines = sys.into_runner().lines();
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();

        // Two formats for the decoy, its own header and the duress passphrase's, and one
        // for the real volume. Nothing adds or kills a keyslot any more.
        let formats: Vec<&String> = lines.iter().filter(|l| l.contains("luksFormat")).collect();
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("luksAddKey") || l.contains("luksKillSlot")),
            "{lines:?}"
        );
        let cover: Vec<&&String> = formats
            .iter()
            .filter(|l| l.contains("/cover.hdr") || l.contains("/cover.second.hdr"))
            .collect();
        assert_eq!(cover.len(), 2, "the decoy needs two headers: {formats:?}");
        // From one volume key file, so both open the same volume.
        let key_of = |l: &str| {
            l.split_whitespace()
                .skip_while(|w| *w != "--volume-key-file")
                .nth(1)
                .map(str::to_string)
        };
        let keys: Vec<Option<String>> = cover.iter().map(|l| key_of(l)).collect();
        assert!(
            keys[0].is_some() && keys[0] == keys[1],
            "the decoy's two headers must be formatted from one volume key: {cover:?}"
        );
        // Each holds its passphrase in keyslot 0, like any other header.
        for l in &cover {
            assert!(l.contains("--key-slot 0"), "{l}");
        }
        // The real volume has one passphrase and lets cryptsetup draw its key.
        let real: Vec<&&String> = formats.iter().filter(|l| l.contains("/real.hdr")).collect();
        assert_eq!(real.len(), 1, "{formats:?}");
        assert!(key_of(real[0]).is_none(), "{}", real[0]);
        // And neither passphrase is in an argument vector: each arrives on stdin.
        for l in &formats {
            assert!(l.contains("--key-file -"), "{l}");
            assert!(
                !l.contains("cover-pass"),
                "the decoy passphrase leaked: {l}"
            );
            assert!(
                !l.contains("panic-pass"),
                "the duress passphrase leaked: {l}"
            );
        }
    }

    #[test]
    fn the_vault_is_built_and_each_role_is_sealed_into_its_slot() {
        let (_, out) = dry_run(&recipe(), true);
        let salt = oubliette_manifest::parse_vault_salt(SALT).expect("salt");
        let keying = Keying::new(
            &salt,
            oubliette_vault::KdfParams {
                m_cost_kib: 32,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .expect("keying");

        let real = oubliette_vault::probe(
            &out.vault,
            &Unlocker::derive(b"real-pass", keying).expect("derive"),
        )
        .expect("probe")
        .expect("real passphrase should open a slot");
        assert_eq!(real.slot, 4);
        assert_eq!(real.role, Role::Normal);
        assert_eq!(
            real.extent,
            out.layout.container("real").expect("real").extent
        );

        let cover = oubliette_vault::probe(
            &out.vault,
            &Unlocker::derive(b"cover-pass", keying).expect("derive"),
        )
        .expect("probe")
        .expect("cover passphrase should open a slot");
        assert_eq!(cover.slot, 1);
        // Sealed as an ordinary volume: the role byte is read by whoever holds the
        // passphrase, and this is the passphrase a person is told to hand over. See
        // `RoleSpec::sealed_as`. Mutation: sealing `spec.role` as given fails this.
        assert_eq!(cover.role, Role::Normal);
        assert_eq!(
            cover.extent,
            out.layout.container("cover").expect("cover").extent
        );

        // An unrelated passphrase opens nothing.
        assert!(oubliette_vault::probe(
            &out.vault,
            &Unlocker::derive(b"not-a-passphrase", keying).expect("derive")
        )
        .expect("probe")
        .is_none());
    }

    #[test]
    fn the_finished_vault_never_contains_luks_magic() {
        // The precondition first, because without it this test cannot fail: the vault
        // is built by sealing the header below, and if that header holds no signature
        // then neither does the vault, whatever sealing does or does not do.
        let header = dry_run_header();
        assert_eq!(
            oubliette_vault::find_luks_magic(&header),
            vec![0, oubliette_vault::LUKS2_METADATA_SIZE],
            "the header a dry run seals must itself announce itself, at both offsets, \
             or this test proves nothing"
        );

        let (_, out) = dry_run(&recipe(), true);
        assert_eq!(
            oubliette_vault::find_luks_magic(&out.vault),
            Vec::<usize>::new(),
            "the vault leaked LUKS2 header magic: the deniability claim is false"
        );
    }

    #[test]
    fn the_public_manifest_is_produced_and_says_nothing_about_containers() {
        let (_, out) = dry_run(&recipe(), true);
        assert!(out.public_manifest.contains(SALT));
        for needle in ["real", "cover", "slot ="] {
            // "real" would also match prose, so check the data section only.
            let data = out
                .public_manifest
                .lines()
                .filter(|l| !l.starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !data.contains(needle),
                "public manifest leaked {needle:?}:\n{data}"
            );
        }
    }

    #[test]
    fn a_machine_readable_progress_line_round_trips() {
        let line = format!("{PROGRESS_PREFIX}random-fill 1024 4096");
        assert_eq!(parse_progress(&line), Some(("random-fill", 1024, 4096)));
    }

    #[test]
    fn an_ordinary_message_is_not_mistaken_for_progress() {
        // Every message a person is meant to read must come back as None, or the
        // installer would silently swallow it instead of showing it.
        for line in [
            "writing a fresh GPT",
            "  random fill 40%",
            "creating partition 2 (payload)",
            "SKIPPING the random fill. Unused regions will not look like ciphertext.",
            "oubliette-progress random-fill 1 2",
            "",
        ] {
            assert_eq!(parse_progress(line), None, "{line:?}");
        }
    }

    #[test]
    fn a_malformed_progress_line_is_refused_rather_than_half_read() {
        for bad in [
            "random-fill 1",
            "random-fill 1 2 3",
            "random-fill notanumber 2",
            " 1 2",
            "random-fill",
        ] {
            let line = format!("{PROGRESS_PREFIX}{bad}");
            assert_eq!(parse_progress(&line), None, "{bad:?}");
        }
    }

    #[test]
    fn skipping_the_fill_is_announced_in_plain_language() {
        let mut said = Vec::new();
        let scratch =
            crate::scratch::Scratch::unique_for_test("provision-nofill").expect("scratch");
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        {
            let mut capture = |s: &str| said.push(s.to_string());
            let mut opts = Options {
                overwrite_installer: false,
                device: PathBuf::from("/dev/sdx"),
                secrets: secrets(),
                keyslot_cost: KeyslotCost {
                    memory_kib: 32768,
                    iterations: 4,
                    parallel: 1,
                },
                scratch: &scratch,
                progress: &mut capture,
                fill_persistence: false,
                on_first_write: None,
                unlock_helper: Some(helper.path().to_path_buf()),
            };
            let mut sys = Sys::new(DryRun::default());
            run(&mut sys, &recipe(), &mut opts).expect("dry run");
        }
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();
        let joined = said.join("\n");
        assert!(joined.contains("SKIPPING"), "{joined}");
        assert!(
            joined.contains("count-deniability does not hold"),
            "the warning must say what is lost, not just that something was skipped:\n{joined}"
        );
    }

    #[test]
    fn a_missing_passphrase_is_caught_before_the_device_is_touched() {
        let dir = std::env::temp_dir().join("oubliette-provision-missing");
        let scratch = crate::scratch::Scratch::at(dir, false).expect("scratch");
        let mut noise = |_: &str| {};
        let mut opts = Options {
            overwrite_installer: false,
            device: PathBuf::from("/dev/sdx"),
            secrets: vec![ContainerSecret {
                name: "real".into(),
                passphrase: Zeroizing::new(b"p".to_vec()),
            }],
            keyslot_cost: KeyslotCost::default(),
            scratch: &scratch,
            progress: &mut noise,
            fill_persistence: true,
            on_first_write: None,
            unlock_helper: None,
        };
        let mut sys = Sys::new(DryRun::default());
        let err = run(&mut sys, &recipe(), &mut opts).expect_err("should refuse");
        assert!(
            matches!(err, ProvisionError::MissingPassphrase(ref n) if n == "cover"),
            "{err:?}"
        );
        assert!(
            sys.into_runner().recorded.is_empty(),
            "ran a command before noticing a missing passphrase"
        );
    }

    #[test]
    fn the_default_keyslot_cost_opens_on_a_weak_machine() {
        // The failure mode this guards is not "slow", it is "Not enough available
        // memory to open a keyslot" and no unlock at all. A stick whose whole point is
        // booting on an unknown machine must open on a small one.
        let d = KeyslotCost::default();
        assert_eq!(d.unlock_memory_bytes(), 256 * 1024 * 1024);
        // A 2 GiB machine running a live ISO: assume roughly half is already gone to
        // squashfs and tmpfs.
        assert!(
            d.plausible_on(1024 * 1024 * 1024),
            "default should open on a 2 GiB machine"
        );
        // cryptsetup's own 1 GiB default would not.
        let upstream = KeyslotCost {
            memory_kib: 1024 * 1024,
            iterations: 4,
            parallel: 4,
        };
        assert!(
            !upstream.plausible_on(1024 * 1024 * 1024),
            "cryptsetup's default is exactly what this guard exists to flag"
        );
    }

    #[test]
    fn keyslot_cost_respects_cryptsetup_minimums() {
        // argon2id in cryptsetup 2.7 rejects fewer than 4 iterations and less than
        // 32 KiB of memory.
        let d = KeyslotCost::default();
        assert!(d.iterations >= 4, "argon2id requires at least 4 iterations");
        assert!(d.memory_kib >= 32, "argon2id requires at least 32 KiB");
        assert!(
            d.memory_kib <= 4 * 1024 * 1024,
            "argon2id caps memory at 4 GiB"
        );
        assert!(d.parallel >= 1);
    }

    #[test]
    fn the_parallel_lane_count_reaches_cryptsetup() {
        // Baked into the keyslot and reused at unlock, so it must be pinned rather
        // than left to cryptsetup's benchmark.
        let (lines, _) = dry_run(&recipe(), true);
        let fmt = lines
            .iter()
            .find(|l| l.contains("luksFormat"))
            .expect("a luksFormat command");
        assert!(fmt.contains("--pbkdf-parallel 1"), "{fmt}");
    }

    /// A fixture sysfs with one partition's geometry in it.
    fn sysfs_with(dir: &std::path::Path, part: &str, start: u64, size: u64) {
        let d = dir.join(part);
        std::fs::create_dir_all(&d).expect("mkdir");
        std::fs::write(d.join("start"), format!("{start}\n")).expect("start");
        std::fs::write(d.join("size"), format!("{size}\n")).expect("size");
    }

    #[test]
    fn the_previous_tables_partition_is_not_mistaken_for_the_new_one() {
        // The bug this replaced an existence check to fix. Provisioning rewrites the
        // GPT of a device that nearly always had one, and the old table's nodes are
        // still present the instant sgdisk returns, because the kernel has not re-read
        // anything. Waiting only for a node to exist was therefore satisfied at once,
        // by the old geometry, and mkfs and the random fill then ran at the previous
        // layout's offsets -- which destroys the stick quietly, since nothing fails
        // until it will not boot or will not unlock.
        let scratch = crate::scratch::Scratch::unique_for_test("partition-wait").expect("scratch");
        let sysfs = scratch.dir().join("block");
        let dev = scratch.dir().join("sdz");
        // The node checked is partition_path(dev, 1), i.e. sdz1 -- the partition, not
        // the disk.
        std::fs::write(partition_path(&dev, 1), b"").expect("a stand-in partition node");

        // The kernel is still showing a partition from the table that was there before:
        // same node, different place on the disk.
        sysfs_with(&sysfs, "sdz1", 2048, 1024 * 1024);
        let stale = partition_mismatch(&sysfs, &dev, 1, 4 * 1024 * 1024, 64 * 1024 * 1024);
        let stale = stale.expect("a partition at the wrong offset must not satisfy the wait");
        assert!(
            stale.contains("previous table"),
            "the message should say what it actually is: {stale}"
        );

        // Right offset, wrong length -- a layout that moved a boundary rather than the
        // whole partition.
        sysfs_with(&sysfs, "sdz1", 8192, 1024 * 1024);
        assert!(
            partition_mismatch(&sysfs, &dev, 1, 4 * 1024 * 1024, 64 * 1024 * 1024).is_some(),
            "a partition of the wrong size must not satisfy the wait"
        );

        // And the geometry the plan actually asked for.
        sysfs_with(&sysfs, "sdz1", 8192, 131_072);
        assert_eq!(
            partition_mismatch(&sysfs, &dev, 1, 4 * 1024 * 1024, 64 * 1024 * 1024),
            None,
            "the planned geometry should satisfy the wait"
        );

        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    #[test]
    fn a_missing_node_is_still_reported_as_missing() {
        let scratch =
            crate::scratch::Scratch::unique_for_test("partition-absent").expect("scratch");
        let sysfs = scratch.dir().join("block");
        let dev = scratch.dir().join("sdz");
        let why =
            partition_mismatch(&sysfs, &dev, 1, 0, 1024).expect("an absent node is a mismatch");
        assert!(why.contains("missing"), "{why}");
        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    #[test]
    fn a_node_the_kernel_does_not_track_is_accepted_on_existence_alone() {
        // A device node with no sysfs entry is not a partition the kernel is tracking,
        // so there is no geometry to compare. Spinning until the deadline would turn
        // that into a ten-second pause and an error naming the wrong cause.
        let scratch =
            crate::scratch::Scratch::unique_for_test("partition-nosysfs").expect("scratch");
        let sysfs = scratch.dir().join("block");
        std::fs::create_dir_all(&sysfs).expect("mkdir");
        let dev = scratch.dir().join("sdz");
        std::fs::write(partition_path(&dev, 1), b"").expect("stand-in");
        assert_eq!(partition_mismatch(&sysfs, &dev, 1, 0, 1024), None);
        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    #[test]
    fn partition_paths_follow_the_kernel_convention() {
        assert_eq!(
            partition_path(Path::new("/dev/sdb"), 1),
            PathBuf::from("/dev/sdb1")
        );
        assert_eq!(
            partition_path(Path::new("/dev/sdb"), 12),
            PathBuf::from("/dev/sdb12")
        );
        assert_eq!(
            partition_path(Path::new("/dev/nvme0n1"), 3),
            PathBuf::from("/dev/nvme0n1p3")
        );
        assert_eq!(
            partition_path(Path::new("/dev/loop0"), 2),
            PathBuf::from("/dev/loop0p2")
        );
        assert_eq!(
            partition_path(Path::new("/dev/mmcblk0"), 1),
            PathBuf::from("/dev/mmcblk0p1")
        );
    }
}
