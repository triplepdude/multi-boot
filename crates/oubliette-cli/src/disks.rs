//! Finding the disks a person might install onto, and the one they must not.
//!
//! Enumerated from `/sys/block` rather than by shelling out to `lsblk`, so the rules
//! are visible here and the whole thing is testable against a directory of fixtures.
//!
//! # The disk that must not be offered
//!
//! The installer runs from a live image, which is itself on a USB stick. If that stick
//! appears in the target list and someone picks it, the install destroys the running
//! system partway through — a failure mode with no good recovery. So the live medium's
//! backing disk is found, marked, and never offered as a target. The same applies to
//! any disk with a mounted filesystem on it, which on a live boot means the one being
//! booted from and, if someone mounted it to copy an ISO, their own data disk.
//!
//! And a device the kernel will not write is not offered either, whatever the running
//! system is doing with it: a stick or card with its write-protect switch on, anything
//! set read-only with `blockdev --setro`, and an eMMC's hardware boot areas, which are
//! block devices of their own and were listed as 4 MiB install targets.

use std::path::{Path, PathBuf};

/// Sector size `/sys/block/*/size` is always expressed in, regardless of the device's
/// own logical block size.
const SYSFS_SECTOR: u64 = 512;

/// Mountpoints a live boot puts its own medium on.
///
/// live-boot uses the first (`mountpoint="/run/live/medium"`, components/0001-init-vars.sh);
/// dracut's dmsquash-live uses the second.
const MEDIUM_MOUNTPOINTS: &[&str] = &["/run/live/medium", "/run/initramfs/live"];

/// Whether the installer's own medium has been released: copied into RAM, unmounted,
/// and therefore free to be written.
///
/// This is what makes a one-stick install possible. The boot menu's second entry adds
/// `toram`, and live-boot's `copy_live_to` then does, from
/// `components/9990-toram-todisk.sh` with `fstype=tmpfs` and `dev=tmpfs`:
///
/// ```text
/// umount ${copyfrom}
/// mount -r -o move ${copyto} ${copyfrom}
/// ```
///
/// So a completed copy leaves a tmpfs on the medium's mountpoint and the real partition
/// mounted nowhere. Nothing is reading the stick, and rewriting it costs nothing that
/// the running system needs.
///
/// # Why this reads the mount table and not the kernel command line
///
/// `toram` on `/proc/cmdline` says what was *asked for*, not what happened.
/// `copy_live_to` returns 1 when there is not enough free memory
/// (`9990-toram-todisk.sh:48-52`) and `components/9990-main.sh:114` does not check its
/// return value -- it logs and carries on. So on a machine with too little RAM the copy
/// fails, the medium stays mounted, and the command line still says `toram`.
///
/// Trusting it would therefore offer the still-mounted boot medium as a target on
/// exactly the low-memory machines where the copy failed, destroying the running
/// installer part way through an install, on the hardware least able to recover. The
/// mount table says what is true now, which is the only thing worth deciding this on.
///
/// Every ambiguous case answers `false`, which costs a one-stick install and nothing
/// else.
///
/// `mounts` is either of the two tables [`mount_entries`] reads.
pub fn medium_released(mounts: &str) -> bool {
    let mut saw_tmpfs = false;
    for m in mount_entries(mounts) {
        // Compared exactly, not by prefix. The reason string above uses `starts_with`
        // because it is only choosing a message; here a `/run/live/medium-copy` that
        // happened to be a tmpfs would answer "the stick is free" about a stick that is
        // still mounted. Both tables octal-escape any space or tab in a path, so a
        // crafted mountpoint fails this comparison rather than passing it -- strict,
        // which is the safe direction.
        if !MEDIUM_MOUNTPOINTS.contains(&m.target) {
            continue;
        }
        // A block device on the medium's mountpoint means the stick is still mounted,
        // whatever else is stacked above it. Checked across every matching line rather
        // than only the last, so a stack cannot hide one. Known by its device number
        // where the table gives one, because that is what the mount *is*, and by the
        // path otherwise; a source spelled some other way -- `/dev/root` is how the
        // kernel names a root it mounted itself -- carries a real number all the same.
        if m.source.starts_with("/dev/") || m.is_block_device() {
            return false;
        }
        // And positive evidence rather than merely the absence of a device: the copy
        // landed on a tmpfs. An NFS or 9p root reaches neither branch, and answers
        // false by falling out of the loop.
        if m.fstype == "tmpfs" {
            saw_tmpfs = true;
        }
    }
    saw_tmpfs
}

/// One line of a mount table, in whichever of the kernel's two formats it came.
///
/// `/proc/self/mountinfo` is the one worth reading, because its third field is the
/// `MAJ:MIN` of the device the filesystem is on, and a device number is what a mount
/// *is*. The mount source beside it is only the string whoever called `mount(2)`
/// passed, and that string is not always a name sysfs knows: the kernel records a root
/// it mounted itself, with no initramfs in between, as `/dev/root`, which is no device
/// at all; an initramfs that mounted by `/dev/disk/by-uuid/...` or by `/dev/<vg>/<lv>`
/// leaves that spelling in the table, and the last component of either is nothing
/// `/sys/block` has heard of. Every one of those traced to no disk, was dropped without
/// a word, and left the running system's own disk on offer for repartitioning.
///
/// `/proc/mounts` has no device number, so it is read for what it has -- the path --
/// and is what the fixtures in this module are mostly written in. Which format a line
/// is in is decided per line from its shape, so a table in either reads the same way.
struct Mount<'a> {
    /// `MAJ:MIN` of the device the filesystem is on, when the line carries one.
    dev: Option<&'a str>,
    /// The mount source: a device path, or a name for a pseudo-filesystem.
    source: &'a str,
    /// Where it is mounted.
    target: &'a str,
    /// The filesystem type.
    fstype: &'a str,
}

impl Mount<'_> {
    /// Whether the device number names a real block device.
    ///
    /// Major 0 is the kernel's pool of anonymous numbers: every tmpfs, proc and sysfs
    /// has one, and so does every btrfs and ZFS mount, which is why those two are
    /// still traced by path and by their own member lists.
    fn is_block_device(&self) -> bool {
        self.dev
            .and_then(|d| d.split_once(':'))
            .is_some_and(|(major, _)| major != "0")
    }
}

/// Whether `s` has the `MAJ:MIN` shape: digits, a colon, digits.
///
/// The third field of a `/proc/mounts` line is the filesystem type, which never has
/// that shape, so this is what tells the two formats apart.
fn is_device_number(s: &str) -> bool {
    s.split_once(':').is_some_and(|(major, minor)| {
        !major.is_empty()
            && !minor.is_empty()
            && major.bytes().all(|b| b.is_ascii_digit())
            && minor.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Every mount a table describes, whichever format each line is in.
fn mount_entries(table: &str) -> impl Iterator<Item = Mount<'_>> {
    table.lines().filter_map(parse_mount_line)
}

/// One line of either table. `None` for a line too short to be a mount.
fn parse_mount_line(line: &str) -> Option<Mount<'_>> {
    let f: Vec<&str> = line.split_whitespace().collect();
    // mountinfo(5): "36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw".
    // Six fixed fields, any number of optional ones, a lone "-" to end them, then the
    // type, the source and the per-superblock options; ten fields at the least.
    if f.len() >= 10 && is_device_number(f[2]) {
        if let Some(sep) = f.iter().skip(6).position(|x| *x == "-").map(|i| i + 6) {
            if let (Some(fstype), Some(source)) = (f.get(sep + 1), f.get(sep + 2)) {
                return Some(Mount {
                    dev: Some(f[2]),
                    source,
                    target: f[4],
                    fstype,
                });
            }
        }
    }
    // /proc/mounts: "source target fstype options dump pass".
    Some(Mount {
        dev: None,
        source: f.first()?,
        target: f.get(1)?,
        fstype: f.get(2).copied().unwrap_or_default(),
    })
}

/// The kernel name of the device a mount is from.
///
/// By device number first, because that is the one thing the kernel states rather
/// than repeats: `/sys/dev/block/MAJ:MIN` is a link to the device's own sysfs node,
/// whose name is the kernel name, whatever the mount source was spelled as. By the
/// source's path only where there is no number to go by -- a `/proc/mounts` table, or
/// an anonymous number, which is what every btrfs mount carries. `None` for a source
/// that is not a device by either reading: a pseudo-filesystem.
fn mounted_device(sys: &Path, m: &Mount<'_>) -> Option<String> {
    if let Some(name) = m.dev.and_then(|n| device_by_number(sys, n)) {
        return Some(name);
    }
    m.source.strip_prefix("/dev/").map(str::to_string)
}

/// The kernel name behind a `MAJ:MIN`, from `/sys/dev/block`.
///
/// `None` for an anonymous number, which has no entry there, and for a fixture that
/// has not been given one.
fn device_by_number(sys: &Path, devno: &str) -> Option<String> {
    let node = std::fs::canonicalize(sys.join("dev/block").join(devno)).ok()?;
    Some(node.file_name()?.to_string_lossy().into_owned())
}

/// Why the installer's own medium must not be written.
///
/// One spelling, because two rules reach it -- the mount table, and the volume-id scan
/// that covers the case where the mount table cannot -- and the installer's page and
/// the command line both match on part of this text.
const LIVE_MEDIUM_REASON: &str = "this is the disk the installer itself booted from";

/// What writing the released medium costs, for the one case where it is allowed.
///
/// Says the cost rather than the mechanism: that it is safe is this module's problem,
/// and a reader choosing a disk needs to know what they lose, not why it works.
const LIVE_MEDIUM_CAUTION: &str = concat!(
    "this is the disk the installer booted from. It is running from memory, so ",
    "writing this disk is safe -- but it overwrites the installer itself, and an ",
    "install that fails part way leaves you with neither an installer nor a finished ",
    "stick. With a second stick you could try again."
);

/// What the running system says is already committed.
///
/// Grouped rather than passed as separate strings so the one call site that reads the
/// real files cannot swap them: getting that wrong would quietly stop blocking mounted
/// disks, which is the check here that matters most.
#[derive(Debug, Default, Clone, Copy)]
pub struct InUse<'a> {
    /// Contents of `/proc/self/mountinfo`, or of `/proc/mounts` where that could not
    /// be read. Either format is understood, line by line; the first carries the
    /// device number each mount is on, which is how a mount whose source is spelled
    /// `/dev/root` or `/dev/disk/by-uuid/...` is still traced to its disk.
    pub mounts: &'a str,
    /// Contents of `/proc/swaps`.
    pub swaps: &'a str,
    /// Kernel names of the disks carrying the installer's own image, for when the
    /// mount table cannot say which one it booted from.
    ///
    /// Normally it can: live-boot mounts the medium at `/run/live/medium` and the
    /// mount names the partition. Under `toram` it cannot. live-boot copies the
    /// medium into a tmpfs and then, from `copy_live_to` in
    /// `components/9990-toram-todisk.sh`:
    ///
    /// ```text
    /// umount ${copyfrom}
    /// mount -r -o move ${copyto} ${copyfrom}
    /// ```
    ///
    /// -- so `/run/live/medium` is still mounted, from `tmpfs`, and the real
    /// partition is not mounted anywhere. Every rule below works from the mount
    /// table, which no longer mentions the stick at all, so the disk the installer
    /// booted from was offered as a target like any other. The image's boot menu
    /// offers `toram` as its second entry.
    ///
    /// Found by reading the ISO9660 volume identifier off each disk instead, which is
    /// how live-boot found the medium in the first place. See [`media_by_volume_id`].
    ///
    /// Plural because two disks can carry the same image -- someone who wrote the
    /// installer to two sticks -- and which of them is being run from cannot be told
    /// apart by contents. Every one of them is refused, because picking one would be
    /// wrong half the time on the question of which disk may be erased.
    ///
    /// Read once, when the list is first asked for, and not again: see
    /// [`committed_here`]. So a stick plugged in later and carrying the same image is
    /// not in here -- which is the right answer rather than a gap, because a disk that
    /// was not attached at startup is not a disk this was booted from, and re-writing
    /// a spare installer stick is a thing someone may legitimately want to do.
    pub media: &'a [String],
    /// Whether the medium those disks carry has been released -- copied into RAM and
    /// unmounted -- so that writing it is safe. See [`medium_released`].
    ///
    /// Only ever consulted for a disk in `media`, and only when no other rule blocked
    /// it: a mount, swap or holder naming the disk still blocks it outright, because
    /// whatever that is has nothing to do with the medium being free.
    pub medium_free: bool,
    /// Whether OpenZFS reports an imported pool, from `/proc/spl/kstat/zfs`.
    ///
    /// The mount table answers a narrower question than the rule needs. A pool can be
    /// imported with nothing from it mounted -- `zpool import -N`, datasets with
    /// `canmount=off`, or the common case on the machines that actually run ZFS, a pool
    /// holding only zvols for VMs or iSCSI. In that state there is no `zfs` line in
    /// `/proc/mounts`, and a pool's members have no mount, no swap, no `slaves/` and no
    /// `holders/` either, because ZFS creates none of those. So every member disk came
    /// back unblocked and was offered as an ordinary target, and `provision --yes` on
    /// one of them zapped a vdev of a live pool.
    ///
    /// `zfs_pool_imported` is where the reading is, including what is not certain
    /// about it.
    pub zfs_imported: bool,
}

impl<'a> InUse<'a> {
    /// Only mounts, for a caller with nothing to say about swap or the medium.
    pub fn mounted(mounts: &'a str) -> Self {
        Self {
            mounts,
            swaps: "",
            media: &[],
            medium_free: false,
            zfs_imported: false,
        }
    }
}

/// Which disks must not be written, as read from `/proc` and sysfs.
struct Verdict {
    /// Disk kernel name, and why it must not be written.
    disks: Vec<(String, String)>,
    /// Disk kernel name, and what writing it costs, for a disk that may be written.
    cautions: Vec<(String, String)>,
    /// A ZFS pool is imported.
    ///
    /// Tracked as a flag rather than as disk names because a pool's members cannot be
    /// named from `/proc`: ZFS reports a pool or dataset name as the mount source --
    /// `rpool/ROOT/pve-1` -- which is not a device at all, and it creates no
    /// device-mapper holder or `slaves/` entry to follow. So the pool's disks were not
    /// blocked, and nothing about a ZFS root was visible here at all.
    zfs_imported: bool,
}

/// A disk that could be a target.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Disk {
    /// Device path, e.g. `/dev/sdb`.
    pub path: String,
    /// Kernel name, e.g. `sdb`.
    pub name: String,
    /// Size in bytes.
    pub bytes: u64,
    /// Vendor and model as the device reports them, trimmed.
    pub model: String,
    /// Whether the kernel calls it removable.
    pub removable: bool,
    /// Whether it reports itself as rotational.
    pub rotational: bool,
    /// Set when this disk must not be written to, with the reason why.
    ///
    /// Carried as a message rather than a flag because the UI shows it: a grayed-out
    /// row saying "this is the disk you booted from" is far better than one that is
    /// simply absent and leaves the user hunting for their stick.
    pub blocked: Option<String>,
    /// Set when this disk may be written but doing so costs something the user has to
    /// be told about first.
    ///
    /// There is exactly one of these: the installer's own medium, after a `toram` boot
    /// has copied it into RAM and unmounted it. Writing it is safe -- nothing is
    /// reading the stick -- and it is what makes a one-stick install possible. What it
    /// costs is the installer: an install that fails part way has already overwritten
    /// it, and there is no second stick to try again from.
    ///
    /// Separate from `blocked` because the two need opposite treatment. A blocked disk
    /// is not selectable; this one is, with the cost on screen beside it.
    pub caution: Option<String>,
}

impl Disk {
    /// Whether this disk may be used as a target.
    pub fn usable(&self) -> bool {
        self.blocked.is_none()
    }
}

/// Read a sysfs attribute, trimmed, if it exists.
fn attr(dir: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(name))
        .ok()
        .map(|s| s.trim().to_string())
}

/// Device-name prefixes that are never install targets.
///
/// `loop` and `dm-` are virtual, `ram`/`zram` are memory, `sr` is optical, `md` is a
/// software array, and `nbd`/`zd` are network and ZFS volumes. None of them is a USB
/// stick, and offering them only invites a mistake.
const NEVER: &[&str] = &["loop", "ram", "zram", "dm-", "sr", "md", "nbd", "zd", "fd"];

/// Whether a kernel device name is one we skip entirely.
///
/// The [`NEVER`] prefixes, and an eMMC's hardware areas: see [`mmc_hardware_area`].
pub fn is_virtual(name: &str) -> bool {
    NEVER.iter().any(|p| name.starts_with(p)) || mmc_hardware_area(name).is_some()
}

/// Why `name` is one of an eMMC's hardware areas and not a disk, if it is one.
///
/// An eMMC exposes its two boot partitions as block devices of their own, `mmcblk0boot0`
/// and `mmcblk0boot1`, each its own entry under `/sys/block` beside the card, and older
/// kernels did the same for the replay-protected block as `mmcblk0rpmb` (it has been a
/// character device since 4.15). They are 4 MiB or so each, the kernel marks them
/// force-read-only, and they hold the firmware the SoC boots. Nothing here knew them:
/// the [`NEVER`] list has no pattern for them and the only other filter is a size of
/// zero, so every machine with an eMMC listed two or three 4 MiB "disks" of unknown
/// make, and `provision --device /dev/mmcblk0boot0 --yes` was refused by nothing before
/// sgdisk found the device read-only. The card itself, `mmcblk0`, is a disk like any
/// other and is still offered.
///
/// Matched on the name's shape -- `mmcblk`, digits, then `boot` and digits or `rpmb`
/// -- because that is the one thing an eMMC area has that a card does not, and the
/// kernel's `ro` flag, read separately by [`read_only`], covers the other reading.
fn mmc_hardware_area(name: &str) -> Option<String> {
    let rest = name.strip_prefix("mmcblk")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let (card, area) = rest.split_at(digits);
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let what = if area == "rpmb" {
        "replay-protected memory block"
    } else if area.strip_prefix("boot").is_some_and(all_digits) {
        "hardware boot area"
    } else {
        return None;
    };
    Some(format!(
        "not a disk: {name} is a {what} of the eMMC mmcblk{card}, a small region the \
         kernel keeps read-only. The card itself is /dev/mmcblk{card}."
    ))
}

/// Why `disk` cannot be written by anyone, if the kernel says so.
///
/// `/sys/block/<disk>/ro` is 1 when the kernel will refuse every write to the whole
/// device: a stick or SD card with its write-protect switch on (the sd driver reads the
/// device's write-protect bit and sets it), a card reader's lock, or an operator's
/// `blockdev --setro`. Such a disk passed every rule here, because every rule asked
/// what the running system was doing with it and the answer was nothing, and it was
/// offered -- to fail in sgdisk after the user had typed two passphrases and confirmed
/// the erasure. Listed rather than hidden, and blocked with the reason, because a
/// person who plugged in a locked stick is looking for it in the list.
///
/// Absent from a fixture, and from a device sysfs does not describe, which reads as
/// writable: this only ever adds a refusal.
fn read_only(sys: &Path, disk: &str) -> Option<String> {
    (attr(&sys.join("block").join(disk), "ro").as_deref() == Some("1")).then(|| {
        format!(
            "read-only: the kernel will not write this device -- /sys/block/{disk}/ro is 1, \
             which a write-protect switch, a locked card reader or `blockdev --setro` \
             sets. Unlock it, or pick another disk."
        )
    })
}

/// Why `device` cannot be written at all, before any question of use.
///
/// The two hardware readings -- an eMMC area, a read-only device -- asked about one
/// path, for the command line. `why_not` answers them too, so the interface's list and
/// the command line agree; this exists so the command line can say "cannot be written"
/// rather than "is in use by the running system" about a locked stick, which is not in
/// use by anything. A partition answers for its disk, as everywhere in this module, and
/// a path the kernel has no block device for answers `None`.
pub fn not_writable(sys: &Path, device: &Path) -> Option<String> {
    let given = device.file_name()?.to_string_lossy().into_owned();
    let disk = parent_disk(sys, &given)?;
    mmc_hardware_area(&disk).or_else(|| read_only(sys, &disk))
}

/// Prefixes that name a volume the running system assembled out of other storage.
///
/// A strict subset of [`NEVER`] -- asserted below, so the two cannot drift -- carrying
/// the ones that are dangerous to write rather than merely pointless. Each is a block
/// device the kernel built on top of real disks, so writing it destroys whatever it was
/// built from, and the system is almost certainly using it.
///
/// `loop` is deliberately absent. A loop device over an image file is a legitimate
/// target: it is how provisioning is tested, and `tests/end_to_end.rs` and the
/// device-mapper suites all provision one. So are `ram`, `sr` and `fd`, which are left
/// out because refusing them buys no safety and would change behavior for no reason.
const ASSEMBLED: &[(&str, &str)] = &[
    (
        "dm-",
        "a device-mapper volume -- LVM, dm-crypt, or an unlocked oubliette container",
    ),
    ("md", "a software RAID array"),
    ("nbd", "a network block device"),
    ("zd", "a ZFS volume"),
];

/// Enumerate disks, with `sys` as the root of a sysfs tree and `in_use` the contents
/// of the `/proc` files that say what is already committed.
///
/// Taking both as parameters is what makes this testable: the tests below run it over
/// a fixture directory, which is the only way to check the "do not offer the disk you
/// booted from" rule without a live boot.
pub fn enumerate(sys: &Path, in_use: InUse<'_>) -> Vec<Disk> {
    let committed = disks_in_use(sys, in_use);
    let block = sys.join("block");
    let Ok(entries) = std::fs::read_dir(&block) else {
        return Vec::new();
    };

    let mut disks: Vec<Disk> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_virtual(&name) {
            continue;
        }
        let dir = block.join(&name);
        let sectors: u64 = attr(&dir, "size").and_then(|s| s.parse().ok()).unwrap_or(0);
        if sectors == 0 {
            // An empty card reader slot. Nothing to install onto.
            continue;
        }
        let vendor = attr(&dir, "device/vendor").unwrap_or_default();
        let model = attr(&dir, "device/model").unwrap_or_default();
        let label = format!("{vendor} {model}").trim().to_string();
        let removable = attr(&dir, "removable").as_deref() == Some("1");
        // A device the kernel will not write is refused on that alone, ahead of what
        // the running system may be doing with it: unmounting changes nothing about a
        // write-protect switch. Then a mount or a swap gives the better message, so
        // `holders/` is only consulted when neither had anything to say about this
        // disk, and the blanket ZFS rule only when nothing did.
        let blocked = read_only(sys, &name)
            .or_else(|| {
                committed
                    .disks
                    .iter()
                    .find(|(disk, _)| *disk == name)
                    .map(|(_, why)| why.clone())
            })
            .or_else(|| held_by(sys, &name))
            .or_else(|| {
                // A pool's members cannot be identified, so the only safe answer is to
                // offer no fixed disk while one is imported. The stick this tool exists
                // to write is removable and is still offered.
                (committed.zfs_imported && !removable).then(|| {
                    "in use: ZFS is in use on this machine -- a pool is imported, or a \
                     dataset is mounted -- and a pool's member disks cannot be told \
                     apart from /proc, so no fixed disk is offered while that is true. \
                     The command-line tool will write a disk you name."
                        .to_string()
                })
            });
        disks.push(Disk {
            path: format!("/dev/{name}"),
            bytes: sectors * SYSFS_SECTOR,
            model: if label.is_empty() {
                "unknown device".into()
            } else {
                label
            },
            removable,
            rotational: attr(&dir, "queue/rotational").as_deref() != Some("0"),
            blocked: blocked.clone(),
            // Only where nothing blocks the disk. `blocked` is not settled until here
            // -- `held_by` and the ZFS rule are consulted in it, after the verdict was
            // assembled -- so a caution decided earlier could otherwise sit on a disk
            // that some holder blocks, and the UI would offer it.
            caution: blocked
                .is_none()
                .then(|| {
                    committed
                        .cautions
                        .iter()
                        .find(|(disk, _)| *disk == name)
                        .map(|(_, cost)| cost.clone())
                })
                .flatten(),
            name,
        });
    }

    // Removable first, then smallest first: the stick someone just plugged in is
    // almost always the one they mean, and it is almost always the smallest thing
    // attached. Within that, a stable order so the list does not jump around on
    // refresh.
    disks.sort_by(|a, b| {
        b.removable
            .cmp(&a.removable)
            .then(a.bytes.cmp(&b.bytes))
            .then(a.name.cmp(&b.name))
    });
    disks
}

/// Which disks the running system is already using, and why that blocks them.
///
/// Returns parent disk names, not partition names: a mount of `/dev/sdb1` blocks
/// `sdb` as a whole, because the install rewrites the partition table.
fn disks_in_use(sys: &Path, in_use: InUse<'_>) -> Verdict {
    let mut out: Vec<(String, String)> = Vec::new();
    // Starts from what OpenZFS itself reports, because the mount table below only sees
    // a pool that has something mounted. See `InUse::zfs_imported`.
    let mut zfs_imported = in_use.zfs_imported;
    // Swap first, so that a disk carrying both swap and a mount ends up described by
    // the mount, which is the more useful thing to tell someone.
    //
    // Swap is not a mount and appears in no mount table, so a disk whose only job is
    // swap was offered as a target. Erasing it takes the running system's swap out
    // from under it mid-install.
    for line in in_use.swaps.lines() {
        let Some(source) = line.split_whitespace().next() else {
            continue;
        };
        // The first line is a header, and a swap *file* lives on a filesystem that is
        // itself mounted, so only device entries say anything new here.
        if !source.starts_with("/dev/") {
            continue;
        }
        for disk in backing_disks(sys, source.trim_start_matches("/dev/")) {
            let why = "in use: the running system has active swap on it".to_string();
            if !out.iter().any(|(d, _)| *d == disk) {
                out.push((disk, why));
            }
        }
    }
    for m in mount_entries(in_use.mounts) {
        // A ZFS mount source is a pool or dataset name, not a device, and the number
        // beside it is anonymous, so nothing below resolves it -- but a pool whose
        // members cannot be named is still a pool whose disks must not be erased.
        zfs_imported |= m.fstype == "zfs";
        // The device, by number where the table gives one and by path otherwise. A
        // source that resolves neither way is a pseudo-filesystem, and there is
        // nothing to block for it. What this still cannot reach is a btrfs root the
        // kernel mounted itself: its source is `/dev/root`, its number is anonymous,
        // and which filesystem under /sys/fs/btrfs it is cannot be told from here.
        let Some(member) = mounted_device(sys, &m) else {
            continue;
        };
        let mut disks = backing_disks(sys, &member);
        if m.fstype == "btrfs" {
            // btrfs reports one device as the mount source however many it spans,
            // which is why `btrfs filesystem show` exists.
            for sibling in btrfs_siblings(sys, &member) {
                for disk in backing_disks(sys, &sibling) {
                    if !disks.contains(&disk) {
                        disks.push(disk);
                    }
                }
            }
        }
        if disks.is_empty() {
            continue;
        }
        let target = m.target;
        // The live medium gets the specific message, because that is the one a user
        // needs explained. live-boot mounts it at /run/live/medium; dracut's
        // dmsquash-live at /run/initramfs/live.
        let why = if MEDIUM_MOUNTPOINTS.iter().any(|m| target.starts_with(m)) {
            LIVE_MEDIUM_REASON.to_string()
        } else {
            format!("in use: something is mounted from it at {target}")
        };
        for disk in disks {
            if let Some(existing) = out.iter_mut().find(|(d, _)| *d == disk) {
                // The live-medium reason wins over a generic one, whichever order the
                // mounts appear in; and any mount reason is more use to a reader than
                // the swap one recorded above.
                if why.starts_with("this is the disk") || existing.1.contains("swap") {
                    existing.1 = why.clone();
                }
            } else {
                out.push((disk, why.clone()));
            }
        }
    }
    // And the medium, when it was identified by its contents rather than by a mount.
    // Last, so it only speaks where nothing else did -- except that it overrides a
    // generic reason, because "this is the disk the installer itself booted from" is
    // the one a reader needs. Under `toram` nothing above says anything at all: see
    // `InUse::media`.
    let mut cautions: Vec<(String, String)> = Vec::new();
    for medium in in_use.media {
        match out.iter_mut().find(|(d, _)| d == medium) {
            // Something else already blocks this disk -- a mount, swap, a holder. That
            // has nothing to do with the medium being free, so it stands, and the
            // medium's own reason replaces the message because it is the one a reader
            // needs.
            Some(existing) => existing.1 = LIVE_MEDIUM_REASON.to_string(),
            // Nothing else blocks it. Released means it is a legitimate target, with
            // what it costs attached; still mounted means it is the one disk that must
            // never be written.
            None if in_use.medium_free => {
                cautions.push((medium.clone(), LIVE_MEDIUM_CAUTION.to_string()));
            }
            None => out.push((medium.clone(), LIVE_MEDIUM_REASON.to_string())),
        }
    }
    Verdict {
        disks: out,
        cautions,
        zfs_imported,
    }
}

/// The other disks a mounted btrfs spans, given one device it was mounted by.
///
/// A multi-device btrfs names a single device as its mount source, so every other
/// member was left unblocked: on a RAID1 root over `sda1` and `sdb1`, `/proc/mounts`
/// says `/dev/sda1`, `sda` was blocked, and `sdb` was offered as an install target --
/// erasing it destroys half of the running root filesystem, and under a `single` or
/// `raid0` profile, data that exists nowhere else.
///
/// Neither `slaves/` nor `holders/` helps, because btrfs creates no device-mapper
/// device of its own. The kernel publishes the member list under
/// `/sys/fs/btrfs/<fsid>/devices/` instead, so the filesystem is found by looking for
/// the one whose members include the device it was mounted by.
///
/// Each entry is read both by its own name and, when it is a symlink, by where it
/// points, so this does not depend on which of the two the kernel chose.
fn btrfs_siblings(sys: &Path, member: &str) -> Vec<String> {
    let Ok(filesystems) = std::fs::read_dir(sys.join("fs/btrfs")) else {
        return Vec::new();
    };
    for fs in filesystems.flatten() {
        let members = device_names(&fs.path().join("devices"));
        if members.iter().any(|m| m == member) {
            return members.into_iter().filter(|m| m != member).collect();
        }
    }
    Vec::new()
}

/// The kernel device names listed in a directory of device entries.
fn device_names(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for e in entries.flatten() {
        let by_name = e.file_name().to_string_lossy().into_owned();
        // Where it points, when it points anywhere, so an entry named something other
        // than the device still resolves.
        let by_link = std::fs::canonicalize(e.path())
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        for name in [Some(by_name), by_link].into_iter().flatten() {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Every whole disk that `dev` ultimately rests on.
///
/// A mount source is not always a partition of a disk. On a machine whose root is on
/// LUKS or LVM it is `/dev/mapper/<name>`, and on one with software RAID it is
/// `/dev/mdN`; in both cases the physical disks are one or more levels below. Asking
/// [`parent_disk`] about those names returns nothing, because sysfs knows a mapper
/// device as `dm-N` and has never heard of `<name>`, so the disks underneath were not
/// blocked and the installer offered the running system as somewhere to install to.
/// Wiping it is the one mistake this program must not help anyone make.
///
/// Resolution is through `slaves/`, which both device-mapper and md populate, and it
/// recurses: LUKS on top of LVM on top of two partitions reaches both disks. `dm-N` is
/// found from a `/dev/mapper/<name>` source by matching sysfs's own `dm/name`, so
/// nothing here needs to read /dev.
fn backing_disks(sys: &Path, dev: &str) -> Vec<String> {
    let mut out = Vec::new();
    collect_backing(sys, dev, &mut out, 0);
    out
}

/// Depth is bounded because sysfs is a filesystem and a cycle, however unlikely, would
/// otherwise be an infinite loop in the one code path that decides what may be erased.
fn collect_backing(sys: &Path, dev: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 8 {
        return;
    }
    let name = match dev.split('/').next_back() {
        Some(n) => n,
        None => return,
    };
    // `mapper/<name>` and other aliases: find the dm device whose own name matches.
    let kernel_name = resolve_dm_alias(sys, dev).unwrap_or_else(|| name.to_string());

    if descend_into_slaves(sys, &kernel_name, out, depth) {
        return;
    }
    if let Some(disk) = parent_disk(sys, &kernel_name) {
        // A partition of a virtual device resolves to that device, not to anything
        // physical: `md0p1` -> `md0`, and `md0` is never offered as a target, so
        // recording it blocked nothing at all while the member disks underneath it
        // stayed selectable. A mount from `/dev/md0p1` therefore left every disk in
        // the array on offer for erasure. So a resolved parent that has slaves of its
        // own is descended through rather than recorded.
        if disk != kernel_name && descend_into_slaves(sys, &disk, out, depth + 1) {
            return;
        }
        if !out.contains(&disk) {
            out.push(disk);
        }
    }
}

/// Recurse into whatever `dev` is built on, reporting whether it was built on anything.
///
/// `false` means sysfs lists no `slaves/` for it, so it is as physical as this gets.
fn descend_into_slaves(sys: &Path, dev: &str, out: &mut Vec<String>, depth: usize) -> bool {
    let slaves = sys.join("block").join(dev).join("slaves");
    let Ok(entries) = std::fs::read_dir(&slaves) else {
        return false;
    };
    let mut any = false;
    for e in entries.flatten() {
        any = true;
        collect_backing(sys, &e.file_name().to_string_lossy(), out, depth + 1);
    }
    any
}

/// Why `disk` is committed even though nothing is mounted or swapping from it.
///
/// A disk can be fully in use without appearing in any mount table: an md array that
/// assembled at boot but was never mounted, a LUKS volume someone unlocked and left
/// open, an LVM physical volume whose group is active. [`disks_in_use`] reads mounts
/// and swap and sees none of that, so those disks were offered as targets — and
/// erasing one member of a live array, or one PV of a group, takes the rest with it.
///
/// sysfs records the inverse of `slaves/` as `holders/`, on the whole disk and on each
/// of its partitions, so this is a direct read rather than an inference.
fn held_by(sys: &Path, disk: &str) -> Option<String> {
    let dir = sys.join("block").join(disk);
    // The disk itself, for a whole-disk member, plus each partition, which is where a
    // holder usually attaches.
    let mut places = vec![dir.clone()];
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            if e.path().join("partition").exists() {
                places.push(e.path());
            }
        }
    }
    let mut reasons: Vec<String> = Vec::new();
    for place in places {
        let Ok(entries) = std::fs::read_dir(place.join("holders")) else {
            continue;
        };
        for e in entries.flatten() {
            reasons.push(describe_holder(sys, &e.file_name().to_string_lossy()));
        }
    }
    reasons.sort();
    reasons.dedup();
    (!reasons.is_empty()).then(|| format!("in use: {}", reasons.join("; ")))
}

/// A holding device described the way its owner would recognize it.
fn describe_holder(sys: &Path, kernel: &str) -> String {
    let dir = sys.join("block").join(kernel);
    if let Some(name) = attr(&dir, "dm/name").filter(|n| !n.is_empty()) {
        // device-mapper: LUKS, LVM, and anything else layered through it.
        return format!("the volume {name} is open on it");
    }
    if attr(&dir, "md/level").is_some() {
        return format!("it is a member of the assembled array {kernel}");
    }
    format!("{kernel} is built on it")
}

/// Turn a `/dev/mapper/<name>`-style source into the `dm-N` sysfs knows it by.
///
/// Matched on sysfs's `dm/name` rather than by following the symlink in /dev, so this
/// stays testable against a fixture and needs no access to the real device tree.
fn resolve_dm_alias(sys: &Path, dev: &str) -> Option<String> {
    let name = dev.strip_prefix("mapper/")?;
    for e in std::fs::read_dir(sys.join("block")).ok()?.flatten() {
        let dm_name = e.path().join("dm/name");
        if let Ok(found) = std::fs::read_to_string(&dm_name) {
            if found.trim() == name {
                return Some(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// The whole-disk name a kernel device name belongs to.
///
/// `sdb1` → `sdb`, `nvme0n1p3` → `nvme0n1`, `sdb` → `sdb`. Resolved through sysfs
/// rather than by trimming digits, because `nvme0n1` would become `nvme` and
/// `mmcblk0p1` would become `mmcblk`.
pub fn parent_disk(sys: &Path, dev: &str) -> Option<String> {
    let dev = dev.split('/').next_back()?;
    if sys.join("block").join(dev).is_dir() {
        return Some(dev.to_string());
    }
    // A partition lives at /sys/class/block/<part>, whose "partition" file exists and
    // whose parent directory is the disk.
    let part = sys.join("class/block").join(dev);
    if part.join("partition").exists() {
        let disk = std::fs::canonicalize(part.join(".."))
            .ok()?
            .file_name()?
            .to_string_lossy()
            .into_owned();
        return Some(disk);
    }
    None
}

/// Why `device` must not be written to, if it must not be.
///
/// The rule `enumerate` applies to the whole list, asked about one device. Both ways
/// into provisioning need it and only one had it: the interface grays the row out and
/// says why, while `oubliette provision --device /dev/sdX --yes` wrote whatever it was
/// pointed at -- including the stick it was running from, which the text shown on a
/// machine whose interface failed to start tells the reader to type.
///
/// A partition answers for its disk, because provisioning rewrites the table. A
/// device sysfs does not describe as a disk at all -- a loop device, an image file --
/// answers `None`: those are deliberately writable, and they are how this is tested.
pub fn why_not(sys: &Path, in_use: InUse<'_>, device: &Path) -> Option<String> {
    let given = device.file_name()?.to_string_lossy().into_owned();
    let disk = parent_disk(sys, &given)?;

    // Answered here, because `enumerate` cannot answer it: it drops every name
    // `is_virtual` matches, so looking one up below finds nothing and returns `None` --
    // which this function's callers read as "not blocked". That silence was the gap. A
    // device-mapper node reaches here as a canonical `/dev/dm-N` (provisioning resolves
    // the path first, so `/dev/mapper/vg-root` and an unlocked oubliette container both
    // arrive in that form), `parent_disk` finds it in sysfs because it genuinely is a
    // kernel block device, and then nothing refused it. `oubliette provision --device
    // /dev/mapper/vg-root --yes` would have repartitioned a logical volume holding a
    // live filesystem without a word.
    //
    // `parent_disk` returning `None` is what keeps an image file allowed: /tmp/stick.img
    // is not in sysfs at all, and provisioning one is ordinary. The distinction this
    // draws is between a path the kernel has no block device for, and one it does and
    // that `enumerate` will not describe.
    if let Some((_, what)) = ASSEMBLED
        .iter()
        .find(|(prefix, _)| disk.starts_with(prefix))
    {
        return Some(format!(
            "in use: {disk} is {what}, not a disk. Writing it would destroy whatever it \
             is built from."
        ));
    }
    // The same silence for an eMMC's boot areas, which `is_virtual` now drops from the
    // list: looked up below they are not there, and "not there" read as "not blocked".
    if let Some(why) = mmc_hardware_area(&disk) {
        return Some(why);
    }

    enumerate(sys, in_use)
        .into_iter()
        .find(|d| d.name == disk)
        .and_then(|d| d.blocked)
}

/// What writing `device` costs, when it is allowed but costs something.
///
/// The counterpart to [`why_not`]. That answers about blocks; this answers about the
/// one disk that may be written and should not be written by accident -- the
/// installer's own medium, after a `toram` boot has released it.
///
/// Kept separate rather than folded into `why_not` so that a caller which only asks
/// "may I write this" cannot silently receive a yes for the disk it is running from. A
/// caller has to ask this question to get that answer.
pub fn what_it_costs(sys: &Path, in_use: InUse<'_>, device: &Path) -> Option<String> {
    let given = device.file_name()?.to_string_lossy().into_owned();
    let disk = parent_disk(sys, &given)?;
    enumerate(sys, in_use)
        .into_iter()
        .find(|d| d.name == disk)
        .and_then(|d| d.caution)
}

/// What the running system has committed, owned, ready to be borrowed as an [`InUse`].
///
/// One function, so that the graphical installer and the command line answer the
/// question from the same evidence. A struct rather than a tuple because the strings
/// have to outlive the borrow, and because getting the order of two same-typed strings
/// wrong would quietly stop blocking mounted disks -- the check here that matters most.
pub struct Committed {
    /// Contents of `/proc/self/mountinfo`, or of `/proc/mounts` as a fallback. See
    /// [`InUse::mounts`].
    pub mounts: String,
    /// Contents of `/proc/swaps`.
    pub swaps: String,
    /// Disks carrying the installer's own image, by kernel name.
    pub media: Vec<String>,
    /// Whether OpenZFS reports an imported pool. See [`InUse::zfs_imported`].
    pub zfs_imported: bool,
}

impl Committed {
    /// Borrow this as the rule's input.
    pub fn in_use(&self) -> InUse<'_> {
        InUse {
            mounts: &self.mounts,
            swaps: &self.swaps,
            media: &self.media,
            // Derived from the mount table rather than stored, so it cannot be set by
            // a caller who did not read one.
            medium_free: medium_released(&self.mounts),
            zfs_imported: self.zfs_imported,
        }
    }
}

/// Read what the running system has committed.
///
/// Unreadable counts as nothing committed, which is the permissive answer -- but the
/// alternative is refusing every disk on a system whose `/proc` is not mounted, and
/// that is every container this is tested in.
///
/// The volume-id scan runs once per process and is remembered. It reads 2 KiB from
/// every disk, and the interface polls the list every three seconds; the medium does
/// not change under a running installer, so re-reading it would be two hundred reads
/// an hour to learn nothing. The mount table, which does change, is read every time.
///
/// The mount table is `/proc/self/mountinfo`, for its device numbers -- see [`Mount`]
/// -- and `/proc/mounts` only on a kernel that has no mountinfo, which is none since
/// 2.6.26 but costs nothing to allow for.
pub fn committed_here() -> Committed {
    static MEDIA: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    Committed {
        mounts: std::fs::read_to_string("/proc/self/mountinfo")
            .ok()
            .filter(|t| !t.is_empty())
            .or_else(|| std::fs::read_to_string("/proc/mounts").ok())
            .unwrap_or_default(),
        swaps: std::fs::read_to_string("/proc/swaps").unwrap_or_default(),
        media: MEDIA
            .get_or_init(|| {
                let volid = std::fs::read_to_string(MEDIUM_VOLID_FILE).unwrap_or_default();
                media_by_volume_id(Path::new("/sys"), Path::new("/dev"), volid.trim())
            })
            .clone(),
        zfs_imported: zfs_pool_imported(Path::new(ZFS_KSTAT_DIR)),
    }
}

/// Where OpenZFS reports one subdirectory per imported pool.
const ZFS_KSTAT_DIR: &str = "/proc/spl/kstat/zfs";

/// Whether any pool is imported, read from OpenZFS's kstat directory.
///
/// A pool gets a subdirectory there when it is imported and loses it when it is
/// exported, whether or not anything from it is mounted -- which is the question the
/// mount table cannot answer and the rule needs. The entries alongside those
/// directories are files (`arcstats`, `dbufstats` and so on), so a directory is the
/// signal; a `state` file inside it is required as well, because that is the one every
/// pool has (`cat .../<pool>/state` reads `ONLINE`) and it keeps a future non-pool
/// directory from reading as a pool.
///
/// What is not certain: this is OpenZFS's documented kstat layout, not something
/// measured here -- no machine this was written on has ZFS. Two things make that
/// acceptable. The mount-derived flag still covers every pool with a mounted dataset,
/// so this can only add coverage, never remove it; and if the layout ever changes, the
/// failure is that a directory stops matching, which puts the rule back where it was
/// rather than somewhere worse. `zpool list -H -o name` is the thing to reach for if
/// that happens, at the cost of a fork on every refresh of the disk list.
fn zfs_pool_imported(kstat: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(kstat) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.file_type().map(|t| t.is_dir()).unwrap_or(false) && e.path().join("state").is_file()
    })
}

/// Enumerate the real system's disks.
pub fn current() -> Vec<Disk> {
    let committed = committed_here();
    enumerate(&PathBuf::from("/sys"), committed.in_use())
}

/// Where the image records the ISO9660 volume identifier it was built with.
///
/// Written by `image/build.sh`, which passes the same string to xorriso's `-volid`.
/// Absent on anything but the installer image, which is the right answer there: a
/// desktop running this tool booted from no medium of ours.
pub const MEDIUM_VOLID_FILE: &str = "/etc/oubliette/medium-volid";

/// Byte offset of the ISO9660 Primary Volume Descriptor: sector 16 of 2048 bytes.
const PVD_OFFSET: u64 = 16 * 2048;

/// Offset of the 32-byte volume identifier within the descriptor, and its length.
///
/// Measured against an ISO built by the same xorriso invocation the image uses, not
/// taken from memory: `0x01 "CD001" 0x01` at the start of the sector, and the
/// identifier space-padded at offset 40.
const VOLID_AT: usize = 40;
const VOLID_LEN: usize = 32;

/// The ISO9660 volume identifier written on `device`, if it carries one.
///
/// Reads one 2048-byte sector. `None` for anything that is not an ISO9660 image --
/// including every error, because a disk that cannot be read is not a disk that was
/// identified, and this only ever adds a refusal.
fn iso_volume_id(device: &Path) -> Option<String> {
    use std::io::{Read, Seek};

    let mut f = std::fs::File::open(device).ok()?;
    f.seek(std::io::SeekFrom::Start(PVD_OFFSET)).ok()?;
    let mut sector = [0u8; 2048];
    f.read_exact(&mut sector).ok()?;
    // A Primary Volume Descriptor, and not a supplementary or terminator one.
    if sector[0] != 1 || &sector[1..6] != b"CD001" {
        return None;
    }
    let raw = &sector[VOLID_AT..VOLID_AT + VOLID_LEN];
    let id = String::from_utf8_lossy(raw)
        .trim_end_matches([' ', '\0'])
        .to_string();
    (!id.is_empty()).then_some(id)
}

/// Whether `device`, whose logical sector is `sector` bytes, carries a GUID partition
/// table.
///
/// The one thing that tells an installer medium apart from a stick that was written
/// from one and has since been provisioned. Both carry the same ISO9660 volume
/// identifier -- see [`media_by_volume_id`] for why that is not enough on its own.
///
/// `sgdisk --zap-all` and a fresh GPT leave bytes 32768 onwards untouched, because the
/// first partition starts at `DEFAULT_ALIGNMENT` (4 MiB) and nothing clears the gap. So
/// a provisioned stick keeps the volume identifier of the image it was made from, for
/// good. Measured: `xorriso -as mkisofs -volid OUBLIETTE` with the flags
/// `image/build.sh` uses, then `sgdisk --zap-all` plus a partition table, still reads
/// `OUBLIETTE` at byte 32808.
///
/// What differs is LBA 1. The image is an MBR-only hybrid -- even with
/// `-isohybrid-gpt-basdat`, measured, that sector is zeroed -- and a provisioned stick
/// has `EFI PART` there, because provisioning writes a real GPT.
///
/// LBA 1 is one logical sector in, not byte 512: `sgdisk` writes the table in the
/// device's own sector size, which provisioning reads from sysfs for exactly that
/// reason (`device::logical_sector_size`, and the comment above its use in
/// `provision.rs`), so on a 4Kn device the header is at byte 4096. This read 512
/// regardless, found zeros, and a 4Kn stick provisioned by this tool kept reading as
/// unprovisioned -- which, with the volume identifier still in the gap, made it "the
/// disk the installer itself booted from" for good, with no way to re-provision it and
/// a message that was false. The offset is the sector size, and nothing else: a
/// signature at byte 512 of a 4Kn device is no table the kernel would read either.
fn has_gpt(device: &Path, sector: u64) -> bool {
    use std::io::{Read, Seek};

    let Ok(mut f) = std::fs::File::open(device) else {
        return false;
    };
    if f.seek(std::io::SeekFrom::Start(sector)).is_err() {
        return false;
    }
    let mut signature = [0u8; 8];
    f.read_exact(&mut signature).is_ok() && &signature == b"EFI PART"
}

/// Every disk carrying an ISO9660 image whose volume identifier is `volid`.
///
/// How live-boot found the medium to begin with, asked again from userspace, because
/// under `toram` the mount table no longer names it. One 2 KiB read per disk.
///
/// `dev` is a parameter beside `sys` so a test can point both at a directory of
/// fixture files rather than at real block devices.
pub fn media_by_volume_id(sys: &Path, dev: &Path, volid: &str) -> Vec<String> {
    // An early-out, not a correctness guard: a disk whose identifier field is blank
    // already answers `None` below, so removing this changes no answer and no test
    // fails. What it saves is reading 2 KiB from every disk on every machine that is
    // not the installer image, which is where there is no volume id to look for.
    if volid.is_empty() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(sys.join("block")) else {
        return Vec::new();
    };
    let mut found: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_virtual(&name) {
            continue;
        }
        let candidate = dev.join(&name);
        if iso_volume_id(&candidate).as_deref() != Some(volid) {
            continue;
        }
        /* The volume identifier survives being provisioned, so matching it is not the
         * same as being an installer medium. A stick written from this image and then
         * turned into an oubliette stick still answers `OUBLIETTE` here, for good --
         * nothing in provisioning clears byte 32768, which sits in the untouched gap
         * before the first partition.
         *
         * Without this, every stick ever made with this tool was identified as the
         * medium: blocked as "the disk the installer itself booted from" on any machine,
         * which is false, and which made re-provisioning a stick you had already made
         * impossible with no way to tell why. */
        // In the device's own sector size, from sysfs, because that is where
        // provisioning put the table.
        let sector = crate::device::sector_size_in(&[sys.join("block")], Path::new(&name));
        if has_gpt(&candidate, sector) {
            continue;
        }
        found.push(name);
    }
    // A stable order, so the list the interface shows does not reorder between polls.
    found.sort();
    found
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    /// Build a sysfs tree with the attributes `enumerate` reads.
    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!("oubliette-disks-{tag}"));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("block")).unwrap();
            std::fs::create_dir_all(root.join("class/block")).unwrap();
            Self { root }
        }

        fn disk(&self, name: &str, sectors: u64, removable: bool, model: &str) -> &Self {
            let d = self.root.join("block").join(name);
            std::fs::create_dir_all(d.join("device")).unwrap();
            std::fs::create_dir_all(d.join("queue")).unwrap();
            std::fs::write(d.join("size"), format!("{sectors}\n")).unwrap();
            std::fs::write(d.join("removable"), if removable { "1\n" } else { "0\n" }).unwrap();
            std::fs::write(d.join("queue/rotational"), "0\n").unwrap();
            std::fs::write(d.join("device/vendor"), "ACME\n").unwrap();
            std::fs::write(d.join("device/model"), format!("{model}\n")).unwrap();
            // /sys/class/block/<disk> is a symlink to the same directory.
            let _ = std::os::unix::fs::symlink(&d, self.root.join("class/block").join(name));
            self
        }

        /// A device-mapper device: sysfs knows it as `dm-N` and records the name
        /// that /dev/mapper uses in `dm/name`.
        fn dm(&self, kernel: &str, dm_name: &str, slaves: &[&str]) -> &Self {
            let d = self.root.join("block").join(kernel);
            std::fs::create_dir_all(d.join("dm")).unwrap();
            std::fs::write(d.join("dm/name"), format!("{dm_name}\n")).unwrap();
            std::fs::create_dir_all(d.join("slaves")).unwrap();
            for s in slaves {
                std::fs::create_dir_all(d.join("slaves").join(s)).unwrap();
            }
            let _ = std::os::unix::fs::symlink(&d, self.root.join("class/block").join(kernel));
            self
        }

        /// A software RAID device, which populates `slaves/` the same way.
        fn md(&self, name: &str, slaves: &[&str]) -> &Self {
            let d = self.root.join("block").join(name);
            std::fs::create_dir_all(d.join("slaves")).unwrap();
            for s in slaves {
                std::fs::create_dir_all(d.join("slaves").join(s)).unwrap();
            }
            let _ = std::os::unix::fs::symlink(&d, self.root.join("class/block").join(name));
            self
        }

        fn partition(&self, disk: &str, part: &str) -> &Self {
            let p = self.root.join("block").join(disk).join(part);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("partition"), "1\n").unwrap();
            let _ = std::os::unix::fs::symlink(&p, self.root.join("class/block").join(part));
            self
        }

        /// Give `disk` a logical sector size other than the 512 a fixture otherwise
        /// implies by having no `queue/logical_block_size` at all.
        fn sector_size(&self, disk: &str, bytes: u64) -> &Self {
            let q = self.root.join("block").join(disk).join("queue");
            std::fs::create_dir_all(&q).unwrap();
            std::fs::write(q.join("logical_block_size"), format!("{bytes}\n")).unwrap();
            self
        }

        /// Give `dev` -- a disk or a partition already in the tree -- the device
        /// number `number`, as `/sys/dev/block/MAJ:MIN` records it: a symlink to the
        /// device's own sysfs node.
        fn devno(&self, dev: &str, number: &str) -> &Self {
            let node = std::fs::canonicalize(self.root.join("class/block").join(dev)).unwrap();
            let links = self.root.join("dev/block");
            std::fs::create_dir_all(&links).unwrap();
            std::os::unix::fs::symlink(node, links.join(number)).unwrap();
            self
        }

        /// Record that `holder` is built on `dev`, which is either a whole disk or one
        /// of its partitions. This is the inverse of `slaves/`, and the kernel writes
        /// both.
        fn holder(&self, dev: &str, holder: &str) -> &Self {
            let at = match self.root.join("block").join(dev) {
                d if d.is_dir() => d,
                _ => std::fs::canonicalize(self.root.join("class/block").join(dev)).unwrap(),
            };
            std::fs::create_dir_all(at.join("holders").join(holder)).unwrap();
            self
        }

        /// A btrfs filesystem spanning `members`, as the kernel publishes it: one
        /// directory per filesystem id, holding one symlink per member device.
        fn btrfs(&self, fsid: &str, members: &[&str]) -> &Self {
            let d = self.root.join("fs/btrfs").join(fsid).join("devices");
            std::fs::create_dir_all(&d).unwrap();
            for m in members {
                let target = std::fs::canonicalize(self.root.join("class/block").join(m))
                    .unwrap_or_else(|_| self.root.join("block").join(m));
                let _ = std::os::unix::fs::symlink(target, d.join(m));
            }
            self
        }

        /// An md array with no `slaves/`, for the cases where only its own identity
        /// matters.
        fn md_level(&self, name: &str, level: &str) -> &Self {
            let d = self.root.join("block").join(name);
            std::fs::create_dir_all(d.join("md")).unwrap();
            std::fs::write(d.join("md/level"), format!("{level}\n")).unwrap();
            self
        }
    }

    #[test]
    fn a_multi_device_btrfs_blocks_every_disk_it_spans() {
        // btrfs names one device as its mount source however many it spans, so on a
        // RAID1 root over sda1 and sdb1 only sda was blocked and sdb was offered for
        // erasure -- which destroys half the running root filesystem. There is no
        // device-mapper device to follow, so `slaves/` and `holders/` see nothing; the
        // member list is published under /sys/fs/btrfs instead.
        let f = Fixture::new("btrfs-raid");
        f.disk("sda", 2048, false, "Half A")
            .disk("sdb", 2048, false, "Half B")
            .disk("sdc", 1024, true, "Stick")
            .partition("sda", "sda1")
            .partition("sdb", "sdb1")
            .btrfs("3f1c-uuid", &["sda1", "sdb1"]);
        let disks = enumerate(&f.root, InUse::mounted("/dev/sda1 / btrfs rw 0 0\n"));
        for name in ["sda", "sdb"] {
            let d = disks.iter().find(|d| d.name == name).unwrap();
            assert_eq!(
                d.blocked.as_deref(),
                Some("in use: something is mounted from it at /"),
                "{name}"
            );
        }
        assert!(disks.iter().any(|d| d.name == "sdc" && d.usable()));
    }

    #[test]
    fn a_single_device_btrfs_blocks_only_its_own_disk() {
        // The other side: the sibling lookup must not reach a filesystem this mount
        // has nothing to do with.
        let f = Fixture::new("btrfs-single");
        f.disk("sda", 2048, false, "Mine")
            .disk("sdb", 2048, false, "Someone else's")
            .partition("sda", "sda1")
            .partition("sdb", "sdb1")
            .btrfs("aaaa-uuid", &["sda1"])
            .btrfs("bbbb-uuid", &["sdb1"]);
        let disks = enumerate(&f.root, InUse::mounted("/dev/sda1 /data btrfs rw 0 0\n"));
        assert!(!disks.iter().find(|d| d.name == "sda").unwrap().usable());
        assert!(disks.iter().find(|d| d.name == "sdb").unwrap().usable());
    }

    #[test]
    fn an_imported_zfs_pool_takes_every_fixed_disk_off_the_list() {
        // A ZFS mount source is a pool or dataset name, not a device, so it was
        // skipped outright and a ZFS root blocked nothing at all. A pool's members
        // cannot be named from /proc and ZFS creates no holder to follow, so the only
        // safe answer is to offer no fixed disk while a pool is imported -- the
        // removable stick this tool exists to write is still offered.
        let f = Fixture::new("zfs");
        f.disk("sda", 2048, false, "Pool member")
            .disk("sdb", 2048, false, "Pool member")
            .disk("sdc", 1024, true, "Stick");
        let disks = enumerate(
            &f.root,
            InUse::mounted("rpool/ROOT/pve-1 / zfs rw,noatime 0 0\n"),
        );
        for name in ["sda", "sdb"] {
            let d = disks.iter().find(|d| d.name == name).unwrap();
            assert!(
                d.blocked.as_deref().is_some_and(|w| w.contains("ZFS")),
                "{name} was {:?}",
                d.blocked
            );
        }
        let stick = disks.iter().find(|d| d.name == "sdc").unwrap();
        assert!(stick.usable(), "{:?}", stick.blocked);
    }

    #[test]
    fn a_pool_with_nothing_mounted_still_takes_the_fixed_disks_off_the_list() {
        /* The mount table answers a narrower question than the rule needs, and the
         * field was documented as "a ZFS pool is imported" while being set only from a
         * `zfs` line in /proc/mounts. A pool can be imported with nothing from it
         * mounted -- `zpool import -N`, datasets with `canmount=off`, or the case that
         * turns up on the machines that actually run ZFS: a pool holding only zvols for
         * VMs or iSCSI. In that state its members have no mount, no swap, no `slaves/`
         * and no `holders/`, because ZFS creates none of those, so every one of them
         * came back unblocked and was offered as an ordinary target. `provision --yes`
         * on one of them zaps a vdev of a live pool.
         */
        let f = Fixture::new("zfs-unmounted");
        f.disk("sda", 2048, false, "Pool member")
            .disk("sdb", 2048, false, "Pool member")
            .disk("sdc", 1024, true, "Stick");
        // No zfs line anywhere: an ext4 root, and the pool invisible to the mount table.
        let mounts = "/dev/sdd1 / ext4 rw,relatime 0 0\n";
        let imported = InUse {
            mounts,
            swaps: "",
            media: &[],
            medium_free: false,
            zfs_imported: true,
        };
        let disks = enumerate(&f.root, imported);
        for name in ["sda", "sdb"] {
            let d = disks.iter().find(|d| d.name == name).unwrap();
            assert!(
                d.blocked.as_deref().is_some_and(|w| w.contains("ZFS")),
                "{name} was offered while a pool was imported: {:?}",
                d.blocked
            );
        }
        // And the removable stick this tool exists to write is still offered.
        let stick = disks.iter().find(|d| d.name == "sdc").unwrap();
        assert!(stick.usable(), "{:?}", stick.blocked);

        // Without the flag, nothing here blocks them -- which is the bug.
        let quiet = enumerate(&f.root, InUse::mounted(mounts));
        for name in ["sda", "sdb"] {
            let d = quiet.iter().find(|d| d.name == name).unwrap();
            assert!(
                d.usable(),
                "{name} is blocked by something other than the ZFS flag, so this test \
                 would pass with the flag ignored: {:?}",
                d.blocked
            );
        }
    }

    #[test]
    fn an_imported_pool_is_read_from_the_kstat_directory() {
        /* What `zfs_pool_imported` looks for: a subdirectory with a `state` file in it,
         * which is what OpenZFS creates per imported pool and removes on export. The
         * entries beside those directories are files, and requiring `state` keeps a
         * future non-pool directory from reading as a pool.
         *
         * Driven from a fixture, because no machine this was written on has ZFS. What
         * the fixture cannot check is that the real layout is this -- see the function's
         * own note. What it does check is that the rule is the one described, and that
         * it says no when it should.
         */
        let base = std::env::temp_dir().join(format!("oubliette-kstat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Nothing there at all: the usual case, and it must not block anything.
        assert!(!zfs_pool_imported(&base.join("absent")));

        // ZFS loaded, no pool imported: the files are there, no pool directory is.
        let empty = base.join("loaded");
        std::fs::create_dir_all(&empty).unwrap();
        for f in ["arcstats", "dbufstats", "dmu_tx"] {
            std::fs::write(empty.join(f), "4 1 0x01\n").unwrap();
        }
        assert!(
            !zfs_pool_imported(&empty),
            "ZFS being loaded is not a pool being imported"
        );

        // A directory with no `state` in it is not a pool either.
        std::fs::create_dir_all(empty.join("something-else")).unwrap();
        assert!(
            !zfs_pool_imported(&empty),
            "a bare directory read as a pool"
        );

        // And one imported pool.
        let pool = empty.join("tank");
        std::fs::create_dir_all(&pool).unwrap();
        std::fs::write(pool.join("state"), "ONLINE\n").unwrap();
        assert!(zfs_pool_imported(&empty), "an imported pool was not seen");

        let _ = std::fs::remove_dir_all(&base);

        /* And the real system's reader asks for it. A flag that only the fixtures set
         * is a rule that never runs, which is the shape of the bug this fixes. */
        let me = include_str!("disks.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let built = code
            .split_once("pub fn committed_here()")
            .map(|(_, rest)| rest)
            .expect("committed_here is in this file")
            .split_once("\n}")
            .map(|(body, _)| body)
            .expect("it has a body");
        assert!(
            built.contains("zfs_pool_imported("),
            "committed_here does not read the kstat directory, so on a real machine \
             the flag is always false"
        );
    }

    #[test]
    fn a_pseudo_filesystem_is_still_not_a_reason_to_block_anything() {
        // The ZFS rule keys on the filesystem type, so every other non-device mount
        // source has to go on being ignored.
        let f = Fixture::new("pseudo");
        f.disk("sda", 2048, false, "Fixed");
        let mounts = "proc /proc proc rw 0 0\n\
                      tmpfs /run tmpfs rw 0 0\n\
                      cgroup2 /sys/fs/cgroup cgroup2 rw 0 0\n";
        assert!(enumerate(&f.root, InUse::mounted(mounts))[0].usable());
    }

    #[test]
    fn a_mount_from_a_partition_of_an_array_still_blocks_every_member() {
        // `/dev/md0p1` resolved to `md0`, which is on the never-offer list anyway, so
        // the block landed on nothing and both member disks stayed selectable. Wiping
        // one of them destroys the array.
        let f = Fixture::new("md-part");
        f.disk("sda", 2048, false, "Fixed A")
            .disk("sdb", 2048, false, "Fixed B")
            .disk("sdc", 1024, true, "Stick")
            .partition("sda", "sda1")
            .partition("sdb", "sdb1")
            .md("md0", &["sda1", "sdb1"])
            .partition("md0", "md0p1");
        let disks = enumerate(&f.root, InUse::mounted("/dev/md0p1 / ext4 rw 0 0\n"));
        let blocked: Vec<&str> = disks
            .iter()
            .filter(|d| !d.usable())
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(blocked, ["sda", "sdb"]);
        assert!(disks.iter().any(|d| d.name == "sdc" && d.usable()));
    }

    #[test]
    fn a_disk_carrying_only_swap_is_blocked() {
        // Swap is not a mount and appears in no mount table, so a disk whose only job
        // is swap was offered for erasure.
        let f = Fixture::new("swap");
        f.disk("sda", 2048, false, "System")
            .partition("sda", "sda2")
            .disk("sdb", 1024, true, "Stick");
        let swaps = "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n\
                     /dev/sda2                               partition\t8388604\t0\t-2\n";
        let disks = enumerate(
            &f.root,
            InUse {
                mounts: "",
                swaps,
                media: &[],
                medium_free: false,
                zfs_imported: false,
            },
        );
        let sda = disks.iter().find(|d| d.name == "sda").unwrap();
        assert_eq!(
            sda.blocked.as_deref(),
            Some("in use: the running system has active swap on it")
        );
        assert!(disks.iter().any(|d| d.name == "sdb" && d.usable()));
    }

    #[test]
    fn a_swap_file_on_a_filesystem_is_not_a_second_reason() {
        // The header line and a swap *file* both have to be skipped: the file lives on
        // a filesystem that is itself mounted, and the mount is the better message.
        let f = Fixture::new("swapfile");
        f.disk("sda", 2048, false, "System")
            .partition("sda", "sda1");
        let disks = enumerate(
            &f.root,
            InUse {
                mounts: "/dev/sda1 / ext4 rw 0 0\n",
                swaps: "Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t2097148\t0\t-2\n",
                media: &[],
                medium_free: false,
                zfs_imported: false,
            },
        );
        assert_eq!(
            disks[0].blocked.as_deref(),
            Some("in use: something is mounted from it at /")
        );
    }

    #[test]
    fn a_mount_describes_a_disk_that_also_carries_swap() {
        // Both sources name the same disk. The mount is what a reader can act on, and
        // it must win whichever order the two are read in.
        let f = Fixture::new("swap-and-mount");
        f.disk("sda", 2048, false, "System")
            .partition("sda", "sda1")
            .partition("sda", "sda2");
        let disks = enumerate(
            &f.root,
            InUse {
                mounts: "/dev/sda1 / ext4 rw 0 0\n",
                swaps: "Filename\tType\n/dev/sda2 partition 1 0 -2\n",
                media: &[],
                medium_free: false,
                zfs_imported: false,
            },
        );
        assert_eq!(
            disks[0].blocked.as_deref(),
            Some("in use: something is mounted from it at /")
        );
    }

    #[test]
    fn an_assembled_but_unmounted_array_blocks_its_members() {
        // Nothing is mounted and nothing is swapping, so neither /proc file says a
        // word about these disks -- but the array is live, and erasing one member
        // destroys the rest. sysfs records the holder, so it is a direct read.
        let f = Fixture::new("held-md");
        f.disk("sda", 2048, false, "Member A")
            .disk("sdb", 2048, false, "Member B")
            .disk("sdc", 1024, true, "Stick")
            .partition("sda", "sda1")
            .partition("sdb", "sdb1")
            .md("md0", &["sda1", "sdb1"])
            .md_level("md0", "raid1")
            .holder("sda1", "md0")
            .holder("sdb1", "md0");
        let disks = enumerate(&f.root, InUse::default());
        for name in ["sda", "sdb"] {
            let d = disks.iter().find(|d| d.name == name).unwrap();
            assert_eq!(
                d.blocked.as_deref(),
                Some("in use: it is a member of the assembled array md0"),
                "{name}"
            );
        }
        assert!(disks.iter().any(|d| d.name == "sdc" && d.usable()));
    }

    #[test]
    fn an_unlocked_volume_blocks_the_disk_under_it_with_nothing_mounted() {
        // Someone unlocked a LUKS volume or activated a volume group and never
        // mounted it. Writing a new partition table under an open mapping corrupts it
        // and can hang the kernel on the stale mapping.
        let f = Fixture::new("held-dm");
        f.disk("sda", 4096, false, "Encrypted")
            .partition("sda", "sda3")
            .dm("dm-0", "vault", &["sda3"])
            .holder("sda3", "dm-0");
        let disks = enumerate(&f.root, InUse::default());
        assert_eq!(
            disks[0].blocked.as_deref(),
            Some("in use: the volume vault is open on it")
        );
    }

    #[test]
    fn a_holder_does_not_override_the_live_medium_message() {
        // The stick the installer booted from can also carry a device-mapper overlay.
        // The message a user needs is still the one about the live medium.
        let f = Fixture::new("held-live");
        f.disk("sdb", 1024, true, "Stick")
            .partition("sdb", "sdb1")
            .partition("sdb", "sdb3")
            .dm("dm-0", "live-rw", &["sdb3"])
            .holder("sdb3", "dm-0");
        let disks = enumerate(
            &f.root,
            InUse::mounted("/dev/sdb1 /run/initramfs/live iso9660 ro 0 0\n"),
        );
        assert_eq!(
            disks[0].blocked.as_deref(),
            Some("this is the disk the installer itself booted from")
        );
    }

    #[test]
    fn a_plain_unused_disk_has_no_holders_and_stays_usable() {
        // The other side of the holders check: it must not invent a reason.
        let f = Fixture::new("held-none");
        f.disk("sdb", 1024, true, "Stick").partition("sdb", "sdb1");
        let disks = enumerate(&f.root, InUse::default());
        assert!(disks[0].usable(), "{:?}", disks[0].blocked);
    }

    #[test]
    fn a_luks_or_lvm_root_blocks_the_disk_underneath_it() {
        // The mount source on such a machine is /dev/mapper/<name>, which sysfs calls
        // dm-0. Looking for /sys/block/vg-root found nothing, so nothing was blocked
        // and the installer offered the running system's disk as a target. Encrypting
        // the root disk is an option in Ubuntu's installer and the default shape of
        // most RHEL installs, so this is the common case, not an exotic one.
        let f = Fixture::new("dm-root");
        f.disk("sda", 500 * 1024 * 1024, false, "SystemDisk");
        f.partition("sda", "sda3");
        f.disk("sdb", 2 * 1024 * 1024, true, "Cruzer");
        f.dm("dm-0", "vg-root", &["sda3"]);

        let disks = enumerate(
            &f.root,
            InUse::mounted("/dev/mapper/vg-root / ext4 rw 0 0\n"),
        );
        let sda = disks.iter().find(|d| d.name == "sda").expect("sda listed");
        assert!(
            !sda.usable(),
            "the disk under a mounted LUKS/LVM root must be refused"
        );
        assert!(
            sda.blocked.as_deref().unwrap_or("").contains("in use"),
            "{:?}",
            sda.blocked
        );
        let sdb = disks.iter().find(|d| d.name == "sdb").expect("sdb listed");
        assert!(sdb.usable(), "an unrelated disk must still be offered");
    }

    #[test]
    fn a_raid_array_blocks_every_member_disk() {
        // md populates slaves/ too, and blocking md0 itself was never the point: the
        // install rewrites a partition table, and the tables that matter belong to the
        // physical members.
        let f = Fixture::new("md-root");
        f.disk("sda", 500 * 1024 * 1024, false, "Member1");
        f.partition("sda", "sda1");
        f.disk("sdb", 500 * 1024 * 1024, false, "Member2");
        f.partition("sdb", "sdb1");
        f.disk("sdc", 2 * 1024 * 1024, true, "Cruzer");
        f.md("md0", &["sda1", "sdb1"]);

        let disks = enumerate(&f.root, InUse::mounted("/dev/md0 / ext4 rw 0 0\n"));
        for member in ["sda", "sdb"] {
            let d = disks.iter().find(|d| d.name == member).expect("listed");
            assert!(
                !d.usable(),
                "{member} backs a mounted array and must be refused"
            );
        }
        assert!(
            disks
                .iter()
                .find(|d| d.name == "sdc")
                .expect("listed")
                .usable(),
            "an unrelated disk must still be offered"
        );
    }

    #[test]
    fn stacked_mappings_reach_the_disk_at_the_bottom() {
        // LUKS on top of LVM: dm-1 is the crypt device, its slave is dm-0, whose slave
        // is the partition. Resolution has to recurse or the bottom disk is missed.
        let f = Fixture::new("dm-stack");
        f.disk("nvme0n1", 500 * 1024 * 1024, false, "Stacked");
        f.partition("nvme0n1", "nvme0n1p3");
        f.dm("dm-0", "vg-root", &["nvme0n1p3"]);
        f.dm("dm-1", "root-crypt", &["dm-0"]);

        let disks = enumerate(
            &f.root,
            InUse::mounted("/dev/mapper/root-crypt / ext4 rw 0 0\n"),
        );
        let d = disks
            .iter()
            .find(|d| d.name == "nvme0n1")
            .expect("nvme0n1 listed");
        assert!(!d.usable(), "a two-level mapping must still reach the disk");
    }

    #[test]
    fn disks_are_listed_with_size_and_model() {
        let f = Fixture::new("basic");
        f.disk("sdb", 2 * 1024 * 1024, true, "Cruzer");
        let disks = enumerate(&f.root, InUse::mounted(""));
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].path, "/dev/sdb");
        assert_eq!(disks[0].bytes, 1024 * 1024 * 1024);
        assert_eq!(disks[0].model, "ACME Cruzer");
        assert!(disks[0].removable);
        assert!(disks[0].usable());
    }

    #[test]
    fn the_disk_the_installer_booted_from_is_blocked_and_says_so() {
        // The rule this whole module exists for. Picking the live medium as a target
        // destroys the running installer partway through.
        let f = Fixture::new("live");
        f.disk("sda", 1 << 21, false, "SSD");
        f.disk("sdb", 1 << 21, true, "Live");
        f.partition("sdb", "sdb1");
        let mounts = "/dev/sdb1 /run/live/medium iso9660 ro 0 0\n";
        let disks = enumerate(&f.root, InUse::mounted(mounts));
        let live = disks.iter().find(|d| d.name == "sdb").unwrap();
        assert!(!live.usable());
        assert!(
            live.blocked.as_deref().unwrap().contains("booted from"),
            "{:?}",
            live.blocked
        );
        // And the other disk is untouched by that.
        assert!(disks.iter().find(|d| d.name == "sda").unwrap().usable());
    }

    #[test]
    fn asking_about_one_device_gives_the_same_answer_as_the_list() {
        // What the command line asks. It used to ask nobody: `oubliette provision
        // --device /dev/sdX --yes` wrote whatever it was pointed at, the live medium
        // included, while the graphical installer grayed that same disk out. Asked of
        // this module rather than reimplemented, so the two cannot drift.
        let f = Fixture::new("whynot");
        f.disk("sda", 1 << 21, false, "SSD");
        f.disk("sdb", 1 << 21, true, "Live");
        f.disk("sdc", 1 << 21, true, "Target");
        f.partition("sdb", "sdb1");
        f.partition("sda", "sda2");
        let mounts = "/dev/sdb1 /run/live/medium iso9660 ro 0 0\n/dev/sda2 /home ext4 rw 0 0\n";
        let in_use = || InUse::mounted(mounts);

        let live = why_not(&f.root, in_use(), Path::new("/dev/sdb"));
        assert!(
            live.as_deref().unwrap_or_default().contains("booted from"),
            "the disk the installer booted from was not refused: {live:?}"
        );
        assert!(
            why_not(&f.root, in_use(), Path::new("/dev/sda"))
                .as_deref()
                .unwrap_or_default()
                .contains("/home"),
            "a disk with a mounted filesystem was not refused"
        );
        // The stick someone actually means is not refused, which is the half that
        // makes the check usable rather than merely safe.
        assert_eq!(why_not(&f.root, in_use(), Path::new("/dev/sdc")), None);

        // Every answer matches the list the interface shows, for every disk.
        for d in enumerate(&f.root, in_use()) {
            assert_eq!(
                why_not(&f.root, in_use(), Path::new(&d.path)),
                d.blocked,
                "{} disagrees with the list",
                d.path
            );
        }
    }

    #[test]
    fn a_partition_is_answered_for_by_its_disk() {
        // Provisioning rewrites the table of whatever it is given, so being handed
        // `/dev/sdb1` of the live medium is the same mistake as being handed
        // `/dev/sdb`. It is refused for being a partition too, but only after this.
        let f = Fixture::new("whynot-part");
        f.disk("sdb", 1 << 21, true, "Live");
        f.partition("sdb", "sdb1");
        let mounts = "/dev/sdb1 /run/live/medium iso9660 ro 0 0\n";
        assert!(
            why_not(&f.root, InUse::mounted(mounts), Path::new("/dev/sdb1"))
                .as_deref()
                .unwrap_or_default()
                .contains("booted from")
        );
    }

    #[test]
    fn a_device_sysfs_does_not_call_a_disk_is_not_refused() {
        // A loop device and an image file are how provisioning is tested, and writing
        // one is the point rather than a mistake. `None` here is deliberate: the
        // refusal is about disks the running system is using, not about everything it
        // cannot identify.
        let f = Fixture::new("whynot-loop");
        f.disk("sdb", 1 << 21, true, "Target");
        let mounts = "/dev/loop0 / squashfs ro 0 0\n";
        for path in ["/dev/loop0", "/tmp/stick.img", "/dev/sdz"] {
            assert_eq!(
                why_not(&f.root, InUse::mounted(mounts), Path::new(path)),
                None,
                "{path} was refused"
            );
        }
    }

    /// Write a file that begins with an ISO9660 Primary Volume Descriptor naming
    /// `volid`, the way a stick written with the installer image does.
    ///
    /// Built by hand rather than with xorriso so the test needs no tools, and checked
    /// against a real `xorriso -as mkisofs -volid OUBLIETTE` image: `0x01 "CD001"
    /// 0x01` at the start of sector 16, then the identifier space-padded at offset 40.
    fn iso_with_volid(at: &Path, volid: &str) {
        let mut image = vec![0u8; 17 * 2048];
        let pvd = 16 * 2048;
        image[pvd] = 1;
        image[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        image[pvd + 6] = 1;
        let field = &mut image[pvd + 40..pvd + 72];
        field.fill(b' ');
        field[..volid.len()].copy_from_slice(volid.as_bytes());
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, image).unwrap();
    }

    #[test]
    fn the_image_writes_the_volume_id_where_this_module_reads_it() {
        /* Two halves in two languages, agreeing on one path by habit otherwise.
         * image/build.sh writes the file and this module reads it; if either moves,
         * the installer silently loses the ability to recognize the disk it booted
         * from under `toram` and offers it as a target -- with nothing failing
         * anywhere to say so. That is the same drift the duplicated ISO_DIR and the
         * two GRUB module lists had.
         *
         * This also pins the volume id itself: build.sh passes OUBLIETTE_VOLID to
         * xorriso's -volid and writes the same variable to this file, so the check is
         * that one variable reaches both. */
        let build = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../image/build.sh");
        let script = match std::fs::read_to_string(&build) {
            Ok(s) => s,
            // Published as a crate rather than checked out, so the image build is not
            // beside it. Nothing to check, rather than a failure.
            Err(_) => return,
        };
        let path = MEDIUM_VOLID_FILE.trim_start_matches('/');
        assert!(
            script.contains(&format!("\"$ROOT/{path}\"")),
            "image/build.sh does not write $ROOT/{path}, which is where \
             disks::MEDIUM_VOLID_FILE says the volume id is recorded. One of the two \
             moved; both have to."
        );
        assert!(
            script.contains("-volid \"$OUBLIETTE_VOLID\""),
            "image/build.sh no longer passes $OUBLIETTE_VOLID to xorriso, so the id \
             recorded in the image may not be the one written on the medium"
        );
        assert!(
            script.contains("> \"$ROOT/etc/oubliette/medium-volid\"")
                && script.contains("\"$OUBLIETTE_VOLID\" > "),
            "image/build.sh writes the volume-id file from something other than \
             $OUBLIETTE_VOLID"
        );
    }

    #[test]
    fn a_medium_still_mounted_is_not_released() {
        // The state that must never read as free: live-boot found the stick and mounted
        // it, which is every boot that did not use the menu's toram entry.
        assert!(!medium_released(
            "/dev/sdb1 /run/live/medium iso9660 ro 0 0\n"
        ));
        assert!(!medium_released(
            "/dev/sda1 /run/initramfs/live iso9660 ro 0 0\n"
        ));
        // And the case this whole function exists for: `toram` was asked for, the copy
        // failed for want of memory, live-boot did not check and carried on. The
        // command line says toram; the stick is still mounted.
        assert!(!medium_released(
            "tmpfs /run live ro 0 0\n/dev/sdb1 /run/live/medium iso9660 ro 0 0\n"
        ));
    }

    #[test]
    fn a_medium_copied_to_ram_is_released() {
        // What a completed toram leaves: the tmpfs live-boot moved onto the mountpoint,
        // and the partition mounted nowhere.
        assert!(medium_released(
            "tmpfs /run/live/medium tmpfs ro,size=2G 0 0\n"
        ));
        assert!(medium_released(
            "/dev/loop0 / squashfs ro 0 0\ntmpfs /run/live/medium tmpfs ro 0 0\n"
        ));
    }

    #[test]
    fn nothing_ambiguous_reads_as_released() {
        /* Every one of these must answer false. The cost of a wrong "false" is a
         * one-stick install that is refused; the cost of a wrong "true" is the running
         * installer erased part way through an install, on a machine with no second
         * stick to recover from. So the asymmetry is deliberate and these are the cases
         * worth writing down. */
        for mounts in [
            // No medium mount at all: an NFS root, a plain disk root, or live-boot
            // never having found a medium.
            "",
            "/dev/sda1 / ext4 rw 0 0\n",
            "server:/live /run/live/medium nfs ro 0 0\n",
            // A mountpoint that merely begins with the real one. The reason string
            // above matches these by prefix on purpose -- it is only choosing a message
            // -- and doing the same here would answer "the stick is free" about a stick
            // that is still mounted.
            "tmpfs /run/live/medium-copy tmpfs ro 0 0\n",
            "tmpfs /run/live/mediumisnothere tmpfs ro 0 0\n",
            // A device still on the mountpoint with a tmpfs stacked above it. Answered
            // from every matching line, not just the last, so the stack cannot hide it.
            "tmpfs /run/live/medium tmpfs ro 0 0\n/dev/sdb1 /run/live/medium iso9660 ro 0 0\n",
            "/dev/sdb1 /run/live/medium iso9660 ro 0 0\ntmpfs /run/live/medium tmpfs ro 0 0\n",
            // An escaped path. /proc/mounts octal-escapes a space or a tab, so an
            // exact comparison fails it rather than matching -- strict, which is right.
            "tmpfs /run/live/medium\\040x tmpfs ro 0 0\n",
            // Truncated or malformed lines.
            "tmpfs /run/live/medium\n",
            "tmpfs\n",
            "\n\n\n",
        ] {
            assert!(!medium_released(mounts), "read as released: {mounts:?}");
        }
    }

    #[test]
    fn a_released_medium_is_offered_with_what_it_costs() {
        /* The one-stick install. Under a completed toram nothing is mounted from the
         * stick, so writing it is safe -- and it is the only way to provision a stick
         * when you have exactly one. What the user has to be told is not that it works
         * but what it costs: the installer goes with it. */
        let f = Fixture::new("released");
        f.disk("sdb", 1 << 21, true, "Live");
        f.disk("sdc", 1 << 21, true, "Other");
        let mounts = "tmpfs /run/live/medium tmpfs ro 0 0\n";
        let media = vec!["sdb".to_string()];
        let disks = enumerate(
            &f.root,
            InUse {
                mounts,
                swaps: "",
                media: &media,
                medium_free: true,
                zfs_imported: false,
            },
        );
        let medium = disks.iter().find(|d| d.name == "sdb").unwrap();
        assert!(
            medium.usable(),
            "a released medium must be selectable: {:?}",
            medium.blocked
        );
        let cost = medium.caution.as_deref().unwrap_or_default();
        assert!(cost.contains("overwrites the installer itself"), "{cost}");
        assert!(cost.contains("running from memory"), "{cost}");
        // And nothing else grows a caution from it.
        assert_eq!(
            disks.iter().find(|d| d.name == "sdc").unwrap().caution,
            None
        );
    }

    #[test]
    fn a_medium_that_was_not_released_is_still_blocked_outright() {
        // The same fixture with the stick still mounted. This is the common case and
        // the behavior must not have changed.
        let f = Fixture::new("not-released");
        f.disk("sdb", 1 << 21, true, "Live");
        f.partition("sdb", "sdb1");
        let mounts = "/dev/sdb1 /run/live/medium iso9660 ro 0 0\n";
        let media = vec!["sdb".to_string()];
        let disks = enumerate(
            &f.root,
            InUse {
                mounts,
                swaps: "",
                media: &media,
                medium_free: medium_released(mounts),
                zfs_imported: false,
            },
        );
        let medium = disks.iter().find(|d| d.name == "sdb").unwrap();
        assert!(!medium.usable());
        assert!(medium.blocked.as_deref().unwrap().contains("booted from"));
        assert_eq!(medium.caution, None, "a blocked disk must carry no caution");
    }

    #[test]
    fn something_else_holding_the_disk_beats_a_release() {
        /* Released says the *medium* is free. It says nothing about anything else on
         * that disk, and a disk can carry more than the medium: someone who mounted a
         * partition of it to copy a file, a LUKS mapping left open, swap. Each of those
         * blocks it, and the release must not override them.
         *
         * `blocked` is not settled until after the verdict is assembled -- `held_by`
         * and the ZFS rule are consulted in `enumerate` -- so the caution is decided
         * last, from whether anything blocked it. Written the other way round first,
         * where a holder would have been masked. */
        let f = Fixture::new("released-but-held");
        f.disk("sdb", 1 << 21, true, "Live");
        f.partition("sdb", "sdb1");
        f.dm("dm-0", "stuff", &["sdb1"]);
        f.holder("sdb1", "dm-0");
        let media = vec!["sdb".to_string()];
        let released = "tmpfs /run/live/medium tmpfs ro 0 0\n";
        assert!(
            medium_released(released),
            "the fixture should read as released"
        );
        let disks = enumerate(
            &f.root,
            InUse {
                mounts: released,
                swaps: "",
                media: &media,
                medium_free: true,
                zfs_imported: false,
            },
        );
        let medium = disks.iter().find(|d| d.name == "sdb").unwrap();
        assert!(
            !medium.usable(),
            "a device-mapper holder must still block the disk: {medium:?}"
        );
        assert_eq!(medium.caution, None);

        // The same for a mount from another of its partitions, and for swap.
        for (mounts, swaps) in [
            (
                "tmpfs /run/live/medium tmpfs ro 0 0\n/dev/sdb1 /mnt ext4 rw 0 0\n",
                "",
            ),
            (
                "tmpfs /run/live/medium tmpfs ro 0 0\n",
                "Filename\tType\n/dev/sdb1 partition 1 0 -2\n",
            ),
        ] {
            let disks = enumerate(
                &f.root,
                InUse {
                    mounts,
                    swaps,
                    media: &media,
                    medium_free: true,
                    zfs_imported: false,
                },
            );
            let medium = disks.iter().find(|d| d.name == "sdb").unwrap();
            assert!(
                !medium.usable(),
                "not blocked with mounts={mounts:?} swaps={swaps:?}"
            );
            assert_eq!(medium.caution, None);
        }
    }

    #[test]
    fn the_medium_is_found_by_its_volume_id_when_no_mount_names_it() {
        /* Under `toram` the mount table stops naming the stick. live-boot copies the
         * medium into a tmpfs and then, in `copy_live_to`:
         *
         *     umount ${copyfrom}
         *     mount -r -o move ${copyto} ${copyfrom}
         *
         * so /run/live/medium is still mounted, from `tmpfs`, and the partition is not
         * mounted anywhere. Every other rule in this module reads the mount table, so
         * the disk the installer booted from was offered as a target like any other --
         * and `toram` is the second entry in the image's own boot menu.
         *
         * The volume id is how live-boot found the medium to begin with, and it is
         * still written on the stick after the unmount. */
        let f = Fixture::new("volid");
        f.disk("sda", 1 << 21, false, "SSD");
        f.disk("sdb", 1 << 21, true, "Live");
        f.disk("sdc", 1 << 21, true, "Target");
        let dev = f.root.join("dev");
        iso_with_volid(&dev.join("sdb"), "OUBLIETTE");
        iso_with_volid(&dev.join("sdc"), "ubuntu-24.04.1-desktop-amd64");
        std::fs::write(dev.join("sda"), vec![0u8; 17 * 2048]).unwrap();

        let media = media_by_volume_id(&f.root, &dev, "OUBLIETTE");
        assert_eq!(
            media,
            vec!["sdb".to_string()],
            "the medium was not identified"
        );

        // What toram leaves behind: the mountpoint is there, its source is not a
        // device, and so nothing in the mount table says anything about any disk.
        let mounts = "tmpfs /run/live/medium tmpfs ro 0 0\n";
        let without = enumerate(&f.root, InUse::mounted(mounts));
        assert!(
            without.iter().all(|d| d.usable()),
            "this is the state the bug was in; if it no longer is, this test is \
             asserting the wrong thing: {without:?}"
        );

        let with = enumerate(
            &f.root,
            InUse {
                mounts,
                swaps: "",
                media: &media,
                medium_free: false,
                zfs_imported: false,
            },
        );
        let live = with.iter().find(|d| d.name == "sdb").unwrap();
        assert!(!live.usable());
        assert!(
            live.blocked.as_deref().unwrap().contains("booted from"),
            "{:?}",
            live.blocked
        );
        // And only that one. A rule that blocked the stick someone means to write
        // would be worse than the hole it closes.
        assert!(with.iter().find(|d| d.name == "sdc").unwrap().usable());
        assert!(with.iter().find(|d| d.name == "sda").unwrap().usable());
    }

    /// Write a GPT header signature at LBA 1 of a 512-byte-sector device, as
    /// provisioning does there.
    fn make_it_provisioned(at: &Path) {
        make_it_provisioned_at(at, 512);
    }

    /// Write a GPT header signature at byte `lba1`: where LBA 1 falls for the sector
    /// size the device has, which is where `sgdisk` puts the header.
    fn make_it_provisioned_at(at: &Path, lba1: u64) {
        use std::io::{Seek, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(at).unwrap();
        f.seek(std::io::SeekFrom::Start(lba1)).unwrap();
        f.write_all(b"EFI PART").unwrap();
    }

    #[test]
    fn a_stick_that_was_already_provisioned_is_not_the_medium() {
        /* The volume identifier outlives being provisioned. `sgdisk --zap-all` and a
         * fresh GPT do not touch byte 32768, which sits in the gap before the first
         * partition at 4 MiB, so a stick made with this tool answers `OUBLIETTE` for
         * good. Measured against a real image built with the flags image/build.sh uses.
         *
         * So matching the volume identifier is not the same as being the medium, and
         * treating it as such meant every stick ever made was identified as the disk
         * the installer booted from -- on any machine, forever. Blocked with a message
         * that was false, and no way to re-provision a stick you had already made.
         *
         * What tells them apart is byte 512: the image is an MBR-only hybrid with that
         * offset zeroed, even with `-isohybrid-gpt-basdat`, and a provisioned stick has
         * `EFI PART` there. */
        let f = Fixture::new("provisioned-not-medium");
        f.disk("sdb", 1 << 21, true, "Live");
        f.disk("sdc", 1 << 21, true, "Already made");
        let dev = f.root.join("dev");
        iso_with_volid(&dev.join("sdb"), "OUBLIETTE");
        iso_with_volid(&dev.join("sdc"), "OUBLIETTE");

        // Both carry the identifier, so both are found.
        assert_eq!(
            media_by_volume_id(&f.root, &dev, "OUBLIETTE"),
            vec!["sdb".to_string(), "sdc".to_string()]
        );

        // Now sdc has been provisioned. It still carries the identifier.
        make_it_provisioned(&dev.join("sdc"));
        assert_eq!(
            iso_volume_id(&dev.join("sdc")).as_deref(),
            Some("OUBLIETTE"),
            "provisioning must not be expected to clear the volume id -- it does not"
        );
        // And it is no longer the medium.
        assert_eq!(
            media_by_volume_id(&f.root, &dev, "OUBLIETTE"),
            vec!["sdb".to_string()],
            "a provisioned stick was still identified as the installer's medium"
        );

        // So it is offered, which is the whole point: you can re-make a stick.
        let media = media_by_volume_id(&f.root, &dev, "OUBLIETTE");
        let disks = enumerate(
            &f.root,
            InUse {
                mounts: "/dev/sdb1 /run/live/medium iso9660 ro 0 0\n",
                swaps: "",
                media: &media,
                medium_free: false,
                zfs_imported: false,
            },
        );
        let remade = disks.iter().find(|d| d.name == "sdc").unwrap();
        assert!(
            remade.usable(),
            "a stick made earlier must be re-provisionable: {:?}",
            remade.blocked
        );
        assert_eq!(remade.caution, None);
        // And the one actually booted from is still refused.
        assert!(!disks.iter().find(|d| d.name == "sdb").unwrap().usable());
    }

    #[test]
    fn the_gpt_probe_reads_the_offset_a_real_table_uses() {
        // The constant, pinned against what sgdisk writes. If a future reader doubts
        // it: `sgdisk --zap-all f && sgdisk -n 1:8192:+128M f && dd if=f bs=1 skip=512
        // count=8 | od -c` prints `E F I   P A R T`.
        let dir = std::env::temp_dir().join("oubliette-gpt-probe");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let plain = dir.join("plain.img");
        iso_with_volid(&plain, "OUBLIETTE");
        assert!(
            !has_gpt(&plain, 512),
            "a written image must not read as partitioned"
        );

        let partitioned = dir.join("gpt.img");
        iso_with_volid(&partitioned, "OUBLIETTE");
        make_it_provisioned(&partitioned);
        assert!(has_gpt(&partitioned, 512));
        let raw = std::fs::read(&partitioned).unwrap();
        assert_eq!(&raw[512..520], b"EFI PART");

        // A device that cannot be read is not a device that was identified.
        assert!(!has_gpt(&dir.join("absent.img"), 512));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_provisioned_4kn_stick_is_not_the_medium_either() {
        /* Provisioning writes the GPT in the device's own sector size -- that is what
         * `device::logical_sector_size` is for -- so on a device with 4096-byte logical
         * sectors the header sits at byte 4096. The probe read byte 512 regardless,
         * found zeros, and a 4Kn stick made with this tool read as unprovisioned: with
         * the volume identifier still in the gap before the first partition, it was
         * "the disk the installer itself booted from", blocked for good under a message
         * that was false, and could never be re-provisioned. */
        let f = Fixture::new("volid-4kn");
        f.disk("sdb", 1 << 21, true, "Live");
        f.disk("sdc", 1 << 21, true, "Already made, 4Kn")
            .sector_size("sdc", 4096);
        f.disk("sdd", 1 << 21, true, "Live copy, 4Kn")
            .sector_size("sdd", 4096);
        let dev = f.root.join("dev");
        for name in ["sdb", "sdc", "sdd"] {
            iso_with_volid(&dev.join(name), "OUBLIETTE");
        }
        // sdc was provisioned where sgdisk puts a 4Kn device's header.
        make_it_provisioned_at(&dev.join("sdc"), 4096);
        assert_eq!(
            &std::fs::read(dev.join("sdc")).unwrap()[512..520],
            &[0u8; 8],
            "the fixture must leave byte 512 clear, or this test proves nothing"
        );

        assert_eq!(
            media_by_volume_id(&f.root, &dev, "OUBLIETTE"),
            vec!["sdb".to_string(), "sdd".to_string()],
            "a 4Kn stick provisioned by this tool was still identified as the installer's medium"
        );

        // The offset is the sector size and nothing else. A signature at byte 512 of a
        // 4Kn device is no table the kernel would read, so it is not one here either:
        // the stick still carries the image, and the kernel would boot it.
        make_it_provisioned_at(&dev.join("sdd"), 512);
        assert_eq!(
            media_by_volume_id(&f.root, &dev, "OUBLIETTE"),
            vec!["sdb".to_string(), "sdd".to_string()],
            "a stray signature at byte 512 of a 4Kn device read as a partition table"
        );

        // And a sysfs value that is not a sector size falls back to 512, so a device
        // whose queue attributes are missing or nonsense is read the way it always was.
        f.sector_size("sdb", 1536);
        make_it_provisioned(&dev.join("sdb"));
        assert_eq!(
            media_by_volume_id(&f.root, &dev, "OUBLIETTE"),
            vec!["sdd".to_string()]
        );
    }

    #[test]
    fn two_disks_carrying_the_image_are_both_refused() {
        // Someone who wrote the installer to two sticks, or who is part way through
        // writing a third. Which one is being run from cannot be told apart by
        // contents, and picking one would be wrong half the time about which disk may
        // be erased.
        let f = Fixture::new("volid-two");
        f.disk("sdb", 1 << 21, true, "Live");
        f.disk("sdc", 1 << 21, true, "Also live");
        let dev = f.root.join("dev");
        iso_with_volid(&dev.join("sdb"), "OUBLIETTE");
        iso_with_volid(&dev.join("sdc"), "OUBLIETTE");
        let media = media_by_volume_id(&f.root, &dev, "OUBLIETTE");
        assert_eq!(media, vec!["sdb".to_string(), "sdc".to_string()]);
        for d in enumerate(
            &f.root,
            InUse {
                mounts: "",
                swaps: "",
                media: &media,
                medium_free: false,
                zfs_imported: false,
            },
        ) {
            assert!(!d.usable(), "{} was offered", d.path);
        }
    }

    #[test]
    fn a_volume_id_that_is_not_ours_or_not_there_identifies_nothing() {
        let f = Fixture::new("volid-none");
        f.disk("sdb", 1 << 21, true, "Live");
        let dev = f.root.join("dev");
        iso_with_volid(&dev.join("sdb"), "OUBLIETTE");

        // A different image.
        assert!(media_by_volume_id(&f.root, &dev, "SOMETHING-ELSE").is_empty());
        // No recorded volume id at all, which is every machine that is not running
        // the installer image. An empty one must not match a blank identifier field.
        assert!(media_by_volume_id(&f.root, &dev, "").is_empty());
        // A disk that is not an ISO at all, and one that cannot be read.
        std::fs::write(dev.join("sdb"), vec![0u8; 17 * 2048]).unwrap();
        assert!(media_by_volume_id(&f.root, &dev, "OUBLIETTE").is_empty());
        std::fs::remove_file(dev.join("sdb")).unwrap();
        assert!(media_by_volume_id(&f.root, &dev, "OUBLIETTE").is_empty());
    }

    #[test]
    fn the_volume_id_is_read_the_way_a_real_iso_writes_it() {
        /* The offsets came from a real image, not from memory, and this is where that
         * is recorded: an ISO built by the same xorriso invocation image/build.sh uses
         * has `001 C D 0 0 1 001` at byte 32768 and `O U B L I E T T E` followed by
         * spaces at 32808. If a future reader doubts the constants, rebuild it:
         *
         *     xorriso -as mkisofs -volid OUBLIETTE -o t.iso somedir
         *     dd if=t.iso bs=1 skip=32768 count=8 | od -c
         *     dd if=t.iso bs=1 skip=32808 count=32 | od -c
         */
        let dir = std::env::temp_dir().join("oubliette-volid-shape");
        let _ = std::fs::remove_dir_all(&dir);
        let at = dir.join("t.iso");
        iso_with_volid(&at, "OUBLIETTE");
        let raw = std::fs::read(&at).unwrap();
        assert_eq!(&raw[32768..32776], b"\x01CD001\x01\x00");
        assert_eq!(&raw[32808..32840], b"OUBLIETTE                       ");
        assert_eq!(iso_volume_id(&at).as_deref(), Some("OUBLIETTE"));
        // Trailing padding is not part of the name, and a descriptor that is not a
        // primary one is not read as if it were.
        let mut not_primary = raw.clone();
        not_primary[32768] = 2;
        std::fs::write(dir.join("supp.iso"), &not_primary).unwrap();
        assert_eq!(iso_volume_id(&dir.join("supp.iso")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_disk_with_anything_mounted_from_it_is_blocked() {
        let f = Fixture::new("mounted");
        f.disk("sda", 1 << 21, false, "SSD");
        f.partition("sda", "sda2");
        let disks = enumerate(&f.root, InUse::mounted("/dev/sda2 /home ext4 rw 0 0\n"));
        let d = &disks[0];
        assert!(!d.usable());
        assert!(d.blocked.as_deref().unwrap().contains("/home"), "{d:?}");
    }

    #[test]
    fn the_live_medium_reason_wins_over_a_generic_mount() {
        // Both mounts are on the same disk; the message the user needs is the
        // specific one, whichever order /proc/mounts lists them in.
        let f = Fixture::new("both");
        f.disk("sdb", 1 << 21, true, "Live");
        f.partition("sdb", "sdb1");
        f.partition("sdb", "sdb2");
        for mounts in [
            "/dev/sdb2 /mnt ext4 rw 0 0\n/dev/sdb1 /run/live/medium iso9660 ro 0 0\n",
            "/dev/sdb1 /run/live/medium iso9660 ro 0 0\n/dev/sdb2 /mnt ext4 rw 0 0\n",
        ] {
            let disks = enumerate(&f.root, InUse::mounted(mounts));
            assert!(
                disks[0].blocked.as_deref().unwrap().contains("booted from"),
                "{mounts:?} gave {:?}",
                disks[0].blocked
            );
        }
    }

    #[test]
    fn virtual_devices_are_not_offered() {
        for name in [
            "loop0", "ram3", "zram0", "dm-0", "sr0", "md127", "nbd0", "zd16",
        ] {
            assert!(is_virtual(name), "{name} should be skipped");
        }
        for name in ["sda", "sdb", "nvme0n1", "mmcblk0", "vda"] {
            assert!(!is_virtual(name), "{name} should not be skipped");
        }
    }

    #[test]
    fn an_emmc_boot_area_is_not_an_install_target() {
        /* An eMMC's boot partitions are block devices of their own under /sys/block,
         * 4 MiB each and force-read-only, and the only filters here were the NEVER
         * prefixes and a size of zero. Reproduced against this fixture before the
         * change: mmcblk0boot0 was listed as a usable 4 MiB disk, and `why_not` on
         * /dev/mmcblk0boot0 answered None. */
        let f = Fixture::new("emmc-areas");
        f.disk("mmcblk0", 1 << 24, false, "eMMC")
            .partition("mmcblk0", "mmcblk0p1")
            .disk("mmcblk0boot0", 8192, false, "eMMC")
            .disk("mmcblk0boot1", 8192, false, "eMMC")
            .disk("mmcblk0rpmb", 1024, false, "eMMC")
            .disk("sdb", 1 << 21, true, "Stick");
        for area in ["mmcblk0boot0", "mmcblk0boot1", "mmcblk0rpmb"] {
            std::fs::write(f.root.join("block").join(area).join("ro"), "1\n").unwrap();
        }
        let disks = enumerate(&f.root, InUse::default());
        let names: Vec<&str> = disks.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["sdb", "mmcblk0"],
            "an eMMC boot area was offered as a target"
        );
        // The card itself is a disk and stays offered.
        assert!(disks.iter().find(|d| d.name == "mmcblk0").unwrap().usable());

        // The command line is told what it was pointed at, and where the card is.
        for area in ["/dev/mmcblk0boot0", "/dev/mmcblk0boot1", "/dev/mmcblk0rpmb"] {
            let why = why_not(&f.root, InUse::default(), Path::new(area))
                .unwrap_or_else(|| panic!("{area} was not refused"));
            assert!(why.contains("eMMC mmcblk0"), "{why}");
            assert!(why.contains("/dev/mmcblk0."), "{why}");
            assert_eq!(not_writable(&f.root, Path::new(area)), Some(why));
        }
        assert_eq!(
            why_not(&f.root, InUse::default(), Path::new("/dev/mmcblk0")),
            None
        );

        // The shape, not the prefix: a card's own partitions and a second card are not
        // areas, and neither is a name that merely begins the same way.
        for not_an_area in [
            "mmcblk0",
            "mmcblk0p1",
            "mmcblk1",
            "mmcblk1p3",
            "mmcblk0boot",
            "mmcblkboot0",
            "mmcblk0bootx",
        ] {
            assert_eq!(mmc_hardware_area(not_an_area), None, "{not_an_area}");
        }
        assert!(mmc_hardware_area("mmcblk2boot1").is_some());
        assert!(mmc_hardware_area("mmcblk12rpmb").is_some());
    }

    #[test]
    fn a_disk_the_kernel_will_not_write_is_listed_but_blocked() {
        /* A write-protected stick or card is in use by nothing, so every rule here let
         * it through, and the failure came from sgdisk after two passphrases and a
         * confirmation. The kernel says so up front in /sys/block/<disk>/ro. Listed
         * rather than hidden, because a person who plugged in a locked stick is
         * looking for it. */
        let f = Fixture::new("read-only");
        f.disk("sdb", 1 << 21, true, "Locked")
            .disk("sdc", 1 << 21, true, "Open")
            .partition("sdb", "sdb1");
        std::fs::write(f.root.join("block/sdb/ro"), "1\n").unwrap();
        std::fs::write(f.root.join("block/sdc/ro"), "0\n").unwrap();
        let disks = enumerate(&f.root, InUse::default());
        let locked = disks.iter().find(|d| d.name == "sdb").unwrap();
        assert!(
            locked
                .blocked
                .as_deref()
                .is_some_and(|w| w.starts_with("read-only:")),
            "a read-only disk was offered: {:?}",
            locked.blocked
        );
        assert!(
            locked
                .blocked
                .as_deref()
                .unwrap()
                .contains("/sys/block/sdb/ro is 1"),
            "{:?}",
            locked.blocked
        );
        assert!(disks.iter().find(|d| d.name == "sdc").unwrap().usable());

        // The command line gets the same answer, by the disk and by a partition of it,
        // through both questions it asks.
        for path in ["/dev/sdb", "/dev/sdb1"] {
            let why = why_not(&f.root, InUse::default(), Path::new(path));
            assert_eq!(why, locked.blocked, "{path}");
            assert_eq!(
                not_writable(&f.root, Path::new(path)),
                locked.blocked,
                "{path}"
            );
        }
        assert_eq!(not_writable(&f.root, Path::new("/dev/sdc")), None);
        assert_eq!(not_writable(&f.root, Path::new("/tmp/stick.img")), None);

        // Read-only is the reason even when something is mounted from it, because
        // unmounting would change nothing about the switch.
        let disks = enumerate(&f.root, InUse::mounted("/dev/sdb1 /mnt vfat ro 0 0\n"));
        let locked = disks.iter().find(|d| d.name == "sdb").unwrap();
        assert!(
            locked
                .blocked
                .as_deref()
                .is_some_and(|w| w.starts_with("read-only:")),
            "{:?}",
            locked.blocked
        );
    }

    #[test]
    fn every_assembled_prefix_is_also_one_enumerate_skips() {
        // ASSEMBLED is documented as a subset of NEVER. If a prefix were added here and
        // not there, `enumerate` would offer the device in the installer's disk list
        // while `why_not` refused it on the command line -- the two paths disagreeing
        // about which disk is off limits, which is what asking one module prevents.
        for (prefix, _) in ASSEMBLED {
            assert!(
                NEVER.contains(prefix),
                "{prefix} is refused by why_not but not skipped by enumerate"
            );
        }
    }

    #[test]
    fn a_volume_the_system_assembled_is_refused_by_name() {
        /* The gap: `enumerate` drops every virtual name, so looking one up there found
         * nothing and `why_not` returned None -- read by provisioning as "not blocked".
         * A device-mapper node arrives canonicalized (/dev/mapper/vg-root resolves to
         * /dev/dm-0), sysfs has it because it is a real kernel block device, and
         * nothing refused it. */
        let root = std::env::temp_dir().join("oubliette-assembled-volumes");
        let _ = std::fs::remove_dir_all(&root);
        let node = |name: &str| {
            let d = root.join("block").join(name);
            std::fs::create_dir_all(d.join("queue")).unwrap();
            std::fs::write(d.join("size"), "2097152\n").unwrap();
            std::fs::write(d.join("removable"), "0\n").unwrap();
            std::fs::write(d.join("queue/rotational"), "0\n").unwrap();
            std::fs::create_dir_all(root.join("class/block")).unwrap();
            let _ = std::os::unix::fs::symlink(&d, root.join("class/block").join(name));
        };
        for name in ["dm-0", "md0", "nbd0", "zd0", "loop0", "sdb"] {
            node(name);
        }
        // Nothing mounted, nothing swapping, no pool imported: the point is that these
        // devices are refused on what they *are*, without needing evidence of use.
        let in_use = || InUse {
            mounts: "",
            swaps: "",
            media: &[],
            medium_free: false,
            zfs_imported: false,
        };

        for (dev, expect) in [
            ("/dev/dm-0", "device-mapper"),
            ("/dev/md0", "RAID"),
            ("/dev/nbd0", "network block device"),
            ("/dev/zd0", "ZFS"),
        ] {
            let said = why_not(&root, in_use(), Path::new(dev))
                .unwrap_or_else(|| panic!("{dev} must be refused"));
            assert!(
                said.contains(expect),
                "the reason for {dev} should say what it is: {said}"
            );
        }

        // A loop device stays allowed: provisioning one over an image file is how this
        // tool is tested, and end_to_end.rs does exactly that.
        assert!(
            why_not(&root, in_use(), Path::new("/dev/loop0")).is_none(),
            "a loop device is a legitimate target"
        );
        // An ordinary idle disk is still fine, or this would refuse everything.
        assert!(
            why_not(&root, in_use(), Path::new("/dev/sdb")).is_none(),
            "an unused disk must not be refused"
        );
        // And a path the kernel has no block device for -- the image-file case.
        assert!(
            why_not(&root, in_use(), Path::new("/tmp/stick.img")).is_none(),
            "an image file is not a block device the system assembled"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_zero_size_device_is_skipped() {
        // An empty card reader slot reports size 0 and is not an install target.
        let f = Fixture::new("empty-slot");
        f.disk("sdc", 0, true, "Card Reader");
        assert!(enumerate(&f.root, InUse::mounted("")).is_empty());
    }

    #[test]
    fn removable_disks_sort_before_fixed_ones() {
        let f = Fixture::new("order");
        f.disk("sda", 1 << 30, false, "Big SSD");
        f.disk("sdb", 1 << 21, true, "Small stick");
        f.disk("sdc", 1 << 22, true, "Bigger stick");
        let names: Vec<_> = enumerate(&f.root, InUse::mounted(""))
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(names, vec!["sdb", "sdc", "sda"]);
    }

    #[test]
    fn nvme_and_mmc_partitions_resolve_to_the_right_parent_disk() {
        // Trimming trailing digits would turn nvme0n1 into "nvme" and mmcblk0p1 into
        // "mmcblk", and then nothing would be blocked.
        let f = Fixture::new("parents");
        f.disk("nvme0n1", 1 << 21, false, "NVMe");
        f.partition("nvme0n1", "nvme0n1p3");
        f.disk("mmcblk0", 1 << 21, false, "eMMC");
        f.partition("mmcblk0", "mmcblk0p1");
        assert_eq!(
            parent_disk(&f.root, "nvme0n1p3").as_deref(),
            Some("nvme0n1")
        );
        assert_eq!(
            parent_disk(&f.root, "mmcblk0p1").as_deref(),
            Some("mmcblk0")
        );
        assert_eq!(parent_disk(&f.root, "nvme0n1").as_deref(), Some("nvme0n1"));
        assert_eq!(parent_disk(&f.root, "nonsense"), None);

        let disks = enumerate(&f.root, InUse::mounted("/dev/nvme0n1p3 / ext4 rw 0 0\n"));
        let root = disks.iter().find(|d| d.name == "nvme0n1").unwrap();
        assert!(!root.usable(), "the booted system disk must be blocked");
    }

    #[test]
    fn a_missing_sysfs_is_an_empty_list_not_a_crash() {
        assert!(enumerate(Path::new("/nonexistent-sysfs"), InUse::mounted("")).is_empty());
    }

    #[test]
    fn a_mount_is_traced_to_its_disk_by_device_number_whatever_its_source_says() {
        /* `disks_in_use` knew a mount's device only through the string in the source
         * column, and only when that string was `/dev/<kernel name>` or
         * `/dev/mapper/<name>`. A root the kernel mounted itself -- no initramfs, a
         * `root=/dev/sda2` on the command line -- is recorded as `/dev/root`, which
         * sysfs has never heard of; an initramfs that mounted by
         * `/dev/disk/by-uuid/...` or by `/dev/<vg>/<lv>` leaves that spelling in the
         * table, and the last component of either names nothing under /sys/block.
         * Each traced to no disk, was dropped with `continue` and no log, and the disk
         * the running system lives on was offered as a target. Reproduced against this
         * fixture before the change: all three spellings left sda usable.
         *
         * mountinfo's third field is the device number, `/sys/dev/block/MAJ:MIN` is a
         * link to the device's sysfs node, and the node's name is the kernel name --
         * so the mount is traced by what it is rather than by what it was called. */
        let f = Fixture::new("by-devno");
        f.disk("sda", 1 << 21, false, "System")
            .partition("sda", "sda2")
            .partition("sda", "sda3")
            .devno("sda", "8:0")
            .devno("sda2", "8:2")
            .devno("sda3", "8:3")
            .disk("sdb", 1 << 21, true, "Stick")
            .partition("sdb", "sdb1")
            .devno("sdb", "8:16")
            .devno("sdb1", "8:17")
            .dm("dm-0", "vg-lv", &["sda3"])
            .devno("dm-0", "253:0");
        let pseudo = "22 27 0:21 / /proc rw,relatime - proc proc rw\n\
                      23 27 0:22 / /sys rw,relatime - sysfs sysfs rw\n\
                      24 27 0:6 / /dev rw,relatime - devtmpfs devtmpfs rw,size=8k\n";
        for root in [
            "27 1 8:2 / / rw,relatime - ext4 /dev/root rw,errors=remount-ro\n",
            "27 1 8:2 / / rw,relatime - ext4 /dev/disk/by-uuid/3f1c-0a9f rw\n",
            "27 1 253:0 / / rw,relatime shared:1 - ext4 /dev/vg/lv rw\n",
        ] {
            let table = format!("{pseudo}{root}");
            let disks = enumerate(&f.root, InUse::mounted(&table));
            let sda = disks.iter().find(|d| d.name == "sda").unwrap();
            assert_eq!(
                sda.blocked.as_deref(),
                Some("in use: something is mounted from it at /"),
                "the running system's disk was offered for a root mounted as {root:?}"
            );
            // And the stick is still offered: the number says which disk, not "all".
            let sdb = disks.iter().find(|d| d.name == "sdb").unwrap();
            assert!(sdb.usable(), "{:?}", sdb.blocked);
        }

        // The command line asks the same question and must get the same answer.
        let table = format!("{pseudo}27 1 8:2 / / rw,relatime - ext4 /dev/root rw\n");
        assert!(
            why_not(&f.root, InUse::mounted(&table), Path::new("/dev/sda"))
                .is_some_and(|w| w.contains("mounted from it at /")),
            "provision --yes would have written the disk the system runs on"
        );

        // The number wins over the path when both are there and disagree, because the
        // number is what the kernel states and the path is what somebody typed.
        let table = format!("{pseudo}27 1 8:17 / /mnt rw,relatime - vfat /dev/sda2 rw\n");
        let disks = enumerate(&f.root, InUse::mounted(&table));
        assert!(!disks.iter().find(|d| d.name == "sdb").unwrap().usable());
        assert!(disks.iter().find(|d| d.name == "sda").unwrap().usable());

        // The live medium is still recognized by its mountpoint through this format,
        // and the stick that is mounted there is still blocked with the message a
        // reader needs.
        let table = format!("{pseudo}40 27 8:17 / /run/live/medium ro - iso9660 /dev/sdb1 ro\n");
        let disks = enumerate(&f.root, InUse::mounted(&table));
        assert_eq!(
            disks
                .iter()
                .find(|d| d.name == "sdb")
                .unwrap()
                .blocked
                .as_deref(),
            Some(LIVE_MEDIUM_REASON)
        );

        /* And the real system's reader asks for the table that carries numbers. A
         * parser that only the fixtures feed mountinfo to is a rule that never runs. */
        let me = include_str!("disks.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let built = code
            .split_once("pub fn committed_here()")
            .map(|(_, rest)| rest)
            .expect("committed_here is in this file")
            .split_once("\n}")
            .map(|(body, _)| body)
            .expect("it has a body");
        assert!(
            built.contains("\"/proc/self/mountinfo\""),
            "committed_here does not read /proc/self/mountinfo, so on a real machine \
             no mount carries a device number and /dev/root is dropped again"
        );
    }

    #[test]
    fn an_anonymous_device_number_falls_back_to_the_path() {
        // btrfs (and ZFS, and every pseudo-filesystem) sits on an anonymous number,
        // major 0, which has no entry under /sys/dev/block. For btrfs the path still
        // names a real partition, and the sibling lookup still runs from it; for a
        // pseudo-filesystem neither says anything, and nothing is blocked.
        let f = Fixture::new("devno-anon");
        f.disk("sda", 2048, false, "Half A")
            .disk("sdb", 2048, false, "Half B")
            .disk("sdc", 1024, true, "Stick")
            .partition("sda", "sda1")
            .partition("sdb", "sdb1")
            .btrfs("3f1c-uuid", &["sda1", "sdb1"]);
        let table = "22 27 0:21 / /proc rw,relatime - proc proc rw\n\
                     27 1 0:31 / / rw,relatime - btrfs /dev/sda1 rw,subvol=/@\n";
        let disks = enumerate(&f.root, InUse::mounted(table));
        for name in ["sda", "sdb"] {
            let d = disks.iter().find(|d| d.name == name).unwrap();
            assert_eq!(
                d.blocked.as_deref(),
                Some("in use: something is mounted from it at /"),
                "{name}"
            );
        }
        assert!(disks.iter().any(|d| d.name == "sdc" && d.usable()));
    }

    #[test]
    fn the_two_table_formats_are_told_apart_line_by_line() {
        // What decides is the third field: a device number in mountinfo, a filesystem
        // type in /proc/mounts, and no filesystem type has digits around a colon.
        let long = parse_mount_line(
            "36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 shared:2 - ext3 /dev/root rw,errors=continue",
        )
        .unwrap();
        assert_eq!(long.dev, Some("98:0"));
        assert_eq!(long.target, "/mnt2");
        assert_eq!(long.fstype, "ext3");
        assert_eq!(long.source, "/dev/root");
        assert!(long.is_block_device());

        let short = parse_mount_line("/dev/sdb1 /run/live/medium iso9660 ro 0 0").unwrap();
        assert_eq!(short.dev, None);
        assert_eq!(short.source, "/dev/sdb1");
        assert_eq!(short.target, "/run/live/medium");
        assert_eq!(short.fstype, "iso9660");
        assert!(!short.is_block_device());

        let anonymous = parse_mount_line("25 24 0:23 / /dev/shm rw - tmpfs tmpfs rw").unwrap();
        assert_eq!(anonymous.dev, Some("0:23"));
        assert!(!anonymous.is_block_device());

        // A line too short to be a mount in either format.
        assert!(parse_mount_line("tmpfs").is_none());
        assert!(parse_mount_line("").is_none());

        // The shape test itself.
        for yes in ["8:0", "253:17", "0:23"] {
            assert!(is_device_number(yes), "{yes}");
        }
        for no in ["ext4", "8:", ":0", "8:a", "", "8-0", "proc"] {
            assert!(!is_device_number(no), "{no}");
        }
    }

    #[test]
    fn a_medium_still_mounted_is_not_released_whatever_its_source_is_called() {
        // The release rule read the same source column, and took "begins with /dev/"
        // for "is a block device". A node is a block device wherever it was made --
        // an initramfs that mounted the medium through a node of its own under /run,
        // or a bind-mounted /dev, leaves a source the old test misses -- and the
        // number beside it says what it is. The cost of a wrong "released" here is the
        // running installer erased, so the number is read too.
        //
        // The stack is what makes the number decisive: with a tmpfs on the same
        // mountpoint, "no device here" plus "a tmpfs here" is exactly the shape of a
        // completed toram, and the stick is still mounted underneath.
        for table in [
            "40 27 8:17 / /run/live/medium ro - iso9660 /run/initramfs/sdb1 ro\n\
             41 27 0:40 / /run/live/medium ro - tmpfs tmpfs ro\n",
            "41 27 0:40 / /run/live/medium ro - tmpfs tmpfs ro\n\
             40 27 8:17 / /run/live/medium ro,noatime - iso9660 /run/initramfs/sdb1 ro\n",
            "40 27 8:17 / /run/live/medium ro - iso9660 /dev/sdb1 ro\n\
             41 27 0:40 / /run/live/medium ro - tmpfs tmpfs ro\n",
        ] {
            assert!(
                !medium_released(table),
                "a stick still mounted under a tmpfs read as released: {table:?}"
            );
        }
        // The kernel's own spelling of a root it mounted itself: a device by both
        // readings.
        assert!(!medium_released(
            "40 27 8:17 / /run/live/medium ro - iso9660 /dev/root ro\n"
        ));
        // And a completed toram in this format still reads as released.
        assert!(medium_released(
            "41 27 0:40 / /run/live/medium ro,size=2G - tmpfs tmpfs ro\n"
        ));
    }

    #[test]
    fn mount_lines_that_are_not_devices_are_ignored() {
        let f = Fixture::new("pseudo");
        f.disk("sda", 1 << 21, false, "SSD");
        let mounts = "proc /proc proc rw 0 0\ntmpfs /tmp tmpfs rw 0 0\noverlay / overlay rw 0 0\n";
        assert!(enumerate(&f.root, InUse::mounted(mounts))[0].usable());
    }
}
