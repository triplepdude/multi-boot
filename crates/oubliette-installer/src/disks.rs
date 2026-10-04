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

use std::path::{Path, PathBuf};

/// Sector size `/sys/block/*/size` is always expressed in, regardless of the device's
/// own logical block size.
const SYSFS_SECTOR: u64 = 512;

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
pub fn is_virtual(name: &str) -> bool {
    NEVER.iter().any(|p| name.starts_with(p))
}

/// Enumerate disks, with `sys` as the root of a sysfs tree and `mounts` the contents
/// of `/proc/mounts`.
///
/// Taking both as parameters is what makes this testable: the tests below run it over
/// a fixture directory, which is the only way to check the "do not offer the disk you
/// booted from" rule without a live boot.
pub fn enumerate(sys: &Path, mounts: &str) -> Vec<Disk> {
    let in_use = disks_in_use(sys, mounts);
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
        disks.push(Disk {
            path: format!("/dev/{name}"),
            bytes: sectors * SYSFS_SECTOR,
            model: if label.is_empty() {
                "unknown device".into()
            } else {
                label
            },
            removable: attr(&dir, "removable").as_deref() == Some("1"),
            rotational: attr(&dir, "queue/rotational").as_deref() != Some("0"),
            blocked: in_use
                .iter()
                .find(|(disk, _)| *disk == name)
                .map(|(_, why)| why.clone()),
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

/// Which disks have something mounted from them, and why that blocks them.
///
/// Returns parent disk names, not partition names: a mount of `/dev/sdb1` blocks
/// `sdb` as a whole, because the install rewrites the partition table.
fn disks_in_use(sys: &Path, mounts: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in mounts.lines() {
        let mut f = line.split_whitespace();
        let (Some(source), Some(target)) = (f.next(), f.next()) else {
            continue;
        };
        if !source.starts_with("/dev/") {
            continue;
        }
        let Some(disk) = parent_disk(sys, source.trim_start_matches("/dev/")) else {
            continue;
        };
        // The live medium gets the specific message, because that is the one a user
        // needs explained. live-boot mounts it at /run/live/medium; dracut's
        // dmsquash-live at /run/initramfs/live.
        let why = if target.starts_with("/run/live/medium")
            || target.starts_with("/run/initramfs/live")
        {
            "this is the disk the installer itself booted from".to_string()
        } else {
            format!("in use: something is mounted from it at {target}")
        };
        if let Some(existing) = out.iter_mut().find(|(d, _)| *d == disk) {
            // The live-medium reason wins over a generic one, whichever order the
            // mounts appear in.
            if why.starts_with("this is the disk") {
                existing.1 = why;
            }
        } else {
            out.push((disk, why));
        }
    }
    out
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

/// Enumerate the real system's disks.
pub fn current() -> Vec<Disk> {
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    enumerate(&PathBuf::from("/sys"), &mounts)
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

        fn partition(&self, disk: &str, part: &str) -> &Self {
            let p = self.root.join("block").join(disk).join(part);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("partition"), "1\n").unwrap();
            let _ = std::os::unix::fs::symlink(&p, self.root.join("class/block").join(part));
            self
        }
    }

    #[test]
    fn disks_are_listed_with_size_and_model() {
        let f = Fixture::new("basic");
        f.disk("sdb", 2 * 1024 * 1024, true, "Cruzer");
        let disks = enumerate(&f.root, "");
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
        let disks = enumerate(&f.root, mounts);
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
    fn a_disk_with_anything_mounted_from_it_is_blocked() {
        let f = Fixture::new("mounted");
        f.disk("sda", 1 << 21, false, "SSD");
        f.partition("sda", "sda2");
        let disks = enumerate(&f.root, "/dev/sda2 /home ext4 rw 0 0\n");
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
            let disks = enumerate(&f.root, mounts);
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
    fn a_zero_size_device_is_skipped() {
        // An empty card reader slot reports size 0 and is not an install target.
        let f = Fixture::new("empty-slot");
        f.disk("sdc", 0, true, "Card Reader");
        assert!(enumerate(&f.root, "").is_empty());
    }

    #[test]
    fn removable_disks_sort_before_fixed_ones() {
        let f = Fixture::new("order");
        f.disk("sda", 1 << 30, false, "Big SSD");
        f.disk("sdb", 1 << 21, true, "Small stick");
        f.disk("sdc", 1 << 22, true, "Bigger stick");
        let names: Vec<_> = enumerate(&f.root, "").into_iter().map(|d| d.name).collect();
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

        let disks = enumerate(&f.root, "/dev/nvme0n1p3 / ext4 rw 0 0\n");
        let root = disks.iter().find(|d| d.name == "nvme0n1").unwrap();
        assert!(!root.usable(), "the booted system disk must be blocked");
    }

    #[test]
    fn a_missing_sysfs_is_an_empty_list_not_a_crash() {
        assert!(enumerate(Path::new("/nonexistent-sysfs"), "").is_empty());
    }

    #[test]
    fn mount_lines_that_are_not_devices_are_ignored() {
        let f = Fixture::new("pseudo");
        f.disk("sda", 1 << 21, false, "SSD");
        let mounts = "proc /proc proc rw 0 0\ntmpfs /tmp tmpfs rw 0 0\noverlay / overlay rw 0 0\n";
        assert!(enumerate(&f.root, mounts)[0].usable());
    }
}
