//! Mounting the exFAT payload partition, to read the manifest and to copy images on.
//!
//! # Why this mounts, when the rest of the tool deliberately does not
//!
//! The ESP is written with mtools, so provisioning needs no FAT driver and no
//! privileged mount on whatever host it runs on. That is worth having and it is kept.
//!
//! The payload is a different problem. It holds multi-gigabyte ISO images, and there
//! is no mount-free equivalent of copying one onto exFAT the way `mcopy` writes FAT:
//! no packaged exFAT userspace writer exists, and implementing one to put a file in a
//! directory would be a filesystem to maintain. So these two operations mount it.
//!
//! That is not a new privilege. Provisioning already needs root for `losetup`,
//! `sgdisk` and `cryptsetup`, so anything that can run it can already mount. What it
//! does add is a requirement on the *kernel*: exFAT support has to be present. When
//! it is not, [`PayloadMount::open`] says exactly that, because the alternative is a
//! bare `mount: unknown filesystem type` that sends the reader looking at the stick.

use std::path::{Path, PathBuf};

use oubliette_manifest::IsoEntry;
use oubliette_sys::{Live, Sys};

/// A mounted payload partition, unmounted when this is dropped.
///
/// Unmounting on drop rather than at the end of a function so that an error part-way
/// through copying still leaves a flushed, consistent filesystem rather than one held
/// open by a process that has gone away.
pub struct PayloadMount {
    mountpoint: PathBuf,
    /// Which device is mounted, for messages.
    device: PathBuf,
    /// Set once unmounted, so drop does not try twice.
    released: bool,
    /// How it was mounted, so [`PayloadMount::read_back`] mounts it the same way.
    method: ExfatMount,
    /// The claim on the whole disk, taken before the mount and held until after the
    /// unmount. See [`PayloadMount::open`] for why a mount without it can fail on a
    /// disk that was provisioned a moment ago. Never read; dropping it releases it.
    _claim: crate::device::DeviceClaim,
}

/// Why the payload could not be used.
#[derive(Debug, thiserror::Error)]
pub enum PayloadError {
    /// An external command failed.
    #[error(transparent)]
    Sys(#[from] oubliette_sys::SysError),
    /// The disk could not be claimed, which includes another run of this tool holding
    /// it, and a device that is not there. Its message says what holds it and what to
    /// do.
    ///
    /// No variant here names `status --manifest`, the route that needs no mount: three
    /// commands mount the payload, and `unlock` and `copy-images` have no such flag, so
    /// a line offering it told two readers out of three to pass an argument their
    /// command rejects. `status` adds it to whatever it gets from here; see
    /// `CliError::StatusPayload` in main.rs.
    #[error(transparent)]
    Device(#[from] crate::device::DeviceError),
    /// Reading or writing failed.
    #[error("{what}: {source}")]
    Io {
        /// What was being attempted.
        what: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// No exFAT partition was found on the device.
    #[error("no exFAT partition found on {device}. Is this an oubliette stick?")]
    NoPayload {
        /// The device inspected.
        device: String,
    },
    /// The kernel cannot mount exFAT.
    #[error(
        "nothing on this machine can mount exFAT, so the payload partition cannot be \
         read.\n  \
         Two things can provide it. The kernel driver needs CONFIG_EXFAT_FS, which \
         Debian and Ubuntu enable; `modprobe exfat` is tried automatically.\n  \
         Failing that, install `exfat-fuse`, which mounts it from user space and works \
         on a kernel built without the driver.\n  \
         The graphical installer runs from an image whose kernel has it."
    )]
    NoExfatSupport,
    /// Only root can mount.
    #[error("mounting the payload partition needs root; re-run with sudo.")]
    NeedsRoot,
    /// The payload is mounted already, and only exfat-fuse is here to mount it again.
    #[error(
        "{partition} is mounted already, at {at}, and this machine can mount exFAT only \
         through exfat-fuse, which would be a second driver for the same filesystem: \
         neither sees the other's writes, and whichever writes later can overwrite what \
         the other put there. Unmount it there first, then run this again."
    )]
    MountedByAnotherDriver {
        /// The payload partition.
        partition: String,
        /// Where it is mounted, comma-separated.
        at: String,
    },
    /// A source image could not be hashed to find which recipe entry it is.
    #[error("hashing {path} to find its entry in the recipe: {source}")]
    Hash {
        /// The source file.
        path: String,
        /// Underlying error.
        source: oubliette_iso::IsoError,
    },
}

impl PayloadMount {
    /// Find and mount the payload partition of `device`.
    ///
    /// `scratch` is where the mount point is created.
    ///
    /// The whole disk is claimed first -- the same advisory lock provisioning holds,
    /// `device::claim` -- and held until the unmount, for a reason that is not the
    /// obvious one of excluding another run. When `oubliette provision` exits, its
    /// claim's descriptor closes, and that descriptor was open for writing; systemd's
    /// block rules watch whole disks for exactly that close, and udevd answers it by
    /// taking this very lock non-blocking and, when it gets it, having the kernel
    /// re-read the partition table, which deletes and re-creates every partition
    /// device. `provision` followed at once by `copy-images`, as a script or a
    /// person retyping the next line does it, put this mount inside that moment. The
    /// claim is what settles it: if udevd got the lock first, `device::claim` waits
    /// for it to let go, by which time the re-read is done and the nodes are back; if
    /// this got it first, udevd's non-blocking attempt fails and it leaves the table
    /// alone. The graphical installer had the same race between its own provisioning
    /// and its own mount, lost it on a slow machine with every byte of the stick
    /// written, and keeps the provisioning claim across the copy for the same reason;
    /// see `provision::Provisioned::claim`.
    pub fn open(device: &Path, scratch: &Path) -> Result<Self, PayloadError> {
        if !is_root() {
            return Err(PayloadError::NeedsRoot);
        }
        let method = exfat_mount_method().ok_or(PayloadError::NoExfatSupport)?;

        // Resolved before the partition paths are composed from it, for the reason
        // `device::resolve` gives: `/dev/disk/by-id/...` is a link, and a partition path
        // built by appending to the link's name does not exist.
        let disk = crate::device::resolve(device);
        // Read-only: `status` and `unlock` come through here and write nothing, and a
        // read-write claim's release makes udev re-read the table under the next
        // partition they open. See `device::claim_read_only`.
        let claim = crate::device::claim_read_only(&disk)?;
        let partition = find_exfat_partition(&disk)?;
        let mountpoint = scratch.join("payload");
        std::fs::create_dir_all(&mountpoint).map_err(|source| PayloadError::Io {
            what: format!("creating {}", mountpoint.display()),
            source,
        })?;

        // A second mount of a mounted partition is safe with the kernel's driver, which
        // shares one filesystem between the two -- and a desktop mounts a stick's
        // payload the moment it appears. With exfat-fuse it is a second driver: two
        // processes, each with its own copy of the allocation bitmap and the FAT, and
        // whichever writes later can hand out clusters the other already used. So
        // there it is refused before anything is mounted.
        refuse_a_second_driver(method, &partition, &mounted_at(&partition, None))?;

        let mut sys = Sys::new(Live);
        sys.mount(&partition, &mountpoint, method.fstype())?;
        Ok(Self {
            mountpoint,
            device: partition,
            released: false,
            method,
            _claim: claim,
        })
    }

    /// Unmount, drop what the kernel still caches of the partition, and mount it again
    /// read-only, under the same claim.
    ///
    /// For checking what was just written, which reading it through the same mount
    /// does not do. After `sync` the pages just written are clean but still in
    /// memory, and a read is answered from them without one request reaching the
    /// stick: hashing a 48 MiB file straight after writing and syncing it was measured
    /// to read nothing from the device at all. A stick that drops or misplaces writes
    /// -- worn flash, or one that claims more capacity than it has and wraps -- passed
    /// the check that exists to catch it. The unmount discards the file's pages;
    /// [`Sys::flush_buffers`] says why the partition's own cache is dropped as well.
    ///
    /// Not where the partition is mounted somewhere else too: that mount keeps the
    /// same filesystem, and the same pages, alive, and the kernel refuses the
    /// read-only mount of a filesystem it has mounted read-write. Ask
    /// [`PayloadMount::also_mounted_at`] first.
    pub fn read_back(mut self) -> Result<Self, PayloadError> {
        let mut sys = Sys::new(Live);
        sys.unmount(&self.mountpoint)?;
        // Unmounted, so from here on drop has nothing to undo, whatever fails next.
        self.released = true;
        sys.flush_buffers(&self.device)?;
        sys.mount_read_only(&self.device, &self.mountpoint, self.method.fstype())?;
        self.released = false;
        Ok(self)
    }

    /// Every other place this partition is mounted, from the mount table.
    ///
    /// A desktop mounts a stick's filesystems as soon as they appear, which for the
    /// payload is the moment provisioning makes it; the kernel then shares one
    /// filesystem, and one set of cached pages, between that mount and this one.
    pub fn also_mounted_at(&self) -> Vec<String> {
        mounted_at(&self.device, Some(&self.mountpoint))
    }

    /// Where it is mounted.
    pub fn path(&self) -> &Path {
        &self.mountpoint
    }

    /// The partition that is mounted.
    pub fn device(&self) -> &Path {
        &self.device
    }

    /// Unmount now, reporting any failure, rather than ignoring it at drop.
    pub fn release(mut self) -> Result<(), PayloadError> {
        let mut sys = Sys::new(Live);
        sys.unmount(&self.mountpoint)?;
        // Only now. Setting it before the unmount made the flag mean "we tried"
        // rather than "it is unmounted", which turned off the drop handler in the one
        // case it exists for: a umount that fails because something else holds a file
        // under the mountpoint. The caller does see the error, but the recovery line
        // telling them to run `sync; umount ...` lives only in drop, so it was the
        // failure path that lost its instructions.
        self.released = true;
        Ok(())
    }
}

impl Drop for PayloadMount {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        // Best effort. A failure here is reported and not propagated, because a drop
        // that panics while another error is unwinding aborts the process and loses
        // the error that actually mattered.
        let mut sys = Sys::new(Live);
        if let Err(e) = sys.unmount(&self.mountpoint) {
            eprintln!(
                "warning: could not unmount {}: {e}\n  \
                 Run `sync; umount {}` before removing the stick.",
                self.mountpoint.display(),
                self.mountpoint.display()
            );
        }
    }
}

/// Every place `partition` is mounted, from the mount table, leaving out `except`.
fn mounted_at(partition: &Path, except: Option<&Path>) -> Vec<String> {
    let Some(name) = std::fs::canonicalize(partition)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
    else {
        return Vec::new();
    };
    let ours = except.map(|m| {
        std::fs::canonicalize(m)
            .unwrap_or_else(|_| m.to_path_buf())
            .to_string_lossy()
            .into_owned()
    });
    let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    crate::disks::mount_points_of(Path::new("/sys"), &table, &name)
        .into_iter()
        .map(|target| unescape_mount_path(&target))
        .filter(|target| Some(target) != ours.as_ref())
        .collect()
}

/// Refuse to mount `partition` with exfat-fuse while it is mounted already. See
/// [`PayloadMount::open`]. The kernel's driver is not refused: it shares one filesystem
/// between every mount of a device.
fn refuse_a_second_driver(
    method: ExfatMount,
    partition: &Path,
    at: &[String],
) -> Result<(), PayloadError> {
    if method == ExfatMount::Fuse && !at.is_empty() {
        return Err(PayloadError::MountedByAnotherDriver {
            partition: partition.display().to_string(),
            at: at.join(", "),
        });
    }
    Ok(())
}

/// A mount point as it is, from the way the mount table writes it: the kernel
/// octal-escapes a space, a tab, a newline and a backslash in a path.
fn unescape_mount_path(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Whether this process can mount.
fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
        })
        .map(|uid| uid == "0")
        .unwrap_or(false)
}

/// Whether the running kernel can mount exFAT.
///
/// Checked before mounting so the failure names the kernel rather than the stick.
/// `/proc/filesystems` lists what is built in or already loaded; a module that exists
/// but is not loaded will not appear, so a miss here also tries modprobe.
/// How this machine can mount exFAT.
///
/// There are two ways, and only looking for the first one is what made
/// `tests/payload_e2e.sh` skip everywhere it was ever run -- including the CI runners
/// it was written on the assumption of, whose kernels do not carry the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExfatMount {
    /// The kernel has the driver.
    Kernel,
    /// No kernel driver, but `exfat-fuse` is installed and mounts it from user space.
    Fuse,
}

impl ExfatMount {
    /// The `-t` argument that selects this method.
    ///
    /// `mount -t exfat-fuse` makes util-linux run `/sbin/mount.exfat-fuse`. Note that
    /// the package installs that helper under its own name and *not* as
    /// `/sbin/mount.exfat`, so `-t exfat` does not reach it -- which is why this has to
    /// be chosen explicitly rather than left to mount's own probing.
    pub fn fstype(self) -> &'static str {
        match self {
            Self::Kernel => "exfat",
            Self::Fuse => "exfat-fuse",
        }
    }
}

/// Whether exFAT can be mounted here, and how. [`None`] means it cannot.
///
/// The kernel is preferred: it is faster, and it honors every mount option we pass.
/// A FUSE mount appears as `fuseblk` and does not carry `noexec` through, which for a
/// partition holding downloaded images is a difference worth knowing about but not one
/// worth refusing over.
pub fn exfat_mount_method() -> Option<ExfatMount> {
    let fuse_helper = ["/sbin/mount.exfat-fuse", "/usr/sbin/mount.exfat-fuse"]
        .iter()
        .any(|p| Path::new(p).exists());
    choose_exfat_mount(kernel_supports_exfat(), fuse_helper)
}

/// The decision behind [`exfat_mount_method`], with the two probes already made.
///
/// Separate so it can be tested on all four answers. The test that stood here before
/// asked this machine's probe and this machine's choice whether they agreed, which
/// they did by construction -- the choice is made from the probe -- and so it would
/// have passed with the preference reversed on any host whose kernel lacks exFAT.
fn choose_exfat_mount(kernel: bool, fuse_helper: bool) -> Option<ExfatMount> {
    if kernel {
        Some(ExfatMount::Kernel)
    } else if fuse_helper {
        Some(ExfatMount::Fuse)
    } else {
        None
    }
}

/// Whether the kernel itself can mount exFAT.
pub fn kernel_supports_exfat() -> bool {
    let listed = |text: &str| {
        text.lines()
            .any(|l| l.split_whitespace().any(|f| f == "exfat"))
    };
    if std::fs::read_to_string("/proc/filesystems")
        .map(|t| listed(&t))
        .unwrap_or(false)
    {
        return true;
    }
    // Loading it is not a side effect worth hiding, but it is also not worth failing
    // over: if modprobe is absent or refuses, the answer is simply no.
    let _ = std::process::Command::new("modprobe")
        .arg("exfat")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    std::fs::read_to_string("/proc/filesystems")
        .map(|t| listed(&t))
        .unwrap_or(false)
}

/// Find the exFAT partition on `device` by asking blkid about each partition.
///
/// By filesystem type rather than by partition number, because the number depends on
/// whether the stick was made with a BIOS boot partition: the layout puts the payload
/// third normally and fourth when `legacy_bios` is set. Reading the actual filesystem
/// is both simpler and right in either case.
///
/// `device` is the disk's own node, as [`crate::device::resolve`] returns it. The
/// partition paths are composed by appending to it, so a `/dev/disk/by-id/...` link
/// passed here unresolved would be probed at eight names that exist nowhere and
/// reported as having no payload.
pub fn find_exfat_partition(device: &Path) -> Result<PathBuf, PayloadError> {
    let mut sys = Sys::new(Live);
    for number in 1..=8u32 {
        let part = crate::provision::partition_path(device, number);
        if !part.exists() {
            continue;
        }
        if let Ok(kind) = sys.fs_type(&part) {
            if kind == "exfat" {
                return Ok(part);
            }
        }
    }
    Err(PayloadError::NoPayload {
        device: device.display().to_string(),
    })
}

/// Where images live on the payload partition.
pub const ISO_DIR: &str = "isos";

/// The name a source file takes on the stick, and how it was decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// A recipe entry names it. `name` is the entry's path, which the menu and
    /// SHA256SUMS use; `renamed` says it differs from the source's own file name.
    Listed {
        /// The entry's path, with no leading slash.
        name: String,
        /// Whether the source file is called something else.
        renamed: bool,
    },
    /// No entry matches it, by name or by digest, so it keeps its own name -- and the
    /// menu, generated from the recipe, will not list it.
    Unlisted {
        /// The source's own file name.
        name: String,
    },
}

/// Decide [`Placement`] for one source file against the recipe's entries.
///
/// `catalog-add --name X` records the image under `X` -- `IsoEntry::path` is that bare
/// name, see `catalog::describe` -- and the menu and SHA256SUMS then name `X`. The copy
/// used the source file's own name regardless, so a renamed image landed on the stick
/// under a name nothing on the stick referred to: the menu entry asked the kernel for a
/// file that was not there, and the verification afterwards skipped the entry it could
/// not find without a word and reported success.
///
/// By name first, since that is the ordinary case and costs nothing. Otherwise by
/// digest, because the digest is the one thing the recipe recorded that identifies the
/// bytes rather than the name: `sha256` is called at most once, on the source, only
/// when the name did not settle it. The caller supplies it so the hashing of a
/// multi-gigabyte file -- and the saying so -- stays in the caller, and so this can be
/// tested with a hasher that returns what the test says.
///
/// A leading slash on an entry's path is ignored, as `catalog::verify` ignores it: the
/// path is relative to the payload root whether or not it is written with one.
pub fn place_image<E>(
    source_name: &str,
    source: &Path,
    entries: &[IsoEntry],
    sha256: impl FnOnce(&Path) -> Result<String, E>,
) -> Result<Placement, E> {
    let bare = |entry: &IsoEntry| entry.path.trim_start_matches('/').to_string();
    if let Some(entry) = entries.iter().find(|e| bare(e) == source_name) {
        return Ok(Placement::Listed {
            name: bare(entry),
            renamed: false,
        });
    }
    let digest = sha256(source)?;
    if let Some(entry) = entries.iter().find(|e| e.sha256 == digest) {
        return Ok(Placement::Listed {
            name: bare(entry),
            renamed: true,
        });
    }
    Ok(Placement::Unlisted {
        name: source_name.to_string(),
    })
}

/// Copy `images` into the payload's image directory.
///
/// Returns what was copied, as (name on the stick, bytes). Reports progress per file
/// because a 6 GB image over USB 2 takes minutes and silence looks like a hang.
///
/// With `entries`, each source goes under the name its recipe entry gives it -- see
/// [`place_image`] -- and the progress lines say when that differs from the file's own
/// name, and when a file matches no entry at all. Without a recipe there is nothing to
/// consult and the file's own name is the only one there is.
pub fn copy_images(
    mount: &PayloadMount,
    images: &[PathBuf],
    entries: Option<&[IsoEntry]>,
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<(String, u64)>, PayloadError> {
    let dir = mount.path().join(ISO_DIR);
    let copied = copy_images_into(&dir, images, entries, progress)?;

    // Flush before the unmount, so a stick pulled immediately after this returns has
    // the data on it. The unmount syncs too; doing it here as well means the progress
    // output does not finish before the writes do.
    let mut sys = Sys::new(Live);
    sys.sync()?;
    Ok(copied)
}

/// Whether two paths name one file: the same inode on the same filesystem, however it
/// was reached -- the same path, a hard link, or a second mount of one filesystem,
/// which shares the first one's device number.
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// [`copy_images`] without the mount and the flush, so the naming can be tested on a
/// directory. Creates `dir` if it is not there.
pub fn copy_images_into(
    dir: &Path,
    images: &[PathBuf],
    entries: Option<&[IsoEntry]>,
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<(String, u64)>, PayloadError> {
    std::fs::create_dir_all(dir).map_err(|source| PayloadError::Io {
        what: format!("creating {}", dir.display()),
        source,
    })?;

    let mut copied = Vec::new();
    for source in images {
        let own = source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| PayloadError::Io {
                what: format!("{} has no filename", source.display()),
                source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "no filename"),
            })?;
        let meta = std::fs::metadata(source).map_err(|e| PayloadError::Io {
            what: format!("reading {}", source.display()),
            source: e,
        })?;
        let name = match entries {
            None => own.clone(),
            Some(entries) => {
                let placed = place_image(&own, source, entries, |path| {
                    // Said before it starts: the file can be gigabytes, and a pause
                    // with nothing on screen looks like a hang.
                    progress(&format!(
                        "hashing {own} to find its entry in the recipe, since no entry \
                         is named {own}"
                    ));
                    oubliette_iso::sha256_file(path).map_err(|source| PayloadError::Hash {
                        path: path.display().to_string(),
                        source,
                    })
                })?;
                match placed {
                    Placement::Listed {
                        name,
                        renamed: true,
                    } => {
                        progress(&format!(
                            "{own} is listed in the recipe as {name}, which is the name \
                             the menu and SHA256SUMS use, so it goes on the stick as {name}"
                        ));
                        name
                    }
                    Placement::Listed { name, .. } => name,
                    Placement::Unlisted { name } => {
                        progress(&format!(
                            "{name} matches no entry in the recipe, by name or by digest: \
                             copied under its own name, and the menu will not list it"
                        ));
                        name
                    }
                }
            }
        };
        let dest = dir.join(&name);
        // An image that is already the file it would be copied to. `std::fs::copy`
        // opens the destination with O_TRUNC before it reads a byte of the source, so
        // copying a file onto itself empties it and then copies the nothing that is
        // left -- and returns success. The way to get here is ordinary: a desktop
        // automounts OUBL-DATA, and the images given are the ones in its `isos/`,
        // which is the same filesystem this command has just mounted a second time.
        // Each one was truncated to zero bytes and reported copied at its old size.
        if same_file(source, &dest) {
            progress(&format!(
                "{name} is already on the stick: {} is that file, so it is left as it is",
                source.display()
            ));
            continue;
        }
        progress(&format!("copying {name} ({} bytes)", meta.len()));
        std::fs::copy(source, &dest).map_err(|source_err| PayloadError::Io {
            what: format!("copying {own} to {}", dest.display()),
            source: source_err,
        })?;
        copied.push((name, meta.len()));
    }
    Ok(copied)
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

    #[test]
    fn a_second_exfat_fuse_mount_is_refused_and_a_second_kernel_mount_is_not() {
        /* exfat-fuse is a process with its own picture of the filesystem, so a second
         * one beside a desktop's would hand out clusters the first already used; the
         * kernel's driver shares one filesystem between mounts. Nothing mounted
         * elsewhere is no refusal either way. */
        let partition = Path::new("/dev/sdz2");
        let elsewhere = vec!["/media/user/OUBLIETTE".to_string()];
        let Err(err) = refuse_a_second_driver(ExfatMount::Fuse, partition, &elsewhere) else {
            panic!("a second exfat-fuse mount was allowed");
        };
        let said = err.to_string();
        assert!(
            said.contains("/media/user/OUBLIETTE") && said.contains("/dev/sdz2"),
            "{said}"
        );
        assert!(refuse_a_second_driver(ExfatMount::Kernel, partition, &elsewhere).is_ok());
        assert!(refuse_a_second_driver(ExfatMount::Fuse, partition, &[]).is_ok());
    }

    #[test]
    fn the_no_payload_message_names_the_disk() {
        let e = PayloadError::NoPayload {
            device: "/dev/sdx".into(),
        };
        let text = e.to_string();
        assert!(text.contains("/dev/sdx"), "{text}");
    }

    #[test]
    fn the_missing_driver_message_blames_the_kernel_not_the_stick() {
        let text = PayloadError::NoExfatSupport.to_string();
        assert!(text.contains("kernel"), "{text}");
        assert!(text.contains("CONFIG_EXFAT_FS"), "{text}");
        // Naming only the kernel would send someone to rebuild one when installing a
        // package would have done, which is the mistake this message used to invite.
        assert!(text.contains("exfat-fuse"), "{text}");
    }

    #[test]
    fn the_two_mount_methods_name_the_filesystem_types_mount_expects() {
        assert_eq!(ExfatMount::Kernel.fstype(), "exfat");
        // Not "exfat": the package installs /sbin/mount.exfat-fuse under that exact
        // name, so `mount -t exfat` never finds it.
        assert_eq!(ExfatMount::Fuse.fstype(), "exfat-fuse");
    }

    #[test]
    fn the_kernel_is_preferred_and_fuse_is_the_fallback() {
        // All four answers the two probes can give, so the preference is pinned
        // whatever this machine happens to have.
        assert_eq!(choose_exfat_mount(true, true), Some(ExfatMount::Kernel));
        assert_eq!(choose_exfat_mount(true, false), Some(ExfatMount::Kernel));
        assert_eq!(choose_exfat_mount(false, true), Some(ExfatMount::Fuse));
        assert_eq!(choose_exfat_mount(false, false), None);
    }

    #[test]
    fn asking_for_root_says_how() {
        assert!(PayloadError::NeedsRoot.to_string().contains("sudo"));
    }

    #[test]
    fn no_failure_here_offers_a_flag_two_of_its_three_callers_lack() {
        /* Three commands mount the payload -- `status`, `unlock` and `copy-images` --
         * and only `status` takes --manifest. Every one of these used to end by offering
         * it, so `unlock` and `copy-images` told their readers to pass an argument they
         * then rejected. `status` adds the line itself, and main.rs tests that it does;
         * this pins that nothing here says it on everyone's behalf.
         *
         * Mutation: putting the line back on any one of them fails this. */
        for e in [
            PayloadError::NeedsRoot,
            PayloadError::NoExfatSupport,
            PayloadError::NoPayload {
                device: "/dev/sdx".into(),
            },
            PayloadError::Device(crate::device::DeviceError::Open {
                path: "/dev/sdx".into(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            }),
        ] {
            let text = e.to_string();
            assert!(!text.contains("--manifest"), "{text}");
        }
    }

    #[test]
    fn the_image_directory_matches_what_the_boot_menu_searches() {
        // The other side, which this never read. The body was `assert_eq!(ISO_DIR,
        // "isos")` -- a constant against a transcription of itself, which catches a
        // change to `ISO_DIR` and nothing about the agreement the comment describes.
        //
        // The directory is spelled independently in three places: here, where
        // `copy-images` writes and `status` reads; `provision::DEFAULT_ISO_DIR`, which
        // becomes the `PayloadLocation` behind every `iso-scan/filename=`, `findiso=`
        // and `img_loop=` in the generated menu; and the installer's own join. So
        // changing `DEFAULT_ISO_DIR` to `/images` left the images written to `isos/`
        // while every menu entry asked the kernel for `/images/...`: a stick that
        // provisions cleanly, reports healthy, and fails at `loopback loop $iso_path`
        // on every entry. The suite stayed green.
        //
        // Compared as paths, since one carries a leading slash by design: this one is
        // relative to the mount point and that one is absolute on the payload
        // filesystem.
        assert_eq!(
            crate::provision::DEFAULT_ISO_DIR.trim_start_matches('/'),
            ISO_DIR,
            "the directory copy-images writes to and the one the boot menu searches \
             have drifted apart; a stick would provision cleanly and find no images"
        );
        // And the leading slash itself, which is what makes it absolute in the menu.
        assert!(
            crate::provision::DEFAULT_ISO_DIR.starts_with('/'),
            "DEFAULT_ISO_DIR must be absolute on the payload filesystem: {}",
            crate::provision::DEFAULT_ISO_DIR
        );
    }

    fn entry(path: &str, sha256: &str) -> IsoEntry {
        IsoEntry {
            path: path.into(),
            bytes: 1024,
            sha256: sha256.into(),
            recipe: oubliette_manifest::BootRecipe::Casper,
            volume_id: Some("V".into()),
            has_loopback_cfg: false,
            label: None,
            extra_cmdline: None,
        }
    }

    /// A hasher that answers what it is told and counts how often it was asked.
    fn hasher<'a>(
        answer: &str,
        asked: &'a std::cell::Cell<u32>,
    ) -> impl FnOnce(&Path) -> Result<String, String> + 'a {
        let answer = answer.to_string();
        move |_| {
            asked.set(asked.get() + 1);
            Ok(answer)
        }
    }

    #[test]
    fn an_image_the_recipe_names_goes_under_the_recipes_name() {
        // `catalog-add --name beta-renamed.iso --iso beta.iso` records beta-renamed.iso;
        // the menu and SHA256SUMS say beta-renamed.iso; the copy wrote beta.iso. The
        // menu entry then asked the kernel for a file that was not on the stick, and the
        // verification afterwards skipped the entry it could not find, silently, and
        // the command reported success.
        let entries = [
            entry("alpha.iso", &"a".repeat(64)),
            entry("beta-renamed.iso", &"b".repeat(64)),
        ];
        let asked = std::cell::Cell::new(0);

        // By name: no hashing, since the name settles it.
        let placed = place_image(
            "alpha.iso",
            Path::new("/src/alpha.iso"),
            &entries,
            hasher("x", &asked),
        );
        assert_eq!(
            placed,
            Ok(Placement::Listed {
                name: "alpha.iso".into(),
                renamed: false
            })
        );
        assert_eq!(
            asked.get(),
            0,
            "a name match must not hash a multi-gigabyte file"
        );

        // By digest: the source is called beta.iso, no entry is, and its bytes are the
        // ones the recipe recorded under beta-renamed.iso.
        let placed = place_image(
            "beta.iso",
            Path::new("/src/beta.iso"),
            &entries,
            hasher(&"b".repeat(64), &asked),
        );
        assert_eq!(
            placed,
            Ok(Placement::Listed {
                name: "beta-renamed.iso".into(),
                renamed: true
            })
        );
        assert_eq!(asked.get(), 1);

        // Neither: its own name, and the caller says the menu will not list it.
        let placed = place_image(
            "gamma.iso",
            Path::new("/src/gamma.iso"),
            &entries,
            hasher(&"c".repeat(64), &asked),
        );
        assert_eq!(
            placed,
            Ok(Placement::Unlisted {
                name: "gamma.iso".into()
            })
        );
        assert_eq!(asked.get(), 2);

        // A hasher that cannot read the file is the caller's error, not a silent miss.
        let failed: Result<Placement, String> =
            place_image("delta.iso", Path::new("/src/delta.iso"), &entries, |_| {
                Err("unreadable".to_string())
            });
        assert_eq!(failed, Err("unreadable".to_string()));
    }

    #[test]
    fn a_leading_slash_on_the_entry_is_not_part_of_the_name() {
        // `catalog::verify` strips it for the same reason: the path is relative to the
        // payload root however it is written, and `dir.join("/x.iso")` would otherwise
        // throw the directory away and name a file at the root of the host.
        let entries = [entry("/alpha.iso", &"a".repeat(64))];
        let asked = std::cell::Cell::new(0);
        let placed = place_image(
            "alpha.iso",
            Path::new("/src/alpha.iso"),
            &entries,
            hasher("x", &asked),
        );
        assert_eq!(
            placed,
            Ok(Placement::Listed {
                name: "alpha.iso".into(),
                renamed: false
            })
        );
    }

    #[test]
    fn the_copy_lands_under_the_name_the_recipe_gives_it() {
        // The decision, applied: the file on the directory is what the menu will ask
        // for. Against a directory rather than a mount, with real hashing of a small
        // file, so what is pinned is the whole path from source name to file on disk.
        let root =
            std::env::temp_dir().join(format!("oubliette-copy-naming-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("alpha.iso"), b"alpha bytes").unwrap();
        std::fs::write(src.join("beta.iso"), b"beta bytes").unwrap();
        std::fs::write(src.join("gamma.iso"), b"gamma bytes").unwrap();
        let sha = |name: &str| oubliette_iso::sha256_file(&src.join(name)).unwrap();
        let entries = [
            entry("alpha.iso", &sha("alpha.iso")),
            entry("beta-renamed.iso", &sha("beta.iso")),
        ];

        let dir = root.join("isos");
        let mut said = Vec::new();
        let copied = copy_images_into(
            &dir,
            &[
                src.join("alpha.iso"),
                src.join("beta.iso"),
                src.join("gamma.iso"),
            ],
            Some(&entries),
            &mut |s| said.push(s.to_string()),
        )
        .expect("copy");

        assert!(dir.join("alpha.iso").is_file());
        assert!(
            dir.join("beta-renamed.iso").is_file(),
            "the renamed image is not under the recipe's name: {said:?}"
        );
        assert!(
            !dir.join("beta.iso").exists(),
            "the renamed image is on the stick under the source's name, which nothing \
             on the stick refers to"
        );
        assert!(dir.join("gamma.iso").is_file());
        assert_eq!(
            copied.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            ["alpha.iso", "beta-renamed.iso", "gamma.iso"],
            "what is reported copied must be what is on the stick"
        );
        // And the reader was told: that hashing was happening, what the rename was, and
        // that the third file is not in the menu.
        let line = |needle: &str| {
            said.iter()
                .find(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("nothing said {needle:?}: {said:?}"))
        };
        line("hashing beta.iso");
        assert!(line("listed in the recipe as beta-renamed.iso").starts_with("beta.iso "));
        line("gamma.iso matches no entry");
        line("the menu will not list it");

        // Without a recipe, the file's own name is the only one there is.
        let plain = root.join("plain");
        let copied =
            copy_images_into(&plain, &[src.join("beta.iso")], None, &mut |_| {}).expect("copy");
        assert!(plain.join("beta.iso").is_file());
        assert_eq!(copied[0].0, "beta.iso");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_image_that_is_already_the_file_on_the_stick_is_left_whole() {
        /* `std::fs::copy` truncates its destination before it reads the source, so an
         * image copied onto itself came out empty and was reported copied at its old
         * size. That happens to anyone whose desktop has automounted OUBL-DATA and who
         * hands this its `isos/`: the command mounts the same filesystem again, and
         * every source is its own destination. Reached here by the same path and by a
         * hard link from another directory, which is what a second mount of one
         * filesystem looks like to `stat`: one device number, one inode.
         *
         * Mutation: without the `same_file` check, both files are empty afterwards. */
        let root =
            std::env::temp_dir().join(format!("oubliette-copy-onto-itself-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("isos");
        let elsewhere = root.join("automounted");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(dir.join("delta.iso"), b"delta bytes").unwrap();
        std::fs::write(dir.join("echo.iso"), b"echo bytes").unwrap();
        std::fs::hard_link(dir.join("echo.iso"), elsewhere.join("echo.iso")).unwrap();

        let mut said = Vec::new();
        let copied = copy_images_into(
            &dir,
            &[dir.join("delta.iso"), elsewhere.join("echo.iso")],
            None,
            &mut |s| said.push(s.to_string()),
        )
        .expect("copy");

        assert_eq!(
            std::fs::read(dir.join("delta.iso")).unwrap(),
            b"delta bytes",
            "an image given by its own path on the stick was emptied: {said:?}"
        );
        assert_eq!(
            std::fs::read(dir.join("echo.iso")).unwrap(),
            b"echo bytes",
            "an image reached through another path to the same file was emptied: {said:?}"
        );
        assert!(
            copied.is_empty(),
            "nothing was copied, and nothing should be reported copied: {copied:?}"
        );
        assert!(
            said.iter()
                .any(|l| l.starts_with("echo.iso is already on the stick")),
            "the reader was not told why nothing was copied: {said:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exfat_support_is_a_question_that_can_be_answered_without_root() {
        // Only that it does not panic or hang: the answer depends on the machine.
        let _ = kernel_supports_exfat();
    }
}
