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
}

/// Why the payload could not be used.
#[derive(Debug, thiserror::Error)]
pub enum PayloadError {
    /// An external command failed.
    #[error(transparent)]
    Sys(#[from] oubliette_sys::SysError),
    /// Reading or writing failed.
    #[error("{what}: {source}")]
    Io {
        /// What was being attempted.
        what: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// No exFAT partition was found on the device.
    #[error(
        "no exFAT partition found on {device}. Is this an oubliette stick? \
         `oubliette status --device {device} --manifest <path>` works without mounting."
    )]
    NoPayload {
        /// The device inspected.
        device: String,
    },
    /// The kernel cannot mount exFAT.
    ///
    /// Every variant here names the `--manifest` escape, because each of them is a
    /// precondition of mounting rather than a problem with the stick, and the reader
    /// can get the same information without mounting at all.
    #[error(
        "nothing on this machine can mount exFAT, so the payload partition cannot be \
         read.\n  \
         Two things can provide it. The kernel driver needs CONFIG_EXFAT_FS, which \
         Debian and Ubuntu enable; `modprobe exfat` is tried automatically.\n  \
         Failing that, install `exfat-fuse`, which mounts it from user space and works \
         on a kernel built without the driver.\n  \
         The graphical installer runs from an image whose kernel has it.\n  \
         To read a stick's manifest without mounting it, pass --manifest <path>."
    )]
    NoExfatSupport,
    /// Only root can mount.
    #[error(
        "mounting the payload partition needs root; re-run with sudo.\n  \
         To read a stick's manifest without mounting it, pass --manifest <path>."
    )]
    NeedsRoot,
}

impl PayloadMount {
    /// Find and mount the payload partition of `device`.
    ///
    /// `scratch` is where the mount point is created.
    pub fn open(device: &Path, scratch: &Path) -> Result<Self, PayloadError> {
        if !is_root() {
            return Err(PayloadError::NeedsRoot);
        }
        let method = exfat_mount_method().ok_or(PayloadError::NoExfatSupport)?;

        // Resolved before the partition paths are composed from it, for the reason
        // `device::resolve` gives: `/dev/disk/by-id/...` is a link, and a partition path
        // built by appending to the link's name does not exist.
        let partition = find_exfat_partition(&crate::device::resolve(device))?;
        let mountpoint = scratch.join("payload");
        std::fs::create_dir_all(&mountpoint).map_err(|source| PayloadError::Io {
            what: format!("creating {}", mountpoint.display()),
            source,
        })?;

        let mut sys = Sys::new(Live);
        sys.mount(&partition, &mountpoint, method.fstype())?;
        Ok(Self {
            mountpoint,
            device: partition,
            released: false,
        })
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

/// Copy `images` into the payload's image directory.
///
/// Returns what was copied, as (name, bytes). Reports progress per file because a
/// 6 GB image over USB 2 takes minutes and silence looks like a hang.
pub fn copy_images(
    mount: &PayloadMount,
    images: &[PathBuf],
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<(String, u64)>, PayloadError> {
    let dir = mount.path().join(ISO_DIR);
    std::fs::create_dir_all(&dir).map_err(|source| PayloadError::Io {
        what: format!("creating {}", dir.display()),
        source,
    })?;

    let mut copied = Vec::new();
    for source in images {
        let name = source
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
        progress(&format!("copying {name} ({} bytes)", meta.len()));
        let dest = dir.join(&name);
        std::fs::copy(source, &dest).map_err(|source_err| PayloadError::Io {
            what: format!("copying {name} to {}", dest.display()),
            source: source_err,
        })?;
        copied.push((name, meta.len()));
    }

    // Flush before the unmount, so a stick pulled immediately after this returns has
    // the data on it. The unmount syncs too; doing it here as well means the progress
    // output does not finish before the writes do.
    let mut sys = Sys::new(Live);
    sys.sync()?;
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
    fn the_no_payload_message_tells_the_reader_what_still_works() {
        // Someone pointing this at the wrong disk should be told how to get the same
        // information without a mount, not just that it failed.
        let e = PayloadError::NoPayload {
            device: "/dev/sdx".into(),
        };
        let text = e.to_string();
        assert!(text.contains("/dev/sdx"), "{text}");
        assert!(text.contains("--manifest"), "{text}");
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
    fn every_failure_offers_the_route_that_needs_no_mount() {
        // All three are preconditions of mounting, not faults in the stick, so each
        // one should point at --manifest rather than leaving the reader stuck.
        for e in [
            PayloadError::NeedsRoot,
            PayloadError::NoExfatSupport,
            PayloadError::NoPayload {
                device: "/dev/sdx".into(),
            },
        ] {
            let text = e.to_string();
            assert!(text.contains("--manifest"), "{text}");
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

    #[test]
    fn exfat_support_is_a_question_that_can_be_answered_without_root() {
        // Only that it does not panic or hang: the answer depends on the machine.
        let _ = kernel_supports_exfat();
    }
}
