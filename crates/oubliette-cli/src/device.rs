//! Reading and writing raw byte ranges of a block device or image file.
//!
//! The vault lives at a known offset in an unformatted partition, so there is no
//! filesystem to go through. These helpers exist mainly to keep every raw write behind
//! one bounds-checked door: an off-by-one here writes over a user's containers.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Something went wrong touching the device.
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// The device could not be opened.
    #[error("could not open {path}: {source}")]
    Open {
        /// Path attempted.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// Something else holds a lock on the device and did not let go.
    #[error(
        "{path} is locked by another process, which still had it after {waited:.0}s. \
         Usually that is another oubliette run: two runs writing one disk interleave \
         their partition tables and filesystems, so this one stops before writing \
         anything.\n  \
         A disk tool or the system's own device manager can hold it for a moment, and \
         that much is waited out. This lasted longer. Find the holder with \
         `fuser -v {path}` or `lsof {path}`."
    )]
    Busy {
        /// The device that is locked.
        path: String,
        /// How many seconds were spent waiting for it.
        waited: f32,
    },
    /// A read or write failed.
    #[error("{op} at offset {offset} on {path}: {source}")]
    Io {
        /// What we were doing.
        op: &'static str,
        /// Byte offset.
        offset: u64,
        /// Path.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The requested range runs past the end of the device.
    #[error("{path} is {size} bytes; cannot access {len} bytes at offset {offset}")]
    OutOfBounds {
        /// Path.
        path: String,
        /// Device size.
        size: u64,
        /// Requested offset.
        offset: u64,
        /// Requested length.
        len: u64,
    },
    /// The device's size could not be determined.
    #[error("could not determine the size of {path}: {source}")]
    Size {
        /// Path.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
}

/// An exclusive claim on a device, held for as long as the value lives.
///
/// Nothing in this workspace took a lock of any kind before: no `flock`, no `O_EXCL`,
/// nowhere. So two `oubliette provision` runs against the same disk, or a run from the
/// console racing the graphical installer's own, both proceeded -- each writing a
/// partition table and formatting over the other's work.
///
/// The kernel covers part of this already, and the part it covers is the later part:
/// once either run has mounted something from the disk, an exclusive open and every
/// `mkfs` against it return `EBUSY`, and `sgdisk` refuses to re-read the table.
/// Measured on a mounted loop device: `O_EXCL` gives errno 16, and `mkfs.ext4` says
/// "is mounted; will not make a filesystem here". What the kernel does not cover is
/// the window before the first mount, which is exactly the window that rewrites the
/// partition table and formats every partition.
///
/// So this is an advisory lock, taken with [`std::fs::File::try_lock`], which is
/// `flock` underneath. Advisory is the right kind: it excludes other instances of this
/// tool, which is the race worth closing, and it does not conflict with the `sgdisk`
/// and `mkfs` children this same run goes on to spawn -- verified on a mounted device,
/// where `flock` is granted while `O_EXCL` is refused. An exclusive open would lock out
/// our own tooling.
///
/// That it does not conflict with those children is a fact about which children they
/// are, and it is worth writing down because it is not a general property. util-linux's
/// *writers* -- `sfdisk`, `wipefs`, `mkswap`, `fdisk` -- take their own exclusive
/// `flock` on the whole disk to cooperate with udev, and a child's lock conflicts with
/// its parent's just as a stranger's would, because they are separate open file
/// descriptions. None of them is used here: the partition table is `sgdisk`'s (gdisk),
/// the filesystems are dosfstools', exfatprogs' and e2fsprogs', and the one util-linux
/// tool in the pipeline is `blkid`, which is a reader and has no `--lock` option at
/// all. The end-to-end suite provisions a real device with this claim held, so the
/// combination is exercised rather than assumed. Reaching for `sfdisk` or `wipefs`
/// later would stall provisioning on its own lock, and this is where to find out why.
///
/// The lock lives with the file descriptor, so it is released by this value being
/// dropped and also by the process ending however it ends. A killed run leaves nothing
/// behind to clean up, which a lock file would not have managed.
#[derive(Debug)]
pub struct DeviceClaim {
    /// Dropping this releases the lock. Never read.
    _file: File,
}

/// How long [`claim`] waits for a competing lock holder before giving up.
///
/// Not zero, which is what it was, because this tool is not the only thing that locks a
/// block device. On any systemd machine `systemd-udevd` takes a **shared** `flock` on a
/// whole disk while it processes a uevent -- and attaching a loop device, or merely
/// closing a descriptor that was opened for writing, emits one. A shared lock is enough
/// to refuse our exclusive one, so a claim taken in that window failed instantly and
/// reported that another run of this tool held the disk, which was not true and which
/// named the wrong thing to go looking for.
///
/// It is not hypothetical: it is why the end-to-end suite failed on CI and passed in a
/// container with no udev running. Reproduced directly, with no udev involved, by having
/// another process hold a shared lock on a loop device: `flock(LOCK_EX|LOCK_NB)` is
/// refused with `EWOULDBLOCK` for exactly as long as the shared holder keeps it, and is
/// granted the moment it lets go.
///
/// Ten seconds, which is the whole of the trade-off: long enough to outlast a uevent
/// being processed on a loaded machine by a wide margin, and the price of being wrong
/// in the other direction is that somebody with two runs genuinely going waits ten
/// seconds to be told so. Waiting forever would be the other defensible answer and is
/// worse here -- a provision run that hangs with nothing on screen is indistinguishable
/// from a wedged one.
///
/// The lock is worth holding for the whole run for a second reason, found on the way
/// in: while we hold it exclusively, udev cannot take its shared lock either, so it
/// will not probe a disk in the middle of our rewriting its partition table. That is
/// what the locking protocol is for, and this side of it comes free.
///
/// # What a bounded wait does not fix
///
/// `flock` does not queue fairly: *overlapping* shared holders can starve an exclusive
/// acquirer indefinitely, because there is never a moment when the lock is free for it
/// to take. Measured: three staggered 120 ms `LOCK_SH` holders on one loop device
/// starved both a 50 ms poll like this one and a plain blocking `flock(LOCK_EX)` for a
/// full ten seconds. udev fans a synthesized change out to the whole disk *and* every
/// partition of it, and locks the parent disk even for partition events, so the widest
/// overlap is right after a multi-partition table is written -- which is to say, on the
/// second provisioning run against a stick the first one just finished.
///
/// Waiting is still the right answer for the case that actually happens, a single event
/// being processed, and this is why the message it eventually fails with names a
/// process rather than accusing another run of this tool. If starvation is ever
/// observed rather than reasoned about, the two moves that address it are settling the
/// udev queue before asking for the lock (`udevadm settle`, with its own short timeout,
/// since it waits two minutes by default) and reading `/proc/locks` to name the holder
/// in the error. Neither is here because neither has been needed; this is the note that
/// saves the next person the measurement.
const CLAIM_WAIT: Duration = Duration::from_secs(10);

/// How often the wait retries. Short enough that the common case -- a uevent being
/// processed -- costs milliseconds rather than a visible pause.
const CLAIM_POLL: Duration = Duration::from_millis(50);

/// Claim `path` exclusively against other runs of this tool.
///
/// Opened read-write rather than read-only although the lock itself needs neither:
/// provisioning is going to need write access, and finding out here is better than
/// finding out after the partition table has been rewritten.
///
/// Waits a few seconds for a competing holder to let go before reporting the device
/// busy: on any systemd machine the system's own device manager takes a shared lock on
/// a disk while it processes an event, and a shared lock is enough to refuse this one.
/// See `CLAIM_WAIT`, which is where that is written up.
pub fn claim(path: &Path) -> Result<DeviceClaim, DeviceError> {
    claim_within(path, CLAIM_WAIT)
}

/// [`claim`], with the waiting window as an argument.
///
/// Separate only so the tests can use a window measured in milliseconds: a test that
/// proves the refusal still happens should not spend [`CLAIM_WAIT`] proving it.
/// Everything else goes through `claim`.
fn claim_within(path: &Path, wait: Duration) -> Result<DeviceClaim, DeviceError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|source| DeviceError::Open {
            path: path.display().to_string(),
            source,
        })?;
    // Retried on the same descriptor, so what is being waited for is the other holder
    // letting go and nothing about this process changes in between.
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(DeviceClaim { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(source)) => {
                return Err(DeviceError::Open {
                    path: path.display().to_string(),
                    source,
                })
            }
        }
        if start.elapsed() >= wait {
            return Err(DeviceError::Busy {
                path: path.display().to_string(),
                waited: wait.as_secs_f32(),
            });
        }
        std::thread::sleep(CLAIM_POLL);
    }
}

/// Size in bytes of a block device or regular file.
///
/// `std::fs::metadata().len()` reports 0 for block devices, so seek to the end instead,
/// which works for both.
pub fn size_of(path: &Path) -> Result<u64, DeviceError> {
    let mut f = File::open(path).map_err(|source| DeviceError::Open {
        path: path.display().to_string(),
        source,
    })?;
    f.seek(SeekFrom::End(0))
        .map_err(|source| DeviceError::Size {
            path: path.display().to_string(),
            source,
        })
}

fn check_bounds(path: &Path, offset: u64, len: u64) -> Result<(), DeviceError> {
    let size = size_of(path)?;
    let end = offset.checked_add(len).ok_or(DeviceError::OutOfBounds {
        path: path.display().to_string(),
        size,
        offset,
        len,
    })?;
    if end > size {
        return Err(DeviceError::OutOfBounds {
            path: path.display().to_string(),
            size,
            offset,
            len,
        });
    }
    Ok(())
}

/// The device's logical sector size, which is the unit `sgdisk` speaks in.
///
/// Read from sysfs for a block device. Falls back to 512 for a regular file (an image
/// being provisioned before it is written to a stick) and for anything sysfs does not
/// describe, which is the near-universal value and what `sgdisk` itself assumes for
/// image files.
pub fn logical_sector_size(path: &Path) -> u64 {
    // Resolved first, so a `/dev/disk/by-id/...` or `by-path` link reaches the sysfs
    // entry for the device it names rather than silently defaulting. Those are the
    // names a careful person uses for destructive disk work, and the basename of one
    // is nothing sysfs has heard of.
    sector_size_under(&SYSFS_ROOTS.map(PathBuf::from), path)
}

/// [`logical_sector_size`] against a given set of sysfs roots.
///
/// The resolution and the lookup together, so a test can pin both: the public function
/// reads the real `/sys`, where a fixture cannot reach.
fn sector_size_under(roots: &[PathBuf], path: &Path) -> u64 {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    sector_size_in(roots, &resolved)
}

/// The two sysfs trees a block device's queue attributes may live under.
const SYSFS_ROOTS: [&str; 2] = ["/sys/block", "/sys/class/block"];

/// Sector size for `path`'s basename under each of `roots`, or [`DEFAULT_SECTOR`].
///
/// The roots are a parameter so this can be tested over a fixture, which is what
/// `partition_mismatch` and `disks::enumerate` already do and for the same reason. The
/// public function's own test asserted only `is_power_of_two() && >= 512`, which both
/// branches satisfy by construction -- the function filters the parsed value with
/// exactly that condition and otherwise returns 512 -- so it could not distinguish a
/// sysfs read from the fallback, and a regression that always defaulted would have
/// passed. On a 4Kn device that silent 512 makes every `sgdisk` LBA eight times too
/// large.
fn sector_size_in(roots: &[PathBuf], path: &Path) -> u64 {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return DEFAULT_SECTOR;
    };
    // A partition's attributes live under its parent for some device classes, but we
    // are always handed a whole device here.
    for root in roots {
        let at = root.join(name).join("queue/logical_block_size");
        if let Ok(text) = std::fs::read_to_string(&at) {
            if let Ok(v) = text.trim().parse::<u64>() {
                if v > 0 && v.is_power_of_two() {
                    return v;
                }
            }
        }
    }
    DEFAULT_SECTOR
}

/// What to assume when sysfs says nothing: the near-universal value, and what `sgdisk`
/// itself assumes for an image file.
pub const DEFAULT_SECTOR: u64 = 512;

/// Read exactly `len` bytes from `offset`.
pub fn read_at(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>, DeviceError> {
    check_bounds(path, offset, len as u64)?;
    let mut f = File::open(path).map_err(|source| DeviceError::Open {
        path: path.display().to_string(),
        source,
    })?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|source| DeviceError::Io {
            op: "seek",
            offset,
            path: path.display().to_string(),
            source,
        })?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).map_err(|source| DeviceError::Io {
        op: "read",
        offset,
        path: path.display().to_string(),
        source,
    })?;
    Ok(buf)
}

/// Write `data` at `offset`, then flush to the device.
///
/// The flush is not optional. Without it a provisioning run can report success while
/// the vault is still in the page cache, and a stick pulled immediately afterwards
/// comes back unopenable.
pub fn write_at(path: &Path, offset: u64, data: &[u8]) -> Result<(), DeviceError> {
    check_bounds(path, offset, data.len() as u64)?;
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|source| DeviceError::Open {
            path: path.display().to_string(),
            source,
        })?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|source| DeviceError::Io {
            op: "seek",
            offset,
            path: path.display().to_string(),
            source,
        })?;
    f.write_all(data).map_err(|source| DeviceError::Io {
        op: "write",
        offset,
        path: path.display().to_string(),
        source,
    })?;
    f.sync_all().map_err(|source| DeviceError::Io {
        op: "sync",
        offset,
        path: path.display().to_string(),
        source,
    })?;
    Ok(())
}

/// Overwrite `len` bytes at `offset` with CSPRNG output, reporting progress.
///
/// This is the expensive part of provisioning: see `oubliette_layout`'s module docs on why
/// the whole persistence partition must be filled rather than just the parts in use.
/// Written in chunks so that a multi-gigabyte fill does not allocate a
/// multi-gigabyte buffer, and so progress can be reported — a silent half-hour looks
/// like a hang.
pub fn random_fill(
    path: &Path,
    offset: u64,
    len: u64,
    mut progress: impl FnMut(u64, u64),
) -> Result<(), DeviceError> {
    use rand_core::{OsRng, RngCore};

    const CHUNK: usize = 4 * 1024 * 1024;
    check_bounds(path, offset, len)?;
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|source| DeviceError::Open {
            path: path.display().to_string(),
            source,
        })?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|source| DeviceError::Io {
            op: "seek",
            offset,
            path: path.display().to_string(),
            source,
        })?;

    let mut buf = vec![0u8; CHUNK];
    let mut written = 0u64;
    while written < len {
        let this = std::cmp::min(CHUNK as u64, len - written) as usize;
        OsRng.fill_bytes(&mut buf[..this]);
        f.write_all(&buf[..this])
            .map_err(|source| DeviceError::Io {
                op: "write",
                offset: offset + written,
                path: path.display().to_string(),
                source,
            })?;
        written += this as u64;
        progress(written, len);
    }
    f.sync_all().map_err(|source| DeviceError::Io {
        op: "sync",
        offset,
        path: path.display().to_string(),
        source,
    })?;
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "assertions are the point in tests"
)]
mod tests {
    use super::*;

    #[test]
    fn a_second_run_cannot_claim_a_device_the_first_holds() {
        /* Nothing in this workspace took a lock of any kind, so two runs against one
         * disk both went ahead: each rewriting the partition table and formatting over
         * the other's work. The kernel only intervenes once one of them has mounted
         * something, which is after both have already repartitioned and formatted. */
        let dir = std::env::temp_dir().join("oubliette-device-claim");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("stick.img");
        std::fs::write(&target, vec![0u8; 4096]).unwrap();

        let first = claim(&target).expect("the first run claims it");
        // Through `claim_within` with a short window rather than `claim`: the refusal
        // is the same one, and spending the whole of `CLAIM_WAIT` to see it would put
        // five seconds into the suite for nothing. That the window `claim` itself uses
        // is long enough to outlast a uevent is what
        // `a_claim_waits_out_a_holder_that_is_about_to_let_go` covers.
        let why = claim_within(&target, Duration::from_millis(50))
            .expect_err("the second run must be refused");
        assert!(matches!(why, DeviceError::Busy { .. }), "{why:?}");
        // The message has to be actionable: someone looking at it needs to know how to
        // find the other run, because the usual cause is one left behind.
        let said = why.to_string();
        assert!(said.contains("another oubliette run"), "{said}");
        assert!(said.contains("stops before writing anything"), "{said}");
        assert!(said.contains("fuser") || said.contains("lsof"), "{said}");

        /* And the lock goes away with the guard. This is the half that makes it usable
         * rather than a one-shot: a run that finishes, or one that is killed, must
         * leave the disk claimable. A lock file would have needed cleaning up; this is
         * a file descriptor, so the kernel does it however the process ends. */
        drop(first);
        let again = claim(&target).expect("dropping the claim must release it");
        drop(again);

        // A device that does not exist is a different error, not a busy one.
        let why = claim(&dir.join("absent.img")).expect_err("no such device");
        assert!(matches!(why, DeviceError::Open { .. }), "{why:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_claim_waits_out_a_holder_that_is_about_to_let_go() {
        /* The claim used to be a single `try_lock`, refused the instant anything else
         * held the file, and said "another oubliette run already has it open". That is
         * wrong about a block device on any systemd machine: `systemd-udevd` takes a
         * SHARED flock on a whole disk while it processes a uevent, and attaching a
         * loop device or closing a descriptor opened for writing emits one. A shared
         * holder is enough to refuse an exclusive lock.
         *
         * It cost two end-to-end tests on CI, where udev runs, while the container they
         * were written in has none and passed. Reproduced here with no udev at all: a
         * second open file description holding LOCK_SH refuses our LOCK_EX in exactly
         * the same way, whether or not it belongs to this process.
         */
        let dir =
            std::env::temp_dir().join(format!("oubliette-claim-transient-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("stick.img");
        std::fs::write(&target, vec![0u8; 4096]).unwrap();

        // What udev does, in miniature: a shared lock, held for a moment and released.
        let other = File::open(&target).expect("open");
        other.lock_shared().expect("take a shared lock");
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(other);
        });

        let start = Instant::now();
        let held = claim(&target).expect("a holder that lets go must be waited out");
        let waited = start.elapsed();
        holder.join().expect("holder thread");
        drop(held);

        assert!(
            waited >= Duration::from_millis(250),
            "the claim returned in {waited:?}, so it cannot have waited for the holder"
        );
        assert!(
            waited < CLAIM_WAIT,
            "the claim waited {waited:?}, which is the whole window rather than until \
             the holder let go"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_claim_still_refuses_a_holder_that_will_not_let_go() {
        /* The other half. Waiting must not become waiting forever, and it must not
         * become success: the whole point of the claim is that a second run writing the
         * same disk is refused, and a lock that is genuinely held is exactly that case.
         */
        let dir =
            std::env::temp_dir().join(format!("oubliette-claim-stuck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("stick.img");
        std::fs::write(&target, vec![0u8; 4096]).unwrap();

        let other = File::open(&target).expect("open");
        other.lock_shared().expect("take a shared lock");

        let window = Duration::from_millis(200);
        let start = Instant::now();
        let why = claim_within(&target, window).expect_err("a lock that is held must refuse");
        let waited = start.elapsed();
        assert!(matches!(why, DeviceError::Busy { .. }), "{why:?}");
        assert!(
            waited >= window,
            "refused after {waited:?}, which is less than the window it was given"
        );

        // And it still says what to do about it, including that the holder may not be
        // one of ours -- which is what the old message got wrong.
        let said = why.to_string();
        assert!(said.contains("another oubliette run"), "{said}");
        assert!(said.contains("stops before writing anything"), "{said}");
        assert!(said.contains("fuser") || said.contains("lsof"), "{said}");
        assert!(said.contains("waited out"), "{said}");

        drop(other);
        claim(&target).expect("and it is claimable once the holder lets go");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_claim_does_not_stand_in_the_way_of_our_own_tooling() {
        /* The lock is advisory on purpose. Provisioning spawns `sgdisk` and `mkfs` and
         * mounts a partition, none of which take an advisory lock, so holding one must
         * not block them -- an exclusive open would have.
         *
         * Checked here the only way it can be without a block device: that a second
         * *reader* of the same path still works while the claim is held. The
         * block-device half was measured on a mounted loop device, where `flock` is
         * granted while `O_EXCL` returns EBUSY and `mkfs` refuses; see the comment on
         * `DeviceClaim`. */
        let dir = std::env::temp_dir().join("oubliette-claim-advisory");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("stick.img");
        std::fs::write(&target, vec![7u8; 2048]).unwrap();

        let held = claim(&target).expect("claimed");
        let read_anyway = std::fs::read(&target).expect("a plain read must still work");
        assert_eq!(read_anyway.len(), 2048);
        assert_eq!(read_anyway[0], 7);
        // And this crate's own raw access still works, which is what actually seals
        // the vault later in the same run that holds the claim.
        let buf = read_at(&target, 0, 16).expect("read_at must work under our own claim");
        assert_eq!(buf, vec![7u8; 16]);
        drop(held);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp(name: &str, size: u64) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("oubliette-device-{name}"));
        let f = File::create(&p).expect("create");
        f.set_len(size).expect("set_len");
        p
    }

    #[test]
    fn round_trips_a_write() {
        let p = temp("roundtrip", 1024);
        write_at(&p, 256, b"hello").expect("write");
        assert_eq!(read_at(&p, 256, 5).expect("read"), b"hello");
        // Neighboring bytes untouched.
        assert_eq!(read_at(&p, 251, 5).expect("read"), [0u8; 5]);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn refuses_to_write_past_the_end() {
        // The check that stops an off-by-one from landing on a user's containers.
        let p = temp("bounds", 1024);
        let err = write_at(&p, 1020, b"too long").expect_err("should refuse");
        assert!(matches!(err, DeviceError::OutOfBounds { .. }), "{err:?}");
        let err = read_at(&p, 1024, 1).expect_err("should refuse");
        assert!(matches!(err, DeviceError::OutOfBounds { .. }), "{err:?}");
        let err = write_at(&p, u64::MAX, b"x").expect_err("should refuse");
        assert!(matches!(err, DeviceError::OutOfBounds { .. }), "{err:?}");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn size_of_a_regular_file_is_its_length() {
        let p = temp("size", 4096);
        assert_eq!(size_of(&p).expect("size"), 4096);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn random_fill_covers_exactly_the_requested_range_and_reports_progress() {
        let p = temp("fill", 16 * 1024 * 1024);
        let len = 8 * 1024 * 1024u64;
        let mut last = 0u64;
        let mut calls = 0usize;
        random_fill(&p, 1024, len, |done, total| {
            assert_eq!(total, len);
            assert!(done > last, "progress must advance");
            last = done;
            calls += 1;
        })
        .expect("fill");
        assert_eq!(last, len, "progress must reach the total");
        assert!(calls > 1, "a multi-chunk fill should report more than once");

        // Filled region looks random; the byte before it does not.
        let before = read_at(&p, 0, 1024).expect("read");
        assert_eq!(before, vec![0u8; 1024], "fill wrote before its offset");
        let after = read_at(&p, 1024 + len, 1024).expect("read");
        assert_eq!(after, vec![0u8; 1024], "fill wrote past its length");

        let filled = read_at(&p, 1024, 4096).expect("read");
        let zeros = filled.iter().filter(|&&b| b == 0).count();
        assert!(
            zeros < 100,
            "filled region has {zeros} zero bytes in 4096; not random"
        );
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn sector_size_falls_back_to_512_for_a_plain_file() {
        let p = temp("sector", 4096);
        assert_eq!(logical_sector_size(&p), 512);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn sector_size_reads_sysfs_when_it_is_there() {
        // This asserted only `is_power_of_two() && >= 512` against whatever the machine
        // happened to have, which the function guarantees on every path -- it filters
        // the parsed value with exactly that condition and otherwise returns 512 -- so
        // it could not tell a sysfs read from the fallback and a regression that always
        // defaulted would have passed. Over a fixture it can.
        let root = std::env::temp_dir().join("oubliette-sector-size");
        let _ = std::fs::remove_dir_all(&root);
        let write = |name: &str, text: &str| {
            let at = root.join(name).join("queue");
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join("logical_block_size"), text).unwrap();
        };
        write("sda", "512\n");
        // The case that matters for sgdisk arithmetic, and the one the old assertion
        // could not distinguish from the default.
        write("fourk", "4096\n");
        write("empty", "");
        write("words", "abc\n");
        write("zero", "0\n");
        // Not a power of two, so refused rather than believed.
        write("odd", "1536\n");

        let roots = [root.clone()];
        for (name, expect) in [
            ("sda", 512),
            ("fourk", 4096),
            ("empty", DEFAULT_SECTOR),
            ("words", DEFAULT_SECTOR),
            ("zero", DEFAULT_SECTOR),
            ("odd", DEFAULT_SECTOR),
            ("absent", DEFAULT_SECTOR),
        ] {
            assert_eq!(
                sector_size_in(&roots, &PathBuf::from("/dev").join(name)),
                expect,
                "{name}"
            );
        }

        // The second root is consulted when the first says nothing, which is the whole
        // reason there are two.
        let second = root.join("elsewhere");
        std::fs::create_dir_all(second.join("sdz/queue")).unwrap();
        std::fs::write(second.join("sdz/queue/logical_block_size"), "4096\n").unwrap();
        assert_eq!(
            sector_size_in(&[root.clone(), second], Path::new("/dev/sdz")),
            4096
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_real_sysfs_paths_find_a_four_kilobyte_sector() {
        // The fixture tests above compose paths the same way the code does, so the one
        // link they cannot check is `SYSFS_ROOTS` itself -- the two literal strings. A
        // loop device with a 4096-byte sector size is the cheapest real 4Kn device
        // there is, and getting this wrong means a silent 512 and every `sgdisk` LBA
        // eight times too large.
        //
        // Skipped rather than failed where it cannot be done: making a loop device
        // needs root and a free loop device, and the unit-test job has neither.
        let dir = std::env::temp_dir().join("oubliette-4kn");
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let img = dir.join("d.img");
        if std::fs::write(&img, vec![0u8; 16 * 1024 * 1024]).is_err() {
            return;
        }
        let Ok(out) = std::process::Command::new("losetup")
            .args(["--find", "--show", "--sector-size", "4096"])
            .arg(&img)
            .output()
        else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let dev = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let found = logical_sector_size(Path::new(&dev));
        let _ = std::process::Command::new("losetup")
            .args(["-d", &dev])
            .status();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            found, 4096,
            "{dev} has a 4096-byte logical sector and sysfs says so; reading it as \
             {found} would make every sgdisk LBA wrong"
        );
    }

    #[test]
    fn a_by_id_link_gets_the_sector_size_of_the_device_it_names() {
        // The habit this protects: `--device /dev/disk/by-id/usb-SanDisk_...-0:0`.
        // The basename of such a link is nothing sysfs has heard of, so the size was
        // silently defaulted to 512 -- eight times wrong on a 4Kn device -- and the
        // run only found out after `sgdisk` had already rewritten the table.
        let root = std::env::temp_dir().join("oubliette-by-id");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sys/fourk/queue")).unwrap();
        std::fs::write(root.join("sys/fourk/queue/logical_block_size"), "4096\n").unwrap();
        let real = root.join("dev/fourk");
        std::fs::create_dir_all(root.join("dev")).unwrap();
        std::fs::write(&real, b"").unwrap();
        let link = root.join("dev/by-id/usb-Vendor_Model-0:0");
        std::fs::create_dir_all(root.join("dev/by-id")).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let roots = [root.join("sys")];
        assert_eq!(
            sector_size_in(&roots, &link),
            DEFAULT_SECTOR,
            "unresolved, the link's own basename is not a device name"
        );
        // And the function the public one delegates to does resolve it, which is the
        // part that has to stay true.
        assert_eq!(
            sector_size_under(&roots, &link),
            4096,
            "the link should reach the device's own sysfs entry"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_device_names_itself() {
        let err = size_of(Path::new("/nonexistent/oubliette-device")).expect_err("should fail");
        assert!(
            err.to_string().contains("/nonexistent/oubliette-device"),
            "{err}"
        );
    }
}
