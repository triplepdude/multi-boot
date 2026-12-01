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
    ///
    /// The opening sentence is deliberately a conditional -- *if* the holder is another
    /// oubliette run -- and not the likelihood it used to assert. It said "usually that
    /// is another oubliette run", which is false for the case that actually happens,
    /// and once `holders` started naming `systemd-udevd` the message would have opened
    /// by contradicting its own third line. What stays unconditional is the part that
    /// is unconditionally true: this run wrote nothing, and here is how to find who
    /// has it.
    #[error(
        "{path} is locked by another process, which still had it after {waited:.0}s. \
         This run stops before writing anything: if the holder is another oubliette \
         run, the two would interleave their partition tables and filesystems, and \
         nothing afterwards can sort that out.\n  \
         A disk tool or the system's own device manager can hold it for a moment too, \
         and that much is waited out. This lasted longer.{holders}\n  \
         Find the holder with `fuser -v {path}` or `lsof {path}`."
    )]
    Busy {
        /// The device that is locked.
        path: String,
        /// How many seconds were spent waiting for it.
        waited: f32,
        /// What `/proc/locks` says is holding it, as its own sentence beginning with a
        /// line break, or empty when nothing could be read. Built by
        /// `why_still_locked`, which is where the ordering of its three answers is
        /// written up.
        holders: String,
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
///
/// Releasing it has a consequence worth knowing before choosing where to drop it, when
/// it was taken with [`claim`]. That descriptor was opened for writing, systemd's block
/// rules watch whole disks for a close after writing, and udevd answers that close by
/// taking this same lock non-blocking and, when it gets it, having the kernel re-read
/// the partition table -- which deletes and re-creates every partition device. So such
/// a claim must outlive every use of a partition node that follows provisioning, the
/// installer's mount of the payload included; `provision::run` hands it back in
/// `Provisioned::claim` for that reason, and that field tells the story of the install
/// that was lost to it. A claim taken with [`claim_read_only`] was never opened for
/// writing, and releasing it gives udev nothing to answer: that is the one to take
/// anywhere that only reads, for the reasons written on it.
///
/// And one rule for everything that runs while it is held: do not wait on `udevadm
/// settle`. udevd takes this same lock, shared, before it handles an event for the
/// disk or one of its partitions; while the claim is held it cannot, so it requeues
/// the event, and a queue with requeued events in it does not drain until the claim
/// goes. Every settle under the claim therefore runs to its timeout and no further --
/// ten seconds for ours, two minutes for the one `partprobe` runs on its own -- and
/// the partition re-read and the mapping close both lost that time on every run
/// before they stopped asking. What a run needs from the kernel it gets from the
/// kernel, by name and by polling sysfs; udev's links come when the claim is released.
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
/// # What waiting longer cannot fix, and what does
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
/// So a longer window is not the answer to it, and this one is not trying to be: two
/// other things are, and both happen only once an attempt has actually been refused, so
/// the uncontended claim still costs one `flock` and nothing else.
///
///   * [`settle_udev`] waits for udev's queue to drain. Polling harder cannot
///     manufacture a moment when no worker holds a shared lock; waiting for the queue
///     to empty is precisely what `udevadm settle` is for, and it is the only thing
///     here that addresses the starvation case rather than the single-event case.
///   * [`holders_of`] reads `/proc/locks` and names what is actually holding the lock,
///     so the failure says `systemd-udevd` when that is the answer instead of leaving a
///     user to infer it from a sentence about other oubliette runs.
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
    claim_within(path, CLAIM_WAIT, Access::ReadWrite)
}

/// [`claim`], for a caller that only reads the disk: the same lock, on a descriptor
/// opened read-only.
///
/// Two things go wrong when a reader takes the read-write claim, and both did. The
/// payload mount took it, so that `copy-images` run straight after `provision` waits
/// out udev's re-read of the new table instead of mounting into it; `status` and
/// `unlock` read the stick's manifest through that same mount.
///
/// * Releasing it re-read the table. A descriptor opened for writing and closed is the
///   event systemd's block rules watch whole disks for, and udevd answers it by
///   re-reading the partition table, which deletes every partition device and creates
///   it again. `unlock` reads the manifest, releases the mount, and opens the
///   persistence partition the next moment to read the vault -- inside that window,
///   where the node can be missing. Nothing was written, so nothing needed re-reading.
/// * It refused a write-protected stick. A read-write open of a device whose `ro` flag
///   is set fails with `EROFS`, so `status` and `unlock`, which write nothing, failed
///   on a locked card or a stick with its switch set, at the claim and for no reason
///   of their own.
///
/// The lock itself needs neither kind of access: `flock` takes an exclusive lock on a
/// read-only descriptor as readily, and udevd's attempt on the disk fails against it
/// just the same. `copy-images` writes, but through the mounted filesystem, which is
/// the kernel's descriptor and not this one.
pub fn claim_read_only(path: &Path) -> Result<DeviceClaim, DeviceError> {
    claim_within(path, CLAIM_WAIT, Access::ReadOnly)
}

/// How a claim opens the device. The lock is the same either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// For provisioning, which is about to write and should find out now if it cannot.
    ReadWrite,
    /// For everything that only reads. See [`claim_read_only`].
    ReadOnly,
}

/// [`claim`], with the waiting window as an argument.
///
/// Separate only so the tests can use a window measured in milliseconds: a test that
/// proves the refusal still happens should not spend [`CLAIM_WAIT`] proving it.
/// Everything else goes through `claim`.
fn claim_within(path: &Path, wait: Duration, access: Access) -> Result<DeviceClaim, DeviceError> {
    let file = OpenOptions::new()
        .read(true)
        .write(access == Access::ReadWrite)
        .open(path)
        .map_err(|source| DeviceError::Open {
            path: path.display().to_string(),
            source,
        })?;
    // Retried on the same descriptor, so what is being waited for is the other holder
    // letting go and nothing about this process changes in between.
    let start = Instant::now();
    let mut settled: Option<Settled> = None;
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
        /* Refused once, so now ask udev to finish what it is doing -- once, not every
         * time around. The uncontended claim never reaches this, which is the point:
         * every provision run would otherwise pay for a subprocess to be told the
         * queue was already empty. */
        let outcome = match &settled {
            Some(outcome) => outcome,
            None => {
                settled = Some(settle_udev(wait));
                continue;
            }
        };
        if start.elapsed() >= wait {
            return Err(DeviceError::Busy {
                path: path.display().to_string(),
                waited: wait.as_secs_f32(),
                // Worked out now rather than at the top: this is the state at the
                // moment of giving up, and the holder we would have named at the start
                // may well be a process that has since let go.
                holders: why_still_locked(path, outcome),
            });
        }
        std::thread::sleep(CLAIM_POLL);
    }
}

/// The sentence the [`DeviceError::Busy`] message adds about what is holding the lock.
///
/// Empty, or a line break and one sentence. In order of how much it is worth knowing:
///
///   1. the holder, named. [`holders_of`] gets this from `/proc/locks` and it is the
///      answer whenever it can be had, because it is the only one that is a fact about
///      this machine right now rather than an inference.
///   2. nobody nameable and udev was *still* processing events when asked to settle.
///      That is the starvation case [`CLAIM_WAIT`] describes: its workers keep taking
///      overlapping shared locks and there is never a gap to claim. Worth saying,
///      because the advice that follows it -- wait and try again -- is the opposite of
///      the advice for a stuck second run.
///   3. nobody nameable and udev's queue *was* empty. Then it is not the system's
///      device manager, which rules out the usual suspect and is the one case where
///      "another oubliette run" is the likely answer after all.
///
/// Why this is worth three branches rather than a bool: the first message here guessed,
/// and guessed wrong. The holder of a lock on a whole disk is usually `systemd-udevd`,
/// and a paragraph about two runs interleaving their partition tables sent people
/// looking for a second oubliette that was never there.
fn why_still_locked(path: &Path, settled: &Settled) -> String {
    if let Some(who) = holders_of(path) {
        return format!("\n  {who}");
    }
    match settled {
        Settled::StillBusy => "\n  The system's device manager was still processing \
             events when it was asked to settle, so the holder is most likely one of \
             its workers; this often clears on its own."
            .to_string(),
        Settled::QueueDrained => "\n  The system's device manager had nothing queued, \
             so this is not it."
            .to_string(),
        Settled::WindowTooShort | Settled::DidNotRun => String::new(),
    }
}

/// What a [`settle_udev`] attempt did. An enum rather than a bool so the decision is
/// visible to a test on a machine that has no udev to wait for -- which is every
/// machine the test suite runs on.
#[derive(Debug, PartialEq, Eq)]
enum Settled {
    /// The waiting window was too short to spend any of it on this. See
    /// [`SETTLE_MIN_WINDOW`].
    WindowTooShort,
    /// `udevadm settle` reported the queue empty.
    QueueDrained,
    /// It ran and gave up: events were still being processed when its timeout expired.
    StillBusy,
    /// It could not be run at all -- no `udevadm` on this machine, or it refused to
    /// start. Not an error: a machine with no udev has nothing to wait for, which is
    /// the same position as a drained queue.
    DidNotRun,
}

/// Below this, [`claim_within`] does not bother settling the udev queue.
///
/// The window the tests use is measured in tens of milliseconds, because what they are
/// proving is that a held lock is still refused. Shelling out to a tool whose own
/// timeout is expressed in whole seconds, inside a window shorter than one of them,
/// would spend the entire window on the thing that is not being tested -- and would
/// make the suite's behavior depend on whether the machine running it has udev.
///
/// Deliberately a threshold on the window rather than a flag the tests set: the test
/// and the real claim take the same path through [`claim_within`], and a path that only
/// production takes is one nothing has ever run.
const SETTLE_MIN_WINDOW: Duration = Duration::from_secs(2);

/// Wait for udev to finish processing what it has queued, best effort.
///
/// This is the one move that addresses starvation rather than a single event: see
/// [`CLAIM_WAIT`]. `udevadm settle` returns when the queue is empty, which is the
/// moment no worker is holding a shared lock on anything -- a condition polling cannot
/// create.
///
/// Given half the claim's window, because the other half still has to be spent actually
/// trying for the lock. Its own default is **two minutes**, which inside a ten-second
/// claim would be the claim never failing and the user staring at nothing, so the
/// timeout is always passed explicitly.
///
/// Every outcome is tolerated. It needs no privilege (it reads `/run/udev`), but a
/// machine without systemd has no `udevadm`, a container may have the binary and no
/// running daemon, and in both cases there is nothing to wait for. The claim that
/// follows is what decides the question either way.
fn settle_udev(wait: Duration) -> Settled {
    if wait < SETTLE_MIN_WINDOW {
        return Settled::WindowTooShort;
    }
    let seconds = wait.as_secs() / 2;
    match std::process::Command::new("udevadm")
        .arg("settle")
        .arg(format!("--timeout={seconds}"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(status) if status.success() => Settled::QueueDrained,
        Ok(_) => Settled::StillBusy,
        Err(_) => Settled::DidNotRun,
    }
}

/// How `/proc/locks` identifies the file a lock is held on: `major:minor` of the
/// filesystem in hex, then the inode number in decimal.
///
/// `stat` hands back the two halves packed into one `dev_t`, in glibc's encoding, and
/// the kernel prints them through `MAJOR()` and `MINOR()` of its own. The unpacking is
/// the standard one and it is checked against reality rather than against this comment:
/// `a_busy_device_names_what_is_holding_it` takes a real lock and then finds the line.
fn lock_key(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path).ok()?;
    let dev = md.dev();
    let major = ((dev >> 8) & 0x0000_0fff) | ((dev >> 32) & !0x0000_0fff_u64);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff_u64);
    Some(format!("{major:02x}:{minor:02x}:{}", md.ino()))
}

/// One line of `/proc/locks` as `(pid, how)`, if it is a `flock` *held* on `key`.
///
/// A line looks like `7: FLOCK  ADVISORY  WRITE 1234 fe:00:1925130 0 EOF`, and two
/// kinds of line have to be left out of the answer rather than reported:
///
///   * a blocked request, which the kernel prints with a `->` after the ordinal. It is
///     a fellow waiter, not a holder, and sending someone after it would send them
///     after a process as stuck as this one.
///   * a `POSIX` or `OFDLCK` lock. Those come from `fcntl`, which does not interact
///     with `flock` at all, so their holder is not what refused us. Naming it would be
///     worse than naming nobody: it is a real process, holding a real lock, that has
///     nothing to do with the problem.
fn holder_in(line: &str, key: &str) -> Option<(u32, &'static str)> {
    let mut fields = line.split_whitespace();
    fields.next()?; // the ordinal, "7:"
    let kind = fields.next()?;
    if kind != "FLOCK" {
        return None;
    }
    fields.next()?; // ADVISORY or MANDATORY
    let how = match fields.next()? {
        "READ" => "a shared lock",
        "WRITE" => "an exclusive lock",
        _ => return None,
    };
    let pid: u32 = fields.next()?.parse().ok()?;
    if fields.next()? != key {
        return None;
    }
    Some((pid, how))
}

/// What is holding a `flock` on `path`, named, or `None` if that cannot be worked out.
///
/// The error this feeds used to leave a user to guess, which it made worse by guessing
/// first: the usual holder of a lock on a whole disk is not another run of this tool,
/// it is `systemd-udevd`, and a message about interleaved partition tables sends
/// someone looking for a second oubliette that does not exist.
///
/// `None` covers every way this can come up empty -- no `/proc`, a holder that let go
/// between the failed lock and this read, or a holder in another PID namespace, which
/// the kernel declines to name. The message falls back to telling the reader how to
/// look for themselves, so an empty answer costs nothing that was there before.
fn holders_of(path: &Path) -> Option<String> {
    let key = lock_key(path)?;
    let locks = std::fs::read_to_string("/proc/locks").ok()?;
    let mut named: Vec<String> = Vec::new();
    for line in locks.lines() {
        let Some((pid, how)) = holder_in(line, &key) else {
            continue;
        };
        // `comm` is the usual way to put a name to a pid and it is readable for any
        // process, which /proc/<pid>/exe is not. Absent means the process is already
        // gone, and the pid alone is still worth printing: it is what `fuser` will
        // agree or disagree with.
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        named.push(match comm {
            Some(name) => format!("{name} (pid {pid}) with {how}"),
            None => format!("pid {pid} with {how}"),
        });
    }
    if named.is_empty() {
        return None;
    }
    Some(format!(
        "/proc/locks says it is held by {}.",
        named.join(", and by ")
    ))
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

/// The device node a path names, with any symbolic links followed.
///
/// `/dev/disk/by-id/usb-Vendor_Model-0:0` is the habit a careful person brings to
/// destructive disk work, and it is a symbolic link to `/dev/sdb`. Everything in this
/// crate that works out a partition's path does so by appending to the disk's path as a
/// string -- [`crate::provision::partition_path`] -- so composed from the link it yields
/// `/dev/disk/by-id/usb-Vendor_Model-0:0p1`, which does not exist. Provisioning resolved
/// the link at the top of `run`, and nothing else did: `boot-install`, `unlock`, `status`
/// and `copy-images` all composed from the literal path and failed on a node they had
/// invented, naming a path the user never typed.
///
/// One helper, so the four cannot resolve differently. When the path cannot be resolved
/// -- most often because nothing exists at it -- it is returned as given, so the error a
/// caller then produces names what was typed rather than failing here with a second,
/// less specific message.
pub fn resolve(given: &Path) -> PathBuf {
    std::fs::canonicalize(given).unwrap_or_else(|_| given.to_path_buf())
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
    sector_size_in(roots, &resolve(path))
}

/// The two sysfs trees a block device's queue attributes may live under.
const SYSFS_ROOTS: [&str; 2] = ["/sys/block", "/sys/class/block"];

/// Sector size for `path`'s basename under each of `roots`, or [`DEFAULT_SECTOR`].
///
/// The roots are a parameter so this can be tested over a fixture, which is what
/// `partition_mismatch` and `disks::enumerate` already do and for the same reason --
/// and so that `disks::media_by_volume_id`, which runs over a fixture tree, can ask the
/// same question of the same attribute rather than reading it a second way. The
/// public function's own test asserted only `is_power_of_two() && >= 512`, which both
/// branches satisfy by construction -- the function filters the parsed value with
/// exactly that condition and otherwise returns 512 -- so it could not distinguish a
/// sysfs read from the fallback, and a regression that always defaulted would have
/// passed. On a 4Kn device that silent 512 makes every `sgdisk` LBA eight times too
/// large.
pub(crate) fn sector_size_in(roots: &[PathBuf], path: &Path) -> u64 {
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

    /// The access mode a descriptor was opened with, as the kernel records it: the low
    /// two bits of the `flags:` line in `/proc/self/fdinfo/<fd>`, which it prints in
    /// octal. 0 is `O_RDONLY`, 2 is `O_RDWR`.
    fn access_mode(file: &File) -> u32 {
        use std::os::fd::AsRawFd;
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
            .expect("read fdinfo");
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .expect("fdinfo has a flags line")
            .trim();
        u32::from_str_radix(flags, 8).expect("flags are octal") & 0o3
    }

    #[test]
    fn a_read_only_claim_opens_the_device_read_only_and_the_other_read_write() {
        /* The read-write claim's release is a close-after-write, which is what makes
         * udev re-read a partition table, and its open is refused outright on a
         * write-protected stick. `status` and `unlock` only read, and took it through
         * the payload mount: `unlock` then opened the persistence partition inside the
         * re-read its own release had started. What separates the two claims is the
         * access mode the kernel holds for the descriptor, so that is what is read
         * back, from the kernel and not from the code that asked for it. Mutation:
         * `claim_read_only` opening read-write fails the first assertion. */
        let dir = std::env::temp_dir().join("oubliette-device-claim-access");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("stick.img");
        std::fs::write(&target, vec![0u8; 4096]).unwrap();

        let reading = claim_read_only(&target).expect("claim to read");
        assert_eq!(
            access_mode(&reading._file),
            0,
            "a read-only claim holds a descriptor open for writing"
        );
        drop(reading);
        let writing = claim(&target).expect("claim to write");
        assert_eq!(
            access_mode(&writing._file),
            2,
            "the provisioning claim no longer checks it can write before the table goes"
        );
        drop(writing);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_read_only_claim_excludes_and_is_excluded_like_the_other() {
        // The lock is the point of both, and `flock` does not care how the descriptor
        // was opened. Pinned in both directions, so a read-only claim cannot quietly
        // become one that two runs can hold at once.
        let dir = std::env::temp_dir().join("oubliette-device-claim-exclusive");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("stick.img");
        std::fs::write(&target, vec![0u8; 4096]).unwrap();

        let reading = claim_read_only(&target).expect("claim to read");
        let why = claim_within(&target, Duration::from_millis(50), Access::ReadWrite)
            .expect_err("a read-only claim must still exclude a provisioning run");
        assert!(matches!(why, DeviceError::Busy { .. }), "{why:?}");
        drop(reading);

        let writing = claim(&target).expect("claim to write");
        let why = claim_within(&target, Duration::from_millis(50), Access::ReadOnly)
            .expect_err("a provisioning run's claim must exclude a reader");
        assert!(matches!(why, DeviceError::Busy { .. }), "{why:?}");
        drop(writing);
        std::fs::remove_dir_all(&dir).ok();
    }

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
        let why = claim_within(&target, Duration::from_millis(50), Access::ReadWrite)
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
        let why = claim_within(&target, window, Access::ReadWrite)
            .expect_err("a lock that is held must refuse");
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
    fn a_busy_device_names_what_is_holding_it() {
        /* The message used to open by guessing, and the guess was wrong for the case
         * that actually happens: the usual holder of a lock on a whole disk is
         * `systemd-udevd`, not a second oubliette, and a paragraph about interleaved
         * partition tables sent a reader looking for a process that was never there.
         *
         * `/proc/locks` knows. Finding our line in it also checks the one piece of
         * arithmetic in this file that a comment could get wrong and a test could not:
         * `stat` packs the device number in glibc's encoding and the kernel prints the
         * two halves in its own, so if `lock_key` unpacks it incorrectly nothing
         * matches and the sentence silently disappears.
         */
        let dir =
            std::env::temp_dir().join(format!("oubliette-claim-named-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("stick.img");
        std::fs::write(&target, vec![0u8; 4096]).unwrap();

        // Nothing holds it yet, so there is nothing to name. Asserted first, because a
        // function that always returned a sentence would pass every check below.
        assert_eq!(holders_of(&target), None, "nothing holds it yet");

        // A separate open file description, so the lock conflicts with ours exactly as
        // another process's would -- which is also why this works in one process.
        let shared = File::open(&target).expect("open");
        shared.lock_shared().expect("take a shared lock");
        let said = claim_within(&target, Duration::from_millis(50), Access::ReadWrite)
            .expect_err("a held lock must refuse")
            .to_string();
        let me = std::process::id();
        assert!(
            said.contains("/proc/locks says it is held by"),
            "the message does not say what is holding it: {said}"
        );
        assert!(
            said.contains(&format!("pid {me}")),
            "the message does not name the holding process ({me}): {said}"
        );
        assert!(
            said.contains("a shared lock"),
            "a LOCK_SH holder must be reported as a shared one, because that is the \
             case that is not another oubliette run: {said}"
        );
        // And the old advice is still there: `fuser` says which user and which path,
        // which a pid alone does not.
        assert!(said.contains("fuser") || said.contains("lsof"), "{said}");
        /* The message must not open by guessing when it is about to name the holder.
         * It used to say "usually that is another oubliette run", which is wrong about
         * a block device on a systemd machine, and leaving it in place above a line
         * naming `systemd-udevd` would have the message contradicting itself. */
        assert!(
            !said.contains("Usually that is"),
            "the message is back to guessing in a sentence above the one that names \
             the holder: {said}"
        );
        drop(shared);

        /* The other kind of holder. An exclusive lock is what a second run of this tool
         * looks like, and the message must not call that a shared one -- the two point
         * at different things to go and do. */
        let exclusive = File::open(&target).expect("open");
        exclusive.lock().expect("take an exclusive lock");
        let said = claim_within(&target, Duration::from_millis(50), Access::ReadWrite)
            .expect_err("a held lock must refuse")
            .to_string();
        assert!(
            said.contains("an exclusive lock"),
            "a LOCK_EX holder must be reported as an exclusive one: {said}"
        );
        drop(exclusive);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_held_flock_on_this_very_file_counts_as_the_holder() {
        /* Three ways to name the wrong process, each of which `holders_of` would do if
         * it simply looked for the device and inode in the line. All three send
         * somebody after a process that is not the problem, which is worse than saying
         * nothing: the first message in this file was wrong in exactly that way. */
        let key = "fe:00:1925130";
        assert_eq!(
            holder_in("1: FLOCK  ADVISORY  WRITE 1234 fe:00:1925130 0 EOF", key),
            Some((1234, "an exclusive lock")),
            "the ordinary case has to work first"
        );
        assert_eq!(
            holder_in("2: FLOCK  ADVISORY  READ 1234 fe:00:1925130 0 EOF", key),
            Some((1234, "a shared lock"))
        );
        assert_eq!(
            holder_in("3: -> FLOCK  ADVISORY  WRITE 999 fe:00:1925130 0 EOF", key),
            None,
            "a `->` line is a blocked request: a fellow waiter, as stuck as we are"
        );
        assert_eq!(
            holder_in("4: POSIX  ADVISORY  WRITE 999 fe:00:1925130 0 EOF", key),
            None,
            "an fcntl lock does not interact with flock at all, so its holder is not \
             what refused us"
        );
        assert_eq!(
            holder_in("5: OFDLCK ADVISORY  WRITE 999 fe:00:1925130 0 EOF", key),
            None,
            "nor does an open-file-description lock, which is fcntl's as well"
        );
        assert_eq!(
            holder_in("6: FLOCK  ADVISORY  WRITE 999 fe:00:9999999 0 EOF", key),
            None,
            "another file on the same filesystem is another file"
        );
        assert_eq!(holder_in("", key), None);
        assert_eq!(holder_in("garbage", key), None);
    }

    #[test]
    fn the_claim_asks_udev_to_settle_before_it_gives_up() {
        /* The settle is the one measure that addresses starvation rather than a single
         * event, and nothing else in this file can tell whether it happened: on a
         * machine with no udev -- which is every machine this suite runs on -- a claim
         * that settles and a claim that does not behave identically. Replace the call
         * with `Settled::DidNotRun` and every other test here stays green.
         *
         * So this one reads the source, which is worth doing carefully, because a check
         * like this is easy to write so that it matches itself. The test module is cut
         * off first: without that, the assertion below is satisfied by the words in
         * this very comment and by the calls in the tests above.
         */
        let me = include_str!("device.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        // And scoped to the one function, because `settle_udev` is defined in this file
        // and its own definition would otherwise satisfy the search.
        let body = code
            .split_once("fn claim_within(")
            .map(|(_, rest)| rest)
            .expect("claim_within is in this file")
            .split_once("\nfn ")
            .map(|(body, _)| body)
            .expect("something is defined after it");
        let settle_at = body.find("settle_udev(").expect(
            "claim_within must ask udev to settle, or overlapping shared locks starve \
             this claim for the whole window and no amount of polling helps",
        );
        let give_up_at = body
            .find("DeviceError::Busy")
            .expect("claim_within must still be able to give up");
        assert!(
            settle_at < give_up_at,
            "the settle must come before the point of giving up, or it is waiting for \
             a queue to drain after the answer has already been decided"
        );
    }

    #[test]
    fn a_named_holder_beats_a_guess_about_the_device_manager() {
        /* `why_still_locked` has three answers and an order of preference. The order is
         * the point: a named process is a fact about this machine, and the other two are
         * inferences from whether udev had anything queued. An inference that outranked
         * the fact would be the first version of this message again, which guessed. */
        let dir = std::env::temp_dir().join(format!("oubliette-claim-why-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let free = dir.join("unheld.img");
        std::fs::write(&free, vec![0u8; 512]).unwrap();

        assert!(
            why_still_locked(&free, &Settled::StillBusy).contains("still processing"),
            "with nobody nameable, a busy udev queue is the most likely explanation \
             and the one worth printing"
        );
        assert!(
            why_still_locked(&free, &Settled::QueueDrained).contains("nothing queued"),
            "an empty queue rules the device manager out, which is also worth printing"
        );
        assert_eq!(
            why_still_locked(&free, &Settled::DidNotRun),
            "",
            "with no udev to ask and nobody nameable, there is nothing honest to add"
        );
        assert_eq!(why_still_locked(&free, &Settled::WindowTooShort), "");

        let held = File::open(&free).expect("open");
        held.lock_shared().expect("lock");
        let said = why_still_locked(&free, &Settled::QueueDrained);
        assert!(
            said.contains("/proc/locks"),
            "a holder that can be named must be named even when the queue was empty, \
             because it is the one answer that is not a guess: {said}"
        );
        assert!(!said.contains("nothing queued"), "{said}");
        drop(held);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_real_claim_window_is_long_enough_to_settle_udev_in() {
        /* The settle is skipped for a window too short to spend on it, which is what
         * keeps the tests in this file from shelling out. That threshold is one edit
         * away from being above `CLAIM_WAIT`, and then the one measure that addresses
         * starvation would never run anywhere, silently, with every test still green.
         */
        assert_ne!(
            settle_udev(CLAIM_WAIT),
            Settled::WindowTooShort,
            "the window a real claim uses must be long enough to settle udev in, or \
             nothing ever settles it"
        );
        assert_eq!(
            settle_udev(Duration::from_millis(50)),
            Settled::WindowTooShort,
            "a window measured in milliseconds must not be spent on a tool whose own \
             timeout is a whole number of seconds"
        );
        assert!(
            SETTLE_MIN_WINDOW < CLAIM_WAIT,
            "SETTLE_MIN_WINDOW {SETTLE_MIN_WINDOW:?} is not below CLAIM_WAIT \
             {CLAIM_WAIT:?}"
        );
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
    fn a_by_id_link_composes_partition_paths_of_the_device_it_names() {
        // The same habit, one layer up. `partition_path` appends to the disk's path as
        // a string, so handed the link it produced `/dev/disk/by-id/usb-...-0:0p1`,
        // which does not exist; provisioning resolved the link first and the four other
        // commands that compose partition paths did not. Every one of them must go
        // through `resolve`, and this pins what `resolve` does.
        let root =
            std::env::temp_dir().join(format!("oubliette-resolve-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("by-id")).unwrap();
        let disk = root.join("sdz");
        std::fs::write(&disk, b"").unwrap();
        let link = root.join("by-id/usb-Vendor_Model-0:0");
        std::os::unix::fs::symlink(&disk, &link).unwrap();

        // The shape of the bug, so the assertion below is seen to be about something.
        assert_eq!(
            crate::provision::partition_path(&link, 1),
            root.join("by-id/usb-Vendor_Model-0:0p1"),
            "composed from the link itself, the partition path is a name that exists \
             nowhere -- with a `p` thrown in because the link's name ends in a digit"
        );
        assert_eq!(
            crate::provision::partition_path(&resolve(&link), 1),
            root.join("sdz1"),
            "resolved first, the partition path names the device the link points at"
        );

        // Nothing at the path: given back as typed, so the error that follows names
        // what the user wrote rather than a resolution failure.
        let absent = root.join("by-id/usb-Nothing_Here-0:0");
        assert_eq!(resolve(&absent), absent);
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
