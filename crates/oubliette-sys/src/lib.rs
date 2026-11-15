//! Typed wrappers around the external tools provisioning needs.
//!
//! Every privileged, destructive action this project takes goes through [`Runner`].
//! That indirection buys three things that matter more than the small amount of
//! ceremony it costs:
//!
//! - **A real dry run.** [`DryRun`] implements the same trait and records instead of
//!   executing, so `oubliette provision --dry-run` prints exactly the commands the
//!   real path would run. Not an approximation written separately and left to drift —
//!   the same code, with the side effects removed.
//! - **Testability.** [`DryRun`] records every invocation, so tests can assert on the
//!   exact argument vectors a plan produces: "did we pass `--sizelimit`?" is a unit test
//!   rather than a thing you find out by corrupting a container.
//! - **Passphrase hygiene in one place.** Passphrases go to a command's stdin, never
//!   into `argv` where they would be visible in `/proc`. [`Invocation`] has no way to
//!   express "passphrase as an argument", and [`Invocation::redacted`] is what gets
//!   logged.
//!
//! # Why shell out at all
//!
//! Binding libcryptsetup would avoid the subprocesses, but `cryptsetup` the binary is
//! what distributions audit, ship and patch; matching its behavior exactly matters
//! more here than process-spawn overhead on a path that runs a handful of times. The
//! same goes for `sgdisk` and the `mkfs` family.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use oubliette_layout::Filesystem;

/// How a passphrase reaches a command.
///
/// Only stdin is modeled. There is deliberately no variant for passing a passphrase
/// as an argument: `argv` is world-readable through `/proc` for the lifetime of the
/// process, and a type that cannot express the mistake is better than a comment asking
/// people not to make it.
#[derive(Clone)]
pub enum Secret {
    /// Nothing secret is involved.
    None,
    /// Bytes to write to the child's stdin.
    ///
    /// `Zeroizing`, because this is a copy of material the caller is keeping in a
    /// `Zeroizing` of its own and it used to escape that protection entirely. Every
    /// hand-off to a command makes one -- `luksFormat` and `open` are two per
    /// container on the live path -- and a plain `Vec` is freed by the allocator with
    /// the passphrase still in it. Worse under `DryRun`, which records the whole
    /// `Invocation` and holds it for the life of the runner, so a `--dry-run`
    /// provisioning kept a plaintext copy of every container passphrase in the heap
    /// until the process exited. For a tool whose threat model includes someone
    /// imaging the machine that provisioned the stick -- `scratch.rs` says so in as
    /// many words -- that is the exposure the rest of this code is written to avoid.
    Stdin(zeroize::Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for Secret {
    /// Never render secret bytes, not even in a panic message or a test failure.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Secret::None => f.write_str("Secret::None"),
            Secret::Stdin(b) => write!(f, "Secret::Stdin(<{} bytes redacted>)", b.len()),
        }
    }
}

/// One command to run.
#[derive(Clone, Debug)]
pub struct Invocation {
    /// Program name, resolved via `PATH`.
    pub program: String,
    /// Arguments, excluding the program name.
    pub args: Vec<OsString>,
    /// Anything secret this command needs.
    pub secret: Secret,
    /// A short description of intent, for dry-run output and error messages.
    pub purpose: String,
}

impl Invocation {
    /// Build an invocation with no secret.
    pub fn new(program: &str, purpose: impl Into<String>) -> Self {
        Self {
            program: program.to_string(),
            args: Vec::new(),
            secret: Secret::None,
            purpose: purpose.into(),
        }
    }

    /// Append an argument.
    pub fn arg(mut self, a: impl Into<OsString>) -> Self {
        self.args.push(a.into());
        self
    }

    /// Append several arguments.
    pub fn args<I, S>(mut self, it: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(it.into_iter().map(Into::into));
        self
    }

    /// Attach a passphrase, delivered on stdin.
    ///
    /// The copy is wrapped so it is scrubbed when this `Invocation` is dropped, which
    /// for a recording runner is not until the runner is.
    pub fn with_stdin_secret(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.secret = Secret::Stdin(zeroize::Zeroizing::new(bytes.into()));
        self
    }

    /// The command as a human-readable line, safe to log or print.
    ///
    /// Arguments are shown verbatim because none of them carry secrets; the secret, if
    /// any, is shown only as a note that stdin is used.
    pub fn redacted(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            s.push_str(&a.to_string_lossy());
        }
        if matches!(self.secret, Secret::Stdin(_)) {
            s.push_str("  # passphrase on stdin");
        }
        s
    }
}

/// What a command produced.
#[derive(Clone, Debug)]
pub struct Output {
    /// Exit status code, if the process exited normally.
    pub code: Option<i32>,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
}

impl Output {
    /// Whether the command exited zero.
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// What [`Sys::fat_read`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FatRead {
    /// The file is there, and these are its bytes read as text.
    Found(String),
    /// mtools could not read it, and this is what it said. The file is not there, or
    /// the image is not a FAT filesystem, or there is nothing at the image's path: three
    /// different diagnoses, and the message mtools prints tells them apart.
    Missing(String),
}

/// Something went wrong running a command.
#[derive(Debug, thiserror::Error)]
pub enum SysError {
    /// The program could not be spawned at all.
    #[error("could not run {program}: {source}\n  (needed in order to {purpose})")]
    Spawn {
        /// Program name.
        program: String,
        /// What it was for.
        purpose: String,
        /// Underlying IO error.
        source: std::io::Error,
    },
    /// The program ran and failed.
    #[error("{purpose} failed: {program} {}\n  stderr: {stderr}", exit_status(*code))]
    Failed {
        /// Program name.
        program: String,
        /// What it was for.
        purpose: String,
        /// Exit code.
        code: Option<i32>,
        /// Captured stderr, to save the user a second run.
        stderr: String,
    },
    /// An IO error outside command execution.
    #[error("{context}: {source}")]
    Io {
        /// What we were doing.
        context: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// A planned partition had no length, which sgdisk reads as a command.
    #[error(
        "partition {number} ({name}) was planned with a length of zero. sgdisk reads \
         `+0` as \"to the end of the disk\", so creating it would consume every \
         remaining byte of the device."
    )]
    ZeroLengthPartition {
        /// Partition name.
        name: &'static str,
        /// Partition number.
        number: u32,
    },
    /// A planned partition boundary is not a whole number of sectors.
    #[error(
        "partition {name}: {field} is {value} bytes, not a multiple of the {sector_size}-byte \
         sector size"
    )]
    Misaligned {
        /// Partition name.
        name: &'static str,
        /// Which value was wrong.
        field: &'static str,
        /// The offending byte value.
        value: u64,
        /// The device's logical sector size.
        sector_size: u64,
    },
    /// A command's output did not look the way we expected.
    #[error("could not parse output of {program}: {detail}")]
    Parse {
        /// Program name.
        program: String,
        /// What was wrong.
        detail: String,
    },
}

/// Runs commands, or pretends to.
pub trait Runner {
    /// Execute, or record, one invocation.
    fn run(&mut self, inv: Invocation) -> Result<Output, SysError>;

    /// Whether this runner actually changes anything. Used to decide whether to
    /// believe a command's output or synthesize a plausible stand-in.
    fn is_live(&self) -> bool;
}

/// Executes commands for real.
#[derive(Debug, Default)]
pub struct Live;

impl Runner for Live {
    fn run(&mut self, inv: Invocation) -> Result<Output, SysError> {
        use std::io::Write;

        let mut cmd = std::process::Command::new(&inv.program);
        cmd.args(&inv.args)
            .stdin(if matches!(inv.secret, Secret::Stdin(_)) {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|source| SysError::Spawn {
            program: inv.program.clone(),
            purpose: inv.purpose.clone(),
            source,
        })?;

        if let Secret::Stdin(bytes) = &inv.secret {
            // A failure writing the passphrase is usually the child's failure, not
            // ours, so the child is waited for and gets to speak first.
            //
            // Returning here did two wrong things at once. It dropped the `Child`
            // without waiting, which in Rust does not reap it, so the process was left
            // a zombie for the rest of the run. And it reported our error rather than
            // the command's: a child that exited before reading its stdin -- a bad
            // option, an unsupported cipher, a header it refuses -- makes the write
            // fail with EPIPE, and "writing passphrase to cryptsetup: broken pipe"
            // replaces the message that says what was actually wrong, in exactly the
            // situation where that message is the whole diagnosis.
            let wrote = match child.stdin.as_mut() {
                Some(stdin) => stdin.write_all(bytes),
                None => Err(std::io::Error::other("stdin was not piped")),
            };
            if let Err(source) = wrote {
                // Consumes the child, which closes stdin and reaps it.
                let reaped = child.wait_with_output();
                return Err(match reaped {
                    Ok(out) if !out.status.success() => SysError::Failed {
                        program: inv.program.clone(),
                        purpose: inv.purpose.clone(),
                        code: out.status.code(),
                        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                    },
                    // It succeeded, or could not be waited for, so there is no better
                    // account of this than our own.
                    _ => SysError::Io {
                        context: format!("writing passphrase to {}", inv.program),
                        source,
                    },
                });
            }
        }

        let out = child.wait_with_output().map_err(|source| SysError::Io {
            context: format!("waiting for {}", inv.program),
            source,
        })?;

        Ok(Output {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn is_live(&self) -> bool {
        true
    }
}

/// Whether a failed `cryptsetup close` failed because something still holds the
/// mapping open.
///
/// cryptsetup's exit status for "device already exists or device is busy" is 5, and
/// the message for a close is "Device NAME is still in use."; either is enough, so a
/// cryptsetup that changes one of them does not turn a wait into an immediate failure.
fn close_was_busy(e: &SysError) -> bool {
    match e {
        SysError::Failed { code, stderr, .. } => {
            *code == Some(5) || stderr.contains("still in use")
        }
        _ => false,
    }
}

/// How long [`Sys::luks_close`] keeps retrying a close that cryptsetup reports busy.
///
/// The same ten seconds the device claim waits for udev to let go of a disk, for the
/// same holder: a udev worker probing the device. Longer would wait on a real user of
/// the mapping -- a mount nobody released -- which no amount of patience resolves.
pub const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How often [`Sys::luks_close`] retries within [`CLOSE_WAIT`].
const CLOSE_RETRY: std::time::Duration = std::time::Duration::from_millis(200);

/// Records commands without running them.
///
/// Used by `--dry-run` and by tests. Synthesizes success for everything, which is why
/// [`Runner::is_live`] exists: callers that need to parse real output must not believe
/// what they get back from this.
#[derive(Debug, Default)]
pub struct DryRun {
    /// Every invocation offered, in order.
    pub recorded: Vec<Invocation>,
}

impl Runner for DryRun {
    fn run(&mut self, inv: Invocation) -> Result<Output, SysError> {
        self.recorded.push(inv);
        Ok(Output {
            code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn is_live(&self) -> bool {
        false
    }
}

impl DryRun {
    /// The recorded commands as redacted lines.
    pub fn lines(&self) -> Vec<String> {
        self.recorded.iter().map(Invocation::redacted).collect()
    }
}

/// The operations provisioning and unlocking need.
///
/// Thin by design: each method is one command, named for what it does, so the call
/// sites read as a procedure and the arguments are checked in one place.
pub struct Sys<R: Runner> {
    runner: R,
}

impl<R: Runner> Sys<R> {
    /// Wrap a runner.
    pub fn new(runner: R) -> Self {
        Self { runner }
    }

    /// Borrow the runner, to inspect what a dry run recorded.
    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// Consume and return the runner.
    pub fn into_runner(self) -> R {
        self.runner
    }

    /// Run an invocation and fail on a non-zero exit.
    fn checked(&mut self, inv: Invocation) -> Result<Output, SysError> {
        let program = inv.program.clone();
        let purpose = inv.purpose.clone();
        let out = self.runner.run(inv)?;
        if out.success() {
            Ok(out)
        } else {
            Err(SysError::Failed {
                program,
                purpose,
                code: out.code,
                stderr: out.stderr,
            })
        }
    }

    /// Erase any existing partition table and write a fresh GPT.
    pub fn wipe_partition_table(&mut self, device: &Path) -> Result<(), SysError> {
        self.checked(
            Invocation::new(
                "sgdisk",
                format!("write a fresh GPT to {}", device.display()),
            )
            .arg("--zap-all")
            .arg(device),
        )?;
        Ok(())
    }

    /// Create one partition from a planned entry.
    ///
    /// `sgdisk` takes sizes in **sectors**, not bytes. It has no byte suffix — only
    /// `K`, `M`, `G` and friends — so a bare number is a sector count and a `B` suffix
    /// is simply not understood. An earlier version of this function passed byte
    /// values with a `B` suffix; `sgdisk` read them as sectors, which put a 4 MiB
    /// offset at sector 4194304 and failed on a 1 GiB device with nothing more
    /// helpful than "could not create partition 1". The unit tests asserted the same
    /// wrong thing and so agreed with it; only the end-to-end test against a real
    /// device caught it.
    ///
    /// The conversion therefore happens here, explicitly, against the device's real
    /// logical sector size, and a boundary that is not a whole number of sectors is an
    /// error rather than a silent rounding.
    pub fn create_partition(
        &mut self,
        device: &Path,
        part: &oubliette_layout::Partition,
        sector_size: u64,
    ) -> Result<(), SysError> {
        // A zero length is not a small partition to sgdisk, it is an instruction.
        // `--new=N:start:+0` means "extend to the end of the disk", so a planned
        // partition of no size would silently take every byte after its start --
        // including wherever the next partition was going to go. Nothing in
        // `oubliette_layout` emits one, and this is the last thing between a layout and
        // a destructive command, which is the place to be sure rather than confident.
        if part.bytes == 0 {
            return Err(SysError::ZeroLengthPartition {
                name: part.name,
                number: part.number,
            });
        }
        for (field, value) in [("start", part.start), ("size", part.bytes)] {
            if sector_size == 0 || value % sector_size != 0 {
                return Err(SysError::Misaligned {
                    name: part.name,
                    field,
                    value,
                    sector_size,
                });
            }
        }
        let start_lba = part.start / sector_size;
        let length_lba = part.bytes / sector_size;
        self.checked(
            Invocation::new(
                "sgdisk",
                format!("create partition {} ({})", part.number, part.name),
            )
            .arg(format!(
                "--new={}:{}:+{}",
                part.number, start_lba, length_lba
            ))
            .arg(format!("--typecode={}:{}", part.number, part.type_guid))
            .arg(format!(
                "--change-name={}:oubliette-{}",
                part.number, part.name
            ))
            .arg(device),
        )?;
        Ok(())
    }

    /// Ask the kernel to re-read the partition table.
    ///
    /// Writing a GPT does not by itself make `/dev/sdb1` appear: the kernel holds the
    /// old table until told otherwise, and `sgdisk` says as much on every run ("run
    /// partprobe(8) or kpartx(8)"). Without this step, provisioning writes a perfectly
    /// good partition table and then fails at the first `mkfs` with "No such file or
    /// directory" -- which reads like a bug in the planner and is not.
    ///
    /// Two `partx` calls, and here is how it came to be those. This used to run
    /// `partprobe` and then `udevadm settle --timeout=10`, and both waited on something
    /// that could not happen: provisioning holds an exclusive lock on the whole disk
    /// for the whole run, udevd cannot take its shared lock on the disk while that is
    /// held, so it requeues every event for the disk and its partitions, and a queue
    /// with requeued events in it never drains. Our settle spent its ten seconds and
    /// gave up; libparted's did not stop there -- `partprobe` calls `udevadm settle`
    /// itself, through `system()`, with no timeout, so it waited udevadm's own two
    /// minutes. Measured on GitHub's runner, where the work of provisioning a
    /// one-gigabyte test stick is under a minute: four and a half minutes per run, in
    /// the duress suite and the payload suite alike, with the two minutes spent here
    /// under "asking the kernel to re-read the partition table" and nothing on screen.
    /// The graphical installer paid the same two minutes on every install.
    ///
    /// The first replacement was `blockdev --rereadpt`, the `BLKRRPART` ioctl alone.
    /// It is refused with EINVAL on a loop device attached without partition scanning,
    /// which is what `partprobe` had quietly been covering for: libparted adds and
    /// removes partitions one at a time through `BLKPG`, which works on any disk,
    /// scanning or not, and in use or not except for the partition that is. The
    /// payload suite attaches its loop device that way and failed at once on GitHub,
    /// every partition "missing" after ten seconds. `partx` is util-linux's `BLKPG`
    /// tool and asks udev for nothing. `--delete --nr 1-128` first, because `--add`
    /// refuses a partition the kernel already has and leaves one the new table no
    /// longer lists -- a stick re-provisioned with fewer partitions kept a stale node
    /// at the old geometry -- and the range form deletes whatever exists in it without
    /// complaint about what does not. Measured on a loop device of each kind: a stale
    /// third partition gone, the two new ones at the new table's offsets and sizes.
    ///
    /// Nothing here needs udev. The partition devices and their nodes are created by
    /// the kernel and devtmpfs before the ioctls return, the caller polls sysfs for
    /// them with its own deadline and reports which is missing if they never come,
    /// and the names provisioning uses afterwards are the kernel's, not udev's links.
    /// udev gets its turn when the claim is released, after the last partition is
    /// closed. Best-effort, like the `partprobe` it replaces: `partx` is util-linux
    /// and present wherever `losetup` is, but a failure here is not fatal because the
    /// poll that follows is the real check.
    pub fn reread_partition_table(&mut self, device: &Path) -> Result<(), SysError> {
        let _ = self.runner.run(
            Invocation::new("partx", "forget the partitions the kernel had for the disk")
                .args(["--delete", "--nr", "1-128"])
                .arg(device),
        );
        let _ = self.runner.run(
            Invocation::new("partx", "tell the kernel the partitions of the new table")
                .arg("--add")
                .arg(device),
        );
        Ok(())
    }

    /// Create the filesystem a planned partition calls for.
    pub fn make_filesystem(
        &mut self,
        partition_device: &Path,
        fs: Filesystem,
        label: &str,
    ) -> Result<(), SysError> {
        match fs {
            Filesystem::None => Ok(()),
            Filesystem::Fat32 => {
                // -F 32 is explicit on purpose: left to choose, mkfs.vfat picks FAT16
                // on smaller volumes, and firmware is only guaranteed to read FAT32
                // on the ESP of removable media.
                self.checked(
                    Invocation::new("mkfs.vfat", "create the FAT32 EFI system partition")
                        .args(["-F", "32", "-n"])
                        .arg(label)
                        .arg(partition_device),
                )?;
                Ok(())
            }
            Filesystem::ExFat => {
                self.checked(
                    Invocation::new("mkfs.exfat", "create the exFAT payload filesystem")
                        .arg("-n")
                        .arg(label)
                        .arg(partition_device),
                )?;
                Ok(())
            }
            Filesystem::Ext4 => {
                // -F because the target is a dm-crypt mapping over a bounded loop
                // device, which mkfs.ext4 does not recognize as a whole disk and would
                // otherwise stop to ask about. -q because its default output is a
                // geometry report nobody reads, and provisioning has its own progress.
                //
                // No -m 0 and no -O tuning: a container's filesystem is the user's to
                // live in, and the defaults are what their distribution's fsck and
                // kernel were built against.
                self.checked(
                    Invocation::new("mkfs.ext4", "create the filesystem inside a container")
                        .args(["-F", "-q", "-L"])
                        .arg(label)
                        .arg(partition_device),
                )?;
                Ok(())
            }
        }
    }

    /// Attach a byte range of `device` as its own loop device.
    ///
    /// This is how a container is bounded. `cryptsetup luksFormat` rejects both
    /// `--size` and `--device-size`, so with a detached header the LUKS2 data segment
    /// is always "whole device" — a container given only an offset would map to the
    /// end of the partition and overwrite whatever came after it. Restricting the loop
    /// device instead makes the kernel enforce the bound, and has the side benefit that
    /// the header records offset 0 and no length, so it carries no clue about where
    /// the container lives.
    ///
    /// Returns the loop device path. Under a non-live runner there is nothing to parse,
    /// so a placeholder path is returned and must not be used for real IO.
    pub fn loop_attach(
        &mut self,
        device: &Path,
        offset: u64,
        size_limit: u64,
        read_only: bool,
    ) -> Result<PathBuf, SysError> {
        let mut inv = Invocation::new(
            "losetup",
            format!(
                "attach {offset}+{size_limit} of {} as a bounded loop device",
                device.display()
            ),
        )
        .arg("--find")
        .arg("--show")
        .arg("--offset")
        .arg(offset.to_string())
        .arg("--sizelimit")
        .arg(size_limit.to_string());
        if read_only {
            inv = inv.arg("--read-only");
        }
        let inv = inv.arg(device);

        let live = self.runner.is_live();
        let out = self.checked(inv)?;
        if !live {
            return Ok(PathBuf::from("/dev/loop-dry-run"));
        }
        let path = out.stdout.trim();
        if path.is_empty() {
            return Err(SysError::Parse {
                program: "losetup".into(),
                detail: "no loop device path on stdout".into(),
            });
        }
        Ok(PathBuf::from(path))
    }

    /// Detach a loop device.
    pub fn loop_detach(&mut self, loop_device: &Path) -> Result<(), SysError> {
        self.checked(
            Invocation::new("losetup", format!("detach {}", loop_device.display()))
                .arg("--detach")
                .arg(loop_device),
        )?;
        Ok(())
    }

    /// Add a second passphrase to an existing LUKS2 header.
    ///
    /// Used to give the decoy container a duress passphrase as well as its own. Both
    /// keyslots wrap the same volume key, so both open the same volume and read the
    /// same data -- which is the whole point: the duress passphrase must open the decoy
    /// the user prepared, not a volume of its own.
    ///
    /// The new passphrase comes from a file because cryptsetup has no way to take two
    /// of them on stdin: `--key-file -` is the existing one, and the new one is read
    /// from `--new-keyfile`. The caller is expected to put that file in the same
    /// RAM-backed scratch the detached header already lives in, and to scrub it.
    ///
    /// The PBKDF parameters are pinned here for the same reason as in `luks_format`:
    /// cryptsetup would otherwise benchmark the machine doing the provisioning, so the
    /// cost of the duress keyslot would depend on which computer made the stick.
    #[allow(
        clippy::too_many_arguments,
        reason = "adding a keyslot needs the header, the device, both passphrases and \
                  the three pinned PBKDF parameters"
    )]
    pub fn luks_add_key(
        &mut self,
        header: &Path,
        device: &Path,
        existing_passphrase: &[u8],
        new_passphrase_file: &Path,
        pbkdf_memory_kib: u32,
        pbkdf_iterations: u32,
        pbkdf_parallel: u32,
    ) -> Result<(), SysError> {
        self.checked(
            Invocation::new("cryptsetup", "add a second passphrase to a LUKS2 header")
                .arg("luksAddKey")
                .arg("--header")
                .arg(header)
                .args(["--pbkdf", "argon2id"])
                .arg("--pbkdf-memory")
                .arg(pbkdf_memory_kib.to_string())
                .arg("--pbkdf-force-iterations")
                .arg(pbkdf_iterations.to_string())
                .arg("--pbkdf-parallel")
                .arg(pbkdf_parallel.to_string())
                .arg("--new-keyfile")
                .arg(new_passphrase_file)
                // Pinned so the caller can hand `luksKillSlot` a number instead of
                // parsing `luksDump`. luksFormat takes slot 0 of a fresh header, so 1
                // is the next one either way; saying so makes it true rather than
                // observed.
                .args(["--new-key-slot", "1"])
                .arg("--batch-mode")
                .arg(device)
                // The existing passphrase, on stdin and never in argv.
                .args(["--key-file", "-"])
                .with_stdin_secret(existing_passphrase.to_vec()),
        )?;
        Ok(())
    }

    /// Destroy one keyslot in a LUKS2 header.
    ///
    /// Used on a *copy* of a header that has two keyslots, to leave a copy with one.
    /// The decoy container ends up with two headers sealed into two vault slots: the
    /// decoy's copy keeps only the decoy's keyslot, and the duress copy keeps only the
    /// duress one. Both still unwrap the same volume key, so both open the same volume,
    /// while an examiner who extracts either header sees a volume with a single
    /// passphrase and so learns nothing about the other.
    ///
    /// Verified against cryptsetup 2.7.0 on a detached header with the geometry this
    /// project uses: after killing the opposite slot in each copy, each copy reports
    /// exactly one keyslot, authenticates only its own passphrase, and dumps a volume
    /// key identical to the other's.
    ///
    /// `authorizing_passphrase` must open a keyslot that is *not* the one being killed.
    pub fn luks_kill_slot(
        &mut self,
        header: &Path,
        device: &Path,
        authorizing_passphrase: &[u8],
        slot: u32,
    ) -> Result<(), SysError> {
        self.checked(
            Invocation::new("cryptsetup", "destroy one LUKS2 keyslot")
                .arg("luksKillSlot")
                .arg("--header")
                .arg(header)
                .arg("--batch-mode")
                .arg(device)
                .arg(slot.to_string())
                .args(["--key-file", "-"])
                .with_stdin_secret(authorizing_passphrase.to_vec()),
        )?;
        Ok(())
    }

    /// Format a LUKS2 container with a detached header.
    ///
    /// `device` should be a bounded loop device from [`Self::loop_attach`], not a whole
    /// partition.
    pub fn luks_format(
        &mut self,
        header: &Path,
        device: &Path,
        passphrase: &[u8],
        pbkdf_memory_kib: u32,
        pbkdf_iterations: u32,
        pbkdf_parallel: u32,
    ) -> Result<(), SysError> {
        self.checked(
            Invocation::new("cryptsetup", "format a LUKS2 container")
                .arg("luksFormat")
                .args(["--type", "luks2"])
                // Pinned, not inherited. Without these cryptsetup uses its
                // compiled-in default, which is this on Debian and Ubuntu and is not
                // promised anywhere -- so the cipher a stick ends up with would depend
                // on which machine provisioned it. The key size matters twice over:
                // oubliette_vault::LUKS2_KEYSLOT_COST is derived from it, so a
                // different default would silently change how many keyslots a header
                // of our geometry holds.
                .args(["--cipher", oubliette_vault::LUKS2_CIPHER])
                .args(["--key-size", &oubliette_vault::LUKS2_KEY_BITS.to_string()])
                .arg("--header")
                .arg(header)
                .arg("--luks2-metadata-size")
                .arg(format!("{}k", oubliette_vault::LUKS2_METADATA_SIZE / 1024))
                .arg("--luks2-keyslots-size")
                .arg(format!("{}k", oubliette_vault::LUKS2_KEYSLOTS_SIZE / 1024))
                .args(["--pbkdf", "argon2id"])
                .arg("--pbkdf-memory")
                .arg(pbkdf_memory_kib.to_string())
                .arg("--pbkdf-force-iterations")
                .arg(pbkdf_iterations.to_string())
                // Set explicitly: with forced iterations cryptsetup skips its
                // benchmark, and the lane count is baked into the keyslot, so pinning
                // it keeps provisioning reproducible across build machines.
                .arg("--pbkdf-parallel")
                .arg(pbkdf_parallel.to_string())
                // Pinned for the same reason the cipher is: a container that may later
                // be given a duress passphrase needs its first keyslot to be at a known
                // number, so the copy made for the duress slot can have this one
                // removed by number.
                .args(["--key-slot", "0"])
                .arg("--batch-mode")
                .arg(device)
                // The passphrase, on stdin and never in argv. Spelled as the flag rather
                // than as luksFormat's positional `<key file>`, which means the same
                // thing, so that this reads the same as `luks_open` and
                // `luks_test_passphrase` below -- where the spelling is not a matter of
                // taste. See the note on `luks_test_passphrase`.
                .args(["--key-file", "-"])
                .with_stdin_secret(passphrase.to_vec()),
        )?;
        Ok(())
    }

    /// Check a passphrase against a detached header without mapping a device.
    ///
    /// Works unprivileged and without device-mapper, which is what lets the test suite
    /// verify unlocking in a container.
    ///
    /// # Why `--key-file -` and not a bare `-`
    ///
    /// cryptsetup has two ways of taking a secret on stdin, and they do not read the
    /// same bytes. A key file -- `--key-file -`, or luksFormat's positional `<key
    /// file>` -- is read to end of file, every byte of it. A *passphrase* -- which is
    /// what `open` takes when given no key file, and what a bare trailing `-` used to
    /// be here -- is read up to the first newline, as if typed at a prompt. So a
    /// container formatted from bytes with a line break in them, which luksFormat took
    /// whole, could never be opened by the same bytes through this function: cryptsetup
    /// saw the first line and nothing after it.
    ///
    /// Measured with cryptsetup 2.7.0 against a 16 MiB header file and a 48 MiB data
    /// file, formatting from `printf 'first line\nsecond line'` with the arguments
    /// `luks_format` passes:
    ///
    /// ```text
    /// cryptsetup open --header hdr --test-passphrase data -               -> exit 2
    ///   No key available with this passphrase.
    /// cryptsetup open --header hdr --test-passphrase data --key-file -    -> exit 0
    /// ```
    ///
    /// The installer refuses a passphrase with a line break in it at its own boundary,
    /// so nothing it provisions can reach this. The command-line tool reads one line
    /// per passphrase. But the layers have to agree about what the bytes mean regardless
    /// of who calls them, and the one that formats and the one that opens read them
    /// differently. Both now read to end of file, which is what the bytes handed in
    /// are: a passphrase is `&[u8]`, not a line. The static helper that opens at boot
    /// (`oubliette_unlock::device`) makes the same change for the same reason;
    /// `oubliette-sys`'s own interop test formats with such bytes through `luks_format`
    /// and opens them through here, against the real binary.
    pub fn luks_test_passphrase(
        &mut self,
        header: &Path,
        device: &Path,
        passphrase: &[u8],
    ) -> Result<bool, SysError> {
        let inv = Invocation::new("cryptsetup", "verify a passphrase against a LUKS2 header")
            .arg("open")
            .arg("--header")
            .arg(header)
            .arg("--test-passphrase")
            .arg(device)
            .args(["--key-file", "-"])
            .with_stdin_secret(passphrase.to_vec());
        let out = self.runner.run(inv)?;
        Ok(out.success())
    }

    /// Map a LUKS2 container to `/dev/mapper/<name>`.
    pub fn luks_open(
        &mut self,
        header: &Path,
        device: &Path,
        mapper_name: &str,
        passphrase: &[u8],
        read_only: bool,
    ) -> Result<PathBuf, SysError> {
        let mut inv = Invocation::new("cryptsetup", format!("unlock container as {mapper_name}"))
            .arg("open")
            .arg("--header")
            .arg(header)
            .arg(device)
            .arg(mapper_name);
        if read_only {
            // `--readonly`, one word. losetup spells the same idea `--read-only` and
            // this code used that spelling for both, so cryptsetup rejected the option
            // and printed its usage: every read-only unlock failed, including the one a
            // read-only container role asks for. The two tools genuinely differ --
            // `losetup --help` says `-r, --read-only`, `cryptsetup --help` says
            // `-r, --readonly` -- so this is not a typo to tidy up later.
            inv = inv.arg("--readonly");
        }
        // As a key file, read to end of file, and not as a bare `-`, which cryptsetup
        // reads as a passphrase up to the first newline: see `luks_test_passphrase`.
        self.checked(
            inv.args(["--key-file", "-"])
                .with_stdin_secret(passphrase.to_vec()),
        )?;
        Ok(PathBuf::from(format!("/dev/mapper/{mapper_name}")))
    }

    /// Tear down a mapped container.
    ///
    /// Retries a close that cryptsetup reports busy for up to [`CLOSE_WAIT`], because
    /// the moment this is called is the moment udev is most likely to hold the mapping
    /// open. Provisioning closes a container right after `mkfs` wrote a filesystem
    /// into it and an unmount released it; both are a close-after-write on the device
    /// node, which systemd's block rules watch with inotify, and each one makes udev
    /// synthesize a change event and run its probes -- `blkid` among them -- against
    /// the mapping, holding it open while they run. `cryptsetup close` tries the
    /// removal once: with the device open it fails with "Device NAME is still in use."
    /// and exit status 5, and provisioning failed with it, after the fill and the
    /// formats. On a desk the probes take milliseconds and the window is never hit; on
    /// a two-processor machine without hardware virtualization, running the installer's
    /// own browser beside udev, it is wide.
    ///
    /// Polling, not `udevadm settle`. A settle was tried first and cannot work here:
    /// provisioning holds the whole-disk claim, udevd requeues every event it cannot
    /// lock the disk for, and a queue with requeued events never drains, so the settle
    /// only ever spent its timeout. Device-mapper events are not subject to that lock
    /// -- udevd skips it for `dm-*` -- so the probe that makes a close busy does
    /// finish, and a retry every 200 ms sees it finish. Any other failure -- no such
    /// mapping, a wrong name -- is returned at once, because waiting cannot change it.
    /// A dry run records one close and never sleeps.
    pub fn luks_close(&mut self, mapper_name: &str) -> Result<(), SysError> {
        self.luks_close_within(mapper_name, CLOSE_WAIT)
    }

    /// [`Sys::luks_close`] with the retry bound as a parameter, for tests that should
    /// not spend ten seconds proving a close gives up.
    fn luks_close_within(
        &mut self,
        mapper_name: &str,
        wait: std::time::Duration,
    ) -> Result<(), SysError> {
        let started = std::time::Instant::now();
        loop {
            let attempt = self.checked(
                Invocation::new("cryptsetup", format!("close {mapper_name}"))
                    .arg("close")
                    .arg(mapper_name),
            );
            match attempt {
                Ok(_) => return Ok(()),
                Err(e) if close_was_busy(&e) && started.elapsed() < wait => {
                    std::thread::sleep(CLOSE_RETRY);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Read a filesystem's UUID.
    ///
    /// Needed because the whole boot chain locates the payload partition by UUID
    /// rather than by device number: the stick is a different device on every machine,
    /// and dracut's `iso-scan` searches `/dev/disk/by-uuid/*` and nothing else. The
    /// UUID is generated by `mkfs`, so it has to be read back after formatting.
    pub fn fs_uuid(&mut self, device: &Path) -> Result<String, SysError> {
        let live = self.runner.is_live();
        let out = self.checked(
            Invocation::new(
                "blkid",
                format!("read the filesystem UUID of {}", device.display()),
            )
            .args(["-s", "UUID", "-o", "value"])
            .arg(device),
        )?;
        if !live {
            return Ok("DRYR-UNUU".to_string());
        }
        let uuid = out.stdout.trim().to_string();
        if uuid.is_empty() {
            return Err(SysError::Parse {
                program: "blkid".into(),
                detail: format!(
                    "no UUID reported for {}; the filesystem may not have been created yet",
                    device.display()
                ),
            });
        }
        Ok(uuid)
    }

    /// Build a GRUB EFI binary from the host's GRUB modules.
    ///
    /// `grub-mkimage` links an EFI application out of the `.mod` files GRUB ships as
    /// build output, so the bootloader is produced from source on the machine doing the
    /// provisioning. Nothing prebuilt is carried in this repository, which is the whole
    /// point — see `docs/OPENNESS.md`.
    ///
    /// `prefix` is compiled into the image as the directory it will look for
    /// `grub.cfg` in, relative to the partition it was loaded from.
    pub fn grub_mkimage(
        &mut self,
        output: &Path,
        prefix: &str,
        modules: &[&str],
    ) -> Result<(), SysError> {
        self.checked(
            Invocation::new(
                "grub-mkimage",
                "build the GRUB EFI binary from source modules",
            )
            .args(["-O", "x86_64-efi"])
            .arg("-p")
            .arg(prefix)
            .arg("-o")
            .arg(output)
            .args(modules.iter().copied()),
        )?;
        Ok(())
    }

    /// The GRUB modules the generated menu needs.
    ///
    /// Kept explicit rather than using `grub-install`'s defaults, so the image carries
    /// what the boot recipes actually use and the list can be read. `exfat` and
    /// `iso9660` are the ones a stick like this fails without: the payload filesystem
    /// and the loopback-mounted images respectively.
    pub fn grub_modules() -> &'static [&'static str] {
        &[
            "part_gpt",
            "part_msdos",
            "fat",
            "exfat",
            "iso9660",
            "loopback",
            // For the verification entry's `hashsum --check`. Compiled in rather
            // than loaded: grub-mkimage produces a monolithic image, so a module
            // the config insmods has to already be inside it.
            "hashsum",
            "crypto",
            // And the digest itself, which `hashsum` does not pull in. `hashsum`
            // resolves `--hash sha256` through `grub_crypto_lookup_md_by_name`, which
            // finds nothing unless this module is registered, and the autoload hook
            // can only read it from `$prefix/crypto.lst` plus a `.mod` file on the
            // ESP -- and `boot::install` copies no `.mod` files there at all. So the
            // one feature offered for a stick that has been out of its owner's hands
            // printed "error: unknown hash." and then announced tampering, on every
            // intact stick, every time. `moddep.lst` says `hashsum: crypto extcmd
            // normal`, so the closure does not reach it; `crypto.lst` says
            // `SHA256: gcry_sha256`. Confirmed by building with this list and without
            // it: the name `gcry_sha256` is absent from the image until it is named
            // here.
            "gcry_sha256",
            // `fwsetup`, for the firmware-settings entry, which the generator emits
            // with no `insmod` at all. `command.lst` says `fwsetup: efifwsetup`, so
            // that entry was dead too -- "can't find command `fwsetup'" -- which is
            // cosmetic next to the integrity check but the same mistake.
            "efifwsetup",
            "linux",
            "chain",
            "search",
            "search_fs_uuid",
            "search_label",
            "normal",
            "configfile",
            "echo",
            "test",
            "sleep",
            "halt",
            "reboot",
            "all_video",
            "gfxterm",
            "videoinfo",
            "cat",
            "ls",
            "minicmd",
            "read",
            "regexp",
            "probe",
        ]
    }

    /// Create directories on a FAT filesystem image without mounting it.
    ///
    /// mtools writes FAT directly, which avoids needing a mount — and therefore avoids
    /// needing a kernel vfat driver and a privileged mount on the provisioning host.
    /// Directories that already exist are not an error.
    pub fn fat_mkdir(&mut self, image: &Path, dirs: &[&str]) -> Result<(), SysError> {
        for dir in dirs {
            let inv = Invocation::new("mmd", format!("create {dir} on the ESP"))
                .arg("-i")
                .arg(image)
                .arg(format!("::{dir}"));
            // An existing directory is the expected case on re-provisioning.
            let _ = self.runner.run(inv)?;
        }
        Ok(())
    }

    /// Copy a file onto a FAT filesystem image without mounting it.
    pub fn fat_copy(&mut self, image: &Path, source: &Path, dest: &str) -> Result<(), SysError> {
        self.checked(
            Invocation::new(
                "mcopy",
                format!("copy {} to {dest} on the ESP", source.display()),
            )
            // Overwrite without prompting: provisioning is not interactive.
            .arg("-o")
            .arg("-i")
            .arg(image)
            .arg(source)
            .arg(format!("::{dest}")),
        )?;
        Ok(())
    }

    /// Read a file off a FAT filesystem image without mounting it.
    ///
    /// The reading counterpart of [`Self::fat_copy`], through `mtype`, so that asking
    /// what an ESP carries needs no FAT driver and no privileged mount either. A failure
    /// to read is an answer rather than an error, because "is the file there" is the
    /// question callers ask; what mtools said comes back with it, so the caller's
    /// message can carry the diagnosis that applies. Measured with mtools 4.0.43:
    ///
    /// ```text
    /// mtype -i /dev/sdx1 ::/EFI/oubliette/boot.conf     (no such device)
    ///   Can't open /dev/sdx1: No such file or directory
    ///   Cannot initialize '::'
    /// mtype -i esp.img ::/EFI/oubliette/boot.conf       (FAT, file absent)
    ///   mtype: File "::/EFI/oubliette/boot.conf" not found
    /// mtype -i ext4.img ::/EFI/oubliette/boot.conf      (not FAT at all)
    ///   init :: non DOS media
    ///   Cannot initialize '::'
    /// ```
    ///
    /// A dry run reports the file as present and empty. It cannot see the medium, and a
    /// dry run must not refuse on account of something it did not look at; the same
    /// reasoning gives [`Self::fs_uuid`] its placeholder.
    pub fn fat_read(&mut self, image: &Path, path: &str) -> Result<FatRead, SysError> {
        let live = self.runner.is_live();
        let out = self.runner.run(
            Invocation::new("mtype", format!("read {path} off the ESP"))
                .arg("-i")
                .arg(image)
                .arg(format!("::{path}")),
        )?;
        if !live {
            return Ok(FatRead::Found(String::new()));
        }
        if out.success() {
            return Ok(FatRead::Found(out.stdout));
        }
        // On one line, because it is quoted inside a sentence: for a device that is not
        // there mtools says "Can't open /dev/sdx1: No such file or directory" and then
        // "Cannot initialize '::'" on a line of its own.
        let said = out
            .stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        Ok(FatRead::Missing(if said.is_empty() {
            format!("mtype {}", exit_status(out.code))
        } else {
            said
        }))
    }

    /// Flush buffers to the device.
    pub fn sync(&mut self) -> Result<(), SysError> {
        self.checked(Invocation::new("sync", "flush writes to the device"))?;
        Ok(())
    }

    /// Read the filesystem type of `device`, e.g. `exfat` or `vfat`.
    ///
    /// Returns an empty string when blkid reports nothing, which is the normal answer
    /// for an unformatted partition rather than an error. Callers that are searching
    /// for a particular filesystem want to skip those, not stop at them.
    pub fn fs_type(&mut self, device: &Path) -> Result<String, SysError> {
        let live = self.runner.is_live();
        let out = self.runner.run(
            Invocation::new(
                "blkid",
                format!("read the filesystem type of {}", device.display()),
            )
            .args(["-s", "TYPE", "-o", "value"])
            .arg(device),
        )?;
        if !live {
            return Ok(String::new());
        }
        // blkid exits non-zero for a device it cannot identify. That is a legitimate
        // answer here, so the exit status is not checked and the empty output speaks
        // for itself.
        Ok(out.stdout.trim().to_string())
    }

    /// Free bytes on the filesystem holding `dir`.
    ///
    /// Read with `df` rather than `statvfs`, because the workspace denies `unsafe` and
    /// the standard library offers no safe route to it. `-P -k` is the POSIX output: a
    /// header line, then a row whose fourth field is the available space in 1024-byte
    /// blocks.
    ///
    /// A dry run reports [`u64::MAX`], so a caller checking against a total never
    /// refuses on a run that is not going to write anything.
    pub fn free_bytes(&mut self, dir: &Path) -> Result<u64, SysError> {
        if !self.runner.is_live() {
            return Ok(u64::MAX);
        }
        let out = self.checked(
            Invocation::new("df", format!("read the free space on {}", dir.display()))
                .args(["-P", "-k"])
                .arg(dir),
        )?;
        let blocks = out
            .stdout
            .lines()
            .nth(1)
            .and_then(|row| row.split_whitespace().nth(3))
            .and_then(|field| field.parse::<u64>().ok())
            .ok_or_else(|| SysError::Parse {
                program: "df".to_string(),
                detail: format!(
                    "no available-blocks field in the output for {}: {:?}",
                    dir.display(),
                    out.stdout
                ),
            })?;
        Ok(blocks.saturating_mul(1024))
    }

    /// Download `url` to `dest`.
    ///
    /// Through `curl` rather than a Rust HTTP client, which is a deliberate trade: a
    /// TLS stack and an async runtime would be the largest dependency in the tree by
    /// a wide margin, and this is the one place in the project that needs them. The
    /// flags are the point of the method:
    ///
    /// - `--proto =https` and `--proto-redir =https` confine both the request and any
    ///   redirect to HTTPS, so a catalog entry cannot be downgraded to plain HTTP
    ///   by a redirect.
    /// - `--tlsv1.2` sets a floor on the protocol version.
    /// - `--fail` makes an HTTP error status a non-zero exit rather than a saved
    ///   error page, which would otherwise fail the digest check with a confusing
    ///   message.
    /// - `--location` follows redirects, which mirrors and release-asset URLs need.
    /// - `--connect-timeout` and `--speed-limit`/`--speed-time` bound a *stall*
    ///   without bounding a slow transfer. There was no bound at all, and curl has no
    ///   default one: a mirror that completes the TLS handshake and then stops sending
    ///   -- a flaky uplink, a captive portal blackholing the flow, a hung CDN edge --
    ///   left curl blocked on read for as long as the machine stayed up. `--retry`
    ///   cannot help, because a stall curl is still waiting on is not a failure it can
    ///   see. The install thread parks inside this call, there is no cancel, and the
    ///   last thing on screen is `downloading <name> (3.2 GiB)` with no bar, so the
    ///   operator cannot tell it from a slow download and the only way out is a reboot.
    ///   `--max-time` would be the wrong flag: a legitimate multi-gigabyte image over a
    ///   slow link must not be cut off. A floor on throughput over a window is the
    ///   right shape, and it makes the failure one `--retry` can act on and
    ///   `fetch_image` can report.
    ///
    /// The digest is checked by the caller afterwards. That is the real defense: these
    /// flags stop an *active* attacker downgrading the transport, and the recorded
    /// SHA-256 stops a hostile mirror regardless of transport.
    pub fn fetch(&mut self, url: &str, dest: &Path) -> Result<(), SysError> {
        self.checked(
            Invocation::new("curl", format!("download {url}"))
                .args([
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--tlsv1.2",
                    "--fail",
                    "--location",
                    // 30s to get connected, then at least 1 KiB/s averaged over a
                    // minute. Far below anything that would finish an image download in
                    // a usable time, and far above a transfer that has actually stopped.
                    "--connect-timeout",
                    "30",
                    "--speed-limit",
                    "1024",
                    "--speed-time",
                    "60",
                    "--silent",
                    "--show-error",
                    "--retry",
                    "3",
                    "--retry-connrefused",
                    "--output",
                ])
                .arg(dest)
                // `--url`, not a bare positional. curl reads an argument beginning with
                // a dash as an option wherever it appears, so a URL of `-O` was
                // consumed as curl's own `-O`:
                //
                //   curl ... --output /dev/null -O
                //     -> "curl: (2) no URL specified"
                //   curl ... --output /dev/null --url -O
                //     -> treated as a URL, as it should be
                //
                // `--proto =https` does not help: it constrains the protocol of a URL
                // curl has actually parsed as one.
                .args(["--url", url]),
        )?;
        Ok(())
    }

    /// Mount `device` at `mountpoint`.
    ///
    /// Used only by the graphical installer, which runs from a live image with a full
    /// kernel and is already root. The command-line tool deliberately writes the ESP
    /// with mtools instead, so that provisioning needs no mount and no FAT driver on
    /// whatever host it runs on; but copying multi-gigabyte images onto the exFAT
    /// payload has no mount-free equivalent, so the installer mounts it.
    pub fn mount(
        &mut self,
        device: &Path,
        mountpoint: &Path,
        fstype: &str,
    ) -> Result<(), SysError> {
        self.checked(
            Invocation::new(
                "mount",
                format!("mount {} at {}", device.display(), mountpoint.display()),
            )
            .args(["-t", fstype])
            // nodev/nosuid/noexec: the payload holds downloaded images and nothing
            // that should ever be executed or honored as a device node.
            .args(["-o", "nodev,nosuid,noexec"])
            .arg(device)
            .arg(mountpoint),
        )?;
        Ok(())
    }

    /// Unmount `mountpoint`, flushing first.
    pub fn unmount(&mut self, mountpoint: &Path) -> Result<(), SysError> {
        self.sync()?;
        self.checked(
            Invocation::new("umount", format!("unmount {}", mountpoint.display())).arg(mountpoint),
        )?;
        Ok(())
    }
}

/// How a child ended, in words.
///
/// `SysError::Failed` printed its `Option<i32>` with `{:?}`, so a user whose
/// `cryptsetup` had just refused them read "cryptsetup exited with Some(1)", and one
/// whose child was killed read "exited with None" -- a Rust type's debug form, in the
/// one line of the whole run they were going to read closely.
fn exit_status(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("exited with status {code}"),
        None => "was killed by a signal before it could exit".to_string(),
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
    use oubliette_layout::{plan, LayoutRequest};

    /// Answers invocations from a script, one entry per call in order, and keeps what
    /// it was asked, so a test can both drive a retry and read the sequence back.
    struct Scripted {
        answers: std::collections::VecDeque<(Option<i32>, &'static str)>,
        asked: Vec<String>,
    }

    impl Scripted {
        fn new(answers: &[(Option<i32>, &'static str)]) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                asked: Vec::new(),
            }
        }
    }

    impl Runner for Scripted {
        fn run(&mut self, inv: Invocation) -> Result<Output, SysError> {
            let mut line = inv.program.clone();
            for a in &inv.args {
                line.push(' ');
                line.push_str(&a.to_string_lossy());
            }
            self.asked.push(line);
            let (code, stderr) = self
                .answers
                .pop_front()
                .unwrap_or_else(|| panic!("no scripted answer left for: {}", inv.program));
            Ok(Output {
                code,
                stdout: String::new(),
                stderr: stderr.to_string(),
            })
        }

        fn is_live(&self) -> bool {
            true
        }
    }

    const STILL_IN_USE: &str = "Device oubliette-furnish is still in use.\n";

    #[test]
    fn a_busy_close_is_retried_until_the_mapping_is_free() {
        /* udev's probe of a mapping that was just written to holds it open for a
         * moment, and `cryptsetup close` in that moment says "still in use" and exits
         * 5. The close is retried until it goes through. Mutation: with the retry loop
         * reduced to one attempt, the first answer is returned as the error and this
         * fails on `expect`.
         */
        let mut sys = Sys::new(Scripted::new(&[
            (Some(5), STILL_IN_USE), // first close: udev still there
            (Some(5), STILL_IN_USE), // second close: still
            (Some(0), ""),           // third close: free
        ]));
        sys.luks_close("oubliette-furnish")
            .expect("a close that becomes possible within the wait must succeed");
        assert_eq!(
            sys.runner().asked,
            vec![
                "cryptsetup close oubliette-furnish",
                "cryptsetup close oubliette-furnish",
                "cryptsetup close oubliette-furnish",
            ]
        );
    }

    #[test]
    fn a_close_that_stays_busy_gives_up_after_the_wait_with_the_busy_error() {
        // A mount nobody released is busy for good, and the caller must hear that
        // rather than wait forever. The bound is passed in so this does not take ten
        // seconds; what it proves is that the loop ends and returns the busy error.
        let answers: Vec<(Option<i32>, &'static str)> =
            std::iter::repeat_n((Some(5), STILL_IN_USE), 64).collect();
        let mut sys = Sys::new(Scripted::new(&answers));
        let started = std::time::Instant::now();
        let err = sys
            .luks_close_within("oubliette-furnish", std::time::Duration::from_millis(450))
            .expect_err("a mapping that stays busy must be reported busy");
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(450),
            "gave up before the wait was over"
        );
        let closes = sys
            .runner()
            .asked
            .iter()
            .filter(|l| l.starts_with("cryptsetup close"))
            .count();
        assert!(
            closes >= 2,
            "a busy close was not retried at all: {closes} attempt(s)"
        );
        assert!(
            matches!(&err, SysError::Failed { code: Some(5), .. }),
            "the error returned is not the busy one: {err}"
        );
    }

    #[test]
    fn a_close_that_fails_for_another_reason_is_not_retried() {
        // "No such device" does not get better with time, and retrying it would spend
        // ten seconds telling the operator nothing new.
        let mut sys = Sys::new(Scripted::new(&[
            (Some(4), "Device oubliette-furnish is not active.\n"),
            (Some(0), ""), // must never be consumed
        ]));
        let err = sys
            .luks_close("oubliette-furnish")
            .expect_err("an inactive mapping is an error");
        assert!(
            matches!(&err, SysError::Failed { code: Some(4), .. }),
            "{err}"
        );
        assert_eq!(sys.runner().asked.len(), 1, "{:?}", sys.runner().asked);
    }

    #[test]
    fn a_close_waits_on_no_udev_settle() {
        /* The whole-disk claim provisioning holds keeps udevd from processing the
         * disk's events, and a settle waits for a queue that cannot drain, so a
         * settle before the close only ever spent its timeout -- ten seconds per
         * container, per run. The retry is what covers udev's probe of the mapping.
         * Mutation: putting the settle back makes `udevadm` the first thing asked. */
        let mut sys = Sys::new(Scripted::new(&[(Some(0), "")]));
        sys.luks_close("oubliette-furnish")
            .expect("a free mapping closes");
        assert_eq!(
            sys.runner().asked,
            vec!["cryptsetup close oubliette-furnish"]
        );
    }

    #[test]
    fn the_partition_table_reread_is_partx_alone_and_waits_on_nobody() {
        /* `partprobe` runs `udevadm settle` itself, with no timeout, and a settle under
         * the whole-disk claim waits udevadm's full two minutes for a queue that cannot
         * drain -- which every provisioning run paid, measured at two of the four and
         * a half minutes a one-gigabyte test stick took on GitHub's runner. And
         * `blockdev --rereadpt`, tried next, is refused on a loop device attached
         * without partition scanning, which is how the payload suite attaches its
         * disk. So the re-read is partx's two BLKPG passes, delete then add, and
         * nothing here asks udev for anything; the caller's sysfs poll is the wait.
         * Mutation: the old pair back in place, or blockdev, fails on the assertion. */
        let mut sys = dry();
        sys.reread_partition_table(Path::new("/dev/sdx"))
            .expect("dry run");
        let lines: Vec<String> = sys
            .runner()
            .recorded
            .iter()
            .map(Invocation::redacted)
            .collect();
        assert_eq!(
            lines,
            vec!["partx --delete --nr 1-128 /dev/sdx", "partx --add /dev/sdx",]
        );
    }

    #[test]
    fn a_failed_command_reports_its_exit_in_words_not_in_debug_form() {
        let failed = |code| {
            SysError::Failed {
                program: "cryptsetup".into(),
                purpose: "formatting the vault".into(),
                code,
                stderr: "Device busy".into(),
            }
            .to_string()
        };
        let one = failed(Some(1));
        assert!(one.contains("cryptsetup exited with status 1"), "{one}");
        assert!(!one.contains("Some("), "{one}");
        let killed = failed(None);
        assert!(
            killed.contains("cryptsetup was killed by a signal"),
            "{killed}"
        );
        assert!(!killed.contains("None"), "{killed}");
        // And the child's own account still follows, whichever way it ended.
        assert!(one.contains("Device busy") && killed.contains("Device busy"));
    }

    fn dry() -> Sys<DryRun> {
        Sys::new(DryRun::default())
    }

    #[test]
    fn a_download_is_bounded_against_a_stall_but_not_against_being_slow() {
        /* curl has no default transfer timeout, and this had none either, so a mirror
         * that completed the handshake and then stopped sending left it blocked on read
         * for as long as the machine stayed up. `--retry` cannot help: a stall curl is
         * still waiting on is not a failure it can see. The install thread parks in
         * this call, there is no cancel, and the last thing on screen is "downloading
         * <name> (3.2 GiB)" with no progress bar -- indistinguishable from a slow
         * download, forever.
         *
         * The shape of the bound is the point, so it is what gets asserted. `--max-time`
         * would cut off a legitimate multi-gigabyte image over a slow link; a floor on
         * throughput over a window does not.
         */
        let mut sys = dry();
        sys.fetch("https://example.invalid/x.iso", Path::new("/tmp/x.iso"))
            .expect("dry run");
        let line = sys.runner().recorded[0].redacted();
        for flag in ["--connect-timeout", "--speed-limit", "--speed-time"] {
            assert!(
                line.contains(flag),
                "the download has no {flag}, so a stalled mirror is unbounded: {line}"
            );
        }
        assert!(
            !line.contains("--max-time"),
            "--max-time bounds the whole transfer, which cuts off a large image on a \
             slow link: {line}"
        );
    }

    #[test]
    fn a_child_that_exits_before_reading_the_passphrase_reports_its_own_error() {
        // `false` with a large secret: it exits immediately, so the write gets EPIPE.
        // That used to be reported as "writing passphrase to ...: broken pipe", which
        // in the real case -- cryptsetup rejecting an option or a header -- replaces
        // the message that says what was wrong. And the early return dropped the
        // `Child` without waiting, which in Rust leaves it a zombie.
        //
        // Big enough that the write cannot fit in the pipe buffer and complete before
        // the child is gone; 64 KiB is past the default 64 KiB pipe capacity on Linux
        // either way.
        let mut live = Live;
        let inv = Invocation::new("false", "fail without reading stdin")
            .with_stdin_secret(vec![b'x'; 256 * 1024]);
        let err = live.run(inv).expect_err("`false` cannot succeed");
        match err {
            // What this asserts is the shape, not the platform's timing: either the
            // write failed and the child's own non-zero exit is what gets reported, or
            // the write landed in the pipe buffer and the ordinary path reports the
            // same exit. Never our EPIPE on top of the child's failure.
            SysError::Failed { program, code, .. } => {
                assert_eq!(program, "false");
                assert_eq!(code, Some(1));
            }
            SysError::Io { context, .. } => {
                panic!("reported our own error instead of the child's: {context}")
            }
            other => panic!("unexpected: {other}"),
        }
    }

    #[test]
    fn the_stdin_copy_of_a_passphrase_is_scrubbed_when_it_is_dropped() {
        // Every hand-off to a command copies the passphrase out of the `Zeroizing`
        // the caller keeps it in, and that copy was a plain `Vec` -- freed by the
        // allocator with the passphrase still in it. `DryRun` made it worse by
        // recording the whole `Invocation` and holding it until the runner was
        // dropped, so a `--dry-run` provisioning kept one plaintext copy of every
        // container passphrase in the heap for the life of the process.
        let inv = Invocation::new("cryptsetup", "format").with_stdin_secret(b"a real one".to_vec());
        // The wrapper, not the bytes: observing the scrub after the drop would mean
        // reading memory the allocator has taken back. What this pins is that the copy
        // is held in something that scrubs, rather than in a bare `Vec`.
        let mut copy = match &inv.secret {
            Secret::Stdin(bytes) => bytes.clone(),
            Secret::None => zeroize::Zeroizing::new(Vec::new()),
        };
        assert_eq!(copy.as_slice(), b"a real one", "the secret did not attach");
        zeroize::Zeroize::zeroize(&mut *copy);
        assert!(copy.iter().all(|b| *b == 0));

        // And it is still never rendered, in a redacted line or in Debug.
        assert_eq!(
            inv.redacted(),
            "cryptsetup  # passphrase on stdin",
            "the passphrase must not appear in a loggable line"
        );
        assert!(!format!("{inv:?}").contains("a real one"), "{inv:?}");
    }

    #[test]
    fn a_passphrase_never_reaches_argv() {
        // The property that matters: /proc/<pid>/cmdline must not contain the secret.
        let mut sys = dry();
        sys.luks_format(
            Path::new("/tmp/h"),
            Path::new("/dev/loop0"),
            b"super-secret-passphrase",
            65536,
            4,
            4,
        )
        .expect("dry run");
        let rec = &sys.runner().recorded[0];
        for a in &rec.args {
            assert!(
                !a.to_string_lossy().contains("super-secret"),
                "passphrase leaked into argv: {a:?}"
            );
        }
        assert!(
            matches!(rec.secret, Secret::Stdin(_)),
            "passphrase should go to stdin"
        );
        assert!(
            !rec.redacted().contains("super-secret"),
            "passphrase leaked into the log line"
        );
        assert!(rec.redacted().contains("passphrase on stdin"));
    }

    #[test]
    fn a_zero_length_partition_is_refused_rather_than_sent_to_sgdisk() {
        // `--new=N:start:+0` is not "a partition of no size" to sgdisk, it is "extend to
        // the end of the disk". So a planned partition with no length would quietly take
        // every byte after its start, including the space the next partition was going
        // to occupy. Nothing in oubliette_layout emits one; this is the last thing
        // between a layout and a destructive command.
        let layout = plan(&LayoutRequest::new(32 * 1024 * 1024 * 1024)).expect("plan");
        let mut part = layout.payload().clone();
        part.bytes = 0;

        let mut sys = dry();
        let err = sys
            .create_partition(Path::new("/dev/sdx"), &part, 512)
            .expect_err("a zero-length partition must be refused");
        assert!(
            matches!(err, SysError::ZeroLengthPartition { .. }),
            "{err:?}"
        );
        assert!(
            sys.runner().recorded.is_empty(),
            "sgdisk was run anyway: {:?}",
            sys.runner().recorded
        );
        // The message has to name the consequence, because "+0" looks harmless.
        let text = err.to_string();
        assert!(text.contains("end of the disk"), "{text}");

        // The positive control: the same partition with its real size is still created.
        let mut sys = dry();
        sys.create_partition(Path::new("/dev/sdx"), layout.payload(), 512)
            .expect("a real partition is created");
        assert_eq!(sys.runner().recorded.len(), 1);
    }

    #[test]
    fn secret_debug_never_prints_bytes() {
        // Debug output ends up in panic messages and test failures.
        let s = Secret::Stdin(zeroize::Zeroizing::new(b"hunter2".to_vec()));
        let shown = format!("{s:?}");
        assert!(
            !shown.contains("hunter2"),
            "Debug leaked the secret: {shown}"
        );
        assert!(shown.contains("redacted"));
        assert_eq!(format!("{:?}", Secret::None), "Secret::None");
    }

    #[test]
    fn loop_attach_passes_both_offset_and_sizelimit() {
        // Omitting --sizelimit is the bug that would let one container overwrite the
        // next, and it is invisible until data is lost. Assert it directly.
        let mut sys = dry();
        sys.loop_attach(
            Path::new("/dev/sdx4"),
            16 * 1024 * 1024,
            64 * 1024 * 1024,
            false,
        )
        .expect("dry run");
        let line = sys.runner().recorded[0].redacted();
        assert!(line.contains("--offset 16777216"), "{line}");
        assert!(line.contains("--sizelimit 67108864"), "{line}");
        assert!(!line.contains("--read-only"), "{line}");
    }

    #[test]
    fn read_only_attachment_is_requested_when_asked() {
        let mut sys = dry();
        sys.loop_attach(Path::new("/dev/sdx4"), 0, 1024, true)
            .expect("dry run");
        // losetup: hyphenated.
        assert!(sys.runner().recorded[0].redacted().contains("--read-only"));

        let mut sys = dry();
        sys.luks_open(
            Path::new("/tmp/h"),
            Path::new("/dev/loop0"),
            "oubliette-ro",
            b"p",
            true,
        )
        .expect("dry run");
        // cryptsetup: one word. This assertion used to read "--read-only" and so
        // confirmed the bug instead of catching it -- cryptsetup rejects that spelling
        // and prints its usage, which the dry runner never sees because it does not run
        // the command. Asserted exactly, not with contains("readonly"), because
        // "--read-only" contains neither "--readonly" nor the reverse and the point is
        // to pin the one cryptsetup accepts.
        let line = sys.runner().recorded[0].redacted();
        assert!(line.contains("--readonly"), "{line}");
        assert!(!line.contains("--read-only"), "{line}");
    }

    #[test]
    fn every_passphrase_cryptsetup_is_handed_is_a_key_file_read_to_the_end() {
        // cryptsetup reads a key file (`--key-file -`, or luksFormat's positional one)
        // to end of file, and a passphrase (a bare `-` on `open`) up to the first
        // newline. `luks_open` and `luks_test_passphrase` passed the bare form while
        // `luks_format` passed a key file, so bytes with a line break in them
        // formatted a container that the same bytes could not open -- measured with
        // cryptsetup 2.7.0, and proven against the binary in
        // tests/cryptsetup_interop.rs. This pins the argument shape on the dry runner,
        // so the four callers cannot drift apart again without a test saying so.
        let mut sys = dry();
        sys.luks_format(
            Path::new("/tmp/h"),
            Path::new("/dev/loop0"),
            b"p",
            65536,
            4,
            1,
        )
        .expect("dry run");
        assert!(sys
            .luks_test_passphrase(Path::new("/tmp/h"), Path::new("/dev/loop0"), b"p")
            .expect("dry run"));
        sys.luks_open(
            Path::new("/tmp/h"),
            Path::new("/dev/loop0"),
            "m",
            b"p",
            false,
        )
        .expect("dry run");
        sys.luks_open(
            Path::new("/tmp/h"),
            Path::new("/dev/loop0"),
            "m",
            b"p",
            true,
        )
        .expect("dry run");
        sys.luks_add_key(
            Path::new("/tmp/h"),
            Path::new("/dev/loop0"),
            b"p",
            Path::new("/tmp/new"),
            65536,
            4,
            1,
        )
        .expect("dry run");
        sys.luks_kill_slot(Path::new("/tmp/h"), Path::new("/dev/loop0"), b"p", 1)
            .expect("dry run");

        let recorded = &sys.runner().recorded;
        assert_eq!(recorded.len(), 6, "{recorded:?}");
        for inv in recorded {
            assert!(
                matches!(inv.secret, Secret::Stdin(_)),
                "{} carries no passphrase on stdin",
                inv.redacted()
            );
            let args: Vec<String> = inv
                .args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let dash = args
                .iter()
                .position(|a| a == "-")
                .unwrap_or_else(|| panic!("{} never names stdin", inv.redacted()));
            assert_eq!(
                args.get(dash.wrapping_sub(1)).map(String::as_str),
                Some("--key-file"),
                "{}: the `-` is positional, so cryptsetup reads the passphrase up to \
                 the first newline instead of to end of file",
                inv.redacted()
            );
            assert_eq!(
                args.iter().filter(|a| *a == "-").count(),
                1,
                "{}: more than one `-`",
                inv.redacted()
            );
        }
    }

    #[test]
    fn a_dry_run_returns_a_placeholder_loop_path_it_cannot_be_mistaken_for() {
        let mut sys = dry();
        let p = sys
            .loop_attach(Path::new("/dev/sdx"), 0, 1, false)
            .expect("dry run");
        assert_eq!(p, PathBuf::from("/dev/loop-dry-run"));
        assert!(
            !Path::new("/dev/loop-dry-run").exists(),
            "placeholder must not be a real device"
        );
    }

    #[test]
    fn fat32_is_forced_explicitly() {
        // Left to choose, mkfs.vfat picks FAT16 on small volumes and firmware is only
        // guaranteed to read FAT32 on a removable ESP.
        let mut sys = dry();
        sys.make_filesystem(Path::new("/dev/sdx1"), Filesystem::Fat32, "OUBL-ESP")
            .expect("dry run");
        let line = sys.runner().recorded[0].redacted();
        assert!(line.starts_with("mkfs.vfat"), "{line}");
        assert!(line.contains("-F 32"), "{line}");
        assert!(line.contains("OUBL-ESP"), "{line}");
    }

    #[test]
    fn no_filesystem_means_no_command() {
        let mut sys = dry();
        sys.make_filesystem(Path::new("/dev/sdx4"), Filesystem::None, "unused")
            .expect("dry run");
        assert!(
            sys.runner().recorded.is_empty(),
            "raw partitions must not be formatted"
        );
    }

    #[test]
    fn partition_creation_converts_bytes_to_sectors() {
        // sgdisk has no byte suffix: a bare number is a sector count. Passing bytes
        // put a 4 MiB offset at sector 4194304 and failed obscurely on a 1 GiB device.
        let layout = plan(&LayoutRequest::new(64 * 1024 * 1024 * 1024)).expect("plan");
        for sector_size in [512u64, 4096] {
            let mut sys = dry();
            for p in &layout.partitions {
                sys.create_partition(Path::new("/dev/sdx"), p, sector_size)
                    .expect("dry run");
            }
            let lines = sys.runner().lines();
            assert_eq!(lines.len(), layout.partitions.len());
            for (line, p) in lines.iter().zip(&layout.partitions) {
                let start = p.start / sector_size;
                let len = p.bytes / sector_size;
                assert!(
                    line.contains(&format!("--new={}:{}:+{}", p.number, start, len)),
                    "sector_size={sector_size}: {line}"
                );
                // Check the --new argument specifically: a type GUID legitimately
                // contains 'B' characters.
                let new_arg = line
                    .split_whitespace()
                    .find(|a| a.starts_with("--new="))
                    .expect("a --new argument");
                assert!(
                    !new_arg.contains('B'),
                    "a byte suffix crept back into {new_arg}"
                );
                assert!(line.contains(&format!("--typecode={}:{}", p.number, p.type_guid)));
            }
        }
    }

    #[test]
    fn a_boundary_that_is_not_a_whole_sector_is_refused() {
        // Better to fail here than to let sgdisk round and misplace everything.
        let part = oubliette_layout::Partition {
            number: 1,
            name: "esp",
            type_guid: oubliette_layout::type_guid::ESP,
            start: 1024 * 1024 + 1,
            bytes: 64 * 1024 * 1024,
            filesystem: Filesystem::Fat32,
        };
        let mut sys = dry();
        let err = sys
            .create_partition(Path::new("/dev/sdx"), &part, 512)
            .expect_err("should refuse");
        assert!(
            matches!(err, SysError::Misaligned { field: "start", .. }),
            "{err:?}"
        );
        assert!(
            sys.runner().recorded.is_empty(),
            "ran sgdisk despite a bad boundary"
        );

        let mut sys = dry();
        let err = sys
            .create_partition(Path::new("/dev/sdx"), &part, 0)
            .expect_err("a zero sector size is nonsense");
        assert!(matches!(err, SysError::Misaligned { .. }), "{err:?}");
    }

    #[test]
    fn luks_format_uses_the_geometry_the_vault_expects() {
        // If these drift apart, headers stop fitting their slots.
        let mut sys = dry();
        sys.luks_format(
            Path::new("/tmp/h"),
            Path::new("/dev/loop0"),
            b"p",
            1048576,
            4,
            4,
        )
        .expect("dry run");
        let line = sys.runner().recorded[0].redacted();
        assert!(line.contains("--cipher aes-xts-plain64"), "{line}");
        // 512 bits of volume key is AES-256 under XTS, which uses two keys. It is also
        // what LUKS2_KEYSLOT_COST is computed from, so this is a geometry assertion as
        // much as a strength one.
        assert!(line.contains("--key-size 512"), "{line}");
        assert!(line.contains("--luks2-metadata-size 16k"), "{line}");
        assert!(line.contains("--luks2-keyslots-size 1536k"), "{line}");
        assert!(line.contains("--pbkdf argon2id"), "{line}");
        assert!(line.contains("--pbkdf-memory 1048576"), "{line}");
        assert!(line.contains("--pbkdf-parallel 4"), "{line}");
        assert!(line.contains("--batch-mode"), "{line}");
    }

    #[test]
    fn an_empty_uuid_is_an_error_rather_than_an_empty_string() {
        // An empty UUID would silently produce a grub.cfg whose `search` finds
        // nothing, which fails at boot on another machine rather than here.
        struct Blank;
        impl Runner for Blank {
            fn run(&mut self, _inv: Invocation) -> Result<Output, SysError> {
                Ok(Output {
                    code: Some(0),
                    stdout: "\n".into(),
                    stderr: String::new(),
                })
            }
            fn is_live(&self) -> bool {
                true
            }
        }
        let mut sys = Sys::new(Blank);
        let err = sys
            .fs_uuid(Path::new("/dev/sdx2"))
            .expect_err("should refuse");
        assert!(matches!(err, SysError::Parse { .. }), "{err:?}");
        assert!(err.to_string().contains("/dev/sdx2"), "{err}");
    }

    #[test]
    fn the_grub_image_is_built_from_source_modules() {
        // The bootloader must be produced on the provisioning machine from GRUB's own
        // modules, never shipped prebuilt in this repository.
        let mut sys = dry();
        sys.grub_mkimage(
            Path::new("/tmp/bootx64.efi"),
            "/EFI/oubliette",
            Sys::<DryRun>::grub_modules(),
        )
        .expect("dry run");
        let line = sys.runner().recorded[0].redacted();
        assert!(line.starts_with("grub-mkimage"), "{line}");
        assert!(line.contains("-O x86_64-efi"), "{line}");
        assert!(line.contains("-p /EFI/oubliette"), "{line}");
        // The two modules a stick like this is useless without.
        assert!(
            line.contains(" exfat"),
            "payload filesystem module missing: {line}"
        );
        assert!(
            line.contains(" iso9660"),
            "loopback image module missing: {line}"
        );
        assert!(line.contains(" loopback"), "{line}");
        assert!(
            line.contains(" search_fs_uuid"),
            "needed to find the payload: {line}"
        );
    }

    #[test]
    fn fat_writes_do_not_require_a_mount() {
        // mtools writes FAT directly, so provisioning needs no vfat driver and no
        // privileged mount on the host.
        let mut sys = dry();
        sys.fat_mkdir(Path::new("/dev/sdx1"), &["/EFI", "/EFI/BOOT"])
            .expect("dry run");
        sys.fat_copy(
            Path::new("/dev/sdx1"),
            Path::new("/tmp/bootx64.efi"),
            "/EFI/BOOT/BOOTX64.EFI",
        )
        .expect("dry run");
        let lines = sys.runner().lines();
        assert!(
            lines[0].starts_with("mmd -i /dev/sdx1 ::/EFI"),
            "{:?}",
            lines[0]
        );
        assert!(lines[1].contains("::/EFI/BOOT"), "{:?}", lines[1]);
        let copy = lines.last().expect("a copy");
        assert!(copy.starts_with("mcopy"), "{copy}");
        // -o so re-provisioning overwrites instead of prompting.
        assert!(copy.contains(" -o "), "{copy}");
        assert!(copy.contains("::/EFI/BOOT/BOOTX64.EFI"), "{copy}");
        assert!(
            !lines.iter().any(|l| l.starts_with("mount")),
            "a mount crept in"
        );
    }

    #[test]
    fn fat_reads_go_through_mtype_and_mount_nothing_either() {
        // The read is what lets `boot-install` ask whether a disk is a provisioned stick
        // before overwriting its first partition. It has to be mtools for the same
        // reason the writes are: the host need not have a FAT driver or a mount.
        let mut sys = dry();
        let found = sys
            .fat_read(Path::new("/dev/sdx1"), "/EFI/oubliette/boot.conf")
            .expect("dry run");
        // A dry run cannot see the medium and must not refuse over it.
        assert_eq!(found, FatRead::Found(String::new()));
        let lines = sys.runner().lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("mtype -i /dev/sdx1 ::/EFI/oubliette/boot.conf"),
            "{}",
            lines[0]
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("mount")),
            "a mount crept in"
        );
    }

    #[test]
    fn a_fat_read_reports_what_mtools_said_rather_than_failing() {
        // Three failures look alike to an exit status and nothing alike to a reader:
        // no such file, not a FAT filesystem, no such device. The caller's refusal
        // quotes mtools, so mtools' words have to come back rather than an error.
        struct Says(&'static str, Option<i32>, &'static str);
        impl Runner for Says {
            fn run(&mut self, _inv: Invocation) -> Result<Output, SysError> {
                Ok(Output {
                    code: self.1,
                    stdout: self.0.into(),
                    stderr: self.2.into(),
                })
            }
            fn is_live(&self) -> bool {
                true
            }
        }
        let mut absent = Sys::new(Says(
            "",
            Some(1),
            "mtype: File \"::/EFI/oubliette/boot.conf\" not found\n",
        ));
        assert_eq!(
            absent
                .fat_read(Path::new("/dev/sdx1"), "/EFI/oubliette/boot.conf")
                .expect("an unreadable file is an answer"),
            FatRead::Missing("mtype: File \"::/EFI/oubliette/boot.conf\" not found".into())
        );
        // Two lines from mtools become one clause, since the caller quotes them inside
        // a sentence.
        let mut gone = Sys::new(Says(
            "",
            Some(1),
            "Can't open /dev/sdx1: No such file or directory\nCannot initialize '::'\n",
        ));
        assert_eq!(
            gone.fat_read(Path::new("/dev/sdx1"), "/x")
                .expect("an unreadable file is an answer"),
            FatRead::Missing(
                "Can't open /dev/sdx1: No such file or directory; Cannot initialize '::'".into()
            )
        );
        let mut silent = Sys::new(Says("", Some(1), ""));
        match silent
            .fat_read(Path::new("/dev/sdx1"), "/x")
            .expect("an unreadable file is an answer")
        {
            FatRead::Missing(said) => assert!(said.contains("status 1"), "{said}"),
            other => panic!("{other:?}"),
        }
        let mut present = Sys::new(Says("OUBLIETTE_PAYLOAD_UUID=1234\n", Some(0), ""));
        assert_eq!(
            present
                .fat_read(Path::new("/dev/sdx1"), "/EFI/oubliette/boot.conf")
                .expect("read"),
            FatRead::Found("OUBLIETTE_PAYLOAD_UUID=1234\n".into())
        );
    }

    #[test]
    fn an_existing_esp_directory_is_not_an_error() {
        // mmd fails on a directory that already exists, which is the normal case when
        // re-provisioning a stick. That must not abort the run.
        struct Failing;
        impl Runner for Failing {
            fn run(&mut self, _inv: Invocation) -> Result<Output, SysError> {
                Ok(Output {
                    code: Some(1),
                    stdout: String::new(),
                    stderr: "mmd: Directory \\EFI exists".into(),
                })
            }
            fn is_live(&self) -> bool {
                true
            }
        }
        let mut sys = Sys::new(Failing);
        sys.fat_mkdir(Path::new("/dev/sdx1"), &["/EFI"])
            .expect("should tolerate an existing dir");
    }

    #[test]
    fn a_failed_command_reports_stderr_so_the_user_need_not_rerun_it() {
        struct Failing;
        impl Runner for Failing {
            fn run(&mut self, _inv: Invocation) -> Result<Output, SysError> {
                Ok(Output {
                    code: Some(1),
                    stdout: String::new(),
                    stderr: "Device /dev/sdx is in use.".into(),
                })
            }
            fn is_live(&self) -> bool {
                true
            }
        }
        let mut sys = Sys::new(Failing);
        let err = sys
            .wipe_partition_table(Path::new("/dev/sdx"))
            .expect_err("should fail");
        let msg = err.to_string();
        assert!(msg.contains("Device /dev/sdx is in use."), "{msg}");
        assert!(msg.contains("sgdisk"), "{msg}");
    }

    #[test]
    fn a_missing_program_says_what_it_was_needed_for() {
        let mut sys = Sys::new(Live);
        let err = sys
            .checked(Invocation::new(
                "oubliette-definitely-not-a-real-program",
                "demonstrate the error path",
            ))
            .expect_err("should fail to spawn");
        let msg = err.to_string();
        assert!(msg.contains("demonstrate the error path"), "{msg}");
    }

    #[test]
    fn test_passphrase_reports_false_rather_than_erroring_on_a_wrong_passphrase() {
        // A wrong passphrase is an answer, not a failure; callers probe with it.
        struct Rejecting;
        impl Runner for Rejecting {
            fn run(&mut self, _inv: Invocation) -> Result<Output, SysError> {
                Ok(Output {
                    code: Some(2),
                    stdout: String::new(),
                    stderr: "No key available with this passphrase.".into(),
                })
            }
            fn is_live(&self) -> bool {
                true
            }
        }
        let mut sys = Sys::new(Rejecting);
        let ok = sys
            .luks_test_passphrase(Path::new("/tmp/h"), Path::new("/dev/loop0"), b"wrong")
            .expect("should not error");
        assert!(!ok);
    }
}
