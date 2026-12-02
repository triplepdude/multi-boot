//! Finding the stick and talking to the kernel, from inside an initramfs.
//!
//! The awkward part is locating the persistence partition. It has no filesystem, so it
//! has no UUID and nothing to search for. What it does have is a fixed position on the
//! same disk as the payload partition, which *does* have a UUID — so the route is:
//! resolve `/dev/disk/by-uuid/<payload>`, walk up to the whole disk, then take the
//! persistence partition by number.
//!
//! That indirection is what makes the stick portable. A recorded device path would be
//! `/dev/sdb3` on one machine and `/dev/sdd3` on the next.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use oubliette_vault::DataExtent;

/// The argument vector for `cryptsetup open` against a detached header.
///
/// Extracted so the read-only flag is asserted on the vector that is actually executed
/// rather than on the source text. `open_container` runs real commands, so there is no
/// dry runner here to record them, and the spelling of this one flag was wrong for the
/// whole life of this file.
///
/// `--readonly`, one word. cryptsetup has no `--read-only`: given it, cryptsetup prints
/// its usage and exits without opening anything, so the read-only role never opened at
/// boot at all. losetup -- used a few lines above it, in the same function -- really
/// does spell the same idea `--read-only`, which is how both came to be written the
/// same way.
///
/// Measured against the installed binary:
///
/// ```text
/// cryptsetup open --header /dev/null /dev/null x --read-only -
///   -> "Usage: cryptsetup [-?VqrvyN] ..."      (never parsed the arguments)
/// cryptsetup open --header /dev/null /dev/null x --readonly -
///   -> "Device /dev/null is not compatible."   (got past option parsing)
/// ```
///
/// `oubliette_sys` was corrected for this and carries the same note. This copy, in the
/// statically linked helper that is the one that actually runs at boot, was missed.
///
/// The passphrase is `--key-file -`, not a bare `-`. Both put it on stdin and never in
/// argv, but cryptsetup reads them differently: a key file is read to end of file, and a
/// bare `-` on `open` is a *passphrase*, read up to the first newline as if typed at a
/// prompt. The container was formatted by `luksFormat`, which takes a key file and so
/// took every byte it was given. A bare `-` here therefore opened only those containers
/// whose passphrase had no line break in it, and the ones that did were silently
/// unopenable with their own bytes. Measured with cryptsetup 2.7.0: a header formatted
/// from `printf 'first line\nsecond line'` answers `open --test-passphrase <dev> -`
/// with "No key available with this passphrase" and `--key-file -` with exit 0.
/// `oubliette_sys::Sys::luks_open` reads the same way, and its interop test proves it
/// against the binary; this is the copy of that decision in the helper that runs at
/// boot, and it has to say the same thing.
fn cryptsetup_open_args(
    header: &Path,
    loop_dev: &str,
    mapper: &str,
    read_only: bool,
) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "open".into(),
        "--header".into(),
        header.as_os_str().to_owned(),
        loop_dev.into(),
        mapper.into(),
    ];
    if read_only {
        args.push("--readonly".into());
    }
    // The passphrase comes from stdin, never argv -- and as a key file, so that every
    // byte written to stdin is the key, as it was when the container was formatted.
    args.push("--key-file".into());
    args.push("-".into());
    args
}

/// Things that can go wrong down here.
#[derive(Debug)]
pub enum DeviceError {
    /// The payload partition was not found by UUID.
    PayloadNotFound(String),
    /// The whole disk could not be derived from a partition path.
    NoParentDisk(String),
    /// The derived persistence partition does not exist.
    PersistenceNotFound(PathBuf),
    /// An IO error.
    Io {
        /// What we were doing.
        what: String,
        /// The error.
        source: std::io::Error,
    },
    /// `cryptsetup` is not available in this initramfs.
    NoCryptsetup,
    /// An external command failed.
    Command {
        /// Program name.
        program: String,
        /// Captured stderr.
        stderr: String,
    },
}

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceError::PayloadNotFound(u) => write!(
                f,
                "no payload partition with filesystem UUID {u}. The stick may not be \
                 plugged in, or its filesystem may be damaged."
            ),
            DeviceError::NoParentDisk(p) => {
                write!(f, "could not work out which disk {p} belongs to")
            }
            DeviceError::PersistenceNotFound(p) => {
                write!(
                    f,
                    "the persistence partition {} does not exist",
                    p.display()
                )
            }
            DeviceError::Io { what, source } => write!(f, "{what}: {source}"),
            DeviceError::NoCryptsetup => write!(
                f,
                "cryptsetup is not available in this initramfs, so the container cannot \
                 be mapped here. Probing the vault and the duress action do not need \
                 it; mapping does, because it means talking to dm-crypt."
            ),
            DeviceError::Command { program, stderr } => {
                write!(f, "{program} failed: {}", stderr.trim())
            }
        }
    }
}

/// Strip a partition suffix to get the whole disk.
///
/// `/dev/sdb3` → `/dev/sdb`, `/dev/nvme0n1p3` → `/dev/nvme0n1`, `/dev/mmcblk0p3` →
/// `/dev/mmcblk0`. The rule is the kernel's: a `p` separates the partition number when
/// the device name already ends in a digit.
pub fn parent_disk(partition: &Path) -> Option<PathBuf> {
    let s = partition.to_str()?;
    let trimmed = s.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed == s {
        // No trailing digits: not a partition path.
        return None;
    }
    let base = trimmed.strip_suffix('p').filter(|b| {
        // Only treat `p` as a separator when what precedes it ends in a digit, so
        // /dev/sdp3 is not mangled into /dev/sd.
        b.chars().last().is_some_and(|c| c.is_ascii_digit())
    });
    Some(PathBuf::from(base.unwrap_or(trimmed)))
}

/// Build the device path of partition `number` on `disk`.
pub fn partition_path(disk: &Path, number: u32) -> PathBuf {
    let s = disk.to_string_lossy();
    if s.chars().last().is_some_and(|c| c.is_ascii_digit()) {
        PathBuf::from(format!("{s}p{number}"))
    } else {
        PathBuf::from(format!("{s}{number}"))
    }
}

/// The payload partition's device node, by its filesystem UUID.
pub fn find_payload(payload_uuid: &str) -> Result<PathBuf, DeviceError> {
    let by_uuid = PathBuf::from(format!("/dev/disk/by-uuid/{payload_uuid}"));
    std::fs::canonicalize(&by_uuid)
        .map_err(|_| DeviceError::PayloadNotFound(payload_uuid.to_string()))
}

/// Locate the persistence partition via the payload partition's filesystem UUID.
pub fn find_persistence(
    payload_uuid: &str,
    persistence_partition: u32,
) -> Result<PathBuf, DeviceError> {
    let payload = find_payload(payload_uuid)?;
    let disk = parent_disk(&payload)
        .ok_or_else(|| DeviceError::NoParentDisk(payload.display().to_string()))?;
    let persistence = partition_path(&disk, persistence_partition);
    if !persistence.exists() {
        return Err(DeviceError::PersistenceNotFound(persistence));
    }
    Ok(persistence)
}

/// Read `len` bytes from `offset`.
pub fn read_at(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>, DeviceError> {
    let mut f = std::fs::File::open(path).map_err(|source| DeviceError::Io {
        what: format!("opening {}", path.display()),
        source,
    })?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|source| DeviceError::Io {
            what: format!("seeking in {}", path.display()),
            source,
        })?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).map_err(|source| DeviceError::Io {
        what: format!("reading {} bytes from {}", len, path.display()),
        source,
    })?;
    Ok(buf)
}

/// Write `data` at `offset` and flush it to the device.
pub fn write_at(path: &Path, offset: u64, data: &[u8]) -> Result<(), DeviceError> {
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|source| DeviceError::Io {
            what: format!("opening {} for writing", path.display()),
            source,
        })?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|source| DeviceError::Io {
            what: format!("seeking in {}", path.display()),
            source,
        })?;
    f.write_all(data).map_err(|source| DeviceError::Io {
        what: format!("writing to {}", path.display()),
        source,
    })?;
    f.sync_all().map_err(|source| DeviceError::Io {
        what: format!("flushing {}", path.display()),
        source,
    })?;
    Ok(())
}

/// Find a program on `PATH`, plus the directories an initramfs actually uses.
fn which(program: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    // An initramfs often has a minimal or absent PATH.
    for extra in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
        dirs.push(PathBuf::from(extra));
    }
    dirs.into_iter()
        .map(|d| d.join(program))
        .find(|c| c.is_file())
}

/// Map the container at `extent` using the recovered `header`.
///
/// The header has to exist as a file because `cryptsetup --header` takes a path, so it
/// is written to a RAM-backed directory, 0600, and removed afterwards. The container is
/// bounded by a loop device rather than by `cryptsetup`, because `luksFormat` accepts
/// neither `--size` nor `--device-size`, so a detached header's data segment is always
/// "whole device" and an unbounded mapping would reach into the next container.
pub fn open_container(
    persistence: &Path,
    extent: &DataExtent,
    header: &[u8],
    mapper: &str,
    passphrase: &[u8],
    read_only: bool,
) -> Result<(), DeviceError> {
    let cryptsetup = which("cryptsetup").ok_or(DeviceError::NoCryptsetup)?;
    let losetup = which("losetup").ok_or(DeviceError::Command {
        program: "losetup".into(),
        stderr: "not found in this initramfs".into(),
    })?;

    // Somewhere RAM-backed for the header. /run exists in every initramfs that has
    // got as far as asking for a passphrase.
    let dir = ["/run", "/dev/shm", "/tmp"]
        .into_iter()
        .map(PathBuf::from)
        .find(|d| d.is_dir())
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let header_path = dir.join(format!(".oubliette-{mapper}.hdr"));

    // Scrub and remove the header file whatever happens next.
    //
    // Defined before the file can exist, because it used to be defined after: `open`
    // creates the file, and a `write_all` or `sync_all` that then failed returned with
    // a partial -- or, for a failing flush, a complete -- recovered LUKS2 header lying
    // in /run, with nothing in existence to remove it. In dracut the initramfs /run is
    // carried into the booted system, so it was still there afterwards: a file on the
    // running machine, mode 0600, with `LUKS` magic in it, proving a hidden container
    // exists. That artifact is the one thing the whole vault design is for keeping off
    // the medium.
    let cleanup = |path: &Path, len: usize| {
        if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
            let _ = f.write_all(&vec![0u8; len]);
            let _ = f.sync_all();
        }
        let _ = std::fs::remove_file(path);
    };

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&header_path).map_err(|source| DeviceError::Io {
            what: format!("creating {}", header_path.display()),
            source,
        })?;
        if let Err(source) = f.write_all(header) {
            cleanup(&header_path, header.len());
            return Err(DeviceError::Io {
                what: "writing the recovered header".into(),
                source,
            });
        }
        if let Err(source) = f.sync_all() {
            cleanup(&header_path, header.len());
            return Err(DeviceError::Io {
                what: "flushing the recovered header".into(),
                source,
            });
        }
    }

    let mut loop_cmd = std::process::Command::new(&losetup);
    loop_cmd
        .args(["--find", "--show", "--offset"])
        .arg(extent.offset.to_string())
        .arg("--sizelimit")
        .arg(extent.length.to_string());
    if read_only {
        loop_cmd.arg("--read-only");
    }
    // Matched rather than `?`, for the reason `cleanup` exists: the header is in /run
    // by now, and a losetup that could not even be started -- not executable, which
    // `which` does not check, or a fork that failed on a small machine -- returned with
    // it still there.
    let loop_out = match loop_cmd.arg(persistence).output() {
        Ok(out) => out,
        Err(source) => {
            cleanup(&header_path, header.len());
            return Err(DeviceError::Io {
                what: "running losetup".into(),
                source,
            });
        }
    };
    if !loop_out.status.success() {
        cleanup(&header_path, header.len());
        return Err(DeviceError::Command {
            program: "losetup".into(),
            stderr: String::from_utf8_lossy(&loop_out.stderr).into_owned(),
        });
    }
    let loop_dev = String::from_utf8_lossy(&loop_out.stdout).trim().to_string();

    // From here on there are two things to give back, and every exit gives back both.
    // The two `?` below used to give back neither: if the fork or exec of cryptsetup
    // failed -- ENOMEM or EAGAIN on a small machine, or a `cryptsetup` that `which`
    // accepted because it only tests `is_file()` and never the execute bit -- this
    // function returned leaving the recovered header in /run and a loop device bound to
    // the persistence partition at the container's exact offset. `oubliette_unlock_loop`
    // retries three times, so both accumulated, and the boot carried on into the live
    // session with them in place.
    let teardown = |dev: &str| {
        cleanup(&header_path, header.len());
        let _ = std::process::Command::new(&losetup)
            .arg("--detach")
            .arg(dev)
            .status();
    };

    let mut cs = std::process::Command::new(&cryptsetup);
    cs.args(cryptsetup_open_args(
        &header_path,
        &loop_dev,
        mapper,
        read_only,
    ))
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::piped())
    // Captured because the error below reports it. Without this, cryptsetup's
    // stderr goes to the console and `out.stderr` is empty, so a failure at boot
    // read "cryptsetup:" and nothing else -- in an initramfs, where that message
    // is all anybody gets.
    .stderr(std::process::Stdio::piped());

    let mut child = match cs.spawn() {
        Ok(child) => child,
        Err(source) => {
            teardown(&loop_dev);
            return Err(DeviceError::Io {
                what: "running cryptsetup".into(),
                source,
            });
        }
    };
    if let Some(stdin) = child.stdin.as_mut() {
        // On stdin, never argv.
        let _ = stdin.write_all(passphrase);
    }
    let out = match child.wait_with_output() {
        Ok(out) => out,
        Err(source) => {
            teardown(&loop_dev);
            return Err(DeviceError::Io {
                what: "waiting for cryptsetup".into(),
                source,
            });
        }
    };

    if !out.status.success() {
        teardown(&loop_dev);
        return Err(DeviceError::Command {
            program: "cryptsetup".into(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }

    // Opened, so the mapper holds the volume and cryptsetup has no further use for the
    // header file.
    cleanup(&header_path, header.len());
    // And the loop device is detached, lazily. The mapping is built on it and holds
    // it, so the kernel does not free it now; it marks it to go when the mapping is
    // closed -- measured: `losetup --detach` on a loop device something holds returns 0
    // and sets autoclear. Left attached, it outlived the volume, bound to the
    // persistence partition at the container's exact offset and size. Unchecked: the
    // volume is open either way.
    let _ = std::process::Command::new(&losetup)
        .arg("--detach")
        .arg(&loop_dev)
        .status();
    Ok(())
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
    fn every_exit_after_the_loop_device_gives_both_things_back() {
        /* `open_container` writes a recovered LUKS2 header to /run and then attaches a
         * loop device bounded to the container's extent, and from that point there are
         * two things to hand back. Two of the exits handed back neither: the `?` on
         * `spawn` and the `?` on `wait_with_output`. Reached when the fork or exec of
         * cryptsetup fails -- ENOMEM or EAGAIN on a small machine, or a `cryptsetup`
         * that `which` accepted because it tests `is_file()` and never the execute bit
         * -- and what is left behind is a mode-0600 file in /run with `LUKS` magic in
         * it, plus a loop device on the persistence partition at the container's exact
         * offset. In dracut that /run is carried into the booted system, so the file is
         * still there afterwards: a file on the running machine proving a hidden
         * container exists, which is the one artifact the vault design is for keeping
         * off the medium. The unlock loop retries three times, so they accumulated.
         *
         * There is nothing to ask but the source. Reproducing it needs a real
         * `losetup` attach, which needs root, and then a cryptsetup that fails to exec.
         * The test module is cut off first, or this comment satisfies the search.
         */
        let me = include_str!("device.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let region = code
            .split_once("let teardown = |dev: &str| {")
            .map(|(_, rest)| rest)
            .expect("open_container defines one teardown for both things");
        let region = region
            .split_once("\n    Ok(())")
            .map(|(body, _)| body)
            .expect("open_container ends with Ok(())");

        let exits = region.matches("return Err(").count();
        let torn_down = region.matches("teardown(&loop_dev)").count();
        assert!(
            exits >= 2,
            "expected the error exits to still be here, found {exits}"
        );
        assert_eq!(
            exits, torn_down,
            "{exits} error exits after the loop device exists but only {torn_down} of \
             them tear down: every one must call teardown(&loop_dev), or it leaves a \
             recovered header in /run and a loop device on the partition"
        );
        let returning: Vec<&str> = region
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .filter(|l| l.contains('?'))
            .collect();
        assert!(
            returning.is_empty(),
            "these lines can return without tearing down: {returning:?}"
        );
    }

    #[test]
    fn every_exit_after_the_header_is_written_removes_it() {
        /* The same property as the test above, for the stretch before the loop device
         * exists: from the moment the recovered header is in /run, every way out
         * removes it. The losetup call's `?` did not: a losetup that could not be
         * started -- not executable, which `which` does not check, or a fork that
         * failed -- returned with the header left in /run, which dracut carries into
         * the booted system. Source again, for the reason given above.
         *
         * Mutation: putting the `?` back on the losetup call fails this. */
        let me = include_str!("device.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let region = code
            .split_once("let mut loop_cmd = std::process::Command::new(&losetup);")
            .map(|(_, rest)| rest)
            .expect("open_container attaches a loop device")
            .split_once("let teardown = |dev: &str| {")
            .map(|(body, _)| body)
            .expect("and defines its teardown after");
        let returning: Vec<&str> = region
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .filter(|l| l.contains('?'))
            .collect();
        assert!(
            returning.is_empty(),
            "these lines return with the recovered header left in /run: {returning:?}"
        );
        assert_eq!(
            region.matches("return Err(").count(),
            region
                .matches("cleanup(&header_path, header.len());")
                .count(),
            "an exit before the loop device does not remove the header"
        );
    }

    #[test]
    fn cryptsetup_is_given_the_readonly_spelling_it_accepts() {
        // cryptsetup: one word. This is the flag the statically linked helper hands
        // cryptsetup at boot, and it was `--read-only` -- which cryptsetup answers with
        // its usage text, so the read-only role could never open. Asserted on the real
        // argument vector, and in both directions, because "--read-only" contains
        // neither "--readonly" nor the reverse: checking only for the good spelling
        // would pass while the bad one was also being passed, and checking only for the
        // absence of the bad one would pass if the flag vanished entirely.
        let args = cryptsetup_open_args(Path::new("/run/h.hdr"), "/dev/loop3", "oubl", true);
        let strs: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(strs.iter().any(|a| a == "--readonly"), "{strs:?}");
        assert!(!strs.iter().any(|a| a == "--read-only"), "{strs:?}");

        // The rest of the vector, because a flag in the wrong place is not a flag.
        assert_eq!(strs[0], "open");
        assert_eq!(strs[1], "--header");
        assert_eq!(strs[2], "/run/h.hdr");
        assert_eq!(strs[3], "/dev/loop3");
        assert_eq!(strs[4], "oubl");
        // The passphrase is read from stdin, so "-" must be last and must be the only
        // thing that could be mistaken for one -- and it must be named as a key file.
        // A bare `-` is a passphrase to cryptsetup, read up to the first newline, while
        // luksFormat took the whole of what it was given: a passphrase with a line
        // break in it formatted a container this helper could not open. Measured with
        // cryptsetup 2.7.0; the function's comment has the two commands.
        assert_eq!(strs.last().map(String::as_str), Some("-"));
        assert_eq!(
            strs.get(strs.len() - 2).map(String::as_str),
            Some("--key-file"),
            "the `-` is positional, so cryptsetup reads the passphrase up to the first \
             newline rather than to end of file: {strs:?}"
        );
        assert_eq!(
            strs.iter().filter(|a| *a == "-").count(),
            1,
            "more than one `-`: {strs:?}"
        );

        // And a read-write open passes neither spelling.
        let rw = cryptsetup_open_args(Path::new("/run/h.hdr"), "/dev/loop3", "oubl", false);
        let rw: Vec<String> = rw
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!rw.iter().any(|a| a.contains("readonly")), "{rw:?}");
        assert!(!rw.iter().any(|a| a.contains("read-only")), "{rw:?}");
    }

    #[test]
    fn parent_disk_follows_the_kernel_convention() {
        assert_eq!(
            parent_disk(Path::new("/dev/sdb3")),
            Some(PathBuf::from("/dev/sdb"))
        );
        assert_eq!(
            parent_disk(Path::new("/dev/sdb12")),
            Some(PathBuf::from("/dev/sdb"))
        );
        assert_eq!(
            parent_disk(Path::new("/dev/nvme0n1p3")),
            Some(PathBuf::from("/dev/nvme0n1"))
        );
        assert_eq!(
            parent_disk(Path::new("/dev/mmcblk0p1")),
            Some(PathBuf::from("/dev/mmcblk0"))
        );
        assert_eq!(
            parent_disk(Path::new("/dev/loop0p2")),
            Some(PathBuf::from("/dev/loop0"))
        );
        // Not a partition.
        assert_eq!(parent_disk(Path::new("/dev/sdb")), None);
    }

    #[test]
    fn a_disk_whose_name_ends_in_p_is_not_mangled() {
        // /dev/sdp3 must become /dev/sdp, not /dev/sd. Stripping a trailing `p`
        // unconditionally would corrupt it.
        assert_eq!(
            parent_disk(Path::new("/dev/sdp3")),
            Some(PathBuf::from("/dev/sdp"))
        );
    }

    #[test]
    fn partition_path_is_the_inverse_of_parent_disk() {
        for (disk, number, expected) in [
            ("/dev/sdb", 3u32, "/dev/sdb3"),
            ("/dev/nvme0n1", 3, "/dev/nvme0n1p3"),
            ("/dev/mmcblk0", 1, "/dev/mmcblk0p1"),
            ("/dev/loop0", 2, "/dev/loop0p2"),
        ] {
            let p = partition_path(Path::new(disk), number);
            assert_eq!(p, PathBuf::from(expected));
            assert_eq!(
                parent_disk(&p),
                Some(PathBuf::from(disk)),
                "round trip failed for {disk}"
            );
        }
    }

    #[test]
    fn a_missing_payload_uuid_says_the_stick_may_not_be_plugged_in() {
        let err = find_persistence("NOPE-NOPE", 3).expect_err("should fail");
        assert!(matches!(err, DeviceError::PayloadNotFound(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("NOPE-NOPE"), "{msg}");
        assert!(
            msg.contains("plugged in"),
            "the message should be actionable: {msg}"
        );
    }

    #[test]
    fn the_no_cryptsetup_message_explains_what_still_works() {
        // This is the case on Fedora's live initrd, so the message has to be useful
        // rather than just an error.
        let msg = DeviceError::NoCryptsetup.to_string();
        assert!(msg.contains("duress"), "{msg}");
        assert!(msg.contains("dm-crypt"), "{msg}");
    }

    #[test]
    fn read_and_write_round_trip_on_a_file() {
        let p = std::env::temp_dir().join("oubliette-unlock-device-test");
        let f = std::fs::File::create(&p).expect("create");
        f.set_len(8192).expect("size");
        drop(f);
        write_at(&p, 1024, b"sealed").expect("write");
        assert_eq!(read_at(&p, 1024, 6).expect("read"), b"sealed");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn which_finds_a_program_that_exists() {
        assert!(which("sh").is_some(), "sh should be findable");
        assert!(which("definitely-not-a-real-program-xyz").is_none());
    }
}
