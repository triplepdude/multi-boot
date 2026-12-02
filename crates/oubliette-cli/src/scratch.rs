//! Somewhere to put a decrypted LUKS2 header for the moments it must exist as a file.
//!
//! `cryptsetup --header` takes a path, so a header recovered from the vault has to be
//! written somewhere before it can be used. That somewhere must not be persistent
//! storage: a header written to disk and deleted is recoverable, which would undo the
//! vault for anyone who later images the machine rather than the stick.
//!
//! So we prefer RAM-backed filesystems, create the file 0600, overwrite it with zeroes
//! before unlinking, and say plainly when we have had to fall back to something worse
//! rather than failing silently.

use std::io::Write;
use std::path::{Path, PathBuf};

/// A RAM-backed directory, in order of preference.
const PREFERRED: &[&str] = &["/run", "/dev/shm"];

/// Where a transient header may be written, and whether it is RAM-backed.
#[derive(Debug, Clone)]
pub struct Scratch {
    dir: PathBuf,
    ram_backed: bool,
    /// Whether this directory was made for this run alone, and so is this value's to
    /// remove when it is dropped. See [`Scratch::namespaced`].
    own: bool,
}

impl Drop for Scratch {
    /// Remove a run's own directory, if it is empty -- and its empty subdirectories,
    /// such as a mount point that has been unmounted -- and nothing else.
    ///
    /// `remove_dir`, never `remove_dir_all`: a payload partition may still be mounted
    /// under here when something fails, and removing a directory tree recursively
    /// would delete the files on it. A mount point that is still in use, or any
    /// directory with something left in it, refuses and stays.
    fn drop(&mut self) {
        if !self.own {
            return;
        }
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    let _ = std::fs::remove_dir(entry.path());
                }
            }
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

impl Scratch {
    /// Pick the best available scratch directory.
    ///
    /// Creates `oubliette/` under the first writable RAM-backed location. Falls back
    /// to the system temp directory, which may well be on disk — [`Self::ram_backed`]
    /// reports that so the caller can warn.
    pub fn discover() -> std::io::Result<Self> {
        Self::discover_with(PREFERRED, MOUNTS.as_ref())
    }

    /// [`Self::discover`], with the candidate locations and the mount table as
    /// parameters.
    ///
    /// Parameterized so a test can prove that `discover` consults the mount table at
    /// all. A test that only called `is_ram_backed` directly would have gone on passing
    /// if the call here were deleted, which is the mistake that produced this bug: the
    /// question was being answered correctly somewhere and not asked here.
    fn discover_with(bases: &[&str], mounts: &Path) -> std::io::Result<Self> {
        for base in bases {
            let dir = Path::new(base).join("oubliette");
            if std::fs::create_dir_all(&dir).is_ok()
                && Self::writable(&dir)
                // Asked of the filesystem, not assumed from the path. `ram_backed` was
                // set to true for anything under /run or /dev/shm purely because the
                // path was in the list above -- so on a host where /run is not a tmpfs,
                // or where something has been mounted over it, this reported RAM-backed,
                // the caller skipped its warning, and detached LUKS2 headers went to
                // disk with nobody told. The headers are scrubbed on drop, but a scrub
                // is a request on flash, not a guarantee, which is exactly why the
                // warning exists.
                && is_ram_backed(mounts, &dir)
            {
                Self::restrict(&dir)?;
                return Ok(Self {
                    dir,
                    ram_backed: true,
                    own: false,
                });
            }
        }
        let dir = std::env::temp_dir().join("oubliette");
        std::fs::create_dir_all(&dir)?;
        Self::restrict(&dir)?;
        Ok(Self {
            dir,
            ram_backed: false,
            own: false,
        })
    }

    /// A scratch directory of this run's own, named for `tag`.
    ///
    /// Two operations running at once -- unlocking two different sticks, copying
    /// images onto two of them, or a test suite running in parallel -- would
    /// otherwise write headers to the same filenames under the same directory, and
    /// one of them would delete the other's file out from under it on drop.
    ///
    /// The tag alone did not keep them apart, because the tags are the commands' own
    /// constants: every `copy-images` used `copy-images` and mounted its payload at
    /// `.../copy-images/payload`, so a second run for a second stick mounted on top
    /// of the first and the first run's later writes landed on the wrong stick;
    /// `status` and `unlock` shared `status`; and `provision` and the installer use
    /// the recipe's name, which `oubliette init` defaults. So the directory is the
    /// tag, this process's ID and a counter, and it is removed again when it is
    /// dropped empty; see the `Drop` impl.
    ///
    /// The tag is reduced to `[A-Za-z0-9_-]` so a container or mapper name cannot
    /// escape the scratch directory.
    pub fn namespaced(tag: &str) -> std::io::Result<Self> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let base = Self::discover()?;
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = base
            .dir
            .join(format!("{}-{}-{n}", sanitize_tag(tag), std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Self::restrict(&dir)?;
        Ok(Self {
            dir,
            ram_backed: base.ram_backed,
            own: true,
        })
    }

    /// Use a specific directory.
    pub fn at(dir: PathBuf, ram_backed: bool) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Self::restrict(&dir)?;
        Ok(Self {
            dir,
            ram_backed,
            own: false,
        })
    }

    fn writable(dir: &Path) -> bool {
        let probe = dir.join(".probe");
        let ok = std::fs::write(&probe, b"x").is_ok();
        let _ = std::fs::remove_file(&probe);
        ok
    }

    /// Make the directory owner-only, and refuse one that is not ours to secure.
    ///
    /// The chmod alone was not enough, because it follows symlinks and says nothing
    /// about who owns what it lands on. `/run` is root-owned and is tried first, but
    /// `/dev/shm` is 1777 and so is the system temp directory on most hosts, so an
    /// unprivileged user could plant `/dev/shm/oubliette` as a link to a directory of
    /// their own before provisioning ran. `create_dir_all` resolves through it and
    /// succeeds, `set_permissions` then chmods *their* target, and every detached LUKS2
    /// header is written inside a directory they control -- where they can replace one
    /// between the write and the `cryptsetup --header` that reads it. Measured before
    /// this check existed: accepted, with the header landing in the link's target.
    ///
    /// Owning it is the part that matters, since whoever owns a directory can chmod it
    /// back; the mode is checked as well so that a chmod which silently failed leaves
    /// this refusing rather than proceeding with a readable directory.
    ///
    /// Still free of `unsafe` and of libc: the process's own uid comes from `/proc/self`,
    /// which the kernel owns by the process's uid. This program already requires /proc
    /// -- `is_ram_backed` reads the mount table -- so needing it here costs nothing.
    fn restrict(dir: &Path) -> std::io::Result<()> {
        let refuse = |why: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why);

        // By `symlink_metadata`, not `metadata`: every check after this one follows the
        // link, so the link itself has to be caught first.
        let itself = std::fs::symlink_metadata(dir)?;
        if itself.file_type().is_symlink() {
            return Err(refuse(format!(
                "{} is a symbolic link, so where it leads is not ours to trust. A \
                 transient LUKS2 header must not be written through one.",
                dir.display()
            )));
        }
        if !itself.is_dir() {
            return Err(refuse(format!("{} is not a directory", dir.display())));
        }

        // Set via the `std::fs` permission API only, so this stays free of unsafe and
        // of a libc dependency. 0o700 on the directory is the part that matters.
        let mut perms = itself.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o700);
        }
        let _ = std::fs::set_permissions(dir, perms);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let now = std::fs::metadata(dir)?;
            let ours = std::fs::metadata("/proc/self")?.uid();
            if now.uid() != ours {
                return Err(refuse(format!(
                    "{} belongs to uid {}, not to uid {}. A directory someone else \
                     owns is one they can read a transient LUKS2 header out of.",
                    dir.display(),
                    now.uid(),
                    ours
                )));
            }
            if now.mode() & 0o077 != 0 {
                return Err(refuse(format!(
                    "{} is mode {:o} and could not be made owner-only",
                    dir.display(),
                    now.mode() & 0o777
                )));
            }
        }
        Ok(())
    }

    /// Whether this directory is RAM-backed. False means header bytes may touch disk.
    pub fn ram_backed(&self) -> bool {
        self.ram_backed
    }

    /// The directory itself.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Write `bytes` to a 0600 file under this directory and return a handle that
    /// scrubs and removes it on drop.
    ///
    /// `name` goes through `sanitize_tag` as well. It was not, and these names are
    /// built from container names -- `format!("{}.hdr", spec.name)` -- which are checked
    /// for being non-empty and unique and nothing else. A container called `../../x` in
    /// a hand-written recipe put a detached LUKS2 header outside the scratch directory,
    /// and found out about it after the partition table had been rewritten, every
    /// filesystem made and the persistence partition filled. The namespace tag was
    /// already reduced for exactly this reason; the file name was the other half of the
    /// same path.
    /// The guard is built the moment the file exists, before anything is written to
    /// it, because the alternative leaves the file behind. `open` creates it; a failing
    /// `write_all` or `sync_all` then returned with the file on the filesystem and no
    /// guard in existence, so nothing ever zeroed or unlinked it. `sync_all` is the bad
    /// case: every byte is already there, so what survived was a whole file. The two
    /// callers write the recovered detached LUKS2 header and the second passphrase, and
    /// the scratch directory is only RAM-backed when one could be found -- when neither
    /// `/run` nor `/dev/shm` is usable, [`Scratch::discover`] falls back to the
    /// temporary directory and says so, which is on disk. A header written to disk and
    /// deleted is recoverable, and this module exists to say that is not allowed to
    /// happen. `reserve` was already right about this; `put` was not.
    pub fn put(&self, name: &str, bytes: &[u8]) -> std::io::Result<TransientFile> {
        let path = self.dir.join(sanitize_file_name(name));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path)?;
        let transient = TransientFile {
            path,
            len: bytes.len(),
        };
        f.write_all(bytes)?;
        f.sync_all()?;
        // Closed before the handle is handed out, as it was when this was a block: a
        // caller passes the path straight to `cryptsetup --header`.
        drop(f);
        Ok(transient)
    }

    /// Reserve a path for a file a subprocess will create, cleaned up the same way.
    pub fn reserve(&self, name: &str, expected_len: usize) -> TransientFile {
        TransientFile {
            path: self.dir.join(sanitize_file_name(name)),
            len: expected_len,
        }
    }

    /// A directory no other caller shares, for a test that needs a real file on disk.
    ///
    /// `cargo test` runs its cases in parallel threads of one process, and a
    /// [`TransientFile`] scrubs and unlinks its path on drop. Two tests that build a
    /// `Scratch` at the same directory therefore write the same filename, and whichever
    /// finishes first deletes the other's file mid-run. That is not hypothetical: six
    /// tests sharing one directory is how it was found, and the symptom was a
    /// `No such file or directory` from a path the test had just written.
    ///
    /// The process id is in the name as well as the counter, because two `cargo test`
    /// binaries run at once -- which is the normal case for a workspace -- are separate
    /// processes and their counters both start at zero.
    #[cfg(test)]
    pub fn unique_for_test(label: &str) -> std::io::Result<Self> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("oubliette-{label}-{}-{n}", std::process::id()));
        Self::at(dir, false)
    }
}

/// Whether the tests that need root -- and, as root, the tools such a test uses --
/// must run rather than skip: `OUBLIETTE_REQUIRE_PRIVILEGED=1`, and this process is
/// root.
///
/// Two refusal tests skip where they cannot do their work: a directory owned by
/// someone else can only be made as root, and boot-install's ESP probe needs mtools.
/// The one CI job that runs unit tests has neither, so both skipped there on every run
/// and a change that removed either refusal stayed green. The workflow runs them again
/// as root with this set, where a skip is a failure. Only as root: the flag is
/// exported for every check scripts/ci.sh runs, and an unprivileged run of the unit
/// tests should still skip them rather than fail.
#[doc(hidden)]
pub fn privileged_tests_required() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::env::var("OUBLIETTE_REQUIRE_PRIVILEGED").as_deref() == Ok("1")
        && std::fs::metadata("/proc/self")
            .map(|m| m.uid() == 0)
            .unwrap_or(false)
}

/// Reduce an arbitrary tag to a single safe path component.
///
/// Only `[A-Za-z0-9_-]` survives; everything else becomes `_`. Notably that includes
/// `.`, which is stricter than it needs to be for ordinary names and deliberately so:
/// permitting `.` means a tag of exactly `..` passes a character filter untouched and
/// then traverses out of the scratch directory when joined. Excluding the character
/// removes the whole class of problem rather than special-casing the two spellings of
/// it, and a dot turning into an underscore in a scratch directory name costs nothing.
fn sanitize_tag(tag: &str) -> String {
    let safe: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() {
        "default".to_string()
    } else {
        safe
    }
}

/// Where the kernel lists what is mounted where.
const MOUNTS: &str = "/proc/self/mounts";

/// Filesystems that keep their contents in RAM and never write them to a block device.
///
/// `ramfs` and `tmpfs` only. Not `overlay`, whose upper layer is usually on disk, and
/// not `devtmpfs`, which is not a place to put a file.
const RAM_FILESYSTEMS: &[&str] = &["tmpfs", "ramfs"];

/// Whether `dir` is on a RAM-backed filesystem, according to `mounts`.
///
/// The mount table is parsed rather than `statfs` called, so this needs no libc binding
/// and can be tested against a fixture. The answer is the filesystem type of the
/// longest mount point that is a prefix of `dir`, which is the one actually serving it:
/// a tmpfs mounted at `/run` is shadowed by anything later mounted at `/run/oubliette`,
/// and comparing against the first match found would get that backwards.
///
/// Unreadable or absent mount table means false. Not knowing is not the same as knowing
/// it is in RAM, and the only cost of the pessimistic answer is a warning the user did
/// not strictly need.
fn is_ram_backed(mounts: &Path, dir: &Path) -> bool {
    let Ok(table) = std::fs::read_to_string(mounts) else {
        return false;
    };
    let mut best: Option<(usize, String)> = None;
    for line in table.lines() {
        // device mountpoint fstype options dump pass
        let mut f = line.split_whitespace();
        let (Some(_dev), Some(point), Some(fstype)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        // The kernel escapes spaces and a few other characters as octal in this field.
        let point = point.replace("\\040", " ");
        if !dir.starts_with(&point) && point != "/" {
            continue;
        }
        if point == "/" || dir.starts_with(&point) {
            let depth = Path::new(&point).components().count();
            if best.as_ref().is_none_or(|(d, _)| depth >= *d) {
                best = Some((depth, fstype.to_string()));
            }
        }
    }
    best.is_some_and(|(_, fstype)| RAM_FILESYSTEMS.contains(&fstype.as_str()))
}

/// Reduce `name` to one safe path component, keeping the dot in `real.hdr`.
///
/// Separate from [`sanitize_tag`], which maps `.` to `_` so that `..` cannot survive in
/// any form. A file name wants its extension, so dots are kept and the two names that
/// are directory references rather than names -- `.` and `..`, and anything made only
/// of dots -- are replaced outright. Separators still go, so whatever comes in, exactly
/// one component comes out.
fn sanitize_file_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() || safe.chars().all(|c| c == '.') {
        return "default".to_string();
    }
    safe
}

/// A file that is scrubbed and unlinked when dropped.
#[derive(Debug)]
pub struct TransientFile {
    path: PathBuf,
    len: usize,
}

impl TransientFile {
    /// The path, for passing to `cryptsetup --header`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read the file back, for sealing a freshly created header into the vault.
    pub fn read(&self) -> std::io::Result<Vec<u8>> {
        std::fs::read(&self.path)
    }
}

impl Drop for TransientFile {
    /// Overwrite with zeroes before unlinking.
    ///
    /// On a RAM-backed filesystem this is sufficient. On a journaling disk filesystem
    /// it is not reliable, which is exactly why [`Scratch::discover`] prefers RAM and
    /// reports when it could not get it — the honest fix is to not be here.
    fn drop(&mut self) {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
            let actual = std::fs::metadata(&self.path)
                .map(|m| m.len() as usize)
                .unwrap_or(self.len);
            let zeros = vec![0u8; std::cmp::min(actual, 8 * 1024 * 1024)];
            let mut remaining = actual;
            while remaining > 0 {
                let n = std::cmp::min(remaining, zeros.len());
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                remaining -= n;
            }
            let _ = f.sync_all();
        }
        let _ = std::fs::remove_file(&self.path);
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

    #[test]
    fn a_half_written_transient_file_is_still_scrubbed_and_unlinked() {
        /* What `put` now relies on, and the reason the guard is built before the write
         * rather than after it. `put` used to open the file -- which creates it --
         * write, fsync, and only then construct the guard, so a failing `write_all` or
         * `sync_all` returned with the file on the filesystem and nothing in existence
         * to clean it up. `sync_all` is the bad case: every byte is already there, so
         * what survived was a whole file. Its two callers write the recovered detached
         * LUKS2 header and a container's second passphrase, and the directory is only
         * RAM-backed when one could be found -- `discover` falls back to the temporary
         * directory, on disk, and says so.
         *
         * The drop has to cope with a file shorter than the length it was told, which
         * is what a partial write leaves, so that is what this writes.
         */
        let dir = std::env::temp_dir().join(format!("oubliette-partial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let scratch = Scratch::at(dir.clone(), true).expect("a scratch directory");

        let guard = scratch.reserve("half.hdr", 4096);
        let path = guard.path().to_path_buf();
        // Ten bytes where the guard was promised four thousand.
        let partial: &[u8] = b"LUKS\xba\xbe\x00\x00\x00\x00";
        std::fs::write(&path, partial).unwrap();
        assert!(path.exists());

        /* A second name for the same inode, so the overwrite can be observed at all.
         * Unlinking makes the content unreachable through `path`, so a test that only
         * checks `!path.exists()` -- which is all this one did -- says nothing about
         * whether the bytes were zeroed first. The whole `write_all` loop in
         * `TransientFile::drop` could be deleted and this file's three drop tests, the
         * only ones in the workspace that touch a `TransientFile`, all stayed green.
         * What that loop protects is a recovered detached LUKS2 header and a
         * container's second passphrase in cleartext, in a directory `discover` admits
         * is sometimes an ordinary on-disk one. */
        let observer = dir.join("half.hdr.observer");
        std::fs::hard_link(&path, &observer).expect("a second link to the same inode");

        drop(guard);
        assert!(
            !path.exists(),
            "a partial file survived the guard that exists to remove it: {}",
            path.display()
        );

        let left = std::fs::read(&observer).expect("the inode outlives the unlink");
        assert_eq!(
            left,
            vec![0u8; partial.len()],
            "the guard unlinked the file without overwriting it first"
        );
        assert!(
            !left.starts_with(b"LUKS"),
            "the LUKS magic is still readable after the scrub: {left:02x?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn put_builds_its_guard_before_it_writes_anything() {
        /* The ordering above is the whole fix, and nothing else here can check it: a
         * failing `write_all` needs a full filesystem and a failing `sync_all` needs an
         * I/O error, neither of which this suite can arrange without root. So the
         * source is read, with the test module cut off first -- without that, the words
         * in this comment satisfy the search.
         */
        let me = include_str!("scratch.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let body = code
            .split_once("pub fn put(")
            .map(|(_, rest)| rest)
            .expect("put is in this file")
            .split_once("\n    /// Reserve a path")
            .map(|(body, _)| body)
            .expect("reserve is documented after put");
        let guard = body
            .find("TransientFile {")
            .expect("put must build a guard for the file it creates");
        let write = body
            .find("write_all(")
            .expect("put must write the bytes it was given");
        assert!(
            guard < write,
            "put writes before it has a guard, so a failed write or fsync leaves the \
             file -- a header or a passphrase -- on the filesystem with nothing to \
             scrub it"
        );
    }

    #[test]
    fn a_symlinked_scratch_directory_is_refused() {
        // `/run` is root-owned and tried first, but `/dev/shm` is 1777 and so is the
        // system temp directory on most hosts, so an unprivileged user can plant the
        // scratch path as a link to a directory of their own before provisioning runs.
        // `create_dir_all` resolves through it and succeeds, and the chmod then lands
        // on their target. Measured before this check: accepted, with the detached
        // LUKS2 header written inside the link's target.
        let base = std::env::temp_dir().join("oubliette-scratch-symlink");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let elsewhere = base.join("somewhere-else");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let link = base.join("oubliette");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();

        let err = Scratch::at(link.clone(), true).expect_err("a symlink must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("symbolic link"), "{err}");
        // And nothing was written through it.
        assert_eq!(
            std::fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "something was written through the link"
        );

        // A real directory at the same place is fine, which is what makes the check
        // about the link rather than about the name.
        std::fs::remove_file(&link).unwrap();
        let s = Scratch::at(link.clone(), true).expect("a real directory is fine");
        s.put("hdr", b"x").expect("put");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_scratch_directory_someone_else_owns_is_refused() {
        // Owning it is what matters: whoever owns a directory can chmod it back after
        // we restrict it, and then read a transient header out of it. Checked against
        // this process's own uid, taken from /proc/self.
        use std::os::unix::fs::MetadataExt;
        let ours = std::fs::metadata("/proc/self").unwrap().uid();

        // A directory owned by someone else is hard to make without being root, so
        // this runs only where it can be done and is skipped otherwise.
        let base = std::env::temp_dir().join("oubliette-scratch-owner");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let theirs = base.join("theirs");
        std::fs::create_dir_all(&theirs).unwrap();
        let chowned = std::process::Command::new("chown")
            .args(["65534:65534"])
            .arg(&theirs)
            .status();
        let is_theirs = std::fs::metadata(&theirs)
            .map(|m| m.uid() != ours)
            .unwrap_or(false);
        if !chowned.map(|s| s.success()).unwrap_or(false) || !is_theirs {
            let _ = std::fs::remove_dir_all(&base);
            assert!(
                !privileged_tests_required(),
                "OUBLIETTE_REQUIRE_PRIVILEGED=1 and this is root, but a directory could \
                 not be given to another user"
            );
            return;
        }

        let err = Scratch::at(theirs.clone(), true).expect_err("not ours, so refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("belongs to uid"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_scratch_directory_of_our_own_is_accepted_and_made_private() {
        // The other side: the ordinary case must still work, and must come out 0700.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join("oubliette-scratch-ok");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        let s = Scratch::at(dir.clone(), true).expect("our own directory is fine");
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "left at {mode:o}");
        s.put("hdr", b"x").expect("put");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_directory_discover_picks_passes_its_own_checks() {
        // The ordinary path, against the real host, so the new refusals cannot have
        // broken it: `discover` has to succeed and hand back a directory that is a
        // real directory, owned by this process, and owner-only. On this host it picks
        // /dev/shm/oubliette, whose parent is 1777 -- which is exactly why the checks
        // are there.
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let s = Scratch::discover().expect("a host with no usable scratch cannot provision");
        let dir = s.dir().to_path_buf();
        let link = std::fs::symlink_metadata(&dir).expect("stat");
        assert!(!link.file_type().is_symlink(), "{}", dir.display());
        assert!(link.is_dir(), "{}", dir.display());

        let meta = std::fs::metadata(&dir).expect("stat");
        let ours = std::fs::metadata("/proc/self").expect("stat").uid();
        assert_eq!(meta.uid(), ours, "{}", dir.display());
        assert_eq!(
            meta.permissions().mode() & 0o077,
            0,
            "{} is {:o}",
            dir.display(),
            meta.permissions().mode() & 0o777
        );

        // And the namespaced form, which is what provisioning actually uses.
        let named = Scratch::namespaced("a-stick").expect("namespaced");
        named.put("cover.hdr", b"header bytes").expect("put");
    }

    #[test]
    fn a_transient_file_is_gone_after_drop() {
        let dir = std::env::temp_dir().join("oubliette-scratch-drop");
        let scratch = Scratch::at(dir.clone(), false).expect("scratch");
        let path = {
            let f = scratch.put("hdr", b"sensitive header bytes").expect("put");
            assert_eq!(f.read().expect("read"), b"sensitive header bytes");
            f.path().to_path_buf()
        };
        assert!(!path.exists(), "transient file survived its handle");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_transient_file_is_owner_only() {
        let dir = std::env::temp_dir().join("oubliette-scratch-perms");
        let scratch = Scratch::at(dir.clone(), false).expect("scratch");
        let f = scratch.put("hdr", b"x").expect("put");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(f.path())
                .expect("stat")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "header file is not owner-only: {:o}",
                mode & 0o777
            );
            let dmode = std::fs::metadata(&dir).expect("stat").permissions().mode();
            assert_eq!(dmode & 0o777, 0o700, "scratch dir is not owner-only");
        }
        drop(f);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn discover_prefers_ram_and_says_so() {
        // The preference itself, which neither branch below pins. Both of them are
        // satisfiable whether or not `discover` prefers RAM at all: with `PREFERRED`
        // emptied, `discover_with` falls straight through to the on-disk temp
        // directory with `ram_backed: false`, which is exactly what the first branch
        // asserts -- so every detached LUKS2 header would go to disk, where the
        // overwrite-then-unlink scrub in `Drop` is a request rather than a guarantee
        // on flash, and the suite stayed green. That hazard is what the module header
        // is about.
        assert!(
            !PREFERRED.is_empty(),
            "nothing is preferred over the on-disk temp directory, so headers will be \
             written to disk"
        );
        for base in PREFERRED {
            assert!(
                base.starts_with('/'),
                "{base} is not an absolute path, so it cannot be a mount point"
            );
        }
        // And that the preference is actually consulted: given a RAM-backed candidate
        // that exists, `discover_with` must choose it over the temp-directory
        // fallback. Asked of the real function with the real mount table.
        let chosen = Scratch::discover_with(PREFERRED, MOUNTS.as_ref()).expect("discover");
        if chosen.ram_backed() {
            assert!(
                PREFERRED.iter().any(|b| chosen.dir().starts_with(b)),
                "claimed RAM-backed but is not under any preferred base: {}",
                chosen.dir().display()
            );
        } else {
            // The honest fallback. Only legitimate when no preferred base is usable
            // and RAM-backed, so that is checked rather than assumed.
            for base in PREFERRED {
                let dir = std::path::Path::new(base).join("oubliette");
                assert!(
                    !(Scratch::writable(&dir) && is_ram_backed(MOUNTS.as_ref(), &dir)),
                    "fell back to {} although {base} is writable and RAM-backed",
                    chosen.dir().display()
                );
            }
            assert!(
                chosen.dir().starts_with(std::env::temp_dir()),
                "the fallback is not the temp directory: {}",
                chosen.dir().display()
            );
        }
    }

    #[test]
    fn namespacing_keeps_two_operations_apart() {
        let a = Scratch::namespaced("stick-a").expect("a");
        let b = Scratch::namespaced("stick-b").expect("b");
        assert_ne!(a.dir(), b.dir(), "two tags must not share a directory");
        let fa = a.put("hdr", b"aaaa").expect("put a");
        let fb = b.put("hdr", b"bbbb").expect("put b");
        // Same filename, different directories: neither clobbers the other.
        assert_eq!(fa.read().expect("read a"), b"aaaa");
        assert_eq!(fb.read().expect("read b"), b"bbbb");
        drop(fa);
        assert_eq!(
            fb.read().expect("read b again"),
            b"bbbb",
            "dropping a removed b's file"
        );
    }

    #[test]
    fn a_tag_cannot_escape_the_scratch_directory() {
        let base = Scratch::discover().expect("discover");
        // "..", "." and "../.." are the dangerous ones: filtering characters leaves
        // them untouched because '.' must be allowed in ordinary names.
        for tag in ["../../etc", "..", ".", "...", "/etc/passwd", "a/../../b"] {
            let s = Scratch::namespaced(tag)
                .unwrap_or_else(|e| panic!("namespaced({tag:?}) failed: {e}"));
            assert!(
                s.dir().starts_with(base.dir()),
                "tag {tag:?} escaped the scratch directory: {}",
                s.dir().display()
            );
            let tail = s
                .dir()
                .strip_prefix(base.dir())
                .unwrap_or_else(|_| panic!("tag {tag:?} is not under the base directory"));
            assert_eq!(
                tail.components().count(),
                1,
                "tag {tag:?} produced more than one path component: {tail:?}"
            );
            assert_ne!(tail.as_os_str(), "..", "tag {tag:?} traverses upwards");
        }
    }

    fn mounts_fixture(label: &str, lines: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("oubliette-mounts-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let path = dir.join("mounts");
        std::fs::write(&path, lines).expect("write fixture");
        path
    }

    #[test]
    fn ram_backed_is_read_from_the_mount_table_not_from_the_path() {
        // `ram_backed` used to be true for anything under /run or /dev/shm purely
        // because the path was in the preferred list. On a host where /run is not a
        // tmpfs, or where something has been mounted over it, that reported RAM-backed,
        // the caller skipped its warning, and detached LUKS2 headers went to disk with
        // nobody told.
        let m = mounts_fixture(
            "plain",
            "tmpfs /run tmpfs rw,nosuid 0 0\n/dev/sda1 / ext4 rw 0 0\n",
        );
        assert!(is_ram_backed(&m, Path::new("/run/oubliette")));
        assert!(!is_ram_backed(&m, Path::new("/var/tmp/oubliette")));

        // The longest matching mount point wins, which is the one actually serving the
        // directory. A disk mounted over the tmpfs must read as not RAM-backed; taking
        // the first match would answer with the tmpfs.
        let shadowed = mounts_fixture(
            "shadowed",
            "tmpfs /run tmpfs rw 0 0\n/dev/sdb1 /run/oubliette ext4 rw 0 0\n/dev/sda1 / ext4 rw 0 0\n",
        );
        assert!(
            !is_ram_backed(&shadowed, Path::new("/run/oubliette")),
            "a disk mounted over the tmpfs must not read as RAM-backed"
        );

        // And the other way round: a tmpfs mounted inside a disk-backed tree is
        // RAM-backed.
        let nested = mounts_fixture(
            "nested",
            "/dev/sda1 / ext4 rw 0 0\ntmpfs /var/run/oubliette tmpfs rw 0 0\n",
        );
        assert!(is_ram_backed(&nested, Path::new("/var/run/oubliette")));

        // ramfs counts; overlay and devtmpfs do not.
        let others = mounts_fixture(
            "others",
            "ramfs /a ramfs rw 0 0\noverlay /b overlay rw 0 0\ndevtmpfs /c devtmpfs rw 0 0\n/dev/sda1 / ext4 rw 0 0\n",
        );
        assert!(is_ram_backed(&others, Path::new("/a/x")));
        assert!(!is_ram_backed(&others, Path::new("/b/x")));
        assert!(!is_ram_backed(&others, Path::new("/c/x")));

        // An absent mount table is "not known to be in RAM", which is the safe answer:
        // the cost is a warning the user may not have needed.
        assert!(!is_ram_backed(
            Path::new("/nonexistent/mounts"),
            Path::new("/run/oubliette")
        ));

        for d in [m, shadowed, nested, others] {
            std::fs::remove_dir_all(d.parent().expect("parent")).ok();
        }
    }

    #[test]
    fn discover_asks_the_mount_table_before_claiming_ram_backed() {
        // The call site, not just the helper. `ram_backed` was true for anything under
        // the preferred paths, so the question was never asked -- and a test that only
        // exercised `is_ram_backed` would keep passing if the call were removed again.
        let base = std::env::temp_dir().join(format!("oubliette-disc-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("base");
        let base_str = base.to_str().expect("utf-8").to_string();

        // A mount table that says this location is on a disk.
        let disk = mounts_fixture(
            "disc-disk",
            &format!("/dev/sda1 {base_str} ext4 rw 0 0\n/dev/sda1 / ext4 rw 0 0\n"),
        );
        let s = Scratch::discover_with(&[&base_str], &disk).expect("discover");
        assert!(
            !s.ram_backed(),
            "a disk-backed location must not be reported as RAM-backed"
        );

        // The same location, with a mount table that says it is a tmpfs.
        let ram = mounts_fixture(
            "disc-ram",
            &format!("tmpfs {base_str} tmpfs rw 0 0\n/dev/sda1 / ext4 rw 0 0\n"),
        );
        let s = Scratch::discover_with(&[&base_str], &ram).expect("discover");
        assert!(
            s.ram_backed(),
            "a tmpfs location must be reported as RAM-backed, or the warning fires always"
        );

        std::fs::remove_dir_all(&base).ok();
        for d in [disk, ram] {
            std::fs::remove_dir_all(d.parent().expect("parent")).ok();
        }
    }

    #[test]
    fn a_header_name_cannot_escape_the_scratch_directory() {
        // These names are built from container names -- `format!("{}.hdr", spec.name)`
        // -- and a container name is checked for being non-empty and unique and nothing
        // else. A container called `../../x` in a hand-written recipe put a detached
        // LUKS2 header outside the scratch directory, and the failure arrived after the
        // partition table had been rewritten and the persistence partition filled.
        let dir = std::env::temp_dir().join(format!("oubliette-escape-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let scratch = Scratch::at(dir.clone(), true).expect("scratch");

        for bad in [
            "../../etc/shadow.hdr",
            "..",
            ".",
            "/etc/passwd",
            "a/b.hdr",
            "..\\..\\x.hdr",
        ] {
            let f = scratch.reserve(bad, 0);
            let path = f.path().to_path_buf();
            assert_eq!(
                path.parent(),
                Some(dir.as_path()),
                "{bad:?} escaped to {}",
                path.display()
            );
            // And it is still a file name, not a directory reference.
            let name = path.file_name().expect("a file name");
            assert_ne!(name, std::ffi::OsStr::new(".."));
            assert_ne!(name, std::ffi::OsStr::new("."));
        }

        // An ordinary name keeps its extension, because `real_hdr` instead of
        // `real.hdr` would be a gratuitous change to every log line and test.
        let good = scratch.reserve("real.hdr", 0);
        assert_eq!(
            good.path().file_name().and_then(|n| n.to_str()),
            Some("real.hdr")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sanitize_tag_never_yields_a_traversal() {
        assert_eq!(sanitize_tag(".."), "__");
        assert_eq!(sanitize_tag("."), "_");
        assert_eq!(sanitize_tag("../../etc"), "______etc");
        assert_eq!(sanitize_tag("/etc/passwd"), "_etc_passwd");
        assert_eq!(sanitize_tag(""), "default");
        assert_eq!(sanitize_tag("my-stick_1"), "my-stick_1");
        // Whatever goes in, exactly one component comes out.
        for tag in ["..", ".", "../..", "a/b/c", "", "\u{0}", "..\\.."] {
            let out = sanitize_tag(tag);
            assert!(!out.is_empty());
            assert_eq!(
                std::path::Path::new(&out).components().count(),
                1,
                "tag {tag:?} -> {out:?}"
            );
            assert_ne!(out, "..");
            assert_ne!(out, ".");
        }
    }

    #[test]
    fn an_empty_tag_still_yields_a_directory() {
        let s = Scratch::namespaced("").expect("namespaced");
        let name = s
            .dir()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(name.starts_with("default-"), "{name}");
    }

    #[test]
    fn two_runs_with_one_tag_get_directories_of_their_own() {
        /* The tags are the commands' constants -- every `copy-images` used
         * `copy-images` -- so two runs at once shared a directory: the second mounted
         * its payload on top of the first's, and the first run's later writes landed
         * on the second stick. Two values in one process stand for two runs here; the
         * process ID in the name separates two processes the same way the counter
         * separates these.
         *
         * Mutation: naming the directory for the tag alone fails the first assertion. */
        let a = Scratch::namespaced("copy-images").expect("a");
        let b = Scratch::namespaced("copy-images").expect("b");
        assert_ne!(a.dir(), b.dir(), "two runs with one tag share a directory");
        assert!(
            a.dir()
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("copy-images-")),
            "{}",
            a.dir().display()
        );

        // Dropped empty, a run's directory goes, with an empty mount point in it; the
        // base directory every run shares stays.
        let dir = a.dir().to_path_buf();
        std::fs::create_dir(dir.join("payload")).expect("a mount point");
        drop(a);
        assert!(!dir.exists(), "an empty run directory was left behind");
        assert!(
            Scratch::discover().expect("base").dir().exists(),
            "the shared base went"
        );

        // With something left in it -- a file, or a payload still mounted -- it stays,
        // and so does what is in it: this never removes recursively.
        let dir = b.dir().to_path_buf();
        std::fs::create_dir(dir.join("payload")).expect("a mount point");
        std::fs::write(dir.join("payload/on-the-stick"), b"x").expect("a file");
        drop(b);
        assert!(
            dir.join("payload/on-the-stick").exists(),
            "dropping a run's directory removed what was in it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserve_cleans_up_a_file_a_subprocess_made() {
        let dir = std::env::temp_dir().join("oubliette-scratch-reserve");
        let scratch = Scratch::at(dir.clone(), false).expect("scratch");
        let path = {
            let f = scratch.reserve("made-by-cryptsetup", 16);
            std::fs::write(f.path(), b"pretend header!!").expect("write");
            f.path().to_path_buf()
        };
        assert!(!path.exists(), "reserved file was not cleaned up");
        std::fs::remove_dir_all(&dir).ok();
    }
}
