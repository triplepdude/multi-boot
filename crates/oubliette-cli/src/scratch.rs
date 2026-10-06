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
}

impl Scratch {
    /// Pick the best available scratch directory.
    ///
    /// Creates `oubliette/` under the first writable RAM-backed location. Falls back
    /// to the system temp directory, which may well be on disk — [`Self::ram_backed`]
    /// reports that so the caller can warn.
    pub fn discover() -> std::io::Result<Self> {
        for base in PREFERRED {
            let dir = Path::new(base).join("oubliette");
            if std::fs::create_dir_all(&dir).is_ok() && Self::writable(&dir) {
                Self::restrict(&dir)?;
                return Ok(Self {
                    dir,
                    ram_backed: true,
                });
            }
        }
        let dir = std::env::temp_dir().join("oubliette");
        std::fs::create_dir_all(&dir)?;
        Self::restrict(&dir)?;
        Ok(Self {
            dir,
            ram_backed: false,
        })
    }

    /// A scratch directory namespaced by `tag`.
    ///
    /// Two operations running at once — unlocking two different sticks, or a test
    /// suite running in parallel — would otherwise write headers to the same
    /// filenames under the same directory, and one of them would delete the other's
    /// file out from under it on drop. The tag keeps them apart.
    ///
    /// The tag is reduced to `[A-Za-z0-9._-]` so a container or mapper name cannot
    /// escape the scratch directory.
    pub fn namespaced(tag: &str) -> std::io::Result<Self> {
        let base = Self::discover()?;
        let dir = base.dir.join(sanitize_tag(tag));
        std::fs::create_dir_all(&dir)?;
        Self::restrict(&dir)?;
        Ok(Self {
            dir,
            ram_backed: base.ram_backed,
        })
    }

    /// Use a specific directory.
    pub fn at(dir: PathBuf, ram_backed: bool) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Self::restrict(&dir)?;
        Ok(Self { dir, ram_backed })
    }

    fn writable(dir: &Path) -> bool {
        let probe = dir.join(".probe");
        let ok = std::fs::write(&probe, b"x").is_ok();
        let _ = std::fs::remove_file(&probe);
        ok
    }

    /// Make the directory owner-only. Best effort: on a filesystem that does not
    /// support it the permissions call fails, and that is not a reason to abort.
    fn restrict(dir: &Path) -> std::io::Result<()> {
        // Set via the `std::fs` permission API only, so this stays free of unsafe and
        // of a libc dependency. 0o700 on the directory is the part that matters.
        let mut perms = std::fs::metadata(dir)?.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o700);
        }
        let _ = std::fs::set_permissions(dir, perms);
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
    pub fn put(&self, name: &str, bytes: &[u8]) -> std::io::Result<TransientFile> {
        let path = self.dir.join(name);
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        Ok(TransientFile {
            path,
            len: bytes.len(),
        })
    }

    /// Reserve a path for a file a subprocess will create, cleaned up the same way.
    pub fn reserve(&self, name: &str, expected_len: usize) -> TransientFile {
        TransientFile {
            path: self.dir.join(name),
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
        let s = Scratch::discover().expect("discover");
        // In any normal Linux environment /run or /dev/shm is available. If neither
        // is, the fallback must at least be honest about itself.
        if !s.ram_backed() {
            assert!(s.dir().starts_with(std::env::temp_dir()));
        } else {
            assert!(
                s.dir().starts_with("/run") || s.dir().starts_with("/dev/shm"),
                "claimed RAM-backed but is at {}",
                s.dir().display()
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
        assert!(s.dir().ends_with("default"));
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
