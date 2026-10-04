//! Reading and writing raw byte ranges of a block device or image file.
//!
//! The vault lives at a known offset in an unformatted partition, so there is no
//! filesystem to go through. These helpers exist mainly to keep every raw write behind
//! one bounds-checked door: an off-by-one here writes over a user's containers.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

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

/// Size in bytes of a block device or regular file.
///
/// `std::fs::metadata().len()` reports 0 for block devices, so seek to the end
/// instead, which works for both.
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
    const DEFAULT: u64 = 512;
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return DEFAULT;
    };
    // A partition's size lives under its parent for some device classes, but we are
    // always handed a whole device here.
    let candidates = [
        format!("/sys/block/{name}/queue/logical_block_size"),
        format!("/sys/class/block/{name}/queue/logical_block_size"),
    ];
    for c in candidates {
        if let Ok(text) = std::fs::read_to_string(&c) {
            if let Ok(v) = text.trim().parse::<u64>() {
                if v > 0 && v.is_power_of_two() {
                    return v;
                }
            }
        }
    }
    DEFAULT
}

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
        // Whatever this machine has, it must be a sane power of two.
        let s = logical_sector_size(Path::new("/dev/loop0"));
        assert!(
            s.is_power_of_two() && s >= 512,
            "implausible sector size {s}"
        );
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
