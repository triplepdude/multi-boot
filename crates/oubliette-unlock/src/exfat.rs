//! Where an image sits on the exFAT payload, read without mounting it.
//!
//! # Why this exists
//!
//! casper cannot read the payload. Its `iso-scan/filename=` support, in
//! `scripts/casper-premount/20iso_scan`, finds the image through `find_path` in
//! `scripts/casper-helpers`, which only tries a partition whose filesystem passes
//! `is_supported_fs` -- a fixed list, `ext2|ext3|ext4|xfs|jfs|reiserfs|vfat|ntfs|iso9660|
//! btrfs|udf` -- and then panics with "Could not find the ISO". exFAT is not on it, and
//! the initrd carries no exFAT driver to mount it with if it were. Read out of
//! ubuntu-26.04.1-desktop-amd64.iso's own `/casper/initrd`. So every casper entry on a
//! stick whose images live on exFAT stopped in the initramfs, the plain ones included,
//! and nothing before a real boot could show it.
//!
//! casper has a second way in that needs no filesystem driver at all: given
//! `LIVEMEDIA=<device>` and `LIVEMEDIA_OFFSET=<bytes>` in `/conf/param.conf`, its
//! `check_dev` puts a loop device over that device at that offset and mounts the
//! ISO9660 filesystem it finds there. `20iso_scan` itself hands over a file that way.
//! An image whose bytes are one contiguous run on the payload partition *is* an
//! ISO9660 filesystem at some offset into it, so all that is missing is the offset --
//! and that is what this works out, from the exFAT structures alone: the boot sector's
//! geometry, the directory entries down the path, and the file's cluster run.
//!
//! # What it reads, and what it refuses
//!
//! Read-only, and only what the path needs. An image is accepted only when its data
//! is a single run of clusters: the stream extension says so outright with its
//! `NoFatChain` flag, which is how the Linux driver records a file it could allocate
//! contiguously, or its FAT chain turns out to step one cluster at a time. A
//! fragmented image has no single offset, and is refused by name, as is one whose valid
//! data length stops short of its length -- an interrupted copy, with nothing defined
//! past the point where it stopped.
//!
//! Names are compared ignoring ASCII case, which is how exFAT itself compares them for
//! every name this project writes; a name outside ASCII must match exactly, since the
//! volume's up-case table is not read.

use std::io;

/// Something that can be read at an offset, which is all the reader needs.
pub trait ReadAt {
    /// Fill `buf` from `offset`, or fail.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl ReadAt for std::fs::File {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, buf, offset)
    }
}

impl ReadAt for [u8] {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let start =
            usize::try_from(offset).map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let src = self
            .get(start..end)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

/// Where a file's bytes are, as an offset into the partition and a length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Bytes from the start of the partition to the file's first byte.
    pub offset: u64,
    /// The file's length in bytes.
    pub length: u64,
}

/// Why a file could not be located.
#[derive(Debug)]
pub enum ExfatError {
    /// Reading the partition failed.
    Io(io::Error),
    /// The partition does not carry an exFAT boot sector.
    NotExfat,
    /// The boot sector's geometry is outside what the format allows.
    BadGeometry(&'static str),
    /// A component of the path is not there.
    NotFound(String),
    /// A component that has to be a directory is a file, or the other way round.
    WrongKind(String),
    /// The file's clusters are not one run, so it has no single offset.
    Fragmented(String),
    /// The file's valid data stops before its end: an interrupted copy.
    Incomplete {
        /// The path.
        path: String,
        /// Bytes that were written.
        valid: u64,
        /// Bytes the file claims.
        length: u64,
    },
    /// A cluster chain runs off the volume or loops.
    BadChain(String),
}

impl std::fmt::Display for ExfatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExfatError::Io(e) => write!(f, "could not read the payload partition: {e}"),
            ExfatError::NotExfat => write!(f, "the payload partition is not exFAT"),
            ExfatError::BadGeometry(what) => {
                write!(f, "the payload's exFAT boot sector is damaged: {what}")
            }
            ExfatError::NotFound(p) => write!(f, "{p} is not on the payload partition"),
            ExfatError::WrongKind(p) => {
                write!(f, "{p} on the payload partition is not what the path needs")
            }
            ExfatError::Fragmented(p) => write!(
                f,
                "{p} is stored in pieces on the payload partition, and this family can \
                 only boot an image stored in one piece. Copy it again onto a stick \
                 with room for it in one run: delete it, then copy it back"
            ),
            ExfatError::Incomplete {
                path,
                valid,
                length,
            } => write!(
                f,
                "{path} was not copied completely: {valid} of its {length} bytes were \
                 written. Copy it again"
            ),
            ExfatError::BadChain(p) => {
                write!(f, "the payload's allocation table is damaged around {p}")
            }
        }
    }
}

impl std::error::Error for ExfatError {}

impl From<io::Error> for ExfatError {
    fn from(e: io::Error) -> Self {
        ExfatError::Io(e)
    }
}

/// End of a cluster chain.
const END_OF_CHAIN: u32 = 0xFFFF_FFFF;

/// The geometry from the main boot sector.
#[derive(Debug, Clone, Copy)]
struct Volume {
    fat_offset: u64,
    heap_offset: u64,
    cluster_count: u32,
    root_cluster: u32,
    cluster_bytes: u64,
}

impl Volume {
    fn read(dev: &(impl ReadAt + ?Sized)) -> Result<Self, ExfatError> {
        let mut boot = [0u8; 512];
        dev.read_exact_at(0, &mut boot)?;
        if &boot[3..11] != b"EXFAT   " || boot[510..512] != [0x55, 0xAA] {
            return Err(ExfatError::NotExfat);
        }
        let u32_at =
            |at: usize| u32::from_le_bytes([boot[at], boot[at + 1], boot[at + 2], boot[at + 3]]);
        let sector_shift = boot[108];
        let cluster_shift = boot[109];
        // The specification's bounds: 512 to 4096-byte sectors, and clusters of at most
        // 32 MiB.
        if !(9..=12).contains(&sector_shift) {
            return Err(ExfatError::BadGeometry("sector size"));
        }
        if u32::from(cluster_shift) > 25 - u32::from(sector_shift) {
            return Err(ExfatError::BadGeometry("cluster size"));
        }
        let sector = 1u64 << sector_shift;
        let mut fat_sector = u64::from(u32_at(80));
        // VolumeFlags bit 0 names the active FAT when there are two.
        let flags = u16::from_le_bytes([boot[106], boot[107]]);
        if boot[110] == 2 && flags & 1 == 1 {
            fat_sector += u64::from(u32_at(84));
        }
        let cluster_count = u32_at(92);
        let root_cluster = u32_at(96);
        if cluster_count == 0 || root_cluster < 2 || root_cluster - 2 >= cluster_count {
            return Err(ExfatError::BadGeometry("root directory"));
        }
        Ok(Self {
            fat_offset: fat_sector * sector,
            heap_offset: u64::from(u32_at(88)) * sector,
            cluster_count,
            root_cluster,
            cluster_bytes: sector << cluster_shift,
        })
    }

    /// The byte offset of a cluster in the heap.
    fn cluster_offset(&self, cluster: u32) -> Result<u64, ExfatError> {
        if cluster < 2 || cluster - 2 >= self.cluster_count {
            return Err(ExfatError::BadChain(format!("cluster {cluster}")));
        }
        Ok(self.heap_offset + u64::from(cluster - 2) * self.cluster_bytes)
    }

    /// The FAT entry for a cluster: the next cluster in its chain.
    fn next(&self, dev: &(impl ReadAt + ?Sized), cluster: u32) -> Result<u32, ExfatError> {
        let mut entry = [0u8; 4];
        dev.read_exact_at(self.fat_offset + u64::from(cluster) * 4, &mut entry)?;
        Ok(u32::from_le_bytes(entry))
    }

    /// The clusters of a chain, in order, up to `limit` of them.
    fn chain(
        &self,
        dev: &(impl ReadAt + ?Sized),
        first: u32,
        contiguous: bool,
        limit: u64,
        what: &str,
    ) -> Result<Vec<u32>, ExfatError> {
        let mut out = Vec::new();
        let mut at = first;
        while (out.len() as u64) < limit {
            self.cluster_offset(at)?;
            out.push(at);
            if (out.len() as u64) == limit {
                break;
            }
            at = if contiguous {
                at.checked_add(1)
                    .ok_or_else(|| ExfatError::BadChain(what.to_string()))?
            } else {
                match self.next(dev, at)? {
                    END_OF_CHAIN => break,
                    n => n,
                }
            };
            // A chain longer than the volume has clusters loops.
            if out.len() as u64 > u64::from(self.cluster_count) {
                return Err(ExfatError::BadChain(what.to_string()));
            }
        }
        Ok(out)
    }
}

/// A directory entry set, reduced to what the walk needs.
#[derive(Debug, Clone)]
struct Found {
    name: String,
    directory: bool,
    first_cluster: u32,
    no_fat_chain: bool,
    valid: u64,
    length: u64,
}

/// The entry sets in a directory's data.
fn entries(data: &[u8]) -> Vec<Found> {
    let records: Vec<&[u8]> = data
        .as_chunks::<32>()
        .0
        .iter()
        .map(|r| r.as_slice())
        .collect();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(record) = records.get(i) {
        let kind = record.first().copied().unwrap_or(0);
        if kind == 0x00 {
            break;
        }
        i += 1;
        if kind != 0x85 {
            continue;
        }
        let secondary = usize::from(record.get(1).copied().unwrap_or(0));
        let attributes = u16::from_le_bytes([record[4], record[5]]);
        let Some(stream) = records.get(i).filter(|r| r.first() == Some(&0xC0)) else {
            continue;
        };
        let name_length = usize::from(stream[3]);
        let mut units: Vec<u16> = Vec::new();
        for name in records.iter().skip(i + 1).take(secondary.saturating_sub(1)) {
            if name.first() != Some(&0xC1) {
                break;
            }
            units.extend(
                name[2..32]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c)),
            );
        }
        units.truncate(name_length);
        let u64_at = |r: &[u8], at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&r[at..at + 8]);
            u64::from_le_bytes(b)
        };
        out.push(Found {
            name: String::from_utf16_lossy(&units),
            directory: attributes & 0x10 != 0,
            first_cluster: u32::from_le_bytes([stream[20], stream[21], stream[22], stream[23]]),
            no_fat_chain: stream[1] & 0x02 != 0,
            valid: u64_at(stream, 8),
            length: u64_at(stream, 24),
        });
        i += secondary;
    }
    out
}

/// Read a directory's data: the root's by its chain, any other's by its entry.
fn directory_data(
    dev: &(impl ReadAt + ?Sized),
    vol: &Volume,
    first: u32,
    contiguous: bool,
    length: Option<u64>,
    what: &str,
) -> Result<Vec<u8>, ExfatError> {
    // The root has no length of its own: it is as long as its chain. A cap keeps a
    // damaged one from being read for ever.
    let clusters = match length {
        Some(bytes) => bytes.div_ceil(vol.cluster_bytes),
        None => u64::from(vol.cluster_count),
    };
    let mut data = Vec::new();
    for cluster in vol.chain(dev, first, contiguous, clusters, what)? {
        let mut buf = vec![0u8; usize::try_from(vol.cluster_bytes).unwrap_or(0)];
        dev.read_exact_at(vol.cluster_offset(cluster)?, &mut buf)?;
        data.extend_from_slice(&buf);
        // A directory ends at its first unused entry; there is no need to read past
        // one, and a root without a length would otherwise be read whole.
        if buf.as_chunks::<32>().0.iter().any(|r| r[0] == 0x00) {
            break;
        }
    }
    Ok(data)
}

/// Locate `path` -- `/isos/name.iso` -- on the exFAT filesystem in `dev`.
pub fn locate(dev: &(impl ReadAt + ?Sized), path: &str) -> Result<Extent, ExfatError> {
    let vol = Volume::read(dev)?;
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let Some((file, dirs)) = parts.split_last() else {
        return Err(ExfatError::NotFound(path.to_string()));
    };
    let mut data = directory_data(dev, &vol, vol.root_cluster, false, None, "/")?;
    for dir in dirs {
        let found = find(&data, dir).ok_or_else(|| ExfatError::NotFound(path.to_string()))?;
        if !found.directory {
            return Err(ExfatError::WrongKind(path.to_string()));
        }
        data = directory_data(
            dev,
            &vol,
            found.first_cluster,
            found.no_fat_chain,
            Some(found.length),
            path,
        )?;
    }
    let found = find(&data, file).ok_or_else(|| ExfatError::NotFound(path.to_string()))?;
    if found.directory || found.length == 0 {
        return Err(ExfatError::WrongKind(path.to_string()));
    }
    if found.valid != found.length {
        return Err(ExfatError::Incomplete {
            path: path.to_string(),
            valid: found.valid,
            length: found.length,
        });
    }
    let clusters = found.length.div_ceil(vol.cluster_bytes);
    if !found.no_fat_chain {
        // Allocated through the FAT, which is still one run if every link is to the
        // next cluster along.
        let chain = vol.chain(dev, found.first_cluster, false, clusters, path)?;
        let stepwise = chain.windows(2).all(|w| w[1] == w[0].wrapping_add(1));
        if !stepwise || chain.len() as u64 != clusters {
            return Err(ExfatError::Fragmented(path.to_string()));
        }
    }
    // The last cluster of the run has to be on the volume too.
    let last = u64::from(found.first_cluster) + clusters - 1;
    let last = u32::try_from(last).map_err(|_| ExfatError::BadChain(path.to_string()))?;
    vol.cluster_offset(last)?;
    Ok(Extent {
        offset: vol.cluster_offset(found.first_cluster)?,
        length: found.length,
    })
}

/// The entry named `name` in a directory's data, ignoring ASCII case.
fn find(data: &[u8], name: &str) -> Option<Found> {
    entries(data)
        .into_iter()
        .find(|e| e.name.eq_ignore_ascii_case(name))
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

    /// 512-byte sectors and 4 KiB clusters, the FAT at sector 64 and the heap at sector
    /// 128: small, and laid out the way mkfs.exfat lays out a real one.
    const CLUSTER: usize = 4096;
    const FAT: usize = 64 * 512;
    const HEAP: usize = 128 * 512;
    const CLUSTERS: usize = 200;

    struct Image(Vec<u8>);

    impl Image {
        fn new() -> Self {
            let mut b = vec![0u8; HEAP + CLUSTERS * CLUSTER];
            b[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
            b[3..11].copy_from_slice(b"EXFAT   ");
            b[80..84].copy_from_slice(&64u32.to_le_bytes());
            b[84..88].copy_from_slice(&8u32.to_le_bytes());
            b[88..92].copy_from_slice(&128u32.to_le_bytes());
            b[92..96].copy_from_slice(&(CLUSTERS as u32).to_le_bytes());
            b[96..100].copy_from_slice(&2u32.to_le_bytes());
            b[108] = 9;
            b[109] = 3;
            b[110] = 1;
            b[510..512].copy_from_slice(&[0x55, 0xAA]);
            let mut img = Image(b);
            img.link(&[2]);
            img
        }

        fn cluster_at(c: u32) -> usize {
            HEAP + (c as usize - 2) * CLUSTER
        }

        /// Chain these clusters through the FAT, ending the last.
        fn link(&mut self, clusters: &[u32]) {
            for w in clusters.windows(2) {
                self.fat(w[0], w[1]);
            }
            if let Some(&last) = clusters.last() {
                self.fat(last, END_OF_CHAIN);
            }
        }

        fn fat(&mut self, c: u32, next: u32) {
            let at = FAT + c as usize * 4;
            self.0[at..at + 4].copy_from_slice(&next.to_le_bytes());
        }

        /// Append directory records to a directory's first cluster.
        fn put(&mut self, dir: u32, records: &[[u8; 32]]) {
            let base = Self::cluster_at(dir);
            let mut at = base;
            while self.0[at] != 0 {
                at += 32;
            }
            for r in records {
                self.0[at..at + 32].copy_from_slice(r);
                at += 32;
            }
        }

        fn fill(&mut self, clusters: &[u32], byte: u8) {
            for &c in clusters {
                let at = Self::cluster_at(c);
                self.0[at..at + CLUSTER].fill(byte);
            }
        }
    }

    /// A file or directory entry set: file entry, stream extension, file names.
    fn set(
        name: &str,
        dir: bool,
        first: u32,
        contiguous: bool,
        valid: u64,
        len: u64,
    ) -> Vec<[u8; 32]> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let names = units.len().div_ceil(15);
        let mut file = [0u8; 32];
        file[0] = 0x85;
        file[1] = (1 + names) as u8;
        file[4..6].copy_from_slice(&(if dir { 0x10u16 } else { 0x20 }).to_le_bytes());
        let mut stream = [0u8; 32];
        stream[0] = 0xC0;
        stream[1] = 0x01 | if contiguous { 0x02 } else { 0 };
        stream[3] = units.len() as u8;
        stream[8..16].copy_from_slice(&valid.to_le_bytes());
        stream[20..24].copy_from_slice(&first.to_le_bytes());
        stream[24..32].copy_from_slice(&len.to_le_bytes());
        let mut out = vec![file, stream];
        for chunk in units.chunks(15) {
            let mut n = [0u8; 32];
            n[0] = 0xC1;
            for (i, u) in chunk.iter().enumerate() {
                n[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            out.push(n);
        }
        out
    }

    /// The volume the tests share: what a stick's payload holds, plus the shapes a
    /// file can take on it.
    fn volume() -> Image {
        let mut img = Image::new();
        // What a real root starts with: a label, the allocation bitmap, the up-case
        // table. None of them is a file entry set.
        let mut label = [0u8; 32];
        label[0] = 0x83;
        let mut bitmap = [0u8; 32];
        bitmap[0] = 0x81;
        let mut upcase = [0u8; 32];
        upcase[0] = 0x82;
        img.put(2, &[label, bitmap, upcase]);
        img.put(2, &set("isos", true, 3, true, 4096, 4096));
        img.put(2, &set("oubliette.toml", false, 4, true, 10, 10));

        // A deleted set first: the type bytes with the in-use bit clear.
        let mut gone = set("gone.iso", false, 50, true, 4096, 4096);
        for r in &mut gone {
            r[0] &= 0x7F;
        }
        img.put(3, &gone);
        img.put(
            3,
            &set(
                "contiguous.iso",
                false,
                10,
                true,
                3 * 4096 - 100,
                3 * 4096 - 100,
            ),
        );
        img.fill(&[10, 11, 12], 0xC0);
        img.put(3, &set("chained.iso", false, 20, false, 3 * 4096, 3 * 4096));
        img.link(&[20, 21, 22]);
        img.fill(&[20, 21, 22], 0xCA);
        img.put(
            3,
            &set("fragmented.iso", false, 30, false, 2 * 4096, 2 * 4096),
        );
        img.link(&[30, 32]);
        img.put(3, &set("partial.iso", false, 40, true, 4096, 2 * 4096));
        img.put(
            3,
            &set(
                "a-name-longer-than-fifteen.iso",
                false,
                60,
                true,
                4096,
                4096,
            ),
        );
        img.fill(&[60], 0x10);
        img.put(3, &set("Mixed.ISO", false, 70, true, 4096, 4096));
        img
    }

    fn bytes_at(img: &Image, e: Extent) -> Vec<u8> {
        img.0[e.offset as usize..(e.offset + e.length) as usize].to_vec()
    }

    #[test]
    fn a_contiguous_image_is_found_where_its_bytes_are() {
        let img = volume();
        let e = locate(img.0.as_slice(), "/isos/contiguous.iso").unwrap();
        assert_eq!(e.offset, (HEAP + 8 * CLUSTER) as u64);
        assert_eq!(e.length, 3 * 4096 - 100);
        assert!(bytes_at(&img, e).iter().all(|&b| b == 0xC0));
    }

    #[test]
    fn a_chain_that_steps_one_cluster_at_a_time_is_one_run() {
        // exfat-fuse, and the kernel driver once a file has been grown in place, write
        // the FAT even for a run; what matters is whether the run is unbroken.
        let img = volume();
        let e = locate(img.0.as_slice(), "/isos/chained.iso").unwrap();
        assert_eq!(e.offset, (HEAP + 18 * CLUSTER) as u64);
        assert!(bytes_at(&img, e).iter().all(|&b| b == 0xCA));
    }

    #[test]
    fn a_fragmented_or_unfinished_image_is_refused_by_name() {
        let img = volume();
        match locate(img.0.as_slice(), "/isos/fragmented.iso") {
            Err(ExfatError::Fragmented(p)) => assert_eq!(p, "/isos/fragmented.iso"),
            other => panic!("a fragmented image was accepted: {other:?}"),
        }
        match locate(img.0.as_slice(), "/isos/partial.iso") {
            Err(ExfatError::Incomplete { valid, length, .. }) => {
                assert_eq!((valid, length), (4096, 8192));
            }
            other => panic!("an interrupted copy was accepted: {other:?}"),
        }
    }

    #[test]
    fn names_span_entries_ignore_ascii_case_and_skip_deleted_sets() {
        let img = volume();
        let e = locate(img.0.as_slice(), "/isos/a-name-longer-than-fifteen.iso").unwrap();
        assert!(bytes_at(&img, e).iter().all(|&b| b == 0x10));
        assert!(locate(img.0.as_slice(), "/ISOS/mixed.iso").is_ok());
        // The deleted set is not found, though its bytes are still in the directory.
        assert!(matches!(
            locate(img.0.as_slice(), "/isos/gone.iso"),
            Err(ExfatError::NotFound(_))
        ));
    }

    #[test]
    fn a_path_that_is_not_there_or_not_a_file_is_refused() {
        let img = volume();
        assert!(matches!(
            locate(img.0.as_slice(), "/isos/missing.iso"),
            Err(ExfatError::NotFound(_))
        ));
        assert!(matches!(
            locate(img.0.as_slice(), "/isos"),
            Err(ExfatError::WrongKind(_))
        ));
        assert!(matches!(
            locate(img.0.as_slice(), "/oubliette.toml/x.iso"),
            Err(ExfatError::WrongKind(_))
        ));
    }

    #[test]
    fn anything_that_is_not_exfat_is_refused_before_it_is_walked() {
        let mut img = volume();
        img.0[3..11].copy_from_slice(b"NTFS    ");
        assert!(matches!(
            locate(img.0.as_slice(), "/isos/contiguous.iso"),
            Err(ExfatError::NotExfat)
        ));
        let mut img = volume();
        img.0[108] = 13;
        assert!(matches!(
            locate(img.0.as_slice(), "/isos/contiguous.iso"),
            Err(ExfatError::BadGeometry(_))
        ));
    }

    #[test]
    fn a_looping_chain_is_refused_rather_than_followed() {
        let mut img = volume();
        img.put(3, &set("loop.iso", false, 80, false, 4 * 4096, 4 * 4096));
        img.fat(80, 81);
        img.fat(81, 80);
        assert!(locate(img.0.as_slice(), "/isos/loop.iso").is_err());
    }
}
