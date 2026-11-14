//! ISO9660 probing, and working out how an image wants to be booted.
//!
//! # This parses untrusted input
//!
//! An ISO is a file the user downloaded from the internet, and a boot menu generated
//! from its contents is an attack surface. Everything here is written accordingly:
//!
//! - No panics on malformed input. Every field read is bounds-checked and every
//!   arithmetic operation on a value from the image is checked; a truncated or
//!   hostile image produces an [`IsoError`], never an abort.
//! - The directory walk is bounded in depth, in total records visited, and in how
//!   many bytes it will read, so a cyclic or self-referential directory structure
//!   cannot spin forever. ISO9660 directory records hold raw LBAs with nothing
//!   stopping a child from pointing at its own parent.
//! - Names from the image are never interpreted as paths on the host. They are
//!   compared, case-insensitively, against a fixed list of markers and otherwise
//!   discarded.
//!
//! # Offsets
//!
//! All verified by reading images produced by `xorriso 1.5.6`, not from memory:
//!
//! ```text
//!   sector size                     2048
//!   Primary Volume Descriptor       sector 16 (offset 32768)
//!     +0    descriptor type         1
//!     +1    standard identifier     "CD001"
//!     +6    version                 1
//!     +40   volume identifier       32 bytes, space-padded
//!     +80   volume space size       u32, little-endian then big-endian
//!     +128  logical block size      u16, little-endian then big-endian
//!     +156  root directory record   34 bytes
//!   El Torito boot record           sector 17, descriptor type 0
//!     +7    system identifier       "EL TORITO SPECIFICATION"
//!     +71   boot catalog LBA      u32 little-endian
//!   boot catalog, one 2048-byte sector of 32-byte records
//!     +0    validation entry        header id 1, platform id at +1
//!     +32   initial/default entry   boot indicator at +0: 0x88 bootable, 0x00 not
//!     +64.. section header          0x90, or 0x91 for the last; platform id at +1
//!           section entries         boot indicator at +0, like the default entry
//!     platform id                   0 = x86 BIOS, 0xEF = EFI
//! ```
//!
//! Note that ISO9660 directory names are upper case: an image whose Rock Ridge or
//! Joliet extensions say `casper` records `CASPER` in the base tree. Marker matching
//! is therefore case-insensitive, and that is not cosmetic — matching case-sensitively
//! against lower-case markers finds nothing at all.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{Read, Seek, SeekFrom};

use oubliette_manifest::BootRecipe;

/// ISO9660 logical sector size.
pub const SECTOR_SIZE: u64 = 2048;

/// Sector of the Primary Volume Descriptor.
pub const PVD_SECTOR: u64 = 16;

/// First sector that may hold a volume descriptor.
const FIRST_DESCRIPTOR_SECTOR: u64 = 16;

/// How many descriptor sectors to scan before giving up looking for El Torito.
const MAX_DESCRIPTORS: u64 = 32;

/// Deepest directory nesting the walk will follow.
const MAX_DEPTH: usize = 8;

/// Most directory records the walk will visit in total.
///
/// A bound on work, not on legitimate images: the markers we look for all live within
/// the first couple of levels, so this is reached only by something pathological.
const MAX_RECORDS: usize = 200_000;

/// Largest directory extent the walk will read, in bytes.
const MAX_DIR_EXTENT: u32 = 16 * 1024 * 1024;

/// Most bytes the directory walk will read in total, across every extent.
///
/// The module documentation has promised this bound since it was written, and
/// `MAX_RECORDS` was doing duty for it. It cannot: the record counter and the bytes
/// read are only loosely related, and a crafted image decouples them completely.
///
/// A directory record whose first byte is a small non-zero value fails the `len < 33`
/// check and *breaks* the record loop. So an extent of any size costs **one** record
/// and a read of the whole extent. Fill a root directory with records naming `CASPER`
/// -- a name the walk descends into because it is a marker -- each with a distinct LBA
/// and a 16 MiB size, and every record buys another full extent read for one unit of a
/// 200,000-record budget.
///
/// Measured before this bound existed, on a 24 MiB image with a single sector of such
/// records: the probe read 427,827,200 bytes, seventeen times the size of the file, and
/// then returned `Ok`. A larger root extent scales it linearly; the `visited` set and
/// the image's own length are the only things that cap it at all.
///
/// The walk reads a root directory and the few marker directories below it, because the
/// `useful` check refuses to descend anywhere a marker cannot be. Real images spend
/// kilobytes on that. 64 MiB is far above anything genuine and still a bound.
const MAX_WALK_BYTES: u64 = 64 * 1024 * 1024;

/// Why an image could not be probed.
#[derive(Debug, thiserror::Error)]
pub enum IsoError {
    /// Reading the image failed.
    #[error("reading the image at offset {offset}: {source}")]
    Io {
        /// Offset being read.
        offset: u64,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The image is not ISO9660.
    #[error("not an ISO9660 image: expected \"CD001\" at offset {}, found {found:?}", PVD_SECTOR * SECTOR_SIZE + 1)]
    NotIso9660 {
        /// What was there instead.
        found: String,
    },
    /// The image is too short to hold a volume descriptor.
    #[error("image is {0} bytes, too short to contain a Primary Volume Descriptor")]
    TooShort(u64),
    /// A structural field was impossible.
    #[error("malformed image: {0}")]
    Malformed(String),
    /// The logical block size is legal in the standard but not 2048.
    #[error(
        "the image declares a logical block size of {0} bytes. Every offset in an \
         ISO9660 image is a block number, and this parser converts them with 2048, \
         which is what every ISO producer in use emits -- so an image like this would \
         be read at the wrong offsets throughout rather than read wrongly in one \
         place. If you have such an image, it is worth hearing about."
    )]
    UnsupportedBlockSize(u16),
    /// The image is shorter than the volume it declares.
    #[error(
        "the image declares a volume of {declared} bytes and the file is {actual}, \
         which is {short} bytes short. The file is incomplete -- an interrupted \
         download is the usual cause. Fetch it again."
    )]
    Truncated {
        /// Bytes the Primary Volume Descriptor says the volume occupies.
        declared: u64,
        /// Bytes the file actually holds.
        actual: u64,
        /// How many are missing.
        short: u64,
    },
}

/// What the probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// Volume identifier from the PVD, trailing spaces trimmed.
    pub volume_id: String,
    /// Logical block size declared by the PVD.
    pub logical_block_size: u16,
    /// Volume space size in logical blocks.
    pub volume_blocks: u32,
    /// Whether an El Torito boot record is present.
    pub el_torito: bool,
    /// Platform ids from the boot catalog: the validation entry's, then every section
    /// header's, in catalog order and without repeats. `0` is x86 BIOS, `0xEF` is EFI.
    pub boot_platforms: Vec<u8>,
    /// Marker paths found in the directory tree, upper case, slash-separated.
    pub markers: Vec<String>,
    /// Whether the image ships its own `/boot/grub/loopback.cfg`.
    ///
    /// When true, the boot menu should hand control to it rather than construct a
    /// command line, because the image's authors already know the right one.
    pub has_loopback_cfg: bool,
    /// The boot recipe inferred from the markers.
    pub recipe: BootRecipe,
}

impl Probe {
    /// Whether the image declares an EFI boot entry in its El Torito catalog.
    pub fn has_efi_boot(&self) -> bool {
        self.boot_platforms.contains(&0xEF)
    }

    /// Whether the image declares a legacy x86 BIOS boot entry.
    pub fn has_bios_boot(&self) -> bool {
        self.boot_platforms.contains(&0x00)
    }
}

/// A marker that identifies a distribution family.
struct Marker {
    /// Path to look for, upper case and slash-separated.
    path: &'static str,
    /// Whether it must be a directory.
    directory: bool,
    /// Recipe it implies.
    recipe: BootRecipe,
}

/// Paths that indicate a capability rather than a family.
///
/// `BOOT/GRUB/LOOPBACK.CFG` is the valuable one. It is a GRUB convention: a config the
/// image ships for a host bootloader to `source` after `loopback`-mounting it, with
/// `$iso_path` as the variable it expects the host to have set. Ubuntu ships one doing
/// exactly `iso-scan/filename=${iso_path}`, so when it is present the correct boot
/// recipe is "use theirs" and we need guess nothing about kernel paths or command
/// lines.
const LOOPBACK_CFG: &str = "BOOT/GRUB/LOOPBACK.CFG";

/// Markers in priority order. The first match wins.
///
/// Ordering matters where an image carries more than one. A Windows installer and an
/// Ubuntu live image both ship `/EFI/BOOT/BOOTX64.EFI`, so the specific markers must
/// be tested before the generic EFI one — otherwise everything looks like a bare EFI
/// chainload and no persistence or injection is ever set up.
const MARKERS: &[Marker] = &[
    // Ubuntu and derivatives.
    Marker {
        path: "CASPER",
        directory: true,
        recipe: BootRecipe::Casper,
    },
    // Debian live-boot. Checked after casper because some Ubuntu derivatives ship both.
    Marker {
        path: "LIVE",
        directory: true,
        recipe: BootRecipe::LiveBoot,
    },
    // dracut dmsquash-live: Fedora, RHEL and relatives.
    //
    // The *file*, not the directory, and this is the second version of this marker.
    // A directory called `LiveOS` was too loose in a way that mattered: Artix Linux
    // puts its live system there too and is not dracut at all. Read out of
    // `artix-plasma-openrc-20260813-x86_64.iso`, which has a `.artix` marker at the
    // top level, no `/arch`, and
    //
    //     /LiveOS/livefs.img        62812160
    //     /LiveOS/rootfs.img      2109718528
    //
    // where Fedora 44, AlmaLinux 10.2 and Rocky 10.2 all have `/LiveOS/squashfs.img`
    // and nothing else. Artix boots through artools, whose own GRUB config asks for
    // `label=ARTIX_202608 overlay=livefs` and knows nothing of `root=live:CDLABEL=`
    // or `rd.live.image` -- so classifying it as dracut produced a menu entry that
    // looked confident and could not boot. `squashfs.img` is the file dmsquash-live
    // actually opens, so keying on it makes the marker claim exactly what the recipe
    // needs.
    Marker {
        path: "LIVEOS/SQUASHFS.IMG",
        directory: false,
        recipe: BootRecipe::Dracut,
    },
    // archiso.
    Marker {
        path: "ARCH",
        directory: true,
        recipe: BootRecipe::Archiso,
    },
    // Windows installer. No Linux recipe applies; the EFI loader is chainloaded.
    Marker {
        path: "SOURCES/INSTALL.WIM",
        directory: false,
        recipe: BootRecipe::EfiChainload,
    },
    Marker {
        path: "SOURCES/INSTALL.ESD",
        directory: false,
        recipe: BootRecipe::EfiChainload,
    },
    // Generic, last.
    Marker {
        path: "EFI/BOOT",
        directory: true,
        recipe: BootRecipe::EfiChainload,
    },
];

/// Random access over an image.
///
/// A trait so tests can probe an in-memory image without writing a file, and so a
/// multi-gigabyte ISO is never read into memory: a probe touches a few sectors.
pub trait ImageRead {
    /// Fill `buf` from `offset`.
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), IsoError>;
    /// Total length in bytes.
    fn len(&mut self) -> Result<u64, IsoError>;
    /// Whether the image is empty.
    fn is_empty(&mut self) -> Result<bool, IsoError> {
        Ok(self.len()? == 0)
    }
}

impl ImageRead for &[u8] {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), IsoError> {
        let start = usize::try_from(offset).map_err(|_| IsoError::Io {
            offset,
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset too large"),
        })?;
        let end = start.checked_add(buf.len()).ok_or(IsoError::Io {
            offset,
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "range overflows"),
        })?;
        if end > <[u8]>::len(self) {
            return Err(IsoError::Io {
                offset,
                source: std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
            });
        }
        buf.copy_from_slice(&self[start..end]);
        Ok(())
    }

    fn len(&mut self) -> Result<u64, IsoError> {
        Ok(<[u8]>::len(self) as u64)
    }
}

/// An image backed by a file.
pub struct FileImage {
    file: std::fs::File,
    size: u64,
}

impl FileImage {
    /// Open an image.
    pub fn open(path: &std::path::Path) -> Result<Self, IsoError> {
        let mut file =
            std::fs::File::open(path).map_err(|source| IsoError::Io { offset: 0, source })?;
        let size = file
            .seek(SeekFrom::End(0))
            .map_err(|source| IsoError::Io { offset: 0, source })?;
        Ok(Self { file, size })
    }
}

impl ImageRead for FileImage {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), IsoError> {
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|source| IsoError::Io { offset, source })?;
        self.file
            .read_exact(buf)
            .map_err(|source| IsoError::Io { offset, source })
    }

    fn len(&mut self) -> Result<u64, IsoError> {
        Ok(self.size)
    }
}

/// Read a little-endian u32 from `buf` at `at`, or report a malformed image.
fn le_u32(buf: &[u8], at: usize, what: &str) -> Result<u32, IsoError> {
    buf.get(at..at + 4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| IsoError::Malformed(format!("{what} runs past the end of its sector")))
}

/// Read a little-endian u16 from `buf` at `at`.
fn le_u16(buf: &[u8], at: usize, what: &str) -> Result<u16, IsoError> {
    buf.get(at..at + 2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| IsoError::Malformed(format!("{what} runs past the end of its sector")))
}

/// Trim an ISO9660 `strA`/`strD` field: trailing spaces and NULs, non-printables out.
fn trim_iso_string(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .rposition(|&b| b != b' ' && b != 0)
        .map_or(0, |p| p + 1);
    raw[..end]
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '?'
            }
        })
        .collect()
}

/// Probe an image.
pub fn probe<R: ImageRead>(image: &mut R) -> Result<Probe, IsoError> {
    let size = image.len()?;
    let pvd_offset = PVD_SECTOR * SECTOR_SIZE;
    if size < pvd_offset + SECTOR_SIZE {
        return Err(IsoError::TooShort(size));
    }

    let mut pvd = vec![0u8; SECTOR_SIZE as usize];
    image.read_exact_at(pvd_offset, &mut pvd)?;

    if pvd.first() != Some(&1) || pvd.get(1..6) != Some(b"CD001") {
        return Err(IsoError::NotIso9660 {
            found: trim_iso_string(pvd.get(1..6).unwrap_or(&[])),
        });
    }

    let volume_id = trim_iso_string(pvd.get(40..72).ok_or_else(|| {
        IsoError::Malformed("PVD is shorter than its volume identifier field".into())
    })?);
    let volume_blocks = le_u32(&pvd, 80, "volume space size")?;
    let logical_block_size = le_u16(&pvd, 128, "logical block size")?;

    // A block size that is not 2048 is legal in the standard and essentially unheard of
    // in practice. Rather than silently compute wrong offsets, say so.
    //
    // "Say so" has to mean 2048 exactly, which is what this used to get wrong: it
    // accepted any power of two, and then every block-number-to-offset conversion below
    // -- the El Torito catalog, each directory extent, each file read -- multiplies by
    // the constant 2048. A 512-byte image would have been read at four times every
    // offset it meant, which does not fail: it finds no markers, infers no family, and
    // reports an image as unrecognized that is perfectly bootable, or finds a marker
    // where there is none.
    //
    // Nothing in use emits anything else. El Torito itself is specified in 2048-byte
    // virtual sectors, and xorriso and genisoimage have no option to change it.
    if logical_block_size != SECTOR_SIZE as u16 {
        return Err(IsoError::UnsupportedBlockSize(logical_block_size));
    }

    // The volume space size against the file length, which nothing compared. An
    // interrupted download is an ISO9660 image in every respect the parser could see:
    // the descriptors are at the front, the markers are near the front, so a half-
    // downloaded image probes as good, gets a digest computed over its own truncated
    // bytes -- so the digest matches -- and is installed. It then does not boot, and
    // the reason is not on the stick.
    //
    // One-sided, and that is not an oversight. Measured against xorriso 1.5.6: a plain
    // image and a GPT-hybrid image both declare exactly the file's length, while
    // `-append_partition` puts data after the volume and leaves the file far larger
    // than the volume it declares (507904 bytes of file for 69632 declared). Images
    // with an appended partition are ordinary -- it is how several distributions ship
    // -- so a longer file than declared is normal and only a shorter one is wrong.
    let declared = u64::from(volume_blocks) * u64::from(logical_block_size);
    if size < declared {
        return Err(IsoError::Truncated {
            declared,
            actual: size,
            short: declared - size,
        });
    }

    let (el_torito, boot_platforms) = probe_el_torito(image, size)?;

    // The root directory record is embedded in the PVD at offset 156.
    let root = pvd.get(156..190).ok_or_else(|| {
        IsoError::Malformed("PVD is shorter than its root directory record".into())
    })?;
    let root_lba = le_u32(root, 2, "root directory extent")?;
    let root_size = le_u32(root, 10, "root directory size")?;

    let (markers, loopback_usable) = find_markers(image, size, root_lba, root_size)?;
    let recipe = infer_recipe(&markers);
    let has_loopback_cfg =
        loopback_usable && markers.iter().any(|m| m.eq_ignore_ascii_case(LOOPBACK_CFG));

    Ok(Probe {
        volume_id,
        logical_block_size,
        volume_blocks,
        el_torito,
        boot_platforms,
        markers,
        has_loopback_cfg,
        recipe,
    })
}

/// Look for an El Torito boot record and read its catalog's platform id.
fn probe_el_torito<R: ImageRead>(image: &mut R, size: u64) -> Result<(bool, Vec<u8>), IsoError> {
    let mut sector = vec![0u8; SECTOR_SIZE as usize];
    for s in FIRST_DESCRIPTOR_SECTOR..FIRST_DESCRIPTOR_SECTOR + MAX_DESCRIPTORS {
        let offset = s * SECTOR_SIZE;
        if offset + SECTOR_SIZE > size {
            break;
        }
        image.read_exact_at(offset, &mut sector)?;
        if sector.get(1..6) != Some(b"CD001") {
            break;
        }
        match sector.first() {
            // Terminator: no more descriptors.
            Some(0xff) => break,
            Some(0) => {
                // Boot record. Only El Torito is of interest.
                if sector.get(7..30) != Some(b"EL TORITO SPECIFICATION") {
                    continue;
                }
                let catalog_lba = le_u32(&sector, 71, "El Torito boot catalog pointer")?;
                let mut platforms = Vec::new();
                let cat_offset = u64::from(catalog_lba) * SECTOR_SIZE;
                if cat_offset + SECTOR_SIZE <= size {
                    let mut cat = vec![0u8; SECTOR_SIZE as usize];
                    image.read_exact_at(cat_offset, &mut cat)?;
                    // Validation entry: header id 1, platform at offset 1.
                    if cat.first() == Some(&1) {
                        if let Some(&p) = cat.get(1) {
                            platforms.push(p);
                        }
                    }
                    // Section headers (id 0x90, or 0x91 for the last one) also carry a
                    // platform id, which is how a hybrid image advertises both BIOS and
                    // EFI. Every 32-byte record after the validation entry is looked
                    // at, headers are read, and nothing ends the scan before the sector
                    // does.
                    //
                    // It used to stop at the first record whose first byte was 0x00,
                    // taking that for the end of the catalog. But the record at offset
                    // 32 is the initial/default entry, not a header, and its first
                    // byte is the boot indicator: 0x88 for bootable, 0x00 for not. A
                    // catalog whose default entry is marked not bootable -- which the
                    // specification allows and which a crafted image showed -- ended
                    // the scan right there, before the EFI section header at offset 64
                    // was read, and the image was reported as not EFI-bootable:
                    // "EFI bootable: false" from catalog-add and in the installer's
                    // page. Section entries have the same first byte and so had the
                    // same effect wherever one sat. Zero padding after the last entry
                    // is harmless to scan, since a zero record starts with neither
                    // header id, and the sector is one read whatever is done with it.
                    //
                    // `as_chunks`, not `chunks_exact(32)`: the sector is exactly 64
                    // records, the remainder is empty by construction, and clippy on
                    // Rust 1.100 (GitHub's stable) refuses a constant chunk size spelt
                    // the other way -- which is how run 143 failed on this line while
                    // an older local toolchain let it through.
                    for record in cat.as_chunks::<32>().0.iter().skip(1) {
                        if let (Some(0x90 | 0x91), Some(&p)) = (record.first(), record.get(1)) {
                            if !platforms.contains(&p) {
                                platforms.push(p);
                            }
                        }
                    }
                }
                return Ok((true, platforms));
            }
            _ => {}
        }
    }
    Ok((false, Vec::new()))
}

/// One pending directory in the walk.
struct Pending {
    lba: u32,
    size: u32,
    prefix: String,
    depth: usize,
}

/// The most of a `loopback.cfg` that is read to decide whether it is usable.
///
/// Every real one is a few hundred bytes to a few kilobytes. The cap is here so that a
/// file claiming to be enormous cannot make a probe allocate.
const MAX_LOOPBACK_CFG: u32 = 64 * 1024;

/// Whether a `loopback.cfg` can actually be handed control, by its contents.
///
/// A config that reads `${prefix}` cannot, and this is measured rather than reasoned:
/// GRUB's `configfile` opens a new environment context and sets `prefix` to the
/// *host's* GRUB directory inside it, so setting `prefix` before the hand-off has no
/// effect at all. Booting a stick under OVMF with a test image whose `loopback.cfg`
/// printed its own environment gave, with `set prefix=(loop)/boot/grub; export prefix`
/// on the line immediately before `configfile`:
///
/// ```text
/// DIAG-PREFIX=[(hd0,gpt1)/EFI/oubliette]
/// DIAG-ROOT=[loop]
/// ```
///
/// So `$root` carries into the sourced config and `$prefix` does not. grml's
/// `loopback.cfg` is one line, `source "${prefix}/grub.cfg"`, which under the hand-off
/// reads the host's own `grub.cfg` instead of the image's: a recursion, or a menu with
/// nothing to do with the image. Ubuntu's is self-contained and never mentions
/// `prefix`, which is why this was invisible until an image that does came up.
///
/// An image like that is not broken and needs no special case -- it simply has to be
/// booted by its family's command line like any image with no `loopback.cfg` at all,
/// so what the probe reports is "ships a *usable* one".
fn loopback_cfg_is_usable(text: &str) -> bool {
    !text.contains("$prefix") && !text.contains("${prefix}")
}

/// Walk the directory tree looking for the fixed marker paths.
///
/// Returns the markers found, and whether a `loopback.cfg` among them is one that can
/// be handed control. See [`loopback_cfg_is_usable`].
fn find_markers<R: ImageRead>(
    image: &mut R,
    size: u64,
    root_lba: u32,
    root_size: u32,
) -> Result<(Vec<String>, bool), IsoError> {
    let mut found: Vec<String> = Vec::new();
    let mut loopback_usable = false;
    let mut wanted: Vec<&str> = MARKERS.iter().map(|m| m.path).collect();
    wanted.push(LOOPBACK_CFG);

    let mut queue = vec![Pending {
        lba: root_lba,
        size: root_size,
        prefix: String::new(),
        depth: 0,
    }];
    let mut visited: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut records = 0usize;
    let mut bytes_read = 0u64;

    while let Some(dir) = queue.pop() {
        if dir.depth > MAX_DEPTH || dir.size == 0 || dir.size > MAX_DIR_EXTENT {
            continue;
        }
        // A directory record holds a raw LBA, and nothing stops a child pointing at an
        // ancestor. Without this the walk would not terminate on a malformed image.
        if !visited.insert(dir.lba) {
            continue;
        }
        let start = u64::from(dir.lba) * SECTOR_SIZE;
        let extent = u64::from(dir.size);
        if start.saturating_add(extent) > size {
            continue;
        }

        // The budget is charged before the read, not after, so the last extent cannot
        // take the total arbitrarily far past the bound.
        bytes_read = bytes_read.saturating_add(extent);
        if bytes_read > MAX_WALK_BYTES {
            return Err(IsoError::Malformed(format!(
                "directory tree would need more than {MAX_WALK_BYTES} bytes of reads; \
                 refusing to continue"
            )));
        }
        let mut buf = vec![0u8; dir.size as usize];
        image.read_exact_at(start, &mut buf)?;

        let mut i = 0usize;
        while i < buf.len() {
            records += 1;
            if records > MAX_RECORDS {
                return Err(IsoError::Malformed(format!(
                    "directory tree has more than {MAX_RECORDS} records; refusing to continue"
                )));
            }
            let len = buf[i] as usize;
            if len == 0 {
                // Records do not straddle a logical sector; skip to the next one.
                let next = (i / SECTOR_SIZE as usize + 1) * SECTOR_SIZE as usize;
                if next <= i {
                    break;
                }
                i = next;
                continue;
            }
            if len < 33 || i + len > buf.len() {
                break;
            }
            let rec = &buf[i..i + len];
            let child_lba = le_u32(rec, 2, "directory record extent")?;
            let child_size = le_u32(rec, 10, "directory record size")?;
            let flags = rec[25];
            let is_dir = flags & 0x02 != 0;
            let name_len = rec[32] as usize;
            let name_raw = rec.get(33..33 + name_len).unwrap_or(&[]);

            // "." and ".." are encoded as a single 0x00 or 0x01 byte.
            let is_dot = name_len == 1 && (name_raw == [0u8] || name_raw == [1u8]);
            if !is_dot {
                // Strip the ";1" version suffix ISO9660 appends to file names.
                let name = trim_iso_string(name_raw);
                let name = name.split(';').next().unwrap_or(&name).to_ascii_uppercase();
                let path = if dir.prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{}", dir.prefix, name)
                };

                for m in MARKERS {
                    if m.path.eq_ignore_ascii_case(&path)
                        && m.directory == is_dir
                        && !found.contains(&path)
                    {
                        found.push(path.clone());
                    }
                }
                // Capability paths are files and carry no recipe of their own.
                if !is_dir && LOOPBACK_CFG.eq_ignore_ascii_case(&path) && !found.contains(&path) {
                    // Read it rather than take its presence as the answer. A failure
                    // here is not fatal: a loopback.cfg that cannot be read is one
                    // that cannot be handed control either, which is what `false`
                    // already says.
                    loopback_usable = read_small_file(image, size, child_lba, child_size)
                        .map(|text| loopback_cfg_is_usable(&text))
                        .unwrap_or(false);
                    found.push(path.clone());
                }

                // Only descend where a marker could still be below us, so a large
                // image is not walked exhaustively for no reason.
                if is_dir && dir.depth < MAX_DEPTH {
                    let useful = wanted.iter().any(|w| {
                        let w = w.to_ascii_uppercase();
                        w.starts_with(&format!("{path}/")) || w == path
                    });
                    if useful {
                        queue.push(Pending {
                            lba: child_lba,
                            size: child_size,
                            prefix: path,
                            depth: dir.depth + 1,
                        });
                    }
                }
            }
            i += len;
        }
    }

    found.sort();
    Ok((found, loopback_usable))
}

/// Read a small file from the image, as lossy UTF-8.
///
/// Only used for a `loopback.cfg`, whose contents decide whether it can be handed
/// control. Bounded by [`MAX_LOOPBACK_CFG`] and by the image's own length, because
/// both of those numbers come out of the image.
fn read_small_file<R: ImageRead>(
    image: &mut R,
    size: u64,
    lba: u32,
    len: u32,
) -> Result<String, IsoError> {
    if len == 0 || len > MAX_LOOPBACK_CFG {
        return Err(IsoError::Malformed(format!(
            "a loopback.cfg of {len} bytes is not plausible"
        )));
    }
    let offset = u64::from(lba) * SECTOR_SIZE;
    if offset.saturating_add(u64::from(len)) > size {
        return Err(IsoError::Malformed(
            "a loopback.cfg extends past the end of the image".into(),
        ));
    }
    let mut buf = vec![0u8; len as usize];
    image.read_exact_at(offset, &mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Pick a recipe from the markers found, honoring `MARKERS` order.
pub fn infer_recipe(markers: &[String]) -> BootRecipe {
    for m in MARKERS {
        if markers.iter().any(|f| f.eq_ignore_ascii_case(m.path)) {
            return m.recipe;
        }
    }
    BootRecipe::Unknown
}

/// SHA-256 of a file, as lowercase hex.
///
/// Recorded in the manifest so boot can verify an image has not changed. An ISO
/// silently corrupted by a failing stick is a miserable thing to diagnose from the
/// symptoms, and a recorded digest turns it into one clear message.
pub fn sha256_file(path: &std::path::Path) -> Result<String, IsoError> {
    use sha2::{Digest, Sha256};

    let mut file =
        std::fs::File::open(path).map_err(|source| IsoError::Io { offset: 0, source })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut offset = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|source| IsoError::Io { offset, source })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        offset += n as u64;
    }
    Ok(hex::encode(hasher.finalize()))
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

    /// Build a minimal but structurally valid ISO9660 image in memory.
    ///
    /// Synthesized rather than committed as a fixture: CI rejects binary artifacts in
    /// the tree, and a generated image makes the structure under test visible here
    /// instead of opaque.
    struct IsoBuilder {
        sectors: Vec<[u8; SECTOR_SIZE as usize]>,
    }

    impl IsoBuilder {
        fn new() -> Self {
            Self {
                sectors: vec![[0u8; SECTOR_SIZE as usize]; 24],
            }
        }

        fn sector_mut(&mut self, n: usize) -> &mut [u8; SECTOR_SIZE as usize] {
            while self.sectors.len() <= n {
                self.sectors.push([0u8; SECTOR_SIZE as usize]);
            }
            &mut self.sectors[n]
        }

        /// Write a directory record into `buf` at `at`, returning its length.
        fn write_record(
            buf: &mut [u8],
            at: usize,
            name: &str,
            lba: u32,
            size: u32,
            dir: bool,
        ) -> usize {
            let name_bytes = name.as_bytes();
            let mut len = 33 + name_bytes.len();
            if len % 2 == 1 {
                len += 1; // records are padded to even length
            }
            buf[at] = len as u8;
            buf[at + 2..at + 6].copy_from_slice(&lba.to_le_bytes());
            buf[at + 6..at + 10].copy_from_slice(&lba.to_be_bytes());
            buf[at + 10..at + 14].copy_from_slice(&size.to_le_bytes());
            buf[at + 14..at + 18].copy_from_slice(&size.to_be_bytes());
            buf[at + 25] = if dir { 0x02 } else { 0x00 };
            buf[at + 32] = name_bytes.len() as u8;
            buf[at + 33..at + 33 + name_bytes.len()].copy_from_slice(name_bytes);
            len
        }

        fn pvd(&mut self, volume_id: &str, root_lba: u32, root_size: u32) -> &mut Self {
            let s = self.sector_mut(PVD_SECTOR as usize);
            s[0] = 1;
            s[1..6].copy_from_slice(b"CD001");
            s[6] = 1;
            let id = format!("{volume_id:<32}");
            s[40..72].copy_from_slice(&id.as_bytes()[..32]);
            s[80..84].copy_from_slice(&200u32.to_le_bytes());
            s[84..88].copy_from_slice(&200u32.to_be_bytes());
            s[128..130].copy_from_slice(&2048u16.to_le_bytes());
            s[130..132].copy_from_slice(&2048u16.to_be_bytes());
            // Root directory record, embedded at offset 156.
            let mut rec = [0u8; 34];
            Self::write_record(&mut rec, 0, "\0", root_lba, root_size, true);
            rec[0] = 34;
            s[156..190].copy_from_slice(&rec);
            self
        }

        fn terminator(&mut self, sector: usize) -> &mut Self {
            let s = self.sector_mut(sector);
            s[0] = 0xff;
            s[1..6].copy_from_slice(b"CD001");
            self
        }

        fn el_torito(&mut self, sector: usize, catalog_lba: u32) -> &mut Self {
            let s = self.sector_mut(sector);
            s[0] = 0;
            s[1..6].copy_from_slice(b"CD001");
            s[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
            s[71..75].copy_from_slice(&catalog_lba.to_le_bytes());
            self
        }

        fn boot_catalog(&mut self, lba: u32, platforms: &[u8]) -> &mut Self {
            let s = self.sector_mut(lba as usize);
            s[0] = 1; // validation entry
            s[1] = platforms.first().copied().unwrap_or(0);
            // Additional platforms as section headers.
            for (i, p) in platforms.iter().skip(1).enumerate() {
                let at = 32 + i * 32;
                s[at] = 0x90;
                s[at + 1] = *p;
            }
            self
        }

        /// Write raw 32-byte records into a boot catalog sector at the given offsets.
        ///
        /// `boot_catalog` above puts section headers from offset 32 on, which is where
        /// a real catalog has its initial/default entry; it is kept as it is because
        /// the tests built on it describe what they describe. This one is for a catalog
        /// shaped like the real thing, record by record.
        fn boot_catalog_records(&mut self, lba: u32, records: &[(usize, [u8; 32])]) -> &mut Self {
            let s = self.sector_mut(lba as usize);
            for (at, record) in records {
                s[*at..*at + 32].copy_from_slice(record);
            }
            self
        }

        /// Write a directory extent containing `.`, `..` and the given children.
        fn directory(&mut self, lba: u32, children: &[(&str, u32, bool)]) -> &mut Self {
            let mut buf = [0u8; SECTOR_SIZE as usize];
            let mut at = 0usize;
            at += Self::write_record(&mut buf, at, "\0", lba, SECTOR_SIZE as u32, true);
            at += Self::write_record(&mut buf, at, "\u{1}", lba, SECTOR_SIZE as u32, true);
            for (name, child_lba, is_dir) in children {
                at +=
                    Self::write_record(&mut buf, at, name, *child_lba, SECTOR_SIZE as u32, *is_dir);
            }
            *self.sector_mut(lba as usize) = buf;
            self
        }

        /// Put a file's contents at a sector.
        ///
        /// The directory record written by `directory` claims one sector, which is
        /// what the real thing does for anything small, so the contents are padded
        /// with NULs. Needed because the probe now reads a `loopback.cfg` rather than
        /// taking its presence as the answer.
        fn contents(&mut self, lba: u32, text: &str) -> &mut Self {
            let s = self.sector_mut(lba as usize);
            let bytes = text.as_bytes();
            assert!(bytes.len() <= SECTOR_SIZE as usize, "test file too large");
            s[..bytes.len()].copy_from_slice(bytes);
            self
        }

        /// Assemble the image, declaring the volume size it actually has.
        ///
        /// `pvd` cannot know it: sectors are added after it is called. So the field is
        /// patched here, which is also what a real producer does -- it writes the
        /// volume size once it knows how big the volume turned out.
        ///
        /// Before the probe compared the two, every fixture here declared 200 blocks
        /// and held 24 sectors, and nothing minded. A synthesizer that produces images
        /// no real tool would produce is a synthesizer the parser can be wrong about
        /// in company, which is the one failure these fixtures exist to avoid.
        fn build(&self) -> Vec<u8> {
            let mut out: Vec<u8> = self
                .sectors
                .iter()
                .flat_map(|s| s.iter().copied())
                .collect();
            let blocks = self.sectors.len() as u32;
            let at = PVD_SECTOR as usize * SECTOR_SIZE as usize;
            if out.len() >= at + 88 {
                out[at + 80..at + 84].copy_from_slice(&blocks.to_le_bytes());
                out[at + 84..at + 88].copy_from_slice(&blocks.to_be_bytes());
            }
            out
        }
    }

    fn ubuntu_like() -> Vec<u8> {
        let mut b = IsoBuilder::new();
        b.pvd("UBUNTU_TEST", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("CASPER", 20, true), ("EFI", 21, true)])
            .directory(20, &[("VMLINUZ", 22, false)])
            .directory(21, &[("BOOT", 23, true)])
            .directory(23, &[("BOOTX64.EFI", 24, false)]);
        b.build()
    }

    #[test]
    fn reads_the_primary_volume_descriptor() {
        let image = ubuntu_like();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert_eq!(p.volume_id, "UBUNTU_TEST");
        assert_eq!(p.logical_block_size, 2048);
        // The volume the image declares is the volume the image has. The builder used
        // to declare a fixed 200 blocks for a 24-sector image and this asserted the
        // 200, which pinned the inconsistency in place.
        assert_eq!(u64::from(p.volume_blocks) * SECTOR_SIZE, image.len() as u64);
    }

    #[test]
    fn finds_markers_and_infers_casper() {
        let image = ubuntu_like();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(p.markers.contains(&"CASPER".to_string()), "{:?}", p.markers);
        assert!(
            p.markers.contains(&"EFI/BOOT".to_string()),
            "{:?}",
            p.markers
        );
        // Specific marker must win over the generic EFI one.
        assert_eq!(p.recipe, BootRecipe::Casper);
    }

    #[test]
    fn a_windows_installer_is_recognized_before_the_generic_efi_marker() {
        // Both a Windows installer and an Ubuntu image ship EFI/BOOT/BOOTX64.EFI. If
        // the generic marker won, nothing would ever get a specific recipe.
        let mut b = IsoBuilder::new();
        b.pvd("WIN_TEST", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("SOURCES", 20, true), ("EFI", 21, true)])
            .directory(20, &[("INSTALL.WIM", 22, false)])
            .directory(21, &[("BOOT", 23, true)]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(
            p.markers.contains(&"SOURCES/INSTALL.WIM".to_string()),
            "{:?}",
            p.markers
        );
        assert_eq!(p.recipe, BootRecipe::EfiChainload);
    }

    #[test]
    fn each_family_marker_maps_to_its_recipe() {
        for (name, want) in [
            ("CASPER", BootRecipe::Casper),
            ("LIVE", BootRecipe::LiveBoot),
            ("ARCH", BootRecipe::Archiso),
        ] {
            let mut b = IsoBuilder::new();
            b.pvd("X", 18, SECTOR_SIZE as u32)
                .terminator(17)
                .directory(18, &[(name, 20, true)])
                .directory(20, &[]);
            let image = b.build();
            let p = probe(&mut image.as_slice()).expect("should probe");
            assert_eq!(p.recipe, want, "marker {name} gave {:?}", p.recipe);
        }

        // dracut's marker is the squashfs itself rather than the directory holding
        // it, so it needs a file inside.
        let mut b = IsoBuilder::new();
        b.pvd("FEDORA", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("LIVEOS", 20, true)])
            .directory(20, &[("SQUASHFS.IMG", 21, false)]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert_eq!(p.recipe, BootRecipe::Dracut, "{:?}", p.markers);
    }

    #[test]
    fn a_liveos_directory_without_a_squashfs_is_not_dracut() {
        // Artix Linux puts its live system in /LiveOS and is not dracut: it has
        // livefs.img and rootfs.img there, boots through artools, and its own GRUB
        // config asks for `overlay=livefs` rather than `root=live:CDLABEL=` or
        // `rd.live.image`. Calling it dracut produced a menu entry that looked
        // confident and could not boot, which is worse than the honest
        // "not recognized" an unknown image gets.
        let mut b = IsoBuilder::new();
        b.pvd("ARTIX_202608", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("LIVEOS", 20, true), (".ARTIX", 23, false)])
            .directory(20, &[("LIVEFS.IMG", 21, false), ("ROOTFS.IMG", 22, false)]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert_ne!(p.recipe, BootRecipe::Dracut, "markers were {:?}", p.markers);
    }

    #[test]
    fn an_anaconda_installer_is_not_mistaken_for_a_live_image() {
        // /images/pxeboot used to be a dracut marker in its own right, which made
        // every Fedora and RHEL *installer* ISO look like a live image. Checked
        // against Fedora-Server-netinst-x86_64-44-1.7.iso, whose top level is
        // `.discinfo EFI/ boot/ images/` with /images holding eltorito.img,
        // install.img and pxeboot/ -- and no /LiveOS anywhere. Anaconda's initrd
        // wants `inst.stage2=`, so the dracut line could never have booted it.
        //
        // Falling through to an EFI chainload is the right answer: that starts the
        // installer, which is what the image is for.
        let mut b = IsoBuilder::new();
        b.pvd("Fedora-S-dvd-x86_64-44", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("IMAGES", 20, true), ("EFI", 24, true)])
            .directory(20, &[("PXEBOOT", 21, true), ("INSTALL.IMG", 23, false)])
            .directory(21, &[("VMLINUZ", 22, false)])
            .directory(24, &[("BOOT", 25, true)])
            .directory(25, &[("BOOTX64.EFI", 26, false)]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert_eq!(p.recipe, BootRecipe::EfiChainload, "{:?}", p.markers);
    }

    #[test]
    fn a_nested_dracut_marker_is_found() {
        // The walk has to descend to find it: the marker is two levels down, and only
        // directories that could still contain a wanted path are entered.
        let mut b = IsoBuilder::new();
        b.pvd("FEDORA", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("BOOT", 19, true), ("LIVEOS", 20, true)])
            .directory(19, &[])
            .directory(20, &[("SQUASHFS.IMG", 21, false)]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(
            p.markers.contains(&"LIVEOS/SQUASHFS.IMG".to_string()),
            "{:?}",
            p.markers
        );
        assert_eq!(p.recipe, BootRecipe::Dracut);
    }

    #[test]
    fn marker_matching_is_case_insensitive() {
        // ISO9660 base names are upper case, so lower-case markers would match nothing.
        // Belt and suspenders: an image using Joliet-style lower case must still match.
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("casper", 20, true)])
            .directory(20, &[]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert_eq!(p.recipe, BootRecipe::Casper, "{:?}", p.markers);
    }

    #[test]
    fn a_directory_marker_does_not_match_a_file_of_the_same_name() {
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("CASPER", 20, false)]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(p.markers.is_empty(), "{:?}", p.markers);
        assert_eq!(p.recipe, BootRecipe::Unknown);
    }

    #[test]
    fn version_suffixes_are_stripped_from_file_names() {
        // ISO9660 writes FOO.WIM;1 rather than FOO.WIM.
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("SOURCES", 20, true)])
            .directory(20, &[("INSTALL.WIM;1", 22, false)]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(
            p.markers.contains(&"SOURCES/INSTALL.WIM".to_string()),
            "{:?}",
            p.markers
        );
    }

    /// An image with a `loopback.cfg` whose contents are `text`.
    fn with_loopback_cfg(text: &str) -> Vec<u8> {
        let mut b = IsoBuilder::new();
        b.pvd("UBUNTU", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("CASPER", 20, true), ("BOOT", 21, true)])
            .directory(20, &[("VMLINUZ", 24, false)])
            .directory(21, &[("GRUB", 22, true)])
            .directory(22, &[("LOOPBACK.CFG", 23, false)])
            .contents(23, text);
        b.build()
    }

    #[test]
    fn detects_an_images_own_loopback_cfg() {
        // When present and self-contained, the right recipe is "use theirs":
        // Ubuntu's own loopback.cfg already does iso-scan/filename=${iso_path}.
        let image = with_loopback_cfg(
            "menuentry \"Try Ubuntu\" {\n    \
             linux /casper/vmlinuz iso-scan/filename=${iso_path} --- quiet splash\n    \
             initrd /casper/initrd\n}\n",
        );
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(p.has_loopback_cfg, "markers were {:?}", p.markers);
        // It does not change the family.
        assert_eq!(p.recipe, BootRecipe::Casper);
    }

    #[test]
    fn a_loopback_cfg_that_needs_prefix_is_not_reported_as_usable() {
        // grml's is exactly this one line. Handing control to it does not work,
        // because GRUB's `configfile` sets `prefix` to the host's own GRUB directory
        // inside the new environment context -- measured under OVMF, and written down
        // at `loopback_cfg_is_usable`. So such an image has to be booted by its
        // family's command line, which is what reporting `false` here arranges.
        for text in [
            "source \"${prefix}/grub.cfg\"\n",
            "source $prefix/grub.cfg\n",
            "if [ -f \"${prefix}/extra.cfg\" ]; then source \"${prefix}/extra.cfg\"; fi\n",
        ] {
            let image = with_loopback_cfg(text);
            let p = probe(&mut image.as_slice()).expect("should probe");
            assert!(
                !p.has_loopback_cfg,
                "{text:?} should not count as usable; markers were {:?}",
                p.markers
            );
            // The file is still reported as present, because it is.
            assert!(
                p.markers.iter().any(|m| m == "BOOT/GRUB/LOOPBACK.CFG"),
                "{:?}",
                p.markers
            );
            // And the family is unchanged, so it still boots -- by the other route.
            assert_eq!(p.recipe, BootRecipe::Casper);
        }
    }

    #[test]
    fn an_image_without_loopback_cfg_says_so() {
        let image = ubuntu_like();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(!p.has_loopback_cfg, "markers were {:?}", p.markers);
    }

    #[test]
    fn detects_el_torito_and_its_platforms() {
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32)
            .el_torito(17, 19)
            .terminator(20)
            .boot_catalog(19, &[0x00, 0xEF])
            .directory(18, &[]);
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(p.el_torito);
        assert!(p.has_bios_boot(), "{:?}", p.boot_platforms);
        assert!(p.has_efi_boot(), "{:?}", p.boot_platforms);
    }

    #[test]
    fn an_efi_header_after_a_non_bootable_default_entry_is_still_read() {
        // A catalog laid out the way the El Torito specification lays one out: the
        // validation entry at offset 0 says BIOS; the initial/default entry at offset
        // 32 is marked NOT bootable (boot indicator 0x00); the final section header at
        // offset 64 says EFI; its one entry follows at 96. The scan used to read the
        // 0x00 at offset 32 as the end of the catalog and stop, so the EFI header was
        // never reached and `has_efi_boot()` was false for an image that boots on
        // every UEFI machine. `boot_catalog` cannot express this -- it writes headers
        // where the default entry belongs -- which is why the earlier test passed.
        let mut validation = [0u8; 32];
        validation[0] = 0x01;
        validation[1] = 0x00;
        validation[30] = 0x55;
        validation[31] = 0xAA;
        let mut default_entry = [0u8; 32];
        default_entry[0] = 0x00; // not bootable
        default_entry[6..8].copy_from_slice(&4u16.to_le_bytes()); // sector count
        default_entry[8..12].copy_from_slice(&21u32.to_le_bytes()); // load RBA
        let mut efi_header = [0u8; 32];
        efi_header[0] = 0x91; // final section header
        efi_header[1] = 0xEF;
        efi_header[2..4].copy_from_slice(&1u16.to_le_bytes()); // one entry follows
        let mut efi_entry = [0u8; 32];
        efi_entry[0] = 0x88;
        efi_entry[8..12].copy_from_slice(&22u32.to_le_bytes());

        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32)
            .el_torito(17, 19)
            .terminator(20)
            .directory(18, &[])
            .boot_catalog_records(
                19,
                &[
                    (0, validation),
                    (32, default_entry),
                    (64, efi_header),
                    (96, efi_entry),
                ],
            );
        let p = probe(&mut b.build().as_slice()).expect("should probe");
        assert!(p.el_torito);
        assert!(
            p.has_efi_boot(),
            "the EFI section header at offset 64 was not read; platforms seen: {:?}",
            p.boot_platforms
        );
        assert!(p.has_bios_boot(), "{:?}", p.boot_platforms);
        assert_eq!(p.boot_platforms, vec![0x00, 0xEF]);

        // And a zero record is not the end either: a header sitting past a run of
        // empty records is still read, because the whole sector is scanned.
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32)
            .el_torito(17, 19)
            .terminator(20)
            .directory(18, &[])
            .boot_catalog_records(
                19,
                &[(0, validation), (32, default_entry), (160, efi_header)],
            );
        let p = probe(&mut b.build().as_slice()).expect("should probe");
        assert!(
            p.has_efi_boot(),
            "a header past zero records was not read; platforms seen: {:?}",
            p.boot_platforms
        );
    }

    #[test]
    fn an_image_without_el_torito_says_so() {
        let image = ubuntu_like();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(!p.el_torito);
        assert!(p.boot_platforms.is_empty());
        assert!(!p.has_efi_boot());
    }

    #[test]
    fn rejects_something_that_is_not_an_iso() {
        let mut junk = vec![0u8; 64 * 1024];
        junk[32768..32773].copy_from_slice(b"NOPE!");
        let err = probe(&mut junk.as_slice()).expect_err("should reject");
        assert!(matches!(err, IsoError::NotIso9660 { .. }), "{err:?}");
    }

    #[test]
    fn rejects_a_file_too_short_to_hold_a_descriptor() {
        let short = vec![0u8; 1024];
        let err = probe(&mut short.as_slice()).expect_err("should reject");
        assert!(matches!(err, IsoError::TooShort(1024)), "{err:?}");
    }

    #[test]
    fn rejects_any_block_size_but_2048() {
        // 3000 was rejected before as "not a power of two". 512 and 4096 are powers of
        // two and were accepted, and then every block number in the image was
        // converted with 2048 anyway -- so the directory extents, the El Torito catalog
        // and every file were read at four times, or a quarter of, the offset they
        // meant. That does not raise an error; it finds the wrong bytes.
        for bad in [3000u16, 512, 1024, 4096, 0] {
            let mut b = IsoBuilder::new();
            b.pvd("X", 18, SECTOR_SIZE as u32)
                .terminator(17)
                .directory(18, &[]);
            let mut image = b.build();
            let at = PVD_SECTOR as usize * SECTOR_SIZE as usize + 128;
            image[at..at + 2].copy_from_slice(&bad.to_le_bytes());
            let Err(err) = probe(&mut image.as_slice()) else {
                panic!("block size {bad} must be rejected");
            };
            assert!(
                matches!(err, IsoError::UnsupportedBlockSize(got) if got == bad),
                "block size {bad}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_an_image_shorter_than_the_volume_it_declares() {
        // What an interrupted download is. Every structure the probe reads lives at the
        // front of the image -- the descriptors at sector 16, the root directory just
        // after, the markers one level in -- so a half-downloaded image probes as a
        // perfectly good one. Its digest is then computed over its own truncated bytes,
        // so the digest matches, and it is installed and does not boot.
        let mut b = IsoBuilder::new();
        b.pvd("CUT", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("CASPER", 19, true)])
            .directory(19, &[("VMLINUZ", 20, false)]);
        let full = b.build();
        // It probes as a casper image when whole, which is what makes the truncated
        // case dangerous rather than merely broken.
        assert_eq!(
            probe(&mut full.as_slice()).expect("whole").recipe,
            BootRecipe::Casper
        );

        // The last four sectors gone, as a connection dropped near the end would leave
        // it. Not cut to the front: that is the `TooShort` case, where there is no
        // descriptor to read and the image is obviously not an image. The dangerous
        // truncation is the one that leaves every structure the probe reads intact.
        let cut = &full[..full.len() - 4 * SECTOR_SIZE as usize];
        let err = probe(&mut &cut[..]).expect_err("a truncated image must be rejected");
        let IsoError::Truncated {
            declared,
            actual,
            short,
        } = err
        else {
            panic!("expected Truncated, got {err:?}");
        };
        assert_eq!(declared, full.len() as u64);
        assert_eq!(actual, cut.len() as u64);
        assert_eq!(short, declared - actual);
    }

    #[test]
    fn accepts_an_image_longer_than_the_volume_it_declares() {
        // Measured against xorriso 1.5.6: `-append_partition` writes data after the
        // ISO9660 volume and leaves the file far larger than the volume the descriptor
        // declares -- 507904 bytes of file for 69632 declared, in the case that was
        // measured. Several distributions ship images built that way, so the check has
        // to be one-sided or it rejects them all.
        let mut b = IsoBuilder::new();
        b.pvd("APPENDED", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("CASPER", 19, true)])
            .directory(19, &[("VMLINUZ", 20, false)]);
        let mut image = b.build();
        image.extend(std::iter::repeat_n(0x5au8, 256 * 1024));
        assert_eq!(
            probe(&mut image.as_slice())
                .expect("an appended image is good")
                .recipe,
            BootRecipe::Casper
        );
    }

    /// The property that matters most: a hostile image must not hang or panic.
    /// Counts how many bytes a probe actually pulls out of the image.
    struct Counting<'a> {
        bytes: &'a [u8],
        read: std::cell::Cell<u64>,
    }

    impl ImageRead for Counting<'_> {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), IsoError> {
            self.read.set(self.read.get() + buf.len() as u64);
            let mut s = self.bytes;
            s.read_exact_at(offset, buf)
        }
        fn len(&mut self) -> Result<u64, IsoError> {
            Ok(self.bytes.len() as u64)
        }
    }

    #[test]
    fn a_crafted_image_cannot_make_the_walk_read_unbounded_bytes() {
        // The module documentation promises the walk is "bounded in depth, in total
        // records visited, and in how many bytes it will read". The first two were
        // enforced; the third was not, and the record counter does not imply it.
        //
        // The amplification: a directory record whose first byte is a small non-zero
        // value is rejected by `len < 33` and *breaks* the inner loop. So a directory
        // extent of any size costs one record and a read of the whole extent. Fill the
        // root with records naming `CASPER` directories -- a name the walk descends into
        // because it is a marker -- each with a distinct LBA and a large size, and each
        // one buys another full extent read for one unit of the record budget.
        const SECTOR: usize = 2048;
        const PVD: usize = 16;
        // 24 MiB of image, and every crafted extent fits inside it.
        let total_sectors = 12 * 1024;
        let mut img = vec![0u8; total_sectors * SECTOR];

        let pvd = &mut img[PVD * SECTOR..(PVD + 1) * SECTOR];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        pvd[40..72].copy_from_slice(format!("{:<32}", "AMPLIFY").as_bytes());
        pvd[80..84].copy_from_slice(&(total_sectors as u32).to_le_bytes());
        pvd[84..88].copy_from_slice(&(total_sectors as u32).to_be_bytes());
        pvd[128..130].copy_from_slice(&2048u16.to_le_bytes());
        pvd[130..132].copy_from_slice(&2048u16.to_be_bytes());
        // Root directory record: extent at sector 20, one sector long.
        pvd[156] = 34;
        pvd[158..162].copy_from_slice(&20u32.to_le_bytes());
        pvd[166..170].copy_from_slice(&(SECTOR as u32).to_le_bytes());
        pvd[181] = 0x02;
        pvd[188] = 1;

        // The root extent: as many "CASPER" directory records as fit in one sector,
        // each pointing at a distinct LBA with an 8 MiB extent.
        let mut root = [0u8; SECTOR];
        let mut at = 0usize;
        let name = b"CASPER";
        let reclen = 33 + name.len() + 1; // padded to even
        let big = 8 * 1024 * 1024u32;
        let mut lba = 24u32;
        while at + reclen <= SECTOR && (u64::from(lba) * 2048 + u64::from(big)) <= img.len() as u64
        {
            root[at] = reclen as u8;
            root[at + 2..at + 6].copy_from_slice(&lba.to_le_bytes());
            root[at + 10..at + 14].copy_from_slice(&big.to_le_bytes());
            root[at + 25] = 0x02; // directory
            root[at + 32] = name.len() as u8;
            root[at + 33..at + 33 + name.len()].copy_from_slice(name);
            at += reclen;
            lba += 1;
        }
        let records_queued = at / reclen;
        img[20 * SECTOR..21 * SECTOR].copy_from_slice(&root);

        // Each crafted extent begins with a byte that ends its own record loop
        // immediately, so it costs one record and a full-extent read.
        for i in 0..records_queued {
            img[(24 + i) * SECTOR] = 1;
        }

        let mut counting = Counting {
            bytes: &img,
            read: std::cell::Cell::new(0),
        };
        let outcome = probe(&mut counting);
        let read = counting.read.get();

        // Unbounded, this read 427,827,200 bytes from a 25,165,824-byte image --
        // seventeen times its size -- and then returned Ok.
        assert!(
            read <= MAX_WALK_BYTES + SECTOR_SIZE,
            "probe read {read} bytes, past the {MAX_WALK_BYTES}-byte walk budget; \
             outcome was {outcome:?}"
        );
        // And it says what it refused, rather than quietly returning a half-walked
        // answer: the image asks for more reading than the bound allows.
        let err = outcome.expect_err("an image engineered to exceed the budget is refused");
        assert!(
            err.to_string().contains("bytes of reads"),
            "the refusal should name the budget: {err}"
        );
    }

    #[test]
    fn an_ordinary_image_is_nowhere_near_the_walk_budget() {
        // The control. A bound set below what real images need would refuse all of them
        // while passing the case above. The fixture here is the one the rest of these
        // tests use, which carries nested casper and EFI directories.
        let image = ubuntu_like();
        let mut counting = Counting {
            bytes: &image,
            read: std::cell::Cell::new(0),
        };
        probe(&mut counting).expect("the ordinary fixture must probe");
        let read = counting.read.get();
        assert!(
            read * 100 < MAX_WALK_BYTES,
            "an ordinary image read {read} bytes, within two orders of magnitude of the \
             {MAX_WALK_BYTES}-byte budget, which leaves no margin for a real one"
        );
    }

    #[test]
    fn a_directory_cycle_terminates() {
        // Child points back at its own parent, which is legal to encode and would
        // otherwise walk forever.
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32)
            .terminator(17)
            .directory(18, &[("ARCH", 20, true)]);
        // Sector 20 lists a child "ARCH" pointing back at sector 20.
        let mut buf = [0u8; SECTOR_SIZE as usize];
        let mut at = 0;
        at += IsoBuilder::write_record(&mut buf, at, "\0", 20, SECTOR_SIZE as u32, true);
        at += IsoBuilder::write_record(&mut buf, at, "\u{1}", 18, SECTOR_SIZE as u32, true);
        IsoBuilder::write_record(&mut buf, at, "ARCH", 20, SECTOR_SIZE as u32, true);
        *b.sector_mut(20) = buf;

        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe without hanging");
        assert_eq!(p.recipe, BootRecipe::Archiso);
    }

    #[test]
    fn a_record_claiming_a_huge_extent_is_skipped_not_read() {
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32).terminator(17);
        let mut buf = [0u8; SECTOR_SIZE as usize];
        let mut at = 0;
        at += IsoBuilder::write_record(&mut buf, at, "\0", 18, SECTOR_SIZE as u32, true);
        at += IsoBuilder::write_record(&mut buf, at, "\u{1}", 18, SECTOR_SIZE as u32, true);
        // A directory claiming 4 GiB, far past the end of the image.
        IsoBuilder::write_record(&mut buf, at, "ARCH", 20, u32::MAX, true);
        *b.sector_mut(18) = buf;
        let image = b.build();
        // The marker itself still matches on the name; what must not happen is an
        // attempt to read 4 GiB or a panic.
        let p = probe(&mut image.as_slice()).expect("should probe safely");
        assert_eq!(p.recipe, BootRecipe::Archiso);
    }

    #[test]
    fn a_zero_length_record_does_not_loop() {
        let mut b = IsoBuilder::new();
        b.pvd("X", 18, SECTOR_SIZE as u32).terminator(17);
        // An all-zero directory extent: every record length is 0.
        *b.sector_mut(18) = [0u8; SECTOR_SIZE as usize];
        let image = b.build();
        let p = probe(&mut image.as_slice()).expect("should probe");
        assert!(p.markers.is_empty());
    }

    #[test]
    fn trims_iso_strings_without_eating_content() {
        assert_eq!(trim_iso_string(b"UBUNTU          "), "UBUNTU");
        assert_eq!(trim_iso_string(b"A B             "), "A B");
        assert_eq!(trim_iso_string(b"                "), "");
        assert_eq!(trim_iso_string(b""), "");
        // Non-printables become '?' rather than corrupting terminal output.
        assert_eq!(trim_iso_string(b"A\x07B"), "A?B");
    }

    #[test]
    fn infer_recipe_honors_marker_priority() {
        let both = vec!["CASPER".to_string(), "EFI/BOOT".to_string()];
        assert_eq!(infer_recipe(&both), BootRecipe::Casper);
        let generic = vec!["EFI/BOOT".to_string()];
        assert_eq!(infer_recipe(&generic), BootRecipe::EfiChainload);
        assert_eq!(infer_recipe(&[]), BootRecipe::Unknown);
    }

    #[test]
    fn sha256_of_a_known_file() {
        let p = std::env::temp_dir().join("oubliette-iso-sha");
        std::fs::write(&p, b"abc").expect("write");
        assert_eq!(
            sha256_file(&p).expect("hash"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_file(&p).ok();
    }
}
