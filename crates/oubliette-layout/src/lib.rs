//! Partition and container layout planning.
//!
//! This crate is pure arithmetic: it takes a device size and a description of what the
//! user wants on the stick, and produces a validated plan. It touches no devices and
//! runs no commands, which is what makes it exhaustively testable — and layout bugs
//! are exactly the kind you want caught by a test rather than by a partially written
//! USB stick.
//!
//! # The partition table
//!
//! ```text
//!   ┌──────────┬───────────────┬──────────────────────┬────────────────────────────┐
//!   │ 1  ESP   │ 2 BIOS boot   │ 3  payload (exFAT)   │ 4  persistence (raw)       │
//!   │ FAT32    │ (optional)    │ ISO images, manifest │ vault + LUKS2 containers   │
//!   └──────────┴───────────────┴──────────────────────┴────────────────────────────┘
//! ```
//!
//! The ESP is partition 1 and physically first because that is the arrangement
//! firmware is least likely to get wrong. It is FAT32 because the UEFI specification
//! requires firmware to support FAT32 on the ESP of removable media, and nothing else
//! is guaranteed.
//!
//! The payload partition is exFAT, not FAT32: ISO images routinely exceed FAT32's
//! 4 GiB per-file limit, and exFAT is the one large-file filesystem that Linux,
//! Windows and macOS can all read without extra drivers.
//!
//! # Why persistence is a raw partition
//!
//! Persistence could have been a file inside the payload filesystem, which would be
//! friendlier to drag-and-drop. This plan puts it in its own unformatted partition
//! instead, for three reasons:
//!
//! 1. **No metadata leak.** A filesystem records names and sizes. `persistence.luks,
//!    64 GiB` in a directory listing tells an observer exactly what they are looking
//!    at and how much of it there is. A raw partition tells them a partition exists.
//! 2. **No exFAT in the initramfs.** Unlocking from early boot would otherwise require
//!    an exFAT driver in every distro's initramfs, which is not reliably there.
//! 3. **Alignment.** We control the offsets, so containers land on erase-block
//!    boundaries instead of wherever a filesystem allocator put them.
//!
//! The cost is that resizing persistence means repartitioning, and that the stick has
//! a partition Windows will not recognize. Both are deliberate trades, recorded here
//! so the next person does not have to guess.
//!
//! # The uniform-random fill, and what it costs
//!
//! For the vault's count-deniability to mean anything, the whole persistence partition
//! must be indistinguishable from random: a LUKS2 container's data area already is,
//! but *unallocated* space is not unless we make it so. So provisioning overwrites the
//! entire partition with CSPRNG output.
//!
//! That is a full write pass, and on USB media it is slow — see
//! [`Layout::fill_estimate`]. It is not optional if the deniability claim is to hold,
//! and a tool that skipped it quietly would be lying. `docs/THREAT-MODEL.md` states
//! the consequence of skipping it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use oubliette_vault::DataExtent;

/// Bytes one vault slot occupies.
///
/// Re-exported because the vault is part of what a layout consumes, and a caller
/// sizing a device has to be able to account for it without taking a dependency on the
/// vault itself. `oubliette-catalog` was estimating a device's required bytes without
/// it, so a plan could be accepted whose payload partition the images did not fit.
pub use oubliette_vault::SLOT_SIZE;

/// A GPT partition type GUID, as the string form `sgdisk --typecode` accepts.
pub mod type_guid {
    /// EFI System Partition.
    pub const ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
    /// BIOS boot partition, for GRUB's legacy-mode core image.
    pub const BIOS_BOOT: &str = "21686148-6449-6E6F-744E-656564454649";
    /// Microsoft basic data, which is what an exFAT partition is conventionally typed.
    pub const MS_BASIC_DATA: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
    /// Linux filesystem data.
    ///
    /// Used for the persistence partition even though it holds no filesystem. The
    /// alternative, Microsoft basic data, would make Windows offer to format it, and
    /// an accidental "yes" destroys the user's data. Looking slightly odd to a forensic
    /// examiner is a smaller problem than that.
    pub const LINUX_DATA: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
}

/// The unit a GPT counts in: one logical sector, 512 bytes on every USB stick this
/// project has met.
///
/// It is the floor for [`LayoutRequest::alignment`], and the reason is that every
/// boundary this planner emits is a multiple of the alignment and of nothing else.
/// Partition starts and sizes go to `sgdisk` as sector numbers, so a boundary that is
/// not a whole number of sectors is not a partition table anybody can write. An
/// alignment below a sector let one through: with `alignment = 1` -- or 2, or 256,
/// all powers of two and all accepted -- and `esp_bytes = 500000000`, a round decimal
/// 500 MB, the payload partition was planned to start at byte 501048576, which is
/// 978610 sectors and a half. Nothing refused it until `oubliette-sys` converted the
/// offset for `sgdisk`, which is after the planning, the confirmation and the start of
/// the write. Measured on this tree, before the floor.
///
/// A 4Kn device would need 4096 here and the planner cannot know which device it is
/// planning for; `oubliette-sys` checks the real logical sector size when it writes the
/// table. This floor refuses what no device could take.
pub const SECTOR_BYTES: u64 = 512;

/// Default alignment for every partition and container boundary: 4 MiB.
///
/// Flash media erase in large blocks, commonly 2 MiB or 4 MiB, and a misaligned write
/// forces a read-modify-write of a whole block. 4 MiB is the conservative choice and
/// costs at most a few MiB of slack.
pub const DEFAULT_ALIGNMENT: u64 = 4 * 1024 * 1024;

/// Bytes reserved at the start of the device for the protective MBR and primary GPT.
///
/// 1 MiB is the universal convention and leaves room for the 128-entry GPT.
pub const GPT_PRIMARY_RESERVE: u64 = 1024 * 1024;

/// Bytes reserved at the end of the device for the backup GPT.
pub const GPT_BACKUP_RESERVE: u64 = 1024 * 1024;

/// Default ESP size: 512 MiB.
///
/// Comfortably above the ~33 MiB below which `mkfs.vfat` prefers FAT16, and enough for
/// several bootloaders plus the per-distro initramfs addenda we inject.
pub const DEFAULT_ESP_BYTES: u64 = 512 * 1024 * 1024;

/// Smallest ESP we will create. Below this, FAT32 is not dependable.
pub const MIN_ESP_BYTES: u64 = 64 * 1024 * 1024;

/// Size of the BIOS boot partition when legacy boot is requested.
pub const BIOS_BOOT_BYTES: u64 = 1024 * 1024;

/// Smallest payload partition worth creating.
pub const MIN_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Smallest LUKS2 container we will create.
///
/// A container smaller than this cannot hold a useful overlay once the LUKS2 data
/// offset and a filesystem's own overhead are accounted for.
pub const MIN_CONTAINER_BYTES: u64 = 64 * 1024 * 1024;

/// Default number of vault slots.
///
/// Eight is comfortably more roles than a stick needs -- real, decoy, duress, read-only
/// and spares -- and the whole vault is 16 MiB.
///
/// # What more slots cost, which this used to get wrong
///
/// It said eight slots is eight Argon2id evaluations in the worst case, and called the
/// count a cost ceiling on that basis. It is not: `Unlocker::derive` runs Argon2id
/// **once per unlock attempt** whatever the slot count, and each slot then costs one
/// HKDF expansion plus a stream-cipher pass over its preamble. `oubliette-vault` has a
/// test named `unlock_cost_does_not_scale_with_slot_count` asserting precisely that,
/// and the real unlock path derives one `Unlocker` and hands it to `probe_all`.
///
/// Reading it the old way does real harm in one of two directions. Either somebody caps
/// the count at eight when thirty-two would be nearly free, or -- the worse one, which
/// [`oubliette_vault::KdfParams`] names in its own documentation -- they lower
/// `kdf.m_cost_kib` to "afford" the slots they want. `m_cost_kib` is the parameter the
/// count-deniability of the whole vault rests on, so that trade buys nothing and sells
/// something.
///
/// The ceilings that are real: `vault_slots * SLOT_SIZE` bytes at the front of
/// persistence, and the wall time of a full probe, which is the per-slot work above
/// multiplied by the count rather than the Argon2id cost multiplied by it.
pub const DEFAULT_VAULT_SLOTS: usize = 8;

/// What a container is for, which determines how the planner sizes and orders it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerRequest {
    /// A short name, used in plan output and for the manifest. Not written to the disk
    /// in cleartext.
    pub name: String,
    /// Requested size in bytes, before alignment.
    pub bytes: u64,
}

impl ContainerRequest {
    /// Build a request.
    pub fn new(name: impl Into<String>, bytes: u64) -> Self {
        Self {
            name: name.into(),
            bytes,
        }
    }
}

/// What the user wants on the stick.
#[derive(Debug, Clone)]
pub struct LayoutRequest {
    /// Total size of the block device, in bytes.
    pub device_bytes: u64,
    /// ESP size. Defaults to [`DEFAULT_ESP_BYTES`].
    pub esp_bytes: u64,
    /// Whether to add a BIOS boot partition for legacy-mode GRUB.
    pub legacy_bios: bool,
    /// Number of vault slots. Defaults to [`DEFAULT_VAULT_SLOTS`].
    pub vault_slots: usize,
    /// Containers to carve out of the persistence partition, in order.
    pub containers: Vec<ContainerRequest>,
    /// Boundary alignment. Defaults to [`DEFAULT_ALIGNMENT`].
    pub alignment: u64,
}

impl LayoutRequest {
    /// A request with conventional defaults and no containers.
    pub fn new(device_bytes: u64) -> Self {
        Self {
            device_bytes,
            esp_bytes: DEFAULT_ESP_BYTES,
            legacy_bios: false,
            vault_slots: DEFAULT_VAULT_SLOTS,
            containers: Vec::new(),
            alignment: DEFAULT_ALIGNMENT,
        }
    }

    /// Add a container.
    pub fn with_container(mut self, name: impl Into<String>, bytes: u64) -> Self {
        self.containers.push(ContainerRequest::new(name, bytes));
        self
    }
}

/// Which filesystem, if any, a partition carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filesystem {
    /// FAT32, for the ESP.
    Fat32,
    /// exFAT, for the ISO payload.
    ExFat,
    /// ext4, for the inside of a persistence container.
    ///
    /// Not for a partition: no partition on this layout carries one. It is what goes
    /// inside an unlocked container, because all three initramfs families expect a
    /// POSIX filesystem there and none of them will create it.
    Ext4,
    /// No filesystem: raw bytes.
    None,
}

impl Filesystem {
    /// The name a person would recognize, for anything a user reads.
    ///
    /// `{:?}` was being printed in `oubliette plan`'s partition table, which put
    /// "Fat32" and "ExFat" -- Rust type names, spelled the way no filesystem is -- in
    /// front of the reader. Exhaustive, so a new variant has to be named here too.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fat32 => "FAT32",
            Self::ExFat => "exFAT",
            Self::Ext4 => "ext4",
            Self::None => "none",
        }
    }
}

/// A planned partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// 1-based GPT partition number.
    pub number: u32,
    /// Human-readable role.
    pub name: &'static str,
    /// GPT type GUID.
    pub type_guid: &'static str,
    /// Byte offset from the start of the device.
    pub start: u64,
    /// Length in bytes.
    pub bytes: u64,
    /// Filesystem to create, if any.
    pub filesystem: Filesystem,
}

impl Partition {
    /// First byte after this partition.
    pub fn end(&self) -> u64 {
        self.start + self.bytes
    }
}

/// A container's placement within the persistence partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedContainer {
    /// The requested name.
    pub name: String,
    /// Extent, expressed as an offset from the start of the persistence partition.
    ///
    /// Partition-relative, not device-relative, so that the plan survives the partition
    /// being moved and matches what a detached header is attached to at unlock time.
    pub extent: DataExtent,
}

/// A validated layout.
#[derive(Debug, Clone)]
pub struct Layout {
    /// Partitions, in device order and numbered from 1.
    pub partitions: Vec<Partition>,
    /// Byte offset of the vault within the persistence partition. Always 0.
    pub vault_offset: u64,
    /// Vault size in bytes.
    pub vault_bytes: u64,
    /// Number of vault slots.
    pub vault_slots: usize,
    /// Planned containers.
    pub containers: Vec<PlannedContainer>,
    /// Bytes in the persistence partition left over after the vault and containers.
    ///
    /// Always zero as the layout is currently computed, and structurally so rather than
    /// by luck: `vault_bytes` is aligned, every container size is aligned, a sum of
    /// multiples of the alignment is a multiple of the alignment, so the final
    /// `align_up` of that sum is a no-op and the partition comes out exactly as large as
    /// its contents. Measured as well as argued -- 39,501 planned layouts across the
    /// generators in tests/fuzz_plan.rs, none with a byte of slack.
    ///
    /// Kept because it is the remainder term of an accounting identity worth asserting,
    /// and because the sizing above is a choice rather than a law: persistence is
    /// deliberately sized to exactly what it holds, and a future change that sized it
    /// from the device instead would make this live. If that happens, the space is still
    /// filled with CSPRNG output -- it is slack, not free space, and nothing may be
    /// written to it without breaking the uniform-random property. Nothing currently
    /// verifies that, because there has never been any slack to verify it on.
    pub persistence_slack: u64,
    /// Alignment this layout was planned with.
    pub alignment: u64,
}

/// Why a layout could not be planned.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LayoutError {
    /// The device is too small for even the minimum viable stick.
    #[error("device is {device} bytes; this layout needs at least {needed}")]
    DeviceTooSmall {
        /// Device size.
        device: u64,
        /// Minimum required.
        needed: u64,
    },
    /// So many vault slots that their total size is not representable.
    ///
    /// Not a realistic request, but [`plan`] multiplies the count by
    /// [`SLOT_SIZE`] and the count comes out of a recipe a person can edit. In a
    /// release build that multiplication wraps instead of panicking, which would
    /// hand the rest of the planner a vault far smaller than its own slot count
    /// and let a container be placed on top of it.
    #[error(
        "{slots} vault slots of {SLOT_SIZE} bytes each is {}, which does not fit in a \
         64-bit byte count",
        "more than 16 exabytes"
    )]
    TooManyVaultSlots {
        /// The requested slot count.
        slots: usize,
    },
    /// The requested ESP is below [`MIN_ESP_BYTES`].
    #[error("ESP of {0} bytes is below the {MIN_ESP_BYTES}-byte minimum for dependable FAT32")]
    EspTooSmall(u64),
    /// Alignment is below one sector or not a power of two.
    ///
    /// Zero is covered by the floor. Below [`SECTOR_BYTES`] the planner would emit a
    /// boundary that is not a whole number of sectors, which `sgdisk` cannot write; see
    /// the constant for the geometry that got through before the floor existed.
    #[error(
        "alignment {0} must be a power of two of at least {SECTOR_BYTES} bytes, one disk \
         sector, because partition boundaries are written as sector numbers"
    )]
    BadAlignment(u64),
    /// Zero vault slots were requested.
    #[error("a vault needs at least one slot")]
    NoVaultSlots,
    /// More containers than vault slots: each container needs a slot for its header.
    #[error("{containers} containers requested but the vault has only {slots} slots")]
    MoreContainersThanSlots {
        /// Containers requested.
        containers: usize,
        /// Slots available.
        slots: usize,
    },
    /// A container was below [`MIN_CONTAINER_BYTES`].
    #[error("container '{name}' is {bytes} bytes, below the {MIN_CONTAINER_BYTES}-byte minimum")]
    ContainerTooSmall {
        /// Container name.
        name: String,
        /// Requested size.
        bytes: u64,
    },
    /// Two containers were given the same name.
    #[error("duplicate container name '{0}'")]
    DuplicateContainerName(String),
    /// A container had an empty name.
    #[error("container names must not be empty")]
    EmptyContainerName,
    /// The containers and vault do not fit the space left for persistence.
    #[error("persistence needs {needed} bytes but only {available} are available")]
    PersistenceTooSmall {
        /// Bytes required.
        needed: u64,
        /// Bytes available.
        available: u64,
    },
    /// The payload partition would be below [`MIN_PAYLOAD_BYTES`].
    #[error("payload partition would be {0} bytes, below the {MIN_PAYLOAD_BYTES}-byte minimum")]
    PayloadTooSmall(u64),
    /// An extent could not be constructed. Should be unreachable; surfaced rather than
    /// swallowed so a planning bug cannot silently produce a bad plan.
    #[error("internal extent error: {0}")]
    Extent(#[from] oubliette_vault::VaultError),
}

/// Round `value` up to the next multiple of `align`.
fn align_up(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}

/// [`align_up`] for a value that has not already been bounded by a device size.
///
/// Rounding up near the top of the range overflows, so the callers that work with
/// numbers straight out of a recipe use this and report the error rather than wrapping.
fn align_up_checked(value: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

/// Round `value` down to a multiple of `align`.
fn align_down(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value - (value % align)
}

/// Plan a layout, consuming all remaining space with the payload partition.
///
/// Sizing order is deliberate: fixed-size regions first (ESP, BIOS boot), then
/// persistence sized to exactly what the vault and containers need, then the payload
/// takes everything left. ISO images are the thing a user adds more of over time, so
/// the payload is what should grow to fill the device.
pub fn plan(request: &LayoutRequest) -> Result<Layout, LayoutError> {
    let align = request.alignment;
    // At least a sector, not merely non-zero. Every boundary below is `align_up` or
    // `align_down` of something, so the alignment is the only guarantee that a boundary
    // lands on a sector at all; a power of two of 512 or more is a multiple of 512,
    // and a power of two below it is not. The sizes in the request need no such check:
    // each is rounded up to the alignment before it is placed, which is what
    // `unaligned_container_sizes_are_rounded_up_not_truncated` pins, and a round
    // decimal size such as 500000000 is a legitimate thing to write in a recipe.
    if align < SECTOR_BYTES || !align.is_power_of_two() {
        return Err(LayoutError::BadAlignment(align));
    }
    if request.vault_slots == 0 {
        return Err(LayoutError::NoVaultSlots);
    }
    if request.containers.len() > request.vault_slots {
        return Err(LayoutError::MoreContainersThanSlots {
            containers: request.containers.len(),
            slots: request.vault_slots,
        });
    }
    if request.esp_bytes < MIN_ESP_BYTES {
        return Err(LayoutError::EspTooSmall(request.esp_bytes));
    }

    let mut seen = std::collections::BTreeSet::new();
    for c in &request.containers {
        if c.name.is_empty() {
            return Err(LayoutError::EmptyContainerName);
        }
        if !seen.insert(c.name.as_str()) {
            return Err(LayoutError::DuplicateContainerName(c.name.clone()));
        }
        if c.bytes < MIN_CONTAINER_BYTES {
            return Err(LayoutError::ContainerTooSmall {
                name: c.name.clone(),
                bytes: c.bytes,
            });
        }
    }

    // Vault, then each container, each aligned.
    //
    // Checked, not plain: the loop below already uses checked_add, and this
    // multiplication was the one piece of the same arithmetic left unguarded. Debug
    // builds panicked on it; release builds wrapped, which is worse, because a wrapped
    // vault_bytes is a vault region smaller than the slots it is supposed to hold and
    // every container offset is then computed from it.
    let vault_bytes = (request.vault_slots as u64)
        .checked_mul(SLOT_SIZE as u64)
        .and_then(|b| align_up_checked(b, align))
        .ok_or(LayoutError::TooManyVaultSlots {
            slots: request.vault_slots,
        })?;
    let mut persistence_needed = vault_bytes;
    for c in &request.containers {
        // `align_up_checked`, like the vault multiplication above and for the same
        // reason: `c.bytes` comes from a recipe a person can edit, and plain `align_up`
        // on a size within `align` of u64::MAX wraps to a small number in a release
        // build. A wrapped container size is a container the layout believes is tiny,
        // placed on top of whatever follows it.
        let aligned = align_up_checked(c.bytes, align).ok_or(LayoutError::PersistenceTooSmall {
            needed: u64::MAX,
            available: 0,
        })?;
        persistence_needed =
            persistence_needed
                .checked_add(aligned)
                .ok_or(LayoutError::PersistenceTooSmall {
                    needed: u64::MAX,
                    available: 0,
                })?;
    }
    let persistence_bytes =
        align_up_checked(persistence_needed, align).ok_or(LayoutError::PersistenceTooSmall {
            needed: u64::MAX,
            available: 0,
        })?;

    let esp_bytes =
        align_up_checked(request.esp_bytes, align).ok_or(LayoutError::DeviceTooSmall {
            device: request.device_bytes,
            needed: u64::MAX,
        })?;
    let bios_bytes = if request.legacy_bios {
        align_up(BIOS_BOOT_BYTES, align)
    } else {
        0
    };

    // The smallest device this layout fits on, derived the way the layout below derives
    // its offsets rather than by adding the constants up.
    //
    // Adding them up was wrong, and wrong in the direction that tells the user a lie
    // they can act on: it counted GPT_PRIMARY_RESERVE, where the payload actually
    // starts at `align_up(GPT_PRIMARY_RESERVE, align)` -- 4 MiB rather than 1 MiB at
    // the default alignment. So the reported minimum was 3 MiB short, and a device of
    // exactly that size got past this check and then failed further down with
    // `PayloadTooSmall`, which names the payload size and says nothing about how big a
    // stick to find. Measured, before the fix, on a 512 MiB ESP with one 1 GiB
    // container: reported 1897922560 bytes, and 1897922560 bytes failed with
    // `PayloadTooSmall(264241152)`; the first size that worked was 3 MiB above the
    // reported minimum.
    //
    // `align_up` on the last step rather than a plain add, because the usable end is
    // `align_down(device - GPT_BACKUP_RESERVE, align)`: the smallest value of that
    // expression which reaches a given target is the target rounded up to the
    // alignment. Not assumed to be already aligned, so this stays right for an
    // alignment that does not divide MIN_PAYLOAD_BYTES.
    let too_small = || LayoutError::DeviceTooSmall {
        device: request.device_bytes,
        needed: u64::MAX,
    };
    let payload_start = align_up_checked(GPT_PRIMARY_RESERVE, align)
        .and_then(|v| v.checked_add(esp_bytes))
        .and_then(|v| v.checked_add(bios_bytes))
        .ok_or_else(too_small)?;
    let usable_end_needed = payload_start
        .checked_add(persistence_bytes)
        .and_then(|v| v.checked_add(MIN_PAYLOAD_BYTES))
        .ok_or_else(too_small)?;
    let needed = align_up_checked(usable_end_needed, align)
        .and_then(|v| v.checked_add(GPT_BACKUP_RESERVE))
        .ok_or_else(too_small)?;
    if request.device_bytes < needed {
        return Err(LayoutError::DeviceTooSmall {
            device: request.device_bytes,
            needed,
        });
    }

    // Lay out forward from the GPT reserve.
    let mut cursor = align_up(GPT_PRIMARY_RESERVE, align);
    let mut partitions = Vec::new();
    let mut number = 1u32;

    partitions.push(Partition {
        number,
        name: "esp",
        type_guid: type_guid::ESP,
        start: cursor,
        bytes: esp_bytes,
        filesystem: Filesystem::Fat32,
    });
    cursor += esp_bytes;
    number += 1;

    if request.legacy_bios {
        partitions.push(Partition {
            number,
            name: "bios-boot",
            type_guid: type_guid::BIOS_BOOT,
            start: cursor,
            bytes: bios_bytes,
            filesystem: Filesystem::None,
        });
        cursor += bios_bytes;
        number += 1;
    }

    // Persistence goes last on the device so that the payload can be grown later
    // without moving it... except that growing the payload would then have to move
    // persistence anyway. Put persistence last and payload second-to-last: the common
    // operation is adding ISOs, which needs no repartitioning at all, and keeping the
    // high-entropy region at the end of the device is the conventional shape for an
    // encrypted volume.
    let device_usable_end = align_down(
        request.device_bytes.saturating_sub(GPT_BACKUP_RESERVE),
        align,
    );
    let persistence_start =
        device_usable_end
            .checked_sub(persistence_bytes)
            .ok_or(LayoutError::DeviceTooSmall {
                device: request.device_bytes,
                needed,
            })?;

    let payload_bytes = persistence_start.saturating_sub(cursor);
    if payload_bytes < MIN_PAYLOAD_BYTES {
        return Err(LayoutError::PayloadTooSmall(payload_bytes));
    }
    partitions.push(Partition {
        number,
        name: "payload",
        type_guid: type_guid::MS_BASIC_DATA,
        start: cursor,
        bytes: payload_bytes,
        filesystem: Filesystem::ExFat,
    });
    number += 1;

    partitions.push(Partition {
        number,
        name: "persistence",
        type_guid: type_guid::LINUX_DATA,
        start: persistence_start,
        bytes: persistence_bytes,
        filesystem: Filesystem::None,
    });

    // Containers, partition-relative, after the vault.
    let mut containers = Vec::new();
    let mut offset = vault_bytes;
    for c in &request.containers {
        let bytes = align_up(c.bytes, align);
        containers.push(PlannedContainer {
            name: c.name.clone(),
            extent: DataExtent::new(offset, bytes)?,
        });
        offset += bytes;
    }
    let persistence_slack = persistence_bytes.saturating_sub(offset);

    let layout = Layout {
        partitions,
        vault_offset: 0,
        vault_bytes,
        vault_slots: request.vault_slots,
        containers,
        persistence_slack,
        alignment: align,
    };
    layout.assert_consistent();
    Ok(layout)
}

impl Layout {
    /// The persistence partition.
    ///
    /// Infallible by construction: [`plan`] always emits it, and
    /// `assert_consistent` rejects any layout where it is missing.
    pub fn persistence(&self) -> &Partition {
        self.partitions
            .iter()
            .find(|p| p.name == "persistence")
            .unwrap_or_else(|| unreachable!("plan always emits a persistence partition"))
    }

    /// The ESP.
    pub fn esp(&self) -> &Partition {
        self.partitions
            .iter()
            .find(|p| p.name == "esp")
            .unwrap_or_else(|| unreachable!("plan always emits an ESP"))
    }

    /// The payload partition.
    pub fn payload(&self) -> &Partition {
        self.partitions
            .iter()
            .find(|p| p.name == "payload")
            .unwrap_or_else(|| unreachable!("plan always emits a payload partition"))
    }

    /// Look up a planned container by name.
    pub fn container(&self, name: &str) -> Option<&PlannedContainer> {
        self.containers.iter().find(|c| c.name == name)
    }

    /// Device-absolute byte offset of a container's ciphertext.
    pub fn container_device_offset(&self, name: &str) -> Option<u64> {
        let c = self.container(name)?;
        Some(self.persistence().start + c.extent.offset)
    }

    /// Bytes that must be overwritten with CSPRNG output when provisioning.
    ///
    /// The whole persistence partition, including slack: see the module docs on why
    /// partial fills defeat the point.
    pub fn random_fill_bytes(&self) -> u64 {
        self.persistence().bytes
    }

    /// How long the random fill will take at a given sustained write rate.
    ///
    /// Returned in seconds. Provisioning a large stick over USB 2 is measured in tens
    /// of minutes, and a tool that does not say so up front looks broken.
    pub fn fill_estimate(&self, bytes_per_second: u64) -> Option<u64> {
        if bytes_per_second == 0 {
            return None;
        }
        Some(self.random_fill_bytes() / bytes_per_second)
    }

    /// Panic if this layout violates an invariant.
    ///
    /// Called at the end of [`plan`]. These are internal consistency properties, not
    /// user input validation — a failure here is a bug in the planner, and failing
    /// loudly beats handing a caller a plan that would corrupt a device.
    fn assert_consistent(&self) {
        assert!(!self.partitions.is_empty(), "layout has no partitions");
        let names: Vec<&str> = self.partitions.iter().map(|p| p.name).collect();
        for required in ["esp", "payload", "persistence"] {
            assert!(
                names.contains(&required),
                "layout is missing the {required} partition"
            );
        }
        for (i, p) in self.partitions.iter().enumerate() {
            assert!(p.bytes > 0, "partition {} has zero size", p.name);
            assert_eq!(
                p.start % self.alignment,
                0,
                "partition {} starts at {}, not {}-aligned",
                p.name,
                p.start,
                self.alignment
            );
            assert_eq!(
                p.number as usize,
                i + 1,
                "partition numbering is not 1..n in device order"
            );
            if i > 0 {
                let prev = &self.partitions[i - 1];
                assert!(
                    prev.end() <= p.start,
                    "partition {} overlaps {}: {} > {}",
                    prev.name,
                    p.name,
                    prev.end(),
                    p.start
                );
            }
        }
        let persistence = self.persistence();
        assert!(
            // Saturating, so that a wrapped product cannot make this invariant pass by
            // being small. The whole point of the check is to catch that case.
            self.vault_bytes >= (self.vault_slots as u64).saturating_mul(SLOT_SIZE as u64),
            "vault region is smaller than its slots"
        );
        for (i, c) in self.containers.iter().enumerate() {
            assert!(
                c.extent.offset >= self.vault_bytes,
                "container {} overlaps the vault",
                c.name
            );
            assert!(
                c.extent.offset + c.extent.length <= persistence.bytes,
                "container {} runs past the end of the persistence partition",
                c.name
            );
            assert_eq!(
                c.extent.offset % self.alignment,
                0,
                "container {} is not aligned",
                c.name
            );
            for other in &self.containers[i + 1..] {
                assert!(
                    !c.extent.overlaps(&other.extent),
                    "containers {} and {} overlap",
                    c.name,
                    other.name
                );
            }
        }

        // Every byte of the persistence partition is accounted for: the vault, then the
        // containers, then whatever is left. Asserted here rather than left to the
        // tests because it is the identity the `persistence_slack` field exists to
        // close, and a planner that lost a byte somewhere would otherwise say so
        // nowhere.
        // Saturating, for the reason the vault assertion above gives: a sum that wrapped
        // could land back on a value that satisfies this, and the check exists to catch
        // exactly that. A saturated sum cannot equal a partition size, so it fails here
        // instead -- which is what a planner that overflowed should do.
        let used = self.containers.iter().fold(self.vault_bytes, |acc, c| {
            acc.saturating_add(c.extent.length)
        });
        assert_eq!(
            used.saturating_add(self.persistence_slack),
            persistence.bytes,
            concat!(
                "the vault, the containers and the slack do not add up to the ",
                "persistence partition"
            )
        );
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

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn nothing_a_user_reads_prints_a_filesystem_with_debug() {
        /* `Filesystem::as_str` exists because `{:?}` was putting "Fat32" and "ExFat" --
         * Rust type names, spelled the way no filesystem is and matching no `mkfs` name
         * -- in front of the reader. The fix was applied to `oubliette plan`'s table and
         * not to the provisioning progress line, which is the one a person actually
         * watches while a stick is being written and which the graphical installer's log
         * shows as well. So the two user-facing sites disagreed and nothing compared
         * them.
         *
         * Scanned across the workspace rather than asserted at one site, because the
         * next place this goes wrong is a site that does not exist yet. Test modules are
         * cut off: a test may legitimately print one with Debug.
         */
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut offenders: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        let mut dirs = vec![root.join("crates")];
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|n| n == "target") {
                        continue;
                    }
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let Ok(text) = std::fs::read_to_string(&path) else {
                        continue;
                    };
                    scanned += 1;
                    let code = text.split("#[cfg(test)]").next().unwrap_or("");
                    /* Per statement, not per line. Written per line first, and the
                     * mutation that put the progress line back on `{:?}` went
                     * undetected: rustfmt splits a `format!` so the placeholder and its
                     * argument land on different lines, which is both the normal shape
                     * of this code and the one shape a line-wise check cannot see. */
                    let runnable: String = code
                        .lines()
                        .map(|l| l.split("//").next().unwrap_or(""))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let mut from = 0usize;
                    while let Some(at) = runnable[from..].find("{:?}") {
                        let start = from + at;
                        let rest = &runnable[start..];
                        // To the end of the statement, so a `{:?}` elsewhere in the
                        // file is not paired with this argument list.
                        let end = rest.find(';').unwrap_or(rest.len()).min(400);
                        let stmt = &rest[..end];
                        let mut scan = 0usize;
                        while let Some(hit) = stmt[scan..].find("filesystem") {
                            let after = scan + hit + "filesystem".len();
                            // `filesystem.as_str()` is the right spelling, not a find.
                            if !stmt[after..].starts_with(".as_str") {
                                offenders.push(format!(
                                    "{}: {}",
                                    path.display(),
                                    stmt.trim().chars().take(80).collect::<String>()
                                ));
                                break;
                            }
                            scan = after;
                        }
                        from = start + 4;
                    }
                }
            }
        }
        assert!(scanned > 10, "the scan found only {scanned} source files");
        assert!(
            offenders.is_empty(),
            "these print a filesystem with Debug, which spells it the way no filesystem \
             is: {offenders:?}. Use Filesystem::as_str."
        );
    }

    #[test]
    fn a_size_that_cannot_be_aligned_is_refused_rather_than_wrapped() {
        // Sizes come from a recipe a person can edit. Plain `align_up` on a value within
        // `align` of u64::MAX wraps to a small number in a release build, and a wrapped
        // container size is a container the layout believes is tiny, placed on top of
        // whatever follows it. The vault multiplication already used the checked helper;
        // these three did not.
        let huge = u64::MAX - 7;

        // The variant, not merely "an error". Unchecked, the size wraps to zero, and
        // the plan is then refused anyway -- but by `DataExtent::new` rejecting an empty
        // extent, several steps downstream, reporting `Extent(EmptyExtent)` about a
        // request for most of the address space. Catching it by luck is not catching it,
        // and the message sends the reader to the wrong place.
        let mut r = LayoutRequest::new(64 * GIB);
        r.containers = vec![ContainerRequest::new("c".to_string(), huge)];
        assert!(
            matches!(plan(&r), Err(LayoutError::PersistenceTooSmall { .. })),
            "a container size that cannot be aligned must be refused where it is \
             computed, not accidentally downstream: {:?}",
            plan(&r)
        );

        let mut r = LayoutRequest::new(64 * GIB);
        r.esp_bytes = huge;
        assert!(
            matches!(plan(&r), Err(LayoutError::DeviceTooSmall { .. })),
            "an ESP size that cannot be aligned must be refused: {:?}",
            plan(&r)
        );

        // Two containers whose aligned sizes do not fit in a u64 together.
        let mut r = LayoutRequest::new(64 * GIB);
        r.containers = vec![
            ContainerRequest::new("a".to_string(), u64::MAX / 2),
            ContainerRequest::new("b".to_string(), u64::MAX / 2),
        ];
        assert!(
            matches!(plan(&r), Err(LayoutError::PersistenceTooSmall { .. })),
            "a persistence total that overflows must be refused: {:?}",
            plan(&r)
        );

        // The control: ordinary sizes still plan.
        let mut r = LayoutRequest::new(64 * GIB);
        r.containers = vec![ContainerRequest::new("c".to_string(), 8 * GIB)];
        plan(&r).expect("an ordinary request must still plan");
    }

    #[test]
    fn the_reported_minimum_device_size_is_the_actual_minimum() {
        // The number in `DeviceTooSmall` is advice a person acts on: they go and find a
        // bigger stick. It used to be 3 MiB short, because it added up the constants
        // while the layout starts the payload at `align_up(GPT_PRIMARY_RESERVE,
        // align)`. A device of exactly the reported size then got past that check and
        // failed with `PayloadTooSmall`, which names the payload and says nothing about
        // how big a device to look for.
        //
        // Asserted as a property over a spread of shapes rather than on one case,
        // because the failure was an off-by-one-term in a sum and any single example
        // only pins the terms it happens to exercise. Alignments that do not divide
        // MIN_PAYLOAD_BYTES are in here deliberately.
        let shapes: Vec<LayoutRequest> = {
            let mut v = Vec::new();
            for esp in [MIN_ESP_BYTES, 512 * 1024 * 1024, GIB] {
                for legacy in [false, true] {
                    // 512 MiB is there because it does not divide MIN_PAYLOAD_BYTES,
                    // which is the case the `align_up` on the last step of the
                    // derivation exists for. The rest are the realistic ones.
                    for align in [
                        1024 * 1024,
                        DEFAULT_ALIGNMENT,
                        32 * 1024 * 1024,
                        512 * 1024 * 1024,
                    ] {
                        for containers in [0usize, 1, 3] {
                            let mut r = LayoutRequest::new(0);
                            r.esp_bytes = esp;
                            r.legacy_bios = legacy;
                            r.alignment = align;
                            for i in 0..containers {
                                r = r.with_container(format!("c{i}"), GIB);
                            }
                            v.push(r);
                        }
                    }
                }
            }
            v
        };

        for shape in shapes {
            let describe = format!(
                "esp {} legacy {} align {} containers {}",
                shape.esp_bytes,
                shape.legacy_bios,
                shape.alignment,
                shape.containers.len()
            );

            // Ask for the minimum with a device far too small to hold anything.
            let mut probe = shape.clone();
            probe.device_bytes = 1;
            let needed = match plan(&probe) {
                Err(LayoutError::DeviceTooSmall { needed, .. }) => needed,
                other => panic!("{describe}: expected DeviceTooSmall, got {other:?}"),
            };

            // Exactly the reported minimum must plan. This is the assertion that
            // failed before: it came back PayloadTooSmall.
            let mut at = shape.clone();
            at.device_bytes = needed;
            let layout = plan(&at)
                .unwrap_or_else(|e| panic!("{describe}: {needed} was reported as enough, got {e}"));
            assert!(
                layout.payload().bytes >= MIN_PAYLOAD_BYTES,
                "{describe}: planned at the reported minimum with a {}-byte payload",
                layout.payload().bytes
            );

            // And one byte less must not, or the number is larger than the minimum and
            // sends people to buy a stick they did not need.
            let mut below = shape.clone();
            below.device_bytes = needed - 1;
            assert!(
                plan(&below).is_err(),
                "{describe}: {} planned, so the reported minimum {needed} is too high",
                needed - 1
            );
        }
    }

    #[test]
    fn plans_a_plain_stick() {
        let layout = plan(&LayoutRequest::new(32 * GIB)).expect("should plan");
        assert_eq!(
            layout.partitions.len(),
            3,
            "no BIOS boot partition by default"
        );
        assert_eq!(layout.esp().number, 1, "ESP must be partition 1");
        assert_eq!(layout.esp().filesystem, Filesystem::Fat32);
        assert_eq!(layout.payload().filesystem, Filesystem::ExFat);
        assert_eq!(layout.persistence().filesystem, Filesystem::None);
        assert!(layout.containers.is_empty());
        // Vault only, so persistence is just the vault.
        assert_eq!(layout.vault_bytes, 8 * SLOT_SIZE as u64);
        assert_eq!(layout.persistence().bytes, layout.vault_bytes);
    }

    #[test]
    fn esp_is_physically_first_and_numbered_first() {
        // Firmware is least likely to mishandle this arrangement, so it is a property
        // worth pinning rather than leaving to the order of pushes.
        for legacy in [false, true] {
            let mut req = LayoutRequest::new(64 * GIB);
            req.legacy_bios = legacy;
            let layout = plan(&req).expect("should plan");
            assert_eq!(layout.partitions[0].name, "esp");
            assert_eq!(layout.partitions[0].number, 1);
            assert_eq!(layout.partitions[0].type_guid, type_guid::ESP);
        }
    }

    #[test]
    fn legacy_bios_adds_a_bios_boot_partition() {
        let mut req = LayoutRequest::new(64 * GIB);
        req.legacy_bios = true;
        let layout = plan(&req).expect("should plan");
        let bios = layout
            .partitions
            .iter()
            .find(|p| p.name == "bios-boot")
            .expect("bios boot partition");
        assert_eq!(bios.type_guid, type_guid::BIOS_BOOT);
        assert_eq!(bios.filesystem, Filesystem::None);
        assert_eq!(layout.partitions.len(), 4);
    }

    #[test]
    fn containers_are_placed_after_the_vault_without_overlap() {
        let req = LayoutRequest::new(128 * GIB)
            .with_container("real", 16 * GIB)
            .with_container("decoy", 8 * GIB);
        let layout = plan(&req).expect("should plan");

        let real = layout.container("real").expect("real");
        let decoy = layout.container("decoy").expect("decoy");
        assert_eq!(real.extent.offset, layout.vault_bytes);
        assert_eq!(real.extent.length, 16 * GIB);
        assert_eq!(decoy.extent.offset, layout.vault_bytes + 16 * GIB);
        assert_eq!(decoy.extent.length, 8 * GIB);
        assert!(!real.extent.overlaps(&decoy.extent));

        // Device-absolute offsets land inside the persistence partition.
        let abs = layout.container_device_offset("real").expect("abs offset");
        let p = layout.persistence();
        assert!(abs >= p.start && abs + 16 * GIB <= p.end());
    }

    #[test]
    fn payload_absorbs_the_remaining_space() {
        let req = LayoutRequest::new(64 * GIB).with_container("real", 8 * GIB);
        let layout = plan(&req).expect("should plan");
        let total: u64 = layout.partitions.iter().map(|p| p.bytes).sum();
        // Everything but the GPT reserves and alignment slack is allocated.
        let overhead = 64 * GIB - total;
        assert!(
            overhead <= GPT_PRIMARY_RESERVE + GPT_BACKUP_RESERVE + 2 * DEFAULT_ALIGNMENT,
            "payload left {overhead} bytes unallocated"
        );
        assert!(layout.payload().bytes > 50 * GIB);
    }

    #[test]
    fn every_boundary_is_aligned() {
        for align in [1024 * 1024u64, 4 * 1024 * 1024, 16 * 1024 * 1024] {
            let mut req = LayoutRequest::new(256 * GIB)
                .with_container("a", 3 * GIB + 12345)
                .with_container("b", GIB + 1);
            req.alignment = align;
            req.legacy_bios = true;
            let layout = plan(&req).expect("should plan");
            for p in &layout.partitions {
                assert_eq!(
                    p.start % align,
                    0,
                    "{} start misaligned at align={align}",
                    p.name
                );
                assert_eq!(
                    p.bytes % align,
                    0,
                    "{} size misaligned at align={align}",
                    p.name
                );
            }
            for c in &layout.containers {
                assert_eq!(c.extent.offset % align, 0, "{} misaligned", c.name);
                assert_eq!(c.extent.length % align, 0, "{} length misaligned", c.name);
            }
        }
    }

    #[test]
    fn unaligned_container_sizes_are_rounded_up_not_truncated() {
        // Rounding down would hand a container less space than the user asked for,
        // which is the kind of quiet shortfall that shows up as a full disk later.
        let req = LayoutRequest::new(64 * GIB).with_container("odd", 2 * GIB + 1);
        let layout = plan(&req).expect("should plan");
        let c = layout.container("odd").expect("odd");
        assert_eq!(c.extent.length, 2 * GIB + DEFAULT_ALIGNMENT);
        assert!(c.extent.length > 2 * GIB + 1);
    }

    #[test]
    fn rejects_a_device_that_is_too_small() {
        let err = plan(&LayoutRequest::new(256 * 1024 * 1024)).expect_err("should fail");
        assert!(
            matches!(err, LayoutError::DeviceTooSmall { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_containers_that_do_not_fit() {
        let req = LayoutRequest::new(8 * GIB).with_container("huge", 64 * GIB);
        let err = plan(&req).expect_err("should fail");
        assert!(
            matches!(
                err,
                LayoutError::DeviceTooSmall { .. } | LayoutError::PayloadTooSmall(_)
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn a_slot_count_whose_total_size_overflows_is_an_error_not_a_wrap() {
        // SLOT_SIZE is 2 MiB, so the product leaves u64 somewhere above 8.7e12 slots.
        // The count comes from a recipe, which is a TOML file a person edits, and the
        // only checks on it were "not zero" and "at least as many as there are
        // containers". A debug build panicked here with "attempt to multiply with
        // overflow"; a release build wrapped, producing a vault_bytes smaller than the
        // slots it claims to hold, and every container offset is derived from that.
        let mut req = LayoutRequest::new(256 * GIB);
        req.vault_slots = usize::MAX;
        let err = plan(&req).expect_err("an unrepresentable vault must be refused");
        assert!(
            matches!(err, LayoutError::TooManyVaultSlots { .. }),
            "{err:?}"
        );

        // The smallest count that still overflows, to show the boundary is the
        // arithmetic and not an arbitrary cap.
        let just_over = (u64::MAX / SLOT_SIZE as u64) as usize + 1;
        req.vault_slots = just_over;
        assert!(
            matches!(
                plan(&req).expect_err("still unrepresentable"),
                LayoutError::TooManyVaultSlots { .. }
            ),
            "{just_over} slots should overflow"
        );

        // And a count that is merely far too big for the device is still reported as a
        // device-size problem, not as an overflow -- the two failures are different and
        // the messages should say so.
        // 2 TiB of vault on a 256 GiB device: representable, just far too big.
        req.vault_slots = 1_000_000;
        let err = plan(&req).expect_err("a 2 TiB vault does not fit a 256 GiB device");
        assert!(
            !matches!(err, LayoutError::TooManyVaultSlots { .. }),
            "a representable but oversized vault should not be reported as an overflow: {err:?}"
        );
    }

    #[test]
    fn rejects_more_containers_than_vault_slots() {
        let mut req = LayoutRequest::new(256 * GIB);
        req.vault_slots = 2;
        req.containers = (0..3)
            .map(|i| ContainerRequest::new(format!("c{i}"), GIB))
            .collect();
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::MoreContainersThanSlots {
                containers: 3,
                slots: 2
            }
        );
    }

    #[test]
    fn rejects_duplicate_and_empty_container_names() {
        let req = LayoutRequest::new(64 * GIB)
            .with_container("same", GIB)
            .with_container("same", GIB);
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::DuplicateContainerName("same".into())
        );
        let req = LayoutRequest::new(64 * GIB).with_container("", GIB);
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::EmptyContainerName
        );
    }

    #[test]
    fn rejects_a_tiny_container() {
        let req = LayoutRequest::new(64 * GIB).with_container("tiny", 1024);
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::ContainerTooSmall {
                name: "tiny".into(),
                bytes: 1024
            }
        );
    }

    #[test]
    fn rejects_bad_esp_alignment_and_slots() {
        let mut req = LayoutRequest::new(64 * GIB);
        req.esp_bytes = 1024;
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::EspTooSmall(1024)
        );

        let mut req = LayoutRequest::new(64 * GIB);
        req.alignment = 3 * 1024 * 1024;
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::BadAlignment(3 * 1024 * 1024)
        );

        let mut req = LayoutRequest::new(64 * GIB);
        req.alignment = 0;
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::BadAlignment(0)
        );

        let mut req = LayoutRequest::new(64 * GIB);
        req.vault_slots = 0;
        assert_eq!(
            plan(&req).expect_err("should fail"),
            LayoutError::NoVaultSlots
        );
    }

    #[test]
    fn an_alignment_smaller_than_a_sector_is_refused_before_a_boundary_is_computed() {
        // The check was `align == 0 || !align.is_power_of_two()`, so 1, 2 and 256
        // passed it. Every boundary the planner emits is a multiple of the alignment
        // and of nothing else, so with `alignment = 1` and an ESP of 500000000 bytes --
        // a round decimal 500 MB, the sort of number a person writes in a recipe -- the
        // payload partition was planned to start at byte 501048576, which is 978610.5
        // sectors. The plan was accepted, printed and confirmed, and the first thing to
        // refuse it was `oubliette-sys` converting that offset into a sector number for
        // `sgdisk`, with the write already under way.
        for align in [1u64, 2, 256] {
            let mut r = LayoutRequest::new(64 * GIB);
            r.alignment = align;
            r.esp_bytes = 500_000_000;
            assert_eq!(
                plan(&r).expect_err("an alignment below a sector must be refused"),
                LayoutError::BadAlignment(align),
                "alignment {align} is smaller than a sector and must be refused"
            );
        }

        // The message has to say what the floor is, or the next reader lowers it again.
        let msg = LayoutError::BadAlignment(256).to_string();
        assert!(
            msg.contains("512") && msg.contains("sector"),
            "the refusal must name the sector floor: {msg}"
        );

        // One sector is the floor, not merely below it: 512 plans, and with the same
        // odd ESP every boundary lands on a sector because the size is rounded up to
        // the alignment first. The sizes themselves are not the problem and are not
        // refused; a recipe saying 500 MB gets a 500 MB-and-a-bit ESP, as it always did.
        let mut r = LayoutRequest::new(64 * GIB).with_container("odd", 2_500_000_000);
        r.alignment = SECTOR_BYTES;
        r.esp_bytes = 500_000_000;
        let layout = plan(&r).expect("one sector is an acceptable alignment");
        for p in &layout.partitions {
            assert_eq!(p.start % SECTOR_BYTES, 0, "{} starts off a sector", p.name);
            assert_eq!(p.bytes % SECTOR_BYTES, 0, "{} ends off a sector", p.name);
        }
        assert!(layout.esp().bytes >= 500_000_000);

        // And the defaults every recipe and the installer use are untouched: 4 MiB
        // alignment, 512 MiB ESP, sizes in whole GiB.
        let r = LayoutRequest::new(64 * GIB).with_container("real", 16 * GIB);
        assert_eq!(r.alignment, DEFAULT_ALIGNMENT);
        plan(&r).expect("the defaults must still plan");
    }

    #[test]
    fn fill_estimate_covers_the_whole_persistence_partition() {
        let req = LayoutRequest::new(128 * GIB).with_container("real", 32 * GIB);
        let layout = plan(&req).expect("should plan");
        assert_eq!(layout.random_fill_bytes(), layout.persistence().bytes);
        assert!(layout.random_fill_bytes() >= 32 * GIB);

        // 30 MB/s is a realistic USB 2 sustained write rate; the honest answer is
        // "this takes about twenty minutes", not "please wait".
        let secs = layout.fill_estimate(30 * 1000 * 1000).expect("estimate");
        assert!(secs > 600, "expected a slow fill, got {secs}s");
        assert_eq!(layout.fill_estimate(0), None);
    }

    #[test]
    fn slack_is_accounted_for() {
        let req = LayoutRequest::new(64 * GIB).with_container("real", 4 * GIB);
        let layout = plan(&req).expect("should plan");
        let used: u64 = layout.vault_bytes
            + layout
                .containers
                .iter()
                .map(|c| c.extent.length)
                .sum::<u64>();
        assert_eq!(used + layout.persistence_slack, layout.persistence().bytes);
    }

    #[test]
    fn a_realistic_three_role_stick_plans_cleanly() {
        // What the documentation describes: a real volume, a decoy the duress
        // passphrase also opens, and room to spare.
        let req = LayoutRequest::new(256 * GIB)
            .with_container("real", 64 * GIB)
            .with_container("decoy", 16 * GIB);
        let layout = plan(&req).expect("should plan");
        assert_eq!(layout.containers.len(), 2);
        assert!(layout.containers.len() <= layout.vault_slots);
        assert!(
            layout.payload().bytes > 150 * GIB,
            "room for plenty of ISOs"
        );
        let p = layout.persistence();
        assert!(p.end() + GPT_BACKUP_RESERVE <= 256 * GIB);
    }

    #[test]
    fn plans_are_deterministic() {
        let req = LayoutRequest::new(123 * GIB).with_container("x", 7 * GIB);
        let a = plan(&req).expect("a");
        let b = plan(&req).expect("b");
        assert_eq!(a.partitions, b.partitions);
        assert_eq!(a.containers, b.containers);
        assert_eq!(a.vault_bytes, b.vault_bytes);
    }

    #[test]
    fn align_helpers_behave() {
        assert_eq!(align_up(0, 4096), 0);
        assert_eq!(align_up(1, 4096), 4096);
        assert_eq!(align_up(4096, 4096), 4096);
        assert_eq!(align_up(4097, 4096), 8192);
        assert_eq!(align_down(4097, 4096), 4096);
        assert_eq!(align_down(4096, 4096), 4096);
        assert_eq!(align_down(0, 4096), 0);
    }
}
