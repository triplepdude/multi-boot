//! The stick, as code — in two documents, deliberately.
//!
//! # Why this is split
//!
//! A single manifest describing the whole stick, written to the stick, would quietly
//! undo [`oubliette_vault`]'s entire purpose. The vault goes to considerable trouble to make
//! the number of real containers unobservable: slots are uniform random, headers are
//! encrypted, roles are sealed. A file on the plaintext payload partition saying
//!
//! ```toml
//! [[container]]
//! name = "real"
//! slot = 5
//! role = "duress"
//! ```
//!
//! hands an adversary a labeled map of exactly what the vault was hiding, and does it
//! in a file anyone can read without a passphrase. It would be a worse leak than the
//! plaintext LUKS2 token we rejected storing policy in, because it names the slots.
//!
//! So there are two documents with different homes and different contents:
//!
//! - [`Recipe`] — the **private** build recipe. Container names, sizes, slot
//!   assignments and roles. The user keeps this; it is what makes a stick
//!   reproducible. It must never be written to the stick, and [`Recipe`] has no
//!   method that writes it there.
//! - [`PublicManifest`] — what *is* written to the stick. The vault salt, slot count
//!   and KDF parameters, because probing cannot happen without them; the layout
//!   geometry, because it is already visible in the partition table; and the ISO
//!   catalog, because the ISO files are sitting there in plain sight anyway.
//!   Nothing about containers, roles or slots.
//!
//! [`PublicManifest`] is derived from a [`Recipe`] by [`Recipe::public_manifest`],
//! which is the only path between them, so the separation cannot be lost by someone
//! adding a field in the wrong struct. `public_manifest_leaks_nothing_private` asserts
//! it against the serialized bytes.
//!
//! # What the public manifest still reveals
//!
//! It is honest about its own limits. Publishing `vault_slots = 8` says the vault has
//! capacity for eight containers — which is already evident from a 16 MiB region of
//! random bytes — and says nothing about how many are real. That is exactly the claim
//! the vault makes, no more.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use oubliette_layout::{ContainerRequest, LayoutRequest};
use oubliette_vault::{KdfParams, Role, VAULT_SALT_LEN};
use serde::{Deserialize, Serialize};

/// Current manifest format version.
pub const FORMAT_VERSION: u32 = 1;

/// Filename of the public manifest on the payload partition.
pub const PUBLIC_MANIFEST_NAME: &str = "oubliette.toml";

/// How a role is spelled in TOML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoleSpec {
    /// The real volume, read-write.
    Normal,
    /// A decoy volume holding plausible but unimportant content.
    Decoy,
    /// A duress passphrase: opens the decoy and runs the duress action.
    Duress,
    /// A read-only unlock of the real volume.
    ReadOnly,
}

impl RoleSpec {
    /// The name this role is spelled with in a recipe.
    ///
    /// Exhaustive on purpose: adding a role breaks this match, and whoever fixes it is
    /// the person who has to decide what `validate` should say about the new role --
    /// which is how `read-only` came to be accepted and then provisioned as something
    /// nobody intended.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Decoy => "decoy",
            Self::Duress => "duress",
            Self::ReadOnly => "read-only",
        }
    }
}

impl RoleSpec {
    /// The role byte a slot for this entry is sealed with.
    ///
    /// The entry's own role for every role but one: a decoy is sealed as `Normal`. The
    /// byte is inside the encrypted slot, but it is read by whoever holds the
    /// passphrase, and the decoy's passphrase is the one this project tells a person
    /// to hand over. Sealed as `Decoy`, it told the examiner it was given to -- through
    /// `oubliette-unlock --print-role`, or the vault crate's own `probe_all` -- that it
    /// was a decoy, and so that a real volume existed: the one thing a decoy is for
    /// hiding. Nothing at unlock time treats a decoy differently from a normal volume,
    /// so nothing is lost by sealing it as one. [`Role::Decoy`] still decodes, because
    /// sticks provisioned before this carry it.
    ///
    /// A method rather than the `From` conversion this used to be, because a
    /// conversion that turns `Decoy` into `Normal` is not one a reader would guess.
    pub fn sealed_as(self) -> Role {
        match self {
            RoleSpec::Normal | RoleSpec::Decoy => Role::Normal,
            RoleSpec::Duress => Role::Duress,
            RoleSpec::ReadOnly => Role::ReadOnly,
        }
    }
}

/// Serializable Argon2id parameters for the vault's wrapping layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfSpec {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Iteration cost.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl Default for KdfSpec {
    fn default() -> Self {
        KdfParams::default().into()
    }
}

impl From<KdfParams> for KdfSpec {
    fn from(p: KdfParams) -> Self {
        Self {
            m_cost_kib: p.m_cost_kib,
            t_cost: p.t_cost,
            p_cost: p.p_cost,
        }
    }
}

impl From<KdfSpec> for KdfParams {
    fn from(s: KdfSpec) -> Self {
        KdfParams {
            m_cost_kib: s.m_cost_kib,
            t_cost: s.t_cost,
            p_cost: s.p_cost,
        }
    }
}

/// One container, in the private recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerSpec {
    /// Short name, used in plan output and to refer to it on the command line.
    pub name: String,
    /// Size in bytes, before alignment.
    pub bytes: u64,
    /// Which vault slot holds this container's header.
    pub slot: usize,
    /// What the passphrase for this container is for.
    pub role: RoleSpec,
    /// For a `duress` or `read-only` entry: the container whose volume this passphrase
    /// opens.
    ///
    /// Neither of those is a volume of its own. A duress passphrase opens the decoy --
    /// that is what makes compliance under coercion look like ordinary use -- and a
    /// read-only passphrase opens the real volume with the mapping read-only, which is
    /// what `docs/DURESS.md`, the README, `oubliette_cli::unlock`'s module
    /// documentation and the installer's own description of the roles all say the two
    /// of them do.
    ///
    /// They did not. A duress entry used to be an ordinary container with its own
    /// extent, its own LUKS2 header and its own filesystem, so the duress passphrase
    /// opened a volume nobody had put anything in -- and the duress unlock, which
    /// scrubs every slot but the one that opened, destroyed the decoy the user had
    /// prepared. The coercion visibly failed and the plausible volume was gone.
    ///
    /// A `read-only` entry had the same defect and kept it longer, because this field
    /// was refused for every role but duress: there was no way to write one that named
    /// a volume, so every one ever written got an extent, an empty filesystem, and a
    /// passphrase that opened that rather than the user's data -- read-only, as
    /// promised, and of nothing.
    ///
    /// So such an entry names the container it opens and has no volume of its own: it
    /// contributes no bytes to the layout and gets no extent. Provisioning gives the
    /// named container's header a second keyslot for this passphrase and seals a copy
    /// of that header, carrying only this keyslot, into this entry's vault slot. A
    /// container can have at most one, because the header carries two keyslots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opens: Option<String>,
}

/// How a given ISO should be booted.
///
/// Named for the initramfs family rather than the distribution, because the
/// distribution is not what determines the boot recipe — the initramfs generator is.
/// Which recipes are needed, and whether any require injection at all, is settled in
/// `docs/BOOT-CHAIN.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BootRecipe {
    /// dracut's dmsquash-live module: Fedora, RHEL, openSUSE and relatives.
    Dracut,
    /// casper: Ubuntu and derivatives.
    Casper,
    /// Debian live-boot.
    LiveBoot,
    /// archiso.
    Archiso,
    /// Chainload an EFI binary from inside the ISO, with no kernel-level help.
    EfiChainload,
    /// Recipe not yet determined; the CLI refuses to boot these rather than guessing.
    Unknown,
}

impl BootRecipe {
    /// Every variant.
    ///
    /// For callers that have to enumerate the vocabulary rather than match on it. The
    /// installer's page carries a heading per family and groups the catalog by it, and
    /// a test walks this list to check the page has not fallen behind: an entry whose
    /// recipe the page does not know was counted in "N available" and rendered under no
    /// heading at all, so it was offered and unreachable at the same time.
    ///
    /// A list cannot be exhaustive by construction. [`BootRecipe::as_str`] below is, so
    /// adding a variant stops this crate compiling, and whoever fixes that is sent here.
    pub const ALL: &'static [Self] = &[
        Self::Dracut,
        Self::Casper,
        Self::LiveBoot,
        Self::Archiso,
        Self::EfiChainload,
        Self::Unknown,
    ];

    /// Whether the boot menu writes a persistence entry for this family.
    ///
    /// One rule, asked by the menu generator when it decides whether to emit the
    /// `(persistent)` entry and by the installer's planner when it decides whether a
    /// persistence container may be asked for at all. They used to be two: the planner
    /// made a container, took a vault slot and demanded a passphrase for an archiso or
    /// chainloaded image, and the generator then wrote no entry that could open it --
    /// an encrypted volume on the stick that nothing in the menu reached.
    pub fn supports_persistence(self) -> bool {
        matches!(self, Self::Casper | Self::Dracut | Self::LiveBoot)
    }

    /// The name this serializes to, which is the name every consumer outside Rust sees.
    ///
    /// Exhaustive on purpose. Adding a variant breaks this match, and whoever fixes it
    /// must also add the variant to [`BootRecipe::ALL`] and a heading for it to
    /// `crates/oubliette-installer/ui/app.js`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dracut => "dracut",
            Self::Casper => "casper",
            Self::LiveBoot => "live-boot",
            Self::Archiso => "archiso",
            Self::EfiChainload => "efi-chainload",
            Self::Unknown => "unknown",
        }
    }
}

/// An ISO in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsoEntry {
    /// Path relative to the payload partition root.
    pub path: String,
    /// Size in bytes, as recorded when cataloged.
    pub bytes: u64,
    /// Lowercase hex SHA-256 of the file.
    ///
    /// Recorded so boot can verify the image has not changed. An ISO silently
    /// corrupted by a failing stick is a genuinely confusing failure to debug from the
    /// symptoms alone.
    #[serde(deserialize_with = "de_digest")]
    pub sha256: String,
    /// How to boot it.
    pub recipe: BootRecipe,
    /// Volume identifier from the image's Primary Volume Descriptor.
    ///
    /// dracut's `root=live:CDLABEL=` needs this exact string, so it is recorded at
    /// catalog time rather than guessed at boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    /// Whether the image ships its own `/boot/grub/loopback.cfg`.
    ///
    /// When true the menu hands control to it instead of constructing a command line.
    #[serde(default)]
    pub has_loopback_cfg: bool,
    /// Optional human label for the boot menu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Extra kernel parameters this image needs, appended to the family's own.
    ///
    /// Almost no image needs any: that an unmodified ISO can be booted from a file
    /// with nothing but its family's documented parameter is the finding the whole
    /// project rests on. The exception is an image that is not merely a distribution
    /// in a family but a distribution plus a configuration -- Tails is live-boot plus
    /// a specific kernel hardening posture, and booting it with the generic live-boot
    /// line gives a system that comes up looking right with those mitigations off.
    ///
    /// Curated rather than probed, because it cannot be read out of the file: it is
    /// whatever the image's own boot configuration passes. So it travels with the
    /// catalog entry, is checked by `oubliette_boot::check_cmdline_extra`, and is
    /// empty for everything that does not need it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_cmdline: Option<String>,
}

/// Layout geometry, serializable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutSpec {
    /// Total device size in bytes.
    pub device_bytes: u64,
    /// ESP size in bytes.
    pub esp_bytes: u64,
    /// Whether a BIOS boot partition is present.
    pub legacy_bios: bool,
    /// Boundary alignment in bytes.
    pub alignment: u64,
}

impl LayoutSpec {
    /// Defaults for a device of a given size.
    pub fn for_device(device_bytes: u64) -> Self {
        Self {
            device_bytes,
            esp_bytes: oubliette_layout::DEFAULT_ESP_BYTES,
            legacy_bios: false,
            alignment: oubliette_layout::DEFAULT_ALIGNMENT,
        }
    }
}

/// The private build recipe. Never written to the stick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipe {
    /// Format version, so a future change can be detected rather than misread.
    pub format_version: u32,
    /// A name for this stick, for the operator's benefit.
    pub name: String,
    /// Layout geometry.
    pub layout: LayoutSpec,
    /// Number of vault slots.
    pub vault_slots: usize,
    /// Vault wrapping KDF parameters.
    #[serde(default)]
    pub kdf: KdfSpec,
    /// Public vault salt, lowercase hex. Generated at provision time if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_salt: Option<String>,
    /// Containers to create.
    ///
    /// Left out of the document when empty, and the same for `isos`, because of what
    /// an empty one serializes to. `toml` renders an empty `Vec` as the inline array
    /// `container = []`, and TOML forbids a key from being defined twice in one
    /// document whatever the forms: a `[[container]]` table appended below that line
    /// is a second definition of `container`, and the parser refuses the whole file
    /// with a duplicate-key error. `IsoEntry::to_toml_table` exists to be appended to
    /// a recipe's own text, and `catalog-add` does exactly that, so a recipe written by
    /// [`Recipe::to_toml`] with no images yet was a recipe `catalog-add` could not add
    /// to. Measured: `Recipe::new(..).to_toml()` followed by one `[[iso]]` table failed
    /// to parse with "duplicate key `iso`". Both fields are `default`, so a document
    /// without the key reads back as the same empty list.
    #[serde(default, rename = "container", skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<ContainerSpec>,
    /// ISO catalog. Absent from the document when empty; see `containers` for why.
    #[serde(default, rename = "iso", skip_serializing_if = "Vec::is_empty")]
    pub isos: Vec<IsoEntry>,
}

/// What gets written to the stick.
///
/// Field for field, everything here is already observable without it: the salt and KDF
/// parameters are needed to probe at all, the geometry is in the partition table, and
/// the ISOs are files on a readable filesystem. Nothing about containers appears.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicManifest {
    /// Format version.
    pub format_version: u32,
    /// Stick name.
    pub name: String,
    /// Layout geometry.
    pub layout: LayoutSpec,
    /// Vault slot count. Capacity, not occupancy.
    pub vault_slots: usize,
    /// Vault wrapping KDF parameters.
    pub kdf: KdfSpec,
    /// Public vault salt, lowercase hex.
    pub vault_salt: String,
    /// ISO catalog.
    #[serde(default, rename = "iso")]
    pub isos: Vec<IsoEntry>,
}

/// Whether an image's own kernel parameters switch persistence off, whatever else the
/// line says.
///
/// Tails passes `nopersistence` on every line it boots with, and live-boot turns
/// persistence on only when `PERSISTENCE` is set and `NOPERSISTENCE` is not, so the
/// word wins wherever it sits -- after the `persistence` the menu adds, too, which is
/// where an image's own parameters go. casper's spelling is `nopersistent`. An image
/// that says either gets no persistence from any entry, so it must be offered none: a
/// container for it took a vault slot and a passphrase, the `(persistent)` entry asked
/// for it, unlocked it and left it mapped, and the session saved nothing.
///
/// One rule, asked by the menu generator, the installer's planner and the installer's
/// list of what each image supports, alongside [`BootRecipe::supports_persistence`].
pub fn refuses_persistence(extra_cmdline: Option<&str>) -> bool {
    extra_cmdline.is_some_and(|line| {
        line.split_whitespace()
            .any(|word| word == "nopersistence" || word == "nopersistent")
    })
}

impl IsoEntry {
    /// Whether this image can be given persistence: its family writes a persistence
    /// entry, and its own parameters do not switch persistence off. See
    /// [`refuses_persistence`].
    pub fn supports_persistence(&self) -> bool {
        self.recipe.supports_persistence() && !refuses_persistence(self.extra_cmdline.as_deref())
    }

    /// Render this entry on its own, as a `[[iso]]` table ready to append to a recipe.
    ///
    /// For adding an image to a recipe without serializing the whole document.
    /// `Recipe::to_toml` loses every comment in the file, and the recipe `init` writes
    /// is mostly comments -- what each role does, what the duress passphrase destroys,
    /// and the line at the top saying the file must stay off the stick.
    ///
    /// The table header is the same `iso` the `Recipe` field is renamed to, so the
    /// result parses back as part of the same document. Pinned by a test that appends
    /// one to a recipe and reads the recipe back.
    pub fn to_toml_table(&self) -> Result<String, ManifestError> {
        #[derive(Serialize)]
        struct OneIso<'a> {
            iso: [&'a IsoEntry; 1],
        }
        toml::to_string_pretty(&OneIso { iso: [self] })
            .map_err(|e| ManifestError::Serialize(e.to_string()))
    }
}

/// What, if anything, makes `s` unsafe to put on a GRUB command line.
///
/// An allow-list, and that is the point. This used to reject whitespace and control
/// characters and nothing else, which was the wrong shape of check for where these
/// values end up. Both of the menu generator's callers -- an image's on-stick path and
/// a dracut image's volume identifier -- land inside a kernel parameter on the `linux`
/// line, and that line is emitted **unquoted**:
///
/// ```text
///     linux (loop)/casper/vmlinuz iso-scan/filename=/isos/NAME ...
///     linux (loop)/vmlinuz root=live:CDLABEL=LABEL rd.live.image ...
/// ```
///
/// So whitespace was never the only thing that mattered. GRUB expands `$name` and
/// `${name}` before the kernel sees the line, reads `;` and a newline as command
/// separators, and reads `}` as the end of the `menuentry` block. An identifier of
/// `X}` truncates the whole menu; `X$root` expands to something else; one carrying `;`
/// runs what follows as a GRUB command, at boot, before any kernel starts. A volume
/// identifier is read out of the image, which is a file downloaded from the internet,
/// so it is not something the person running this chose.
///
/// Denying a list of known-bad characters would mean being sure the list is complete
/// for two parsers, GRUB's and the kernel's. Allowing a conservative set means being
/// sure only that real names fit in it, which is checkable: the identifiers real images
/// carry look like `UBUNTU_24_04`, `Fedora-WS-Live-42`, `ARTIX_202608` and
/// `Fedora-S-dvd-x86_64-44`, and image names look like
/// `ubuntu-24.04.1-desktop-amd64.iso`. The set below covers those with room to spare,
/// and `oubliette_boot::check_cmdline_extra` took the same approach for the same reason.
///
/// # Why it lives in this crate
///
/// It was written in `oubliette-boot`, which applies it when the menu is generated.
/// That is the last step of provisioning: `provision::run` rewrites the partition
/// table, fills the persistence region with random bytes -- minutes on USB 3, the
/// better part of an hour on USB 2 -- and only then asks for the menu and learns that
/// `Fedora Workstation 43.iso` cannot have an entry. The planner in `oubliette-catalog`
/// is the one funnel every install passes through, the local-image path included, and
/// it applied a different rule: exFAT's, which is about what the payload filesystem can
/// store and says nothing about what the `linux` line can carry. Spaces, `(`, `'`,
/// `;`, `$` and `ü` are all storable and all passed it, so every image was downloaded
/// and verified and the disk written before the refusal arrived.
///
/// The planner depends on this crate and not on `oubliette-boot`, and `oubliette-boot`
/// depends on this crate, so this is the one place both can reach. `oubliette-boot`'s
/// own check delegates here, so the two cannot drift apart again.
///
/// Returns what is wrong, in words that fit after "contains": `whitespace`, `a control
/// character`, or a description of the character class with the allowed set spelled
/// out. `None` means every character is one both parsers read as text.
pub fn menu_unsafe_character(s: &str) -> Option<&'static str> {
    if s.contains(|c: char| c.is_whitespace()) {
        return Some("whitespace");
    }
    if s.contains(|c: char| c.is_control()) {
        return Some("a control character");
    }
    // Everything a path or an identifier legitimately needs, and nothing either parser
    // reads as structure. `/` is here because a whole payload path goes through this,
    // not just a file name.
    const ALLOWED_PUNCTUATION: &[char] = &['-', '_', '.', '+', ':', ',', '@', '%', '~', '/'];
    if s.contains(|c: char| !c.is_ascii_alphanumeric() && !ALLOWED_PUNCTUATION.contains(&c)) {
        return Some(
            "a character GRUB or the kernel reads as syntax rather than as text (only \
             letters, digits and - _ . + : , @ % ~ / are accepted)",
        );
    }
    None
}

/// Why a recipe or manifest was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ManifestError {
    /// TOML could not be parsed.
    #[error("could not parse TOML: {0}")]
    Toml(String),
    /// TOML could not be produced.
    #[error("could not serialize TOML: {0}")]
    Serialize(String),
    /// Unsupported format version.
    #[error("manifest format version {found} is not supported (this build understands {FORMAT_VERSION})")]
    UnsupportedVersion {
        /// Version found in the document.
        found: u32,
    },
    /// The `[kdf]` block names parameters Argon2id refuses.
    #[error("the [kdf] block is not usable: {0}")]
    Kdf(String),
    /// The vault salt was absent where one was required.
    #[error("no vault salt: provision the stick first, or supply one in the recipe")]
    MissingVaultSalt,
    /// The vault salt was not valid hex of the right length.
    #[error("vault salt must be {VAULT_SALT_LEN} bytes of lowercase hex ({expected} characters), got {got}")]
    BadVaultSalt {
        /// Expected character count.
        expected: usize,
        /// What was supplied.
        got: usize,
    },
    /// The vault salt contained non-hex characters.
    #[error("vault salt is not valid hex: {0}")]
    VaultSaltNotHex(String),
    /// Two containers claim the same slot.
    #[error("containers '{a}' and '{b}' both claim vault slot {slot}")]
    DuplicateSlot {
        /// First container.
        a: String,
        /// Second container.
        b: String,
        /// The contested slot.
        slot: usize,
    },
    /// A container names a slot the vault does not have.
    #[error("container '{name}' claims slot {slot} but the vault has {slots} slots (0..{max})")]
    SlotOutOfRange {
        /// Container name.
        name: String,
        /// Claimed slot.
        slot: usize,
        /// Slot count.
        slots: usize,
        /// Highest valid index.
        max: usize,
    },
    /// Two containers share a name.
    #[error("duplicate container name '{0}'")]
    DuplicateContainerName(String),
    /// More than one container claims to be the real volume.
    #[error("{0} containers are marked 'normal'; exactly one volume is the real one")]
    MultipleNormalContainers(usize),
    /// A duress role was declared with no decoy for it to open.
    #[error("a duress passphrase needs a decoy container to open, but none is declared")]
    DuressWithoutDecoy,
    /// A duress container named itself as the volume it opens.
    #[error("container '{0}' is a duress entry that opens itself; it must open another container")]
    OpensItself(String),
    /// A duress container named a container that does not exist.
    #[error(
        "container '{name}' is a duress entry for '{target}', which is not a container \
         with a volume of its own"
    )]
    OpensUnknownContainer {
        /// The duress entry.
        name: String,
        /// What it claimed to open.
        target: String,
    },
    /// A duress container asked for space of its own.
    #[error(
        "container '{name}' opens another container's volume, so it cannot have a size \
         of its own, but {bytes} bytes were requested"
    )]
    OpensWithOwnSize {
        /// The duress entry.
        name: String,
        /// The size it asked for.
        bytes: u64,
    },
    /// A duress container named a volume that is not a decoy.
    #[error(
        "container '{name}' is a duress entry for '{target}', which is a {role} \
         container and not a decoy. A duress passphrase opens what it names and \
         revokes everything else, so pointing it at the real volume means \
         surrendering that passphrase under coercion unlocks the real volume and \
         destroys the decoy's passphrase along with it -- the exact opposite of what \
         a duress passphrase is for. Point it at a container with role = \"decoy\"."
    )]
    OpensNonDecoy {
        /// The duress entry.
        name: String,
        /// What it claimed to open.
        target: String,
        /// The target's actual role, as the recipe spells it.
        role: &'static str,
    },
    /// Two entries named the same volume as the one they open.
    #[error(
        "containers '{a}' and '{b}' both open '{target}'. A detached LUKS2 header here \
         carries two keyslots -- the volume's own passphrase and one second passphrase \
         -- so only one of these is provisioned, and the other would be asked for, \
         typed, and then never sealed into any vault slot: a passphrase that opens \
         nothing. Give each volume at most one duress or read-only entry."
    )]
    TwoEntriesForOneVolume {
        /// The first entry.
        a: String,
        /// The second.
        b: String,
        /// The volume they both name.
        target: String,
    },
    /// An entry named another entry that has no volume of its own.
    #[error(
        "container '{name}' opens '{target}', which is itself a {role} entry for some \
         other container's volume and so has no volume of its own. Name the container \
         that has the volume."
    )]
    OpensAnEntryWithNoVolume {
        /// The entry.
        name: String,
        /// What it claimed to open.
        target: String,
        /// The target's role, as the recipe spells it.
        role: &'static str,
    },
    /// A top-level key the recipe format does not have.
    #[error(
        "this recipe has a top-level key '{found}' that is not part of the format{} \
         A recipe that parses with a mistyped key is a recipe whose contents are \
         silently dropped: `[[containers]]` instead of `[[container]]` validates as a \
         stick with no containers at all, and plans one, and provisions one.",
        .nearest.as_deref().map(|n| format!("; did you mean '{n}'?")).unwrap_or(".".to_string())
    )]
    UnknownRecipeKey {
        /// The key that is not part of the format.
        found: String,
        /// The closest key that is, when one is close enough to suggest.
        nearest: Option<String>,
    },
    /// A container whose role cannot open another used `opens`.
    #[error(
        "container '{0}' names a container to open, but only a duress or a read-only \
         entry is a second passphrase for a volume another container owns"
    )]
    RoleCannotOpenAnother(String),
    /// A duress container did not say what it opens.
    #[error(
        "container '{0}' has the duress role but does not say which container it opens. \
         A duress passphrase opens the decoy; one with a volume of its own opens \
         something nobody prepared, and destroys the decoy when it runs."
    )]
    DuressWithoutTarget(String),
    /// A read-only container did not say what it opens.
    #[error(
        "container '{0}' has the read-only role but does not say which container it \
         opens. A read-only passphrase is a second passphrase for a volume another \
         entry owns, mapped read-only -- that is what `docs/DURESS.md`, the README and \
         the installer all describe it as. One with a volume of its own opens an empty \
         container nobody prepared, read-only, having spent the space to make it."
    )]
    ReadOnlyWithoutTarget(String),
    /// An ISO's SHA-256 was malformed.
    #[error(
        "ISO '{path}' has a malformed sha256: expected 64 lowercase hex characters, \
         {problem}"
    )]
    BadIsoDigest {
        /// Which ISO.
        path: String,
        /// What was wrong with it.
        ///
        /// A length was all this carried, which for the commonest mistake said
        /// "expected 64 lowercase hex characters, got 64" -- the length is right, and
        /// the one thing the reader needed to know, which character offended and why,
        /// was the part left out. An uppercase digest pasted from a publisher's page
        /// is exactly that shape.
        problem: String,
    },
    /// Two ISO entries share a path.
    #[error("duplicate ISO path '{0}'")]
    DuplicateIsoPath(String),
}

/// Decode and validate a hex vault salt.
pub fn parse_vault_salt(s: &str) -> Result<[u8; VAULT_SALT_LEN], ManifestError> {
    if s.len() != VAULT_SALT_LEN * 2 {
        return Err(ManifestError::BadVaultSalt {
            expected: VAULT_SALT_LEN * 2,
            got: s.len(),
        });
    }
    let bytes = hex::decode(s).map_err(|e| ManifestError::VaultSaltNotHex(e.to_string()))?;
    let mut out = [0u8; VAULT_SALT_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// What is wrong with a string that should be 64 lowercase hex characters, if anything.
///
/// Phrased as the tail of a sentence beginning "expected 64 lowercase hex characters,".
/// The point is to name the offending character and its position: a length alone said
/// "got 64" for a digest that was the right length and the wrong alphabet, which is the
/// commonest way to get this wrong.
fn digest_fault(digest: &str) -> Option<String> {
    if digest.len() != 64 {
        return Some(format!("got {}", digest.len()));
    }
    for (i, c) in digest.char_indices() {
        if c.is_ascii_digit() || ('a'..='f').contains(&c) {
            continue;
        }
        return Some(if c.is_ascii_hexdigit() {
            // `normalize_digest` lowercases at the parsing boundary, so an uppercase
            // one here came from somewhere that bypassed it.
            format!("got {c:?} at position {i}, which is uppercase")
        } else {
            format!("got {c:?} at position {i}, which is not a hex digit")
        });
    }
    None
}

/// Canonicalize a recorded SHA-256: trimmed, and lowercase.
///
/// Every digest that enters this format goes through here, because a digest is
/// compared, and written out, in more places than anyone can keep in their head: four
/// comparisons in Rust across three crates, the `sha256sums` list GRUB's `hashsum
/// --check` reads at boot, and whatever a user checks the same stick with on another
/// machine. Each of those would need its own view on hex case. Canonicalizing once, at
/// the only boundary a digest can arrive through, leaves all of them with nothing to
/// decide.
///
/// Lowercase rather than refusing uppercase, because publishers write it both ways and
/// a digest is usually copied out of a web page. Trimmed for the same reason.
pub fn normalize_digest(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// Deserialize a digest through [`normalize_digest`].
pub fn de_digest<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Ok(normalize_digest(&raw))
}

/// Whether `candidate` is close enough to `known` to suggest it for a mistyped key.
///
/// Deliberately narrow: a plural or singular of the same word, or one typo. Anything
/// looser suggests a key that has nothing to do with what was written, which is worse
/// than suggesting nothing -- the message is useful only because it is usually right.
/// Public because the catalog's own key check, in `oubliette-catalog`, suggests the
/// same way.
pub fn nearly_the_same(known: &str, candidate: &str) -> bool {
    if known == candidate {
        return true;
    }
    // The case that actually happens: `container` written as `containers`.
    if candidate.strip_suffix('s') == Some(known) || known.strip_suffix('s') == Some(candidate) {
        return true;
    }
    // One substitution, for a slip of the finger on a key of the same length.
    if known.len() == candidate.len() {
        let differing = known
            .chars()
            .zip(candidate.chars())
            .filter(|(a, b)| a != b)
            .count();
        return differing == 1;
    }
    false
}

fn validate_isos(isos: &[IsoEntry]) -> Result<(), ManifestError> {
    let mut seen = std::collections::BTreeSet::new();
    for iso in isos {
        // Lowercase, not merely hex. Deserialization normalizes, so nothing a user can
        // write reaches this; an `IsoEntry` built in code with an uppercase digest
        // does, and it would compare unequal to every digest this project computes
        // while looking perfectly correct in the recipe. The error message has claimed
        // "lowercase" since it was written, which is the right claim -- it was just not
        // being checked.
        if let Some(problem) = digest_fault(&iso.sha256) {
            return Err(ManifestError::BadIsoDigest {
                path: iso.path.clone(),
                problem,
            });
        }
        // Keyed without case: these names become files on the payload partition, which
        // is exFAT and so case-insensitive, and two entries differing only in case are
        // one file on the finished stick. `oubliette_catalog::plan` reserves them the
        // same way; this is the half that covers a recipe written by hand.
        if !seen.insert(iso.path.to_ascii_lowercase()) {
            return Err(ManifestError::DuplicateIsoPath(iso.path.clone()));
        }
    }
    Ok(())
}

impl Recipe {
    /// A recipe with conventional defaults.
    pub fn new(name: impl Into<String>, device_bytes: u64) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            name: name.into(),
            layout: LayoutSpec::for_device(device_bytes),
            vault_slots: oubliette_layout::DEFAULT_VAULT_SLOTS,
            kdf: KdfSpec::default(),
            vault_salt: None,
            containers: Vec::new(),
            isos: Vec::new(),
        }
    }

    /// Top-level keys a recipe may have, as TOML spells them.
    ///
    /// Not derived from the struct, because `#[serde(deny_unknown_fields)]` would
    /// reject a future format's new key before [`Recipe::validate`] could report the
    /// version mismatch that actually explains it. Listed here so the check runs in
    /// the right order and can suggest the key that was meant.
    const KEYS: &'static [&'static str] = &[
        "format_version",
        "name",
        "layout",
        "vault_slots",
        "kdf",
        "vault_salt",
        "container",
        "iso",
    ];

    /// Parse a recipe from TOML, validating it.
    pub fn from_toml(s: &str) -> Result<Self, ManifestError> {
        let recipe: Recipe = toml::from_str(s).map_err(|e| ManifestError::Toml(e.to_string()))?;
        // The version first, so a recipe from a future format says so rather than
        // being picked apart key by key.
        recipe.check_version()?;
        /* Then every top-level key, because serde drops the ones it does not know and
         * every field here has a `default`. `[[containers]]` -- the plural, which is
         * what the field is called in Rust and what anyone writing one by hand reaches
         * for -- parsed to an empty container list and validated cleanly, planned a
         * stick with 16 MiB of persistence holding an empty vault, and would have
         * provisioned one: a deniable-storage device with no storage in it, after tens
         * of minutes of filling it with random bytes. Measured on this tree. */
        let table: toml::Table =
            toml::from_str(s).map_err(|e| ManifestError::Toml(e.to_string()))?;
        for key in table.keys() {
            if Self::KEYS.contains(&key.as_str()) {
                continue;
            }
            return Err(ManifestError::UnknownRecipeKey {
                found: key.clone(),
                nearest: Self::KEYS
                    .iter()
                    .copied()
                    .find(|known| nearly_the_same(known, key))
                    .map(str::to_string),
            });
        }
        // The same for the tables inside it. Every optional field of an `[[iso]]` or
        // `[[container]]` entry is `#[serde(default)]`, so a mistyped key there was
        // dropped as silently as a mistyped top-level one once was, and the two that
        // matter most are optional: `extra-cmdline` instead of `extra_cmdline` booted
        // Tails without the hardening its documentation says is the whole point of the
        // field, and `volumeid` left a dracut image with no volume identifier. The
        // known keys are read off a fully populated value of each type rather than
        // listed by hand, so a field added to the struct is known here the same day.
        Self::check_nested_keys(&table)?;
        recipe.validate()?;
        Ok(recipe)
    }

    /// Whether this recipe's format is the one this build understands.
    fn check_version(&self) -> Result<(), ManifestError> {
        if self.format_version != FORMAT_VERSION {
            return Err(ManifestError::UnsupportedVersion {
                found: self.format_version,
            });
        }
        Ok(())
    }

    /// Render to TOML.
    pub fn to_toml(&self) -> Result<String, ManifestError> {
        toml::to_string_pretty(self).map_err(|e| ManifestError::Serialize(e.to_string()))
    }

    /// The keys a TOML table for `probe` may carry: what serializing it produces.
    fn keys_of<T: Serialize>(probe: &T) -> Vec<String> {
        match toml::Value::try_from(probe) {
            Ok(toml::Value::Table(t)) => t.keys().cloned().collect(),
            _ => Vec::new(),
        }
    }

    /// Refuse an unknown key inside `[layout]`, `[kdf]`, any `[[container]]` or any
    /// `[[iso]]`, naming it with its table and suggesting the nearest known key.
    fn check_nested_keys(table: &toml::Table) -> Result<(), ManifestError> {
        let probes: [(&str, Vec<String>); 4] = [
            (
                "layout",
                Self::keys_of(&LayoutSpec {
                    device_bytes: 1,
                    esp_bytes: 1,
                    legacy_bios: true,
                    alignment: 1,
                }),
            ),
            ("kdf", Self::keys_of(&KdfSpec::default())),
            (
                "container",
                Self::keys_of(&ContainerSpec {
                    name: "p".into(),
                    bytes: 1,
                    slot: 0,
                    role: RoleSpec::Normal,
                    opens: Some("p".into()),
                }),
            ),
            (
                "iso",
                Self::keys_of(&IsoEntry {
                    path: "p".into(),
                    bytes: 1,
                    sha256: "0".repeat(64),
                    recipe: BootRecipe::Casper,
                    volume_id: Some("p".into()),
                    has_loopback_cfg: true,
                    label: Some("p".into()),
                    extra_cmdline: Some("p".into()),
                }),
            ),
        ];
        for (name, known) in &probes {
            let Some(value) = table.get(*name) else {
                continue;
            };
            let tables: Vec<&toml::Table> = match value {
                toml::Value::Table(t) => vec![t],
                toml::Value::Array(items) => items.iter().filter_map(|v| v.as_table()).collect(),
                _ => Vec::new(),
            };
            for t in tables {
                for key in t.keys() {
                    if known.iter().any(|k| k == key) {
                        continue;
                    }
                    return Err(ManifestError::UnknownRecipeKey {
                        found: format!("{name}.{key}"),
                        nearest: known.iter().find(|k| nearly_the_same(k, key)).cloned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Check every rule the rest of the code then gets to assume.
    pub fn validate(&self) -> Result<(), ManifestError> {
        // Also checked in `from_toml` before the key scan, so a future format's recipe
        // is explained by its version rather than by whichever new key came first.
        self.check_version()?;
        if let Some(salt) = &self.vault_salt {
            parse_vault_salt(salt)?;
        }
        // Argon2id's own view of the parameters, before a disk is written against
        // them. See `KdfParams::validate` for what happened when it was asked later.
        KdfParams::from(self.kdf)
            .validate()
            .map_err(|e| ManifestError::Kdf(e.to_string()))?;

        let mut by_slot: std::collections::BTreeMap<usize, &str> = Default::default();
        let mut names = std::collections::BTreeSet::new();
        let mut normal = 0usize;
        let mut has_decoy = false;
        let mut has_duress = false;

        for c in &self.containers {
            if !names.insert(c.name.as_str()) {
                return Err(ManifestError::DuplicateContainerName(c.name.clone()));
            }
            if c.slot >= self.vault_slots {
                return Err(ManifestError::SlotOutOfRange {
                    name: c.name.clone(),
                    slot: c.slot,
                    slots: self.vault_slots,
                    max: self.vault_slots.saturating_sub(1),
                });
            }
            if let Some(prev) = by_slot.insert(c.slot, c.name.as_str()) {
                return Err(ManifestError::DuplicateSlot {
                    a: prev.to_string(),
                    b: c.name.clone(),
                    slot: c.slot,
                });
            }
            match c.role {
                RoleSpec::Normal => normal += 1,
                RoleSpec::Decoy => has_decoy = true,
                RoleSpec::Duress => has_duress = true,
                RoleSpec::ReadOnly => {}
            }
        }

        if normal > 1 {
            return Err(ManifestError::MultipleNormalContainers(normal));
        }
        // A duress passphrase that opens nothing is a passphrase that visibly fails
        // under coercion, which is worse than having no duress passphrase at all.
        if has_duress && !has_decoy {
            return Err(ManifestError::DuressWithoutDecoy);
        }

        // And `opens` has to mean what it says, in every direction. The broken
        // arrangement this field was added to remove -- an entry that is meant to be a
        // second passphrase for someone else's volume, given a volume of its own --
        // must not be expressible, or it comes back the first time somebody writes a
        // recipe by hand. Three of those arrangements were expressible: the comment
        // claimed otherwise and only checked two of them. The `read-only` role was a
        // fourth, and worse, because it was not expressible the other way round: it had
        // no way to name a volume at all, so every `read-only` entry ever written got a
        // volume of its own.
        //
        // Every container by name, entries without volumes included: one of those named
        // as a target has to be refused for what it is rather than reported as unknown.
        let by_name: std::collections::BTreeMap<&str, &ContainerSpec> = self
            .containers
            .iter()
            .map(|c| (c.name.as_str(), c))
            .collect();
        // Which entry already claimed each target, so a second one is named rather than
        // silently dropped at provision time.
        let mut claimed: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
        for c in &self.containers {
            match (&c.opens, c.role) {
                // The two roles that are a second passphrase for a volume another
                // container owns: `duress` for the decoy, and `read-only` for any
                // volume. Both get a keyslot on that container's header and a copy of
                // it, carrying only their own keyslot, in their own vault slot.
                (Some(target), RoleSpec::Duress | RoleSpec::ReadOnly) => {
                    if target == &c.name {
                        return Err(ManifestError::OpensItself(c.name.clone()));
                    }
                    let Some(t) = by_name.get(target.as_str()) else {
                        return Err(ManifestError::OpensUnknownContainer {
                            name: c.name.clone(),
                            target: target.clone(),
                        });
                    };
                    // The target has to be something with a volume. An entry that opens
                    // another entry is a chain with nothing at the end of it.
                    if t.opens.is_some() {
                        return Err(ManifestError::OpensAnEntryWithNoVolume {
                            name: c.name.clone(),
                            target: target.clone(),
                            role: t.role.as_str(),
                        });
                    }
                    // And for a duress entry it has to be the decoy. Nothing checked
                    // this, so a hand-written `opens = "work"` validated, planned, and
                    // provisioned -- putting the duress passphrase on the real volume's
                    // LUKS header and sealing the real volume's extent into the duress
                    // slot. The passphrase surrendered under coercion then opened the
                    // real volume read-write, and the scrub destroyed the decoy's slot
                    // and the real passphrase's. Every doc and the comment above say
                    // this is the one thing that cannot happen.
                    //
                    // A read-only entry is the opposite case and may name any volume:
                    // pointing it at the real one is the documented use for it.
                    if c.role == RoleSpec::Duress && t.role != RoleSpec::Decoy {
                        return Err(ManifestError::OpensNonDecoy {
                            name: c.name.clone(),
                            target: target.clone(),
                            role: t.role.as_str(),
                        });
                    }
                    // One second passphrase per target. A detached header here carries
                    // two keyslots, and `provision::run` collects these into a map keyed
                    // by the target, so a second entry for the same volume replaced the
                    // first: its passphrase was demanded and consumed and then sealed
                    // into nothing, leaving a passphrase that opens no slot.
                    if let Some(first) = claimed.insert(target.as_str(), c.name.as_str()) {
                        return Err(ManifestError::TwoEntriesForOneVolume {
                            a: first.to_string(),
                            b: c.name.clone(),
                            target: target.clone(),
                        });
                    }
                    // It has no volume, so a size for it is a mistake worth naming
                    // rather than silently ignoring: somebody who wrote one expected it
                    // to reserve space.
                    if c.bytes != 0 {
                        return Err(ManifestError::OpensWithOwnSize {
                            name: c.name.clone(),
                            bytes: c.bytes,
                        });
                    }
                }
                (Some(_), _) => return Err(ManifestError::RoleCannotOpenAnother(c.name.clone())),
                (None, RoleSpec::Duress) => {
                    return Err(ManifestError::DuressWithoutTarget(c.name.clone()))
                }
                (None, RoleSpec::ReadOnly) => {
                    return Err(ManifestError::ReadOnlyWithoutTarget(c.name.clone()))
                }
                (None, _) => {}
            }
        }

        validate_isos(&self.isos)?;
        Ok(())
    }

    /// The corresponding layout request.
    pub fn layout_request(&self) -> LayoutRequest {
        LayoutRequest {
            device_bytes: self.layout.device_bytes,
            esp_bytes: self.layout.esp_bytes,
            legacy_bios: self.layout.legacy_bios,
            vault_slots: self.vault_slots,
            // An entry that opens another container's volume has no volume of its
            // own, so it asks the layout for nothing. Were it to ask, it would be
            // given an extent elsewhere on the device -- which is exactly the bug
            // this field exists to remove.
            containers: self
                .containers
                .iter()
                .filter(|c| c.opens.is_none())
                .map(|c| ContainerRequest::new(c.name.clone(), c.bytes))
                .collect(),
            alignment: self.layout.alignment,
        }
    }

    /// Derive the public manifest.
    ///
    /// The only path from private to public. Every field is copied explicitly rather
    /// than by a derive or a spread, so adding a private field cannot leak it by
    /// default — the compiler says nothing, but there is nowhere for it to go.
    pub fn public_manifest(&self) -> Result<PublicManifest, ManifestError> {
        let salt = self
            .vault_salt
            .as_deref()
            .ok_or(ManifestError::MissingVaultSalt)?;
        parse_vault_salt(salt)?;
        Ok(PublicManifest {
            format_version: self.format_version,
            name: self.name.clone(),
            layout: self.layout,
            vault_slots: self.vault_slots,
            kdf: self.kdf,
            vault_salt: salt.to_string(),
            isos: self.isos.clone(),
        })
    }
}

impl PublicManifest {
    /// Parse from TOML, validating.
    pub fn from_toml(s: &str) -> Result<Self, ManifestError> {
        let m: PublicManifest =
            toml::from_str(s).map_err(|e| ManifestError::Toml(e.to_string()))?;
        if m.format_version != FORMAT_VERSION {
            return Err(ManifestError::UnsupportedVersion {
                found: m.format_version,
            });
        }
        parse_vault_salt(&m.vault_salt)?;
        validate_isos(&m.isos)?;
        Ok(m)
    }

    /// Render to TOML, with a header explaining to a reader what this file is.
    pub fn to_toml(&self) -> Result<String, ManifestError> {
        let body =
            toml::to_string_pretty(self).map_err(|e| ManifestError::Serialize(e.to_string()))?;
        Ok(format!(
            "# oubliette public manifest.\n\
             #\n\
             # Everything in this file is public by necessity: the vault salt and KDF\n\
             # parameters are required to attempt an unlock at all, the geometry is\n\
             # already in the partition table, and the ISO files are sitting next to it.\n\
             #\n\
             # vault_slots is the vault's capacity, not how much of it is used. Nothing\n\
             # here records how many containers exist, what they are for, or which slots\n\
             # hold them. That is the point; do not add it.\n\
             #\n\
             # Generated by oubliette. Edit the private recipe instead.\n\
             \n{body}"
        ))
    }

    /// The vault salt as bytes.
    pub fn salt_bytes(&self) -> Result<[u8; VAULT_SALT_LEN], ManifestError> {
        parse_vault_salt(&self.vault_salt)
    }

    /// The vault KDF parameters.
    pub fn kdf_params(&self) -> KdfParams {
        self.kdf.into()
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
    fn a_word_that_switches_persistence_off_is_found_as_a_word() {
        // Both families' spellings, anywhere on the line; and only as a whole word,
        // since a parameter that merely contains it is something else.
        assert!(refuses_persistence(Some("config nopersistence noprompt")));
        assert!(refuses_persistence(Some("quiet nopersistent")));
        assert!(!refuses_persistence(Some(
            "persistence persistence-label=writable"
        )));
        assert!(!refuses_persistence(Some("live.nopersistence=0")));
        assert!(!refuses_persistence(None));
    }

    #[test]
    fn two_iso_paths_differing_only_in_case_are_refused() {
        // One file on the payload partition, which is exFAT. `oubliette_catalog::plan`
        // reserves these names the same way; this is the half that covers a recipe
        // someone wrote by hand.
        let entry = |path: &str, digest: char| IsoEntry {
            path: path.into(),
            bytes: 1024,
            sha256: digest.to_string().repeat(64),
            recipe: BootRecipe::Dracut,
            volume_id: None,
            has_loopback_cfg: false,
            extra_cmdline: None,
            label: None,
        };
        let mut r = Recipe::new("stick", 64 * 1024 * 1024 * 1024);
        r.isos.push(entry("Fedora-43.iso", 'a'));
        r.isos.push(entry("fedora-43.iso", 'b'));
        let err = r
            .validate()
            .expect_err("two names that are one file must be refused");
        assert!(
            matches!(err, ManifestError::DuplicateIsoPath(_)),
            "a case-only difference was accepted: {err:?}"
        );
    }

    #[test]
    fn every_recipe_is_in_all_and_names_itself_the_way_serde_does() {
        // `ALL` is a list, so it cannot be exhaustive by construction, and a hardcoded
        // count does not fix that: a variant added and left out of `ALL` leaves the
        // count correct and the list short. Written that way first, and walking the
        // drift by hand -- add a variant, fix `as_str`, stop -- showed it passing.
        //
        // So the enum's own source is the ground truth. Scraped rather than listed,
        // because a list here would be the thing it is checking.
        let source = include_str!("lib.rs");
        let body = source
            .split_once("pub enum BootRecipe {")
            .expect("the enum is declared in this file")
            .1
            .split_once("\n}")
            .expect("the declaration ends")
            .0;
        let declared: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
            .map(|l| l.trim_end_matches(','))
            .collect();
        // If the scrape breaks, it would quietly find nothing and assert nothing.
        assert!(
            declared.len() >= 6,
            "only found {declared:?} in the BootRecipe declaration; the scrape above \
             no longer matches how the enum is written, so it is checking nothing"
        );
        for variant in &declared {
            assert!(
                BootRecipe::ALL.iter().any(|r| r.as_str() == kebab(variant)),
                "BootRecipe::{variant} is declared but missing from BootRecipe::ALL. \
                 Add it there, and add a heading for it to \
                 crates/oubliette-installer/ui/app.js -- the installer's page groups \
                 the catalog by these names."
            );
        }
        assert_eq!(
            BootRecipe::ALL.len(),
            declared.len(),
            "BootRecipe::ALL has {} entries for {} declared variants",
            BootRecipe::ALL.len(),
            declared.len()
        );

        // No duplicates, so a copy-paste slip in ALL is not silently a shorter list.
        let mut names: Vec<&str> = BootRecipe::ALL.iter().map(|r| r.as_str()).collect();
        names.sort_unstable();
        let unique = names.len();
        names.dedup();
        assert_eq!(
            unique,
            names.len(),
            "two entries in ALL name the same recipe"
        );

        // And every name round-trips through the representation every consumer outside
        // Rust sees. `as_str` and `#[serde(rename_all = "kebab-case")]` are two
        // spellings of the same vocabulary, and the installer's page matches on the
        // serde one.
        for recipe in BootRecipe::ALL {
            let name = recipe.as_str();
            let parsed: Result<RecipeWrapper, _> = toml::from_str(&format!("r = \"{name}\""));
            let round = parsed
                .map(|w| w.r)
                .expect("every name as_str gives deserializes");
            assert_eq!(round, *recipe, "{name} round-tripped to something else");
        }
    }

    #[derive(serde::Deserialize)]
    struct RecipeWrapper {
        r: BootRecipe,
    }

    /// What `#[serde(rename_all = "kebab-case")]` does to a variant name.
    fn kebab(variant: &str) -> String {
        let mut out = String::new();
        for (i, c) in variant.chars().enumerate() {
            if c.is_ascii_uppercase() {
                if i > 0 {
                    out.push('-');
                }
                out.push(c.to_ascii_lowercase());
            } else {
                out.push(c);
            }
        }
        out
    }

    const GIB: u64 = 1024 * 1024 * 1024;
    const SALT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn three_role_recipe() -> Recipe {
        let mut r = Recipe::new("fieldkit", 256 * GIB);
        r.vault_salt = Some(SALT.to_string());
        r.containers = vec![
            ContainerSpec {
                name: "real".into(),
                bytes: 64 * GIB,
                slot: 5,
                role: RoleSpec::Normal,
                opens: None,
            },
            ContainerSpec {
                name: "decoy".into(),
                bytes: 16 * GIB,
                slot: 1,
                role: RoleSpec::Decoy,
                opens: None,
            },
            ContainerSpec {
                name: "duress".into(),
                bytes: 0,
                slot: 6,
                role: RoleSpec::Duress,
                opens: Some("decoy".into()),
            },
        ];
        r.isos = vec![IsoEntry {
            path: "fedora-42-workstation.iso".into(),
            bytes: 2 * GIB,
            sha256: "a".repeat(64),
            recipe: BootRecipe::Dracut,
            volume_id: Some("Fedora-WS-Live-42".into()),
            has_loopback_cfg: false,
            label: Some("Fedora 42 Workstation".into()),
            extra_cmdline: None,
        }];
        r
    }

    /// The load-bearing privacy property of this crate.
    #[test]
    fn public_manifest_leaks_nothing_private() {
        let recipe = three_role_recipe();
        recipe.validate().expect("recipe should be valid");
        let public = recipe.public_manifest().expect("should derive");

        // Check the serialized data, not the explanatory comment header, which
        // legitimately talks about slots in order to tell a reader not to add any.
        let data = toml::to_string_pretty(&public).expect("serialize");

        // No container name, and no role spelling.
        for needle in ["real", "decoy", "duress", "normal", "read-only"] {
            assert!(
                !data.contains(needle),
                "public manifest leaked {needle:?}:\n{data}"
            );
        }
        // No per-container slot assignment. `vault_slots` is a legitimate public
        // field, so match the assignment key precisely rather than the bare word.
        assert!(
            !data.contains("slot ="),
            "public manifest leaked a slot assignment:\n{data}"
        );
        assert!(
            !data.contains("[[container]]"),
            "public manifest leaked a container table"
        );
        // No container sizes, which would reveal how persistence is divided up.
        //
        // Sizes of zero are skipped: a duress entry has no volume and so no size to
        // keep, and "0" occurs inside almost every other number in the file, so
        // searching for it tests nothing and fails on everything.
        for c in &recipe.containers {
            if c.bytes == 0 {
                continue;
            }
            assert!(
                !data.contains(&c.bytes.to_string()),
                "public manifest leaked the size of {}:\n{data}",
                c.name
            );
        }

        // And what it SHOULD contain is there.
        assert!(data.contains(SALT), "salt is required to probe");
        assert!(
            data.contains("vault_slots = 8"),
            "slot count is capacity, and is public"
        );
        assert!(data.contains("fedora-42-workstation.iso"));

        // The header is present and says why.
        let full = public.to_toml().expect("serialize");
        assert!(full.starts_with("# oubliette public manifest."));
        assert!(full.contains("capacity, not how much of it is used"));
    }

    #[test]
    fn public_manifest_round_trips() {
        let public = three_role_recipe().public_manifest().expect("derive");
        let toml = public.to_toml().expect("serialize");
        let back = PublicManifest::from_toml(&toml).expect("parse");
        assert_eq!(public, back);
        assert_eq!(
            back.salt_bytes().expect("salt"),
            parse_vault_salt(SALT).expect("salt")
        );
        assert_eq!(back.kdf_params(), KdfParams::default());
    }

    #[test]
    fn recipe_round_trips() {
        let recipe = three_role_recipe();
        let toml = recipe.to_toml().expect("serialize");
        let back = Recipe::from_toml(&toml).expect("parse");
        assert_eq!(recipe, back);
    }

    #[test]
    fn a_recipe_feeds_the_layout_planner() {
        let recipe = three_role_recipe();
        let layout = oubliette_layout::plan(&recipe.layout_request()).expect("should plan");
        // Two, not three: the recipe has three container entries but the duress one
        // opens the decoy's volume rather than having one of its own, so the layout is
        // asked for two extents. Were it asked for three, the duress passphrase would
        // again open a region nobody prepared.
        assert_eq!(layout.containers.len(), 2);
        assert!(
            layout.container("duress").is_none(),
            "a duress entry must not be given an extent of its own"
        );
        assert_eq!(
            layout.container("real").expect("real").extent.length,
            64 * GIB
        );
        assert!(layout.vault_slots >= recipe.containers.len());
    }

    #[test]
    fn rejects_two_containers_in_one_slot() {
        let mut r = three_role_recipe();
        r.containers[1].slot = 5;
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::DuplicateSlot {
                a: "real".into(),
                b: "decoy".into(),
                slot: 5
            }
        );
    }

    #[test]
    fn rejects_a_slot_the_vault_does_not_have() {
        let mut r = three_role_recipe();
        r.containers[0].slot = 8;
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::SlotOutOfRange {
                name: "real".into(),
                slot: 8,
                slots: 8,
                max: 7
            }
        );
    }

    #[test]
    fn rejects_more_than_one_real_volume() {
        let mut r = three_role_recipe();
        r.containers[1].role = RoleSpec::Normal;
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::MultipleNormalContainers(2)
        );
    }

    #[test]
    fn rejects_duress_with_nothing_to_open() {
        // A duress passphrase that visibly fails is worse than none: it tells the
        // person applying the coercion that they have found something.
        let mut r = Recipe::new("x", 64 * GIB);
        r.vault_salt = Some(SALT.to_string());
        r.containers = vec![
            ContainerSpec {
                name: "real".into(),
                bytes: 8 * GIB,
                slot: 0,
                role: RoleSpec::Normal,
                opens: None,
            },
            ContainerSpec {
                name: "duress".into(),
                bytes: 0,
                slot: 1,
                role: RoleSpec::Duress,
                opens: Some("decoy".into()),
            },
        ];
        // No decoy at all, so the duress entry opens a container that is not there.
        // Both refusals are correct; this one names the missing container, which is the
        // more useful of the two.
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::DuressWithoutDecoy
        );
    }

    #[test]
    fn rejects_duplicate_container_names() {
        let mut r = three_role_recipe();
        r.containers[1].name = "real".into();
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::DuplicateContainerName("real".into())
        );
    }

    #[test]
    fn rejects_a_bad_salt() {
        let mut r = three_role_recipe();
        r.vault_salt = Some("abcd".into());
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::BadVaultSalt {
                expected: 64,
                got: 4
            }
        );

        r.vault_salt = Some("z".repeat(64));
        assert!(matches!(
            r.validate().expect_err("should fail"),
            ManifestError::VaultSaltNotHex(_)
        ));
    }

    #[test]
    fn public_manifest_needs_a_salt() {
        let mut r = three_role_recipe();
        r.vault_salt = None;
        assert_eq!(
            r.public_manifest().expect_err("should fail"),
            ManifestError::MissingVaultSalt
        );
        // The recipe itself is still valid without one: provisioning generates it.
        r.validate().expect("a recipe with no salt yet is valid");
    }

    #[test]
    fn a_malformed_digest_says_which_character_is_wrong() {
        // The message carried only a length, so the commonest mistake -- a digest
        // pasted from a publisher's page in uppercase -- read "expected 64 lowercase
        // hex characters, got 64". Right length, wrong alphabet, and the one fact the
        // reader needed was the one left out.
        let mut r = three_role_recipe();
        let good = "a".repeat(64);

        r.isos[0].sha256 = good.to_uppercase();
        let err = r.validate().expect_err("uppercase is not accepted");
        let text = err.to_string();
        assert!(text.contains("uppercase"), "{text}");
        assert!(text.contains("position 0"), "{text}");
        assert!(
            !text.contains("got 64"),
            "a bare length says nothing: {text}"
        );

        let mut with_a_typo = good.clone();
        with_a_typo.replace_range(40..41, "z");
        r.isos[0].sha256 = with_a_typo;
        let text = r.validate().expect_err("z is not hex").to_string();
        assert!(text.contains("not a hex digit"), "{text}");
        assert!(text.contains("position 40"), "{text}");

        // A length is still the right answer when the length is what is wrong.
        r.isos[0].sha256 = "abc".into();
        let text = r.validate().expect_err("too short").to_string();
        assert!(text.contains("got 3"), "{text}");

        r.isos[0].sha256 = good;
        r.validate().expect("64 lowercase hex characters is fine");
    }

    #[test]
    fn rejects_a_malformed_iso_digest() {
        let mut r = three_role_recipe();
        r.isos[0].sha256 = "short".into();
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::BadIsoDigest {
                path: "fedora-42-workstation.iso".into(),
                problem: "got 5".into()
            }
        );
    }

    #[test]
    fn a_duress_entry_cannot_be_pointed_at_the_real_volume() {
        /* The worst arrangement this crate can express, and nothing refused it. The
         * legal-target set was built from `opens.is_none()` alone, with no role filter,
         * so `opens = "real"` validated.
         *
         * What it then provisions: `provision::run` keys its duress map by the target
         * name, so the duress passphrase is added as a second keyslot on the REAL
         * volume's LUKS2 header, and the real volume's extent is sealed into the duress
         * vault slot. Surrendering that passphrase under coercion opens the real volume
         * read-write, and the duress scrub erases every other slot -- the real
         * passphrase's and the decoy's. The decoy that was supposed to open is the one
         * destroyed.
         *
         * docs/DURESS.md, `ContainerSpec::opens`, oubliette-cli/src/unlock.rs and the
         * comment above the check in `validate` all state that the duress passphrase
         * opens the decoy. Only the comment claimed it was enforced. */
        let mut r = three_role_recipe();
        r.containers[2].opens = Some("real".into());
        assert_eq!(
            r.validate()
                .expect_err("a duress entry for the real volume must be refused"),
            ManifestError::OpensNonDecoy {
                name: "duress".into(),
                target: "real".into(),
                role: "normal",
            }
        );

        // And a target that has no volume of its own is refused for what it is rather
        // than reported as unknown. This case used to be written as a duress entry for
        // a `read-only` *volume*; there is no such thing any more, because a read-only
        // entry is now a second passphrase for someone else's volume, which is what
        // every document describing the role already said it was.
        r.containers.push(ContainerSpec {
            name: "view".into(),
            bytes: 0,
            slot: 3,
            role: RoleSpec::ReadOnly,
            opens: Some("real".into()),
        });
        r.containers[2].opens = Some("view".into());
        let why = r
            .validate()
            .expect_err("a duress entry for an entry with no volume");
        assert!(
            matches!(
                why,
                ManifestError::OpensAnEntryWithNoVolume {
                    role: "read-only",
                    ..
                }
            ),
            "{why:?}"
        );

        // And the decoy is still allowed, which is the half that makes this usable --
        // alongside the read-only entry for the real volume, which is allowed to name
        // exactly the container a duress entry may not.
        r.containers[2].opens = Some("decoy".into());
        r.validate()
            .expect("pointing at the decoy is the whole point");
    }

    #[test]
    fn an_iso_table_appends_to_a_recipe_without_rewriting_it() {
        // `catalog-add` used to serialize the whole recipe and write it back, which
        // deleted every comment in it: a starter recipe from `init` carries 23, among
        // them the line at the top saying the file is private and the paragraph saying
        // what the duress passphrase destroys. One `catalog-add` left none. So an entry
        // has to be renderable on its own, and the result has to parse as part of the
        // document it is appended to.
        let entry = IsoEntry {
            path: "fedora.iso".into(),
            bytes: 2 * GIB,
            sha256: "d".repeat(64),
            recipe: BootRecipe::Dracut,
            volume_id: Some("FEDORA".into()),
            has_loopback_cfg: false,
            label: Some("Fedora 42".into()),
            extra_cmdline: None,
        };
        let table = entry.to_toml_table().expect("render");
        assert!(table.starts_with("[[iso]]"), "{table}");

        let original = three_role_recipe().to_toml().expect("toml");
        let commented = format!("# a comment the user wrote\n{original}");
        let appended = format!("{commented}\n{table}");
        let back = Recipe::from_toml(&appended).expect("the result must parse");
        assert_eq!(back.isos.len(), three_role_recipe().isos.len() + 1);
        assert_eq!(
            back.isos.last().map(|i| i.path.as_str()),
            Some("fedora.iso")
        );
        assert_eq!(
            back.isos.last(),
            Some(&entry),
            "a field was lost or changed"
        );
        // And the text above it is untouched, comment and all.
        assert!(
            appended.starts_with("# a comment the user wrote\n"),
            "{appended}"
        );
    }

    #[test]
    fn a_fresh_recipe_leaves_room_for_the_tables_that_will_be_appended_to_it() {
        // `Recipe::to_toml` on a recipe with no containers and no images produced
        //
        //     container = []
        //     iso = []
        //
        // which parses on its own and is the one shape of document the append path
        // cannot extend. TOML lets a key be defined once: `iso = []` defines `iso`, a
        // `[[iso]]` table below it defines `iso` again, and the parser refuses the whole
        // file. `IsoEntry::to_toml_table` is documented as a table "ready to append to
        // a recipe", and `catalog-add` appends it to the recipe's own text, so a recipe
        // this crate had just written was a recipe this crate could not then add an
        // image to. The test above this one did not see it because its recipe already
        // carried images.
        let fresh = Recipe::new("fresh", 64 * GIB).to_toml().expect("serialize");
        assert!(
            !fresh.contains("container = []"),
            "an empty container list must be absent, not an inline array:\n{fresh}"
        );
        assert!(
            !fresh.contains("iso = []"),
            "an empty image list must be absent, not an inline array:\n{fresh}"
        );

        // The document the append path builds: the file's text, a blank line, one table.
        let entry = IsoEntry {
            path: "debian.iso".into(),
            bytes: 3 * GIB,
            sha256: "b".repeat(64),
            recipe: BootRecipe::LiveBoot,
            volume_id: Some("DEBIAN".into()),
            has_loopback_cfg: false,
            label: None,
            extra_cmdline: None,
        };
        let appended = format!("{fresh}\n{}", entry.to_toml_table().expect("render"));
        let back = Recipe::from_toml(&appended).unwrap_or_else(|e| {
            panic!("a fresh recipe with one image appended must parse: {e}\n{appended}")
        });
        assert_eq!(back.isos, vec![entry]);

        // And leaving the keys out changed nothing about what reads back.
        assert_eq!(
            Recipe::from_toml(&fresh).expect("a fresh recipe parses"),
            Recipe::new("fresh", 64 * GIB)
        );
    }

    #[test]
    fn the_menu_rule_refuses_what_grub_and_the_kernel_read_as_syntax() {
        // The rule's own tests are where it is applied: `oubliette-boot` keeps the
        // generator's and `oubliette-catalog` the planner's. This pins the words,
        // because both of their messages are built around them -- "contains {what}" --
        // and one of this project's own tests asserts on "whitespace".
        assert_eq!(
            menu_unsafe_character("Fedora Workstation 43.iso"),
            Some("whitespace")
        );
        assert_eq!(
            menu_unsafe_character("tab\tbed.iso"),
            Some("whitespace"),
            "a tab is whitespace before it is a control character"
        );
        assert_eq!(
            menu_unsafe_character("bell\u{7}.iso"),
            Some("a control character")
        );
        for bad in [
            "paren(1).iso",
            "quo'te.iso",
            "semi;colon.iso",
            "dollar$.iso",
            "umlaut-ü.iso",
        ] {
            let what =
                menu_unsafe_character(bad).unwrap_or_else(|| panic!("{bad:?} must be refused"));
            assert!(what.contains("syntax"), "{bad:?}: {what}");
        }
        for fine in [
            "/isos/ubuntu-24.04.1-desktop-amd64.iso",
            "Fedora-Workstation-Live-x86_64-43-1.4.iso",
            "debian-live-13.0.0-amd64-gnome+nonfree.iso",
            "NixOS-24.05~beta.iso",
            "Fedora-S-dvd-x86_64-44",
        ] {
            assert_eq!(menu_unsafe_character(fine), None, "{fine:?} is a real name");
        }
    }

    #[test]
    fn a_read_only_entry_must_name_the_volume_it_opens() {
        // Four places say what this role is: "`read-only` -- opens the real volume,
        // mapped read-only" in DURESS.md, the same in the README, "Your real data,
        // mounted read-only" in the installer, and "a read-only unlock" in the
        // provisioner's own progress output. None of it was true. A `read-only` entry
        // could not name a volume -- `opens` was refused for every role but duress --
        // so it was an ordinary container: an extent of its own, a LUKS2 header of its
        // own, an empty filesystem of its own. The passphrase opened that, read-only,
        // and the space was spent.
        //
        // It is now a second passphrase for a volume another entry owns, like a duress
        // entry, so one that names nothing is refused rather than quietly given a
        // volume.
        let mut r = three_role_recipe();
        r.containers.push(ContainerSpec {
            name: "view".into(),
            bytes: 8 * GIB,
            slot: 3,
            role: RoleSpec::ReadOnly,
            opens: None,
        });
        assert_eq!(
            r.validate()
                .expect_err("a read-only entry with no target must be refused"),
            ManifestError::ReadOnlyWithoutTarget("view".into())
        );
        // Naming the volume is what the documents describe, and it must validate.
        r.containers[3].bytes = 0;
        r.containers[3].opens = Some("real".into());
        r.validate()
            .expect("a read-only passphrase for the real volume is the documented use");
        // And it is the one target a duress entry may not have, so the two rules are
        // genuinely different and not one rule applied twice.
        r.containers[2].opens = Some("real".into());
        assert!(
            matches!(
                r.validate()
                    .expect_err("a duress entry for the real volume"),
                ManifestError::OpensNonDecoy { .. }
            ),
            "a duress entry must still be refused where a read-only one is allowed"
        );
    }

    #[test]
    fn a_read_only_entry_asks_the_layout_for_nothing() {
        // The half that makes it free: an entry with no volume contributes no bytes, so
        // adding a read-only passphrase to a stick does not shrink the volume it opens.
        let plain = three_role_recipe();
        let mut with_view = plain.clone();
        with_view.containers.push(ContainerSpec {
            name: "view".into(),
            bytes: 0,
            slot: 3,
            role: RoleSpec::ReadOnly,
            opens: Some("real".into()),
        });
        with_view.validate().expect("valid");
        assert_eq!(
            plain.layout_request().containers,
            with_view.layout_request().containers
        );
    }

    #[test]
    fn one_volume_cannot_carry_two_second_passphrases() {
        // A detached header here has two keyslots: the volume's own passphrase and one
        // second passphrase. `provision::run` keys these by target, so a second entry
        // for the same volume replaced the first -- its passphrase demanded at the
        // prompt, consumed, and then sealed into nothing.
        let mut r = three_role_recipe();
        r.containers.push(ContainerSpec {
            name: "view".into(),
            bytes: 0,
            slot: 3,
            role: RoleSpec::ReadOnly,
            opens: Some("decoy".into()),
        });
        assert_eq!(
            r.validate()
                .expect_err("a decoy cannot have both a duress and a read-only entry"),
            ManifestError::TwoEntriesForOneVolume {
                a: "duress".into(),
                b: "view".into(),
                target: "decoy".into(),
            }
        );
        // Each on its own volume is fine.
        r.containers[3].opens = Some("real".into());
        r.validate().expect("one second passphrase each is fine");
    }

    #[test]
    fn two_duress_entries_cannot_name_the_same_decoy() {
        /* `provision::run` collects duress entries into a map keyed by the target, so a
         * second entry for the same decoy replaced the first. Its passphrase was still
         * demanded at the prompt and consumed -- and then sealed into nothing. The
         * operator ends up with a passphrase they believe is a duress passphrase and
         * which opens no slot at all, which under coercion fails visibly: the thing
         * `DuressWithoutDecoy` exists to prevent, arrived at by another route. */
        let mut r = three_role_recipe();
        r.containers.push(ContainerSpec {
            name: "duress2".into(),
            bytes: 0,
            slot: 7,
            role: RoleSpec::Duress,
            opens: Some("decoy".into()),
        });
        assert_eq!(
            r.validate()
                .expect_err("two duress entries for one decoy must be refused"),
            ManifestError::TwoEntriesForOneVolume {
                a: "duress".into(),
                b: "duress2".into(),
                target: "decoy".into(),
            }
        );

        // Two duress entries are fine when they open different decoys.
        r.containers.push(ContainerSpec {
            name: "decoy2".into(),
            bytes: 8 * GIB,
            slot: 2,
            role: RoleSpec::Decoy,
            opens: None,
        });
        r.containers[3].opens = Some("decoy2".into());
        r.validate().expect("one duress entry each is fine");
    }

    #[test]
    fn a_mistyped_key_inside_an_iso_or_container_table_is_named_rather_than_dropped() {
        /* The top-level check below stopped at the top level. Every optional field of
         * an [[iso]] entry has a default, so `extra-cmdline = "..."` -- the kebab-case
         * spelling every other key in a recipe uses -- parsed as no extra command line
         * at all, and a Tails image booted without the hardening the field carries. */
        let good = three_role_recipe().to_toml().expect("serializes");
        let with_iso = format!(
            "{good}\n[[iso]]\npath = \"tails.iso\"\nbytes = 1\nsha256 = \"{}\"\nrecipe = \"live-boot\"\nextra-cmdline = \"module=Tails\"\n",
            "a".repeat(64)
        );
        let why = Recipe::from_toml(&with_iso).expect_err("a mistyped nested key must be refused");
        assert_eq!(
            why,
            ManifestError::UnknownRecipeKey {
                found: "iso.extra-cmdline".into(),
                nearest: Some("extra_cmdline".into()),
            }
        );
        assert!(
            why.to_string().contains("did you mean 'extra_cmdline'?"),
            "{why}"
        );

        let typo = good.replace("opens = ", "open = ");
        assert!(
            typo.contains("open = "),
            "the fixture has no `opens` to misspell"
        );
        let why = Recipe::from_toml(&typo).expect_err("a mistyped container key must be refused");
        assert!(
            matches!(&why, ManifestError::UnknownRecipeKey { found, .. } if found == "container.open"),
            "{why:?}"
        );

        // And the spelling that is right still is, so the probe lists every key.
        Recipe::from_toml(&good).expect("the fixture still round-trips");
    }

    #[test]
    fn kdf_parameters_argon2_refuses_are_refused_before_a_disk_is() {
        /* The recipe validated, planned and provisioned with `t_cost = 0`, and argon2
         * refused the parameters at the first key derivation -- after the GPT was
         * zapped and the persistence partition filled. The check is argon2's own
         * answer, asked here, where nothing has been written yet. */
        let mut r = three_role_recipe();
        r.validate().expect("the fixture validates");
        r.kdf.t_cost = 0;
        let why = r.validate().expect_err("t_cost = 0 must be refused");
        assert!(matches!(why, ManifestError::Kdf(_)), "{why:?}");
        assert!(why.to_string().contains("[kdf]"), "{why}");
        r.kdf.t_cost = 2;
        r.kdf.p_cost = 0;
        assert!(matches!(r.validate(), Err(ManifestError::Kdf(_))));
        r.kdf.p_cost = 1;
        r.kdf.m_cost_kib = 4;
        assert!(matches!(r.validate(), Err(ManifestError::Kdf(_))));
        // The same text, through from_toml, so the path a hand-written recipe takes
        // refuses it too.
        let fixture = three_role_recipe();
        let text = fixture
            .to_toml()
            .expect("serializes")
            .replace(&format!("t_cost = {}", fixture.kdf.t_cost), "t_cost = 0");
        assert!(
            text.contains("t_cost = 0"),
            "the fixture's t_cost was not rewritten"
        );
        assert!(matches!(
            Recipe::from_toml(&text),
            Err(ManifestError::Kdf(_))
        ));
    }

    #[test]
    fn persistence_support_is_the_three_families_the_menu_writes_entries_for() {
        for r in BootRecipe::ALL {
            let expected = matches!(
                r,
                BootRecipe::Casper | BootRecipe::Dracut | BootRecipe::LiveBoot
            );
            assert_eq!(r.supports_persistence(), expected, "{r:?}");
        }
    }

    #[test]
    fn a_mistyped_top_level_key_is_named_rather_than_dropped() {
        /* Every field on `Recipe` has a `default`, and serde drops keys it does not
         * know, so `[[containers]]` -- the plural, which is what the field is called in
         * Rust and what anyone writing a recipe by hand reaches for -- parsed as a
         * recipe with no containers. It validated, and `oubliette plan` printed a stick
         * with 16 MiB of persistence holding an empty vault and said "(no containers
         * declared)". Provisioning it would have spent tens of minutes filling a
         * deniable-storage device that has no storage in it. */
        let good = three_role_recipe().to_toml().expect("serializes");
        Recipe::from_toml(&good).expect("the fixture round-trips");

        let typo = good.replace("[[container]]", "[[containers]]");
        assert!(
            typo.contains("[[containers]]"),
            "the replacement did nothing"
        );
        let why = Recipe::from_toml(&typo).expect_err("a mistyped key must be refused");
        assert_eq!(
            why,
            ManifestError::UnknownRecipeKey {
                found: "containers".into(),
                nearest: Some("container".into()),
            }
        );
        // The message has to carry the suggestion, because that is the whole value of
        // the check over a bare "unknown key".
        let said = why.to_string();
        assert!(said.contains("did you mean 'container'?"), "{said}");

        // A key with no near relative is still refused, without inventing a suggestion.
        let unrelated = format!("flibbertigibbet = 1\n{good}");
        assert_eq!(
            Recipe::from_toml(&unrelated).expect_err("still refused"),
            ManifestError::UnknownRecipeKey {
                found: "flibbertigibbet".into(),
                nearest: None,
            }
        );

        // And a recipe from a future format is explained by its version rather than by
        // whichever of its new keys happened to come first.
        let future = good.replace(
            &format!("format_version = {FORMAT_VERSION}"),
            "format_version = 99\nsomething_new = true",
        );
        assert_eq!(
            Recipe::from_toml(&future).expect_err("a future format is refused"),
            ManifestError::UnsupportedVersion { found: 99 }
        );
    }

    #[test]
    fn the_key_suggestion_does_not_fire_on_anything_unrelated() {
        // A suggestion is useful only because it is usually right. These must get none.
        for key in ["kdfs", "name", "containerized", "vault", "x"] {
            let near = Recipe::KEYS
                .iter()
                .copied()
                .find(|k| nearly_the_same(k, key));
            match key {
                // Plural of a real key, or the key itself.
                "kdfs" => assert_eq!(near, Some("kdf")),
                "name" => assert_eq!(near, Some("name")),
                // Not close to anything.
                _ => assert_eq!(near, None, "{key} wrongly suggested {near:?}"),
            }
        }
        // One substitution on a key of the same length is a slip worth catching.
        assert_eq!(
            Recipe::KEYS
                .iter()
                .copied()
                .find(|k| nearly_the_same(k, "contaimer")),
            Some("container")
        );
    }

    #[test]
    fn rejects_duplicate_iso_paths() {
        let mut r = three_role_recipe();
        let dup = r.isos[0].clone();
        r.isos.push(dup);
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::DuplicateIsoPath("fedora-42-workstation.iso".into())
        );
    }

    #[test]
    fn rejects_an_unknown_format_version() {
        let mut r = three_role_recipe();
        r.format_version = 99;
        assert_eq!(
            r.validate().expect_err("should fail"),
            ManifestError::UnsupportedVersion { found: 99 }
        );
    }

    #[test]
    fn a_decoy_is_sealed_as_a_normal_volume_and_every_other_role_as_itself() {
        // A decoy's passphrase is the one a person is told to hand over, and whoever
        // holds it reads the sealed role byte. `Decoy` there told an examiner that a
        // real volume existed. Mutation: mapping Decoy to Role::Decoy fails this.
        assert_eq!(RoleSpec::Normal.sealed_as(), Role::Normal);
        assert_eq!(RoleSpec::Decoy.sealed_as(), Role::Normal);
        assert_eq!(RoleSpec::Duress.sealed_as(), Role::Duress);
        assert_eq!(RoleSpec::ReadOnly.sealed_as(), Role::ReadOnly);
    }

    #[test]
    fn kdf_spec_round_trips_through_vault_params() {
        let p = KdfParams {
            m_cost_kib: 123456,
            t_cost: 7,
            p_cost: 2,
        };
        assert_eq!(KdfParams::from(KdfSpec::from(p)), p);
        assert_eq!(KdfSpec::default(), KdfSpec::from(KdfParams::default()));
    }

    #[test]
    fn an_uppercase_digest_in_a_recipe_becomes_lowercase() {
        // Publishers write SHA-256 both ways and a digest is usually copied out of a
        // web page, so a recipe carrying an uppercase one is a thing that happens.
        //
        // What made it dangerous is that it was *accepted* -- `is_ascii_hexdigit`
        // takes A-F -- and then compared case-sensitively in four places, and written
        // verbatim into the `sha256sums` list GRUB's `hashsum --check` reads at boot.
        // So the recipe looked right, the digest was right, and every image on the
        // stick failed verification: once on the machine doing the install, and then
        // again at every boot, with the two digests printed side by side differing
        // only in case.
        let mut r = three_role_recipe();
        r.isos[0].sha256 = "A".repeat(64);
        let toml = toml::to_string(&r).expect("serialize");
        let back = Recipe::from_toml(&toml).expect("an uppercase digest is still a digest");
        assert_eq!(back.isos[0].sha256, "a".repeat(64));
        // And the public manifest the stick carries, which is what the boot-time check
        // reads, is lowercase too.
        let public = back.public_manifest().expect("derive");
        assert_eq!(public.isos[0].sha256, "a".repeat(64));
    }

    #[test]
    fn a_digest_with_whitespace_around_it_is_trimmed() {
        // Copied out of a web page with the newline attached.
        let src = format!(
            "path = \"x.iso\"\nbytes = 1\nsha256 = \"  {}\\n\"\nrecipe = \"casper\"\n",
            "b".repeat(64)
        );
        let iso: IsoEntry = toml::from_str(&src).expect("parse");
        assert_eq!(iso.sha256, "b".repeat(64));
    }

    #[test]
    fn a_digest_that_is_not_lowercase_hex_is_refused_by_validation() {
        // Deserialization normalizes, so nothing a user writes reaches this. An
        // `IsoEntry` constructed in code does, and an uppercase digest there would
        // compare unequal to every digest this project computes while looking
        // perfectly correct. The error message has said "lowercase" since it was
        // written; now it is true.
        let mut r = three_role_recipe();
        r.isos[0].sha256 = "A".repeat(64);
        let err = r.validate().expect_err("uppercase must not validate");
        assert!(matches!(err, ManifestError::BadIsoDigest { .. }), "{err:?}");
        // Still hex, still 64, and still wrong.
        r.isos[0].sha256 = "a".repeat(63) + "g";
        r.validate().expect_err("non-hex must not validate");
        r.isos[0].sha256 = "a".repeat(64);
        r.validate()
            .expect("lowercase hex is what the format holds");
    }

    #[test]
    fn a_hand_written_recipe_parses() {
        // What a user actually types. Keep this readable; it is the documentation.
        let src = r#"
format_version = 1
name = "fieldkit"
vault_slots = 8
vault_salt = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

[layout]
device_bytes = 274877906944
esp_bytes = 536870912
legacy_bios = false
alignment = 4194304

[kdf]
m_cost_kib = 65536
t_cost = 4
p_cost = 1

[[container]]
name = "work"
bytes = 68719476736
slot = 3
role = "normal"

[[container]]
name = "cover"
bytes = 17179869184
slot = 0
role = "decoy"

[[container]]
name = "panic"
bytes = 0
slot = 7
role = "duress"
opens = "cover"

[[iso]]
path = "fedora-42.iso"
bytes = 2147483648
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
recipe = "dracut"
label = "Fedora 42"
"#;
        let r = Recipe::from_toml(src).expect("should parse");
        assert_eq!(r.name, "fieldkit");
        assert_eq!(r.containers.len(), 3);
        assert_eq!(r.containers[0].role, RoleSpec::Normal);
        assert_eq!(r.isos[0].recipe, BootRecipe::Dracut);
        assert_eq!(r.kdf.m_cost_kib, 65536);
        // And it plans.
        oubliette_layout::plan(&r.layout_request()).expect("should plan");
    }
}
