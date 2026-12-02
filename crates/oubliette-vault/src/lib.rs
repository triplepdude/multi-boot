//! Encrypted LUKS2 detached-header vault.
//!
//! # Why this exists
//!
//! LUKS2 gives us audited, kernel-backed disk encryption, but two of its properties
//! make a naive multi-container design leak badly. Both were measured against
//! `cryptsetup 2.7.0`, not assumed:
//!
//! 1. **A LUKS2 header announces itself in cleartext.** The primary header begins
//!    `4c 55 4b 53 ba be` (`"LUKS\xba\xbe"`) at offset 0 and the secondary begins
//!    `53 4b 55 4c ba be` (`"SKUL\xba\xbe"`) at offset 16384. A region holding N raw
//!    detached headers can therefore be counted with `grep`. Raw multi-header regions
//!    offer **zero** deniability about how many containers exist.
//!
//! 2. **LUKS2 token metadata is plaintext.** `cryptsetup token export --header H`
//!    returns the token JSON with no passphrase at all. Any policy stored in a token
//!    — "this keyslot is the duress keyslot" — is readable by anyone holding the
//!    device. Tokens are unusable for duress policy.
//!
//! Also relevant, stated carefully: every keyslot bound to a container's data segment
//! unwraps the *same* volume key, so two such passphrases cannot open two different
//! plaintexts. LUKS2 is not quite as rigid as "one key per container" suggests — the
//! format permits multiple digests, multiple segments, and `--unbound` keyslots holding
//! an independent key — but every one of those is recorded in the header's
//! **unencrypted JSON**, so none of them hides anything. Either way, separate
//! containers are required.
//!
//! # The construction
//!
//! The vault is a fixed-size region of `slot_count` slots of [`SLOT_SIZE`] bytes,
//! initialized from the OS CSPRNG. Every slot always exists. A slot is either a sealed
//! LUKS2 detached header or untouched random fill, and the two are not distinguishable
//! without the corresponding passphrase.
//!
//! ```text
//!   slot i, on disk (SLOT_SIZE bytes, indistinguishable from random):
//!   ┌──────────────────┬──────────────┬────────────────────────────────────┐
//!   │ nonce            │ tag          │ XChaCha20 keystream ⊕ slot        │
//!   │ 24 B, cleartext  │ 32 B         │ plaintext                          │
//!   └──────────────────┴──────────────┴────────────────────────────────────┘
//!
//!   slot plaintext (only recoverable with that slot's passphrase):
//!   ┌──────────┬───┬────┬────┬────────┬─────────┬─────────┬────────┬───────┐
//!   │"OUBLSLOT"│ v │role│rsvd│ len u32│ extent  │ extent  │ LUKS2  │random │
//!   │          │   │    │    │        │ off u64 │ len u64 │ header │ pad   │
//!   │   8 B    │1 B│1 B │2 B │  4 B   │   8 B   │   8 B   │ len B  │to end │
//!   └──────────┴───┴────┴────┴────────┴─────────┴─────────┴────────┴───────┘
//!   └─────────────── 32-byte preamble, see `PREAMBLE_LEN` ──────────┘
//! ```
//!
//! The two extent fields were missing from this diagram, which showed a 16-byte
//! preamble with the header starting straight after the length. Anyone laying out or
//! parsing a slot from the overview -- the first thing a reader of this file sees --
//! would have put the header at plaintext offset 16 rather than 32, and the magic and
//! version would still have matched on decrypt, so the mistake surfaces as a header
//! `cryptsetup` rejects or a 16-byte-shifted one handed to dm-crypt.
//!
//! Key derivation, from a **public** 32-byte vault salt. The expensive step happens
//! exactly once, no matter how many slots the vault has:
//!
//! ```text
//!   master_key = Argon2id(passphrase, vault_salt, m, t, p)[..32]              once
//!   slot_key_i = HKDF-SHA256(ikm = master_key, info = "oubliette:vault:slot" ‖ LE32(i))
//! ```
//!
//! This is the structure Shufflecake (Catena et al., ACM CCS 2023) uses, and the reason
//! is worth recording because the obvious alternative is worse. Deriving a *separate*
//! Argon2id key per slot — one salt per slot — makes an unlock attempt cost N full KDF
//! evaluations. With eight slots at cryptsetup's own default cost that is around twenty
//! seconds and, done concurrently, 8 GiB of RAM; in an initramfs on a 2 GiB machine it
//! is simply not viable. One shared salt means the KDF runs once and the per-slot work
//! is a cheap HKDF plus a stream-cipher pass.
//!
//! The security ratio is unchanged — an attacker testing one candidate passphrase also
//! pays one Argon2id plus N cheap checks — but the *absolute* cost we can afford within
//! a given unlock budget rises by roughly N×, and the cost of probing no longer scales
//! with the number of slots. Since the KDF cost is exactly the count-deniability
//! parameter (see [`KdfParams`]), spending it once and spending it heavily is strictly
//! better than spreading it thinly across slots.
//!
//! [`Unlocker`] exists so this cannot be got wrong: it holds the derived master key,
//! every slot operation takes one, and there is no API that derives per slot.
//!
//! Unlocking probes every slot: derive `slot_key_i`, decrypt, and look for the
//! `OUBLSLOT` magic. A hit yields the role and the LUKS2 header, which is written to
//! tmpfs and handed to `cryptsetup --header`. The vault region itself never contains
//! a recognizable byte.
//!
//! # What this does and does not give you
//!
//! The vault hides **how many containers are real**. It does not hide that a vault
//! exists, nor its maximum capacity — that is a fixed-size region of high-entropy
//! bytes, and we do not pretend otherwise. See `docs/THREAT-MODEL.md` for the full
//! account, including the flash-translation-layer problems that limit every
//! overwrite-based guarantee on USB media.
//!
//! ## What authenticates a slot
//!
//! The preamble -- magic, version, role, header length and data extent -- carries a
//! 32-byte HMAC-SHA256 tag, keyed separately from the slot's cipher key and verified
//! before anything in the slot is decrypted or read.
//!
//! This file used to argue that no tag was needed, on two grounds: that "a tag would
//! make slots longer than their plaintext", and that "integrity is already inherited:
//! LUKS2 checksums its own metadata". Both were wrong in the way that mattered.
//!
//! The tag is not an extra byte on disk. A slot is a fixed [`SLOT_SIZE`], chosen with
//! room to spare, and the tag sits inside it between the nonce and the ciphertext; the
//! layout arithmetic is as exact as it was.
//!
//! And LUKS2's checksums cover the LUKS2 header. The role byte and the extent are this
//! format's fields, and nothing checksummed them -- while the body is a raw stream
//! cipher, so every plaintext byte is malleable by anyone holding the stick, with no key
//! and no knowledge of any passphrase. `Role` is `Normal = 0`, `Duress = 2`, and the
//! role byte sits at a fixed, published offset, so XOR 0x02 there rewrote the owner's
//! own slot into a duress slot. The owner would boot, type their real passphrase, and
//! the unlock would scrub every other slot -- the decoy, the read-only slot, and on a
//! multi-OS stick every other system's persistence -- in silence, because a duress
//! unlock is deliberately indistinguishable from a normal one. Eight more bytes
//! redirected a slot's extent at another container.
//!
//! The tag covers the preamble and not the whole slot, which is a cost decision with a
//! test behind it: over two megabytes it would be an HMAC per slot per probe, measured
//! at 7.8 seconds for 64 slots. Over 56 bytes it is free. The LUKS2 header is still
//! left to LUKS2's own checksums, which is where the original argument was right:
//! corrupting header bytes is a denial of service indistinguishable from a failing
//! stick, not a way to make the tool do something.
//!
//! A tag mismatch returns `Ok(None)` -- the same answer as a wrong passphrase and as a
//! scrubbed slot -- so it adds no signal an examiner could use, and HMAC output is
//! indistinguishable from the random bytes an unused slot is full of.
//!
//! Nonce reuse is the real hazard with a stream cipher, so a fresh random 24-byte
//! nonce is drawn on **every** seal and stored in the clear at the head of the slot.
//! Random bytes at the head of a slot are exactly what an unused slot looks like, so
//! this costs no deniability. [`seal_slot`] has no way to express "reuse the old
//! nonce"; re-sealing a slot always rerolls it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::XChaCha20;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Size of one vault slot, in bytes.
///
/// Sized from measurement, not guesswork. A LUKS2 detached header's footprint is
/// `2 x metadata_size + keyslots_size`, and usable keyslots scale with the keyslots
/// area at roughly one per 256 KiB. Measured against `cryptsetup 2.7.0`:
///
/// | `--luks2-keyslots-size` | header footprint | usable keyslots |
/// |-------------------------|------------------|-----------------|
/// | 512k                    | 544 KiB          | 2               |
/// | 1024k                   | 1056 KiB         | 4               |
/// | 1536k                   | 1568 KiB         | 6               |
/// | 2048k                   | 2080 KiB         | 8               |
///
/// Two keyslots is too cramped to be a sensible default: a stick wants a primary
/// passphrase, a FIDO2 enrollment, a recovery key, and room to rotate any of them
/// without first destroying the slot it is replacing. [`LUKS2_KEYSLOTS_SIZE`] is
/// therefore 1536 KiB, giving six, and the slot is 2 MiB so that header plus nonce
/// plus preamble plus random padding fit with margin.
///
/// 2 MiB also keeps every slot boundary 2 MiB-aligned, which matters on flash media
/// with large erase blocks. The whole vault is cheap regardless: eight slots is 16 MiB.
pub const SLOT_SIZE: usize = 2 * 1024 * 1024;

/// `--cipher` for the data segment of every container we create.
///
/// Pinned rather than left to cryptsetup's compiled-in default. The default happens to
/// be this on Debian and Ubuntu, but "happens to be" is the wrong footing for the one
/// line of docs/THREAT-MODEL.md a reader is most likely to check, and a stick is
/// provisioned by whatever host is to hand.
pub const LUKS2_CIPHER: &str = "aes-xts-plain64";

/// `--key-size` in bits for every container we create.
///
/// 512 bits of volume key is AES-256, not AES-512: XTS uses two keys, one to encrypt
/// and one for the tweak, and cryptsetup counts both. Naming it here is not only about
/// the strength claim -- [`LUKS2_KEYSLOT_COST`] below is derived from this number, so a
/// host whose cryptsetup defaulted to a different key size would produce keyslots of a
/// different size and quietly invalidate the arithmetic that says a header of our
/// geometry holds six of them.
pub const LUKS2_KEY_BITS: usize = 512;

/// `--luks2-metadata-size` for headers we create. Two copies are stored.
pub const LUKS2_METADATA_SIZE: usize = 16 * 1024;

/// LUKS2's primary header magic, at offset 0 of a header.
///
/// Exported because this is what makes an encrypted volume recognizable as one, so
/// anything that has to be sure a region does not announce itself -- the detector
/// below, the dry-run header the command-line tool synthesizes, the fixtures the tests
/// seal -- needs the same six bytes. Two definitions of them would be two chances for
/// a check to look for something the fixture does not contain, which is how
/// `the_finished_vault_never_contains_luks_magic` came to be unable to fail.
pub const LUKS2_MAGIC_PRIMARY: &[u8; 6] = b"LUKS\xba\xbe";

/// LUKS2's secondary header magic, at the start of the second metadata area.
pub const LUKS2_MAGIC_SECONDARY: &[u8; 6] = b"SKUL\xba\xbe";

/// `--luks2-keyslots-size` for headers we create. Yields six usable keyslots.
pub const LUKS2_KEYSLOTS_SIZE: usize = 1536 * 1024;

/// Exact size of a LUKS2 detached header created with our geometry: 1568 KiB.
///
/// Header files are allocated at precisely this size so that layout arithmetic is
/// deterministic and every slot holds an identically-sized payload.
pub const LUKS2_HEADER_SIZE: usize = 2 * LUKS2_METADATA_SIZE + LUKS2_KEYSLOTS_SIZE;

/// Bytes one LUKS2 keyslot consumes in the keyslots area.
///
/// The volume key is anti-forensically split across 4000 stripes:
/// [`LUKS2_KEY_BITS`] / 8 x 4000 = 256000 bytes, rounded up to the 4096-byte alignment
/// LUKS2 requires. This is why keyslot count scales linearly with the keyslots area,
/// and why the key size is pinned rather than inherited.
pub const LUKS2_KEYSLOT_COST: usize = 258048;

/// The measured cost and the arithmetic must agree, or the keyslot count is fiction.
/// Written out rather than folded into the constant so that the measurement stays the
/// thing we ship and this stays a check on it.
const _: () = {
    let stripes = (LUKS2_KEY_BITS / 8) * 4000;
    let aligned = stripes.div_ceil(4096) * 4096;
    assert!(
        LUKS2_KEYSLOT_COST == aligned,
        "LUKS2_KEYSLOT_COST no longer matches the stripe arithmetic for LUKS2_KEY_BITS"
    );
};

/// Usable keyslots in a header of our geometry.
///
/// Measured at 6, and the arithmetic agrees: 1536 KiB / 258048 = 6.09.
pub const LUKS2_USABLE_KEYSLOTS: usize = LUKS2_KEYSLOTS_SIZE / LUKS2_KEYSLOT_COST;

// cryptsetup's own constraints on the geometry, so a bad edit fails to build rather
// than failing at `luksFormat` on a user's device.
//
//   --luks2-metadata-size accepts only 16k, 32k, 64k ... 4096k; anything else is
//   rejected with "Unsupported LUKS2 metadata size options."
//   --luks2-keyslots-size must be a multiple of 4096 and at most 128 MiB.
const _: () = assert!(
    LUKS2_METADATA_SIZE >= 16 * 1024
        && LUKS2_METADATA_SIZE <= 4096 * 1024
        && LUKS2_METADATA_SIZE.is_power_of_two(),
    "LUKS2 metadata size must be a power of two between 16 KiB and 4096 KiB"
);
const _: () = assert!(
    LUKS2_KEYSLOTS_SIZE.is_multiple_of(4096) && LUKS2_KEYSLOTS_SIZE <= 128 * 1024 * 1024,
    "LUKS2 keyslots size must be a multiple of 4096 and at most 128 MiB"
);
const _: () = assert!(
    LUKS2_USABLE_KEYSLOTS >= 4,
    "the geometry must leave room for a passphrase, a FIDO2 enrollment, a recovery key and a spare"
);

// Geometry invariants. These are relations between constants, so they belong at
// compile time: a bad edit to SLOT_SIZE or the header geometry must not build.
const _: () = assert!(
    MAX_HEADER_LEN >= LUKS2_HEADER_SIZE,
    "vault slot is too small to hold a LUKS2 header of our geometry"
);
const _: () = assert!(
    MAX_HEADER_LEN - LUKS2_HEADER_SIZE > 64 * 1024,
    "too little random padding left in a slot after the header"
);
const _: () = assert!(
    SLOT_BODY_OFFSET + SLOT_BODY_SIZE == SLOT_SIZE,
    "slot body does not fill slot"
);

/// Length of the per-slot nonce stored in the clear at the head of each slot.
pub const NONCE_LEN: usize = 24;

/// Length of the public, per-vault salt.
pub const VAULT_SALT_LEN: usize = 32;

/// Length of the keyed tag that authenticates a slot.
pub const SLOT_TAG_LEN: usize = 32;

/// Byte offset of the slot's tag, straight after the nonce.
pub const SLOT_TAG_OFFSET: usize = NONCE_LEN;

/// Byte offset of the sealed plaintext within a slot.
pub const SLOT_BODY_OFFSET: usize = NONCE_LEN + SLOT_TAG_LEN;

/// Bytes of sealed plaintext available in one slot.
pub const SLOT_BODY_SIZE: usize = SLOT_SIZE - SLOT_BODY_OFFSET;

/// Magic marking a successfully decrypted slot.
const SLOT_MAGIC: &[u8; 8] = b"OUBLSLOT";

/// Current slot plaintext format version.
///
/// 2 since the slot gained its tag. A version 1 slot fails the tag check and so reads
/// as "no match", which is what a wrong passphrase and a scrubbed slot read as too.
const SLOT_FORMAT_VERSION: u8 = 2;

/// Size of the fixed slot preamble.
///
/// ```text
///   0..8   magic "OUBLSLOT"
///   8      format version
///   9      role
///  10..12  reserved, zero
///  12..16  LUKS2 header length, u32 LE
///  16..24  data extent offset in bytes, u64 LE
///  24..32  data extent length in bytes, u64 LE
/// ```
const PREAMBLE_LEN: usize = 32;

/// Largest LUKS2 header a slot can carry.
pub const MAX_HEADER_LEN: usize = SLOT_BODY_SIZE - PREAMBLE_LEN;

/// HKDF info prefix for per-slot key derivation.
const INFO_SLOT_KEY: &[u8] = b"oubliette:vault:slot";

/// HKDF info prefix for the per-slot tag key.
///
/// A separate label, so the key that encrypts a slot and the key that authenticates it
/// are independent even though both come from one Argon2id evaluation.
const INFO_SLOT_MAC: &[u8] = b"oubliette:vault:slot-mac";

/// Where a container's ciphertext lives.
///
/// This binding is not optional bookkeeping, it is a correctness requirement, and the
/// reason is worth recording. `cryptsetup open --header H --test-passphrase DATA`
/// validates the passphrase against `H` alone; it does not read `DATA` and does not
/// verify that `H` is the header belonging to `DATA`. A passphrase that opens a header
/// therefore says nothing about which ciphertext that header is for. Pair the wrong
/// header with the wrong extent and the volume key is simply wrong: dm-crypt attaches
/// happily and produces garbage, which on a read-write mount means corrupting the
/// container you did not mean to touch.
///
/// Nothing in LUKS2 prevents that, so we prevent it: the extent is sealed into the
/// slot next to the header it belongs to. Recovering a slot recovers both, and the
/// unlock path has no way to guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataExtent {
    /// Byte offset of the container's ciphertext from the start of the *persistence*
    /// partition.
    ///
    /// The same origin the vault uses, so the vault is at offset 0 and container
    /// extents begin at or after `slot_count * SLOT_SIZE`.
    ///
    /// This said "payload device", which in this codebase is a different partition --
    /// the exFAT one holding the ISO images, with its own GPT entry at its own device
    /// offset. Every producer and consumer already treats the offset as
    /// persistence-relative: `oubliette-layout` lays container extents out from
    /// `vault_bytes` within persistence, and provisioning and both unlock paths attach
    /// them against the persistence device. A second producer written from this
    /// sentence would compute extents against the wrong base, and since
    /// `cryptsetup --header` never reads the data device, the mapping would attach
    /// cleanly and produce garbage -- which is the worst case this field's own
    /// documentation exists to rule out.
    pub offset: u64,
    /// Length of the container's ciphertext in bytes.
    pub length: u64,
}

impl DataExtent {
    /// Construct an extent, rejecting a zero-length or wrapping one.
    pub fn new(offset: u64, length: u64) -> Result<Self, VaultError> {
        if length == 0 {
            return Err(VaultError::EmptyExtent);
        }
        offset
            .checked_add(length)
            .ok_or(VaultError::ExtentOverflow { offset, length })?;
        Ok(Self { offset, length })
    }

    /// Whether this extent overlaps `other`. Used when planning a stick so two
    /// containers can never be given overlapping ciphertext.
    pub fn overlaps(&self, other: &DataExtent) -> bool {
        self.offset < other.offset.saturating_add(other.length)
            && other.offset < self.offset.saturating_add(self.length)
    }
}

/// What a passphrase is for.
///
/// The role lives in the sealed slot preamble rather than inside the unlocked volume.
/// That ordering is deliberate: a duress passphrase must be actionable *before*
/// anything is mounted, otherwise learning "you should not have opened this" requires
/// having already opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    /// The real volume. Unlocks read-write and carries the user's actual persistence.
    Normal = 0,
    /// A decoy volume, holding plausible but unimportant content. Opens normally so
    /// that compliance under coercion is indistinguishable from honest use.
    ///
    /// Decoded, and no longer sealed: provisioning seals a decoy as [`Role::Normal`],
    /// because whoever is handed the decoy's passphrase can read this byte, and a slot
    /// that said `Decoy` told them a real volume existed. Sticks provisioned before
    /// that carry it, and must still open.
    Decoy = 1,
    /// A duress passphrase. Opens the associated (decoy) volume while executing the
    /// configured duress action. See `docs/DURESS.md` for what that can and cannot
    /// achieve. The action re-seals the slot it keeps as [`Role::Normal`], so the byte
    /// does not outlive the wipe as proof of it.
    Duress = 2,
    /// A read-only unlock of the real volume, for untrusted machines where you want
    /// your data but will not let the host write to it.
    ReadOnly = 3,
}

impl Role {
    /// Decode a role byte.
    pub fn from_u8(v: u8) -> Result<Self, VaultError> {
        match v {
            0 => Ok(Role::Normal),
            1 => Ok(Role::Decoy),
            2 => Ok(Role::Duress),
            3 => Ok(Role::ReadOnly),
            other => Err(VaultError::UnknownRole(other)),
        }
    }
}

/// Argon2id cost parameters for the vault's wrapping layer.
///
/// These are **public** and stored in the stick manifest; they must be, since probing
/// requires them before any secret is known.
///
/// This cost is the *count-deniability* security parameter, not the data
/// confidentiality parameter. Data confidentiality rests on LUKS2's own Argon2id
/// keyslot KDF, which is applied independently after a slot is recovered. What the
/// wrap KDF buys is that an attacker who wants to learn *which slots are real* — and
/// therefore how many containers exist — must pay this cost once per candidate
/// passphrase, after which the per-slot checks are cheap.
///
/// Once, not once per slot, for the attacker and the defender alike:
/// [`Unlocker::derive`] runs Argon2id exactly once per attempt and each slot costs one
/// HKDF expansion. This paragraph used to claim the cost was paid "per slot per
/// candidate passphrase" and that unlocking paid it `slot_count` times -- stale text
/// from the per-slot-salt design the module header explains was abandoned, and
/// contradicted three times in this same file, including by the test
/// `unlock_cost_does_not_scale_with_slot_count`. It matters because this is the one
/// parameter whose meaning is explained next to the field a caller sets: read
/// literally it overstates the attacker's work by a factor of `slot_count`, which is
/// an argument for a lower `m_cost_kib` than is actually safe.
///
/// So the default is sized by what a full probe costs the defender -- near a second on
/// modest hardware -- rather than to maximize an attacker cost that does not scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Iteration (time) cost.
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

impl KdfParams {
    /// Whether Argon2id will accept these parameters at all.
    ///
    /// Asked here, before anything is written, rather than discovered at the first
    /// derivation. A recipe with `t_cost = 0`, `p_cost = 0` or a memory cost below
    /// 8 KiB per lane parsed, validated, planned and provisioned: the GPT was zapped,
    /// the filesystems made and the whole persistence partition filled with random
    /// bytes -- tens of minutes -- and only then did `Unlocker::derive` learn from
    /// argon2 that the parameters were unusable, on a disk already erased. The
    /// question is argon2's own, so argon2 answers it, and every caller asks it the
    /// same way through [`Keying::new`].
    pub fn validate(&self) -> Result<(), VaultError> {
        argon2::Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map(|_| ())
            .map_err(|e| VaultError::Kdf(e.to_string()))
    }
}

impl Default for KdfParams {
    /// 256 MiB, 4 iterations, 1 lane.
    ///
    /// Affordable because [`Unlocker`] pays this **once** per attempt rather than once
    /// per slot. The earlier per-slot design had to use 64 MiB to keep an eight-slot
    /// probe tolerable, which meant 8 × 64 MiB of work spread thinly; one 256 MiB
    /// evaluation is four times harder per candidate passphrase *and* faster to
    /// unlock, and its cost no longer grows when slots are added.
    ///
    /// The ceiling is the same one that binds the LUKS2 keyslot KDF: Argon2's memory
    /// cost must be allocatable on the machine doing the unlocking, and this project
    /// exists to unlock on whatever machine is in front of you. 256 MiB leaves room on
    /// a 2 GiB live system. One lane, because the derivation is single-threaded here;
    /// claiming 4 would change the output without buying parallelism.
    fn default() -> Self {
        Self {
            m_cost_kib: 256 * 1024,
            t_cost: 4,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Peak memory, in bytes, that one unlock attempt will allocate.
    ///
    /// The Argon2id working memory, which [`Unlocker::derive`] allocates once per
    /// attempt whatever the slot count. This said "probing one slot", which is not what
    /// it returns and not what the design does: `try_slot` allocates a 32-byte preamble
    /// and, only on a match, the header itself. A caller budgeting
    /// `slot_count * peak_memory_bytes()` -- the arithmetic that phrasing invites, and
    /// the question that matters in an initramfs on a small machine -- would reserve
    /// 2 GiB for an 8-slot vault at the 256 MiB default and conclude the unlock cannot
    /// run, when the true peak is 256 MiB.
    pub fn peak_memory_bytes(&self) -> u64 {
        u64::from(self.m_cost_kib) * 1024
    }
}

/// The public parameters needed to derive any slot's wrapping key.
///
/// Salt and cost parameters travel together because using one vault's salt with
/// another's cost parameters silently derives the wrong key and reports "no match",
/// which is indistinguishable from a wrong passphrase and miserable to debug. Keeping
/// them in one value means a caller cannot pair them wrongly by accident.
///
/// Both fields are public information, stored in the stick manifest. They have to be:
/// probing needs them before any secret is known.
#[derive(Debug, Clone, Copy)]
pub struct Keying<'a> {
    vault_salt: &'a [u8],
    kdf: KdfParams,
}

impl<'a> Keying<'a> {
    /// Bind a vault salt to its KDF parameters, validating the salt length up front
    /// rather than at first use.
    pub fn new(vault_salt: &'a [u8], kdf: KdfParams) -> Result<Self, VaultError> {
        if vault_salt.len() != VAULT_SALT_LEN {
            return Err(VaultError::BadSaltLen(vault_salt.len()));
        }
        kdf.validate()?;
        Ok(Self { vault_salt, kdf })
    }

    /// The public vault salt.
    pub fn vault_salt(&self) -> &[u8] {
        self.vault_salt
    }

    /// The Argon2id cost parameters.
    pub fn kdf(&self) -> KdfParams {
        self.kdf
    }
}

/// Errors produced by vault operations.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VaultError {
    /// So many slots that the vault's size is not representable.
    #[error(
        "{0} vault slots at {SLOT_SIZE} bytes each is not a representable size. The \
         slot count comes from the recipe, so this is a recipe to correct rather than \
         anything about the device."
    )]
    TooManySlots(usize),
    /// The vault byte slice is not a whole number of slots, or is empty.
    #[error(
        "vault is {0} bytes, which is not a positive multiple of the {SLOT_SIZE}-byte slot size"
    )]
    MisalignedVault(usize),
    /// A slot index was out of range.
    #[error("slot index {index} out of range for a vault of {slot_count} slots")]
    SlotOutOfRange {
        /// The offending index.
        index: usize,
        /// How many slots the vault has.
        slot_count: usize,
    },
    /// The supplied LUKS2 header is too large to seal into a slot.
    #[error("LUKS2 header is {0} bytes, exceeding the {MAX_HEADER_LEN}-byte slot capacity")]
    HeaderTooLarge(usize),
    /// The supplied LUKS2 header was empty.
    #[error("refusing to seal an empty LUKS2 header")]
    EmptyHeader,
    /// The vault salt was the wrong length.
    #[error("vault salt must be {VAULT_SALT_LEN} bytes, got {0}")]
    BadSaltLen(usize),
    /// Argon2id rejected the parameters or inputs.
    #[error("argon2id key derivation failed: {0}")]
    Kdf(String),
    /// A decrypted slot carried an unrecognized role byte.
    #[error("decrypted slot carries unknown role byte {0}")]
    UnknownRole(u8),
    /// An empty passphrase was supplied.
    #[error("refusing to use an empty passphrase")]
    EmptyPassphrase,
    /// A zero-length data extent was supplied.
    #[error("refusing to use a zero-length data extent")]
    EmptyExtent,
    /// A data extent's offset plus length overflows.
    #[error("data extent offset {offset} + length {length} overflows")]
    ExtentOverflow {
        /// Extent offset.
        offset: u64,
        /// Extent length.
        length: u64,
    },
}

/// A recovered slot.
#[derive(Debug, Clone)]
pub struct Unsealed {
    /// Which slot matched.
    pub slot: usize,
    /// What the passphrase is for.
    pub role: Role,
    /// The LUKS2 detached header, to be written to tmpfs and passed to
    /// `cryptsetup --header`.
    pub header: Zeroizing<Vec<u8>>,
    /// Which ciphertext this header belongs to. See [`DataExtent`].
    pub extent: DataExtent,
}

/// Generate a fresh public vault salt.
pub fn generate_vault_salt() -> [u8; VAULT_SALT_LEN] {
    let mut salt = [0u8; VAULT_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Create a vault of `slot_count` slots filled with CSPRNG output.
///
/// Every slot exists from this moment on. Sealing a header later overwrites one slot
/// in place and changes nothing an observer can see.
pub fn create_vault(slot_count: usize) -> Result<Vec<u8>, VaultError> {
    if slot_count == 0 {
        return Err(VaultError::MisalignedVault(0));
    }
    // Checked. The count comes from a recipe a person can edit, and this multiplication
    // panics in a debug build and wraps in a release one. A wrapped length is the bad
    // outcome: the buffer is then smaller than the number of slots it is supposed to
    // hold, so `slot_count` disagrees with the count it was built from and sealing a
    // high slot indexes past the end.
    //
    // Defense in depth rather than a reachable bug through the tool: provisioning plans
    // the layout first, and a slot count large enough to matter makes the vault region
    // bigger than any device, so `DeviceTooSmall` arrives long before this does. It is
    // checked anyway because this function is public, the guard is one call, and the
    // failure it prevents is a buffer whose length contradicts its own slot count.
    let bytes = slot_count
        .checked_mul(SLOT_SIZE)
        .ok_or(VaultError::TooManySlots(slot_count))?;
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    Ok(buf)
}

/// Number of slots in a vault buffer.
pub fn slot_count(vault: &[u8]) -> Result<usize, VaultError> {
    if vault.is_empty() || !vault.len().is_multiple_of(SLOT_SIZE) {
        return Err(VaultError::MisalignedVault(vault.len()));
    }
    Ok(vault.len() / SLOT_SIZE)
}

/// A derived master key, from which every slot key is cheaply derived.
///
/// Constructing one runs Argon2id exactly once. There is deliberately no function that
/// derives a slot key straight from a passphrase, so the N-evaluations-per-unlock
/// mistake is not expressible.
pub struct Unlocker {
    master: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Unlocker {
    /// Never render key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unlocker(<master key redacted>)")
    }
}

impl Unlocker {
    /// Run the KDF once for this passphrase and vault.
    pub fn derive(passphrase: &[u8], keying: Keying<'_>) -> Result<Self, VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }
        let kdf = keying.kdf;
        let params = argon2::Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        let block_count = params.block_count();
        let argon =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut master = Zeroizing::new([0u8; 32]);
        // The working memory is ours, so it is wiped. `hash_password_into` allocates
        // the block array itself -- 256 MiB at the shipped cost -- fills it, and frees
        // it as it stands; with one lane the last block of that array is a direct
        // preimage of the master key, left in freed heap for as long as nothing
        // reuses the pages, in a process whose one secret this is. argon2's own
        // `zeroize` feature, now enabled, wipes its initial hash and final block hash
        // but not memory the caller did not hand it. Handed, then, in a buffer that
        // zeroizes when dropped; `Block` implements `Zeroize` under that feature.
        let mut blocks = Zeroizing::new(vec![argon2::Block::default(); block_count]);
        argon
            .hash_password_into_with_memory(
                passphrase,
                keying.vault_salt,
                master.as_mut(),
                &mut blocks,
            )
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        Ok(Self { master })
    }

    /// Derive slot `index`'s key. Cheap: one HKDF expansion.
    fn slot_key(&self, index: usize) -> Zeroizing<[u8; 32]> {
        self.subkey(INFO_SLOT_KEY, index)
    }

    /// The key that authenticates slot `index`.
    fn slot_mac_key(&self, index: usize) -> Zeroizing<[u8; 32]> {
        self.subkey(INFO_SLOT_MAC, index)
    }

    fn subkey(&self, label: &[u8], index: usize) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, self.master.as_ref());
        let mut info = Vec::with_capacity(label.len() + 4);
        info.extend_from_slice(label);
        info.extend_from_slice(&(index as u32).to_le_bytes());
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, key.as_mut())
            .unwrap_or_else(|_| unreachable!("32 bytes is within HKDF-SHA256 output limits"));
        key
    }
}

/// Apply the XChaCha20 keystream to `body` in place.
fn apply_keystream(key: &[u8; 32], nonce: &[u8; NONCE_LEN], body: &mut [u8]) {
    let mut cipher = XChaCha20::new(key.into(), nonce.into());
    cipher.apply_keystream(body);
}

/// The tag authenticating a slot's preamble: HMAC-SHA256 over the nonce and the
/// encrypted preamble.
///
/// Encrypt-then-MAC, so nothing in the preamble is read before it has been
/// authenticated.
///
/// The preamble and not the whole slot, which is a deliberate line and worth stating.
/// Over the whole body this would be an HMAC of two megabytes on every slot of every
/// probe, and `rejecting_a_slot_does_not_decrypt_the_whole_slot` exists precisely
/// because probing must not cost a full pass per slot -- measured at 7.8 seconds for 64
/// slots when this tag covered everything. Over 56 bytes it is free and constant.
///
/// What that leaves uncovered is the LUKS2 header, and there the crate's original
/// argument is sound: LUKS2 checksums its own metadata, so a tampered header is
/// rejected by `cryptsetup`. The argument was only ever wrong about the preamble -- the
/// role byte and the extent are this format's fields, not LUKS2's, and nothing
/// checksummed them. Corrupting header bytes is a denial of service indistinguishable
/// from a failing stick; rewriting the role byte made the owner's own passphrase run a
/// wipe.
fn slot_tag(
    mac_key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    preamble_ciphertext: &[u8],
) -> [u8; SLOT_TAG_LEN] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256> as hmac::Mac>::new_from_slice(mac_key)
        .unwrap_or_else(|_| unreachable!("HMAC-SHA256 accepts a key of any length"));
    mac.update(nonce);
    mac.update(preamble_ciphertext);
    mac.finalize().into_bytes().into()
}

/// Seal a LUKS2 detached header into `slot` of `vault`.
///
/// A fresh nonce is drawn on every call; there is intentionally no way to reuse one.
/// The slot is fully overwritten, with random padding after the header, so the slot's
/// appearance is unchanged.
pub fn seal_slot(
    vault: &mut [u8],
    index: usize,
    unlocker: &Unlocker,
    role: Role,
    header: &[u8],
    extent: DataExtent,
) -> Result<(), VaultError> {
    let count = slot_count(vault)?;
    if index >= count {
        return Err(VaultError::SlotOutOfRange {
            index,
            slot_count: count,
        });
    }
    if header.is_empty() {
        return Err(VaultError::EmptyHeader);
    }
    if header.len() > MAX_HEADER_LEN {
        return Err(VaultError::HeaderTooLarge(header.len()));
    }
    let key = unlocker.slot_key(index);

    // Build the slot plaintext: preamble, header, random padding.
    let mut body = Zeroizing::new(vec![0u8; SLOT_BODY_SIZE]);
    OsRng.fill_bytes(&mut body[PREAMBLE_LEN..]);
    body[0..8].copy_from_slice(SLOT_MAGIC);
    body[8] = SLOT_FORMAT_VERSION;
    body[9] = role as u8;
    body[10] = 0;
    body[11] = 0;
    body[12..16].copy_from_slice(&(header.len() as u32).to_le_bytes());
    body[16..24].copy_from_slice(&extent.offset.to_le_bytes());
    body[24..32].copy_from_slice(&extent.length.to_le_bytes());
    body[PREAMBLE_LEN..PREAMBLE_LEN + header.len()].copy_from_slice(header);

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    apply_keystream(&key, &nonce, &mut body);

    // Encrypt-then-MAC, so the tag covers the ciphertext rather than the plaintext and
    // nothing is decrypted before it is authenticated.
    let mac_key = unlocker.slot_mac_key(index);
    let tag = slot_tag(&mac_key, &nonce, &body[..PREAMBLE_LEN]);

    let base = index * SLOT_SIZE;
    vault[base..base + NONCE_LEN].copy_from_slice(&nonce);
    vault[base + SLOT_TAG_OFFSET..base + SLOT_TAG_OFFSET + SLOT_TAG_LEN].copy_from_slice(&tag);
    vault[base + SLOT_BODY_OFFSET..base + SLOT_SIZE].copy_from_slice(&body);
    Ok(())
}

/// Overwrite a slot with fresh CSPRNG output, destroying whatever it held.
///
/// On a USB stick this is **not** a reliable erase: the flash translation layer may
/// retain the old physical block. `docs/THREAT-MODEL.md` is explicit about this, and
/// so should any user-facing message be.
pub fn scrub_slot(vault: &mut [u8], index: usize) -> Result<(), VaultError> {
    let count = slot_count(vault)?;
    if index >= count {
        return Err(VaultError::SlotOutOfRange {
            index,
            slot_count: count,
        });
    }
    let base = index * SLOT_SIZE;
    OsRng.fill_bytes(&mut vault[base..base + SLOT_SIZE]);
    Ok(())
}

/// Try one slot. Returns `Ok(None)` when the passphrase does not open this slot.
///
/// Rejecting a slot costs 32 bytes of keystream, not a 2 MiB pass. XChaCha20 is a
/// stream cipher, so the preamble can be decrypted on its own and checked; only a slot
/// whose magic matches has its header decrypted, and then only `header_len` bytes
/// rather than the whole slot — the rest is random padding and there is nothing in it
/// to recover.
///
/// This is what makes [`probe_all`] affordable. Without it, probing is O(slots × slot
/// size): a 32-slot vault would stream 64 MiB through the cipher on every attempt, and
/// the cost of adding slots would be paid on every unlock.
pub fn try_slot(
    vault: &[u8],
    index: usize,
    unlocker: &Unlocker,
) -> Result<Option<Unsealed>, VaultError> {
    let count = slot_count(vault)?;
    if index >= count {
        return Err(VaultError::SlotOutOfRange {
            index,
            slot_count: count,
        });
    }
    let base = index * SLOT_SIZE;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&vault[base..base + NONCE_LEN]);

    let body = &vault[base + SLOT_BODY_OFFSET..base + SLOT_SIZE];

    // Step zero: the tag, before anything is decrypted or read.
    //
    // This is what stops a one-byte edit from rewriting the slot. The body is a raw
    // stream cipher, so every plaintext byte is malleable by anyone holding the stick,
    // with no key: the role byte sits at a fixed, published offset and `Role` is
    // Normal = 0, Duress = 2, so XOR 0x02 there used to rewrite the owner's own slot
    // into a duress slot. The owner would then boot, type their real passphrase, and
    // the unlock would scrub every other slot -- the decoy, the read-only slot, and on
    // a multi-OS stick every other system's persistence -- silently, because a duress
    // unlock is deliberately indistinguishable from a normal one. Eight more bytes
    // redirected a slot's extent at a different container.
    //
    // None of the checks below could see it. They are computed over bytes an attacker
    // has no need to touch, and the LUKS2 header comes back byte-identical, so
    // cryptsetup's own metadata checksums see nothing either -- which is where this
    // crate's original claim that "integrity is already inherited" broke down: LUKS2
    // checksums the header blob, and the role and the extent are ours, not its.
    //
    // A mismatch is `Ok(None)`, the same answer as a wrong passphrase and a scrubbed
    // slot, so the refusal still tells an examiner nothing. The comparison is
    // constant-time.
    //
    // The tag covers the preamble, not the whole slot: see `slot_tag` for why, and for
    // what the LUKS2 header's own checksums cover instead.
    let mac_key = unlocker.slot_mac_key(index);
    let want = slot_tag(&mac_key, &nonce, &body[..PREAMBLE_LEN]);
    let have = &vault[base + SLOT_TAG_OFFSET..base + SLOT_TAG_OFFSET + SLOT_TAG_LEN];
    if want.ct_eq(have).unwrap_u8() != 1 {
        return Ok(None);
    }

    let key = unlocker.slot_key(index);

    // Step one: the preamble only.
    let mut preamble = Zeroizing::new([0u8; PREAMBLE_LEN]);
    preamble.copy_from_slice(&body[..PREAMBLE_LEN]);
    apply_keystream(&key, &nonce, preamble.as_mut());

    // Constant-time magic comparison. Redundant now that the tag has already proved
    // both that this passphrase owns the slot and that nothing in it has been altered;
    // kept because it costs nothing and catches a format mistake on our own side.
    if preamble[0..8].ct_eq(SLOT_MAGIC).unwrap_u8() != 1 {
        return Ok(None);
    }
    if preamble[8] != SLOT_FORMAT_VERSION {
        return Ok(None);
    }
    // Every remaining check on the decrypted preamble returns Ok(None), exactly like
    // the magic and version checks above. None of them may report an error, and the
    // reason is the whole point of the vault.
    //
    // Everything below is reached only once the tag above has verified, so a passphrase
    // that does not own this slot and a slot that has been edited both stopped there.
    //
    // These arms still matter, and still all return Ok(None). The tag makes the
    // preamble unforgeable by somebody without the key; it does not make it correct.
    // A length or an extent this code wrote wrongly, or a slot from a future format
    // version, still has to be refused, and refused the same way as everything else.
    //
    // While these arms returned Err, that gave a per-slot passphrase oracle. Flip one
    // bit of slot i's length field and the tool answers differently depending on who
    // typed: the holder of slot i's passphrase gets "decrypted slot declares a
    // 2149089280-byte header", everybody else gets silence. oubliette-unlock prints
    // the error and says nothing for Ok(None), on purpose, so the distinction reaches
    // the screen. That tells an examiner which passphrase owns which slot, which is the
    // count-deniability this vault exists to provide.
    //
    // The cost is that genuine corruption now reads as "no match". That is already
    // true of a scrubbed slot by construction, so it is a cost the design had accepted
    // before this code was written.
    let Ok(role) = Role::from_u8(preamble[9]) else {
        return Ok(None);
    };
    let len = u32::from_le_bytes([preamble[12], preamble[13], preamble[14], preamble[15]]);
    let len_usize = len as usize;
    if len_usize == 0 || len_usize > MAX_HEADER_LEN {
        return Ok(None);
    }
    let offset = u64::from_le_bytes(
        preamble[16..24]
            .try_into()
            .unwrap_or_else(|_| unreachable!("8-byte slice")),
    );
    let length = u64::from_le_bytes(
        preamble[24..32]
            .try_into()
            .unwrap_or_else(|_| unreachable!("8-byte slice")),
    );
    let Ok(extent) = DataExtent::new(offset, length) else {
        return Ok(None);
    };

    // Step two: only now, and only the header itself.
    let wanted = PREAMBLE_LEN + len_usize;
    let mut decrypted = Zeroizing::new(body[..wanted].to_vec());
    apply_keystream(&key, &nonce, decrypted.as_mut());
    let header = Zeroizing::new(decrypted[PREAMBLE_LEN..wanted].to_vec());

    Ok(Some(Unsealed {
        slot: index,
        role,
        header,
        extent,
    }))
}

/// Probe every slot in order and return the first match.
///
/// A match at slot 0 returns sooner than one at slot 7, so an observer who can time an
/// unlock learns something about *which* slot opened — not what it contains, but on a
/// duress-capable stick "which slot" is close enough to "which passphrase did you type"
/// to matter, and the observer standing over you at a border crossing is precisely the
/// threat model. The signal is small here because the per-slot work is a cheap HKDF and
/// a stream-cipher pass rather than a KDF evaluation, but it is not zero.
///
/// For anything where that matters, use [`probe_all`], which does the same work
/// regardless. It is nearly free now that the expensive step happens once in
/// [`Unlocker::derive`]; the CLI always uses it.
///
/// (For contrast: `cryptsetup` itself tries LUKS2 keyslots in ascending index order and
/// pays a full Argon2id evaluation for each, so a passphrase in a high keyslot is
/// measurably slower — which is one more reason a real-versus-decoy distinction cannot
/// be built from two keyslots in one header.)
pub fn probe(vault: &[u8], unlocker: &Unlocker) -> Result<Option<Unsealed>, VaultError> {
    let count = slot_count(vault)?;
    for index in 0..count {
        if let Some(found) = try_slot(vault, index, unlocker)? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// Probe every slot without early exit, so the work done is independent of which slot
/// matches, and of whether any does.
pub fn probe_all(vault: &[u8], unlocker: &Unlocker) -> Result<Option<Unsealed>, VaultError> {
    let count = slot_count(vault)?;
    ask_every_slot(count, |index| try_slot(vault, index, unlocker))
}

/// Ask `ask` about every slot from 0 to `count`, whatever the answers, and return the
/// first that matched.
///
/// The loop [`probe_all`] is, apart from it so that its one property can be checked
/// without a stopwatch: every slot is asked. Both unlock paths, and the planner that
/// puts slots in order, rely on unlock costing the same whichever slot matches, and a
/// `return` on the first match -- which turns this into [`probe`] -- passed every test
/// there was: the two that time an unlock both time a passphrase that matches nothing,
/// which walks every slot either way.
fn ask_every_slot(
    count: usize,
    mut ask: impl FnMut(usize) -> Result<Option<Unsealed>, VaultError>,
) -> Result<Option<Unsealed>, VaultError> {
    let mut hit: Option<Unsealed> = None;
    for index in 0..count {
        let found = ask(index)?;
        if hit.is_none() {
            hit = found;
        }
    }
    Ok(hit)
}

/// Scan a buffer for cleartext LUKS2 header magic.
///
/// This is the adversary's tool, kept in the library so our own tests can run it
/// against our own output. A sealed vault must always return an empty vector; if it
/// ever does not, the deniability claim in the documentation is false and the test
/// suite should fail loudly.
pub fn find_luks_magic(buf: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    if buf.len() < 6 {
        return hits;
    }
    for (offset, window) in buf.windows(6).enumerate() {
        if window == LUKS2_MAGIC_PRIMARY || window == LUKS2_MAGIC_SECONDARY {
            hits.push(offset);
        }
    }
    hits
}

/// A buffer shaped like a LUKS2 detached header: magic where cryptsetup puts it.
///
/// Not a usable header -- the metadata is filler and cryptsetup would reject it. What
/// it has is the two signatures, at the two offsets a real header carries them, which
/// is the only part that matters to anything asking whether a region announces itself
/// as encrypted.
///
/// Exported because a dry run has no cryptsetup to produce a header and must synthesize
/// one, and because a synthesized header without the magic makes every test downstream
/// of it vacuous: the vault is checked for a signature its input never held.
pub fn luks2_header_shape(len: usize) -> Vec<u8> {
    let mut h = vec![0x5au8; len];
    if len >= LUKS2_MAGIC_PRIMARY.len() {
        h[..LUKS2_MAGIC_PRIMARY.len()].copy_from_slice(LUKS2_MAGIC_PRIMARY);
    }
    let secondary = LUKS2_METADATA_SIZE;
    if len >= secondary + LUKS2_MAGIC_SECONDARY.len() {
        h[secondary..secondary + LUKS2_MAGIC_SECONDARY.len()]
            .copy_from_slice(LUKS2_MAGIC_SECONDARY);
    }
    h
}

/// Zeroize a byte buffer in place. Exposed so callers handling header bytes can be
/// explicit about it.
pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "assertions are the point in tests"
)]
mod tests {
    use super::*;

    #[test]
    fn the_cipher_wipes_its_own_key_when_it_is_dropped() {
        // chacha20's `impl Drop for ChaChaCore`, which zeroes the state array holding
        // the cipher key -- for XChaCha20 the HChaCha20-derived per-slot subkey -- is
        // `#[cfg(feature = "zeroize")]`, and that is not a default feature. It was off,
        // so the one thing `apply_keystream` must not leave behind was the one thing it
        // left behind: every buffer this crate owns is `Zeroizing`, and then each
        // cipher instance was dropped with the subkey still in it. One failed unlock
        // probes every slot, so that is one leaked subkey per slot -- and the nonces
        // are stored in the clear at the head of every slot on disk, so subkey plus
        // nonce regenerates the keystream and reveals how many slots are real and what
        // role each holds.
        //
        // The feature is what this asserts, by its only visible consequence: with the
        // `Drop` compiled in the type needs dropping, and without it the type is plain
        // arrays and does not.
        assert!(
            std::mem::needs_drop::<XChaCha20>(),
            "chacha20's zeroize feature is off, so the cipher is leaving its key in \
             freed memory"
        );
    }

    /// Keying for the cheap test parameters.
    fn keying(salt: &[u8]) -> Keying<'_> {
        Keying::new(salt, fast_kdf()).expect("valid salt")
    }

    /// Derive an unlocker for a passphrase against a salt, with cheap parameters.
    fn unlock(passphrase: &[u8], salt: &[u8]) -> Unlocker {
        Unlocker::derive(passphrase, keying(salt)).expect("derive")
    }

    /// Cheap parameters. Real defaults are far too slow to run in a unit test, and
    /// the KDF cost is not what these tests are checking.
    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// A distinct extent per slot, so a mismatched binding is visible.
    fn extent_for(slot: usize) -> DataExtent {
        DataExtent::new(
            (slot as u64 + 1) * 4 * 1024 * 1024 * 1024,
            2 * 1024 * 1024 * 1024,
        )
        .expect("valid extent")
    }

    /// A stand-in for a real LUKS2 detached header: the magic bytes at the offsets
    /// `cryptsetup` actually writes them to, so the deniability test is meaningful.
    fn fake_luks_header(len: usize) -> Vec<u8> {
        luks2_header_shape(len)
    }

    #[test]
    fn a_tampered_slot_is_silent_rather_than_naming_its_owner() {
        // The slot body is a raw stream cipher with no MAC, deliberately, so it is
        // bit-for-bit malleable. The magic check gates every later check and only
        // matches for the passphrase that owns the slot, so anything after it that
        // reported an error answered the question "does this passphrase own slot i?"
        // for anyone who could write one byte of the partition.
        //
        // Measured before the fix, flipping bit 7 of slot 1's length field:
        //   decoy -> Err("decrypted slot declares a 2149089280-byte header ...")
        //   real  -> Ok(Some(slot 2))
        //   wrong -> Ok(None)
        // oubliette-unlock prints the error and stays silent for Ok(None) by design,
        // so that difference reached the screen and identified the slot's owner.
        let kdf = KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let salt = generate_vault_salt();
        let keying = Keying::new(&salt, kdf).expect("keying");
        let u = |p: &[u8]| Unlocker::derive(p, keying).expect("derive");

        let header = vec![0x11u8; LUKS2_HEADER_SIZE];
        let mut vault = create_vault(4).expect("vault");
        seal_slot(
            &mut vault,
            1,
            &u(b"decoy"),
            Role::Decoy,
            &header,
            DataExtent::new(16 * 1024 * 1024, 4096).expect("extent"),
        )
        .expect("seal decoy");
        seal_slot(
            &mut vault,
            2,
            &u(b"real"),
            Role::Normal,
            &header,
            DataExtent::new(32 * 1024 * 1024, 4096).expect("extent"),
        )
        .expect("seal real");

        let slot1 = SLOT_SIZE + SLOT_BODY_OFFSET;

        // The role byte and the declared length: one flipped bit each is enough to
        // reach the arms that used to return Err.
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        for offset in [9usize, 15] {
            let mut t = vault.clone();
            t[slot1 + offset] ^= 0x80;
            cases.push((format!("bit 7 of preamble byte {offset}"), t));
        }

        // The extent, reached deliberately rather than hopefully. A single flipped bit
        // in the offset or length usually yields a different but still valid extent,
        // which opens as before and so distinguishes nothing. Zeroing the length is
        // what reaches DataExtent's rejection, and a keystream with no MAC lets an
        // adversary set a known plaintext to any value: XOR the ciphertext with
        // (old ^ new). The length sealed above is 4096, so XOR-ing 4096 in makes it 0.
        let mut t = vault.clone();
        for (i, b) in 4096u64.to_le_bytes().iter().enumerate() {
            t[slot1 + 24 + i] ^= b;
        }
        cases.push(("a zeroed extent length".into(), t));

        for (what, tampered) in cases {
            let owner = probe_all(&tampered, &u(b"decoy"));
            assert!(
                matches!(owner, Ok(None)),
                "{what} let slot 1's own passphrase be distinguished: {owner:?}"
            );
            let stranger = probe_all(&tampered, &u(b"wrong"));
            assert!(matches!(stranger, Ok(None)), "{what}: {stranger:?}");

            // Silence by refusing one slot, not by breaking the vault: the untouched
            // slot still opens.
            let other = probe_all(&tampered, &u(b"real")).expect("probe");
            assert_eq!(other.expect("slot 2 still opens").slot, 2, "{what}");
        }
    }

    #[test]
    fn slot_geometry_is_self_consistent() {
        // The load-bearing relations are checked at compile time just below the
        // constants; this test documents the numbers and guards the rest.
        assert_eq!(SLOT_BODY_OFFSET + SLOT_BODY_SIZE, SLOT_SIZE);
        assert_eq!(MAX_HEADER_LEN, SLOT_BODY_SIZE - PREAMBLE_LEN);
        assert_eq!(LUKS2_HEADER_SIZE, 1568 * 1024);
        assert_eq!(LUKS2_HEADER_SIZE, 1_605_632);
        assert_eq!(
            LUKS2_USABLE_KEYSLOTS, 6,
            "measured against cryptsetup 2.7.0"
        );
        assert_eq!(
            LUKS2_KEYSLOT_COST,
            64 * 4000 + 2048,
            "256000 rounded up to 4096"
        );
    }

    #[test]
    fn seal_then_probe_round_trips() {
        let salt = generate_vault_salt();
        let mut vault = create_vault(4).expect("vault");
        let header = fake_luks_header(LUKS2_HEADER_SIZE);
        seal_slot(
            &mut vault,
            2,
            &unlock(b"correct horse", &salt),
            Role::Normal,
            &header,
            extent_for(2),
        )
        .expect("seal");

        let found = probe(&vault, &unlock(b"correct horse", &salt))
            .expect("probe")
            .expect("should match");
        assert_eq!(found.slot, 2);
        assert_eq!(found.role, Role::Normal);
        assert_eq!(&found.header[..], &header[..]);
        assert_eq!(found.extent, extent_for(2), "sealed extent must round-trip");
    }

    #[test]
    fn wrong_passphrase_finds_nothing() {
        let salt = generate_vault_salt();
        let mut vault = create_vault(4).expect("vault");
        seal_slot(
            &mut vault,
            0,
            &unlock(b"right", &salt),
            Role::Normal,
            &fake_luks_header(4096),
            extent_for(0),
        )
        .expect("seal");
        assert!(probe(&vault, &unlock(b"wrong", &salt))
            .expect("probe")
            .is_none());
    }

    #[test]
    fn distinct_passphrases_open_distinct_slots_and_roles() {
        let salt = generate_vault_salt();
        let mut vault = create_vault(8).expect("vault");
        let real = fake_luks_header(8192);
        let decoy = fake_luks_header(8192);

        seal_slot(
            &mut vault,
            5,
            &unlock(b"real-pass", &salt),
            Role::Normal,
            &real,
            extent_for(5),
        )
        .expect("a");
        seal_slot(
            &mut vault,
            1,
            &unlock(b"decoy-pass", &salt),
            Role::Decoy,
            &decoy,
            extent_for(1),
        )
        .expect("b");
        seal_slot(
            &mut vault,
            6,
            &unlock(b"duress-pass", &salt),
            Role::Duress,
            &decoy,
            extent_for(6),
        )
        .expect("c");

        let a = probe(&vault, &unlock(b"real-pass", &salt))
            .unwrap()
            .unwrap();
        assert_eq!((a.slot, a.role), (5, Role::Normal));
        let b = probe(&vault, &unlock(b"decoy-pass", &salt))
            .unwrap()
            .unwrap();
        assert_eq!((b.slot, b.role), (1, Role::Decoy));
        let c = probe(&vault, &unlock(b"duress-pass", &salt))
            .unwrap()
            .unwrap();
        assert_eq!((c.slot, c.role), (6, Role::Duress));
    }

    #[test]
    fn an_unrepresentable_slot_count_is_refused_rather_than_wrapping() {
        // The count comes from the recipe, so it is a number a person can type. The
        // multiplication panicked in a debug build and wrapped in a release one, and a
        // wrapped length is the dangerous outcome: the buffer is then smaller than the
        // slot count it was built from, so `slot_count` on it disagrees with the
        // request and sealing a high slot indexes past the end.
        let err = create_vault(usize::MAX).expect_err("usize::MAX slots is not a size");
        assert!(
            matches!(err, VaultError::TooManySlots(n) if n == usize::MAX),
            "{err:?}"
        );

        // The smallest count whose byte size does not fit. Computed rather than
        // written down, so it stays right if SLOT_SIZE changes.
        let first_bad = usize::MAX / SLOT_SIZE + 1;
        assert!(
            matches!(create_vault(first_bad), Err(VaultError::TooManySlots(_))),
            "{first_bad} slots should not be representable"
        );
        // The positive control: an ordinary count still builds an ordinary vault.
        let v = create_vault(8).expect("8 slots is a vault");
        assert_eq!(v.len(), 8 * SLOT_SIZE);
        assert_eq!(slot_count(&v).expect("count"), 8);
    }

    #[test]
    fn flipping_one_ciphertext_byte_cannot_turn_a_normal_slot_into_a_duress_slot() {
        // The slot body is a raw stream cipher, so every plaintext byte is malleable by
        // anyone holding the stick, with no key and no knowledge of any passphrase. The
        // role byte sits at a fixed, publicly known offset, and `Role` is
        // Normal = 0, Duress = 2 -- so XOR 0x02 at that offset rewrote the owner's own
        // slot into a duress slot.
        //
        // What that bought an attacker with brief physical access: the owner boots,
        // types their real passphrase, and the unlock scrubs every other slot --
        // destroying the decoy, the read-only slot and, on a multi-OS stick, every
        // other operating system's persistence. Silently, because a duress unlock is
        // deliberately indistinguishable from a normal one; that stealth is the feature.
        //
        // The magic, version, length and extent checks could not catch it: they are
        // computed over bytes the attacker has no need to touch, and the LUKS2 header
        // comes back byte-identical, so cryptsetup's own metadata checksums see nothing
        // either.
        let salt = generate_vault_salt();
        let mut vault = create_vault(4).expect("vault");
        let header = luks2_header_shape(LUKS2_HEADER_SIZE);
        let extent = DataExtent::new(16 * 1024 * 1024, 64 * 1024 * 1024).expect("extent");
        seal_slot(
            &mut vault,
            0,
            &unlock(b"real", &salt),
            Role::Normal,
            &header,
            extent,
        )
        .expect("seal");

        // Before: the owner's passphrase opens a normal slot.
        let before = probe(&vault, &unlock(b"real", &salt))
            .expect("probe")
            .expect("the real passphrase opens its slot");
        assert_eq!(before.role, Role::Normal);

        // The tamper: one byte, at the role's offset in the body, with no key.
        let role_at = SLOT_BODY_OFFSET + 9;
        vault[role_at] ^= Role::Duress as u8;

        // After: the slot must not read as duress. Returning nothing at all is the
        // correct answer -- a tampered slot is not a slot -- and it is also what a
        // wrong passphrase and a scrubbed slot return, so the refusal says nothing an
        // examiner could use.
        let after = probe(&vault, &unlock(b"real", &salt)).expect("probe");
        // The role, not the whole record: a failure here would otherwise print a
        // 1.5 MiB header.
        assert!(
            !matches!(after, Some(ref u) if u.role == Role::Duress),
            "a one-byte flip turned a normal slot into a duress slot (role now {:?})",
            after.map(|u| u.role)
        );
    }

    #[test]
    fn tampering_with_a_slots_extent_cannot_redirect_it_at_another_container() {
        // The same malleability against the eight bytes of the extent offset. A slot
        // redirected at another container's ciphertext means a passphrase that opens
        // the wrong volume -- and, through the duress path, scrubs on behalf of a slot
        // it does not own.
        let salt = generate_vault_salt();
        let mut vault = create_vault(4).expect("vault");
        let header = luks2_header_shape(LUKS2_HEADER_SIZE);
        let real = DataExtent::new(16 * 1024 * 1024, 64 * 1024 * 1024).expect("extent");
        seal_slot(
            &mut vault,
            0,
            &unlock(b"real", &salt),
            Role::Normal,
            &header,
            real,
        )
        .expect("seal");

        // Flip a high bit of the offset, which moves the slot a long way without
        // changing its length.
        let offset_at = SLOT_BODY_OFFSET + 16;
        vault[offset_at + 3] ^= 0x08;

        let after = probe(&vault, &unlock(b"real", &salt)).expect("probe");
        assert!(
            !matches!(after, Some(ref u) if u.extent.offset != real.offset),
            "a tampered extent was accepted and points at {:?} instead of {}",
            after.map(|u| u.extent.offset),
            real.offset
        );
    }

    /// The load-bearing deniability property. A raw header region would fail this.
    #[test]
    fn sealed_vault_exposes_no_luks_magic() {
        let salt = generate_vault_salt();
        let mut vault = create_vault(4).expect("vault");
        let header = fake_luks_header(LUKS2_HEADER_SIZE);
        assert!(
            !find_luks_magic(&header).is_empty(),
            "the test fixture must itself contain magic, or this test proves nothing"
        );
        for (i, pass) in [b"one".as_slice(), b"two".as_slice()].iter().enumerate() {
            seal_slot(
                &mut vault,
                i,
                &unlock(pass, &salt),
                Role::Normal,
                &header,
                extent_for(i),
            )
            .expect("seal");
        }
        assert_eq!(
            find_luks_magic(&vault),
            Vec::<usize>::new(),
            "sealed vault leaked LUKS2 header magic: deniability claim is broken"
        );
    }

    #[test]
    fn a_sealed_slot_is_not_distinguishable_by_byte_statistics() {
        // Not a proof of indistinguishability -- a smoke test that we did not leave a
        // run of zeroes or a structured preamble in the clear.
        let salt = generate_vault_salt();
        let mut vault = create_vault(2).expect("vault");
        // A header of mostly zeroes is the adversary's best case for spotting structure.
        let header = {
            let mut h = vec![0u8; LUKS2_HEADER_SIZE];
            h[0..6].copy_from_slice(b"LUKS\xba\xbe");
            h
        };
        seal_slot(
            &mut vault,
            0,
            &unlock(b"p", &salt),
            Role::Normal,
            &header,
            extent_for(0),
        )
        .expect("seal");

        let sealed = &vault[0..SLOT_SIZE];
        let untouched = &vault[SLOT_SIZE..2 * SLOT_SIZE];
        let longest_zero_run = |b: &[u8]| {
            let (mut best, mut cur) = (0usize, 0usize);
            for &x in b {
                cur = if x == 0 { cur + 1 } else { 0 };
                best = best.max(cur);
            }
            best
        };
        assert!(
            longest_zero_run(sealed) < 16,
            "sealed slot has a {}-byte zero run; untouched fill has {}",
            longest_zero_run(sealed),
            longest_zero_run(untouched)
        );
        let ones: u32 = sealed.iter().map(|b| b.count_ones()).sum();
        let bits = (sealed.len() * 8) as f64;
        let ratio = f64::from(ones) / bits;
        assert!(
            (0.49..=0.51).contains(&ratio),
            "sealed slot bit balance {ratio} is skewed"
        );
    }

    #[test]
    fn resealing_rerolls_the_nonce() {
        // Nonce reuse under a stream cipher would let an observer XOR two versions of
        // a slot and recover plaintext structure. Re-sealing must change the nonce.
        let salt = generate_vault_salt();
        let mut vault = create_vault(1).expect("vault");
        let header = fake_luks_header(4096);
        seal_slot(
            &mut vault,
            0,
            &unlock(b"p", &salt),
            Role::Normal,
            &header,
            extent_for(0),
        )
        .expect("1");
        let first_nonce = vault[0..NONCE_LEN].to_vec();
        let first_body = vault[NONCE_LEN..SLOT_SIZE].to_vec();
        seal_slot(
            &mut vault,
            0,
            &unlock(b"p", &salt),
            Role::Normal,
            &header,
            extent_for(0),
        )
        .expect("2");
        assert_ne!(
            first_nonce,
            vault[0..NONCE_LEN],
            "nonce was reused across seals"
        );
        assert_ne!(
            first_body,
            vault[NONCE_LEN..SLOT_SIZE],
            "ciphertext repeated across seals"
        );
        // ...and it still opens.
        assert!(probe(&vault, &unlock(b"p", &salt)).unwrap().is_some());
    }

    #[test]
    fn scrub_destroys_a_slot_without_touching_neighbors() {
        let salt = generate_vault_salt();
        let mut vault = create_vault(3).expect("vault");
        let header = fake_luks_header(4096);
        seal_slot(
            &mut vault,
            0,
            &unlock(b"keep", &salt),
            Role::Normal,
            &header,
            extent_for(0),
        )
        .expect("a");
        seal_slot(
            &mut vault,
            1,
            &unlock(b"kill", &salt),
            Role::Duress,
            &header,
            extent_for(1),
        )
        .expect("b");

        scrub_slot(&mut vault, 1).expect("scrub");
        assert!(probe(&vault, &unlock(b"kill", &salt)).unwrap().is_none());
        assert!(probe(&vault, &unlock(b"keep", &salt)).unwrap().is_some());

        /* And it must look like fill, not like an erasure. Probing failing is satisfied
         * by any overwrite at all -- `vault[base..].fill(0)` in place of the CSPRNG
         * passes every test in this workspace, which is how this assertion came to be
         * written. A zeroed slot is the one outcome the vault's whole shape exists to
         * avoid: an empty slot is random fill and a sealed slot is ciphertext, so
         * neither can be told from the other and the number of containers cannot be
         * counted. A run of two million zeroes can be told from both at a glance, and
         * says "a slot was destroyed here" to anyone who looks.
         *
         * Checked by distinct byte values rather than a statistical test. Over 2 MiB of
         * uniform bytes the chance that any of the 256 values is missing is around
         * 256 * (255/256)^(2^21), which is far below any rate this suite could ever
         * notice; a zero fill or any constant has exactly one. */
        let mut seen = [false; 256];
        for b in &vault[SLOT_SIZE..2 * SLOT_SIZE] {
            seen[*b as usize] = true;
        }
        let distinct = seen.iter().filter(|s| **s).count();
        assert_eq!(
            distinct, 256,
            "a scrubbed slot holds only {distinct} distinct byte values, so it does not \
             look like the random fill an unused slot holds"
        );

        // Two scrubs of the same slot must differ, which no constant fill can manage.
        let first = vault[SLOT_SIZE..2 * SLOT_SIZE].to_vec();
        scrub_slot(&mut vault, 1).expect("scrub again");
        assert_ne!(
            first,
            vault[SLOT_SIZE..2 * SLOT_SIZE],
            "two scrubs produced identical bytes, so they are not random"
        );

        // Neighbors are still intact after both, which is the other half of the name.
        assert!(probe(&vault, &unlock(b"keep", &salt)).unwrap().is_some());
    }

    /// `probe_all` exists so the work of an unlock attempt does not depend on which
    /// slot matches, or whether any does: its loop has no early return, and that is
    /// the whole difference from `probe`. The property is one of control flow, not of
    /// the answer, and nothing observable from outside distinguishes a loop that
    /// stopped at the hit from one that went on -- so this asserts the one thing it
    /// can, that the answers agree, and the property is held by the three lines of
    /// `probe_all` being read. The test used to be named as if it checked both.
    #[test]
    fn keying_refuses_kdf_parameters_argon2_would() {
        let salt = generate_vault_salt();
        for kdf in [
            KdfParams {
                m_cost_kib: 65536,
                t_cost: 0,
                p_cost: 1,
            },
            KdfParams {
                m_cost_kib: 65536,
                t_cost: 2,
                p_cost: 0,
            },
            KdfParams {
                m_cost_kib: 4,
                t_cost: 2,
                p_cost: 1,
            },
        ] {
            let why = Keying::new(&salt, kdf).expect_err("argon2 refuses these");
            assert!(matches!(why, VaultError::Kdf(_)), "{kdf:?}: {why:?}");
        }
        Keying::new(
            &salt,
            KdfParams {
                m_cost_kib: 32,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .expect("small, and legal");
    }

    #[test]
    fn derive_is_argon2id_over_the_vault_salt() {
        // The derivation hands argon2 memory of its own so that it can wipe it. That the
        // result is the derivation argon2 performs with memory of its own choosing is
        // what this pins; a wrong block count fails inside argon2.
        let salt = generate_vault_salt();
        let kdf = KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let ours = Unlocker::derive(b"pass", Keying::new(&salt, kdf).unwrap()).unwrap();
        let params = argon2::Params::new(32, 1, 1, Some(32)).unwrap();
        let mut theirs = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(b"pass", &salt, &mut theirs)
            .unwrap();
        assert_eq!(ours.master.as_slice(), &theirs);
    }

    #[test]
    fn probe_all_asks_every_slot_whichever_one_matches() {
        /* A match in slot 0 must not end the walk: the work done would then tell how
         * far into the vault the passphrase's slot is, and the planner orders slots by
         * role. Counted rather than timed, through the loop probe_all is. Slot 0
         * matches here, and every slot after it must still be asked; the first match is
         * the one returned. */
        let salt = generate_vault_salt();
        let mut vault = create_vault(8).expect("vault");
        seal_slot(
            &mut vault,
            0,
            &unlock(b"p", &salt),
            Role::Normal,
            &fake_luks_header(4096),
            extent_for(0),
        )
        .expect("seal");
        let found = probe(&vault, &unlock(b"p", &salt))
            .expect("probe")
            .expect("the sealed passphrase matches slot 0");
        let mut asked = Vec::new();
        let hit = ask_every_slot(8, |index| {
            asked.push(index);
            Ok((index == 0 || index == 5).then(|| found.clone()))
        })
        .expect("walk");
        assert_eq!(asked, (0..8).collect::<Vec<_>>(), "the walk stopped early");
        assert_eq!(hit.map(|h| h.slot), Some(found.slot));
        // And probe_all is that walk: what it does with the vault is the closure above,
        // which the count cannot see, so it is read here instead.
        let me = include_str!("lib.rs");
        let body = me
            .split_once("pub fn probe_all(")
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .map(|(body, _)| body)
            .expect("probe_all is in this file");
        assert!(
            body.contains("ask_every_slot(count, |index| try_slot(vault, index, unlocker))"),
            "probe_all no longer walks every slot through ask_every_slot: {body}"
        );
    }

    #[test]
    fn probe_all_agrees_with_probe() {
        let salt = generate_vault_salt();
        let mut vault = create_vault(4).expect("vault");
        let header = fake_luks_header(4096);
        seal_slot(
            &mut vault,
            3,
            &unlock(b"p", &salt),
            Role::ReadOnly,
            &header,
            extent_for(3),
        )
        .expect("seal");
        let a = probe(&vault, &unlock(b"p", &salt)).unwrap().unwrap();
        let b = probe_all(&vault, &unlock(b"p", &salt)).unwrap().unwrap();
        assert_eq!((a.slot, a.role), (b.slot, b.role));
        assert!(probe_all(&vault, &unlock(b"nope", &salt))
            .unwrap()
            .is_none());
    }

    /// The whole point of the Shufflecake-style structure: a full unlock attempt must
    /// not get more expensive as slots are added.
    #[test]
    fn unlock_cost_does_not_scale_with_slot_count() {
        // Expensive enough that a per-slot KDF would dominate plainly, cheap enough
        // for a unit test.
        let kdf = KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 2,
            p_cost: 1,
        };
        let salt = generate_vault_salt();
        let keying = Keying::new(&salt, kdf).expect("keying");

        // Time the WHOLE attempt, derivation included: that is what a user waits for,
        // and the property being asserted is that the KDF is paid once.
        let time_attempt = |slots: usize| {
            let vault = create_vault(slots).expect("vault");
            let start = std::time::Instant::now();
            let u = Unlocker::derive(b"passphrase", keying).expect("derive");
            // A non-matching passphrase does the maximum work: every slot is tried.
            probe_all(&vault, &u).expect("probe");
            start.elapsed()
        };

        let small = time_attempt(2);
        let large = time_attempt(32);
        // 16x the slots, but one Argon2id evaluation either way and 32 bytes of
        // keystream per rejected slot. A per-slot KDF would make this ~16x slower.
        // A per-slot KDF would make this ~16x. Three leaves room for a contended
        // CI runner without losing the signal.
        assert!(
            large < small * 3,
            "unlocking a 32-slot vault took {large:?} versus {small:?} for 2 slots; \
             per-slot KDF cost appears to have crept back in"
        );
    }

    /// Rejecting a slot must not decrypt the whole slot.
    ///
    /// Self-calibrating on purpose. The first version of this test asserted an absolute
    /// wall-clock ceiling of 5 ms, which held in release and failed in CI at 6.003 ms —
    /// because `cargo test` builds in debug by default, where the cipher is several
    /// times slower. An absolute bound cannot express a relative property across build
    /// profiles and machines, so this measures the cost of the thing being avoided (one
    /// full slot-body pass) in *this* build and compares against that.
    #[test]
    fn rejecting_a_slot_does_not_decrypt_the_whole_slot() {
        const SLOTS: usize = 64;
        // Negligible KDF, so what remains is per-slot work.
        let kdf = KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let salt = generate_vault_salt();
        let keying = Keying::new(&salt, kdf).expect("keying");
        let vault = create_vault(SLOTS).expect("vault");
        let u = Unlocker::derive(b"nope", keying).expect("derive");

        // Baseline: four full slot-body decryptions, which is what the naive
        // implementation did for every slot it rejected. Four rather than one so the
        // figure is above timer resolution, with a warm-up pass first.
        let key = u.slot_key(0);
        let nonce = [0u8; NONCE_LEN];
        let mut scratch = vec![0u8; SLOT_BODY_SIZE];
        apply_keystream(&key, &nonce, &mut scratch);
        let baseline_passes = 4;
        let start = std::time::Instant::now();
        for _ in 0..baseline_passes {
            apply_keystream(&key, &nonce, &mut scratch);
        }
        let four_full_passes = start.elapsed();

        let start = std::time::Instant::now();
        assert!(probe_all(&vault, &u).expect("probe").is_none());
        let probe = start.elapsed();

        // Decrypting whole slots would cost ~64 full passes. Allowing 8 leaves an 8x
        // margin against that while tolerating the per-slot HKDF and cipher setup.
        assert!(
            probe < four_full_passes * 2,
            "probing {SLOTS} slots took {probe:?}; {baseline_passes} full slot \
             decryptions took {four_full_passes:?}. Whole slots appear to be being \
             decrypted rather than just their preambles."
        );
    }

    #[test]
    fn an_unlocker_never_prints_key_material() {
        let salt = generate_vault_salt();
        let u = unlock(b"hunter2", &salt);
        let shown = format!("{u:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("redacted"), "{shown}");
    }

    #[test]
    fn slot_keys_differ_per_slot_and_per_passphrase() {
        let salt = generate_vault_salt();
        let a = unlock(b"one", &salt);
        let b = unlock(b"two", &salt);
        // Different slots under the same passphrase.
        assert_ne!(a.slot_key(0).as_ref(), a.slot_key(1).as_ref());
        // Same slot under different passphrases.
        assert_ne!(a.slot_key(0).as_ref(), b.slot_key(0).as_ref());
        // Deterministic.
        assert_eq!(
            a.slot_key(3).as_ref(),
            unlock(b"one", &salt).slot_key(3).as_ref()
        );
    }

    #[test]
    fn vault_salt_separates_otherwise_identical_vaults() {
        let mut v1 = create_vault(2).expect("v1");
        let mut v2 = create_vault(2).expect("v2");
        let s1 = generate_vault_salt();
        let s2 = generate_vault_salt();
        let header = fake_luks_header(4096);
        seal_slot(
            &mut v1,
            0,
            &unlock(b"same-pass", &s1),
            Role::Normal,
            &header,
            extent_for(0),
        )
        .expect("a");
        seal_slot(
            &mut v2,
            0,
            &unlock(b"same-pass", &s2),
            Role::Normal,
            &header,
            extent_for(0),
        )
        .expect("b");
        // The same passphrase must not open a different stick's slot.
        assert!(probe(&v1, &unlock(b"same-pass", &s2)).unwrap().is_none());
        assert!(probe(&v2, &unlock(b"same-pass", &s1)).unwrap().is_none());
    }

    #[test]
    fn rejects_bad_geometry_and_inputs() {
        let salt = generate_vault_salt();
        assert_eq!(slot_count(&[]), Err(VaultError::MisalignedVault(0)));
        assert_eq!(
            slot_count(&[0u8; 1234]),
            Err(VaultError::MisalignedVault(1234))
        );

        let mut vault = create_vault(1).expect("vault");
        assert_eq!(
            seal_slot(
                &mut vault,
                1,
                &unlock(b"p", &salt),
                Role::Normal,
                &[1],
                extent_for(1)
            ),
            Err(VaultError::SlotOutOfRange {
                index: 1,
                slot_count: 1
            })
        );
        assert_eq!(
            seal_slot(
                &mut vault,
                0,
                &unlock(b"p", &salt),
                Role::Normal,
                &[],
                extent_for(0)
            ),
            Err(VaultError::EmptyHeader)
        );
        assert_eq!(
            seal_slot(
                &mut vault,
                0,
                &unlock(b"p", &salt),
                Role::Normal,
                &vec![0u8; MAX_HEADER_LEN + 1],
                extent_for(0)
            ),
            Err(VaultError::HeaderTooLarge(MAX_HEADER_LEN + 1))
        );
        assert_eq!(
            Unlocker::derive(b"", keying(&salt)).err(),
            Some(VaultError::EmptyPassphrase)
        );
        assert_eq!(
            Keying::new(&[0u8; 8], fast_kdf()).err(),
            Some(VaultError::BadSaltLen(8))
        );
        assert!(create_vault(0).is_err());
    }

    #[test]
    fn each_slot_recovers_its_own_extent() {
        // The binding that stops us attaching a header to the wrong ciphertext.
        let salt = generate_vault_salt();
        let mut vault = create_vault(8).expect("vault");
        let header = fake_luks_header(4096);
        for (slot, pass) in [
            (0usize, b"a".as_slice()),
            (4, b"b".as_slice()),
            (7, b"c".as_slice()),
        ] {
            seal_slot(
                &mut vault,
                slot,
                &unlock(pass, &salt),
                Role::Normal,
                &header,
                extent_for(slot),
            )
            .expect("seal");
        }
        for (slot, pass) in [
            (0usize, b"a".as_slice()),
            (4, b"b".as_slice()),
            (7, b"c".as_slice()),
        ] {
            let got = probe(&vault, &unlock(pass, &salt)).unwrap().unwrap();
            assert_eq!(got.slot, slot);
            assert_eq!(
                got.extent,
                extent_for(slot),
                "slot {slot} recovered the wrong extent"
            );
        }
    }

    #[test]
    fn extents_validate_and_detect_overlap() {
        assert_eq!(DataExtent::new(0, 0), Err(VaultError::EmptyExtent));
        assert_eq!(
            DataExtent::new(u64::MAX, 2),
            Err(VaultError::ExtentOverflow {
                offset: u64::MAX,
                length: 2
            })
        );
        let a = DataExtent::new(0, 100).expect("a");
        let b = DataExtent::new(100, 100).expect("b");
        let c = DataExtent::new(99, 100).expect("c");
        assert!(
            !a.overlaps(&b),
            "adjacent extents must not count as overlapping"
        );
        assert!(!b.overlaps(&a));
        assert!(a.overlaps(&c));
        assert!(c.overlaps(&a));
        assert!(a.overlaps(&a));
    }

    #[test]
    fn role_bytes_round_trip() {
        for r in [Role::Normal, Role::Decoy, Role::Duress, Role::ReadOnly] {
            assert_eq!(Role::from_u8(r as u8).expect("known role"), r);
        }
        assert_eq!(Role::from_u8(9), Err(VaultError::UnknownRole(9)));
    }

    #[test]
    fn find_luks_magic_locates_both_headers() {
        let h = fake_luks_header(LUKS2_HEADER_SIZE);
        assert_eq!(find_luks_magic(&h), vec![0, 16384]);
        assert!(find_luks_magic(b"short").is_empty());
    }
}
