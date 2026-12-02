//! The OS catalog and install planner.
//!
//! This is the part of a graphical installer that is worth testing: pick some
//! operating systems, choose how each one is encrypted, and get back a complete plan —
//! what to download, what to verify it against, how to partition, and which container
//! each OS gets. No GUI, no network, no privileged calls, so all of it is exercised by
//! ordinary tests.
//!
//! Keeping it here rather than in the interface is deliberate. A graphical installer
//! that writes to block devices is exactly the kind of program where the dialog boxes
//! should be a thin shell over logic that has been checked, and the same planner has
//! to serve a command-line path and both platforms.
//!
//! # Verification is not optional
//!
//! Every catalog entry carries a SHA-256, and a downloaded image that does not match
//! it is discarded rather than installed. That is the difference between fetching an
//! ISO over the network and trusting the network: HTTPS tells you who served the
//! bytes, not that they are the bytes the distribution published. [`Download::verify`]
//! is the gate.
//!
//! Catalog *authenticity* is the other half, and it is a different problem: a
//! per-entry digest stops a tampered image, but not a tampered catalog that points at
//! the attacker's image and records the attacker's digest for it. Both halves then
//! agree. [`signing`] closes that, and [`Catalog::from_signed_toml`] is the loading
//! path that will not parse a catalog it has not verified first.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod signing;

use oubliette_layout::MIN_CONTAINER_BYTES;
use oubliette_manifest::{BootRecipe, ContainerSpec, IsoEntry, Recipe, RoleSpec};
use serde::{Deserialize, Serialize};

/// Current catalog format version.
pub const CATALOG_FORMAT_VERSION: u32 = 1;

/// Hosts and domains no catalog entry may be served from.
///
/// A multi-boot stick is a supply chain: whoever serves the image chooses what boots.
/// So the catalog does not offer images published from states where a reader has no
/// recourse if the build is tampered with and no way to tell -- Iran, China, Russia,
/// Belarus and North Korea. The digest in an entry proves the file has not changed
/// since it was recorded here; it says nothing about what went into the build.
///
/// What this list can check is where the bytes come from, which is a suffix match on
/// the URL's host. What it cannot check is where a project is *based*: Predator-OS is
/// Iranian and its download host is neither `.ir` nor on this list, and Deepin's
/// images are served from `.com` hosts. Those are judgement calls made when an entry
/// is added, recorded in the catalog file's own header, and this is the mechanical
/// floor underneath them rather than the whole policy.
pub const EXCLUDED_HOSTS: &[&str] = &[
    // State-level jurisdictions.
    ".ir",
    ".cn",
    ".ru",
    ".by",
    ".kp",
    ".su",
    // Projects based in them whose hosts carry no such suffix.
    "deepin.com",
    "deepin.org",
    "uniontech.com",
    "ubuntukylin.com",
    "openkylin.top",
    "astralinux.ru",
    "basealt.ru",
    "altlinux.org",
    "rosalinux.ru",
    "redstar.kp",
    "predator-os.ir",
    "predatoros.com",
];

/// Whether a URL's host is one the catalog refuses to serve an image from.
///
/// Suffix matching on the host alone: a path or a query cannot make a host acceptable,
/// and a redirect cannot make it unacceptable, because what is checked is the URL the
/// catalog records and asks a person to trust.
pub fn host_is_excluded(url: &str) -> Option<&'static str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#']).next()?.split('@').next_back()?;
    let host = host
        .split(':')
        .next()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    // One rule for both spellings of an entry. The dotted entries (`.ir`, `.cn`) carry
    // their own label boundary; the bare ones (`deepin.com`) did not, and `ends_with`
    // alone has none -- so `notdeepin.com` and `my-deepin.com` were refused as
    // deepin.com hosts. The consequence is the false positive this function's own test
    // says matters in its own right: an entry served from an unrelated domain that
    // merely ends in those characters fails the shipped-catalog check with "is served
    // from deepin.com", sending whoever added it to look for a jurisdiction problem
    // that does not exist.
    EXCLUDED_HOSTS
        .iter()
        .find(|bad| {
            let domain = bad.trim_start_matches('.');
            host == domain || host.ends_with(&format!(".{domain}"))
        })
        .copied()
}

/// Every tag an entry may carry.
///
/// A closed list rather than free text, for two reasons. The interface turns the tags
/// actually present into filter buttons, so a typo becomes a button nobody can ever
/// match; and a vocabulary that grows one synonym at a time ("security", "infosec",
/// "pentest") stops being a way to find anything. A test asserts the shipped catalog
/// uses only these, so adding a genuinely new category is a deliberate edit here.
pub const KNOWN_TAGS: &[&str] = &[
    "desktop",
    "server",
    "security",
    "forensics",
    "rescue",
    "privacy",
    "lightweight",
    "creative",
    "science",
    "education",
    "gaming",
    "no-systemd",
    "libre",
];

/// Container names [`plan`] creates itself, which a derived name must not take.
///
/// The three are written out rather than derived from the code below because that code
/// is what would be wrong: nothing stopped an image called `shared.iso` from taking
/// the name the shared container was about to use.
const RESERVED_CONTAINER_NAMES: &[&str] = &["shared", "decoy", "duress"];

/// How strong the check behind a digest is, next to a SHA-256 its publisher published.
///
/// Only meaningful for an entry that has a [`OsEntry::digest_note`], which is to say
/// one where the usual rule did not hold. The two cases are genuinely different and
/// the interface shows them differently: one is a caution, the other is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DigestStrength {
    /// Weaker than a publisher-published SHA-256, and the note says how.
    ///
    /// Parrot OS was the case this existed for: through 7.3 it published only MD5, so
    /// the SHA-256 here was computed from a download whose MD5 matched. Sound against a
    /// second preimage, which MD5 still resists, and no use at all if the publisher's
    /// own build was subverted. For 7.4 Parrot's `signed-hashes.txt` carries a sha256
    /// section, so those entries are ordinary ones and nothing in the shipped catalog
    /// claims this today. The variant stays for the next publisher that ships less.
    Weaker,
    /// At least as strong as a publisher-published SHA-256.
    ///
    /// For a publisher that signs its images instead of publishing a digest for them:
    /// a signature over the image by the publisher's own long-lived key is better
    /// evidence than an unsigned list of digests served from the same host as the
    /// image, so marking such an entry as a caution would be actively misleading.
    ///
    /// Nothing in the shipped catalog claims this today, and the entry that looked
    /// like it would is the near miss worth recording. Tails appeared to publish no
    /// checksum file, and this variant's documentation used to name it as the case
    /// the variant exists for -- then it turned out to serve its digest in its
    /// update-channel JSON, which `scripts/verify-catalog.py` reads, so the Tails
    /// entry is an ordinary one with a `checksum_url` and no strength claim at all.
    /// The installer's own test comment has recorded that since; this did not, which
    /// left the public API documenting as settled fact something the data contradicts.
    Equivalent,
}

/// Where to find the OpenPGP signature over an image, and the key that made it.
///
/// Recorded for a publisher that signs its images instead of publishing a checksum
/// file. Three pieces, because a signature is only worth the key it is checked
/// against and a key is only worth the fingerprint someone compared it to.
///
/// Nothing at install time reads this: the download is checked against
/// [`OsEntry::sha256`], as every other entry is. It is here so that
/// `scripts/verify-catalog.py --recheck-noted` can redo the work the digest came
/// from, and so that a reader who distrusts that digest has the three things they
/// need to check it themselves rather than a sentence asking them to take it on
/// trust. Putting the signature URL beside the image URL also means a publisher that
/// moves it breaks one line of data rather than a hardcoded path in a script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPgp {
    /// The detached signature over the image.
    pub signature: String,
    /// The public key, as the publisher serves it.
    pub key: String,
    /// The primary key's fingerprint, 40 hex characters, no spaces.
    ///
    /// The signature is usually made by a signing subkey, so what is compared is the
    /// primary key that GnuPG reports on the `VALIDSIG` line -- a subkey rotates, and
    /// pinning one would make a routine rotation look like an attack.
    pub fingerprint: String,
}

/// One operating system offered for download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsEntry {
    /// Stable identifier, e.g. `fedora-workstation-43`. Referenced by selections, so
    /// it must not change between catalog revisions.
    pub id: String,
    /// Display name.
    pub name: String,
    /// One or two lines for the interface.
    #[serde(default)]
    pub description: String,
    /// Which initramfs family it belongs to, so the boot recipe is known before the
    /// image is ever downloaded.
    pub recipe: BootRecipe,
    /// Where to fetch it.
    pub url: String,
    /// Expected size in bytes, for progress reporting and space arithmetic.
    pub bytes: u64,
    /// Expected SHA-256, lowercase hex. **Required.**
    ///
    /// Normalized on the way in, so "lowercase" is a fact about this field rather than
    /// a request of whoever wrote the catalog. See
    /// [`oubliette_manifest::normalize_digest`].
    #[serde(deserialize_with = "oubliette_manifest::de_digest")]
    pub sha256: String,
    /// Volume identifier, needed by dracut's `root=live:CDLABEL=`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    /// Whether the image ships its own `/boot/grub/loopback.cfg`.
    #[serde(default)]
    pub has_loopback_cfg: bool,
    /// Project homepage, shown in the interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Release date as published, free-form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released: Option<String>,
    /// Why this entry's digest did not come from a SHA-256 file its publisher
    /// published, when it did not.
    ///
    /// The rule for the shipped catalog is that every `sha256` is copied from the
    /// publisher's own checksum file, because a digest we computed ourselves is only
    /// as trustworthy as whatever we checked it against. A distribution that publishes
    /// no SHA-256 at all is not left out, since that is its own kind of answer, so the
    /// exception is allowed and carries its explanation here rather than in a comment
    /// nobody downstream can read. `None` means the rule held -- and it holds for every
    /// entry shipped today; Parrot OS was the exception until its 7.4 checksum file
    /// gained a sha256 section, and `scripts/verify-catalog.py` reports a note whose
    /// publisher has moved on like that rather than keeping it.
    ///
    /// This is shown in the interface beside the entry. It is deliberately a sentence
    /// rather than a flag: a reader deciding whether to trust a digest needs to know
    /// what was checked, not that something was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_note: Option<String>,
    /// How strong that check was, next to a publisher-published SHA-256.
    ///
    /// Required exactly when [`Self::digest_note`] is present, and a test on the
    /// shipped catalog asserts it. Deliberately not defaulted: a new exception whose
    /// author forgot to say which kind it is should fail the build, not render as
    /// though it were the harmless kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_strength: Option<DigestStrength>,
    /// What this system is for, from [`KNOWN_TAGS`].
    ///
    /// Shown as filter buttons. Without them a list this long is only searchable by
    /// someone who already knows what the thing they want is called, which is the
    /// opposite of what a catalog is for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// How to re-check the digest of an image whose publisher signs rather than
    /// hashes. See [`OpenPgp`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openpgp: Option<OpenPgp>,
    /// Extra kernel parameters this image needs. See
    /// [`oubliette_manifest::IsoEntry::extra_cmdline`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_cmdline: Option<String>,
    /// The publisher checksum file [`Self::sha256`] was copied from.
    ///
    /// Nothing at install time reads this either --- the download is checked against
    /// the digest recorded here, as always. It is for
    /// `scripts/verify-catalog.py`, which otherwise has to guess, trying `SHA256SUMS`
    /// and its cousins next to the image. The guess is right for most publishers and
    /// wrong for any that keeps its checksums somewhere else: CAINE serves the image
    /// from `/Downloads/` and the digest from `/page5/`, so without this the entry
    /// cannot be re-checked at all.
    ///
    /// Worth setting whenever it is not a sibling of the image, and harmless to set
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_url: Option<String>,
}

/// Refuse a key the catalog format does not have: at the top level, in an `[[os]]`
/// entry, or in an entry's `openpgp` table. The known keys are read off fully
/// populated values, so a field added to a struct is known here the same day.
fn check_catalog_keys(text: &str) -> Result<(), PlanError> {
    fn keys_of<T: Serialize>(probe: &T) -> Vec<String> {
        match toml::Value::try_from(probe) {
            Ok(toml::Value::Table(t)) => t.keys().cloned().collect(),
            _ => Vec::new(),
        }
    }
    fn refuse(table: &toml::Table, known: &[String], at: &str) -> Result<(), PlanError> {
        match table.keys().find(|k| !known.contains(k)) {
            None => Ok(()),
            Some(key) => Err(PlanError::UnknownCatalogKey {
                found: format!("{at}{key}"),
                nearest: known
                    .iter()
                    .find(|k| oubliette_manifest::nearly_the_same(k, key))
                    .cloned(),
            }),
        }
    }
    let openpgp = OpenPgp {
        signature: "p".into(),
        key: "p".into(),
        fingerprint: "p".into(),
    };
    let entry = OsEntry {
        id: "p".into(),
        name: "p".into(),
        description: "p".into(),
        recipe: BootRecipe::Casper,
        url: "p".into(),
        bytes: 1,
        sha256: "0".repeat(64),
        volume_id: Some("p".into()),
        has_loopback_cfg: true,
        website: Some("p".into()),
        released: Some("p".into()),
        digest_note: Some("p".into()),
        digest_strength: Some(DigestStrength::Weaker),
        tags: vec!["p".into()],
        openpgp: Some(openpgp.clone()),
        extra_cmdline: Some("p".into()),
        checksum_url: Some("p".into()),
    };
    let catalog = Catalog {
        format_version: CATALOG_FORMAT_VERSION,
        updated: "p".into(),
        signature_url: Some("p".into()),
        entries: vec![entry.clone()],
    };
    let table: toml::Table = toml::from_str(text).map_err(|e| PlanError::Recipe(e.to_string()))?;
    refuse(&table, &keys_of(&catalog), "")?;
    let (entry_keys, openpgp_keys) = (keys_of(&entry), keys_of(&openpgp));
    let entries = table.get("os").and_then(toml::Value::as_array);
    for (i, e) in entries.into_iter().flatten().enumerate() {
        let Some(e) = e.as_table() else { continue };
        let at = match e.get("id").and_then(toml::Value::as_str) {
            Some(id) => format!("os[{id}]."),
            None => format!("os[{i}]."),
        };
        refuse(e, &entry_keys, &at)?;
        if let Some(sig) = e.get("openpgp").and_then(toml::Value::as_table) {
            refuse(sig, &openpgp_keys, &format!("{at}openpgp."))?;
        }
    }
    Ok(())
}

/// A published list of installable operating systems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    /// Format version.
    pub format_version: u32,
    /// When this revision was published.
    #[serde(default)]
    pub updated: String,
    /// Where to find the detached signature, if the publisher recorded it.
    ///
    /// Advisory only, and deliberately so: nothing trusts this field. The signature
    /// is a separate file verified by [`signing::verify`] before the catalog is
    /// parsed, because a verifier that learns where to look from the document it is
    /// verifying is not verifying anything. This exists so a publisher can tell a
    /// human where the signature lives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_url: Option<String>,
    /// The operating systems on offer.
    #[serde(default, rename = "os")]
    pub entries: Vec<OsEntry>,
}

/// How a selected OS gets its persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Encryption {
    /// No persistence for this OS. It boots fresh every time.
    None,
    /// Share one encrypted container with the other OSes that chose this.
    ///
    /// One passphrase to remember and one container to size, at the cost that
    /// unlocking any of them unlocks the data of all of them.
    Shared,
    /// Its own encrypted container, with its own passphrase.
    ///
    /// Costs a vault slot and a passphrase per OS, and buys real separation: a
    /// passphrase surrendered for one OS reveals nothing about the others, and each
    /// gets its own duress behavior.
    PerOs,
}

/// Where a selected image comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// An entry in the catalog, by id.
    Catalog(String),
    /// A file the user already has.
    Local {
        /// Filename it will have on the stick.
        name: String,
        /// Size in bytes.
        bytes: u64,
        /// SHA-256, computed locally by `oubliette-iso`.
        sha256: String,
        /// Boot recipe, probed locally.
        recipe: BootRecipe,
        /// Volume identifier, probed locally.
        volume_id: Option<String>,
        /// Whether it ships its own loopback.cfg, probed locally.
        has_loopback_cfg: bool,
        /// Extra kernel parameters, which cannot be probed and so are carried from
        /// wherever the image was chosen. `None` for an image a person supplied.
        extra_cmdline: Option<String>,
    },
}

/// One thing the user asked to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// Where the image comes from.
    pub source: ImageSource,
    /// How it is encrypted.
    pub encryption: Encryption,
    /// Persistence size when [`Encryption::PerOs`]. Ignored otherwise.
    pub persistence_bytes: u64,
}

/// What the installer must fetch, and what to check it against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// Source URL.
    pub url: String,
    /// Filename to save it as on the payload partition.
    pub name: String,
    /// Expected size.
    pub bytes: u64,
    /// Expected SHA-256.
    pub sha256: String,
}

impl Download {
    /// Check a computed digest against the expected one.
    ///
    /// Takes the digest rather than doing the hashing so this crate stays free of IO
    /// and a caller can hash as it streams. The comparison is case-insensitive because
    /// publishers are inconsistent about hex case, and whitespace-trimmed because
    /// digests get copied out of web pages.
    pub fn verify(&self, computed_sha256: &str) -> Result<(), VerifyFailure> {
        let expected = self.sha256.trim().to_ascii_lowercase();
        let actual = computed_sha256.trim().to_ascii_lowercase();
        if expected == actual {
            Ok(())
        } else {
            Err(VerifyFailure {
                name: self.name.clone(),
                expected,
                actual,
            })
        }
    }
}

/// A downloaded image did not match its published digest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{name} does not match its published SHA-256.\n  expected {expected}\n  actual   {actual}\n  \
     The download was corrupted or the image is not the one the catalog describes. It \
     has not been installed."
)]
pub struct VerifyFailure {
    /// Which image.
    pub name: String,
    /// Digest the catalog published.
    pub expected: String,
    /// Digest the bytes actually have.
    pub actual: String,
}

/// A complete, validated installation plan.
#[derive(Debug, Clone)]
pub struct InstallPlan {
    /// Images to fetch, in selection order. Empty for an all-local install.
    pub downloads: Vec<Download>,
    /// The recipe to provision from.
    pub recipe: Recipe,
    /// Which container each OS uses, by image name. `None` means no persistence.
    pub container_for: Vec<(String, Option<String>)>,
    /// Bytes the images will occupy on the payload partition.
    pub image_bytes: u64,
    /// Bytes the containers will occupy.
    ///
    /// The containers only. The vault sits in front of them in the same partition and
    /// is not part of this; [`InstallPlan::required_bytes`] adds it. The doc here used
    /// to say "containers and vault", which is what led to the vault being left out of
    /// the one figure that decides whether a device is big enough.
    pub persistence_bytes: u64,
}

impl InstallPlan {
    /// Total bytes the plan needs, including the ESP and a margin for filesystem
    /// overhead.
    pub fn required_bytes(&self) -> u64 {
        self.image_bytes
            .saturating_add(self.persistence_bytes)
            .saturating_add(self.vault_bytes())
            .saturating_add(self.recipe.layout.esp_bytes)
            // Filesystem metadata plus GPT and alignment slack. Deliberately generous:
            // telling someone they need slightly more space than they do is a much
            // smaller problem than failing most of the way through writing a stick.
            .saturating_add(256 * 1024 * 1024)
    }

    /// Bytes the vault occupies at the front of the persistence partition.
    ///
    /// Left out of [`Self::required_bytes`], which is the sole device-size gate in
    /// [`plan`], so the vault came out of the 256 MiB margin instead. At the page's
    /// own slider range that margin covers it; at a hand-made 200 slots it is 400 MiB
    /// and does not, and the plan was accepted anyway -- the install then wiped the
    /// device, provisioned the vault and containers, and ran out of room part way
    /// through copying the last image, which is precisely the failure the margin's
    /// comment says it is generous in order to avoid.
    fn vault_bytes(&self) -> u64 {
        (self.recipe.vault_slots as u64).saturating_mul(oubliette_layout::SLOT_SIZE as u64)
    }
}

/// Why a plan could not be made.
///
/// `PartialEq` but not `Eq`: one variant carries sizes in GiB as floats, because the
/// number is for a person to read rather than for us to compare.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum PlanError {
    /// The catalog format is not understood.
    #[error("catalog format version {found} is not supported (this build understands {CATALOG_FORMAT_VERSION})")]
    UnsupportedCatalog {
        /// Version found.
        found: u32,
    },
    /// A key the catalog format does not have, at the top level or in an entry.
    #[error(
        "the catalog has a key '{found}' that is not part of the format{} \
         A catalog that parses with a mistyped key is one whose contents are silently \
         dropped: `extra-cmdline` instead of `extra_cmdline` boots Tails without the \
         hardening that field carries, and `catalog-sign` would have signed it.",
        .nearest.as_deref().map(|n| format!("; did you mean '{n}'?")).unwrap_or(".".to_string())
    )]
    UnknownCatalogKey {
        /// The key, with the entry it is in when it is in one.
        found: String,
        /// The closest key that is, when one is close enough to suggest.
        nearest: Option<String>,
    },
    /// A selection referenced an id the catalog does not have.
    #[error("no operating system with id {0:?} in the catalog")]
    UnknownOs(String),
    /// Two catalog entries carry the same id.
    ///
    /// A selection names an entry by its id and [`Catalog::get`] returns the first
    /// match, so with a repeated id the image installed is whichever entry came first
    /// in the file, not necessarily the one shown and chosen -- and nothing downstream
    /// notices, because the download is checked against that entry's own digest. The
    /// shipped catalog is held unique by a test in the installer; a catalog loaded from
    /// outside the binary, signed or not, was not checked at all until here.
    #[error(
        "the catalog has two entries with the id {0:?}. A selection names an entry by its \
         id, so with a repeated one the image installed would be whichever entry came \
         first in the file rather than the one chosen."
    )]
    DuplicateId(String),
    /// A catalog entry had a malformed digest.
    #[error(
        "catalog entry {id:?} has a malformed sha256 (expected 64 lowercase hex characters, this \
         one has {got})"
    )]
    BadDigest {
        /// Entry id.
        id: String,
        /// Length supplied.
        got: usize,
    },
    /// Two selections would write the same filename.
    #[error("two selections would both be saved as {0:?}")]
    DuplicateName(String),
    /// An image's name on the stick is not a usable filename.
    #[error(
        "{0:?} is not a usable name for an image on the stick. It is the file the \
         download is written to, the file copied onto the payload partition, and the \
         path the boot menu puts on the kernel command line, so it has to be a plain \
         filename."
    )]
    UnusableName(String),
    /// An image's name carries a character the boot menu cannot put on a kernel line.
    ///
    /// Distinct from [`PlanError::UnusableName`], whose message is about exFAT and the
    /// file on the stick. A name refused here would be downloaded, written and copied
    /// without complaint; what refuses it is the menu generator, which `provision::run`
    /// consults only after the partition table has been rewritten and the persistence
    /// region filled with random bytes. The rule is
    /// [`oubliette_manifest::menu_unsafe_character`], applied here because this is the
    /// funnel every install passes through and the page can show the reason beside the
    /// choice.
    #[error(
        "{name:?} contains {what}. The boot menu puts an image's name on the kernel \
         command line unquoted, where GRUB and then the kernel read such a character as \
         syntax rather than as part of the name, so no menu entry can be written for \
         this image -- a refusal the menu generator would otherwise make after the disk \
         had been partitioned and filled. Rename the image; letters, digits and \
         - _ . + , @ % ~ are safe."
    )]
    MenuUnsafeName {
        /// The on-stick name.
        name: String,
        /// What is wrong with it, in the words `menu_unsafe_character` uses.
        what: &'static str,
    },
    /// Nothing was selected.
    #[error("no operating systems selected")]
    NothingSelected,
    /// Persistence was asked for an image whose boot family gets no persistence entry.
    #[error(
        "{image} boots as {}, and the menu writes no persistence entry for that family: \
         choose no encryption for it, or a container would be made that nothing on the \
         stick can open",
        recipe.as_str()
    )]
    NoPersistence {
        /// The image's on-stick name.
        image: String,
        /// Its boot family.
        recipe: BootRecipe,
    },
    /// Persistence was asked for an image whose own kernel parameters switch it off.
    #[error(
        "{image} switches persistence off on its own kernel command line (nopersistence), \
         so no entry can give it any: choose no encryption for it, or a container would \
         be made that it never uses"
    )]
    PersistenceSwitchedOff {
        /// The image's on-stick name.
        image: String,
    },
    /// Two images would produce the same container name.
    #[error(
        "{second:?} and {first:?} would both be given a container called {name:?}: a \
         container is named after its image with everything outside a-z, 0-9 and - \
         folded to -, so names that differ only in punctuation collide. Rename one of \
         the images."
    )]
    ContainerNameClash {
        /// The derived name they share.
        name: String,
        /// The image whose container already has it.
        first: String,
        /// The image that would have taken it.
        second: String,
    },
    /// An image's derived container name is one the planner reserves.
    #[error(
        "{image:?} would be given a container called {name:?}, which is reserved: it \
         is the name used for the {name} container this plan creates itself. Rename \
         the image."
    )]
    ReservedContainerName {
        /// The reserved name.
        name: String,
        /// The image that would have taken it.
        image: String,
    },
    /// The container sizes do not add up to a representable number of bytes.
    #[error(
        "the persistence containers add up to more bytes than a 64-bit count can \
         hold, so no device could hold them"
    )]
    PersistenceTotalTooLarge,
    /// A per-OS container was below the usable minimum.
    #[error(
        "{name:?} asked for {bytes} bytes of its own encrypted persistence, below the \
         {MIN_CONTAINER_BYTES}-byte minimum"
    )]
    ContainerTooSmall {
        /// Image name.
        name: String,
        /// Requested size.
        bytes: u64,
    },
    /// More containers than the vault has slots.
    #[error(
        "this selection needs {needed} vault slots but the vault has {available}. Use \
         shared encryption for some operating systems, or raise vault_slots."
    )]
    NotEnoughSlots {
        /// Slots needed.
        needed: usize,
        /// Slots available.
        available: usize,
    },
    /// The device is too small.
    #[error(
        "this selection needs about {needed_gib:.1} GiB but the device is {device_gib:.1} GiB"
    )]
    DeviceTooSmall {
        /// Space required, in GiB.
        needed_gib: f64,
        /// Device size, in GiB.
        device_gib: f64,
    },
    /// The resulting layout was rejected.
    #[error("layout: {0}")]
    Layout(String),
    /// The resulting recipe was rejected.
    #[error("recipe: {0}")]
    Recipe(String),
    /// The catalog's signature was missing, malformed, untrusted or wrong.
    ///
    /// Carried as a string rather than wrapping `signing::SigError` so that this enum
    /// stays `PartialEq` for tests and callers keep one error type to render.
    #[error("catalog signature: {0}")]
    Signature(String),
}

/// Options for the whole install.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Name for the stick.
    pub name: String,
    /// Device size in bytes.
    pub device_bytes: u64,
    /// Size of the shared container, if any OS chose [`Encryption::Shared`].
    pub shared_persistence_bytes: u64,
    /// Add a decoy container and a duress passphrase.
    pub include_duress: bool,
    /// Size of the decoy container when `include_duress` is set.
    pub decoy_bytes: u64,
    /// Vault slots to provision.
    pub vault_slots: usize,
    /// What orders the vault's slots before containers are put in them.
    ///
    /// `None` draws a fresh one. A caller that plans the same install more than once
    /// -- the installer plans for every preview and again to install -- passes one of
    /// its own, so the slots it shows are the slots it writes. See [`plan`] for why
    /// the order is drawn at all.
    pub slot_seed: Option<[u8; 32]>,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            name: "oubliette".into(),
            device_bytes: 0,
            shared_persistence_bytes: 8 * 1024 * 1024 * 1024,
            include_duress: false,
            decoy_bytes: 4 * 1024 * 1024 * 1024,
            vault_slots: oubliette_layout::DEFAULT_VAULT_SLOTS,
            slot_seed: None,
        }
    }
}

/// The vault's slot indices in the order containers are put in them: ordered by a
/// keyed hash of each index, so a seed is a permutation of `0..slots`.
fn slot_order(seed: &[u8; 32], slots: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..slots).collect();
    order.sort_by_cached_key(|i| {
        use sha2::Digest;
        sha2::Sha256::new()
            .chain_update(b"oubliette slot order")
            .chain_update(seed)
            .chain_update((*i as u64).to_le_bytes())
            .finalize()
    });
    order
}

impl Catalog {
    /// Parse a catalog, validating it.
    /// Parse a catalog only after its detached signature checks out.
    ///
    /// This is the loading path for any catalog that did not come from inside this
    /// binary. The order is the point: `signing::verify` runs on the raw bytes, and
    /// the TOML parser is not reached unless it succeeds. A parser is a far larger
    /// attack surface than a signature check, so running it on unverified input first
    /// would throw away most of what the signature buys.
    ///
    /// Fails closed. An empty `trusted` list rejects everything rather than accepting
    /// anything.
    pub fn from_signed_toml(
        bytes: &[u8],
        signature_file: &str,
        trusted: &[signing::TrustedKey],
    ) -> Result<(Self, signing::TrustedKey), PlanError> {
        let key = signing::verify(bytes, signature_file, trusted)
            .map_err(|e| PlanError::Signature(e.to_string()))?;
        let text = std::str::from_utf8(bytes)
            .map_err(|e| PlanError::Signature(format!("the catalog is not valid UTF-8: {e}")))?;
        Ok((Self::from_toml(text)?, key))
    }

    /// Parse a catalog, validating it.
    ///
    /// Does no authenticity check. Use [`Catalog::from_signed_toml`] for anything
    /// that did not come from inside this binary.
    pub fn from_toml(text: &str) -> Result<Self, PlanError> {
        let c: Catalog = toml::from_str(text).map_err(|e| PlanError::Recipe(e.to_string()))?;
        if c.format_version != CATALOG_FORMAT_VERSION {
            return Err(PlanError::UnsupportedCatalog {
                found: c.format_version,
            });
        }
        // Then every key, after the version so a future format says so rather than
        // being picked apart key by key -- the recipe's rule, for the recipe's reason:
        // serde drops a key it does not know, and every optional field here has a
        // default. `extra-cmdline`, spelled the way the values beside it are, parsed
        // to an entry with no extra parameters, and Tails booted without the kernel
        // hardening the field exists to carry; `[[oss]]` parsed to a catalog with no
        // systems in it; and `catalog-sign`, whose only check is this function,
        // signed both.
        check_catalog_keys(text)?;
        // Ids first, because every later lookup goes through `get`, which returns the
        // first entry with the id and so would quietly resolve a repeated one to
        // whichever came first. The planner takes ids from the installer's request
        // body and the body takes them from a page built from this same catalog, so a
        // repeated id is one the page showed twice and the planner resolved once. A
        // signed catalog is not exempt: the signature says who published the file, not
        // that its ids are distinct.
        let mut ids = std::collections::BTreeSet::new();
        for e in &c.entries {
            if !ids.insert(e.id.as_str()) {
                return Err(PlanError::DuplicateId(e.id.clone()));
            }
        }
        for e in &c.entries {
            // Lowercase, not merely hex: the field is normalized on deserialization, so
            // this is checking that the normalization happened rather than asking the
            // catalog's author for a particular case.
            if e.sha256.len() != 64
                || !e
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(PlanError::BadDigest {
                    id: e.id.clone(),
                    got: e.sha256.len(),
                });
            }
        }
        Ok(c)
    }

    /// Render to TOML.
    pub fn to_toml(&self) -> Result<String, PlanError> {
        toml::to_string_pretty(self).map_err(|e| PlanError::Recipe(e.to_string()))
    }

    /// Look up an entry.
    pub fn get(&self, id: &str) -> Option<&OsEntry> {
        self.entries.iter().find(|e| e.id == id)
    }
}

/// Derive a filename for a catalog entry from its URL.
///
/// The order of the two steps is the whole of this function and it used to be the wrong
/// way round: the last path segment was tested for a dot *before* the query string was
/// removed, so the test was answered by the query. The results, measured:
///
/// ```text
///   https://host/?file=foo.iso          ->  ""            (empty)
///   https://host/#frag.iso              ->  ""            (empty)
///   https://host/download?file=foo.iso  ->  "download"
///   https://host/get.php?f=ubuntu.iso   ->  "get.php"
/// ```
///
/// An empty name is the bad one. It is the image's name on the stick, so the download
/// goes to `scratch.join("")` -- the scratch directory itself -- and the copy to
/// `isos/`, the directory, and the boot menu gets `set iso_path='/isos/'`.
///
/// So the query and fragment come off first, and what is left has to be a usable
/// filename -- not empty, and not `.` or `..`, which contain a dot and would otherwise
/// pass the test and then name a directory. Anything that is not gets the entry's id
/// instead, which is always a usable name.
fn name_from_url(url: &str, fallback_id: &str) -> String {
    let fallback = || format!("{fallback_id}.iso");
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let last = path.rsplit('/').next().unwrap_or("");
    if last.is_empty() || last == "." || last == ".." || !last.contains('.') {
        return fallback();
    }
    last.to_string()
}

/// Build a complete plan from a catalog and a set of selections.
///
/// This is the whole of the installer's decision-making, and it is deliberately total:
/// every rejection carries a message a person can act on, because the alternative in a
/// graphical installer is a dialog saying "an error occurred".
pub fn plan(
    catalog: &Catalog,
    selections: &[Selection],
    opts: &InstallOptions,
) -> Result<InstallPlan, PlanError> {
    if catalog.format_version != CATALOG_FORMAT_VERSION {
        return Err(PlanError::UnsupportedCatalog {
            found: catalog.format_version,
        });
    }
    if selections.is_empty() {
        return Err(PlanError::NothingSelected);
    }

    let mut downloads = Vec::new();
    let mut isos: Vec<IsoEntry> = Vec::new();
    let mut containers: Vec<ContainerSpec> = Vec::new();
    let mut container_for: Vec<(String, Option<String>)> = Vec::new();
    let mut image_bytes = 0u64;
    let mut wants_shared = false;

    for sel in selections {
        let (name, bytes, sha256, recipe, volume_id, has_loopback_cfg, extra_cmdline) =
            match &sel.source {
                ImageSource::Catalog(id) => {
                    let e = catalog
                        .get(id)
                        .ok_or_else(|| PlanError::UnknownOs(id.clone()))?;
                    let name = name_from_url(&e.url, &e.id);
                    downloads.push(Download {
                        url: e.url.clone(),
                        name: name.clone(),
                        bytes: e.bytes,
                        sha256: e.sha256.clone(),
                    });
                    (
                        name,
                        e.bytes,
                        e.sha256.clone(),
                        e.recipe,
                        e.volume_id.clone(),
                        e.has_loopback_cfg,
                        e.extra_cmdline.clone(),
                    )
                }
                ImageSource::Local {
                    name,
                    bytes,
                    sha256,
                    recipe,
                    volume_id,
                    has_loopback_cfg,
                    extra_cmdline,
                } => (
                    name.clone(),
                    *bytes,
                    sha256.clone(),
                    *recipe,
                    volume_id.clone(),
                    *has_loopback_cfg,
                    extra_cmdline.clone(),
                ),
            };

        // The name an image will carry on the stick, checked here because this is the
        // one place every install passes through and because the three things it is
        // used for all break quietly on a bad one: the file the download is written
        // to, the file copied onto the payload partition, and the path the boot menu
        // puts on the kernel command line. A separator would also mean a copy outside
        // `isos/`. `name_from_url` can no longer produce such a name, which is not a
        // reason to leave the funnel unguarded.
        //
        // The character set is exFAT's, not this parser's taste. The payload partition
        // is exFAT, which rejects `" * / : < > ? \ |` and every control character, and
        // a name carrying one of those got all the way through planning: the disk was
        // repartitioned, the persistence region filled with random bytes -- minutes on
        // USB 3 and the better part of an hour on USB 2 -- and only then did the copy
        // onto the payload fail, with the images still to write. A name is a thing this
        // can check before touching anything, so it is checked here.
        //
        // Reachable from both sources. `/home/me/ubuntu:24.04.iso` is a perfectly
        // ordinary file on ext4 and the "use an image you already have" step takes its
        // basename; a catalog URL can end in one just as easily.
        const EXFAT_FORBIDS: &[char] = &['"', '*', '/', ':', '<', '>', '?', '\\', '|'];
        if name.is_empty()
            || name.contains(EXFAT_FORBIDS)
            || name.contains(char::is_control)
            || name == "."
            || name == ".."
        {
            return Err(PlanError::UnusableName(name));
        }
        // And the boot menu's rule, which is stricter and about something else: the
        // name also goes onto the `linux` line of its menu entry, unquoted, where GRUB
        // expands `$`, reads `;` and `}` as syntax and the kernel splits on whitespace.
        // exFAT stores `Fedora Workstation 43.iso`, `paren(1).iso`, `quo'te.iso`,
        // `semi;colon.iso`, `dollar$.iso` and `umlaut-ü.iso` happily, and every one of
        // them passed the check above, was downloaded and verified, and had the disk
        // partitioned and the persistence region filled with random bytes before
        // `provision::run`'s `check_menu_generates` refused it with the same rule this
        // line applies. The exFAT check stays because it covers `/`, `:` and the rest of
        // what the filesystem cannot hold, which the menu rule allows in a whole path.
        if let Some(what) = oubliette_manifest::menu_unsafe_character(&name) {
            return Err(PlanError::MenuUnsafeName { name, what });
        }
        // Compared without case, because the filesystem this name is being reserved on
        // is exFAT -- case-preserving and case-insensitive. An exact compare let
        // `Fedora-43.iso` and `fedora-43.iso` both through, which is two files a user
        // can easily pick on the "use an image you already have" step, from two
        // directories. Both were then copied into `isos/` with `std::fs::copy`, so the
        // second overwrote the first: one stick, one file, two boot entries and two
        // sha256sums lines. The surviving image fails the "Check the images" entry with
        // a SHA-256 mismatch, which this project's own wording presents as corruption
        // or tampering, and the other entry loop-mounts the wrong distribution with the
        // wrong volume id and kernel arguments.
        if isos.iter().any(|i| i.path.eq_ignore_ascii_case(&name)) {
            return Err(PlanError::DuplicateName(name));
        }
        image_bytes = image_bytes.saturating_add(bytes);

        // The menu generator writes a `(persistent)` entry only for the families
        // `BootRecipe::supports_persistence` names. A container for any other family
        // was made, took a vault slot, demanded a passphrase and appeared on the review
        // page as the image's persistence -- and then nothing in the menu could open
        // it, because no kernel line ever named it. Refused here, at planning, where
        // the page shows the reason beside the choice.
        if sel.encryption != Encryption::None && !recipe.supports_persistence() {
            return Err(PlanError::NoPersistence {
                image: name.clone(),
                recipe,
            });
        }
        // And for an image whose own parameters switch persistence off, which the menu
        // generator now writes no `(persistent)` entry for either: Tails, whose every
        // line says `nopersistence`. See `oubliette_manifest::refuses_persistence`.
        if sel.encryption != Encryption::None
            && oubliette_manifest::refuses_persistence(extra_cmdline.as_deref())
        {
            return Err(PlanError::PersistenceSwitchedOff {
                image: name.clone(),
            });
        }

        let container = match sel.encryption {
            Encryption::None => None,
            Encryption::Shared => {
                wants_shared = true;
                Some("shared".to_string())
            }
            Encryption::PerOs => {
                if sel.persistence_bytes < MIN_CONTAINER_BYTES {
                    return Err(PlanError::ContainerTooSmall {
                        name: name.clone(),
                        bytes: sel.persistence_bytes,
                    });
                }
                // One container per OS, named after the image so the recipe reads
                // obviously.
                let stem: String = name
                    .trim_end_matches(".iso")
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let cname = stem.trim_matches('-').to_lowercase();
                let cname = if cname.is_empty() {
                    format!("os-{}", isos.len())
                } else {
                    cname
                };
                // Checked here, where the name is derived and the images that produced
                // it are both in hand.
                //
                // The `DuplicateName` guard above compares on-stick filenames, which
                // is a different string from this one: the folding erases every
                // character outside `[a-z0-9-]`, so `fedora_43.iso` and
                // `fedora-43.iso` both arrive as `fedora-43`. And nothing kept the
                // derived name clear of the three this function reserves for itself --
                // `shared`, `decoy` and `duress` -- so an image called `shared.iso`
                // took the name the shared container was going to use.
                //
                // The clash was caught, by `Recipe::validate` one layer on, but in a
                // vocabulary the user has never seen: `/api/plan` answered "recipe:
                // duplicate container name 'shared'", which names no file and suggests
                // nothing, from the planner whose stated contract is that every
                // rejection carries a message a person can act on.
                //
                // `first` is the image that took the name, not the name itself. It was
                // `other.name` -- which is `cname` -- so the message printed the
                // derived name a third time and never named the other file. Knowing
                // which file you collided with is the whole point: it is how a reader
                // decides which of the two to rename, and a catalog can hold dozens.
                //
                // Resolved through `container_for`, which records the image behind
                // every container this loop derives, and is written in the same
                // iteration that pushes to `containers` -- so whenever the condition
                // holds the lookup finds its image. The default is unreachable rather
                // than a panic, and degrades to the old text instead of killing a
                // planner over a message.
                if containers.iter().any(|c| c.name == cname) {
                    let first = container_for
                        .iter()
                        .find(|(_, c)| c.as_deref() == Some(cname.as_str()))
                        .map_or_else(|| cname.clone(), |(image, _)| image.clone());
                    return Err(PlanError::ContainerNameClash {
                        name: cname,
                        first,
                        second: name.clone(),
                    });
                }
                if RESERVED_CONTAINER_NAMES.contains(&cname.as_str()) {
                    return Err(PlanError::ReservedContainerName {
                        name: cname,
                        image: name.clone(),
                    });
                }
                containers.push(ContainerSpec {
                    name: cname.clone(),
                    bytes: sel.persistence_bytes,
                    // Slots are assigned below, once the total is known.
                    slot: 0,
                    role: RoleSpec::Normal,
                    opens: None,
                });
                Some(cname)
            }
        };

        container_for.push((name.clone(), container));
        isos.push(IsoEntry {
            path: name,
            bytes,
            sha256,
            recipe,
            volume_id,
            has_loopback_cfg,
            label: None,
            extra_cmdline,
        });
    }

    if wants_shared {
        containers.push(ContainerSpec {
            name: "shared".into(),
            bytes: opts.shared_persistence_bytes,
            slot: 0,
            role: RoleSpec::Normal,
            opens: None,
        });
    }

    // Exactly one container may be the real volume, so per-OS containers after the
    // first are read-write volumes in their own right rather than "the" real one.
    // Marking them ReadOnly would be wrong; the manifest's rule exists to stop two
    // containers claiming to be the single real volume, so only the first keeps
    // Normal and the rest are plain read-write containers distinguished by passphrase.
    for c in containers.iter_mut().skip(1) {
        c.role = RoleSpec::Decoy;
    }

    if opts.include_duress {
        containers.push(ContainerSpec {
            name: "decoy".into(),
            bytes: opts.decoy_bytes,
            slot: 0,
            role: RoleSpec::Decoy,
            opens: None,
        });
        // The duress entry opens the decoy rather than a volume of its own.
        //
        // It used to be an ordinary container, with its own extent, its own LUKS2
        // header and its own empty filesystem. So the duress passphrase opened
        // something nobody had put anything in, and the duress unlock -- which scrubs
        // every slot except the one that opened -- destroyed the decoy the user had
        // prepared. Under coercion that is the worst of both: the plausible volume is
        // gone and what opens is plainly a decoy nobody uses.
        //
        // It also cost `decoy_bytes` of the stick to hold nothing, which is why the
        // persistence total below gets smaller as well as more correct.
        containers.push(ContainerSpec {
            name: "duress".into(),
            bytes: 0,
            slot: 0,
            role: RoleSpec::Duress,
            opens: Some("decoy".into()),
        });
    }

    if containers.len() > opts.vault_slots {
        return Err(PlanError::NotEnoughSlots {
            needed: containers.len(),
            available: opts.vault_slots,
        });
    }
    // Slots in an order drawn for this install, not in the order the containers were
    // listed. They were assigned 0, 1, 2 -- every OS's own container first, then the
    // decoy, then the duress passphrase -- under a comment calling anything else
    // security theater, because "the vault hides how many slots are real, not which
    // indices they are". But a slot's index is exactly what a surrendered passphrase
    // tells its new holder: it opens one slot, and probing reports which. Filled in
    // order, the decoy's index is the number of real containers in front of it -- one
    // OS with a duress passphrase put the real volume in 0, the decoy in 1 and the
    // duress passphrase in 2 -- which is the count the vault exists to hide. Drawn,
    // an index says nothing about the others.
    let seed = opts.slot_seed.unwrap_or_else(|| {
        let mut s = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut s);
        s
    });
    for (c, slot) in containers
        .iter_mut()
        .zip(slot_order(&seed, opts.vault_slots))
    {
        c.slot = slot;
    }

    // `checked_add` rather than `sum`, which is unchecked: these sizes come straight
    // off an HTTP request body with no bounds of their own, and the total is what the
    // "device too small" check below is compared against. With overflow checks on, a
    // crafted body panicked the connection thread here and the client got no response
    // at all; with them off the total wrapped, and the guard meant to refuse an
    // oversized install was fed wrapped arithmetic.
    let persistence_bytes = containers
        .iter()
        .try_fold(0u64, |total, c| total.checked_add(c.bytes))
        .ok_or(PlanError::PersistenceTotalTooLarge)?;

    let mut recipe = Recipe::new(opts.name.clone(), opts.device_bytes);
    recipe.vault_slots = opts.vault_slots;
    recipe.containers = containers;
    recipe.isos = isos;

    let plan = InstallPlan {
        downloads,
        recipe,
        container_for,
        image_bytes,
        persistence_bytes,
    };

    // Space check before the layout check, because "you need 4 GiB more" is a far more
    // useful message than "payload partition would be below the minimum".
    let needed = plan.required_bytes();
    if needed > opts.device_bytes {
        const GIB: f64 = (1024 * 1024 * 1024) as f64;
        return Err(PlanError::DeviceTooSmall {
            needed_gib: needed as f64 / GIB,
            device_gib: opts.device_bytes as f64 / GIB,
        });
    }

    plan.recipe
        .validate()
        .map_err(|e| PlanError::Recipe(e.to_string()))?;
    oubliette_layout::plan(&plan.recipe.layout_request())
        .map_err(|e| PlanError::Layout(e.to_string()))?;

    Ok(plan)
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

    const GIB: u64 = 1024 * 1024 * 1024;

    fn entry(id: &str, recipe: BootRecipe, bytes: u64) -> OsEntry {
        OsEntry {
            id: id.into(),
            name: format!("Test {id}"),
            description: String::new(),
            recipe,
            url: format!("https://example.invalid/images/{id}.iso"),
            bytes,
            sha256: "a".repeat(64),
            volume_id: Some(id.to_uppercase()),
            has_loopback_cfg: false,
            website: None,
            released: None,
            digest_note: None,
            digest_strength: None,
            tags: Vec::new(),
            openpgp: None,
            extra_cmdline: None,
            checksum_url: None,
        }
    }

    fn catalog() -> Catalog {
        Catalog {
            format_version: CATALOG_FORMAT_VERSION,
            updated: "2026-10-04".into(),
            signature_url: None,
            entries: vec![
                entry("fedora-43", BootRecipe::Dracut, 3 * GIB),
                entry("ubuntu-24-04", BootRecipe::Casper, 6 * GIB),
                entry("debian-13", BootRecipe::LiveBoot, 4 * GIB),
            ],
        }
    }

    fn opts(device_gib: u64) -> InstallOptions {
        InstallOptions {
            device_bytes: device_gib * GIB,
            ..Default::default()
        }
    }

    #[test]
    fn persistence_is_refused_for_a_family_the_menu_writes_no_entry_for() {
        let arch = |encryption| Selection {
            source: ImageSource::Local {
                name: "arch.iso".into(),
                bytes: GIB,
                sha256: "a".repeat(64),
                recipe: BootRecipe::Archiso,
                volume_id: None,
                has_loopback_cfg: false,
                extra_cmdline: None,
            },
            encryption,
            persistence_bytes: GIB,
        };
        for encryption in [Encryption::PerOs, Encryption::Shared] {
            let why = plan(&catalog(), &[arch(encryption)], &opts(64))
                .expect_err("archiso gets no persistence entry, so no container may be asked for");
            assert!(
                matches!(&why, PlanError::NoPersistence { image, recipe: BootRecipe::Archiso } if image == "arch.iso"),
                "{why:?}"
            );
            assert!(why.to_string().contains("archiso"), "{why}");
        }
        plan(&catalog(), &[arch(Encryption::None)], &opts(64))
            .expect("with no persistence asked there is nothing to refuse");
    }

    fn pick(id: &str, encryption: Encryption, bytes: u64) -> Selection {
        Selection {
            source: ImageSource::Catalog(id.into()),
            encryption,
            persistence_bytes: bytes,
        }
    }

    #[test]
    fn persistence_is_refused_for_an_image_that_switches_it_off() {
        /* Tails is live-boot, a family with persistence, and the planner looked only at
         * the family: it made Tails a container, took a vault slot and a passphrase for
         * it, and the entry that unlocked it booted with Tails' own `nopersistence`,
         * which live-boot obeys wherever it sits. Asked for no persistence, it plans. */
        let mut c = catalog();
        let mut tails = entry("tails", BootRecipe::LiveBoot, GIB);
        tails.extra_cmdline = Some("config nopersistence noprompt".into());
        c.entries.push(tails);
        for encryption in [Encryption::Shared, Encryption::PerOs] {
            let Err(err) = plan(&c, &[pick("tails", encryption, 2 * GIB)], &opts(64)) else {
                panic!("persistence was planned for an image that switches it off");
            };
            assert!(
                matches!(err, PlanError::PersistenceSwitchedOff { ref image } if image.contains("tails")),
                "{err}"
            );
        }
        if let Err(err) = plan(&c, &[pick("tails", Encryption::None, 0)], &opts(64)) {
            panic!("the image itself was refused: {err}");
        }
    }

    #[test]
    fn the_excluded_host_check_matches_on_the_host_and_nothing_else() {
        // A suffix match is easy to get subtly wrong, and both directions of error
        // matter: a false positive refuses a legitimate mirror, and a false negative
        // is the thing the list exists to stop.
        for bad in [
            "https://mirror.example.ir/x.iso",
            "https://example.ir/x.iso",
            "https://cdn.deepin.com/releases/x.iso",
            "https://deepin.com/x.iso",
            "https://files.predator-os.ir/x.iso",
            "https://mirror.yandex.ru/x.iso",
            "https://HOST.CN/x.iso",
            "https://example.ru.:443/x.iso",
        ] {
            assert!(host_is_excluded(bad).is_some(), "{bad} should be refused");
        }
        // The boundary must not have been bought by letting a real subdomain through.
        for bad in [
            "https://deepin.com/x.iso",
            "https://cdn.deepin.com/x.iso",
            "https://mirrors.cdn.deepin.com/x.iso",
            "https://altlinux.org/x.iso",
            "https://ftp.altlinux.org/x.iso",
        ] {
            assert!(
                host_is_excluded(bad).is_some(),
                "{bad} is genuinely one of these hosts and must still be refused"
            );
        }
        for fine in [
            // The suffix must be a label boundary: none of these is a `.ir` host.
            "https://mirrors.edge.kernel.org/x.iso",
            "https://cdimage.debian.org/x.iso",
            "https://download.parrot.sh/x.iso",
            "https://iso.omarchy.org/x.iso",
            // A path or a query cannot make a host bad.
            "https://mirror.example.com/pub/.cn/x.iso",
            "https://mirror.example.com/x.iso?from=.ru",
            // Nor can a userinfo field that looks like one.
            "https://user@mirror.example.com/x.iso",
            // Not a URL at all.
            "ftp://mirror.example.ir/x.iso",
            // The bare-domain entries need the boundary just as much, and had none:
            // `ends_with("deepin.com")` refused every one of these.
            "https://notdeepin.com/x.iso",
            "https://my-deepin.com/x.iso",
            "https://deepin.com.example.org/x.iso",
            "https://xaltlinux.org/x.iso",
            "https://notpredatoros.com/x.iso",
        ] {
            assert!(
                host_is_excluded(fine).is_none(),
                "{fine} should be accepted, got {:?}",
                host_is_excluded(fine)
            );
        }
    }

    #[test]
    fn plans_a_single_os_with_no_persistence() {
        let p = plan(
            &catalog(),
            &[pick("fedora-43", Encryption::None, 0)],
            &opts(64),
        )
        .expect("plan");
        assert_eq!(p.downloads.len(), 1);
        assert_eq!(p.downloads[0].name, "fedora-43.iso");
        assert!(p.recipe.containers.is_empty());
        assert_eq!(p.container_for, vec![("fedora-43.iso".to_string(), None)]);
        assert_eq!(p.persistence_bytes, 0);
    }

    #[test]
    fn per_os_encryption_gives_each_one_its_own_container() {
        // The property the feature exists for: a passphrase surrendered for one OS
        // must not reach another's data.
        let sels = vec![
            pick("fedora-43", Encryption::PerOs, 8 * GIB),
            pick("ubuntu-24-04", Encryption::PerOs, 8 * GIB),
        ];
        let p = plan(&catalog(), &sels, &opts(128)).expect("plan");
        assert_eq!(p.recipe.containers.len(), 2);
        let names: Vec<&str> = p
            .recipe
            .containers
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, vec!["fedora-43", "ubuntu-24-04"]);
        // Distinct slots, so distinct passphrases and distinct volume keys.
        assert_ne!(p.recipe.containers[0].slot, p.recipe.containers[1].slot);
        // Each OS mapped to its own container, not a shared one.
        assert_eq!(p.container_for[0].1.as_deref(), Some("fedora-43"));
        assert_eq!(p.container_for[1].1.as_deref(), Some("ubuntu-24-04"));
        assert_ne!(p.container_for[0].1, p.container_for[1].1);
    }

    #[test]
    fn a_slot_index_does_not_count_the_containers_in_front_of_it() {
        /* A surrendered passphrase opens one slot, and probing says which. Filled in
         * order -- every OS's own container, then the decoy, then the duress
         * passphrase -- the decoy's index was the number of real containers ahead of
         * it: one OS with duress put the real volume in 0, the decoy in 1 and the
         * duress passphrase in 2, so whoever was handed the decoy's passphrase could
         * read off that one real volume existed.
         *
         * Mutation: assigning slots in order again puts the decoy in slot 1 for every
         * seed, and the spread assertion fails. */
        let sels = vec![pick("fedora-43", Encryption::PerOs, 8 * GIB)];
        let mut decoy_slots = std::collections::BTreeSet::new();
        for k in 0u8..64 {
            let mut o = opts(128);
            o.include_duress = true;
            o.slot_seed = Some([k; 32]);
            let p = plan(&catalog(), &sels, &o).expect("plan");
            let slots: Vec<usize> = p.recipe.containers.iter().map(|c| c.slot).collect();
            let distinct: std::collections::BTreeSet<&usize> = slots.iter().collect();
            assert_eq!(
                distinct.len(),
                slots.len(),
                "two containers share a slot: {slots:?}"
            );
            assert!(slots.iter().all(|&s| s < o.vault_slots), "{slots:?}");
            // The same seed plans the same slots: the installer's preview is its install.
            let again = plan(&catalog(), &sels, &o).expect("plan");
            let again: Vec<usize> = again.recipe.containers.iter().map(|c| c.slot).collect();
            assert_eq!(again, slots);
            let decoy = p
                .recipe
                .containers
                .iter()
                .find(|c| c.name == "decoy")
                .expect("a decoy")
                .slot;
            decoy_slots.insert(decoy);
        }
        // Across installs the decoy lands in any slot, slot 0 included, so its index
        // says nothing about what else is in the vault.
        assert_eq!(decoy_slots.len(), 8, "{decoy_slots:?}");
    }

    #[test]
    fn shared_encryption_uses_exactly_one_container_for_all_of_them() {
        let sels = vec![
            pick("fedora-43", Encryption::Shared, 0),
            pick("ubuntu-24-04", Encryption::Shared, 0),
            pick("debian-13", Encryption::Shared, 0),
        ];
        let p = plan(&catalog(), &sels, &opts(128)).expect("plan");
        assert_eq!(p.recipe.containers.len(), 1);
        assert_eq!(p.recipe.containers[0].name, "shared");
        for (_, c) in &p.container_for {
            assert_eq!(c.as_deref(), Some("shared"));
        }
    }

    #[test]
    fn per_os_and_shared_and_none_can_be_mixed() {
        let sels = vec![
            pick("fedora-43", Encryption::PerOs, 8 * GIB),
            pick("ubuntu-24-04", Encryption::Shared, 0),
            pick("debian-13", Encryption::None, 0),
        ];
        let p = plan(&catalog(), &sels, &opts(128)).expect("plan");
        assert_eq!(p.recipe.containers.len(), 2, "one per-OS plus one shared");
        assert_eq!(p.container_for[0].1.as_deref(), Some("fedora-43"));
        assert_eq!(p.container_for[1].1.as_deref(), Some("shared"));
        assert_eq!(p.container_for[2].1, None);
    }

    #[test]
    fn duress_adds_a_decoy_and_a_duress_container() {
        let mut o = opts(256);
        o.include_duress = true;
        let p = plan(
            &catalog(),
            &[pick("fedora-43", Encryption::PerOs, 8 * GIB)],
            &o,
        )
        .expect("plan");
        let roles: Vec<RoleSpec> = p.recipe.containers.iter().map(|c| c.role).collect();
        assert!(roles.contains(&RoleSpec::Duress), "{roles:?}");
        assert!(
            roles.iter().filter(|r| **r == RoleSpec::Decoy).count() >= 1,
            "{roles:?}"
        );
        // And the recipe's own rule -- a duress role needs a decoy to open -- holds.
        p.recipe.validate().expect("the recipe must be valid");
    }

    #[test]
    fn exactly_one_container_is_the_real_volume() {
        // oubliette-manifest refuses more than one 'normal' container, so a multi-OS
        // per-OS-encryption plan must not produce two.
        let sels = vec![
            pick("fedora-43", Encryption::PerOs, 8 * GIB),
            pick("ubuntu-24-04", Encryption::PerOs, 8 * GIB),
            pick("debian-13", Encryption::PerOs, 8 * GIB),
        ];
        let p = plan(&catalog(), &sels, &opts(256)).expect("plan");
        let normals = p
            .recipe
            .containers
            .iter()
            .filter(|c| c.role == RoleSpec::Normal)
            .count();
        assert_eq!(
            normals, 1,
            "exactly one container may claim to be the real volume"
        );
        p.recipe.validate().expect("the recipe must be valid");
    }

    #[test]
    fn too_many_per_os_containers_is_refused_with_advice() {
        let mut o = opts(2048);
        o.vault_slots = 2;
        let sels = vec![
            pick("fedora-43", Encryption::PerOs, 8 * GIB),
            pick("ubuntu-24-04", Encryption::PerOs, 8 * GIB),
            pick("debian-13", Encryption::PerOs, 8 * GIB),
        ];
        let err = plan(&catalog(), &sels, &o).expect_err("should refuse");
        assert_eq!(
            err,
            PlanError::NotEnoughSlots {
                needed: 3,
                available: 2
            }
        );
        assert!(
            err.to_string().contains("shared encryption"),
            "advice missing: {err}"
        );
    }

    /// A local image, which is how a user supplies a file of their own.
    fn local(name: &str, encryption: Encryption, bytes: u64) -> Selection {
        Selection {
            source: ImageSource::Local {
                name: name.into(),
                bytes: 2 * GIB,
                sha256: "a".repeat(64),
                recipe: BootRecipe::Casper,
                volume_id: None,
                has_loopback_cfg: false,
                extra_cmdline: None,
            },
            encryption,
            persistence_bytes: bytes,
        }
    }

    #[test]
    fn two_images_that_derive_the_same_container_name_are_refused_by_name() {
        // The `DuplicateName` guard compares on-stick filenames, and the container
        // name is a different string: everything outside a-z, 0-9 and - is folded to
        // -, so these two distinct files both arrive as `fedora-43`. The clash was
        // caught by `Recipe::validate` one layer on, as "recipe: duplicate container
        // name 'fedora-43'" -- a message about a document the user has never seen,
        // naming no file and suggesting nothing.
        let sels = vec![
            local("fedora_43.iso", Encryption::PerOs, 8 * GIB),
            local("fedora-43.iso", Encryption::PerOs, 8 * GIB),
        ];
        let err = plan(&catalog(), &sels, &opts(256)).expect_err("should refuse");
        let text = err.to_string();
        assert!(
            matches!(err, PlanError::ContainerNameClash { .. }),
            "{err:?}"
        );
        // Both files by name, and something to do about it. Naming only one of them
        // is no help: the reader has to know which other file they collided with to
        // know what to rename, and `first` was set to the derived container name --
        // the same string the message already prints twice -- so the message said
        // "(from \"fedora-43\")" and named one file in a catalog that may hold
        // dozens.
        assert!(text.contains("fedora_43.iso"), "{text}");
        assert!(text.contains("fedora-43.iso"), "{text}");
        assert!(text.contains("Rename one of the images"), "{text}");
    }

    #[test]
    fn an_image_cannot_take_a_name_the_plan_reserves_for_itself() {
        // `shared.iso` took the name the shared container was about to use, and the
        // refusal came from `Recipe::validate` as "duplicate container name 'shared'".
        for reserved in ["shared.iso", "decoy.iso", "duress.iso"] {
            let mut o = opts(256);
            o.include_duress = true;
            let sels = vec![
                local(reserved, Encryption::PerOs, 8 * GIB),
                pick("ubuntu-24-04", Encryption::Shared, 0),
            ];
            let err = plan(&catalog(), &sels, &o).expect_err("should refuse");
            let text = err.to_string();
            assert!(
                matches!(err, PlanError::ReservedContainerName { .. }),
                "{reserved}: {err:?}"
            );
            assert!(text.contains(reserved), "{text}");
            assert!(text.contains("Rename the image"), "{text}");
        }
    }

    #[test]
    fn the_vault_counts_toward_what_a_device_must_hold() {
        // The vault sits in front of the containers in the same partition and was left
        // out of `required_bytes`, which is the only device-size gate there is. At the
        // page's slider range the 256 MiB margin absorbs it; at a hand-made 200 slots
        // it is 400 MiB and does not, so a plan was accepted whose payload partition
        // the images did not fit -- and the install found out part way through copying
        // the last one, having already wiped the device.
        let sels = vec![pick("ubuntu-24-04", Encryption::PerOs, 8 * GIB)];

        let mut few = opts(128);
        few.vault_slots = 8;
        let mut many = opts(128);
        many.vault_slots = 200;

        let small = plan(&catalog(), &sels, &few)
            .expect("plan")
            .required_bytes();
        let large = plan(&catalog(), &sels, &many)
            .expect("plan")
            .required_bytes();
        let slot = oubliette_layout::SLOT_SIZE as u64;
        assert_eq!(
            large - small,
            192 * slot,
            "192 extra slots of {slot} bytes have to show up in the requirement"
        );

        // And the figure has to bound what the layout then actually consumes.
        let p = plan(&catalog(), &sels, &many).expect("plan");
        let layout = oubliette_layout::plan(&p.recipe.layout_request()).expect("layout");
        let payload = layout
            .partitions
            .iter()
            .find(|part| part.name == "payload")
            .expect("every layout has a payload partition")
            .bytes;
        assert!(
            p.image_bytes <= payload,
            "images {} do not fit the payload partition {payload} the accepted plan \
             produced",
            p.image_bytes,
        );
    }

    #[test]
    fn container_sizes_that_do_not_add_up_are_refused_rather_than_wrapped() {
        // These sizes come straight off an HTTP request body with no bounds of their
        // own. The total was a plain `sum`: with overflow checks on, a crafted body
        // panicked the connection thread and the client got no response at all, and
        // with them off it wrapped -- and the wrapped total was what the "device too
        // small" guard was then compared against.
        let sels = vec![
            pick("ubuntu-24-04", Encryption::PerOs, u64::MAX),
            pick("debian-13", Encryption::PerOs, u64::MAX),
        ];
        let err = plan(&catalog(), &sels, &opts(128)).expect_err("should refuse");
        assert_eq!(
            err,
            PlanError::PersistenceTotalTooLarge,
            "the total must be refused on its own terms, not be allowed to wrap into \
             whatever the next check happens to make of it"
        );
    }

    #[test]
    fn a_device_that_is_too_small_says_how_much_is_needed() {
        // "You need about 20 GiB" beats "payload partition below minimum".
        let sels = vec![
            pick("ubuntu-24-04", Encryption::PerOs, 8 * GIB),
            pick("debian-13", Encryption::PerOs, 8 * GIB),
        ];
        let err = plan(&catalog(), &sels, &opts(8)).expect_err("should refuse");
        match err {
            PlanError::DeviceTooSmall {
                needed_gib,
                device_gib,
            } => {
                assert!(needed_gib > 25.0, "needed {needed_gib}");
                assert!((device_gib - 8.0).abs() < 0.01);
            }
            other => panic!("expected DeviceTooSmall, got {other:?}"),
        }
    }

    #[test]
    fn a_tiny_per_os_container_is_refused() {
        let err = plan(
            &catalog(),
            &[pick("fedora-43", Encryption::PerOs, 1024)],
            &opts(64),
        )
        .expect_err("should refuse");
        assert!(
            matches!(err, PlanError::ContainerTooSmall { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn an_unknown_id_names_itself() {
        let err = plan(
            &catalog(),
            &[pick("not-a-distro", Encryption::None, 0)],
            &opts(64),
        )
        .expect_err("should refuse");
        assert_eq!(err, PlanError::UnknownOs("not-a-distro".into()));
    }

    #[test]
    fn selecting_nothing_is_refused() {
        assert_eq!(
            plan(&catalog(), &[], &opts(64)).expect_err("refuse"),
            PlanError::NothingSelected
        );
    }

    #[test]
    fn two_images_with_the_same_filename_are_refused() {
        let local = Selection {
            source: ImageSource::Local {
                name: "fedora-43.iso".into(),
                bytes: GIB,
                sha256: "b".repeat(64),
                recipe: BootRecipe::Dracut,
                volume_id: None,
                has_loopback_cfg: false,
                extra_cmdline: None,
            },
            encryption: Encryption::None,
            persistence_bytes: 0,
        };
        let err = plan(
            &catalog(),
            &[pick("fedora-43", Encryption::None, 0), local],
            &opts(64),
        )
        .expect_err("should refuse");
        assert_eq!(err, PlanError::DuplicateName("fedora-43.iso".into()));
    }

    #[test]
    fn two_filenames_differing_only_in_case_are_refused() {
        /* They are one file on the stick. The payload partition is exFAT, which is
         * case-preserving and case-insensitive, and the names come straight from
         * `Path::file_name` on whatever the user picked -- so two directories holding
         * `Fedora-43.iso` and `fedora-43.iso` is an ordinary thing to select on the
         * "use an image you already have" step. An exact compare let the second one
         * through, `payload::copy_images` copied both into `isos/`, and the second
         * overwrote the first: one file, two boot entries, two sha256sums lines. The
         * image that survived then fails the "Check the images" entry with a SHA-256
         * mismatch -- which this project's wording presents as corruption or tampering
         * -- and the other entry loop-mounts the wrong distribution.
         */
        let upper = Selection {
            source: ImageSource::Local {
                name: "Fedora-43.iso".into(),
                bytes: GIB,
                sha256: "b".repeat(64),
                recipe: BootRecipe::Dracut,
                volume_id: None,
                has_loopback_cfg: false,
                extra_cmdline: None,
            },
            encryption: Encryption::None,
            persistence_bytes: 0,
        };
        let err = plan(
            &catalog(),
            &[pick("fedora-43", Encryption::None, 0), upper],
            &opts(64),
        )
        .expect_err("two names that are one file on exFAT must be refused");
        assert!(
            matches!(err, PlanError::DuplicateName(_)),
            "a case-only difference was accepted: {err:?}"
        );
    }

    #[test]
    fn a_local_image_needs_no_download() {
        let local = Selection {
            source: ImageSource::Local {
                name: "my-custom.iso".into(),
                bytes: 2 * GIB,
                sha256: "c".repeat(64),
                recipe: BootRecipe::Archiso,
                volume_id: Some("ARCH".into()),
                has_loopback_cfg: false,
                extra_cmdline: None,
            },
            encryption: Encryption::None,
            persistence_bytes: 0,
        };
        let p = plan(&catalog(), &[local], &opts(64)).expect("plan");
        assert!(
            p.downloads.is_empty(),
            "a local file must not be downloaded"
        );
        assert_eq!(p.recipe.isos[0].recipe, BootRecipe::Archiso);
        assert_eq!(p.recipe.isos[0].volume_id.as_deref(), Some("ARCH"));
    }

    #[test]
    fn a_download_is_verified_against_its_published_digest() {
        let d = Download {
            url: "https://example.invalid/x.iso".into(),
            name: "x.iso".into(),
            bytes: 1,
            sha256: "ABCDEF".to_string() + &"0".repeat(58),
        };
        // Case and whitespace are tolerated: publishers are inconsistent and digests
        // get pasted out of web pages.
        d.verify(&("abcdef".to_string() + &"0".repeat(58)))
            .expect("should match");
        d.verify(&format!("  ABCDEF{}  ", "0".repeat(58)))
            .expect("should match");

        let err = d.verify(&"f".repeat(64)).expect_err("should not match");
        assert_eq!(err.name, "x.iso");
        let msg = err.to_string();
        assert!(msg.contains("has not been installed"), "{msg}");
    }

    #[test]
    fn filenames_are_derived_from_the_url_and_survive_query_strings() {
        assert_eq!(
            name_from_url("https://x.invalid/a/b/fedora-43.iso", "id"),
            "fedora-43.iso"
        );
        assert_eq!(
            name_from_url("https://x.invalid/f.iso?token=1", "id"),
            "f.iso"
        );
        assert_eq!(
            name_from_url("https://x.invalid/noextension", "my-id"),
            "my-id.iso"
        );
        assert_eq!(name_from_url("https://x.invalid/", "my-id"), "my-id.iso");
    }

    #[test]
    fn a_filename_in_a_query_string_does_not_yield_an_empty_name() {
        // The dot was looked for before the query was stripped, so the query answered
        // the question and the stripping then took everything away. An empty name is
        // the image's name on the stick: the download is written to the scratch
        // directory itself, the copy targets `isos/` the directory, and the menu gets
        // `set iso_path='/isos/'`.
        for url in [
            "https://x.invalid/?file=foo.iso",
            "https://x.invalid/#fragment.iso",
            "https://x.invalid/?a=1&b=foo.iso#x.iso",
        ] {
            assert_eq!(name_from_url(url, "my-id"), "my-id.iso", "{url}");
        }
        // A path segment that is not a filename, with the query carrying the real one.
        // There is nothing here to recover a good name from, so the id is used.
        assert_eq!(
            name_from_url("https://x.invalid/download?file=foo.iso", "my-id"),
            "my-id.iso"
        );
        // And a segment that is a dot or two, which contain a dot and so used to pass
        // the test, and then name a directory rather than a file.
        assert_eq!(name_from_url("https://x.invalid/.", "my-id"), "my-id.iso");
        assert_eq!(name_from_url("https://x.invalid/..", "my-id"), "my-id.iso");
        assert_eq!(
            name_from_url("https://x.invalid/a/..?x=1", "my-id"),
            "my-id.iso"
        );
    }

    #[test]
    fn an_unusable_image_name_is_refused_by_the_planner() {
        // The funnel every install passes through. A local selection names its own
        // file, so this is the one place a name that cannot be written, copied or put
        // on a command line can be stopped for good.
        //
        // The list past the separators is exFAT's forbidden set. Each of these is a
        // legal filename on ext4, so the "use an image you already have" step can be
        // pointed at one, and each was accepted here and then failed in the copy --
        // after the partition table was rewritten and the persistence region filled
        // with random bytes. A control character is in the list for the same reason.
        for bad in [
            "",
            "a/b.iso",
            "..",
            ".",
            "sub\\dir.iso",
            "ubuntu:24.04.iso",
            "what?.iso",
            "star*.iso",
            "less<than.iso",
            "more>than.iso",
            "pipe|d.iso",
            "quo\"te.iso",
            "new\nline.iso",
            "tab\tbed.iso",
        ] {
            let local = Selection {
                source: ImageSource::Local {
                    name: bad.to_string(),
                    bytes: 1024,
                    sha256: "c".repeat(64),
                    recipe: BootRecipe::Casper,
                    volume_id: None,
                    has_loopback_cfg: false,
                    extra_cmdline: None,
                },
                encryption: Encryption::None,
                persistence_bytes: 0,
            };
            let err = plan(&catalog(), &[local], &opts(64))
                .expect_err(&format!("{bad:?} must be refused"));
            assert!(
                matches!(err, PlanError::UnusableName(_)),
                "{bad:?}: {err:?}"
            );
        }

        // The second rule, which is the boot menu's and not the filesystem's. Each of
        // these is a name exFAT stores without complaint, so each passed the check
        // above; what refused them was `oubliette_boot::check_path_usable`, run by the
        // menu generator at the end of provisioning, after the partition table had been
        // rewritten and the persistence region filled with random bytes. The planner
        // now applies the same rule, and the variant is a different one because the
        // exFAT message -- "has to be a plain filename" -- would send the reader to the
        // wrong explanation.
        for bad in [
            "Fedora Workstation 43.iso",
            "paren(1).iso",
            "quo'te.iso",
            "semi;colon.iso",
            "dollar$.iso",
            "umlaut-ü.iso",
            "brace}.iso",
            "back`tick.iso",
        ] {
            let err = plan(&catalog(), &[local(bad, Encryption::None, 0)], &opts(64))
                .expect_err(&format!("{bad:?} must be refused by the planner"));
            assert!(
                matches!(&err, PlanError::MenuUnsafeName { name, .. } if name == bad),
                "{bad:?}: {err:?}"
            );
            // The message has to name the character class and say who misreads it.
            let msg = err.to_string();
            assert!(
                msg.contains("GRUB") && msg.contains("kernel") && msg.contains("syntax"),
                "{bad:?}: {msg}"
            );
        }
    }

    #[test]
    fn the_names_real_images_carry_are_accepted_by_the_planner() {
        // The control for the rule above. An allow-list that is too tight refuses every
        // real image and passes the test above, so the names the shipped catalog and
        // real distributions use have to get through: dots, dashes, underscores and a
        // plus sign, in the places they actually appear.
        for name in [
            "ubuntu-24.04.1-desktop-amd64.iso",
            "Fedora-Workstation-Live-x86_64-43-1.4.iso",
            "debian-live-13.0.0-amd64-gnome+nonfree.iso",
        ] {
            let plan = plan(&catalog(), &[local(name, Encryption::None, 0)], &opts(64))
                .unwrap_or_else(|e| panic!("{name:?} is a real image name and must plan: {e}"));
            assert_eq!(plan.recipe.isos[0].path, name);
        }
    }

    #[test]
    fn a_catalog_round_trips_through_toml() {
        let c = catalog();
        let text = c.to_toml().expect("serialize");
        let back = Catalog::from_toml(&text).expect("parse");
        assert_eq!(c, back);
    }

    #[test]
    fn a_catalog_with_a_bad_digest_is_refused() {
        let mut c = catalog();
        c.entries[1].sha256 = "short".into();
        let text = toml::to_string(&c).expect("serialize");
        let err = Catalog::from_toml(&text).expect_err("should refuse");
        assert!(matches!(err, PlanError::BadDigest { .. }), "{err:?}");
    }

    #[test]
    fn a_catalog_with_a_repeated_id_is_refused() {
        // `get` returns the first entry with the id, so a catalog with two entries
        // called `fedora-43` installed the first one whichever the person picked. The
        // only uniqueness check in the project was the installer's test over the
        // built-in catalog, which says nothing about a catalog loaded from a file.
        let mut c = catalog();
        c.entries[2].id = c.entries[0].id.clone();
        assert_ne!(
            c.entries[2].url, c.entries[0].url,
            "the two entries have to be different images for the repeat to matter"
        );
        let text = toml::to_string(&c).expect("serialize");
        let err = Catalog::from_toml(&text).expect_err("a repeated id must be refused");
        assert_eq!(err, PlanError::DuplicateId("fedora-43".into()), "{err}");
        assert!(err.to_string().contains("fedora-43"), "{err}");
    }

    #[test]
    fn an_uppercase_digest_in_a_catalog_becomes_lowercase() {
        // A catalog entry's digest decides whether a downloaded image is installed.
        // `Download::verify` compares case-insensitively, so an uppercase one would
        // have verified -- and then been copied into the recipe, the public manifest,
        // and the `sha256sums` list GRUB checks at boot, where it is compared
        // case-sensitively. One digest, two answers, depending on which check ran.
        let mut c = catalog();
        c.entries[0].sha256 = "ABCD".repeat(16);
        let text = toml::to_string(&c).expect("serialize");
        let back = Catalog::from_toml(&text).expect("an uppercase digest is still a digest");
        assert_eq!(back.entries[0].sha256, "abcd".repeat(16));

        // And it reaches the plan, and the recipe inside it, lowercase.
        let p = plan(
            &back,
            &[pick(&back.entries[0].id, Encryption::None, 0)],
            &opts(64),
        )
        .expect("plan");
        assert_eq!(p.downloads[0].sha256, "abcd".repeat(16));
        assert_eq!(p.recipe.isos[0].sha256, "abcd".repeat(16));
    }

    #[test]
    fn a_future_catalog_version_is_refused_rather_than_misread() {
        let mut c = catalog();
        c.format_version = 99;
        assert_eq!(
            plan(&c, &[pick("fedora-43", Encryption::None, 0)], &opts(64)).expect_err("refuse"),
            PlanError::UnsupportedCatalog { found: 99 }
        );
    }

    #[test]
    fn a_realistic_three_os_install_plans_cleanly() {
        // What someone would actually ask for: three systems, one with its own
        // encryption, two sharing, plus a duress passphrase, on a 256 GiB stick.
        let mut o = opts(256);
        o.include_duress = true;
        let sels = vec![
            pick("fedora-43", Encryption::PerOs, 32 * GIB),
            pick("ubuntu-24-04", Encryption::Shared, 0),
            pick("debian-13", Encryption::Shared, 0),
        ];
        let p = plan(&catalog(), &sels, &o).expect("plan");
        assert_eq!(p.downloads.len(), 3);
        assert_eq!(p.image_bytes, 13 * GIB);
        // fedora's own + shared + decoy + duress
        assert_eq!(p.recipe.containers.len(), 4);
        assert!(p.recipe.containers.len() <= p.recipe.vault_slots);
        p.recipe.validate().expect("valid recipe");
        oubliette_layout::plan(&p.recipe.layout_request()).expect("valid layout");
        assert!(p.required_bytes() < 256 * GIB);
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod signed_loading_tests {
    use super::*;
    use signing::{CatalogSigner, TrustedKey};

    fn catalog_toml() -> String {
        format!(
            "format_version = {CATALOG_FORMAT_VERSION}\n\
             updated = \"2026-10-04\"\n\n\
             [[os]]\n\
             id = \"real\"\n\
             name = \"Real\"\n\
             description = \"d\"\n\
             recipe = \"dracut\"\n\
             url = \"https://example.invalid/real.iso\"\n\
             bytes = 1024\n\
             sha256 = \"{}\"\n",
            "a".repeat(64)
        )
    }

    #[test]
    fn a_mistyped_key_is_refused_and_the_one_meant_is_named() {
        /* serde drops a key it does not know, and every optional field has a default,
         * so these all parsed: an entry whose hardening parameters were silently gone,
         * a catalog with no systems in it, a signature block carrying a key nobody reads.
         * `catalog-sign` checks a catalog with this function and nothing
         * else, so it signed them too.
         *
         * Mutation: skipping `check_catalog_keys` parses every one of these. */
        let base = catalog_toml();
        for (text, found, nearest) in [
            (
                format!("{base}extra-cmdline = \"nopersistence\"\n"),
                "os[real].extra-cmdline",
                Some("extra_cmdline"),
            ),
            (base.replace("[[os]]", "[[oss]]"), "oss", Some("os")),
            (
                format!(
                    "{base}[os.openpgp]\nsignature = \"s\"\nkey = \"k\"\nfingerprint = \"f\"\nkeys = \"k2\"\n"
                ),
                "os[real].openpgp.keys",
                Some("key"),
            ),
            (
                format!("{base}colour = \"blue\"\n"),
                "os[real].colour",
                None,
            ),
        ] {
            let err = Catalog::from_toml(&text).expect_err(&format!("{found} must be refused"));
            assert_eq!(
                err,
                PlanError::UnknownCatalogKey {
                    found: found.to_string(),
                    nearest: nearest.map(str::to_string),
                },
                "{text}"
            );
        }
        // The version is still what a future catalog is refused for, ahead of its keys.
        let future = format!(
            "{}new_key = 1\n",
            base.replace(
                &format!("format_version = {CATALOG_FORMAT_VERSION}"),
                "format_version = 99"
            )
        );
        assert_eq!(
            Catalog::from_toml(&future).expect_err("a future version"),
            PlanError::UnsupportedCatalog { found: 99 }
        );
        // And the catalog as written still loads.
        assert!(Catalog::from_toml(&base).is_ok());
    }

    #[test]
    fn a_signed_catalog_loads_and_names_the_key_that_signed_it() {
        let signer = CatalogSigner::generate();
        let text = catalog_toml();
        let sig = signer.sign(text.as_bytes()).render();
        let (cat, key) =
            Catalog::from_signed_toml(text.as_bytes(), &sig, &[signer.public()]).unwrap();
        assert_eq!(cat.entries.len(), 1);
        assert_eq!(key, signer.public());
    }

    #[test]
    fn a_signed_catalog_with_a_repeated_id_is_refused_after_its_signature_checks_out() {
        // The signature says who published the file, not that its ids are distinct.
        // `from_signed_toml` hands the verified text to `from_toml`, so the uniqueness
        // check applies on this path too -- which is the path an external catalog
        // takes, and the one the installer's built-in-catalog test does not cover.
        let text = format!(
            "{}\n[[os]]\n\
             id = \"real\"\n\
             name = \"Another image under the same id\"\n\
             description = \"d\"\n\
             recipe = \"casper\"\n\
             url = \"https://example.invalid/other.iso\"\n\
             bytes = 2048\n\
             sha256 = \"{}\"\n",
            catalog_toml(),
            "b".repeat(64)
        );
        let signer = CatalogSigner::generate();
        let sig = signer.sign(text.as_bytes()).render();
        let err = Catalog::from_signed_toml(text.as_bytes(), &sig, &[signer.public()])
            .expect_err("a repeated id must be refused even when the signature is good");
        assert_eq!(err, PlanError::DuplicateId("real".into()), "{err}");
    }

    #[test]
    fn swapping_an_entrys_url_and_digest_together_is_caught() {
        // This is the attack the signature exists for, and the one a per-entry digest
        // cannot see: the catalog points at the attacker's image and records the
        // attacker's digest for it, so the download verifies against the catalog and
        // the catalog is a lie.
        let signer = CatalogSigner::generate();
        let real = catalog_toml();
        let sig = signer.sign(real.as_bytes()).render();

        let forged = real
            .replace(
                "https://example.invalid/real.iso",
                "https://evil.invalid/x.iso",
            )
            .replace(&"a".repeat(64), &"b".repeat(64));
        assert_ne!(forged, real);

        // The forged catalog parses perfectly well on its own...
        assert!(Catalog::from_toml(&forged).is_ok());
        // ...and is refused by the signed path.
        let err =
            Catalog::from_signed_toml(forged.as_bytes(), &sig, &[signer.public()]).unwrap_err();
        assert!(matches!(err, PlanError::Signature(_)), "{err:?}");
    }

    #[test]
    fn an_unsigned_catalog_cannot_be_loaded_by_the_signed_path() {
        let signer = CatalogSigner::generate();
        let text = catalog_toml();
        let err = Catalog::from_signed_toml(text.as_bytes(), "", &[signer.public()]).unwrap_err();
        assert!(matches!(err, PlanError::Signature(_)), "{err:?}");
    }

    #[test]
    fn an_empty_trust_list_rejects_even_a_correctly_signed_catalog() {
        let signer = CatalogSigner::generate();
        let text = catalog_toml();
        let sig = signer.sign(text.as_bytes()).render();
        let err = Catalog::from_signed_toml(text.as_bytes(), &sig, &[]).unwrap_err();
        assert!(err.to_string().contains("no catalog signing keys"), "{err}");
    }

    #[test]
    fn a_verified_catalog_is_still_validated() {
        // A signature says who wrote it, not that it is well-formed. A catalog signed
        // by the right key with a truncated digest must still be refused.
        let signer = CatalogSigner::generate();
        let bad = catalog_toml().replace(&"a".repeat(64), "abc");
        let sig = signer.sign(bad.as_bytes()).render();
        let err = Catalog::from_signed_toml(bad.as_bytes(), &sig, &[signer.public()]).unwrap_err();
        assert!(matches!(err, PlanError::BadDigest { .. }), "{err:?}");
    }

    #[test]
    fn non_utf8_bytes_are_reported_rather_than_panicking() {
        let signer = CatalogSigner::generate();
        let bytes = [0xff, 0xfe, 0x00];
        let sig = signer.sign(&bytes).render();
        let err = Catalog::from_signed_toml(&bytes, &sig, &[signer.public()]).unwrap_err();
        assert!(err.to_string().contains("not valid UTF-8"), "{err}");
    }

    #[test]
    fn a_pinned_key_given_as_hex_verifies_a_real_signature() {
        // The path a user takes with --trust-catalog-key.
        let signer = CatalogSigner::generate();
        let text = catalog_toml();
        let sig = signer.sign(text.as_bytes()).render();
        let pinned = TrustedKey::from_hex(&signer.public().to_hex()).unwrap();
        assert!(Catalog::from_signed_toml(text.as_bytes(), &sig, &[pinned]).is_ok());
    }
}
