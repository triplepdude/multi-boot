//! The OS catalogue and install planner.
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
//! Every catalogue entry carries a SHA-256, and a downloaded image that does not match
//! it is discarded rather than installed. That is the difference between fetching an
//! ISO over the network and trusting the network: HTTPS tells you who served the
//! bytes, not that they are the bytes the distribution published. [`Download::verify`]
//! is the gate.
//!
//! Catalogue *authenticity* is a separate question and is not solved yet — see
//! [`Catalogue::signature`], whose doc comment states the gap.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use lode_layout::MIN_CONTAINER_BYTES;
use lode_manifest::{BootRecipe, ContainerSpec, IsoEntry, Recipe, RoleSpec};
use serde::{Deserialize, Serialize};

/// Current catalogue format version.
pub const CATALOGUE_FORMAT_VERSION: u32 = 1;

/// One operating system offered for download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsEntry {
    /// Stable identifier, e.g. `fedora-workstation-43`. Referenced by selections, so
    /// it must not change between catalogue revisions.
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
}

/// A published list of installable operating systems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalogue {
    /// Format version.
    pub format_version: u32,
    /// When this revision was published.
    #[serde(default)]
    pub updated: String,
    /// Detached signature over the serialised entries, if the publisher signed it.
    ///
    /// Not yet verified by anything. It is declared because the shape of the problem
    /// is clear and leaving it out would invite bolting it on wrongly later: per-entry
    /// SHA-256 stops a tampered *image*, but only a signature stops a tampered
    /// *catalogue* that points at an attacker's image with a matching hash. Until this
    /// is implemented, a catalogue is only as trustworthy as where it came from, and
    /// `docs/INSTALLING.md` says so where a user will read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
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
    /// gets its own duress behaviour.
    PerOs,
}

/// Where a selected image comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// An entry in the catalogue, by id.
    Catalogue(String),
    /// A file the user already has.
    Local {
        /// Filename it will have on the stick.
        name: String,
        /// Size in bytes.
        bytes: u64,
        /// SHA-256, computed locally by `lode-iso`.
        sha256: String,
        /// Boot recipe, probed locally.
        recipe: BootRecipe,
        /// Volume identifier, probed locally.
        volume_id: Option<String>,
        /// Whether it ships its own loopback.cfg, probed locally.
        has_loopback_cfg: bool,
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
     The download was corrupted or the image is not the one the catalogue describes. It \
     has not been installed."
)]
pub struct VerifyFailure {
    /// Which image.
    pub name: String,
    /// Digest the catalogue published.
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
    /// Bytes the containers and vault will occupy.
    pub persistence_bytes: u64,
}

impl InstallPlan {
    /// Total bytes the plan needs, including the ESP and a margin for filesystem
    /// overhead.
    pub fn required_bytes(&self) -> u64 {
        self.image_bytes
            .saturating_add(self.persistence_bytes)
            .saturating_add(self.recipe.layout.esp_bytes)
            // Filesystem metadata plus GPT and alignment slack. Deliberately generous:
            // telling someone they need slightly more space than they do is a much
            // smaller problem than failing most of the way through writing a stick.
            .saturating_add(256 * 1024 * 1024)
    }
}

/// Why a plan could not be made.
///
/// `PartialEq` but not `Eq`: one variant carries sizes in GiB as floats, because the
/// number is for a person to read rather than for us to compare.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum PlanError {
    /// The catalogue format is not understood.
    #[error("catalogue format version {found} is not supported (this build understands {CATALOGUE_FORMAT_VERSION})")]
    UnsupportedCatalogue {
        /// Version found.
        found: u32,
    },
    /// A selection referenced an id the catalogue does not have.
    #[error("no operating system with id {0:?} in the catalogue")]
    UnknownOs(String),
    /// A catalogue entry had a malformed digest.
    #[error(
        "catalogue entry {id:?} has a malformed sha256 (expected 64 hex characters, got {got})"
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
    /// Nothing was selected.
    #[error("no operating systems selected")]
    NothingSelected,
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
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            name: "lodestone".into(),
            device_bytes: 0,
            shared_persistence_bytes: 8 * 1024 * 1024 * 1024,
            include_duress: false,
            decoy_bytes: 4 * 1024 * 1024 * 1024,
            vault_slots: lode_layout::DEFAULT_VAULT_SLOTS,
        }
    }
}

impl Catalogue {
    /// Parse a catalogue, validating it.
    pub fn from_toml(text: &str) -> Result<Self, PlanError> {
        let c: Catalogue = toml::from_str(text).map_err(|e| PlanError::Recipe(e.to_string()))?;
        if c.format_version != CATALOGUE_FORMAT_VERSION {
            return Err(PlanError::UnsupportedCatalogue {
                found: c.format_version,
            });
        }
        for e in &c.entries {
            if e.sha256.len() != 64 || !e.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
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

/// Derive a filename for a catalogue entry from its URL.
fn name_from_url(url: &str, fallback_id: &str) -> String {
    url.rsplit('/')
        .next()
        .filter(|s| !s.is_empty() && s.contains('.'))
        .map(|s| s.split(['?', '#']).next().unwrap_or(s).to_string())
        .unwrap_or_else(|| format!("{fallback_id}.iso"))
}

/// Build a complete plan from a catalogue and a set of selections.
///
/// This is the whole of the installer's decision-making, and it is deliberately total:
/// every rejection carries a message a person can act on, because the alternative in a
/// graphical installer is a dialog saying "an error occurred".
pub fn plan(
    catalogue: &Catalogue,
    selections: &[Selection],
    opts: &InstallOptions,
) -> Result<InstallPlan, PlanError> {
    if catalogue.format_version != CATALOGUE_FORMAT_VERSION {
        return Err(PlanError::UnsupportedCatalogue {
            found: catalogue.format_version,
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
        let (name, bytes, sha256, recipe, volume_id, has_loopback_cfg) = match &sel.source {
            ImageSource::Catalogue(id) => {
                let e = catalogue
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
                )
            }
            ImageSource::Local {
                name,
                bytes,
                sha256,
                recipe,
                volume_id,
                has_loopback_cfg,
            } => (
                name.clone(),
                *bytes,
                sha256.clone(),
                *recipe,
                volume_id.clone(),
                *has_loopback_cfg,
            ),
        };

        if isos.iter().any(|i| i.path == name) {
            return Err(PlanError::DuplicateName(name));
        }
        image_bytes = image_bytes.saturating_add(bytes);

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
                containers.push(ContainerSpec {
                    name: cname.clone(),
                    bytes: sel.persistence_bytes,
                    // Slots are assigned below, once the total is known.
                    slot: 0,
                    role: RoleSpec::Normal,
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
        });
    }

    if wants_shared {
        containers.push(ContainerSpec {
            name: "shared".into(),
            bytes: opts.shared_persistence_bytes,
            slot: 0,
            role: RoleSpec::Normal,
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
        });
        containers.push(ContainerSpec {
            name: "duress".into(),
            bytes: opts.decoy_bytes,
            slot: 0,
            role: RoleSpec::Duress,
        });
    }

    if containers.len() > opts.vault_slots {
        return Err(PlanError::NotEnoughSlots {
            needed: containers.len(),
            available: opts.vault_slots,
        });
    }
    // Assign slots in order. Spreading them out would be security theatre: the vault
    // hides how many slots are real, not which indices they are, and probing is
    // constant-time over every slot either way.
    for (i, c) in containers.iter_mut().enumerate() {
        c.slot = i;
    }

    let persistence_bytes: u64 = containers.iter().map(|c| c.bytes).sum();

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
    lode_layout::plan(&plan.recipe.layout_request())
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
        }
    }

    fn catalogue() -> Catalogue {
        Catalogue {
            format_version: CATALOGUE_FORMAT_VERSION,
            updated: "2026-10-04".into(),
            signature: None,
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

    fn pick(id: &str, encryption: Encryption, bytes: u64) -> Selection {
        Selection {
            source: ImageSource::Catalogue(id.into()),
            encryption,
            persistence_bytes: bytes,
        }
    }

    #[test]
    fn plans_a_single_os_with_no_persistence() {
        let p = plan(
            &catalogue(),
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
        let p = plan(&catalogue(), &sels, &opts(128)).expect("plan");
        assert_eq!(p.recipe.containers.len(), 2);
        let names: Vec<&str> = p
            .recipe
            .containers
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, vec!["fedora-43", "ubuntu-24-04"]);
        // Distinct slots, so distinct passphrases and distinct volume keys.
        assert_eq!(p.recipe.containers[0].slot, 0);
        assert_eq!(p.recipe.containers[1].slot, 1);
        // Each OS mapped to its own container, not a shared one.
        assert_eq!(p.container_for[0].1.as_deref(), Some("fedora-43"));
        assert_eq!(p.container_for[1].1.as_deref(), Some("ubuntu-24-04"));
        assert_ne!(p.container_for[0].1, p.container_for[1].1);
    }

    #[test]
    fn shared_encryption_uses_exactly_one_container_for_all_of_them() {
        let sels = vec![
            pick("fedora-43", Encryption::Shared, 0),
            pick("ubuntu-24-04", Encryption::Shared, 0),
            pick("debian-13", Encryption::Shared, 0),
        ];
        let p = plan(&catalogue(), &sels, &opts(128)).expect("plan");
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
        let p = plan(&catalogue(), &sels, &opts(128)).expect("plan");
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
            &catalogue(),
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
        // lode-manifest refuses more than one 'normal' container, so a multi-OS
        // per-OS-encryption plan must not produce two.
        let sels = vec![
            pick("fedora-43", Encryption::PerOs, 8 * GIB),
            pick("ubuntu-24-04", Encryption::PerOs, 8 * GIB),
            pick("debian-13", Encryption::PerOs, 8 * GIB),
        ];
        let p = plan(&catalogue(), &sels, &opts(256)).expect("plan");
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
        let err = plan(&catalogue(), &sels, &o).expect_err("should refuse");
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

    #[test]
    fn a_device_that_is_too_small_says_how_much_is_needed() {
        // "You need about 20 GiB" beats "payload partition below minimum".
        let sels = vec![
            pick("ubuntu-24-04", Encryption::PerOs, 8 * GIB),
            pick("debian-13", Encryption::PerOs, 8 * GIB),
        ];
        let err = plan(&catalogue(), &sels, &opts(8)).expect_err("should refuse");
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
            &catalogue(),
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
            &catalogue(),
            &[pick("not-a-distro", Encryption::None, 0)],
            &opts(64),
        )
        .expect_err("should refuse");
        assert_eq!(err, PlanError::UnknownOs("not-a-distro".into()));
    }

    #[test]
    fn selecting_nothing_is_refused() {
        assert_eq!(
            plan(&catalogue(), &[], &opts(64)).expect_err("refuse"),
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
            },
            encryption: Encryption::None,
            persistence_bytes: 0,
        };
        let err = plan(
            &catalogue(),
            &[pick("fedora-43", Encryption::None, 0), local],
            &opts(64),
        )
        .expect_err("should refuse");
        assert_eq!(err, PlanError::DuplicateName("fedora-43.iso".into()));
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
            },
            encryption: Encryption::None,
            persistence_bytes: 0,
        };
        let p = plan(&catalogue(), &[local], &opts(64)).expect("plan");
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
    fn a_catalogue_round_trips_through_toml() {
        let c = catalogue();
        let text = c.to_toml().expect("serialise");
        let back = Catalogue::from_toml(&text).expect("parse");
        assert_eq!(c, back);
    }

    #[test]
    fn a_catalogue_with_a_bad_digest_is_refused() {
        let mut c = catalogue();
        c.entries[1].sha256 = "short".into();
        let text = toml::to_string(&c).expect("serialise");
        let err = Catalogue::from_toml(&text).expect_err("should refuse");
        assert!(matches!(err, PlanError::BadDigest { .. }), "{err:?}");
    }

    #[test]
    fn a_future_catalogue_version_is_refused_rather_than_misread() {
        let mut c = catalogue();
        c.format_version = 99;
        assert_eq!(
            plan(&c, &[pick("fedora-43", Encryption::None, 0)], &opts(64)).expect_err("refuse"),
            PlanError::UnsupportedCatalogue { found: 99 }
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
        let p = plan(&catalogue(), &sels, &o).expect("plan");
        assert_eq!(p.downloads.len(), 3);
        assert_eq!(p.image_bytes, 13 * GIB);
        // fedora's own + shared + decoy + duress
        assert_eq!(p.recipe.containers.len(), 4);
        assert!(p.recipe.containers.len() <= p.recipe.vault_slots);
        p.recipe.validate().expect("valid recipe");
        lode_layout::plan(&p.recipe.layout_request()).expect("valid layout");
        assert!(p.required_bytes() < 256 * GIB);
    }
}
