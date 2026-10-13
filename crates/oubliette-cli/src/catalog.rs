//! Cataloging ISO images.
//!
//! Adding an image is not just a copy. Each one is probed with [`oubliette_iso`] so the menu
//! knows which family it belongs to, what its volume identifier is (dracut's
//! `root=live:CDLABEL=` needs that exact string) and whether it ships its own
//! `/boot/grub/loopback.cfg`. A SHA-256 is recorded so corruption can be detected
//! later — a stick that develops a bad block produces an image that fails to boot in
//! ways that look like anything but a bad block.
//!
//! The entry goes into the **private recipe**, from which the public manifest is
//! derived. The recipe is the reproducible definition of the stick; the manifest is
//! what the stick carries.

use std::path::Path;

use oubliette_iso::FileImage;
use oubliette_manifest::{IsoEntry, Recipe};

/// Why cataloging stopped.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    /// The image could not be read or was not ISO9660.
    #[error("probing {path}: {source}")]
    Probe {
        /// Image path.
        path: String,
        /// Underlying error.
        source: oubliette_iso::IsoError,
    },
    /// The image file could not be stat'd.
    #[error("reading {path}: {source}")]
    Io {
        /// Image path.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The recipe already lists this image.
    #[error("{0:?} is already in the catalog; remove it first to re-add")]
    Duplicate(String),
    /// The image has no recognized boot recipe.
    #[error(
        "{0:?} was read as a valid ISO9660 image but matched no known boot recipe. It \
         can be added with --force, and will appear in the menu as unrecognized rather \
         than silently failing to boot."
    )]
    UnknownRecipe(String),
}

/// What cataloging an image determined.
#[derive(Debug, Clone)]
pub struct Cataloged {
    /// The entry added to the recipe.
    pub entry: IsoEntry,
    /// Marker paths the probe found, for reporting.
    pub markers: Vec<String>,
    /// Whether the image declares an EFI boot entry.
    pub efi_bootable: bool,
}

/// Probe `iso` and return the catalog entry for it.
///
/// `name` is the filename it will have on the payload partition.
pub fn describe(iso: &Path, name: &str) -> Result<Cataloged, CatalogError> {
    let bytes = std::fs::metadata(iso)
        .map_err(|source| CatalogError::Io {
            path: iso.display().to_string(),
            source,
        })?
        .len();

    let mut image = FileImage::open(iso).map_err(|source| CatalogError::Probe {
        path: iso.display().to_string(),
        source,
    })?;
    let probe = oubliette_iso::probe(&mut image).map_err(|source| CatalogError::Probe {
        path: iso.display().to_string(),
        source,
    })?;

    let sha256 = oubliette_iso::sha256_file(iso).map_err(|source| CatalogError::Probe {
        path: iso.display().to_string(),
        source,
    })?;

    let volume_id = if probe.volume_id.is_empty() {
        None
    } else {
        Some(probe.volume_id.clone())
    };
    let efi_bootable = probe.has_efi_boot();

    Ok(Cataloged {
        entry: IsoEntry {
            path: name.to_string(),
            bytes,
            sha256,
            recipe: probe.recipe,
            volume_id: volume_id.clone(),
            has_loopback_cfg: probe.has_loopback_cfg,
            label: volume_id,
            extra_cmdline: None,
        },
        markers: probe.markers,
        efi_bootable,
    })
}

/// Add an image to a recipe, refusing an unrecognized one unless forced.
pub fn add(recipe: &mut Recipe, found: Cataloged, force: bool) -> Result<(), CatalogError> {
    if recipe.isos.iter().any(|e| e.path == found.entry.path) {
        return Err(CatalogError::Duplicate(found.entry.path));
    }
    // An image that ships its own usable `loopback.cfg` is not unrecognized in the
    // sense this refusal is about: the probe read that file and confirmed the menu can
    // hand control to it, which is a boot recipe, just the image's own rather than
    // one of ours. Requiring --force for it meant such an image could not be installed
    // at all -- the same defect the menu had from the other end, where it produced a
    // dead `[unrecognized]` entry for exactly this shape.
    if found.entry.recipe == oubliette_manifest::BootRecipe::Unknown
        && !found.entry.has_loopback_cfg
        && !force
    {
        return Err(CatalogError::UnknownRecipe(found.entry.path));
    }
    recipe.isos.push(found.entry);
    Ok(())
}

/// Re-hash the cataloged images under `dir` and report any that have changed.
///
/// The digests exist to be checked; recording them and never verifying buys nothing.
pub fn verify(recipe: &Recipe, dir: &Path) -> Vec<VerifyResult> {
    recipe
        .isos
        .iter()
        .map(|entry| {
            let path = dir.join(entry.path.trim_start_matches('/'));
            if !path.exists() {
                return VerifyResult {
                    path: entry.path.clone(),
                    state: VerifyState::Missing,
                };
            }
            match oubliette_iso::sha256_file(&path) {
                Err(e) => VerifyResult {
                    path: entry.path.clone(),
                    state: VerifyState::Unreadable(e.to_string()),
                },
                // `==` and not `eq_ignore_ascii_case`, because a recorded digest is
                // lowercase by the time a recipe exists -- normalized on
                // deserialization and checked by `validate_isos` -- and `sha256_file`
                // returns lowercase. Comparing case-insensitively here would be
                // harmless and would also quietly say that the invariant is not
                // trusted, in which case it should not be relied on in the five other
                // places that do.
                Ok(actual) if actual == entry.sha256 => VerifyResult {
                    path: entry.path.clone(),
                    state: VerifyState::Ok,
                },
                Ok(actual) => VerifyResult {
                    path: entry.path.clone(),
                    state: VerifyState::Changed {
                        expected: entry.sha256.clone(),
                        actual,
                    },
                },
            }
        })
        .collect()
}

/// One image's verification outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    /// Image path as cataloged.
    pub path: String,
    /// What was found.
    pub state: VerifyState,
}

/// The outcome of re-hashing one image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyState {
    /// Digest matches.
    Ok,
    /// Digest differs: the image changed or the medium is failing.
    Changed {
        /// Digest recorded at catalog time.
        expected: String,
        /// Digest now.
        actual: String,
    },
    /// The file is not where the catalog says.
    Missing,
    /// The file could not be read.
    Unreadable(String),
}

impl VerifyState {
    /// Whether this outcome should fail a verification run.
    pub fn is_problem(&self) -> bool {
        !matches!(self, VerifyState::Ok)
    }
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
    use oubliette_manifest::BootRecipe;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn entry(path: &str, sha: &str) -> IsoEntry {
        IsoEntry {
            path: path.into(),
            bytes: 1024,
            sha256: sha.into(),
            recipe: BootRecipe::Casper,
            volume_id: Some("V".into()),
            has_loopback_cfg: false,
            label: None,
            extra_cmdline: None,
        }
    }

    fn found(path: &str, recipe: BootRecipe) -> Cataloged {
        Cataloged {
            entry: IsoEntry {
                path: path.into(),
                bytes: 1024,
                sha256: "a".repeat(64),
                recipe,
                volume_id: Some("V".into()),
                has_loopback_cfg: false,
                label: None,
                extra_cmdline: None,
            },
            markers: vec![],
            efi_bootable: true,
        }
    }

    #[test]
    fn adding_the_same_image_twice_is_refused() {
        let mut r = Recipe::new("t", 64 * GIB);
        add(&mut r, found("a.iso", BootRecipe::Casper), false).expect("first add");
        let err = add(&mut r, found("a.iso", BootRecipe::Casper), false).expect_err("second");
        assert!(matches!(err, CatalogError::Duplicate(_)), "{err:?}");
        assert_eq!(r.isos.len(), 1);
    }

    #[test]
    fn an_unrecognized_image_needs_force_and_the_error_says_so() {
        let mut r = Recipe::new("t", 64 * GIB);
        let err = add(&mut r, found("x.iso", BootRecipe::Unknown), false).expect_err("refuse");
        assert!(matches!(err, CatalogError::UnknownRecipe(_)), "{err:?}");
        assert!(
            err.to_string().contains("--force"),
            "the error should say how: {err}"
        );
        assert!(r.isos.is_empty());

        add(&mut r, found("x.iso", BootRecipe::Unknown), true).expect("forced add");
        assert_eq!(r.isos.len(), 1);
    }

    #[test]
    fn verify_reports_a_changed_digest() {
        // The point of recording digests: a stick with a failing block produces an
        // image that misbehaves in ways that look like anything but a bad block.
        let dir = std::env::temp_dir().join("oubliette-catalog-verify");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("a.iso"), b"abc").expect("write");
        // sha256("abc")
        let correct = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let mut r = Recipe::new("t", 64 * GIB);
        r.isos.push(entry("a.iso", correct));
        let results = verify(&r, &dir);
        assert_eq!(results[0].state, VerifyState::Ok);
        assert!(!results[0].state.is_problem());

        // Now corrupt it.
        std::fs::write(dir.join("a.iso"), b"abd").expect("write");
        let results = verify(&r, &dir);
        match &results[0].state {
            VerifyState::Changed { expected, actual } => {
                assert_eq!(expected, correct);
                assert_ne!(actual, correct);
            }
            other => panic!("expected Changed, got {other:?}"),
        }
        assert!(results[0].state.is_problem());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn verify_reports_a_missing_image() {
        let dir = std::env::temp_dir().join("oubliette-catalog-missing");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut r = Recipe::new("t", 64 * GIB);
        r.isos.push(entry("gone.iso", &"a".repeat(64)));
        let results = verify(&r, &dir);
        assert_eq!(results[0].state, VerifyState::Missing);
        assert!(results[0].state.is_problem());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn verifying_an_empty_catalog_reports_nothing() {
        let r = Recipe::new("t", 64 * GIB);
        assert!(verify(&r, std::env::temp_dir().as_path()).is_empty());
    }
}
