//! The graphical installer: a local web UI over the planner and provisioner.
//!
//! The shape of this is the result of one finding, recorded in `docs/INSTALLING.md`:
//! every privileged operation provisioning needs is a call to a Linux-only tool
//! (`cryptsetup`, `losetup`, `sgdisk`, `mkfs.exfat`, `blkid`), so a native installer
//! for another platform is a rewrite rather than a port. Rather than reimplement GPT,
//! FAT32, exFAT and LUKS2 to get there, the installer ships as a small bootable Linux
//! image that already has every tool — and this crate is what runs inside it.
//!
//! A web UI rather than a native toolkit, for three reasons that all point the same
//! way: the dependency graph stays small because the rendering engine comes from the
//! image rather than from our `Cargo.lock`; a stylesheet gives real control over how
//! it looks on a kiosk; and the same binary is useful on a normal desktop, where it
//! opens in whatever browser is already there.
//!
//! Security-relevant pieces, each documented where it lives:
//!
//! - [`http`] — loopback-only socket, per-run token, and why both are needed.
//! - [`disks`] — never offering the disk the installer itself booted from.
//! - [`job`] — the redundant device confirmation, and the duplicate-passphrase refusal
//!   that keeps a duress passphrase from silently opening the real volume.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use oubliette_catalog::signing;

pub mod api;
pub mod assets;
pub mod disks;
pub mod http;
pub mod job;
pub mod progress;

/// Public keys this build will accept a signed catalog from.
///
/// # Empty, and what that means
///
/// No catalog signing key has been published for this project yet, so the list is
/// empty and `--catalog` therefore refuses every file unless the user overrides it.
/// That is the correct failing state: an empty trust list must never be read as
/// "trust anything", and [`oubliette_catalog::signing::verify`] has a test asserting
/// it is not.
///
/// Populating it is a release step rather than a code change waiting to happen:
/// generate a key pair with `oubliette catalog-keygen`, keep the secret off the
/// release machine, and add the public key here. Until then the mechanism exists, is
/// tested, and fails closed — which is a different and much better position than
/// having no mechanism at all.
///
/// The built-in catalog is not covered by this. It needs no signature because it is
/// already inside the binary: anyone who can alter it can alter the verification code
/// beside it, so a signature over it would be checking the attacker's work against
/// the attacker's key.
pub const TRUSTED_CATALOG_KEYS: &[&str] = &[];

/// Parse the trusted keys, failing loudly if one of them is malformed.
///
/// A typo in a compiled-in key would otherwise surface much later as a signature
/// failure on a perfectly good catalog, which points the reader at entirely the wrong
/// thing.
pub fn trusted_catalog_keys() -> Result<Vec<signing::TrustedKey>, String> {
    TRUSTED_CATALOG_KEYS
        .iter()
        .map(|hex| {
            signing::TrustedKey::from_hex(hex)
                .map_err(|e| format!("TRUSTED_CATALOG_KEYS entry {hex:?} is not usable: {e}"))
        })
        .collect()
}

/// The default catalog, shipped with the installer.
///
/// A file rather than a fetch, so the installer works on a machine with no network
/// and so the digests it checks against are the ones that were in the tree when the
/// image was built. Refreshing it is a release, which is the point.
pub const BUILTIN_CATALOG: &str = include_str!("../catalog.toml");

/// Generate the per-run API token.
///
/// 32 hex characters from the system CSPRNG. It never leaves the machine: it is put
/// into the page this process itself serves, and compared against the header on every
/// API call.
pub fn mint_token() -> Result<String, rand_core::Error> {
    use rand_core::RngCore;
    let mut bytes = [0u8; 16];
    rand_core::OsRng.try_fill_bytes(&mut bytes)?;
    Ok(hex::encode(bytes))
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

    #[test]
    fn the_builtin_catalog_parses_and_is_not_empty() {
        // A shipped catalog that does not parse makes the installer start with an
        // empty list and no explanation, which is the worst possible failure for it.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG)
            .expect("the shipped catalog must parse");
        assert!(!cat.entries.is_empty());
    }

    #[test]
    fn every_catalog_entry_has_a_full_digest_and_an_https_url() {
        // The digest is the only thing standing between a hostile mirror and a booted
        // image, so an entry missing one must fail the build rather than the install.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            assert_eq!(e.sha256.len(), 64, "{}: digest is not 64 hex chars", e.id);
            assert!(
                e.sha256.chars().all(|c| c.is_ascii_hexdigit()),
                "{}: digest is not hex",
                e.id
            );
            assert!(
                e.url.starts_with("https://"),
                "{}: {} is not https",
                e.id,
                e.url
            );
            assert!(e.bytes > 0, "{}: no recorded size", e.id);
        }
    }

    #[test]
    fn catalog_ids_are_unique() {
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        let mut ids: Vec<&str> = cat.entries.iter().map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "duplicate catalog ids");
    }

    #[test]
    fn two_tokens_differ() {
        assert_ne!(mint_token().unwrap(), mint_token().unwrap());
        assert_eq!(mint_token().unwrap().len(), 32);
    }
}
