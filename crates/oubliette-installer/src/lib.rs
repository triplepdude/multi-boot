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
/// Finding the disks a person might install onto, and the one they must not.
///
/// Lives in `oubliette-cli` now, and is re-exported here so that `crate::disks` still
/// means what it did. The rule "never write the disk you booted from" has to hold on
/// both paths into provisioning, and the command-line one had no such check at all --
/// so it is one module, used by both, rather than two that agree today. The direction
/// is forced: this crate already depends on `oubliette-cli`, because an install runs
/// through it.
pub use oubliette_cli::disks;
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
    fn a_digest_note_is_never_blank() {
        // The note is the whole mechanism by which a weaker check stays visible. An
        // entry carrying an empty one would render a blank caution line in the UI and
        // tell the reader nothing, which is worse than carrying none at all.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            if let Some(note) = &e.digest_note {
                assert!(
                    !note.trim().is_empty(),
                    "{}: digest_note is present but blank",
                    e.id
                );
            }
        }
    }

    #[test]
    fn every_entry_boots_by_a_recipe_that_can_be_booted_from_a_file() {
        // `EfiChainload` gets no kernel line and no persistence, and `Unknown` gets a
        // menu entry that says so. Either is a reasonable answer for an image someone
        // supplies themselves; neither is something to offer as an install.
        use oubliette_manifest::BootRecipe;
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            assert!(
                matches!(
                    e.recipe,
                    BootRecipe::Casper
                        | BootRecipe::Dracut
                        | BootRecipe::LiveBoot
                        | BootRecipe::Archiso
                ),
                "{}: {:?} cannot be booted from an ISO file",
                e.id,
                e.recipe
            );
        }
    }

    #[test]
    fn every_bootable_family_is_represented() {
        // The four families are the four ways an image can be booted from a file. A
        // catalog that lost one would quietly stop exercising that recipe, and the
        // first person to notice would be someone whose stick did not boot.
        use oubliette_manifest::BootRecipe;
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for want in [
            BootRecipe::Casper,
            BootRecipe::Dracut,
            BootRecipe::LiveBoot,
            BootRecipe::Archiso,
        ] {
            assert!(
                cat.entries.iter().any(|e| e.recipe == want),
                "no catalog entry for {want:?}"
            );
        }
    }

    #[test]
    fn a_digest_note_and_its_strength_travel_together() {
        // A note without a strength would render as the harmless kind, which is the
        // wrong way for this to fail. A strength without a note says "trust this
        // less" and gives no reason. Neither is allowed, so a new exception has to
        // say both what was done and how it compares.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            assert_eq!(
                e.digest_note.is_some(),
                e.digest_strength.is_some(),
                "{}: digest_note and digest_strength must both be set or both absent",
                e.id
            );
        }
    }

    #[test]
    fn every_entry_is_tagged_from_the_known_vocabulary() {
        // The tags become filter buttons. An unknown one is a button that matches
        // nothing; an untagged entry is one that every button hides.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            assert!(!e.tags.is_empty(), "{}: no tags", e.id);
            for tag in &e.tags {
                assert!(
                    oubliette_catalog::KNOWN_TAGS.contains(&tag.as_str()),
                    "{}: {tag:?} is not in KNOWN_TAGS",
                    e.id
                );
            }
            let mut sorted = e.tags.clone();
            sorted.sort();
            let before = sorted.len();
            sorted.dedup();
            assert_eq!(before, sorted.len(), "{}: a tag is repeated", e.id);
        }
    }

    #[test]
    fn recorded_openpgp_evidence_is_usable() {
        // A signature nobody can fetch, or a fingerprint with spaces in it, is
        // decoration. `scripts/verify-catalog.py --deep` streams the image and
        // compares GnuPG's VALIDSIG line against this fingerprint, so the shape has to
        // be the one GnuPG prints: 40 hex characters, upper case, unspaced.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            let Some(pgp) = e.openpgp.as_ref() else {
                continue;
            };
            assert!(
                pgp.signature.starts_with("https://"),
                "{}: signature url is not https",
                e.id
            );
            assert!(
                pgp.key.starts_with("https://"),
                "{}: key url is not https",
                e.id
            );
            assert_eq!(
                pgp.fingerprint.len(),
                40,
                "{}: fingerprint should be 40 hex characters, no spaces",
                e.id
            );
            assert!(
                pgp.fingerprint
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c)),
                "{}: fingerprint should be uppercase hex",
                e.id
            );
        }
    }

    #[test]
    fn an_equivalent_digest_carries_the_evidence_for_it() {
        // "As strong as the publisher's own SHA-256" is a claim, and the only way it
        // is currently established is an OpenPGP signature over the image, so the
        // evidence for it has to be recorded rather than asserted in a sentence.
        //
        // Nothing claims it today. Tails looked like it would --- it publishes no
        // checksum file --- and then turned out to serve the digest in its
        // update-channel JSON, which makes it an ordinary entry whose signature is
        // recorded as a second, independent check rather than as the only one. The
        // test stays because the next publisher that signs instead of hashing should
        // have to produce the evidence.
        use oubliette_catalog::DigestStrength;
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            if e.digest_strength == Some(DigestStrength::Equivalent) {
                assert!(
                    e.openpgp.is_some(),
                    "{}: claims an equivalent digest with no openpgp evidence",
                    e.id
                );
            }
        }
    }

    #[test]
    fn extra_kernel_parameters_would_survive_the_command_line() {
        // These go onto the kernel line as written, so a `$` GRUB would expand or a
        // `;` it would read as a command separator has to fail the build rather than
        // the boot. The generator refuses them, but by then the stick is already
        // being written.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            if let Some(extra) = e.extra_cmdline.as_deref() {
                oubliette_boot::check_cmdline_extra(&e.id, extra)
                    .unwrap_or_else(|why| panic!("{}: {why}", e.id));
            }
        }
    }

    #[test]
    fn no_entry_is_served_from_an_excluded_host() {
        // A stick is a supply chain, and the digest only proves the file has not
        // changed since it was written down here --- it says nothing about what went
        // into the build. So where the bytes come from is part of what the catalog
        // decides, and the part of that decision a script can make is checked.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            // Every URL the catalog records, not just the image's.
            //
            // `checksum_url` was the omission that mattered: it is the file every
            // `sha256` here was copied from, scripts/verify-catalog.py fetches it
            // ahead of any sibling guess, and the digest it serves is what decides
            // whether an entry "agrees with its publisher". An entry could have named
            // a checksum file on an excluded host and passed the whole suite, which
            // would have put the authenticity re-check for that image in exactly the
            // supply chain this floor exists to keep out.
            //
            // `website` is here because the page shows it to the user.
            let mut urls: Vec<&String> = vec![&e.url];
            urls.extend(e.checksum_url.iter());
            urls.extend(e.website.iter());
            if let Some(pgp) = &e.openpgp {
                // The key and the signature decide whether the image is genuine, so
                // they matter at least as much as the image's own host.
                urls.push(&pgp.key);
                urls.push(&pgp.signature);
            }
            for url in urls {
                if let Some(bad) = oubliette_catalog::host_is_excluded(url) {
                    panic!("{}: {url} is served from {bad}", e.id);
                }
                assert!(url.starts_with("https://"), "{}: {url} is not https", e.id);
            }
        }
    }

    #[test]
    fn no_two_entries_point_at_the_same_image() {
        // Two ids for one file would download it twice, write it twice, and give the
        // boot menu two entries that are the same image under different names.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        let mut urls: Vec<&str> = cat.entries.iter().map(|e| e.url.as_str()).collect();
        urls.sort_unstable();
        let before = urls.len();
        urls.dedup();
        assert_eq!(before, urls.len(), "two catalog entries share a url");
    }

    #[test]
    fn every_entry_says_what_it_is() {
        // The description is the only thing distinguishing fourteen Debian-family
        // entries from each other on the selection step.
        let cat = oubliette_catalog::Catalog::from_toml(BUILTIN_CATALOG).unwrap();
        for e in &cat.entries {
            assert!(!e.name.trim().is_empty(), "{}: no name", e.id);
            assert!(!e.description.trim().is_empty(), "{}: no description", e.id);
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
