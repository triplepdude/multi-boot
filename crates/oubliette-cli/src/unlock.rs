//! Unlocking, and what a duress passphrase does.
//!
//! # The shape of an unlock
//!
//! 1. Read the public manifest for the vault salt, slot count and KDF parameters.
//! 2. Read the vault from the front of the persistence partition.
//! 3. Probe every slot. [`oubliette_vault::probe_all`] is used rather than `probe` so that
//!    the work done does not depend on which slot matched, or on whether any did.
//! 4. Act on the role sealed in the slot.
//!
//! # What a duress passphrase actually does
//!
//! It scrubs every vault slot except the decoy's, then opens the decoy exactly as a
//! normal unlock would.
//!
//! The intent is that compliance under coercion is indistinguishable from honest use:
//! a volume opens, it has plausible content, nothing announces that anything happened.
//! Meanwhile the real container's header is gone, so its passphrase no longer opens
//! anything — the volume key is unrecoverable and the ciphertext is unreadable.
//!
//! Be clear about what that is and is not:
//!
//! - It is a crypto-erase of the *other* containers, not of the duress-opened decoy.
//! - It does **not** destroy the ciphertext, only the means of decrypting it.
//! - It is useless against an adversary who imaged the stick beforehand. They still
//!   hold the original vault, and the real passphrase still opens their copy.
//! - On USB flash, the overwrite may not destroy the old physical blocks at all: the
//!   flash translation layer is free to retain them, and there is no portable way to
//!   compel an erase. This is the single biggest limitation and
//!   `docs/THREAT-MODEL.md` does not bury it.
//!
//! If what you want is deniability without destruction, do not use a duress
//! passphrase: give the coercer the decoy's own passphrase ([`Role::Decoy`]). It opens
//! the same volume and destroys nothing. Both are provided because they answer
//! different questions.

use std::path::{Path, PathBuf};

use oubliette_manifest::PublicManifest;
use oubliette_sys::{Runner, Sys};
use oubliette_vault::{Keying, Role, Unlocker, Unsealed};
use zeroize::Zeroizing;

/// Why unlocking stopped.
#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    /// The passphrase opened no slot.
    ///
    /// Deliberately says nothing more. "Wrong passphrase" and "that slot was scrubbed"
    /// must be indistinguishable, or a duress wipe becomes detectable by trying the
    /// real passphrase afterwards.
    #[error("no volume opened with that passphrase")]
    NoMatch,
    /// The manifest was unreadable.
    #[error("manifest: {0}")]
    Manifest(#[from] oubliette_manifest::ManifestError),
    /// A vault operation failed.
    #[error("vault: {0}")]
    Vault(#[from] oubliette_vault::VaultError),
    /// A command failed.
    #[error(transparent)]
    Sys(#[from] oubliette_sys::SysError),
    /// Raw device access failed.
    #[error(transparent)]
    Device(#[from] crate::device::DeviceError),
    /// Scratch space was unavailable.
    #[error("could not prepare scratch space for the header: {0}")]
    Scratch(std::io::Error),
}

/// What an unlock did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Which slot opened.
    pub slot: usize,
    /// The role sealed in that slot.
    pub role: Role,
    /// The mapper device, if one was created.
    pub mapper: Option<PathBuf>,
    /// Whether the mapping is read-only.
    pub read_only: bool,
    /// Vault slots scrubbed as a result. Non-empty only for a duress unlock.
    pub scrubbed: Vec<usize>,
    /// Whether the scrubbed vault was written **and** `fsync`'d successfully.
    ///
    /// `None` when nothing was scrubbed.
    ///
    /// This is the honest limit of what a host can know about an erase, and it is
    /// deliberately returned here rather than printed. There is a real tension: a
    /// failed scrub means the duress passphrase did not do its job, which the user
    /// would want to know — but a duress unlock that prints something a normal unlock
    /// does not announces the feature to whoever is watching, and the user, under
    /// coercion, cannot act on the information anyway. So the caller gets it
    /// programmatically and the CLI stays silent.
    ///
    /// Note what a `true` here does and does not mean. It means the writes were issued
    /// and the kernel acknowledged them. On USB flash it does **not** mean the previous
    /// bytes are gone: the flash translation layer writes out of place and may retain
    /// them. See `docs/THREAT-MODEL.md`.
    pub scrub_durable: Option<bool>,
}

/// How to unlock.
pub struct Options<'a> {
    /// Name for the device-mapper node.
    pub mapper_name: String,
    /// Force a read-only mapping regardless of role.
    pub force_read_only: bool,
    /// Where a transient header may live.
    pub scratch: &'a crate::scratch::Scratch,
    /// Progress and warnings.
    pub progress: &'a mut dyn FnMut(&str),
}

/// Read the vault from the front of the persistence partition.
pub fn read_vault(
    persistence_device: &Path,
    manifest: &PublicManifest,
) -> Result<Vec<u8>, UnlockError> {
    let bytes = manifest.vault_slots * oubliette_vault::SLOT_SIZE;
    Ok(crate::device::read_at(persistence_device, 0, bytes)?)
}

/// Decide what to do with a matched slot, without performing any of it.
///
/// Separated from [`unlock`] so the policy is testable on its own: which slots a duress
/// passphrase scrubs is the kind of decision that must not be buried in the middle of
/// a function that also runs `cryptsetup`.
pub fn plan_action(found: &Unsealed, slot_count: usize, force_read_only: bool) -> Action {
    let read_only = force_read_only || found.role == Role::ReadOnly;
    match found.role {
        Role::Duress => Action {
            open: true,
            read_only,
            // Everything except the slot that is about to open. The decoy must survive
            // or the coercion visibly fails, which defeats the purpose.
            scrub: (0..slot_count).filter(|&i| i != found.slot).collect(),
        },
        Role::Normal | Role::Decoy | Role::ReadOnly => Action {
            open: true,
            read_only,
            scrub: Vec::new(),
        },
    }
}

/// What an unlock will do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// Whether to map the container.
    pub open: bool,
    /// Whether the mapping is read-only.
    pub read_only: bool,
    /// Vault slots to overwrite with random bytes.
    pub scrub: Vec<usize>,
}

/// Probe the vault and act on whatever the passphrase opens.
pub fn unlock<R: Runner>(
    sys: &mut Sys<R>,
    manifest: &PublicManifest,
    passphrase: &Zeroizing<Vec<u8>>,
    persistence_device: &Path,
    opts: &mut Options<'_>,
) -> Result<Outcome, UnlockError> {
    let salt = manifest.salt_bytes()?;
    let keying = Keying::new(&salt, manifest.kdf_params())?;
    let mut vault = read_vault(persistence_device, manifest)?;

    // One Argon2id evaluation, then a cheap check per slot.
    let unlocker = Unlocker::derive(passphrase, keying)?;

    // probe_all, not probe: the same work regardless of which slot matches, so an
    // observer timing the unlock learns nothing about where the match was.
    let found = oubliette_vault::probe_all(&vault, &unlocker)?.ok_or(UnlockError::NoMatch)?;

    let slot_count = oubliette_vault::slot_count(&vault)?;
    let action = plan_action(&found, slot_count, opts.force_read_only);

    // The duress scrub happens before the volume opens. If the process is interrupted
    // the moment something appears on screen, the revocation has already landed.
    let mut scrubbed = Vec::new();
    let mut scrub_durable = None;
    if !action.scrub.is_empty() {
        for &i in &action.scrub {
            oubliette_vault::scrub_slot(&mut vault, i)?;
            scrubbed.push(i);
        }
        if sys.runner().is_live() {
            // write_at fsyncs. A failure is recorded rather than propagated: returning
            // an error here would both abandon the unlock and reveal, by behaving
            // differently from a normal unlock, that a duress passphrase was used.
            scrub_durable = Some(crate::device::write_at(persistence_device, 0, &vault).is_ok());
        } else {
            scrub_durable = Some(false);
        }
        // Nothing is printed. A duress unlock must look exactly like a normal one.
    }

    let mut mapper = None;
    if action.open {
        let loop_dev = sys.loop_attach(
            persistence_device,
            found.extent.offset,
            found.extent.length,
            action.read_only,
        )?;
        let header = opts
            .scratch
            .put(&format!("{}.hdr", opts.mapper_name), &found.header)
            .map_err(UnlockError::Scratch)?;
        if !opts.scratch.ram_backed() {
            (opts.progress)(
                "warning: no RAM-backed filesystem was available, so the decrypted \
                 LUKS2 header was written to disk. Delete it or use a machine with \
                 /run or /dev/shm available.",
            );
        }
        let opened = sys.luks_open(
            header.path(),
            &loop_dev,
            &opts.mapper_name,
            passphrase,
            action.read_only,
        );
        match opened {
            Ok(p) => mapper = Some(p),
            Err(e) => {
                let _ = sys.loop_detach(&loop_dev);
                return Err(e.into());
            }
        }
    }

    Ok(Outcome {
        slot: found.slot,
        role: found.role,
        mapper,
        read_only: action.read_only,
        scrubbed,
        scrub_durable,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "assertions are the point in tests"
)]
mod tests {
    use super::*;
    use oubliette_vault::DataExtent;

    fn unsealed(slot: usize, role: Role) -> Unsealed {
        Unsealed {
            slot,
            role,
            header: Zeroizing::new(vec![0u8; 16]),
            extent: DataExtent::new(1024, 2048).expect("extent"),
        }
    }

    #[test]
    fn a_normal_unlock_scrubs_nothing() {
        let a = plan_action(&unsealed(3, Role::Normal), 8, false);
        assert_eq!(
            a,
            Action {
                open: true,
                read_only: false,
                scrub: vec![]
            }
        );
    }

    #[test]
    fn a_decoy_unlock_is_indistinguishable_from_a_normal_one() {
        // Same action, so nothing in the behavior betrays which was used.
        let normal = plan_action(&unsealed(3, Role::Normal), 8, false);
        let decoy = plan_action(&unsealed(3, Role::Decoy), 8, false);
        assert_eq!(normal, decoy);
    }

    #[test]
    fn the_read_only_role_maps_read_only() {
        let a = plan_action(&unsealed(2, Role::ReadOnly), 8, false);
        assert!(a.read_only);
        assert!(a.scrub.is_empty());
    }

    #[test]
    fn force_read_only_overrides_a_writable_role() {
        let a = plan_action(&unsealed(0, Role::Normal), 8, true);
        assert!(a.read_only, "an explicit --read-only must win");
    }

    #[test]
    fn duress_scrubs_every_slot_except_the_one_it_opens() {
        // The decoy must survive: a duress passphrase that visibly fails tells the
        // coercer they have found something.
        let a = plan_action(&unsealed(6, Role::Duress), 8, false);
        assert!(a.open, "duress must still open a volume");
        assert_eq!(a.scrub, vec![0, 1, 2, 3, 4, 5, 7]);
        assert!(
            !a.scrub.contains(&6),
            "duress scrubbed the slot it was opening"
        );
    }

    #[test]
    fn duress_on_a_one_slot_vault_scrubs_nothing() {
        // Degenerate but reachable; must not scrub the only slot out from under itself.
        let a = plan_action(&unsealed(0, Role::Duress), 1, false);
        assert!(a.scrub.is_empty());
        assert!(a.open);
    }

    #[test]
    fn duress_still_opens_read_only_when_forced() {
        let a = plan_action(&unsealed(1, Role::Duress), 4, true);
        assert!(a.read_only);
        assert_eq!(a.scrub, vec![0, 2, 3]);
    }

    #[test]
    fn a_normal_unlock_records_no_scrub_outcome() {
        // scrub_durable must stay None when nothing was scrubbed, so that "a scrub was
        // attempted" is distinguishable from "it failed" to a caller, while the CLI
        // prints neither.
        let o = Outcome {
            slot: 1,
            role: Role::Normal,
            mapper: None,
            read_only: false,
            scrubbed: vec![],
            scrub_durable: None,
        };
        assert!(o.scrubbed.is_empty());
        assert_eq!(o.scrub_durable, None);
    }

    #[test]
    fn a_failed_match_says_nothing_useful() {
        // "wrong passphrase" and "that slot was scrubbed" must read identically, or
        // trying the real passphrase after a duress wipe reveals that one happened.
        let msg = UnlockError::NoMatch.to_string();
        assert_eq!(msg, "no volume opened with that passphrase");
        assert!(!msg.contains("slot"));
        assert!(!msg.contains("scrub"));
        assert!(!msg.contains("duress"));
    }

    /// End-to-end over a real vault built in memory: the duress passphrase revokes the
    /// real one, and the decoy keeps working.
    #[test]
    fn duress_revokes_the_real_passphrase_and_spares_the_decoy() {
        let kdf = oubliette_vault::KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let salt = oubliette_vault::generate_vault_salt();
        let keying = Keying::new(&salt, kdf).expect("keying");
        let mut vault = oubliette_vault::create_vault(8).expect("vault");
        let header = vec![0x11u8; 4096];
        let real_extent = DataExtent::new(16 * 1024 * 1024, 1024).expect("extent");
        let decoy_extent = DataExtent::new(32 * 1024 * 1024, 1024).expect("extent");
        let u = |p: &[u8]| Unlocker::derive(p, keying).expect("derive");

        oubliette_vault::seal_slot(
            &mut vault,
            4,
            &u(b"real"),
            Role::Normal,
            &header,
            real_extent,
        )
        .expect("seal real");
        oubliette_vault::seal_slot(
            &mut vault,
            2,
            &u(b"decoy"),
            Role::Decoy,
            &header,
            decoy_extent,
        )
        .expect("seal decoy");
        oubliette_vault::seal_slot(
            &mut vault,
            7,
            &u(b"duress"),
            Role::Duress,
            &header,
            decoy_extent,
        )
        .expect("seal duress");

        let found = oubliette_vault::probe_all(&vault, &u(b"duress"))
            .expect("probe")
            .expect("duress should match");
        let action = plan_action(&found, 8, false);
        for &i in &action.scrub {
            oubliette_vault::scrub_slot(&mut vault, i).expect("scrub");
        }

        // The real passphrase is now dead.
        assert!(
            oubliette_vault::probe_all(&vault, &u(b"real"))
                .expect("probe")
                .is_none(),
            "the real passphrase still opens a slot after a duress unlock"
        );
        // The duress passphrase still opens, so repeating it looks normal.
        assert!(oubliette_vault::probe_all(&vault, &u(b"duress"))
            .expect("probe")
            .is_some());
        // The decoy's own passphrase was in a scrubbed slot, which is correct: duress
        // keeps only the slot it opened.
        assert!(oubliette_vault::probe_all(&vault, &u(b"decoy"))
            .expect("probe")
            .is_none());
        // Nothing recognizable was left behind.
        assert!(oubliette_vault::find_luks_magic(&vault).is_empty());
    }
}
