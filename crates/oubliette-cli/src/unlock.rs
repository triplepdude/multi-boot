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
//! It scrubs every vault slot except the one the duress passphrase itself opened, then
//! opens that slot's volume -- the decoy -- exactly as a normal unlock would.
//!
//! So the decoy's *volume* survives and the decoy's own *passphrase* does not: it lives
//! in one of the scrubbed slots and stops working. That matters for the advice this file
//! used to give in the same breath, to hand a coercer the decoy's own passphrase -- a
//! duress unlock has already revoked it. `docs/DURESS.md` says this correctly, and so
//! does the test below; this header was the one place that claimed the decoy's slot was
//! spared.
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
//! passphrase: give the coercer the decoy's own passphrase. It opens the same volume
//! and destroys nothing. Both are provided because they answer different questions.
//!
//! Neither passphrase says what it is to whoever holds it afterwards. A decoy is
//! sealed as an ordinary volume (see `RoleSpec::sealed_as`), and a duress unlock
//! re-seals the slot it keeps as one (see [`revoke`]); [`Role::Decoy`] is only ever
//! read from a stick provisioned before the first of those.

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
    /// The manifest's slot count does not describe a readable size.
    #[error(
        "the manifest asks for {slots} vault slots, which is not a readable size. The \
         manifest on this stick is wrong."
    )]
    UnreadableVaultSize {
        /// What the manifest claimed.
        slots: usize,
    },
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
    // Checked, like the helper's copy of this multiply and `create_vault`'s. The count
    // comes from the stick's own manifest, so a wrapped product reads a buffer smaller
    // than the slot count it was derived from -- and `slot_count` then derives the
    // authoritative count from that buffer's length, so the two silently disagree.
    // This is the last of the three instances; the other two were already checked and
    // this one was not.
    let bytes = manifest
        .vault_slots
        .checked_mul(oubliette_vault::SLOT_SIZE)
        .ok_or(UnlockError::UnreadableVaultSize {
            slots: manifest.vault_slots,
        })?;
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
            // Everything except the slot that is about to open -- which is the duress
            // slot, not the decoy's. The decoy *volume* must survive or the coercion
            // visibly fails, and it does: this slot seals the same extent. The decoy's
            // own slot is scrubbed with the rest, so its passphrase stops working.
            scrub: (0..slot_count).filter(|&i| i != found.slot).collect(),
        },
        Role::Normal | Role::Decoy | Role::ReadOnly => Action {
            open: true,
            read_only,
            scrub: Vec::new(),
        },
    }
}

/// A duress unlock's revocation, on the vault in memory: scrub the slots
/// [`plan_action`] named, and re-seal the slot that opened as an ordinary volume.
///
/// Returns the slots scrubbed. Writing the vault back is the caller's, because only a
/// live run writes anything.
///
/// The re-seal is the second half. The slot that opened kept its `Duress` byte, so
/// anyone later given this passphrase could read it back -- with this crate, or with
/// `oubliette-unlock --print-role` -- and hold proof that a wipe was triggered, the
/// exposure DURESS.md describes. Re-sealed with the same passphrase, header and
/// extent, it is an ordinary passphrase for the decoy's volume, and typing it again
/// opens that and scrubs nothing. Its failure is not propagated, for the reason the
/// write-back's is not: the slot was unsealed a moment ago, so sealing it again cannot
/// fail for any reason but a bug, and an unlock that then failed would differ from a
/// normal one. The slot would keep its old byte, as every slot did before this.
pub fn revoke(
    vault: &mut [u8],
    unlocker: &Unlocker,
    found: &Unsealed,
    scrub: &[usize],
) -> Result<Vec<usize>, UnlockError> {
    let mut scrubbed = Vec::new();
    for &i in scrub {
        oubliette_vault::scrub_slot(vault, i)?;
        scrubbed.push(i);
    }
    let _ = oubliette_vault::seal_slot(
        vault,
        found.slot,
        unlocker,
        Role::Normal,
        &found.header,
        found.extent,
    );
    Ok(scrubbed)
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
        scrubbed = revoke(&mut vault, &unlocker, &found, &action.scrub)?;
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
        // Detach on failure, as the luks_open arm below does. Returning straight
        // through here left the loop device attached over the container with nothing
        // said about it, so the partition stayed held open: a later `provision` on the
        // same stick fails at `sgdisk --zap-all` with a busy device, and every retry
        // of `unlock` burns another loop device because loop_attach uses --find.
        let header = match opts
            .scratch
            .put(&format!("{}.hdr", opts.mapper_name), &found.header)
        {
            Ok(h) => h,
            Err(e) => {
                let _ = sys.loop_detach(&loop_dev);
                return Err(UnlockError::Scratch(e));
            }
        };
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
            Ok(p) => {
                mapper = Some(p);
                // Detached now, lazily. dm-crypt holds the loop device, so the kernel
                // does not free it; it marks it to go away on its own when the mapping
                // is closed. Left attached, it outlived the volume: `cryptsetup close`
                // does not detach a loop device it did not create, nothing here closes
                // one, so /dev/loopN stayed bound to the persistence partition at the
                // container's exact offset and size, in `losetup -a` and sysfs for
                // anyone to read, until the next reboot. Measured: `losetup --detach`
                // on a loop device something holds returns 0 and sets autoclear, and
                // the device is gone the moment the holder lets go. Not checked: the
                // volume is open either way, and this is tidiness, not the unlock.
                let _ = sys.loop_detach(&loop_dev);
            }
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
    clippy::panic,
    reason = "assertions are the point in tests"
)]
mod tests {
    use super::*;

    #[test]
    fn a_slot_count_that_is_not_a_readable_size_is_refused_by_name() {
        // The last of three copies of `slots * SLOT_SIZE`; the other two were already
        // checked. A wrapped product reads a buffer smaller than the slot count it came
        // from, and `slot_count` then takes that buffer's length as authoritative, so
        // the two disagree silently -- in the helper that means a duress scrub covering
        // fewer slots than the vault has.
        let mut m = PublicManifest {
            format_version: 1,
            name: "absurd".into(),
            layout: oubliette_manifest::LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
            // Enough that multiplying by the 2 MiB slot size cannot be represented.
            vault_slots: usize::MAX / 2,
            kdf: oubliette_manifest::KdfSpec::default(),
            vault_salt: "0".repeat(64),
            isos: vec![],
        };
        let missing = std::path::Path::new("/nonexistent/oubliette-persistence");
        let err = read_vault(missing, &m).expect_err("that size cannot be read");
        assert!(
            matches!(err, UnlockError::UnreadableVaultSize { .. }),
            "refused for the wrong reason: {err:?}"
        );
        assert!(err.to_string().contains("not a readable size"), "{err}");

        // A sane count gets past the multiply and fails on the device instead, which
        // is the right place for it to fail.
        m.vault_slots = 8;
        let err = read_vault(missing, &m).expect_err("there is no such device");
        assert!(
            !matches!(err, UnlockError::UnreadableVaultSize { .. }),
            "8 slots is a readable size: {err:?}"
        );
    }
    use oubliette_sys::DryRun;
    use oubliette_vault::DataExtent;

    fn unsealed(slot: usize, role: Role) -> Unsealed {
        Unsealed {
            slot,
            role,
            header: Zeroizing::new(vec![0u8; 16]),
            extent: DataExtent::new(1024, 2048).expect("extent"),
        }
    }

    /// The loop device is attached before the recovered header is written to scratch,
    /// and that write can fail: a full or read-only directory, which is reachable
    /// because Scratch falls back to the temp dir when neither /run nor /dev/shm is
    /// usable. Nothing else detaches it, so without cleanup the container stays held
    /// open -- a later `provision` on the same stick then fails at `sgdisk --zap-all`
    /// with a busy device, and each retry of `unlock` consumes another loop device
    /// because loop_attach uses --find.
    ///
    /// The failure is provoked with a mapper name containing a path separator, so that
    /// `put` targets a directory that does not exist. That trigger is artificial; the
    /// error path it reaches is the one a full disk reaches.
    #[test]
    fn a_failed_scratch_write_still_detaches_the_loop_device() {
        let kdf = oubliette_manifest::KdfSpec {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let salt_hex = "ab".repeat(32);
        let salt = oubliette_manifest::parse_vault_salt(&salt_hex).expect("salt");
        let keying = Keying::new(&salt, kdf.into()).expect("keying");

        let mut vault = oubliette_vault::create_vault(8).expect("vault");
        oubliette_vault::seal_slot(
            &mut vault,
            1,
            &Unlocker::derive(b"open-me", keying).expect("derive"),
            Role::Normal,
            &vec![0x22u8; 4096],
            DataExtent::new(16 * 1024 * 1024, 4096).expect("extent"),
        )
        .expect("seal");

        let work = std::env::temp_dir().join(format!("oubliette-leak-{}", std::process::id()));
        std::fs::create_dir_all(&work).expect("work dir");
        let device = work.join("persistence.img");
        std::fs::write(&device, &vault).expect("write vault");

        let manifest = PublicManifest {
            format_version: 1,
            name: "leak".into(),
            layout: oubliette_manifest::LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
            vault_slots: 8,
            kdf,
            vault_salt: salt_hex,
            isos: vec![],
        };

        let scratch = crate::scratch::Scratch::at(work.join("scratch"), true).expect("scratch");
        // Removing the directory out from under it is what makes `scratch.put` fail.
        //
        // This used to be done with a mapper name containing a separator, which no
        // longer works: `Scratch::put` reduces a name to one safe path component now,
        // because these names are built from container names and a container called
        // `../../x` wrote a detached LUKS2 header outside the scratch directory. So the
        // write has to be made to fail for a reason that is still a reason.
        std::fs::remove_dir_all(scratch.dir()).expect("remove the scratch directory");
        let mut noted = |_: &str| {};
        let mut opts = Options {
            mapper_name: "nested-name".into(),
            force_read_only: false,
            scratch: &scratch,
            progress: &mut noted,
        };

        let mut sys = Sys::new(DryRun::default());
        let err = unlock(
            &mut sys,
            &manifest,
            &Zeroizing::new(b"open-me".to_vec()),
            &device,
            &mut opts,
        )
        .expect_err("the scratch write must fail for this test to mean anything");
        assert!(
            matches!(err, UnlockError::Scratch(_)),
            "expected the scratch write to be what failed, got {err:?}"
        );

        let lines: Vec<String> = sys.runner().recorded.iter().map(|i| i.redacted()).collect();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("losetup") && l.contains("--find")),
            "the test never got as far as attaching a loop device: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("losetup") && l.contains("--detach")),
            "the loop device was left attached after the scratch write failed: {lines:?}"
        );

        let _ = std::fs::remove_dir_all(&work);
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

    /// A vault on disk with one `Normal` and one `Duress` slot, and the manifest that
    /// describes it, so `unlock` can be called for real against a file.
    ///
    /// Argon2 at 32 KiB and one pass: enough to be the real derivation, cheap enough to
    /// run twice in a unit test.
    fn a_stick_with_a_real_vault(dir: &Path) -> (PathBuf, PublicManifest) {
        let kdf = oubliette_vault::KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let salt = oubliette_vault::generate_vault_salt();
        let keying = Keying::new(&salt, kdf).expect("keying");
        let u = |p: &[u8]| Unlocker::derive(p, keying).expect("derive");
        let mut vault = oubliette_vault::create_vault(2).expect("vault");
        let header = vec![0x11u8; 4096];
        let extent = DataExtent::new(16 * 1024 * 1024, 1024).expect("extent");
        oubliette_vault::seal_slot(&mut vault, 0, &u(b"real"), Role::Normal, &header, extent)
            .expect("seal real");
        oubliette_vault::seal_slot(&mut vault, 1, &u(b"duress"), Role::Duress, &header, extent)
            .expect("seal duress");

        let device = dir.join("persistence.img");
        std::fs::write(&device, &vault).expect("write the vault");
        let manifest = PublicManifest {
            format_version: 1,
            name: "t".into(),
            layout: oubliette_manifest::LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
            vault_slots: 2,
            kdf: oubliette_manifest::KdfSpec {
                m_cost_kib: kdf.m_cost_kib,
                t_cost: kdf.t_cost,
                p_cost: kdf.p_cost,
            },
            vault_salt: salt.iter().map(|b| format!("{b:02x}")).collect(),
            isos: vec![],
        };
        (device, manifest)
    }

    #[test]
    fn an_opened_volume_does_not_leave_its_loop_device_behind() {
        /* The bounded loop device stayed attached after the volume was closed: nothing
         * detached it, and `cryptsetup close` does not detach a loop device it did not
         * create. It is detached right after the open now, which the kernel turns into
         * "go away when the mapping does", since dm-crypt is holding it.
         *
         * Mutation: dropping the detach after a successful open leaves no `--detach`
         * after the `open`. */
        let scratch = crate::scratch::Scratch::unique_for_test("unlock-detach").expect("scratch");
        let (device, manifest) = a_stick_with_a_real_vault(scratch.dir());
        let mut progress = |_: &str| {};
        let mut opts = Options {
            mapper_name: "oubliette-test".into(),
            force_read_only: false,
            scratch: &scratch,
            progress: &mut progress,
        };
        let mut sys = Sys::new(oubliette_sys::DryRun::default());
        unlock(
            &mut sys,
            &manifest,
            &Zeroizing::new(b"real".to_vec()),
            &device,
            &mut opts,
        )
        .expect("the real passphrase should open its slot");
        let lines: Vec<String> = sys.runner().recorded.iter().map(|i| i.redacted()).collect();
        let open = lines
            .iter()
            .position(|l| l.starts_with("cryptsetup open"))
            .unwrap_or_else(|| panic!("nothing was opened: {lines:?}"));
        assert!(
            lines[open..]
                .iter()
                .any(|l| l.starts_with("losetup") && l.contains("--detach")),
            "the loop device is left attached after the open: {lines:?}"
        );
        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    #[test]
    fn a_normal_unlock_records_no_scrub_outcome() {
        // `scrub_durable` must stay None when nothing was scrubbed, so a caller can
        // tell "a scrub was attempted and failed" from "there was nothing to scrub"
        // while the CLI prints neither.
        //
        // This test used to build an `Outcome` literal with `scrubbed: vec![]` and
        // `scrub_durable: None` and then assert that those two fields held what the
        // test itself had just written into them. It never called `unlock` or even
        // `plan_action`, so every line of the code it names could have been deleted
        // with the test still green. It now runs the real thing: a real Argon2
        // derivation against a real sealed vault in a file, through `unlock` itself.
        let scratch = crate::scratch::Scratch::unique_for_test("unlock-normal").expect("scratch");
        let (device, manifest) = a_stick_with_a_real_vault(scratch.dir());

        let mut log = Vec::new();
        let mut progress = |s: &str| log.push(s.to_string());
        let mut opts = Options {
            mapper_name: "oubliette-test".into(),
            force_read_only: false,
            scratch: &scratch,
            progress: &mut progress,
        };
        let mut sys = Sys::new(oubliette_sys::DryRun::default());
        let o = unlock(
            &mut sys,
            &manifest,
            &Zeroizing::new(b"real".to_vec()),
            &device,
            &mut opts,
        )
        .expect("the real passphrase should open its slot");

        assert_eq!(o.slot, 0);
        assert_eq!(o.role, Role::Normal);
        assert!(!o.read_only);
        assert!(o.scrubbed.is_empty(), "{:?}", o.scrubbed);
        assert_eq!(o.scrub_durable, None);

        // And the distinction is a real one: the duress passphrase on the same vault
        // fills both fields. Without this, a `scrub_durable` hard-wired to None would
        // satisfy everything above.
        let mut progress = |s: &str| log.push(s.to_string());
        let mut opts = Options {
            mapper_name: "oubliette-test".into(),
            force_read_only: false,
            scratch: &scratch,
            progress: &mut progress,
        };
        let d = unlock(
            &mut sys,
            &manifest,
            &Zeroizing::new(b"duress".to_vec()),
            &device,
            &mut opts,
        )
        .expect("the duress passphrase should open its slot");
        assert_eq!(d.slot, 1);
        assert_eq!(d.role, Role::Duress);
        assert_eq!(d.scrubbed, vec![0]);
        assert_eq!(d.scrub_durable, Some(false), "a dry run writes nothing");

        std::fs::remove_dir_all(scratch.dir()).ok();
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
        // The function `unlock` calls, rather than a loop of this test's own: this
        // used to scrub here by hand, so it proved the policy and nothing about the
        // code that carries it out.
        let scrubbed = revoke(&mut vault, &u(b"duress"), &found, &action.scrub).expect("revoke");
        assert_eq!(scrubbed, action.scrub);

        // The real passphrase is now dead.
        assert!(
            oubliette_vault::probe_all(&vault, &u(b"real"))
                .expect("probe")
                .is_none(),
            "the real passphrase still opens a slot after a duress unlock"
        );
        // The duress passphrase still opens, so repeating it looks normal -- and it now
        // says it is an ordinary passphrase for the decoy's volume, so whoever is given
        // it afterwards cannot read back that a wipe was triggered. Mutation: without
        // the re-seal in `revoke`, it still unseals as `Duress`.
        let after = oubliette_vault::probe_all(&vault, &u(b"duress"))
            .expect("probe")
            .expect("the duress passphrase must still open");
        assert_eq!(
            after.role,
            Role::Normal,
            "the slot still says it was duress"
        );
        assert_eq!((after.slot, after.extent), (7, decoy_extent));
        // The decoy's own passphrase was in a scrubbed slot, which is correct: duress
        // keeps only the slot it opened.
        assert!(oubliette_vault::probe_all(&vault, &u(b"decoy"))
            .expect("probe")
            .is_none());
        // Nothing recognizable was left behind.
        assert!(oubliette_vault::find_luks_magic(&vault).is_empty());
    }
}
