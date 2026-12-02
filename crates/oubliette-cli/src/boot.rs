//! Installing the boot chain onto a provisioned stick.
//!
//! Three steps, in order:
//!
//! 1. Build `BOOTX64.EFI` from the host's GRUB modules with `grub-mkimage`. Nothing
//!    prebuilt ships in this repository, so the bootloader is produced from source on
//!    the machine doing the provisioning.
//! 2. Generate `grub.cfg` from the catalog with [`oubliette_boot`].
//! 3. Write both onto the ESP with mtools, which needs no mount and therefore no vfat
//!    driver or privileged mount on the host.
//!
//! The EFI binary goes to `/EFI/BOOT/BOOTX64.EFI`, the removable-media fallback path
//! every UEFI implementation is required to try, and `grub.cfg` to `/EFI/oubliette/`,
//! matching the prefix compiled into the image.
//!
//! Unpatched upstream GRUB throughout. See `docs/BOOT-CHAIN.md` for why no patched
//! bootloader, no virtual CD-ROM driver and no initramfs rewriting is needed for the
//! Linux families this supports.

use std::path::{Path, PathBuf};

use oubliette_boot::{MenuOptions, PayloadLocation};
use oubliette_manifest::PublicManifest;
use oubliette_sys::{FatRead, Runner, Sys};

/// Where the EFI binary is placed on the ESP.
pub const EFI_FALLBACK_PATH: &str = "/EFI/BOOT/BOOTX64.EFI";

/// GRUB's prefix: the directory it looks in for `grub.cfg`.
pub const GRUB_PREFIX: &str = "/EFI/oubliette";

/// Directories created on the ESP.
const ESP_DIRS: &[&str] = &["/EFI", "/EFI/BOOT", "/EFI/oubliette"];

/// Where `boot.conf` is written on the ESP.
///
/// On the ESP rather than the payload partition because the initramfs hooks that read
/// it have a FAT driver available (the firmware needed one) but may not have exFAT.
pub const BOOT_CONF_PATH: &str = "/EFI/oubliette/boot.conf";

/// Why installing the boot chain stopped.
#[derive(Debug, thiserror::Error)]
pub enum BootInstallError {
    /// A command failed.
    #[error(transparent)]
    Sys(#[from] oubliette_sys::SysError),
    /// The menu could not be generated.
    #[error("boot menu: {0}")]
    Menu(#[from] oubliette_boot::BootError),
    /// The boot configuration could not be built.
    #[error("boot configuration: {0}")]
    Config(String),
    /// Writing a temporary file failed.
    #[error("preparing {what}: {source}")]
    Io {
        /// What we were writing.
        what: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The statically linked helper could not be found.
    #[error(
        "the oubliette-unlock helper was not found, and the persistence entries cannot \
         boot without it. Build it with:\n  cargo build -p oubliette-unlock --profile \
         initramfs --target x86_64-unknown-linux-musl\nor pass --unlock-helper <path>"
    )]
    NoUnlockHelper,
    /// The archive could not be built from the helper and the configuration.
    #[error("building the initramfs archive: {0}")]
    Archive(String),
    /// The target's ESP does not carry the file provisioning writes, and `--yes` was
    /// not given. See [`confirm_target`].
    #[error(
        "refusing to write the boot chain to {device} without --yes: partition {esp} does \
         not carry {marker}, which provisioning writes onto every stick it makes, so this \
         does not look like an oubliette stick -- mtools said: {said}. Pass --yes to write \
         it anyway, or --dry-run to see what would be written."
    )]
    NotAnOublietteStick {
        /// The disk as named on the command line, resolved.
        device: String,
        /// Its first partition, which is where the boot chain goes.
        esp: String,
        /// The file that was looked for.
        marker: String,
        /// What mtools said when asked for it.
        said: String,
    },
    /// The target's ESP carries a boot chain written for another recipe, and `--yes`
    /// was not given. See [`recipe_mismatch`].
    #[error(
        "refusing to write the boot chain to {device} without --yes: the one on {esp} was \
         not written for this recipe -- {why}. Installing this recipe's would make every \
         passphrase for that stick fail at the boot prompt, which never says why. Check \
         --device and --recipe; pass --yes only if this recipe is the stick's and its \
         boot.conf is what is wrong."
    )]
    AnotherSticksBootChain {
        /// The disk as named on the command line, resolved.
        device: String,
        /// Its first partition.
        esp: String,
        /// What differs.
        why: String,
    },
}

/// What a would-be target's ESP said about having been provisioned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EspMarker {
    /// [`BOOT_CONF_PATH`] is there, provisioning wrote this ESP, and this is what the
    /// file says -- which stick it was written for. See [`recipe_mismatch`].
    Present(String),
    /// It is not, and this is what mtools said when asked for it.
    Absent(String),
}

/// Look on `esp_device` for the file provisioning leaves on every stick it makes.
///
/// `boot-install` writes BOOTX64.EFI, grub.cfg, boot.conf and the unlock archive onto
/// partition 1 of whatever disk it is named, with `mcopy -o`, straight at the block
/// device. The disk the running system uses is refused by
/// [`crate::provision::refuse_a_disk_in_use`]; that leaves every other disk with a FAT
/// first partition -- a second machine's drive in a dock, a camera's card, a stick that
/// is not this project's -- whose bootloader a mistyped /dev/sdX replaced without a
/// word. `provision` asks for `--yes` before it writes anything. This writes less, and
/// it writes.
///
/// The marker is [`BOOT_CONF_PATH`]. Provisioning writes it through [`install`]; it
/// carries a payload UUID and a vault salt nothing else puts on an ESP; and it is read
/// with the same mtools that write it, so asking needs no mount and no FAT driver. The
/// ESP is located the way the install locates it, by partition number from the recipe's
/// layout, so what is probed is what would be written.
pub fn esp_marker<R: Runner>(
    sys: &mut Sys<R>,
    esp_device: &Path,
) -> Result<EspMarker, BootInstallError> {
    Ok(match sys.fat_read(esp_device, BOOT_CONF_PATH)? {
        FatRead::Found(text) => EspMarker::Present(text),
        FatRead::Missing(said) => EspMarker::Absent(said),
    })
}

/// How the boot chain on a stick differs from the one `manifest` would write, if it
/// does: its vault salt, its slot count or its KDF -- the three things in boot.conf
/// that must be the stick's own for any passphrase to open anything.
///
/// The marker said only that some oubliette stick's ESP was there. Two sticks attached,
/// a mistyped /dev/sdX or crossed recipes, and the other stick's boot.conf was rewritten
/// with this recipe's salt: every passphrase for it then failed at the boot prompt,
/// silently by design, while the command printed that the boot chain was installed. A
/// slot count edited in the recipe after provisioning did worse without failing: fewer
/// slots left the high ones unprobed and unscrubbed by a duress unlock, more had the
/// helper read and scrub past the vault into the first container. The salt that tells
/// two sticks apart is in the very file the marker reads.
pub fn recipe_mismatch(boot_conf: &str, manifest: &PublicManifest) -> Option<String> {
    let on_stick = match oubliette_unlock::config::Config::parse(boot_conf) {
        Ok(c) => c,
        Err(e) => return Some(format!("its boot.conf could not be read ({e})")),
    };
    let salt = match manifest.salt_bytes() {
        Ok(s) => s,
        Err(e) => return Some(format!("the recipe's vault salt could not be read ({e})")),
    };
    if on_stick.vault_salt != salt {
        return Some(format!(
            "its vault salt is {}, and the recipe's is {}",
            hex::encode(on_stick.vault_salt),
            hex::encode(salt)
        ));
    }
    if on_stick.vault_slots != manifest.vault_slots {
        return Some(format!(
            "it has {} vault slots, and the recipe {}",
            on_stick.vault_slots, manifest.vault_slots
        ));
    }
    if on_stick.kdf != manifest.kdf_params() {
        return Some(format!(
            "its vault KDF is m={} KiB t={} p={}, and the recipe's m={} KiB t={} p={}",
            on_stick.kdf.m_cost_kib,
            on_stick.kdf.t_cost,
            on_stick.kdf.p_cost,
            manifest.kdf.m_cost_kib,
            manifest.kdf.t_cost,
            manifest.kdf.p_cost
        ));
    }
    None
}

/// Whether the boot chain may be written onto `device`, given what its ESP carries.
///
/// The decision on its own, with the probe's answer and the flag as its inputs, so the
/// four combinations are a unit test rather than something found out on a disk. An ESP
/// carrying the marker needs no flag. One without it is refused, naming the device, the
/// partition, the file looked for and what mtools said, unless `yes` -- which is for the
/// one legitimate case, an ESP that was wiped or re-formatted and is being given its
/// boot chain back.
pub fn confirm_target(
    marker: &EspMarker,
    yes: bool,
    device: &Path,
    esp: &Path,
    manifest: &PublicManifest,
) -> Result<(), BootInstallError> {
    match marker {
        EspMarker::Present(_) if yes => Ok(()),
        EspMarker::Present(conf) => match recipe_mismatch(conf, manifest) {
            None => Ok(()),
            Some(why) => Err(BootInstallError::AnotherSticksBootChain {
                device: device.display().to_string(),
                esp: esp.display().to_string(),
                why,
            }),
        },
        EspMarker::Absent(_) if yes => Ok(()),
        EspMarker::Absent(said) => Err(BootInstallError::NotAnOublietteStick {
            device: device.display().to_string(),
            esp: esp.display().to_string(),
            marker: BOOT_CONF_PATH.to_string(),
            said: said.clone(),
        }),
    }
}

/// Where the statically linked helper is looked for when no path is given.
///
/// Two places, in order, because there are two ways this tool runs. Inside the
/// installer image the helper is installed to the first by `image/build.sh`. On a
/// developer's machine it is wherever cargo put it, and the second is the path the
/// documented build command produces:
///
/// ```text
/// cargo build -p oubliette-unlock --profile initramfs --target x86_64-unknown-linux-musl
/// ```
pub const HELPER_SEARCH: &[&str] = &[
    "/usr/lib/oubliette/oubliette-unlock",
    "target/x86_64-unknown-linux-musl/initramfs/oubliette-unlock",
];

/// Find the statically linked `oubliette-unlock`.
///
/// Returns the first candidate that exists. The caller decides what a miss means,
/// which differs: an install that offers encrypted persistence cannot proceed without
/// it, and one that does not never looks.
pub fn find_unlock_helper() -> Option<PathBuf> {
    HELPER_SEARCH
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// The menu options an install uses.
///
/// One function because [`check_menu_generates`] has to ask for the same menu this
/// builds. A pre-flight that generated a slightly different one -- one fewer entry,
/// one option flipped -- would answer a question nobody asked, and would go on
/// answering it as the two drifted apart.
///
/// Public for the same reason: `oubliette boot-menu` is documented as a preview of
/// the menu a stick gets, and it built its own `MenuOptions` from `Default` -- no
/// verification entry, persistence only behind a flag -- so what it printed was not
/// the menu this writes. The preview asks here now, and a test in the binary compares
/// the two texts.
pub fn menu_options(payload_fs_uuid: &str, iso_dir: &str) -> MenuOptions {
    MenuOptions {
        payload: PayloadLocation::new(payload_fs_uuid, iso_dir),
        offer_persistence: true,
        // Costs one menu entry and nothing at boot unless chosen. The checksum list
        // it reads is written by `copy-images`; a missing list reads as a failed
        // check, which is the right answer, because unverifiable is not verified.
        offer_verification: true,
        ..Default::default()
    }
}

/// A placeholder payload UUID for the pre-flight generate.
///
/// `generate` refuses an empty one, and the real UUID does not exist yet -- mkfs
/// generates it, which happens long after the partition table is written. Everything
/// else the generator can refuse is decided by the recipe, so a syntactically
/// plausible stand-in gets past the one check that cannot be made early and leaves the
/// rest answering about the real recipe.
const PREFLIGHT_UUID: &str = "0000-0000";

/// Generate the menu and throw it away, to find out whether it can be generated.
///
/// The generator is the last step of provisioning and it refuses a good deal: an image
/// name carrying whitespace or an apostrophe, a volume identifier that would split the
/// kernel command line, extra parameters GRUB would expand, a missing payload UUID. By
/// the time it runs, the partition table has been rewritten, every filesystem has been
/// made, and the whole persistence partition has been overwritten with random bytes --
/// tens of minutes on a real stick, and all of it unrecoverable. Refusing *then* is
/// correct and useless: the disk the person asked to keep is already gone.
///
/// So the menu is generated once against the recipe before anything is written. It is
/// pure -- a `PublicManifest` and some options in, a `String` out, no device touched --
/// so the only cost is building a few kilobytes of text twice.
///
/// Checking the refusals one at a time was the alternative and is worse: the list would
/// be a copy of the generator's, maintained separately, and the first refusal added to
/// the generator without being added here would go back to arriving after the wipe.
/// Calling the generator cannot drift from the generator.
pub fn check_menu_generates(
    manifest: &PublicManifest,
    iso_dir: &str,
) -> Result<(), BootInstallError> {
    oubliette_boot::generate(manifest, &menu_options(PREFLIGHT_UUID, iso_dir))?;
    Ok(())
}

/// Build the `boot.conf` the shell hooks source and the unlock helper parses.
///
/// One function for both callers, and the device-mapper name taken from the menu
/// generator's own default rather than spelled again. grub.cfg puts
/// `rd.live.overlay=/dev/mapper/<name>` on the kernel line; boot.conf tells the helper
/// what to call the container it opens. Two spellings of that one name is a persistence
/// entry that unlocks the container under one name while the kernel waits for an
/// overlay under the other: the unlock succeeds, the boot continues, and the overlay is
/// silently not there -- on someone else's machine, with nothing on screen to say why.
///
/// It was spelled three times: a `"oubliette".to_string()` here, another in the
/// pre-flight, and `MenuOptions`' own default. Nothing compared them.
fn boot_conf(
    manifest: &PublicManifest,
    payload_uuid: &str,
    persistence_partition: u32,
) -> Result<String, BootInstallError> {
    Ok(oubliette_unlock::config::Config {
        payload_uuid: payload_uuid.to_string(),
        persistence_partition,
        vault_slots: manifest.vault_slots,
        vault_salt: manifest
            .salt_bytes()
            .map_err(|e| BootInstallError::Config(e.to_string()))?,
        kdf: manifest.kdf_params(),
        mapper: MenuOptions::default().mapper_name,
    }
    .render())
}

/// Resolve the unlock helper and build the archive from it, before anything is written.
///
/// Returns the resolved path so the caller can hand the same one to [`install`] rather
/// than resolve it a second time and possibly get a different answer.
///
/// The same reasoning as [`check_menu_generates`]: all three of these can fail, and all
/// three happen at the very end of provisioning, after the partition table is gone,
/// every filesystem is made, the persistence partition is full of random bytes and the
/// vault is sealed. The helper may not be installed; the file may not be readable; and
/// `initramfs::archive` refuses a helper that is not an ELF binary, because an archive
/// carrying something that cannot execute is an archive that will not unlock anything.
/// Finding any of that out afterwards means a wiped disk and no stick to show for it.
///
/// The installer already resolved the helper early for exactly this reason, with a
/// comment saying so. The command-line path did not, so `oubliette provision` on a
/// machine without the helper wiped the disk, spent most of an hour filling it, built
/// the vault, and then stopped.
///
/// The configuration is built from the recipe, which knows the salt, the slot count and
/// the KDF parameters before anything is written; only the payload filesystem UUID does
/// not exist yet, and nothing about the archive depends on its value.
pub fn check_unlock_helper(
    given: Option<&Path>,
    manifest: &PublicManifest,
    persistence_partition: u32,
) -> Result<PathBuf, BootInstallError> {
    Ok(build_archive(given, manifest, PREFLIGHT_UUID, persistence_partition)?.helper)
}

/// The initramfs archive, with the helper it was built from and the `boot.conf` in it.
struct UnlockArchive {
    /// Where the helper was found, resolved once.
    helper: PathBuf,
    /// The `boot.conf` the hooks source. It goes onto the ESP on its own as well, and
    /// this is the copy that went into the archive, so the two cannot differ.
    boot_conf: String,
    /// The cpio archive the persistence entries append to the distribution's initrd.
    bytes: Vec<u8>,
}

/// Resolve the helper, read it and build the archive, touching no device.
///
/// One function behind both [`check_unlock_helper`] and [`install`], so what the
/// pre-flight proves is what the install then does: the same resolution, the same read
/// and the same refusals from `initramfs::archive`. Each of those is decided by the host
/// alone -- the helper is not installed, or the file at the path given is not an ELF
/// binary -- and nothing about the stick changes the answer, which is what makes it
/// safe to ask before anything is written and wrong to ask after.
fn build_archive(
    given: Option<&Path>,
    manifest: &PublicManifest,
    payload_uuid: &str,
    persistence_partition: u32,
) -> Result<UnlockArchive, BootInstallError> {
    // Without the archive the persistence entries refuse to boot, by design: see the
    // comment in oubliette_boot::entry about why refusing beats a RAM overlay nobody is
    // told about. So a missing helper is an error here rather than a warning.
    let helper = match given {
        Some(path) => path.to_path_buf(),
        None => find_unlock_helper().ok_or(BootInstallError::NoUnlockHelper)?,
    };
    let helper_bytes = std::fs::read(&helper).map_err(|source| BootInstallError::Io {
        what: helper.display().to_string(),
        source,
    })?;
    let boot_conf = boot_conf(manifest, payload_uuid, persistence_partition)?;
    let bytes = oubliette_boot::initramfs::archive(&helper_bytes, &boot_conf)
        .map_err(|e| BootInstallError::Archive(e.to_string()))?;
    Ok(UnlockArchive {
        helper,
        boot_conf,
        bytes,
    })
}

/// Prove `grub-mkimage` can build the image, while nothing has been written.
///
/// The pre-flight required the `grub-mkimage` *binary* and nothing more. The modules it
/// needs are a separate package: on Debian and Ubuntu the binary is in `grub-common`
/// and `/usr/lib/grub/x86_64-efi/` is in `grub-efi-amd64-bin`. A host with one and not
/// the other passed `provision::REQUIRED_TOOLS`, had its disk repartitioned,
/// formatted, filled with CSPRNG output and sealed, and then failed here:
///
/// ```text
/// grub-mkimage: error: cannot open `/usr/lib/grub/x86_64-efi/moddep.lst': No such file
/// ```
///
/// Checked by building a throwaway image rather than by looking for a directory,
/// because that proves what is actually needed and nothing more: the binary, the module
/// tree wherever this host keeps it, and every name in `grub_modules()` -- a list this
/// code owns and could get wrong. Measured at 13 ms for all 29 modules, against the
/// tens of minutes the random fill takes.
///
/// The image is built into the scratch directory and dropped. It is not reused for the
/// real install: that one is built from the same inputs a moment later, and keeping
/// this one would mean the thing installed was the thing the pre-flight made rather
/// than the thing `install` makes.
pub fn check_grub_modules<R: Runner>(
    sys: &mut Sys<R>,
    scratch: &crate::scratch::Scratch,
) -> Result<(), BootInstallError> {
    let probe = scratch.reserve("grub-preflight.efi", 0);
    sys.grub_mkimage(probe.path(), GRUB_PREFIX, Sys::<R>::grub_modules())?;
    Ok(())
}

/// Install the boot chain onto `esp_device`.
///
/// `payload_fs_uuid` is the filesystem UUID of the payload partition. It is required:
/// GRUB locates the payload by UUID so the menu does not depend on which device number
/// the firmware gave the stick, and dracut's `iso-scan` searches `/dev/disk/by-uuid/*`
/// and nothing else.
///
/// Everything that can be refused from the host alone is refused before the first
/// write: the menu is generated, the unlock helper is resolved and read and the
/// initramfs archive is built from it, and only then does anything go onto the ESP. A
/// missing or non-ELF helper therefore leaves the ESP exactly as it was. It used to
/// leave it half-written -- see the comment at the archive below.
#[allow(
    clippy::too_many_arguments,
    reason = "installing a boot chain needs the device, the catalog and where things go"
)]
pub fn install<R: Runner>(
    sys: &mut Sys<R>,
    esp_device: &Path,
    manifest: &PublicManifest,
    payload_fs_uuid: &str,
    iso_dir: &str,
    persistence_partition: u32,
    unlock_helper: Option<&Path>,
    scratch: &crate::scratch::Scratch,
    progress: &mut dyn FnMut(&str),
) -> Result<String, BootInstallError> {
    let cfg = oubliette_boot::generate(manifest, &menu_options(payload_fs_uuid, iso_dir))?;

    // The archive first, before anything is written. It was last: fat_mkdir and three
    // fat_copy calls -- BOOTX64.EFI, grub.cfg, boot.conf -- had gone to the device
    // before find_unlock_helper ran and before initramfs::archive could refuse a file
    // that is not an ELF binary, and the two ways this fails are decided by the host
    // alone. Either left the ESP half-written: a menu whose persistence entries load
    // /EFI/oubliette/oubliette.img, and that archive not (re)written, on a stick that
    // was consistent a moment earlier. provision() pre-flights the helper for this
    // reason before its first destructive step, but every caller ends here, and a
    // `boot-install` run by hand went through no such pre-flight. Nothing in this call
    // touches the device.
    let archive = build_archive(
        unlock_helper,
        manifest,
        payload_fs_uuid,
        persistence_partition,
    )?;
    progress(&format!(
        "built the initramfs archive from {} ({} bytes)",
        archive.helper.display(),
        archive.bytes.len()
    ));

    progress("building the GRUB EFI binary from source modules");
    let efi = scratch.reserve("bootx64.efi", 0);
    sys.grub_mkimage(efi.path(), GRUB_PREFIX, Sys::<R>::grub_modules())?;

    progress("creating directories on the ESP");
    sys.fat_mkdir(esp_device, ESP_DIRS)?;

    progress(&format!("installing {EFI_FALLBACK_PATH}"));
    sys.fat_copy(esp_device, efi.path(), EFI_FALLBACK_PATH)?;

    progress(&format!("installing {GRUB_PREFIX}/grub.cfg"));
    let cfg_file =
        scratch
            .put("grub.cfg", cfg.as_bytes())
            .map_err(|source| BootInstallError::Io {
                what: "grub.cfg".into(),
                source,
            })?;
    sys.fat_copy(
        esp_device,
        cfg_file.path(),
        &format!("{GRUB_PREFIX}/grub.cfg"),
    )?;

    // boot.conf, for the initramfs hooks. The format has one definition, in
    // oubliette_unlock::config, because the helper parses it and the shell hooks source
    // it; this is the copy the archive above carries, so the two cannot differ.
    progress(&format!("installing {BOOT_CONF_PATH}"));
    let conf_file = scratch
        .put("boot.conf", archive.boot_conf.as_bytes())
        .map_err(|source| BootInstallError::Io {
            what: "boot.conf".into(),
            source,
        })?;
    sys.fat_copy(esp_device, conf_file.path(), BOOT_CONF_PATH)?;

    // The archive the persistence entries append to the distribution's initrd, built
    // above before the first write.
    let archive_file = scratch
        .put("oubliette.img", &archive.bytes)
        .map_err(|source| BootInstallError::Io {
            what: "oubliette.img".into(),
            source,
        })?;
    progress(&format!(
        "installing {} ({} bytes)",
        oubliette_boot::initramfs::ARCHIVE_ESP_PATH,
        archive.bytes.len()
    ));
    sys.fat_copy(
        esp_device,
        archive_file.path(),
        oubliette_boot::initramfs::ARCHIVE_ESP_PATH,
    )?;

    Ok(cfg)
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

    /// Where GRUB keeps the metadata for the target this project builds.
    const GRUB_MODULE_DIR: &str = "/usr/lib/grub/x86_64-efi";

    /// `command.lst`, as a map from command name to the module providing it.
    ///
    /// GRUB's own file, rather than a list kept by hand here: a command absent from it
    /// is built into the kernel image and needs no module, and one present needs the
    /// module it names. Lines are `name: module`, with a leading `*` marking an
    /// extcmd, which says nothing about where it comes from.
    fn command_providers() -> std::collections::HashMap<String, String> {
        let text =
            std::fs::read_to_string(format!("{GRUB_MODULE_DIR}/command.lst")).unwrap_or_default();
        text.lines()
            .filter_map(|l| l.split_once(": "))
            .map(|(cmd, module)| {
                (
                    cmd.trim_start_matches('*').to_string(),
                    module.trim().to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn every_command_the_menu_uses_comes_from_a_module_that_is_compiled_in() {
        // The bug this exists for, twice over. `grub-mkimage` produces a monolithic
        // image, so a command whose module is not named in `grub_modules()` is simply
        // not there -- and `boot::install` copies no `.mod` files to the ESP, so
        // nothing can be autoloaded either.
        //
        // The integrity check was the casualty: `hashsum --hash sha256` resolves the
        // digest through `grub_crypto_lookup_md_by_name`, `crypto.lst` says
        // `SHA256: gcry_sha256`, and `moddep.lst` says `hashsum: crypto extcmd normal`
        // -- so the closure never reached it. The one feature offered for a stick that
        // has been out of its owner's hands printed "error: unknown hash." and then
        // announced tampering, on every intact stick, every time. `fwsetup` was the
        // second: emitted with no `insmod` at all, provided by `efifwsetup`, also
        // absent.
        //
        // The existing coverage checked `insmod` lines against the list, which is why
        // it caught neither: `gcry_sha256` is never insmod-ed by name, and the
        // firmware entry has no insmod to check. This reads the command words the
        // generator actually emits and resolves each through GRUB's own `command.lst`.
        if !Path::new(&format!("{GRUB_MODULE_DIR}/command.lst")).exists() {
            return;
        }
        let providers = command_providers();
        assert!(!providers.is_empty(), "command.lst parsed to nothing");
        let compiled: std::collections::HashSet<&str> =
            Sys::<oubliette_sys::DryRun>::grub_modules()
                .iter()
                .copied()
                .collect();

        let cfg = oubliette_boot::generate(&manifest(), &menu_options("1A2B-3C4D", "isos"))
            .expect("generate");

        // Shell-ish words that are grub script syntax rather than commands from a
        // module, and the ones built into the image's core.
        let syntax = [
            "menuentry",
            "submenu",
            "if",
            "then",
            "else",
            "elif",
            "fi",
            "while",
            "do",
            "done",
            "function",
            "{",
            "}",
            "[",
            "set",
            "export",
            "insmod",
            "return",
            "break",
            "true",
            "false",
        ];

        let mut checked = 0;
        for line in cfg.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(word) = line.split_whitespace().next() else {
                continue;
            };
            if syntax.contains(&word) || word.contains('=') {
                continue;
            }
            if let Some(module) = providers.get(word) {
                assert!(
                    compiled.contains(module.as_str()),
                    "the menu runs `{word}`, which comes from the `{module}` module, \
                     and that module is not in grub_modules() -- so it is not in the \
                     image and the command does not exist at boot"
                );
                checked += 1;
            }
        }
        // The test is worth nothing if it resolved no commands at all.
        assert!(checked >= 5, "only {checked} commands were resolved");
    }

    #[test]
    fn every_digest_the_menu_names_comes_from_a_module_that_is_compiled_in() {
        // The same question for `--hash`, which `command.lst` cannot answer: the
        // digest is looked up by name at runtime and lives in its own `gcry_*` module.
        // `crypto.lst` is the mapping, and it is GRUB's file, so adding a second
        // algorithm to the generator cannot quietly go uncovered.
        let lst = format!("{GRUB_MODULE_DIR}/crypto.lst");
        if !Path::new(&lst).exists() {
            return;
        }
        let text = std::fs::read_to_string(&lst).expect("crypto.lst");
        let by_name: std::collections::HashMap<String, String> = text
            .lines()
            .filter_map(|l| l.split_once(": "))
            .map(|(n, m)| (n.trim().to_ascii_lowercase(), m.trim().to_string()))
            .collect();
        let compiled: std::collections::HashSet<&str> =
            Sys::<oubliette_sys::DryRun>::grub_modules()
                .iter()
                .copied()
                .collect();

        let cfg = oubliette_boot::generate(&manifest(), &menu_options("1A2B-3C4D", "isos"))
            .expect("generate");

        let mut checked = 0;
        let words: Vec<&str> = cfg.split_whitespace().collect();
        for (i, w) in words.iter().enumerate() {
            if *w != "--hash" {
                continue;
            }
            let named = words.get(i + 1).expect("--hash with no algorithm");
            let module = by_name.get(&named.to_ascii_lowercase()).unwrap_or_else(|| {
                panic!("the menu asks for --hash {named}, which crypto.lst does not list")
            });
            assert!(
                compiled.contains(module.as_str()),
                "the menu asks for --hash {named}, which comes from the `{module}` \
                 module, and that module is not in grub_modules() -- so hashsum fails \
                 with \"unknown hash\" and the check reports tampering on an intact stick"
            );
            checked += 1;
        }
        assert!(checked >= 1, "the menu named no digest at all");
    }

    #[test]
    fn the_grub_pre_flight_builds_with_every_module_the_install_uses() {
        // The point of the check is that it proves the real build will work, so it has
        // to ask for the same list. A module `grub_modules()` names and the host does
        // not have is a `grub-mkimage` failure, and before this check existed that
        // failure happened after the disk had been repartitioned, filled and sealed.
        let mut sys = Sys::new(oubliette_sys::DryRun::default());
        let scratch = crate::scratch::Scratch::unique_for_test("grub-preflight").expect("scratch");
        check_grub_modules(&mut sys, &scratch).expect("a dry runner executes nothing");

        let lines: Vec<String> = sys
            .runner()
            .recorded
            .iter()
            .map(|inv| inv.redacted())
            .collect();
        let built: Vec<&String> = lines
            .iter()
            .filter(|l| l.starts_with("grub-mkimage"))
            .collect();
        assert_eq!(built.len(), 1, "{lines:?}");
        for module in Sys::<oubliette_sys::DryRun>::grub_modules() {
            assert!(
                built[0].split_whitespace().any(|w| w == *module),
                "{module} is in grub_modules() but not in what the pre-flight builds: {}",
                built[0]
            );
        }
        assert!(built[0].contains("-O x86_64-efi"), "{}", built[0]);
    }

    #[test]
    fn the_grub_modules_this_host_has_can_actually_be_built() {
        // The other half, against the real tool: the module tree is a different Debian
        // package from the binary (`grub-efi-amd64-bin` against `grub-common`), so
        // `grub-mkimage` being on PATH says nothing about whether it can build
        // anything. Skipped where grub-mkimage is absent, since then there is nothing
        // to check and the tool list already refuses.
        if ![
            "/usr/bin/grub-mkimage",
            "/bin/grub-mkimage",
            "/sbin/grub-mkimage",
        ]
        .iter()
        .any(|p| Path::new(p).exists())
        {
            return;
        }
        let mut sys = Sys::new(oubliette_sys::Live);
        let scratch = crate::scratch::Scratch::unique_for_test("grub-live").expect("scratch");
        check_grub_modules(&mut sys, &scratch)
            .expect("this host has grub-mkimage, so it should have the modules too");
    }
    use oubliette_manifest::{BootRecipe, IsoEntry, KdfSpec, LayoutSpec};
    use oubliette_sys::DryRun;

    const SALT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn manifest() -> PublicManifest {
        PublicManifest {
            format_version: 1,
            name: "t".into(),
            layout: LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
            vault_slots: 8,
            kdf: KdfSpec::default(),
            vault_salt: SALT.into(),
            isos: vec![IsoEntry {
                path: "fedora.iso".into(),
                bytes: 1024,
                sha256: "c".repeat(64),
                recipe: BootRecipe::Dracut,
                volume_id: Some("FEDORA".into()),
                has_loopback_cfg: false,
                label: None,
                extra_cmdline: None,
            }],
        }
    }

    fn run_dry() -> (Vec<String>, String) {
        // A directory of this call's own: see Scratch::unique_for_test. These cases run
        // in parallel and the helper below is a real file that is unlinked on drop.
        let scratch =
            crate::scratch::Scratch::unique_for_test("boot-install-test").expect("scratch");
        // A stand-in for the statically linked helper. Enough of an ELF file to get
        // past the check in oubliette_boot::initramfs, which is all this needs: what
        // is being tested here is the argument vector, and the dry runner never
        // executes anything.
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut log = Vec::new();
        let cfg = {
            let mut say = |s: &str| log.push(s.to_string());
            let mut sys = Sys::new(DryRun::default());
            let cfg = install(
                &mut sys,
                Path::new("/dev/sdx1"),
                &manifest(),
                "1A2B-3C4D",
                "/isos",
                3,
                Some(helper.path()),
                &scratch,
                &mut say,
            )
            .expect("dry run");
            (sys.into_runner().lines(), cfg)
        };
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();
        cfg
    }

    #[test]
    fn an_esp_without_boot_conf_is_refused_unless_yes() {
        // `boot-install` overwrote partition 1 of whatever disk it was named, with no
        // confirmation and no check that the disk was a stick this tool had made. The
        // decision is a function of two inputs, so all four answers are pinned here.
        let device = Path::new("/dev/sdx");
        let esp = Path::new("/dev/sdx1");
        let m = manifest();
        let ours = EspMarker::Present(boot_conf(&m, "1A2B-3C4D", 3).expect("boot.conf"));
        confirm_target(&ours, false, device, esp, &m).expect("a provisioned stick needs no --yes");
        confirm_target(&ours, true, device, esp, &m).expect("and --yes on one is harmless");
        confirm_target(
            &EspMarker::Absent("not found".into()),
            true,
            device,
            esp,
            &m,
        )
        .expect("--yes is the override for an ESP that was wiped on purpose");

        let said = "mtype: File \"::/EFI/oubliette/boot.conf\" not found";
        let err = confirm_target(&EspMarker::Absent(said.into()), false, device, esp, &m)
            .expect_err("an ESP without boot.conf must be refused without --yes");
        assert!(
            matches!(err, BootInstallError::NotAnOublietteStick { .. }),
            "{err:?}"
        );
        // The message has to let the reader check the three things that decide it:
        // which disk, which partition, which file -- and offer the override.
        let msg = err.to_string();
        for needed in ["/dev/sdx", "/dev/sdx1", BOOT_CONF_PATH, "--yes", said] {
            assert!(
                msg.contains(needed),
                "the refusal does not name {needed}: {msg}"
            );
        }
    }

    #[test]
    fn another_sticks_boot_chain_is_refused_unless_yes() {
        /* The marker only said that some oubliette stick's ESP was there, and threw
         * away the file it had read. Pointed at the other of two attached sticks,
         * boot-install rewrote its boot.conf with this recipe's salt, and every
         * passphrase for that stick then failed at the boot prompt, which never says
         * why. The salt, the slot count and the KDF are compared now. */
        let device = Path::new("/dev/sdx");
        let esp = Path::new("/dev/sdx1");
        let m = manifest();
        let mut other = manifest();
        other.vault_salt = "cd".repeat(oubliette_vault::VAULT_SALT_LEN);
        let mut fewer = manifest();
        fewer.vault_slots = m.vault_slots / 2;
        let mut cheaper = manifest();
        cheaper.kdf.t_cost += 1;
        for (stick, what) in [
            (&other, "vault salt"),
            (&fewer, "vault slots"),
            (&cheaper, "vault KDF"),
        ] {
            let theirs = EspMarker::Present(boot_conf(stick, "1A2B-3C4D", 3).expect("boot.conf"));
            let Err(err) = confirm_target(&theirs, false, device, esp, &m) else {
                panic!("a boot chain with another {what} was overwritten without --yes");
            };
            assert!(
                matches!(err, BootInstallError::AnotherSticksBootChain { .. }),
                "{err:?}"
            );
            let msg = err.to_string();
            assert!(msg.contains(what) && msg.contains("/dev/sdx1"), "{msg}");
            confirm_target(&theirs, true, device, esp, &m).expect("--yes overrides it");
        }
        // A boot.conf that does not parse is not taken for a match.
        let garbage = EspMarker::Present("not a boot.conf".into());
        assert!(confirm_target(&garbage, false, device, esp, &m).is_err());
    }

    #[test]
    fn the_marker_is_read_off_the_esp_with_mtools_and_no_mount() {
        // The probe asks for the file provisioning writes, at the path provisioning
        // writes it to, with the tool that wrote it. A dry run cannot see the medium, so
        // it answers Present rather than refusing over what it did not look at -- and
        // `cmd_boot_install` does not probe on a dry run at all.
        let mut sys = Sys::new(DryRun::default());
        let marker = esp_marker(&mut sys, Path::new("/dev/sdx1")).expect("dry run");
        assert!(matches!(marker, EspMarker::Present(_)), "{marker:?}");
        let lines = sys.into_runner().lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with(&format!("mtype -i /dev/sdx1 ::{BOOT_CONF_PATH}")),
            "{}",
            lines[0]
        );
        assert!(!lines[0].starts_with("mount"), "{}", lines[0]);
    }

    #[test]
    fn the_marker_probe_tells_a_missing_file_from_a_present_one() {
        // What mtools said comes through, because "not found", "non DOS media" and
        // "Can't open /dev/sdx1" are three different situations for the reader.
        struct Says(Option<i32>, &'static str, &'static str);
        impl oubliette_sys::Runner for Says {
            fn run(
                &mut self,
                _inv: oubliette_sys::Invocation,
            ) -> Result<oubliette_sys::Output, oubliette_sys::SysError> {
                Ok(oubliette_sys::Output {
                    code: self.0,
                    stdout: self.1.into(),
                    stderr: self.2.into(),
                })
            }
            fn is_live(&self) -> bool {
                true
            }
        }
        let mut present = Sys::new(Says(Some(0), "OUBLIETTE_PAYLOAD_UUID=1A2B-3C4D\n", ""));
        assert_eq!(
            esp_marker(&mut present, Path::new("/dev/sdx1")).expect("probe"),
            EspMarker::Present("OUBLIETTE_PAYLOAD_UUID=1A2B-3C4D\n".into())
        );
        let mut absent = Sys::new(Says(Some(1), "", "init :: non DOS media\n"));
        assert_eq!(
            esp_marker(&mut absent, Path::new("/dev/sdx1")).expect("probe"),
            EspMarker::Absent("init :: non DOS media".into())
        );
    }

    #[test]
    fn the_efi_binary_lands_on_the_removable_fallback_path() {
        // Firmware is only required to look for /EFI/BOOT/BOOTX64.EFI on removable
        // media; anything else needs an NVRAM boot entry, which a portable stick
        // cannot rely on.
        let (lines, _) = run_dry();
        let copy = lines
            .iter()
            .find(|l| l.starts_with("mcopy") && l.contains("BOOTX64.EFI"))
            .expect("the EFI copy");
        assert!(copy.contains("::/EFI/BOOT/BOOTX64.EFI"), "{copy}");
    }

    #[test]
    fn the_grub_prefix_matches_where_the_config_is_written() {
        // If these disagree, GRUB loads and then cannot find its config, which drops
        // the user to a rescue prompt with no explanation.
        let (lines, _) = run_dry();
        let mkimage = lines
            .iter()
            .find(|l| l.starts_with("grub-mkimage"))
            .expect("the mkimage call");
        assert!(mkimage.contains(&format!("-p {GRUB_PREFIX}")), "{mkimage}");
        let cfg_copy = lines
            .iter()
            .find(|l| l.starts_with("mcopy") && l.contains("grub.cfg"))
            .expect("the config copy");
        assert!(
            cfg_copy.contains(&format!("::{GRUB_PREFIX}/grub.cfg")),
            "{cfg_copy}"
        );
    }

    #[test]
    fn directories_are_created_before_files_are_copied() {
        let (lines, _) = run_dry();
        let last_mmd = lines
            .iter()
            .rposition(|l| l.starts_with("mmd"))
            .expect("an mmd");
        let first_copy = lines
            .iter()
            .position(|l| l.starts_with("mcopy"))
            .expect("an mcopy");
        assert!(
            last_mmd < first_copy,
            "copied into a directory before creating it: {lines:?}"
        );
    }

    #[test]
    fn a_helper_that_cannot_be_archived_is_refused_before_the_esp_is_touched() {
        /* install() wrote the ESP first and read the helper last. fat_mkdir and three
         * fat_copy calls -- BOOTX64.EFI, grub.cfg, boot.conf -- went to the device
         * before find_unlock_helper ran and before initramfs::archive could refuse a
         * helper that is not an ELF binary. Both refusals are decided by the host
         * alone, nothing about the stick changes them, and either left a half-written
         * ESP: a menu whose persistence entries load /EFI/oubliette/oubliette.img, and
         * that archive not (re)written. provision() had learned to pre-flight the
         * helper before its first destructive step; this function, which every caller
         * ends in, had not.
         *
         * So the helper is resolved, read and turned into the archive before the first
         * write, and a refusal leaves the runner with nothing recorded against the ESP.
         * The grub-mkimage line is not counted: it writes into the scratch directory
         * and nothing onto the device. */
        let scratch =
            crate::scratch::Scratch::unique_for_test("boot-install-order").expect("scratch");
        let not_elf = scratch
            .put(
                "not-a-helper",
                b"#!/bin/sh\necho a script where a static binary belongs\n",
            )
            .expect("fake helper");
        let missing = scratch.dir().join("no-such-helper");
        for (what, helper) in [("missing", missing.as_path()), ("not ELF", not_elf.path())] {
            let mut sys = Sys::new(DryRun::default());
            let err = install(
                &mut sys,
                Path::new("/dev/sdx1"),
                &manifest(),
                "1A2B-3C4D",
                "/isos",
                3,
                Some(helper),
                &scratch,
                &mut |_: &str| {},
            )
            .expect_err("a helper that cannot be archived must be refused");
            match (what, &err) {
                ("missing", BootInstallError::Io { what: path, .. }) => {
                    assert!(path.contains("no-such-helper"), "{err}");
                }
                ("not ELF", BootInstallError::Archive(said)) => {
                    assert!(said.contains("ELF"), "{err}");
                }
                _ => panic!("a {what} helper was refused for the wrong reason: {err:?}"),
            }
            let lines = sys.runner().lines();
            let touched: Vec<&String> = lines
                .iter()
                .filter(|l| l.starts_with("mmd") || l.starts_with("mcopy"))
                .collect();
            assert!(
                touched.is_empty(),
                "a {what} helper was found out after the ESP had been written to: {touched:?}"
            );
        }
        drop(not_elf);
        std::fs::remove_dir_all(scratch.dir()).ok();
    }

    #[test]
    fn nothing_mounts_anything() {
        // The point of using mtools: no vfat driver and no privileged mount needed.
        let (lines, _) = run_dry();
        for l in &lines {
            assert!(!l.starts_with("mount"), "a mount crept in: {l}");
            assert!(!l.starts_with("umount"), "a umount crept in: {l}");
        }
    }

    #[test]
    fn boot_conf_is_installed_for_the_initramfs_hooks() {
        // The hooks source this file; without it the duress check never runs.
        let (lines, _) = run_dry();
        let copy = lines
            .iter()
            .find(|l| l.starts_with("mcopy") && l.contains("boot.conf"))
            .expect("the boot.conf copy");
        assert!(copy.contains(&format!("::{BOOT_CONF_PATH}")), "{copy}");
        // It goes on the ESP, which the firmware already needed a FAT driver for, not
        // on the exFAT payload that an initramfs may not be able to read.
        assert!(copy.contains("/EFI/"), "{copy}");
    }

    #[test]
    fn the_generated_config_is_returned_so_it_can_be_shown_or_checked() {
        let (_, cfg) = run_dry();
        assert!(
            cfg.contains("search --no-floppy --fs-uuid --set=payload 1A2B-3C4D"),
            "{cfg}"
        );
        assert!(cfg.contains("root=live:CDLABEL=FEDORA"), "{cfg}");
    }

    #[test]
    fn the_name_boot_conf_opens_is_the_name_the_menu_waits_for() {
        // grub.cfg puts `rd.live.overlay=/dev/mapper/<name>` on the kernel line of
        // every persistence entry, and boot.conf tells the unlock helper what to call
        // the container it opens. Those have to be the same string, and the name was
        // written out three times -- twice as a literal in this file, once as
        // `MenuOptions`' default -- with nothing comparing any pair of them. Renaming
        // the mapper in the generator left a stick that asks for a passphrase, unlocks
        // the container, boots, and has no overlay: the unlock reports success, so
        // there is nothing on screen to point at.
        //
        // Read out of the two artifacts rather than compared against a constant, so
        // what is checked is the agreement itself.
        let (_, cfg) = run_dry();
        let conf = boot_conf(&manifest(), "1A2B-3C4D", 3).expect("boot.conf");
        let opens = conf
            .lines()
            .find_map(|l| l.strip_prefix("OUBLIETTE_MAPPER="))
            .expect("boot.conf names a mapper");
        let waits_for = cfg
            .split("rd.live.overlay=/dev/mapper/")
            .nth(1)
            .and_then(|rest| rest.split(':').next())
            .expect("a persistence entry waits for an overlay under a mapper name");
        assert!(!opens.is_empty(), "{conf}");
        assert_eq!(opens, waits_for, "boot.conf:\n{conf}\ngrub.cfg:\n{cfg}");
    }
}
