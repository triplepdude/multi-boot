//! `oubliette` — provision and unlock a multi-boot encrypted USB stick.
//!
//! See `docs/ARCHITECTURE.md` for the design and `docs/THREAT-MODEL.md` for what the
//! encryption and the duress passphrase do and do not protect against. Read the latter
//! before relying on either.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use oubliette_cli::{boot, catalog, device, passphrase, payload, provision, scratch, unlock};

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use oubliette_manifest::{PublicManifest, Recipe};
use oubliette_sys::{DryRun, Live, Sys};
use zeroize::Zeroizing;

/// Provision and unlock a multi-boot encrypted USB stick.
#[derive(Parser)]
#[command(name = "oubliette", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the layout a recipe produces, without touching anything.
    Plan {
        /// Path to the private recipe.
        #[arg(long, short)]
        recipe: PathBuf,
        /// Override the device size the recipe assumes, in bytes.
        #[arg(long)]
        device_bytes: Option<u64>,
    },
    /// Write a stick from a recipe. Destroys everything on the target device.
    Provision {
        /// Path to the private recipe.
        #[arg(long, short)]
        recipe: PathBuf,
        /// Whole-device path, e.g. /dev/sdb. Not a partition.
        #[arg(long, short)]
        device: PathBuf,
        /// Print what would happen and exit.
        #[arg(long)]
        dry_run: bool,
        /// Required to actually write. Without it, provisioning refuses.
        #[arg(long)]
        yes: bool,
        /// Allow writing the stick this installer booted from.
        ///
        /// Only possible after booting the menu's "copy to RAM first" entry, which
        /// copies the medium into memory and unmounts the stick -- so nothing is
        /// reading it and writing it is safe. This is what makes one stick enough,
        /// instead of one to run from and one to write.
        ///
        /// What it costs is the installer: an install that fails part way leaves
        /// neither a working installer nor a finished stick, and no second stick to
        /// try again from. See docs/EMULATING.md to try it in a virtual machine first.
        #[arg(long)]
        overwrite_installer: bool,
        /// Read passphrases from this file, one per container in recipe order.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Skip the random fill of the persistence partition.
        ///
        /// Makes provisioning fast and the vault's count-deniability false. The tool
        /// says so, loudly, every time.
        #[arg(long)]
        no_random_fill: bool,
        /// Statically linked oubliette-unlock, for the initramfs archive.
        ///
        /// See `boot-install --help`. Provisioning refuses rather than writing a stick
        /// whose persistence entries cannot unlock anything.
        #[arg(long, value_name = "PATH")]
        unlock_helper: Option<PathBuf>,
    },
    /// Unlock a container. The role sealed with the passphrase decides what happens.
    Unlock {
        /// Whole-device path, e.g. /dev/sdb.
        #[arg(long, short)]
        device: PathBuf,
        /// Name for the device-mapper node.
        #[arg(long, default_value = "oubliette")]
        mapper_name: String,
        /// Map read-only whatever the role says.
        #[arg(long)]
        read_only: bool,
        /// Read the passphrase from this file instead of prompting.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Read the passphrase from stdin instead of prompting.
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Show the public manifest and partition table of a provisioned stick.
    Status {
        /// Whole-device path, e.g. /dev/sdb.
        #[arg(long, short)]
        device: PathBuf,
        /// Read the manifest from this path instead of the stick.
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// Add an ISO to the catalog, probing it to work out how it boots.
    CatalogAdd {
        /// Path to the private recipe, updated in place.
        #[arg(long, short)]
        recipe: PathBuf,
        /// The ISO file to probe.
        #[arg(long)]
        iso: PathBuf,
        /// Name it will have on the payload partition. Defaults to the file's name.
        #[arg(long)]
        name: Option<String>,
        /// Add it even if no boot recipe was recognized.
        #[arg(long)]
        force: bool,
        /// Extra kernel parameters this image needs, as one quoted string.
        ///
        /// For an image that is a distribution plus a configuration rather than just
        /// a distribution: Tails is live-boot plus a kernel hardening posture, and
        /// booting it with the bare family line gives a system that comes up looking
        /// right with those mitigations off. Copy them from the image's own boot
        /// configuration; they are appended after the family's, so they win.
        #[arg(long, value_name = "PARAMETERS")]
        cmdline_extra: Option<String>,
    },
    /// Re-hash the cataloged images and report any that have changed.
    CatalogVerify {
        /// Path to the private recipe.
        #[arg(long, short)]
        recipe: PathBuf,
        /// Directory holding the images, e.g. a mounted payload partition's /isos.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Copy images onto the payload partition of a provisioned stick.
    ///
    /// Mounts the exFAT payload, which needs root and a kernel with exFAT support.
    /// The graphical installer does this as part of an install; this is the
    /// command-line equivalent for a stick that already exists.
    CopyImages {
        /// The provisioned device, e.g. /dev/sdb.
        #[arg(long)]
        device: PathBuf,
        /// Images to copy. A directory copies every .iso in it. With --recipe they
        /// may be left out, to write the manifest and the checksum list and check the
        /// images already on the stick.
        #[arg(required_unless_present = "recipe")]
        images: Vec<PathBuf>,
        /// The recipe the stick was provisioned from. With it, images go on under the
        /// names it gives them, the stick gets the public manifest that `status`,
        /// `unlock` and the boot menu read and the checksum list the menu checks
        /// against, and every image is checked after copying -- read back from the
        /// stick. Without it the images are only copied.
        #[arg(long)]
        recipe: Option<PathBuf>,
    },
    /// Generate a key pair for signing catalogs.
    ///
    /// Writes `<out>.secret` and `<out>.pub`. The secret is what lets anyone publish a
    /// catalog this build's users will accept, so it belongs somewhere offline.
    CatalogKeygen {
        /// Base path for the two files to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a catalog, producing a detached signature beside it.
    CatalogSign {
        /// The catalog to sign.
        #[arg(long)]
        catalog: PathBuf,
        /// The secret key, as written by catalog-keygen.
        #[arg(long)]
        key: PathBuf,
        /// Where to write the signature. Defaults to `<catalog>.sig`.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check a catalog against a detached signature and a public key.
    CatalogVerifySignature {
        /// The catalog to check.
        #[arg(long)]
        catalog: PathBuf,
        /// The signature. Defaults to `<catalog>.sig`.
        #[arg(long)]
        signature: Option<PathBuf>,
        /// Public key to trust, as 64 hex characters or a path to a .pub file.
        #[arg(long)]
        key: String,
    },
    /// Print the boot menu boot-install would write for a recipe, without writing
    /// anything.
    ///
    /// The same text, from the same generator with the same options: persistence
    /// entries for every image whose family takes one, and the entry that verifies
    /// the images on the stick.
    BootMenu {
        /// Path to the private recipe.
        #[arg(long, short)]
        recipe: PathBuf,
        /// Payload filesystem UUID the menu should search for.
        #[arg(long)]
        payload_uuid: String,
        /// Directory holding the images on the payload partition.
        #[arg(long, default_value = provision::DEFAULT_ISO_DIR)]
        iso_dir: String,
    },
    /// Rebuild and reinstall the boot chain on an already-provisioned stick.
    BootInstall {
        /// Path to the private recipe.
        #[arg(long, short)]
        recipe: PathBuf,
        /// Whole-device path, e.g. /dev/sdb.
        #[arg(long, short)]
        device: PathBuf,
        /// Print what would happen and exit.
        #[arg(long)]
        dry_run: bool,
        /// Write even if the target does not look like a provisioned stick.
        ///
        /// Without it, boot-install requires /EFI/oubliette/boot.conf on the target's
        /// first partition -- the file provisioning writes there -- and refuses
        /// otherwise, because it overwrites that partition's bootloader without asking
        /// and a mistyped /dev/sdX is somebody else's ESP. With it, an ESP that was
        /// wiped on purpose gets its boot chain back.
        #[arg(long)]
        yes: bool,
        /// Statically linked oubliette-unlock, for the initramfs archive.
        ///
        /// The persistence entries append this archive to the distribution's own
        /// initrd, and that is what makes encrypted persistence unlock at boot --- a
        /// oubliette container has no LUKS2 header on the medium, so nothing in the
        /// distribution's initramfs can find one. Defaults to
        /// /usr/lib/oubliette/oubliette-unlock, then to the path cargo writes for
        /// `--profile initramfs --target x86_64-unknown-linux-musl`.
        #[arg(long, value_name = "PATH")]
        unlock_helper: Option<PathBuf>,
    },
    /// Write a starter recipe to stdout.
    Init {
        /// Device size in bytes the recipe should assume.
        #[arg(long)]
        device_bytes: u64,
        /// Name for the stick.
        #[arg(long, default_value = "my-stick")]
        name: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oubliette: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Anything that stops a command.
#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("could not read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("recipe: {0}")]
    Manifest(#[from] oubliette_manifest::ManifestError),
    /// A stick's public manifest, or the copy given with `--manifest`, did not parse.
    ///
    /// Not [`CliError::Manifest`], whose "recipe:" sent the reader to a recipe that
    /// `status` and `unlock` never read, and which named no file at all.
    #[error("{what} could not be read: {source}")]
    StickManifest {
        /// Which file, in words: the path given, or the file on which partition.
        what: String,
        source: oubliette_manifest::ManifestError,
    },
    /// The payload mounted and has no public manifest on it.
    ///
    /// Which is what a stick looks like between `provision` and `copy-images
    /// --recipe`, or after `copy-images` without it: neither of those writes one. It
    /// was reported as "probably not an oubliette stick", about a stick that is one,
    /// with nothing said about the command that would fix it.
    #[error(
        "{partition} has no {name} on it, and nothing can read this stick without that \
         file: it says how the stick is laid out.\n  \
         `provision` does not write it, and neither does copy-images without --recipe. \
         With the recipe this stick was provisioned from,\n    \
         sudo oubliette copy-images --device {disk} --recipe <recipe>\n  \
         writes it, and the checksum list beside the images, and checks the images \
         already there; it copies nothing unless you also name images.{extra}"
    )]
    NoManifestOnStick {
        partition: String,
        disk: String,
        name: &'static str,
        /// A last line for the one command that has another way round it.
        extra: &'static str,
    },
    #[error("layout: {0}")]
    Layout(#[from] oubliette_layout::LayoutError),
    #[error(transparent)]
    Provision(#[from] provision::ProvisionError),
    #[error(transparent)]
    Unlock(#[from] unlock::UnlockError),
    #[error(transparent)]
    Device(#[from] device::DeviceError),
    #[error(transparent)]
    Passphrase(#[from] passphrase::PassphraseError),
    #[error("could not prepare scratch space: {0}")]
    Scratch(std::io::Error),
    #[error(
        "refusing to write to {device} without --yes.\n  \
         This erases everything on the device. Re-run with --dry-run to see the plan first."
    )]
    NeedsConfirmation { device: String },
    #[error("vault: {0}")]
    Vault(#[from] oubliette_vault::VaultError),
    #[error("catalog: {0}")]
    Catalog(#[from] catalog::CatalogError),
    #[error(transparent)]
    Payload(#[from] payload::PayloadError),
    /// `status` could not mount the payload to read the manifest off it.
    ///
    /// Its own variant because the way round it belongs to `status` alone: it takes
    /// --manifest, and the other two commands that mount the payload do not. The line
    /// used to be in every payload error, where `unlock` and `copy-images` printed it
    /// too, offering their readers an argument both reject.
    #[error(
        "{0}\n  \
         To read the manifest without mounting the stick, pass --manifest <path>."
    )]
    StatusPayload(payload::PayloadError),
    #[error("could not write {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    /// `copy-images --recipe` named a stick whose payload carries another recipe's
    /// manifest.
    #[error(
        "{partition} carries the manifest of another recipe: its vault salt is {theirs}, \
         and the recipe's is {ours}. Writing this recipe's manifest there would leave \
         `status` and `unlock` reading the wrong salt, and every passphrase for the stick \
         refused. Check --device and --recipe. Nothing was copied."
    )]
    AnotherSticksRecipe {
        partition: String,
        theirs: String,
        ours: String,
    },
    /// `boot-install` named a disk the running system is using.
    ///
    /// Not provisioning's [`provision::ProvisionError::DiskInUse`], which it used to
    /// pass through: that one explains a partition-table rewrite boot-install never
    /// does -- it writes four files onto partition 1 -- and the two-stick rule of an
    /// install, and tells the reader to unmount what, for a live session running from
    /// that very stick, cannot be unmounted.
    #[error(
        "{path} is in use by the running system: {why}\n  \
         boot-install replaces the boot files on its first partition, which nothing \
         may do to a disk that is in use. If you meant another disk, `lsblk` lists \
         them. If something of yours is mounted from this one, unmount it and try \
         again; if this is the stick the running system booted from, update it from \
         another machine.\n  \
         Nothing was written."
    )]
    BootInstallInUse { path: String, why: String },
    /// `boot-install` named the installer's own disk.
    ///
    /// Provisioning's refusal, which this passed through, ended "Pass
    /// --overwrite-installer to do it anyway", and boot-install has no such flag:
    /// following the advice got clap's "unexpected argument".
    #[error(
        "{path} is the disk the installer booted from, not a stick of yours: {cost}\n  \
         boot-install updates the boot chain of a provisioned stick, and has no way to \
         write over the installer. To turn this disk into a stick, provision it: \
         oubliette provision --recipe <recipe> --device {path} --overwrite-installer\n  \
         Nothing was written."
    )]
    BootInstallOverInstaller { path: String, cost: String },
    /// A catalog signing or verification step failed.
    ///
    /// Rendered bare because the inner message already names what went wrong -- the
    /// signature, the key, or the file -- and a second "catalog signing:" in front of
    /// "catalog signature: ..." reads like a bug in the error handling.
    #[error("{0}")]
    CatalogSigning(String),
    #[error("boot menu: {0}")]
    BootMenu(#[from] oubliette_boot::BootError),
    #[error("boot chain: {0}")]
    BootInstall(#[from] boot::BootInstallError),
    #[error(transparent)]
    Sys(#[from] oubliette_sys::SysError),
    #[error("{0} cataloged image(s) did not verify")]
    CatalogMismatch(usize),
    #[error(
        "{path} has {found} passphrase(s) but the recipe declares {needed} container(s).\n  \
         The file needs one passphrase per container, one per line, in recipe order."
    )]
    PassphraseCount {
        path: String,
        found: usize,
        needed: usize,
    },
    #[error(
        "containers {first:?} and {second:?} were given the same passphrase.\n  \
         Each needs its own: sharing one means a duress passphrase would open the real \
         volume, or the reverse, and probing returns the lowest matching slot so the \
         mistake would not be visible."
    )]
    DuplicatePassphrase { first: String, second: String },
}

fn read_to_string(path: &PathBuf) -> Result<String, CliError> {
    std::fs::read_to_string(path).map_err(|source| CliError::Read {
        path: path.display().to_string(),
        source,
    })
}

fn dispatch(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Init { device_bytes, name } => cmd_init(device_bytes, &name),
        Command::Plan {
            recipe,
            device_bytes,
        } => cmd_plan(&recipe, device_bytes),
        Command::Provision {
            recipe,
            device,
            dry_run,
            yes,
            overwrite_installer,
            passphrase_file,
            no_random_fill,
            unlock_helper,
        } => cmd_provision(
            &recipe,
            device,
            dry_run,
            yes,
            overwrite_installer,
            passphrase_file,
            !no_random_fill,
            unlock_helper,
        ),
        Command::Unlock {
            device,
            mapper_name,
            read_only,
            passphrase_file,
            passphrase_stdin,
        } => cmd_unlock(
            device,
            mapper_name,
            read_only,
            passphrase_file,
            passphrase_stdin,
        ),
        Command::Status { device, manifest } => cmd_status(device, manifest),
        Command::CatalogAdd {
            recipe,
            iso,
            name,
            cmdline_extra,
            force,
        } => cmd_catalog_add(&recipe, &iso, name, force, cmdline_extra),
        Command::CatalogVerify { recipe, dir } => cmd_catalog_verify(&recipe, &dir),
        Command::CopyImages {
            device,
            images,
            recipe,
        } => cmd_copy_images(&device, &images, recipe.as_deref()),
        Command::CatalogKeygen { out } => cmd_catalog_keygen(&out),
        Command::CatalogSign { catalog, key, out } => cmd_catalog_sign(&catalog, &key, out),
        Command::CatalogVerifySignature {
            catalog,
            signature,
            key,
        } => cmd_catalog_verify_signature(&catalog, signature, &key),
        Command::BootMenu {
            recipe,
            payload_uuid,
            iso_dir,
        } => cmd_boot_menu(&recipe, &payload_uuid, &iso_dir),
        Command::BootInstall {
            recipe,
            device,
            dry_run,
            yes,
            unlock_helper,
        } => cmd_boot_install(&recipe, device, dry_run, yes, unlock_helper),
    }
}

fn cmd_catalog_add(
    recipe_path: &PathBuf,
    iso: &Path,
    name: Option<String>,
    force: bool,
    cmdline_extra: Option<String>,
) -> Result<(), CliError> {
    let mut recipe = load_recipe(recipe_path, None)?;
    let name = name.unwrap_or_else(|| {
        iso.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "image.iso".into())
    });

    // Checked before anything is printed or recorded. The default name is the source
    // file's own basename, so an image called "Fedora Workstation 43.iso" lands here
    // with spaces in it; the same string later goes onto a kernel command line that is
    // split on whitespace, which no amount of quoting in grub.cfg survives. Refusing
    // now costs a retry with --name; the alternative is a stick that looks cataloged
    // and will not boot.
    oubliette_boot::check_path_usable(&name)?;

    // Checked here for the same reason the name is: a parameter GRUB would expand or
    // the kernel would read as structure should be refused while the person is still
    // at a terminal, not when the stick fails to boot somewhere else.
    if let Some(extra) = cmdline_extra.as_deref() {
        oubliette_boot::check_cmdline_extra(&name, extra)?;
    }

    let found = catalog::describe(iso, &name)?;
    println!("{}", iso.display());
    println!("  name on stick:  {}", found.entry.path);
    println!("  size:           {}", human(found.entry.bytes));
    println!(
        "  volume id:      {}",
        found.entry.volume_id.as_deref().unwrap_or("(none)")
    );
    println!("  boot recipe:    {:?}", found.entry.recipe);
    println!("  own loopback:   {}", found.entry.has_loopback_cfg);
    println!("  EFI bootable:   {}", found.efi_bootable);
    println!(
        "  markers:        {}",
        if found.markers.is_empty() {
            "(none)".to_string()
        } else {
            found.markers.join(", ")
        }
    );
    println!("  sha256:         {}", found.entry.sha256);
    if let Some(extra) = cmdline_extra.as_deref() {
        println!("  extra cmdline:  {extra}");
    }

    let mut found = found;
    found.entry.extra_cmdline = cmdline_extra;
    let added = found.entry.clone();
    catalog::add(&mut recipe, found, force)?;
    // The file's own text with one table appended, not the whole recipe serialized
    // again: see `recipe_with_iso_appended` for what that cost. Re-read here rather
    // than kept from `load_recipe`, so an edit made in between is not reverted.
    let existing = std::fs::read_to_string(recipe_path).map_err(|source| CliError::Read {
        path: recipe_path.display().to_string(),
        source,
    })?;
    let updated = recipe_with_iso_appended(&existing, &added)?;
    replace_file(recipe_path, &updated).map_err(|source| CliError::Write {
        path: recipe_path.display().to_string(),
        source,
    })?;
    println!();
    println!("added to {}", recipe_path.display());
    println!(
        "Copy the image to {}/ on the payload partition, then run `oubliette boot-install`.",
        provision::DEFAULT_ISO_DIR
    );
    Ok(())
}

/// Read a public key given either inline as hex or as a path to a `.pub` file.
///
/// Both are accepted because both are natural: a key pinned in a script is hex, and a
/// key just produced by `catalog-keygen` is a file.
fn read_public_key(given: &str) -> Result<oubliette_catalog::signing::TrustedKey, CliError> {
    use oubliette_catalog::signing::TrustedKey;
    if let Ok(key) = TrustedKey::from_hex(given) {
        return Ok(key);
    }
    let text = std::fs::read_to_string(given).map_err(|source| CliError::Read {
        path: given.to_string(),
        source,
    })?;
    TrustedKey::from_hex(text.trim()).map_err(|e| CliError::CatalogSigning(e.to_string()))
}

fn cmd_catalog_keygen(out: &Path) -> Result<(), CliError> {
    use oubliette_catalog::signing::CatalogSigner;

    let signer = CatalogSigner::generate();
    let secret_path = out.with_extension("secret");
    let public_path = out.with_extension("pub");

    // Written 0600 before anything goes in it, so the secret is never briefly
    // world-readable between creation and chmod.
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&secret_path)
            .map_err(|source| CliError::Write {
                path: secret_path.display().to_string(),
                source,
            })?;
        writeln!(f, "{}", *signer.secret_hex()).map_err(|source| CliError::Write {
            path: secret_path.display().to_string(),
            source,
        })?;
    }
    std::fs::write(&public_path, format!("{}\n", signer.public().to_hex())).map_err(|source| {
        CliError::Write {
            path: public_path.display().to_string(),
            source,
        }
    })?;

    println!("secret key  {}  (mode 0600)", secret_path.display());
    println!("public key  {}", public_path.display());
    println!();
    println!("public key  {}", signer.public().to_hex());
    println!("key id      {}", signer.public().id_hex());
    println!();
    println!(
        "The secret key is what lets anyone publish a catalog that this project's \
         users will accept. Keep it off the machine that builds releases if you can."
    );
    println!();
    println!("To have this build trust it, add the public key to TRUSTED_CATALOG_KEYS");
    println!("in crates/oubliette-installer/src/lib.rs.");
    Ok(())
}

fn cmd_catalog_sign(catalog: &Path, key: &Path, out: Option<PathBuf>) -> Result<(), CliError> {
    use oubliette_catalog::signing::CatalogSigner;

    let secret = std::fs::read_to_string(key).map_err(|source| CliError::Read {
        path: key.display().to_string(),
        source,
    })?;
    let signer =
        CatalogSigner::from_hex(&secret).map_err(|e| CliError::CatalogSigning(e.to_string()))?;

    // The signature covers the file's bytes exactly as they are on disk. Reading them
    // as bytes rather than as a string is deliberate: a string read would be the
    // place a stray re-encoding could creep in between signing and verifying.
    let bytes = std::fs::read(catalog).map_err(|source| CliError::Read {
        path: catalog.display().to_string(),
        source,
    })?;

    // Refuse to sign something that is not a usable catalog. A signature over a
    // broken file is worse than no signature: it certifies the breakage.
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        CliError::CatalogSigning(format!("{} is not UTF-8: {e}", catalog.display()))
    })?;
    let parsed = oubliette_catalog::Catalog::from_toml(text)
        .map_err(|e| CliError::CatalogSigning(e.to_string()))?;

    let sig_path = out.unwrap_or_else(|| sig_path_for(catalog));
    std::fs::write(&sig_path, signer.sign(&bytes).render()).map_err(|source| CliError::Write {
        path: sig_path.display().to_string(),
        source,
    })?;

    println!(
        "signed {} ({} operating systems, {} bytes)",
        catalog.display(),
        parsed.entries.len(),
        bytes.len()
    );
    println!("  signature {}", sig_path.display());
    println!("  key id    {}", signer.public().id_hex());
    Ok(())
}

fn cmd_catalog_verify_signature(
    catalog: &Path,
    signature: Option<PathBuf>,
    key: &str,
) -> Result<(), CliError> {
    let trusted = read_public_key(key)?;
    let sig_path = signature.unwrap_or_else(|| sig_path_for(catalog));

    let bytes = std::fs::read(catalog).map_err(|source| CliError::Read {
        path: catalog.display().to_string(),
        source,
    })?;
    let sig = std::fs::read_to_string(&sig_path).map_err(|source| CliError::Read {
        path: sig_path.display().to_string(),
        source,
    })?;

    let (parsed, used) = oubliette_catalog::Catalog::from_signed_toml(&bytes, &sig, &[trusted])
        .map_err(|e| CliError::CatalogSigning(e.to_string()))?;

    println!("{}: signature is good", catalog.display());
    println!("  signed by key id {}", used.id_hex());
    println!("  {} operating systems", parsed.entries.len());
    Ok(())
}

/// The conventional signature path for a catalog: the same name with `.sig` appended.
///
/// Appended rather than substituted, so `catalog.toml` becomes `catalog.toml.sig` and
/// not `catalog.sig` — which would collide with a second catalog named `catalog.sig`
/// and loses which file was signed.
fn sig_path_for(catalog: &Path) -> PathBuf {
    let mut name = catalog.as_os_str().to_os_string();
    name.push(".sig");
    PathBuf::from(name)
}

fn cmd_catalog_verify(recipe_path: &PathBuf, dir: &Path) -> Result<(), CliError> {
    let recipe = load_recipe(recipe_path, None)?;
    let results = catalog::verify(&recipe, dir);
    if results.is_empty() {
        println!("no images cataloged");
        return Ok(());
    }
    let mut problems = 0;
    for r in &results {
        match &r.state {
            catalog::VerifyState::Ok => println!("ok       {}", r.path),
            catalog::VerifyState::Missing => {
                problems += 1;
                println!("MISSING  {}", r.path);
            }
            catalog::VerifyState::Unreadable(e) => {
                problems += 1;
                println!("ERROR    {}  ({e})", r.path);
            }
            catalog::VerifyState::Changed { expected, actual } => {
                problems += 1;
                println!("CHANGED  {}", r.path);
                println!("           expected {expected}");
                println!("           actual   {actual}");
            }
        }
    }
    println!();
    if problems == 0 {
        println!("{} image(s) verified", results.len());
        Ok(())
    } else {
        Err(CliError::CatalogMismatch(problems))
    }
}

/// The menu `boot-menu` prints: the one `boot-install` writes, for the same recipe.
///
/// Through `boot::menu_options`, which is what `boot::install` generates from. This
/// used to build its own `MenuOptions` with `..Default::default()`, which has no
/// verification entry and offers persistence only when asked, while the install sets
/// both on. So the preview and the stick disagreed: `boot-menu` showed one entry per
/// image, and the stick booted to a menu with an unlock entry under each and a check
/// entry at the end -- the entries a reader is most likely to be looking for when they
/// ask for a preview. Two constructors for one menu is a thing that drifts; there is one
/// now, and a test below compares the two texts.
fn boot_menu_text(
    recipe_path: &PathBuf,
    payload_uuid: &str,
    iso_dir: &str,
) -> Result<String, CliError> {
    let mut recipe = load_recipe(recipe_path, None)?;
    // A menu can be rendered before the stick is provisioned, when no salt exists yet;
    // the salt is irrelevant to the menu, so supply a placeholder rather than refuse.
    if recipe.vault_salt.is_none() {
        recipe.vault_salt = Some("0".repeat(64));
    }
    let manifest = recipe.public_manifest()?;
    Ok(oubliette_boot::generate(
        &manifest,
        &boot::menu_options(payload_uuid, iso_dir),
    )?)
}

fn cmd_boot_menu(recipe_path: &PathBuf, payload_uuid: &str, iso_dir: &str) -> Result<(), CliError> {
    print!("{}", boot_menu_text(recipe_path, payload_uuid, iso_dir)?);
    Ok(())
}

fn cmd_boot_install(
    recipe_path: &PathBuf,
    device: PathBuf,
    dry_run: bool,
    yes: bool,
    unlock_helper: Option<PathBuf>,
) -> Result<(), CliError> {
    // No placeholder salt here, which is what this did:
    //
    //     if recipe.vault_salt.is_none() { recipe.vault_salt = Some("0".repeat(64)); }
    //
    // `boot menu` does that legitimately -- it renders a menu, the salt is not in a
    // menu, and a menu can be wanted before a stick exists. `boot install` is not that.
    // The salt goes into `boot.conf` on the ESP, via `manifest.salt_bytes()`, and the
    // initramfs helper derives every slot key from it. Thirty-two zero bytes derive
    // keys that match nothing provisioning sealed, so the stick installed perfectly and
    // then no passphrase on earth opened its persistence -- and the helper is
    // deliberately silent about why a passphrase did not match, so there was nothing to
    // go on.
    //
    // The salt is also not something to invent here: it is the one provisioning minted
    // and recorded, and it is public, so it is in the recipe provisioning wrote and in
    // the public manifest already on the stick.
    let recipe = load_recipe(recipe_path, None)?;
    if recipe.vault_salt.is_none() {
        return Err(CliError::Manifest(
            oubliette_manifest::ManifestError::MissingVaultSalt,
        ));
    }
    let layout = oubliette_layout::plan(&recipe.layout_request())?;
    let manifest = recipe.public_manifest()?;

    // The ESP and payload paths below are composed from this by appending to it, so a
    // `/dev/disk/by-id/...` link has to be followed first or they name nodes that do
    // not exist. Provisioning did this and this did not.
    let device = resolve_device(&device, &mut |s| println!("{s}"));

    // The refusal provisioning makes, made here too, and ahead of the dry run as well.
    // `boot-install` writes BOOTX64.EFI, grub.cfg, boot.conf and the unlock archive
    // onto partition 1 of whatever disk it is named, with mtools, straight at the block
    // device, and had no `--yes`, no claim and no look at the mount table. Named the
    // wrong disk on a laptop -- /dev/sda for /dev/sdb -- it overwrote the host's own
    // ESP, mounted at /boot/efi, underneath the kernel's filesystem. One module decides
    // what is in use, as it does for provisioning and for the installer's disk list.
    provision::refuse_a_disk_in_use(
        Path::new("/sys"),
        oubliette_cli::disks::committed_here().in_use(),
        &device,
        false,
    )
    .map_err(for_boot_install)?;

    // And the helper, resolved and turned into an archive and thrown away, before the
    // disk is so much as read: the pre-flight provisioning makes before its first
    // destructive step, which this command did not make at all. `boot::install` builds
    // the archive before its first write in any case now, so a missing or non-ELF
    // helper can no longer leave a half-written ESP; this moves the refusal ahead of the
    // marker probe and the --yes question as well, so nobody is asked to confirm an
    // install that cannot proceed, and ahead of the dry run, which should say so rather
    // than print a plan nothing could carry out. The resolved path is handed on, so the
    // thing that was checked is the thing that is installed.
    let unlock_helper = boot::check_unlock_helper(
        unlock_helper.as_deref(),
        &manifest,
        layout.persistence().number,
    )?;

    let esp = provision::partition_path(&device, layout.esp().number);
    let payload = provision::partition_path(&device, layout.payload().number);
    let scratch = scratch::Scratch::namespaced(&recipe.name).map_err(CliError::Scratch)?;
    let mut say = |s: &str| println!("{s}");

    if dry_run {
        let mut sys = Sys::new(DryRun::default());
        let uuid = sys.fs_uuid(&payload)?;
        boot::install(
            &mut sys,
            &esp,
            &manifest,
            &uuid,
            provision::DEFAULT_ISO_DIR,
            layout.persistence().number,
            Some(&unlock_helper),
            &scratch,
            &mut say,
        )?;
        println!();
        println!("commands that would run:");
        for line in sys.into_runner().lines() {
            println!("  {line}");
        }
    } else {
        let mut sys = Sys::new(Live);
        // Before anything is read off the device, let alone written onto it. The
        // in-use refusal above keeps this off the disk the system runs from; this keeps
        // it off every other disk that is not a stick provisioning made, which a
        // mistyped /dev/sdX names as readily. `provision` asks for --yes before it
        // writes; this wrote the first partition's bootloader with no question asked.
        // Not on the dry run, which is for seeing the plan and touches nothing.
        let marker = boot::esp_marker(&mut sys, &esp)?;
        boot::confirm_target(&marker, yes, &device, &esp, &manifest)?;
        match &marker {
            boot::EspMarker::Absent(said) => println!(
                "{} does not carry {} ({said}); writing the boot chain anyway, as --yes asked",
                esp.display(),
                boot::BOOT_CONF_PATH
            ),
            boot::EspMarker::Present(conf) => {
                if let Some(why) = boot::recipe_mismatch(conf, &manifest) {
                    println!(
                        "the boot chain on {} was not written for this recipe ({why}); \
                         replacing it anyway, as --yes asked",
                        esp.display()
                    );
                }
            }
        }
        let uuid = sys.fs_uuid(&payload)?;
        println!("payload filesystem UUID is {uuid}");
        boot::install(
            &mut sys,
            &esp,
            &manifest,
            &uuid,
            provision::DEFAULT_ISO_DIR,
            layout.persistence().number,
            Some(&unlock_helper),
            &scratch,
            &mut say,
        )?;
        sys.sync()?;
        println!("boot chain installed");
    }
    Ok(())
}

/// The recipe `oubliette init` prints.
///
/// A function rather than a literal inside `cmd_init` because the test that checks the
/// starter recipe parses and plans used to keep its own copy of this text. A copy drifts:
/// when the duress entry changed shape, the copy in the test went on describing the old
/// one, and the test went on passing against a template no user would get.
fn starter_recipe(device_bytes: u64, name: &str) -> String {
    let gib = device_bytes / (1024 * 1024 * 1024);
    // Sized as fractions of the device so the starter recipe plans on first try.
    let real = (device_bytes / 4).max(oubliette_layout::MIN_CONTAINER_BYTES);
    let decoy = (device_bytes / 16).max(oubliette_layout::MIN_CONTAINER_BYTES);
    // The vault's own default, which the installer's recipes use too. This was
    // written out as 64 MiB under a comment saying every unlock pays it once per
    // slot: the arithmetic of the per-slot design the vault abandoned, and an argument
    // for a quarter of the cost the vault's default sets -- see
    // `oubliette_vault::KdfParams`. A stick made by following INSTALLING.md got that
    // quarter, in a public manifest and a boot.conf anyone can read.
    let kdf = oubliette_manifest::KdfSpec::default();
    format!(
        r#"# oubliette recipe -- PRIVATE. Keep this off the stick.
#
# This file records which vault slots hold which containers and what each
# passphrase is for. That is exactly what the vault exists to hide, so writing it
# to the stick would undo the design. `oubliette provision` derives a reduced
# public manifest for the stick itself.
#
# Device: {gib} GiB

format_version = 1
name = "{name}"
vault_slots = 8

[layout]
device_bytes = {device_bytes}
esp_bytes = {esp}
legacy_bios = false
alignment = {align}

# Argon2id cost for the vault's header-wrapping layer. Every unlock attempt pays
# this once, however many slots the vault has, and so does every guess at a
# passphrase. It governs how expensive it is to work out WHICH slots are real;
# the volume key itself is protected by the LUKS2 keyslot KDF, which is separate.
# The memory has to be allocatable on whatever machine unlocks the stick.
[kdf]
m_cost_kib = {m_cost_kib}
t_cost = {t_cost}
p_cost = {p_cost}

# The real volume.
[[container]]
name = "work"
bytes = {real}
slot = 3
role = "normal"

# A decoy. Put plausible, unimportant content here. Hand over this passphrase
# if you want to comply without destroying anything.
[[container]]
name = "cover"
bytes = {decoy}
slot = 0
role = "decoy"

# A duress passphrase. Opens the container named by `opens` AND scrubs every
# other vault slot, which revokes the real volume's passphrase. It has no volume
# of its own and takes no space: it is a second passphrase for the decoy above,
# so what opens under coercion is the plausible content you put there.
#
# Read docs/DURESS.md before relying on this: it does not erase ciphertext, it is
# useless against an adversary who imaged the stick first, and on flash media the
# overwrite may not destroy the old blocks at all.
[[container]]
name = "panic"
bytes = 0
slot = 7
role = "duress"
opens = "cover"

# The fourth role, commented out because it means a fourth passphrase to choose.
# A read-only passphrase for the volume named by `opens`: the same bytes, mapped
# read-only, for a machine you do not trust to write. Like the duress entry it is
# a second passphrase rather than a volume, so it takes no space.
#
# The mapping is enforced by the kernel, not by cryptography: both passphrases
# unwrap the same volume key, so it stops software that would write without being
# asked, not somebody holding the passphrase who runs cryptsetup themselves.
#
# [[container]]
# name = "view"
# bytes = 0
# slot = 5
# role = "read-only"
# opens = "work"
"#,
        gib = gib,
        name = name,
        device_bytes = device_bytes,
        esp = oubliette_layout::DEFAULT_ESP_BYTES,
        align = oubliette_layout::DEFAULT_ALIGNMENT,
        real = real,
        decoy = decoy,
        m_cost_kib = kdf.m_cost_kib,
        t_cost = kdf.t_cost,
        p_cost = kdf.p_cost,
    )
}

fn cmd_init(device_bytes: u64, name: &str) -> Result<(), CliError> {
    print!("{}", starter_recipe(device_bytes, name));
    Ok(())
}

fn load_recipe(path: &PathBuf, device_bytes: Option<u64>) -> Result<Recipe, CliError> {
    let mut recipe = Recipe::from_toml(&read_to_string(path)?)?;
    if let Some(b) = device_bytes {
        recipe.layout.device_bytes = b;
    }
    Ok(recipe)
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Replace `path`'s contents atomically, without widening its permissions.
///
/// `std::fs::write` truncates the file and then writes into it, so an interruption --
/// a crash, a full filesystem, a lid closed on a laptop -- leaves it truncated or
/// empty. Both callers here rewrite the private recipe, which is the one document the
/// user is told to keep: it records which vault slot holds which container and, once
/// provisioning has minted one, the vault salt the stick cannot be unlocked without.
/// A half-written recipe can cost the stick.
///
/// The temporary file is made in the same directory, so the rename stays on one
/// filesystem and is therefore atomic: a reader sees the old file or the new one and
/// never a partial one. It is created with the original's mode rather than the
/// process umask's, because a recipe someone chmod'ed to 0600 must not come back 0644
/// for having been rewritten -- which is what a naive temp-and-rename does, and which
/// `fs::write` avoided by accident, by writing into the existing file. 0600 is the
/// fallback if the mode cannot be read, since being stricter than the default is the
/// safe direction for this file.
///
/// The directory is flushed afterwards, best effort, so the rename survives a power
/// cut rather than only a crash.
fn replace_file(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;

    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "recipe".to_string());
    // Hidden and suffixed, so a failure that leaves it behind is recognizable and
    // cannot be mistaken for a recipe.
    let tmp = dir.join(format!(".{name}.oubliette-new"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600);
        opts.mode(mode);
    }
    let written = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Append one `[[iso]]` table to a recipe's text, keeping everything already in it.
///
/// `catalog-add` used to call `Recipe::to_toml()` and write the result over the file.
/// That serializes the document from the parsed structure, which loses every comment
/// in it -- and the recipe `init` writes is mostly comments: what each role does, what
/// the duress passphrase destroys, and the first line, which says the file is private
/// and must stay off the stick. A starter recipe carries 23 of them and one
/// `catalog-add` left none, taking the file from 1841 bytes to 705. The salt write in
/// `cmd_provision` prepends a single line for exactly this reason, and says so; this
/// is the other half of the same argument, applied to the other writer.
///
/// `catalog::add` only ever pushes an entry -- it refuses a duplicate rather than
/// replacing one -- so appending is the whole of what it does to the document.
///
/// The result is parsed back before it goes anywhere near the file. An append that did
/// not produce a valid recipe must not reach the user's only copy of it.
fn recipe_with_iso_appended(
    existing: &str,
    entry: &oubliette_manifest::IsoEntry,
) -> Result<String, CliError> {
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&entry.to_toml_table()?);

    let back = Recipe::from_toml(&out)?;
    if !back.isos.iter().any(|i| i == entry) {
        return Err(CliError::Manifest(
            oubliette_manifest::ManifestError::Serialize(format!(
                "appending {} to the recipe produced a document that does not contain it",
                entry.path
            )),
        ));
    }
    Ok(out)
}

/// The report `plan` prints.
///
/// Built as a string rather than printed as it goes, so that what a reader is told can
/// be asserted. Nothing tested this output, and it was leaving two things out.
fn plan_report(recipe: &Recipe, layout: &oubliette_layout::Layout) -> Result<String, CliError> {
    use std::fmt::Write as _;
    let mut out = String::new();

    writeln!(out, "stick: {}", recipe.name).ok();
    writeln!(out, "device: {}", human(recipe.layout.device_bytes)).ok();
    out.push('\n');
    writeln!(out, "partitions").ok();
    writeln!(
        out,
        "  {:<4} {:<13} {:<12} {:<12} filesystem",
        "#", "name", "start", "size"
    )
    .ok();
    for p in &layout.partitions {
        // `as_str`, not `{:?}`: this column said "Fat32" and "ExFat", which are Rust
        // type names and not what either filesystem is called.
        writeln!(
            out,
            "  {:<4} {:<13} {:<12} {:<12} {}",
            p.number,
            p.name,
            human(p.start),
            human(p.bytes),
            p.filesystem.as_str()
        )
        .ok();
    }

    out.push('\n');
    writeln!(
        out,
        "vault: {} slots, {} at the front of the persistence partition",
        layout.vault_slots,
        human(layout.vault_bytes)
    )
    .ok();
    if recipe.containers.is_empty() {
        writeln!(out, "  (no containers declared)").ok();
    } else {
        writeln!(
            out,
            "  {:<13} {:<12} {:<12} {:<12} role",
            "container", "slot", "offset", "size"
        )
        .ok();
        for c in &layout.containers {
            let spec = recipe
                .containers
                .iter()
                .find(|s| s.name == c.name)
                .ok_or(oubliette_layout::LayoutError::EmptyContainerName)?;
            writeln!(
                out,
                "  {:<13} {:<12} {:<12} {:<12} {}",
                c.name,
                spec.slot,
                human(c.extent.offset),
                human(c.extent.length),
                // `as_str`, not `{:?}`: the recipe spells these `read-only`, not
                // `ReadOnly`, and this table is read next to the recipe that wrote it.
                spec.role.as_str()
            )
            .ok();
        }
        // The entries with no volume of their own: a `duress` or `read-only` passphrase
        // for a volume above. They are not in `layout.containers` -- correctly, they ask
        // the layout for nothing -- and so appeared nowhere in this report, which is the
        // one place a reader checks a recipe before committing to it. A duress entry
        // they had just added showed up neither as a row nor as a passphrase they would
        // be asked for, and a recipe whose duress entry had been silently dropped
        // produced an identical report.
        for spec in recipe.containers.iter().filter(|c| c.opens.is_some()) {
            let opens = spec.opens.as_deref().unwrap_or_default();
            writeln!(
                out,
                "  {:<13} {:<12} {:<12} {:<12} {}, opens '{}'",
                spec.name,
                spec.slot,
                "--",
                "no volume",
                spec.role.as_str(),
                opens
            )
            .ok();
        }
    }
    // Only when there is some. The layout sizes persistence to exactly the vault plus
    // the containers, all of them aligned, so this is zero for every recipe that can be
    // written today -- and a line reading "slack: 0 B" on every plan, indented into the
    // container table as though it were another container, told the reader nothing while
    // looking like something. It stays in the code because the field can become nonzero
    // if persistence is ever sized from the device rather than from its contents, and
    // then it is worth saying.
    if layout.persistence_slack > 0 {
        writeln!(
            out,
            "  slack: {} (filled with random bytes, not usable space)",
            human(layout.persistence_slack)
        )
        .ok();
    }

    // What the next command will ask for. One passphrase per entry, including the ones
    // with no volume, in recipe order -- which is what `provision` prompts for and what
    // `--passphrase-file` has to contain, line for line.
    if !recipe.containers.is_empty() {
        out.push('\n');
        let n = recipe.containers.len();
        writeln!(
            out,
            "provisioning will ask for {n} passphrase{}, one per entry above, in that \
             order.",
            if n == 1 { "" } else { "s" }
        )
        .ok();
    }

    out.push('\n');
    writeln!(
        out,
        "provisioning will overwrite {} with random bytes.",
        human(layout.random_fill_bytes())
    )
    .ok();
    for (label, rate) in [
        ("USB 2 (~30 MB/s)", 30_000_000u64),
        ("USB 3 (~300 MB/s)", 300_000_000),
    ] {
        if let Some(secs) = layout.fill_estimate(rate) {
            writeln!(out, "  {label}: about {} min", secs.div_ceil(60)).ok();
        }
    }
    Ok(out)
}

fn cmd_plan(recipe_path: &PathBuf, device_bytes: Option<u64>) -> Result<(), CliError> {
    let recipe = load_recipe(recipe_path, device_bytes)?;
    let layout = oubliette_layout::plan(&recipe.layout_request())?;
    print!("{}", plan_report(&recipe, &layout)?);
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "a CLI command takes what the flags give it"
)]
fn cmd_provision(
    recipe_path: &PathBuf,
    device: PathBuf,
    dry_run: bool,
    yes: bool,
    overwrite_installer: bool,
    passphrase_file: Option<PathBuf>,
    fill: bool,
    unlock_helper: Option<PathBuf>,
) -> Result<(), CliError> {
    let mut recipe = load_recipe(recipe_path, None)?;
    if !dry_run && !yes {
        return Err(CliError::NeedsConfirmation {
            device: device.display().to_string(),
        });
    }

    // Mint a salt if the recipe has none, and tell the user to save it: without the
    // salt the vault cannot be probed, so losing it loses the stick.
    //
    // Printed here, before anything touches the device, and not on the success path.
    // provision::run's own documentation says the caller mints it "so that it can be
    // recorded before anything destructive happens", and the installer's job.rs does
    // exactly that; this did not. The vault is written to the stick before
    // boot::install runs, and boot::install fails on a host with no grub-mkimage, so
    // an error there used to return through `?` with the salt existing nowhere but in
    // a process that had just exited -- leaving a stick whose slots are sealed under a
    // salt nobody has, recoverable only by provisioning again from scratch.
    let minted = if recipe.vault_salt.is_none() {
        let salt = oubliette_vault::generate_vault_salt();
        let hex = hex::encode(salt);
        recipe.vault_salt = Some(hex.clone());

        // Written into the recipe, not merely printed, and written here -- before
        // anything touches the device.
        //
        // Printing it and asking the user to copy it in was the whole of this, and it
        // does not hold up. The salt is needed again by `boot-install`, which writes it
        // into boot.conf for the initramfs helper, so a recipe without it is a recipe
        // the next command cannot use: `boot-install` now says so rather than
        // substituting thirty-two zero bytes and producing a stick whose persistence
        // never opens. The reminder below is still printed, because a salt in a file the
        // user then loses is no better, but stdout is not where the one secret-adjacent
        // value a stick cannot be recovered without should live.
        //
        // `catalog-add` already rewrites the recipe in place, so editing it here is the
        // pattern the tool follows rather than a new liberty with the user's file.
        //
        // One line prepended rather than `to_toml()` over the whole file, though, which
        // was the first version of this. Serializing loses every comment, and the recipe
        // `init` writes is mostly comments -- what each role does, what the duress
        // passphrase destroys, why the file must stay off the stick. That is the one
        // document a user is told to keep, and provisioning is no reason to strip it.
        //
        // Prepending is safe here specifically: TOML requires a top-level key to precede
        // the first table header, so the top of the file is the only correct place for
        // it, and this branch only runs when there is no `vault_salt` to collide with.
        //
        // A write failure is not fatal: the salt is printed either way, and refusing to
        // provision because a recipe file is read-only would be worse than saying so.
        match std::fs::read_to_string(recipe_path)
            .and_then(|existing| {
                replace_file(recipe_path, &format!("vault_salt = \"{hex}\"\n{existing}"))
            })
            .map_err(|source| CliError::Write {
                path: recipe_path.display().to_string(),
                source,
            }) {
            Ok(()) => {
                println!(
                    "A vault salt was generated for this stick and saved to {}:",
                    recipe_path.display()
                );
                println!("  {hex}");
                println!("It is public, but it is also required to unlock.");
            }
            Err(e) => {
                println!("A vault salt was generated for this stick:");
                println!("  {hex}");
                println!("It could NOT be saved to {}: {e}", recipe_path.display());
                println!(
                    "Copy it into your recipe by hand. It is public, but it is also \
                     required to unlock, and `boot-install` needs it."
                );
            }
        }
        println!();
        Some(hex)
    } else {
        None
    };

    // One passphrase per container, in recipe order.
    let mut secrets = Vec::new();
    if let Some(file) = passphrase_file.as_deref() {
        // Read every line up front. Calling the single-passphrase reader once per
        // container hands each of them the FIRST line, which silently gives every
        // container the same passphrase -- and so makes the duress passphrase
        // identical to the real one.
        let all = passphrase::read_all(file)?;
        if all.len() != recipe.containers.len() {
            return Err(CliError::PassphraseCount {
                path: file.display().to_string(),
                found: all.len(),
                needed: recipe.containers.len(),
            });
        }
        for (c, p) in recipe.containers.iter().zip(all) {
            secrets.push(provision::ContainerSecret {
                name: c.name.clone(),
                passphrase: p,
            });
        }
    } else {
        let source = passphrase::Source::Prompt;
        for c in &recipe.containers {
            let p: Zeroizing<Vec<u8>> = passphrase::read_confirmed(
                &source,
                // `as_str`, not `{:?}`: the prompt said "(ReadOnly)" for a role the
                // recipe spells `read-only`, which is the spelling the reader typed.
                &format!(
                    "Passphrase for container '{}' ({}): ",
                    c.name,
                    c.role.as_str()
                ),
            )?;
            secrets.push(provision::ContainerSecret {
                name: c.name.clone(),
                passphrase: p,
            });
        }
    }

    // Two containers sharing a passphrase is never intended and is dangerous; see
    // `provision::shared_passphrase`. `provision::run` refuses it too, but saying so
    // here comes before the scratch space, the cost warning and the confirmation.
    if let Some((first, second)) = provision::shared_passphrase(&secrets) {
        return Err(CliError::DuplicatePassphrase {
            first: first.to_string(),
            second: second.to_string(),
        });
    }

    let scratch = scratch::Scratch::namespaced(&recipe.name).map_err(CliError::Scratch)?;
    if !scratch.ram_backed() {
        eprintln!(
            "warning: no RAM-backed filesystem available; transient LUKS2 headers will \
             be written to {} and only best-effort scrubbed.",
            scratch.dir().display()
        );
    }

    let cost = provision::KeyslotCost::default();
    // Argon2's memory cost is required at unlock, not merely preferred: a machine that
    // cannot allocate it refuses to open the container rather than taking longer.
    if !cost.plausible_on(1024 * 1024 * 1024) {
        eprintln!(
            "warning: the LUKS2 keyslot KDF needs {} MiB at every unlock. A machine that \
             cannot allocate it will refuse to open this container, not merely be slower.",
            cost.unlock_memory_bytes() / (1024 * 1024)
        );
    }

    // The machine-readable progress lines are for a graphical caller; on a console
    // they would print a control character and a byte count, so they are dropped and
    // the human lines beside them are what gets shown.
    let mut say = |s: &str| {
        if provision::parse_progress(s).is_none() {
            println!("{s}");
        }
    };
    let mut opts = provision::Options {
        overwrite_installer,
        device: device.clone(),
        secrets,
        keyslot_cost: cost,
        scratch: &scratch,
        progress: &mut say,
        fill_persistence: fill,
        on_first_write: None,
        unlock_helper,
    };

    let result = if dry_run {
        let mut sys = Sys::new(DryRun::default());
        let out = provision::run(&mut sys, &recipe, &mut opts)?;
        println!();
        println!("commands that would run:");
        for line in sys.into_runner().lines() {
            println!("  {line}");
        }
        out
    } else {
        let mut sys = Sys::new(Live);
        provision::run(&mut sys, &recipe, &mut opts)?
    };

    println!();
    println!(
        "wrote {} partitions; vault is {} across {} slots",
        result.layout.partitions.len(),
        human(result.vault.len() as u64),
        result.layout.vault_slots
    );
    println!();
    if let Some(hex) = minted {
        // Said twice deliberately. The copy above is the one that matters, because it is
        // printed before the stick is touched; this one is here because a long
        // provisioning run will have scrolled that off the screen.
        println!("The vault salt for this stick, which is in your recipe:");
        println!("  {hex}");
        println!();
    }
    // What comes next, rather than "write this to oubliette.toml", which is what this
    // used to say: there is no way to write a file onto the exFAT payload without
    // mounting it, and the command that does it -- and the checksum list beside the
    // images -- is `copy-images --recipe`. Until it has run, `status` and `unlock`
    // cannot read the stick.
    println!("Next, copy the images on with the same recipe, which also writes this");
    println!(
        "manifest onto the stick as {}, for `status`, `unlock` and the boot menu:",
        oubliette_manifest::PUBLIC_MANIFEST_NAME
    );
    println!(
        "  sudo oubliette copy-images --device {} --recipe {} <images>",
        device.display(),
        recipe_path.display()
    );
    println!();
    print!("{}", result.public_manifest);
    Ok(())
}

fn cmd_unlock(
    device: PathBuf,
    mapper_name: String,
    read_only: bool,
    passphrase_file: Option<PathBuf>,
    passphrase_stdin: bool,
) -> Result<(), CliError> {
    // Followed to the node it names before the persistence partition's path is
    // composed from it: see `resolve_device`. On stderr, like the progress lines, so
    // stdout stays the one line it is meant to be.
    let device = resolve_device(&device, &mut |s| eprintln!("{s}"));
    let manifest = load_stick_manifest(&device, None)?;
    let layout = oubliette_layout::plan(&manifest_layout_request(&manifest))?;
    let persistence = provision::partition_path(&device, layout.persistence().number);

    let source = passphrase::source_from_args(passphrase_file.as_deref(), passphrase_stdin);
    let pass = passphrase::read(&source, "Passphrase: ")?;
    // Warned about, not refused. `provision` and the installer refuse a passphrase the
    // boot prompt could not deliver (`passphrase::check`), but this is the opener, and
    // a container sealed before that rule existed, or by anything else, has to stay
    // openable from a host: either the bytes match a slot or they do not, and the
    // probe decides. What the warning adds is the one thing the probe cannot say --
    // that the bytes carry a carriage return a converted file left behind, say --
    // before the vault is searched for them.
    if let Err(why) = passphrase::check(&pass) {
        eprintln!("warning: the passphrase {why}; trying it as it is");
    }

    let scratch = scratch::Scratch::namespaced(&mapper_name).map_err(CliError::Scratch)?;
    let mut say = |s: &str| eprintln!("{s}");
    let mut opts = unlock::Options {
        mapper_name,
        force_read_only: read_only,
        scratch: &scratch,
        progress: &mut say,
    };

    let mut sys = Sys::new(Live);
    let outcome = unlock::unlock(&mut sys, &manifest, &pass, &persistence, &mut opts)?;

    // Deliberately uniform output. A duress unlock prints exactly what a normal one
    // prints, because anything else would announce itself to whoever is watching.
    if let Some(m) = &outcome.mapper {
        println!("{}", m.display());
    }
    Ok(())
}

/// Follow `--device` to the node it names, and say so when that is a different path.
///
/// `/dev/disk/by-id/usb-...` is a link to `/dev/sdb`, and every partition path this
/// binary composes is the disk's path with a number appended -- so composed from the
/// link it is a name that exists nowhere. Only `provision` resolved the link; the other
/// commands that compose partition paths went through `provision::partition_path` with
/// the path as typed. `device::resolve` is the one place that follows it now, and this
/// adds the line `provision` already prints, because a message that then names
/// `/dev/sdb3` should have been preceded by what `/dev/sdb` was resolved from.
fn resolve_device(given: &Path, say: &mut dyn FnMut(&str)) -> PathBuf {
    let resolved = device::resolve(given);
    if resolved != given {
        say(&format!("{} is {}", given.display(), resolved.display()));
    }
    resolved
}

fn manifest_layout_request(m: &PublicManifest) -> oubliette_layout::LayoutRequest {
    oubliette_layout::LayoutRequest {
        device_bytes: m.layout.device_bytes,
        esp_bytes: m.layout.esp_bytes,
        legacy_bios: m.layout.legacy_bios,
        vault_slots: m.vault_slots,
        // Container sizes are not in the public manifest by design. The persistence
        // partition's position depends only on its total size, which is determined by
        // the vault and the containers... so an empty list would misplace it.
        //
        // Rather than guess, the persistence partition is located from the partition
        // table on the device, not from a replanned layout. See load_stick_manifest.
        containers: Vec::new(),
        alignment: m.layout.alignment,
    }
}

fn load_stick_manifest(
    device: &Path,
    override_path: Option<PathBuf>,
) -> Result<PublicManifest, CliError> {
    if let Some(p) = override_path {
        return PublicManifest::from_toml(&read_to_string(&p)?).map_err(|source| {
            CliError::StickManifest {
                what: format!("the manifest {}", p.display()),
                source,
            }
        });
    }
    // Read it off the stick. This mounts the exFAT payload, which needs root and a
    // kernel with exFAT support; --manifest stays available for the cases where
    // neither is true, and payload::PayloadError says which one is missing.
    let scratch = scratch::Scratch::namespaced("status").map_err(CliError::Scratch)?;
    let mount = payload::PayloadMount::open(device, scratch.dir())?;
    let name = oubliette_manifest::PUBLIC_MANIFEST_NAME;
    let path = mount.path().join(name);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::NoManifestOnStick {
                partition: mount.device().display().to_string(),
                disk: device.display().to_string(),
                name,
                extra: "",
            });
        }
        Err(source) => {
            return Err(CliError::Read {
                path: format!("{name} on {}", mount.device().display()),
                source,
            });
        }
    };
    let manifest = PublicManifest::from_toml(&text).map_err(|source| CliError::StickManifest {
        what: format!("{name} on {}", mount.device().display()),
        source,
    })?;
    mount.release()?;
    Ok(manifest)
}

/// A refusal from `provision::refuse_a_disk_in_use`, in `boot-install`'s words.
///
/// The decision is provisioning's -- one module says what is in use, for every path
/// that writes a disk -- but two of its messages describe provisioning: see
/// [`CliError::BootInstallInUse`] and [`CliError::BootInstallOverInstaller`]. The
/// rest, a write-protected disk among them, say nothing that is not true here too.
fn for_boot_install(e: provision::ProvisionError) -> CliError {
    match e {
        provision::ProvisionError::DiskInUse { path, why } => {
            CliError::BootInstallInUse { path, why }
        }
        provision::ProvisionError::WouldOverwriteInstaller { path, cost } => {
            CliError::BootInstallOverInstaller { path, cost }
        }
        other => CliError::Provision(other),
    }
}

/// What `status` adds to an error from reading the stick: the way round it that only
/// `status` has, `--manifest`.
fn for_status(e: CliError) -> CliError {
    match e {
        CliError::Payload(e) => CliError::StatusPayload(e),
        CliError::NoManifestOnStick {
            partition,
            disk,
            name,
            ..
        } => CliError::NoManifestOnStick {
            partition,
            disk,
            name,
            extra: "\n  Or, with a copy of the manifest -- `provision` printed it -- \
                    pass --manifest <path> to read that instead.",
        },
        other => other,
    }
}

fn cmd_copy_images(
    device: &Path,
    images: &[PathBuf],
    recipe: Option<&Path>,
) -> Result<(), CliError> {
    // A directory argument means "every image in here", because that is what someone
    // with a folder of ISOs expects, and naming eight files by hand is not an
    // improvement.
    let mut files = Vec::new();
    for given in images {
        if given.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(given)
                .map_err(|source| CliError::Read {
                    path: given.display().to_string(),
                    source,
                })?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .map(|e| e.eq_ignore_ascii_case("iso"))
                        .unwrap_or(false)
                })
                .collect();
            // Sorted so the output and the resulting boot menu order are stable
            // rather than whatever order the directory happened to be read in.
            found.sort();
            if found.is_empty() {
                return Err(CliError::Read {
                    path: given.display().to_string(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no .iso files in this directory",
                    ),
                });
            }
            files.extend(found);
        } else {
            files.push(given.clone());
        }
    }

    // Read before anything is mounted, because the copy consults it: an image the
    // recipe lists under another name -- `catalog-add --name` -- goes onto the stick
    // under that name, which is the one the menu and SHA256SUMS use. It used to be read
    // afterwards, for the verification only, and the copy used the source file's name
    // for everything.
    let recipe = match recipe {
        Some(path) => Some((path, load_recipe(&path.to_path_buf(), None)?)),
        None => None,
    };

    let scratch = scratch::Scratch::namespaced("copy-images").map_err(CliError::Scratch)?;
    let mut mount = payload::PayloadMount::open(device, scratch.dir())?;
    println!(
        "payload {} mounted at {}",
        mount.device().display(),
        mount.path().display()
    );

    // A payload that already carries a manifest says which stick it is: the vault salt
    // in it is the one provisioning minted for that stick. A different one in the
    // recipe means the recipe is another stick's -- two attached, a mistyped /dev/sdX --
    // and writing its manifest here would leave `status` and `unlock` reading the wrong
    // salt, and every passphrase refused. Asked before anything is copied. A manifest
    // that does not parse is what --recipe is for replacing, and is replaced.
    if let Some(ours) = recipe.as_ref().and_then(|(_, r)| r.vault_salt.clone()) {
        let existing = mount.path().join(oubliette_manifest::PUBLIC_MANIFEST_NAME);
        if let Some(theirs) = std::fs::read_to_string(&existing)
            .ok()
            .and_then(|text| PublicManifest::from_toml(&text).ok())
        {
            if !theirs.vault_salt.eq_ignore_ascii_case(&ours) {
                let partition = mount.device().display().to_string();
                mount.release()?;
                return Err(CliError::AnotherSticksRecipe {
                    partition,
                    theirs: theirs.vault_salt,
                    ours,
                });
            }
        }
    }

    let mut say = |s: &str| println!("  {s}");
    let entries = recipe.as_ref().map(|(_, r)| r.isos.as_slice());
    let copied = payload::copy_images(&mount, &files, entries, &mut say)?;

    // Verify after copying rather than before. What matters is that the bytes on the
    // stick are right, and a stick is exactly where a bad write happens.
    if let Some((recipe_path, recipe)) = recipe {
        println!();
        println!("verifying against {}", recipe_path.display());
        let dir = mount.path().join(payload::ISO_DIR);

        // Write the public manifest while the payload is mounted, which is the step
        // that completes the command-line path: `provision` can only print the
        // manifest because it never mounts anything, so without this nothing ever
        // puts it on the stick and `status` has nothing to read. The public manifest
        // is the reduced one -- it carries no container names, sizes or roles -- so
        // putting it on a partition anyone can read gives away only what the vault's
        // fixed size already implies.
        let public = recipe.public_manifest()?;
        let public_toml = public.to_toml()?;
        let manifest_path = mount.path().join(oubliette_manifest::PUBLIC_MANIFEST_NAME);
        std::fs::write(&manifest_path, &public_toml).map_err(|source| CliError::Write {
            path: manifest_path.display().to_string(),
            source,
        })?;
        println!("  wrote    {}", oubliette_manifest::PUBLIC_MANIFEST_NAME);

        // The checksum list the boot menu's verification entry reads. Plain
        // sha256sum format, so the same stick can be checked with coreutils on any
        // other machine rather than only by GRUB and only by this tool.
        let sums_path = dir.join(oubliette_boot::SHA256SUMS_NAME);
        std::fs::write(&sums_path, oubliette_boot::sha256sums(&public)).map_err(|source| {
            CliError::Write {
                path: sums_path.display().to_string(),
                source,
            }
        })?;
        println!("  wrote    {}", oubliette_boot::SHA256SUMS_NAME);

        // Read back from the stick rather than from memory: through the mount that
        // wrote them, every byte just copied is still cached, and hashing it reads
        // nothing from the device. See `PayloadMount::read_back`. Except where the
        // partition is mounted somewhere else as well, which keeps the filesystem and
        // its cache alive whatever happens to this mount -- and makes the read-only
        // mount fail outright, since the kernel will not mount one filesystem
        // read-only and read-write at once. So that case is said, not attempted.
        let elsewhere = mount.also_mounted_at();
        if elsewhere.is_empty() {
            mount = mount.read_back()?;
        } else {
            println!(
                "  note: {} is also mounted at {}, which keeps what was just written \
                 in memory, so this check reads that rather than the stick. Unmount it \
                 there and run copy-images again to read the images back from the \
                 stick itself.",
                mount.device().display(),
                elsewhere.join(", ")
            );
        }
        let (report, bad) = verify_images(&dir, &recipe.isos)?;
        for line in &report {
            println!("  {line}");
        }
        if bad > 0 {
            // Unmount before returning, so the stick is consistent even though the
            // command failed.
            mount.release()?;
            return Err(CliError::CatalogMismatch(bad));
        }
    }

    mount.release()?;
    println!();
    if files.is_empty() {
        // Only with --recipe, which is what makes naming no images allowed: the
        // manifest and the checksum list were the point of the run.
        println!("copied no images; the manifest and the checksum list are on the stick");
    } else {
        println!(
            "copied {} image(s), {} total",
            copied.len(),
            human(copied.iter().map(|(_, b)| b).sum())
        );
    }
    Ok(())
}

/// Check every recipe entry against what is in the stick's image directory.
///
/// Returns the lines to print and the number of mismatches. A mismatch is an error: the
/// bytes on the stick are not the bytes the recipe recorded, and the stick is exactly
/// where a bad write happens. An entry with no file is reported and is not an error --
/// `copy-images` can be run with some of the images, and the rest later -- but it is
/// reported, where it used to be skipped with `continue` and nothing said. That silence
/// is how a renamed image went unnoticed: the copy had written it under the source's
/// name, the entry's name was not on the stick, the loop stepped over it, and the
/// command reported success for a stick whose menu asked for a file that was not there.
fn verify_images(
    dir: &Path,
    isos: &[oubliette_manifest::IsoEntry],
) -> Result<(Vec<String>, usize), CliError> {
    let mut report = Vec::new();
    let mut bad = 0usize;
    for iso in isos {
        let name = iso.path.trim_start_matches('/');
        let on_stick = dir.join(name);
        if !on_stick.exists() {
            report.push(format!("missing  {name} (not on the stick)"));
            continue;
        }
        let got = oubliette_iso::sha256_file(&on_stick)
            .map_err(|e| CliError::CatalogSigning(e.to_string()))?;
        if got == iso.sha256 {
            report.push(format!("ok       {name}"));
        } else {
            report.push(format!("MISMATCH {name}"));
            report.push(format!("  recipe {}", iso.sha256));
            report.push(format!("  stick  {got}"));
            bad += 1;
        }
    }
    Ok((report, bad))
}

fn cmd_status(device: PathBuf, manifest: Option<PathBuf>) -> Result<(), CliError> {
    let m = load_stick_manifest(&device, manifest).map_err(for_status)?;
    println!("stick:       {}", m.name);
    println!("format:      {}", m.format_version);
    println!("device:      {}", human(m.layout.device_bytes));
    println!("vault slots: {} (capacity, not occupancy)", m.vault_slots);
    println!(
        "vault kdf:   argon2id m={} KiB t={} p={}",
        m.kdf.m_cost_kib, m.kdf.t_cost, m.kdf.p_cost
    );
    println!("vault salt:  {}", m.vault_salt);
    println!();
    if m.isos.is_empty() {
        println!("no ISOs cataloged");
    } else {
        println!("ISOs");
        for iso in &m.isos {
            println!(
                "  {:<40} {:>10}  {:?}  {}",
                iso.path,
                human(iso.bytes),
                iso.recipe,
                &iso.sha256[..16]
            );
        }
    }
    Ok(())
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
    fn human_sizes_read_sensibly() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1024), "1.0 KiB");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(64 * 1024 * 1024 * 1024), "64.0 GiB");
    }

    /// Every `oubliette ...` the generated boot menu tells a user to type is a command
    /// this binary accepts, flags included.
    ///
    /// The menu is written in `oubliette-boot`, which cannot see this crate's parser,
    /// and the two drifted: it said `oubliette catalog add --device <dev>`, and there
    /// has never been a `catalog` subcommand nor a `--device` on `catalog-add`. Someone
    /// at a GRUB prompt with a stick that would not boot was being told to type
    /// something that does not exist. So each such line is cut out of the two menus
    /// that give instructions -- an empty catalog, and an image nothing recognized --
    /// and handed to clap with its `<placeholders>` filled in.
    #[test]
    fn every_command_the_boot_menu_tells_a_user_to_type_parses() {
        use oubliette_manifest::{KdfSpec, LayoutSpec};
        let manifest = |isos| PublicManifest {
            format_version: 1,
            name: "test".into(),
            layout: LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
            vault_slots: 8,
            kdf: KdfSpec::default(),
            vault_salt: "00".repeat(32),
            isos,
        };
        let mut unknown = an_iso();
        unknown.recipe = oubliette_manifest::BootRecipe::Unknown;
        let opts = boot::menu_options("1234-ABCD", "/isos");
        let menus = [
            oubliette_boot::generate(&manifest(vec![]), &opts).unwrap(),
            oubliette_boot::generate(&manifest(vec![unknown]), &opts).unwrap(),
        ];

        let mut all = Vec::new();
        for menu in &menus {
            let mut checked = Vec::new();
            let mut after_colon = false;
            for line in menu.lines() {
                // An instruction reads "... with: oubliette ...", or has the command
                // on a line of its own after one ending in "with:" -- the checksum
                // entry's are, being too long for one line of GRUB's console. The
                // name also turns up in prose -- "the oubliette payload partition" --
                // which no colon precedes, so the colon is what tells the two apart.
                let led = std::mem::replace(&mut after_colon, line.trim_end().ends_with(":'"));
                let Some(at) = line.find("oubliette ") else {
                    continue;
                };
                let before = line[..at].trim_end();
                let on_its_own = led && before.ends_with("echo '");
                if !before.ends_with(':') && !on_its_own {
                    continue;
                }
                let command = line[at..].trim_end_matches(['\'', ' ']);
                let filled: Vec<&str> = command
                    .split_whitespace()
                    .map(|word| if word.starts_with('<') { "x" } else { word })
                    .collect();
                if let Err(e) = Cli::try_parse_from(&filled) {
                    panic!("the menu says to run {command:?}, which this binary refuses:\n{e}");
                }
                checked.push(command.to_string());
            }
            // Each of these menus gives instructions, so one that yielded nothing to
            // check is the search being wrong, not the menu being clean.
            assert!(!checked.is_empty(), "no instruction found in:\n{menu}");
            all.extend(checked);
        }
        // Including the checksum entry's, which name copy-images with --recipe and no
        // images: the form that writes the list onto a stick already filled.
        assert!(
            all.iter()
                .any(|c| c == "oubliette copy-images --device <dev> --recipe <recipe>"),
            "the checksum entry's instruction was not among those checked: {all:?}"
        );
    }

    #[test]
    fn a_damaged_manifest_is_named_and_not_called_a_recipe() {
        /* `status` and `unlock` read no recipe, and a manifest that did not parse was
         * reported as "recipe: could not parse TOML ...", naming no file: the reader
         * was sent to edit a recipe that was fine. The --manifest branch returns
         * before anything is mounted, so this needs no device. */
        let dir = test_dir("bad-manifest");
        let bad = dir.join("m.toml");
        std::fs::write(
            &bad,
            "format_version = 1\nname = \"x\"\nvault_slots = 8\n[layout\n",
        )
        .unwrap();
        let Err(err) = load_stick_manifest(Path::new("/dev/nonexistent"), Some(bad.clone())) else {
            panic!("a damaged manifest parsed");
        };
        let text = err.to_string();
        std::fs::remove_dir_all(&dir).ok();
        assert!(!text.starts_with("recipe"), "{text}");
        assert!(text.contains(&bad.display().to_string()), "{text}");
    }

    #[test]
    fn a_stick_with_no_manifest_is_told_what_writes_one() {
        /* Between `provision` and `copy-images --recipe` -- or after copy-images
         * without it -- the payload has no manifest, and `status` and `unlock` said
         * the stick was "probably not an oubliette stick", which it is, naming no way
         * forward. The command the message names now is one this binary accepts as
         * written, and `status`, which can read a copy instead, says so. */
        let err = CliError::NoManifestOnStick {
            partition: "/dev/sdb2".into(),
            disk: "/dev/sdb".into(),
            name: oubliette_manifest::PUBLIC_MANIFEST_NAME,
            extra: "",
        };
        let text = err.to_string();
        assert!(!text.contains("not an oubliette stick"), "{text}");
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("sudo oubliette "))
            .unwrap_or_else(|| panic!("no command to run in: {text}"));
        let words: Vec<&str> = line
            .trim_start_matches("sudo ")
            .split_whitespace()
            .map(|w| if w.starts_with('<') { "x" } else { w })
            .collect();
        if let Err(e) = Cli::try_parse_from(&words) {
            panic!("the message says to run {line:?}, which this binary refuses:\n{e}");
        }
        assert!(line.contains("--device /dev/sdb"), "{line}");
        assert!(
            !text.contains("--manifest"),
            "unlock has no --manifest: {text}"
        );
        let status = for_status(err).to_string();
        assert!(status.contains("--manifest <path>"), "{status}");
    }

    /// A directory of this test's own, removed on the way out.
    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oubliette-{label}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn an_iso() -> oubliette_manifest::IsoEntry {
        oubliette_manifest::IsoEntry {
            path: "fedora.iso".into(),
            bytes: 2 * 1024 * 1024 * 1024,
            sha256: "d".repeat(64),
            recipe: oubliette_manifest::BootRecipe::Dracut,
            volume_id: Some("FEDORA".into()),
            has_loopback_cfg: false,
            label: Some("Fedora 42".into()),
            extra_cmdline: None,
        }
    }

    #[test]
    fn boot_menu_prints_the_menu_boot_install_writes() {
        // `boot-menu` is documented as the menu a recipe produces, and it produced a
        // different one: built from `MenuOptions::default()`, with no verification entry
        // and persistence only behind a flag, while `boot::install` turns both on. The
        // preview showed one entry per image; the stick booted to an unlock entry under
        // each and a check entry at the end. Generated through both paths here, for the
        // same recipe and payload UUID, and compared as text.
        let dir = test_dir("boot-menu-preview");
        let mut recipe = Recipe::new("preview", 64 * 1024 * 1024 * 1024);
        recipe.vault_salt = Some("ab".repeat(32));
        recipe.isos = vec![an_iso()];
        let path = dir.join("recipe.toml");
        std::fs::write(&path, recipe.to_toml().unwrap()).unwrap();
        let layout = oubliette_layout::plan(&recipe.layout_request()).unwrap();
        let manifest = recipe.public_manifest().unwrap();

        let previewed =
            boot_menu_text(&path, "1A2B-3C4D", provision::DEFAULT_ISO_DIR).expect("boot-menu");

        // What boot-install writes, through the install itself on a dry runner, which
        // returns the config it copied onto the ESP.
        let scratch = scratch::Scratch::at(dir.join("scratch"), false).expect("scratch");
        let helper = scratch
            .put("fake-unlock", b"\x7fELF stand-in for the real helper")
            .expect("fake helper");
        let mut say = |_: &str| {};
        let mut sys = Sys::new(DryRun::default());
        let installed = boot::install(
            &mut sys,
            Path::new("/dev/sdx1"),
            &manifest,
            "1A2B-3C4D",
            provision::DEFAULT_ISO_DIR,
            layout.persistence().number,
            Some(helper.path()),
            &scratch,
            &mut say,
        )
        .expect("dry-run install");

        assert_eq!(
            previewed, installed,
            "boot-menu printed a menu other than the one boot-install writes"
        );
        // And the two entries the old preview left out are in it, so a reader can see
        // what the comparison is protecting.
        assert!(
            previewed.contains("rd.live.overlay=/dev/mapper/"),
            "no persistence entry in the preview:\n{previewed}"
        );
        assert!(
            previewed.contains("hashsum"),
            "no verification entry in the preview:\n{previewed}"
        );
        drop(helper);
        std::fs::remove_dir_all(scratch.dir()).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn verification_reports_an_entry_that_is_not_on_the_stick() {
        // The loop said `if !on_stick.exists() { continue; }` and nothing else, so an
        // entry whose file was not there -- which is what a renamed image produced, every
        // time -- went unmentioned, and the command reported success. Missing is
        // reported and not an error; a mismatch is both.
        let dir = test_dir("verify-images");
        std::fs::write(dir.join("alpha.iso"), b"alpha bytes").unwrap();
        std::fs::write(dir.join("gamma.iso"), b"not what was recorded").unwrap();
        let sha = |name: &str| oubliette_iso::sha256_file(&dir.join(name)).unwrap();
        let with = |path: &str, sha256: String| {
            let mut e = an_iso();
            e.path = path.into();
            e.sha256 = sha256;
            e
        };
        let isos = [
            with("alpha.iso", sha("alpha.iso")),
            with("beta-renamed.iso", "b".repeat(64)),
            with("gamma.iso", "c".repeat(64)),
        ];

        let (report, bad) = verify_images(&dir, &isos).expect("verify");
        assert_eq!(bad, 1, "{report:?}");
        // Compared word by word, and the name's column separately, because the padding
        // between the verdict and the name is what lines the three verdicts up and a
        // literal with that padding in it reads as an eaten line join to
        // scripts/check-messages.py.
        let line = |first: &str| {
            report
                .iter()
                .find(|l| l.split_whitespace().next() == Some(first))
                .unwrap_or_else(|| panic!("no {first} line: {report:?}"))
        };
        assert_eq!(
            line("ok").split_whitespace().collect::<Vec<_>>(),
            ["ok", "alpha.iso"]
        );
        assert_eq!(
            line("missing").split_whitespace().collect::<Vec<_>>(),
            ["missing", "beta-renamed.iso", "(not", "on", "the", "stick)"],
            "no line says beta-renamed.iso is missing: {report:?}"
        );
        assert_eq!(
            line("MISMATCH").split_whitespace().collect::<Vec<_>>(),
            ["MISMATCH", "gamma.iso"]
        );
        for first in ["ok", "missing", "MISMATCH"] {
            assert_eq!(
                line(first)
                    .find(".iso")
                    .map(|at| line(first)[..at].rfind(' ')),
                Some(Some(8)),
                "the names do not line up in one column: {report:?}"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_plan_names_every_entry_the_recipe_declares() {
        // Nothing tested this report, and it left two things out.
        //
        // It listed `layout.containers`, which is every entry with a volume of its own.
        // A `duress` or `read-only` entry has none -- that is the point of them, and why
        // they take no space -- so neither appeared anywhere in the one report a reader
        // consults before committing to a recipe. Someone who had just added a duress
        // passphrase saw no sign of it, and a recipe whose duress entry had been
        // silently dropped produced an identical report. `provision` then asked for a
        // passphrase for an entry the preview never mentioned.
        let mut recipe = Recipe::new("preview", 64 * 1024 * 1024 * 1024);
        recipe.vault_slots = 8;
        recipe.containers = vec![
            oubliette_manifest::ContainerSpec {
                name: "work".into(),
                bytes: 8 * 1024 * 1024 * 1024,
                slot: 3,
                role: oubliette_manifest::RoleSpec::Normal,
                opens: None,
            },
            oubliette_manifest::ContainerSpec {
                name: "cover".into(),
                bytes: 2 * 1024 * 1024 * 1024,
                slot: 0,
                role: oubliette_manifest::RoleSpec::Decoy,
                opens: None,
            },
            oubliette_manifest::ContainerSpec {
                name: "panic".into(),
                bytes: 0,
                slot: 7,
                role: oubliette_manifest::RoleSpec::Duress,
                opens: Some("cover".into()),
            },
            oubliette_manifest::ContainerSpec {
                name: "view".into(),
                bytes: 0,
                slot: 5,
                role: oubliette_manifest::RoleSpec::ReadOnly,
                opens: Some("work".into()),
            },
        ];
        recipe
            .validate()
            .expect("the fixture must be a valid recipe");
        let layout = oubliette_layout::plan(&recipe.layout_request()).expect("layout");
        let report = plan_report(&recipe, &layout).expect("report");

        // Every declared entry is named, with its slot.
        for (name, slot) in [("work", "3"), ("cover", "0"), ("panic", "7"), ("view", "5")] {
            let line = report
                .lines()
                .find(|l| l.split_whitespace().next() == Some(name))
                .unwrap_or_default();
            assert!(!line.is_empty(), "{name} is missing from:\n{report}");
            assert_eq!(
                line.split_whitespace().nth(1),
                Some(slot),
                "{name} is in the wrong slot: {line}"
            );
        }
        // And the two with no volume say what they open, so a reader can see the
        // passphrase is wired to the volume they meant.
        assert!(report.contains("duress, opens 'cover'"), "{report}");
        assert!(report.contains("read-only, opens 'work'"), "{report}");

        // One passphrase per entry, which is what `provision` prompts for and what
        // `--passphrase-file` must contain line for line.
        assert!(
            report.contains("will ask for 4 passphrases, one per entry above"),
            "{report}"
        );

        // In the recipe's vocabulary, not Rust's. These columns printed `{:?}`.
        for leaked in ["ReadOnly", "Fat32", "ExFat", "Normal", "Decoy", "Duress"] {
            assert!(
                !report.contains(leaked),
                "{leaked} is a Rust name, not something a recipe or a filesystem is \
                 called:\n{report}"
            );
        }
        assert!(
            report.contains("FAT32") && report.contains("exFAT"),
            "{report}"
        );
    }

    #[test]
    fn adding_an_image_keeps_the_recipe_the_user_was_given() {
        // `catalog-add` called `Recipe::to_toml()` and wrote the result over the file,
        // which serializes from the parsed structure and therefore loses every comment
        // in it. Measured on a real run: a starter recipe from `init` went from 1841
        // bytes and 23 comments to 705 bytes and none -- including the first line,
        // which says the file is private and must stay off the stick, and the paragraph
        // saying what the duress passphrase destroys. That is the one document a user is
        // told to keep.
        //
        // The salt write in `cmd_provision` already had a test for this exact property
        // and prepends one line to avoid it. The other writer of the same file did not.
        let original = starter_recipe(64 * 1024 * 1024 * 1024, "keepme");
        let comments = original.lines().filter(|l| l.starts_with('#')).count();
        assert!(comments > 10, "the starter recipe is mostly comments");

        let entry = an_iso();
        let updated = recipe_with_iso_appended(&original, &entry).expect("append");
        assert_eq!(
            updated.lines().filter(|l| l.starts_with('#')).count(),
            comments,
            "adding an image must not strip the recipe's comments"
        );
        assert!(
            updated.starts_with(original.trim_end()),
            "the text above the new entry must be untouched:\n{updated}"
        );
        let back = Recipe::from_toml(&updated).expect("the result must parse");
        assert_eq!(back.isos, vec![entry.clone()]);

        // And a second image appends rather than replacing the first.
        let mut second = an_iso();
        second.path = "alpine.iso".into();
        second.sha256 = "e".repeat(64);
        let twice = recipe_with_iso_appended(&updated, &second).expect("append again");
        let back = Recipe::from_toml(&twice).expect("parse");
        assert_eq!(back.isos, vec![entry, second]);
        assert_eq!(
            twice.lines().filter(|l| l.starts_with('#')).count(),
            comments
        );
    }

    #[test]
    fn rewriting_a_recipe_keeps_its_permissions_and_leaves_nothing_behind() {
        // A recipe is private, and someone who chmod'ed theirs to 0600 must not have it
        // come back 0644 because a tool rewrote it. `fs::write` kept the mode by
        // accident, by writing into the existing file; a temp-and-rename has to be told
        // to, and the rename is what makes the write atomic -- `fs::write` truncates
        // first, so an interrupted one leaves the recipe empty.
        let dir = test_dir("replace-file");
        let path = dir.join("recipe.toml");
        std::fs::write(&path, "format_version = 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        replace_file(&path, "format_version = 1\nname = \"after\"\n").expect("replace");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "format_version = 1\nname = \"after\"\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the rewrite widened the recipe's permissions");
        }
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "recipe.toml")
            .collect();
        assert!(
            left.is_empty(),
            "a temporary file was left behind: {left:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_rewrite_that_cannot_finish_leaves_no_temporary_file() {
        // The rename is the last step and can fail -- a path that is a directory, a
        // filesystem gone read-only. What must not happen is a half-written file left
        // next to the recipe looking like one.
        let dir = test_dir("replace-fail");
        let target = dir.join("not-a-file");
        std::fs::create_dir(&target).unwrap();

        replace_file(&target, "x").expect_err("renaming onto a directory must fail");
        assert!(target.is_dir(), "the target was replaced anyway");
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "not-a-file")
            .collect();
        assert!(
            left.is_empty(),
            "a temporary file was left behind: {left:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn provision_saves_the_salt_it_mints_so_boot_install_can_use_it() {
        // The sequence a user actually runs, and the one `tests/qemu_boot.sh` runs:
        // `init`, then `provision`, then `boot-install` with the same recipe.
        //
        // `provision` mints a salt when the recipe has none. It used to print it and
        // ask the user to copy it in by hand, which left the recipe without one -- so
        // `boot-install` had nothing, substituted thirty-two zero bytes into boot.conf,
        // and produced a stick whose persistence no passphrase could ever open. Refusing
        // the saltless recipe fixed the silent failure and broke the workflow, because
        // nothing had ever written the salt down.
        let dir = std::env::temp_dir().join(format!("oubliette-saltflow-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let recipe_path = dir.join("recipe.toml");
        std::fs::write(
            &recipe_path,
            starter_recipe(64 * 1024 * 1024 * 1024, "flow"),
        )
        .unwrap();

        // The starter recipe has no salt: that is the case under test.
        let before = Recipe::from_toml(&std::fs::read_to_string(&recipe_path).unwrap()).unwrap();
        assert!(
            before.vault_salt.is_none(),
            "the starter recipe is expected to carry no salt"
        );

        let pw = dir.join("pw.txt");
        std::fs::write(&pw, "work-pass\ncover-pass\npanic-pass\n").unwrap();
        // A stand-in for the statically linked helper. Provisioning resolves it in its
        // pre-flight, before the first destructive command, so without one this stops
        // early -- which is correct, and not what is being tested here.
        let helper = dir.join("fake-unlock");
        std::fs::write(&helper, b"\x7fELF stand-in for the real helper").unwrap();
        cmd_provision(
            &recipe_path,
            PathBuf::from("/dev/sdx"),
            true,
            true,
            false,
            Some(pw),
            false,
            Some(helper),
        )
        .expect("a dry-run provision should succeed");

        // The salt is in the recipe on disk, not only on the screen.
        let text = std::fs::read_to_string(&recipe_path).unwrap();
        let after = Recipe::from_toml(&text).expect("the rewritten recipe must still parse");

        // And the recipe is still the annotated file `init` wrote. Serializing the whole
        // recipe back would also have saved the salt and would have thrown away every
        // comment -- what each role does, what the duress passphrase destroys, why the
        // file must stay off the stick -- from the one document the user is told to keep.
        let comments_before = starter_recipe(64 * 1024 * 1024 * 1024, "flow")
            .lines()
            .filter(|l| l.starts_with('#'))
            .count();
        assert!(
            comments_before > 10,
            "the starter recipe is mostly comments"
        );
        assert_eq!(
            text.lines().filter(|l| l.starts_with('#')).count(),
            comments_before,
            "saving the salt must not strip the recipe's comments"
        );
        let salt = after
            .vault_salt
            .as_deref()
            .expect("provision must save the salt it minted");
        oubliette_manifest::parse_vault_salt(salt).expect("and it must be a usable salt");

        // And the next command in the sequence accepts it, which is the whole point.
        let helper = dir.join("fake-unlock");
        cmd_boot_install(
            &recipe_path,
            PathBuf::from("/dev/sdx"),
            true,
            false,
            Some(helper),
        )
        .expect("boot-install must accept the recipe provision just wrote");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// `boot-install` names a disk and writes its first partition. The disk this test
    /// machine runs from is the one disk it must never be, so that is the disk asked
    /// for -- as a dry run, which writes nothing even if the refusal were gone, so
    /// taking the refusal out to see this fail is safe.
    #[test]
    fn boot_install_refuses_the_disk_the_system_runs_from() {
        let mounted = std::fs::read_to_string("/proc/mounts")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_whitespace().next().map(str::to_string))
            .filter(|d| {
                d.starts_with("/dev/")
                    && !d.starts_with("/dev/loop")
                    && !d.starts_with("/dev/mapper")
            })
            // A name the kernel has a block device for: /dev/root on some hosts is in the
            // mount table and nowhere else, and nothing can be said about it.
            .find(|d| {
                Path::new("/sys/class/block")
                    .join(&d["/dev/".len()..])
                    .exists()
            });
        let Some(mounted) = mounted else {
            eprintln!("no mounted block device in sysfs here; the refusal itself is tested over a fixture in provision.rs");
            return;
        };

        let dir = std::env::temp_dir().join(format!(
            "oubliette-bootinstall-inuse-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let mut recipe = oubliette_manifest::Recipe::new("t", 64 * 1024 * 1024 * 1024);
        recipe.containers = vec![oubliette_manifest::ContainerSpec {
            name: "real".into(),
            bytes: 8 * 1024 * 1024 * 1024,
            slot: 0,
            role: oubliette_manifest::RoleSpec::Normal,
            opens: None,
        }];
        recipe.vault_salt = Some("ab".repeat(32));
        let path = dir.join("r.toml");
        std::fs::write(&path, recipe.to_toml().unwrap()).unwrap();

        let err = cmd_boot_install(&path, PathBuf::from(&mounted), true, false, None)
            .expect_err("the disk the system runs from must be refused");
        assert!(
            matches!(err, CliError::BootInstallInUse { .. }),
            "{mounted}: {err:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn boot_install_refuses_in_its_own_words() {
        /* boot-install passed provisioning's refusals through: "Provisioning rewrites
         * the partition table from the first sector" about a command that writes four
         * files onto partition 1, and "Pass --overwrite-installer to do it anyway" to
         * a command that has no such flag. Each now speaks for boot-install, names no
         * flag it lacks, and every command it does name parses. */
        let in_use = for_boot_install(provision::ProvisionError::DiskInUse {
            path: "/dev/sdb".into(),
            why: "something is mounted from it at /run/live/medium".into(),
        });
        let installer = for_boot_install(provision::ProvisionError::WouldOverwriteInstaller {
            path: "/dev/sdb".into(),
            cost: "this is the disk the installer booted from.".into(),
        });
        for err in [&in_use, &installer] {
            let text = err.to_string();
            assert!(!text.contains("Provisioning rewrites"), "{text}");
            assert!(!text.contains("two sticks"), "{text}");
            assert!(!text.contains("Pass --overwrite-installer"), "{text}");
            assert!(text.contains("boot-install"), "{text}");
            for line in text.lines() {
                let Some(at) = line.find("oubliette ") else {
                    continue;
                };
                let words: Vec<&str> = line[at..]
                    .split_whitespace()
                    .map(|w| if w.starts_with('<') { "x" } else { w })
                    .collect();
                if let Err(e) = Cli::try_parse_from(&words) {
                    panic!("{text}\nnames a command this binary refuses:\n{e}");
                }
            }
        }
        // And a refusal that already speaks for any writer keeps its own words.
        let locked = for_boot_install(provision::ProvisionError::NotWritable {
            path: "/dev/sdb".into(),
            why: "read-only".into(),
        });
        assert!(
            matches!(
                locked,
                CliError::Provision(provision::ProvisionError::NotWritable { .. })
            ),
            "{locked:?}"
        );
    }

    /// A disk whose first partition carries no boot.conf is refused without --yes, and
    /// written with it. Live, against /dev/sdx, which does not exist: the probe is a
    /// read with mtype, the control with --yes gets as far as blkid and no further, and
    /// nothing in either path writes.
    #[test]
    fn boot_install_refuses_a_disk_that_was_not_provisioned_unless_yes() {
        // `boot-install` writes BOOTX64.EFI, grub.cfg, boot.conf and the unlock archive
        // onto partition 1 of whatever disk it is named, with mtools, straight at the
        // block device, and asked nothing. The in-use refusal keeps it off the disk the
        // system runs from and off nothing else: a laptop's second drive, a camera
        // card, somebody else's stick. `provision` asks for --yes; so does this now,
        // unless the ESP carries the file provisioning writes.
        let probe = std::process::Command::new("mtype")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if probe.is_err() {
            assert!(
                !oubliette_cli::scratch::privileged_tests_required(),
                "OUBLIETTE_REQUIRE_PRIVILEGED=1 and this is root, but mtype is not installed"
            );
            eprintln!("mtype is not installed; the decision itself is tested in boot.rs");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "oubliette-bootinstall-marker-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let mut recipe = oubliette_manifest::Recipe::new("t", 64 * 1024 * 1024 * 1024);
        recipe.containers = vec![oubliette_manifest::ContainerSpec {
            name: "real".into(),
            bytes: 8 * 1024 * 1024 * 1024,
            slot: 0,
            role: oubliette_manifest::RoleSpec::Normal,
            opens: None,
        }];
        recipe.vault_salt = Some("ab".repeat(32));
        let path = dir.join("r.toml");
        std::fs::write(&path, recipe.to_toml().unwrap()).unwrap();
        // A stand-in for the helper. It is pre-flighted ahead of the probe now, so
        // without one this would stop there, and the probe is what is under test.
        let helper = dir.join("fake-unlock");
        std::fs::write(&helper, b"\x7fELF stand-in for the real helper").unwrap();

        let err = cmd_boot_install(
            &path,
            PathBuf::from("/dev/sdx"),
            false,
            false,
            Some(helper.clone()),
        )
        .expect_err("a disk with no boot.conf on its ESP must be refused");
        assert!(
            matches!(
                err,
                CliError::BootInstall(boot::BootInstallError::NotAnOublietteStick { .. })
            ),
            "{err:?}"
        );
        let msg = err.to_string();
        for needed in ["/dev/sdx", "/dev/sdx1", boot::BOOT_CONF_PATH, "--yes"] {
            assert!(
                msg.contains(needed),
                "the refusal does not name {needed}: {msg}"
            );
        }

        // The control: with --yes the refusal is not made, and the run gets past the
        // probe to the next thing it needs from the device -- the payload's UUID, which
        // blkid cannot read off a disk that is not there. Whatever that error is, it is
        // not the marker's, which is what proves the refusal above was about the marker.
        let err = cmd_boot_install(&path, PathBuf::from("/dev/sdx"), false, true, Some(helper))
            .expect_err("/dev/sdx does not exist, so this cannot get far");
        assert!(
            !matches!(
                err,
                CliError::BootInstall(boot::BootInstallError::NotAnOublietteStick { .. })
            ),
            "--yes must override the marker: {err:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The helper is resolved and archived before the disk is so much as read, as
    /// provisioning does, so a machine without it -- or with something that is not an
    /// ELF binary at the path given -- hears about that before it is asked to confirm
    /// anything. Live and against /dev/sdx, which does not exist: a run that got past
    /// the pre-flight would fail on the marker probe, and that error is the wrong one.
    #[test]
    fn boot_install_checks_the_helper_before_it_reads_the_disk() {
        let dir = std::env::temp_dir().join(format!(
            "oubliette-bootinstall-helper-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let mut recipe = oubliette_manifest::Recipe::new("t", 64 * 1024 * 1024 * 1024);
        recipe.containers = vec![oubliette_manifest::ContainerSpec {
            name: "real".into(),
            bytes: 8 * 1024 * 1024 * 1024,
            slot: 0,
            role: oubliette_manifest::RoleSpec::Normal,
            opens: None,
        }];
        recipe.vault_salt = Some("ab".repeat(32));
        let path = dir.join("r.toml");
        std::fs::write(&path, recipe.to_toml().unwrap()).unwrap();

        let missing = dir.join("no-such-helper");
        let err = cmd_boot_install(
            &path,
            PathBuf::from("/dev/sdx"),
            false,
            false,
            Some(missing),
        )
        .expect_err("a helper that does not exist must be refused");
        match err {
            CliError::BootInstall(boot::BootInstallError::Io { ref what, .. })
                if what.contains("no-such-helper") => {}
            other => {
                panic!("a missing helper must be refused before the disk is probed, got: {other:?}")
            }
        }

        let script = dir.join("not-a-helper");
        std::fs::write(
            &script,
            b"#!/bin/sh\necho a script where a static binary belongs\n",
        )
        .unwrap();
        let err = cmd_boot_install(&path, PathBuf::from("/dev/sdx"), false, false, Some(script))
            .expect_err("a helper that is not an ELF binary must be refused");
        match err {
            CliError::BootInstall(boot::BootInstallError::Archive(ref said))
                if said.contains("ELF") => {}
            other => {
                panic!("a non-ELF helper must be refused before the disk is probed, got: {other:?}")
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn boot_install_refuses_a_recipe_with_no_vault_salt() {
        // The salt goes into boot.conf on the ESP and the initramfs helper derives every
        // slot key from it. This used to substitute thirty-two zero bytes -- copied from
        // `boot menu`, where a placeholder is legitimate because a menu does not contain
        // the salt. Here it produced a stick that installed perfectly and whose
        // persistence no passphrase could ever open, with the helper deliberately silent
        // about why a passphrase did not match.
        let dir = std::env::temp_dir().join(format!("oubliette-salt-test-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();

        let mut recipe = oubliette_manifest::Recipe::new("t", 64 * 1024 * 1024 * 1024);
        recipe.containers = vec![oubliette_manifest::ContainerSpec {
            name: "real".into(),
            bytes: 8 * 1024 * 1024 * 1024,
            slot: 0,
            role: oubliette_manifest::RoleSpec::Normal,
            opens: None,
        }];

        // No salt: refused, and the message says where to get one.
        let path = dir.join("no-salt.toml");
        std::fs::write(&path, recipe.to_toml().unwrap()).unwrap();
        let err = cmd_boot_install(&path, PathBuf::from("/dev/sdx"), true, false, None)
            .expect_err("a recipe with no vault salt must be refused");
        assert!(
            matches!(
                err,
                CliError::Manifest(oubliette_manifest::ManifestError::MissingVaultSalt)
            ),
            "{err:?}"
        );
        assert!(
            err.to_string().contains("provision the stick first"),
            "{err}"
        );

        // And the control: with the salt provisioning would have recorded, it proceeds
        // far enough to prove the refusal above is about the salt and nothing else.
        recipe.vault_salt = Some("ab".repeat(32));
        let ok_path = dir.join("with-salt.toml");
        std::fs::write(&ok_path, recipe.to_toml().unwrap()).unwrap();
        if let Err(CliError::Manifest(oubliette_manifest::ManifestError::MissingVaultSalt)) =
            cmd_boot_install(&ok_path, PathBuf::from("/dev/sdx"), true, false, None)
        {
            panic!("a recipe that has a salt must not be refused for lacking one");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_starter_recipe_parses_and_plans() {
        // `oubliette init` output must be immediately usable, or the first thing a new
        // user does is debug our template.
        //
        // Against `starter_recipe` itself, not against a copy of it. This test used to
        // hold its own transcription of the template, and when the duress entry changed
        // shape the transcription went on describing the old one -- so the test passed
        // against text no user would ever be given.
        for gib in [8u64, 32, 256, 2048] {
            let bytes = gib * 1024 * 1024 * 1024;
            let toml = starter_recipe(bytes, "starter");
            let r = Recipe::from_toml(&toml)
                .unwrap_or_else(|e| panic!("starter recipe for {gib} GiB did not parse: {e}"));
            oubliette_layout::plan(&r.layout_request())
                .unwrap_or_else(|e| panic!("starter recipe for {gib} GiB did not plan: {e}"));

            // The vault's own KDF cost, which the installer's recipes get too. It was
            // written out as 64 MiB -- a quarter of the default, under a comment from
            // the per-slot design -- and that is what a stick made by following
            // INSTALLING.md carried in its public manifest. Mutation: writing the
            // number back into the template fails this.
            assert_eq!(
                r.kdf,
                oubliette_manifest::KdfSpec::default(),
                "the starter recipe's vault KDF is not the vault's default"
            );

            // And the duress entry it ships is the shape that actually works: a second
            // passphrase for the decoy, with no volume of its own.
            let duress = r
                .containers
                .iter()
                .find(|c| c.role == oubliette_manifest::RoleSpec::Duress)
                .expect("the starter recipe offers a duress passphrase");
            assert_eq!(duress.bytes, 0, "a duress entry has no volume of its own");
            let target = duress.opens.as_deref().expect("it must say what it opens");
            let decoy = r
                .containers
                .iter()
                .find(|c| c.name == target)
                .expect("it must open a container that exists");
            assert_eq!(decoy.role, oubliette_manifest::RoleSpec::Decoy);

            // And the read-only entry it offers commented out has to work when someone
            // uncomments it, which is the only way anyone will use it. Its slot has to
            // be free, its target has to exist, and the whole thing has to validate --
            // a commented-out example nobody checks is a trap with a delay on it.
            // Uncommented the way a person would: from the commented `[[container]]`
            // header to the end of the file, leaving the prose above it alone.
            let mut uncommented = String::new();
            let mut inside = false;
            for line in toml.lines() {
                if line.starts_with("# [[container]]") {
                    inside = true;
                }
                if inside {
                    uncommented.push_str(line.strip_prefix("# ").unwrap_or(line));
                } else {
                    uncommented.push_str(line);
                }
                uncommented.push('\n');
            }
            let r = Recipe::from_toml(&uncommented).unwrap_or_else(|e| {
                panic!(
                    "the starter recipe for {gib} GiB does not validate once its \
                        read-only entry is uncommented: {e}"
                )
            });
            let ro = r
                .containers
                .iter()
                .find(|c| c.role == oubliette_manifest::RoleSpec::ReadOnly)
                .expect("uncommenting must produce a read-only entry");
            assert_eq!(ro.bytes, 0, "a read-only entry has no volume of its own");
            let target = ro.opens.as_deref().expect("it must say what it opens");
            let volume = r
                .containers
                .iter()
                .find(|c| c.name == target)
                .expect("it must open a container that exists");
            assert!(
                volume.opens.is_none(),
                "it must open a container with a volume"
            );
            oubliette_layout::plan(&r.layout_request())
                .unwrap_or_else(|e| panic!("and the result must still plan: {e}"));
        }
    }

    #[test]
    fn provisioning_refuses_without_an_explicit_yes() {
        // Uses a VALID recipe on purpose. An unreadable one would fail first, and
        // then this would be testing file IO rather than the guard. Recipe errors are
        // reported before the guard deliberately: "your recipe is broken" is more
        // useful than "add --yes" when both are true.
        let dir = std::env::temp_dir().join("oubliette-cli-confirm");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let recipe_path = dir.join("recipe.toml");
        std::fs::write(
            &recipe_path,
            format!(
                r#"
format_version = 1
name = "guard-test"
vault_slots = 8
[layout]
device_bytes = {bytes}
esp_bytes = {esp}
legacy_bios = false
alignment = {align}
"#,
                bytes = 64u64 * 1024 * 1024 * 1024,
                esp = oubliette_layout::DEFAULT_ESP_BYTES,
                align = oubliette_layout::DEFAULT_ALIGNMENT,
            ),
        )
        .expect("write recipe");

        let err = cmd_provision(
            &recipe_path,
            PathBuf::from("/dev/sdx"),
            false,
            false,
            false,
            None,
            true,
            None,
        )
        .expect_err("should refuse without --yes");
        assert!(
            matches!(err, CliError::NeedsConfirmation { .. }),
            "expected a confirmation refusal, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("--dry-run"),
            "the refusal should suggest a dry run: {msg}"
        );
        assert!(
            msg.contains("/dev/sdx"),
            "the refusal should name the device: {msg}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn status_on_a_device_that_is_not_there_still_points_at_the_manifest_flag() {
        // `status` now reads the manifest off the stick, which needs root, a kernel
        // with exFAT, and an actual oubliette payload. On a machine or a device where
        // any of those is missing, the message has to offer the route that needs
        // none of them -- which is why `cmd_status` adds --manifest to every payload
        // error it gets.
        //
        // Deliberately not asserting *which* precondition failed: that depends on the
        // machine running the test, and a test that only passes as non-root (or only
        // as root) is worse than one that checks the property that matters.
        let err = cmd_status(PathBuf::from("/dev/sdx"), None)
            .expect_err("/dev/sdx does not exist, so this cannot succeed");
        let msg = err.to_string();
        assert!(
            msg.contains("--manifest"),
            "the error must offer the no-mount route: {msg}"
        );
    }

    #[test]
    fn only_status_offers_the_manifest_flag_when_the_payload_cannot_be_mounted() {
        /* `unlock` and `copy-images` mount the payload through the same code, and take
         * no --manifest. They printed the line all the same, because it lived in the
         * payload errors themselves, and a reader who followed it got clap's
         * "unexpected argument '--manifest'". The same missing device as the test
         * above, so the three commands are compared on one failure, whichever
         * precondition it turns out to be on the machine running this.
         *
         * Mutation: dropping the `map_err` in `cmd_status` fails the test above;
         * giving `CliError::Payload` the line instead fails this one. */
        let unlock = cmd_unlock(
            PathBuf::from("/dev/sdx"),
            "oubliette".into(),
            false,
            None,
            false,
        )
        .expect_err("/dev/sdx does not exist, so this cannot succeed");
        let copy = cmd_copy_images(
            Path::new("/dev/sdx"),
            &[PathBuf::from("/nonexistent/x.iso")],
            None,
        )
        .expect_err("/dev/sdx does not exist, so this cannot succeed");
        for (command, err) in [("unlock", unlock), ("copy-images", copy)] {
            let msg = err.to_string();
            assert!(
                !msg.contains("--manifest"),
                "{command} offered a flag it does not take: {msg}"
            );
        }
    }
}
