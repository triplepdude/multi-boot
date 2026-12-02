//! Generating the GRUB menu that boots unmodified ISO images.
//!
//! This is the part that makes the stick multi-boot, and the notable thing about it is
//! how little it does. The same result can be had by patching GRUB, by publishing a
//! virtual CD-ROM from a UEFI application over the image's extent map, or by injecting
//! an initramfs that rewrites the ISO9660 directory record of the distribution's own
//! initrd. None of that is necessary for modern Linux images, because the
//! distributions already support booting from an ISO file on a partition and say so in
//! their own documentation.
//!
//! So what this emits is plain GRUB script for an **unpatched upstream GRUB**:
//! `loopback` the image, then either hand control to the image's own
//! `/boot/grub/loopback.cfg` or set the command line that family documents.
//! `docs/BOOT-CHAIN.md` has the evidence for each recipe.
//!
//! # Two things that keep this honest
//!
//! **Kernel paths are probed by GRUB, not guessed here.** Fedora moved its kernel from
//! `/isolinux/vmlinuz0` to `/boot/x86_64/loader/linux`; Ubuntu has used
//! `/casper/vmlinuz` and `/casper/vmlinuz.efi`. Rather than record a path that will
//! rot, each entry emits an `if [ -f ... ]` chain over the known candidates for its
//! family and reports plainly when none matches. GRUB can test for a file, so the
//! decision belongs at boot time where the image is actually open.
//!
//! **Every generated config is syntax-checked.** `grub-script-check` parses GRUB
//! script, and the integration tests run it over the output for every recipe and over
//! a menu built from a catalog of all of them. A config that does not parse is a
//! stick that drops to a rescue prompt, which is a miserable way to find a typo.
//!
//! # How encrypted persistence gets unlocked
//!
//! A container from the vault has no LUKS2 header on the medium, so nothing the
//! distribution ships can find it. The menu therefore loads a second initrd -- the
//! archive [`initramfs`] builds, which the kernel concatenates exactly as it does CPU
//! microcode -- carrying `oubliette-unlock`, a passphrase prompt, and a hook for each
//! of the three initramfs families. Nothing about the image on the stick is touched.
//! That module explains the mechanism; `docs/BOOT-CHAIN.md` records what was measured.
//!
//! A persistence entry refuses to boot at all when that archive is missing from the
//! ESP, rather than booting into something that looks like working persistence until
//! the next boot throws the work away. The comment on that branch says why.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cpio;
pub mod initramfs;

use oubliette_manifest::{BootRecipe, IsoEntry, PublicManifest};

/// The filesystem label a container's inner filesystem carries.
///
/// All three families have to find the same filesystem, and only one of them can be
/// told where to look, so the label is what they agree on. Read out of each one's
/// source rather than chosen:
///
/// - **casper** has no override. `find_cow_device()` in `scripts/casper-helpers` checks
///   `/dev/disk/by-label/<label>` and the label is fixed at `writable`, so that is the
///   one everything else has to accommodate. What it does with the filesystem once it
///   has found it is [`CASPER_UPPER_DIR`]'s problem, and not what you would guess.
/// - **live-boot** defaults to `persistence` -- `custom_overlay_label="persistence"` in
///   `components/0001-init-vars.sh` -- and takes `persistence-label=`, which `cmdline`
///   passes.
/// - **dracut** finds the device by name from `rd.live.overlay=`, so the label does not
///   matter to it.
pub const PERSISTENCE_LABEL: &str = "writable";

/// The overlay directory dracut is pointed at, inside the container's filesystem.
///
/// `do_live_overlay()` in dracut's `90dmsquash-live/dmsquash-live-root.sh` **never
/// creates an overlay**; it takes one of two forms that already exist, and falls back
/// to a RAM overlay otherwise:
///
/// ```text
/// if [ -f /run/initramfs/overlayfs$pathspec -a -w /run/initramfs/overlayfs$pathspec ]; then
///     ...                     # a regular file, loop-mounted
/// elif [ -d /run/initramfs/overlayfs$pathspec ] ///     && [ -d /run/initramfs/overlayfs$pathspec/../ovlwork ]; then
///     ...                     # a directory, with a sibling ovlwork
/// ```
///
/// The directory form is the one used here. The file form is a fixed-size dm-snapshot
/// COW device that silently stops accepting writes when it fills; a directory grows
/// with the container and needs no size decided at provisioning time.
pub const OVERLAY_DIR: &str = "/overlayfs";

/// The work directory overlayfs requires beside [`OVERLAY_DIR`].
///
/// Named by dracut, not by us: the `elif` above tests `$pathspec/../ovlwork`, so with
/// an overlay directory at the root of the container it has to be exactly `/ovlwork`.
pub const OVERLAY_WORK_DIR: &str = "/ovlwork";

/// casper's overlay upper directory, inside the container's filesystem.
///
/// **This one is not optional, and getting it wrong loses the other two families'
/// markers.** Modern casper does not use the filesystem's root as the overlay. It
/// mounts the container at `/cow` and then, in `scripts/casper`, migrates anything it
/// finds at the root into `upper/` before mounting overlayfs on top:
///
/// ```text
/// if [ ! -d /cow/upper ]; then
///     mkdir -p /cow/upper
///     for cow_content in /cow/*
///     do
///         case "$cow_content" in
///         /cow/lost+found|/cow/upper|/cow/log|/cow/crash|/cow/install-logs-*) continue ;;
///         esac
///         mv "$cow_content" /cow/upper
///     done
/// fi
/// mkdir -p /cow/work
/// ...
/// mount -t overlay -o "upperdir=/cow/upper,lowerdir=$mounts,workdir=/cow/work" ...
/// ```
///
/// The exclusion list does not cover [`OVERLAY_DIR`], [`OVERLAY_WORK_DIR`] or
/// [`PERSISTENCE_CONF`], so on the first casper persistence boot of a container that
/// has no `upper/` yet, all three are moved into it -- and dracut and live-boot then
/// find nothing at the root. Creating this directory at provisioning time makes the
/// `[ ! -d /cow/upper ]` test false, so the migration never runs and every family's
/// markers stay where they were put.
pub const CASPER_UPPER_DIR: &str = "/upper";

/// The work directory casper mounts overlayfs with, beside [`CASPER_UPPER_DIR`].
///
/// `mkdir -p /cow/work` is unconditional in casper, so this is created for tidiness
/// and symmetry rather than necessity. Note it is `/work`, not [`OVERLAY_WORK_DIR`]:
/// casper and dracut each name their own, and the two are different directories.
pub const CASPER_WORK_DIR: &str = "/work";

/// live-boot's manifest of what to make persistent, inside the container's filesystem.
///
/// `persistence_list="persistence.conf"` in `components/0001-init-vars.sh`. Without a
/// readable one, live-boot finds the overlay and then closes it again -- its own
/// comment says "Close unused overlays (e.g. due to missing $persistence_list)".
pub const PERSISTENCE_CONF: &str = "persistence.conf";

/// What goes in [`PERSISTENCE_CONF`].
///
/// `/ union` is live-boot's own spelling for "make the whole root persistent through
/// the union mount", which is what the other two families do by default.
pub const PERSISTENCE_CONF_BODY: &str = "/ union
";

/// Candidate kernel and initrd paths for a family, tried in order at boot.
struct KernelCandidates {
    /// `(kernel, initrd)` pairs, most current first.
    pairs: &'static [(&'static str, &'static str)],
}

/// Ubuntu and derivatives.
const CASPER: KernelCandidates = KernelCandidates {
    pairs: &[
        ("/casper/vmlinuz", "/casper/initrd"),
        ("/casper/vmlinuz.efi", "/casper/initrd.lz"),
        ("/casper/vmlinuz", "/casper/initrd.lz"),
        ("/casper/vmlinuz", "/casper/initrd.gz"),
        // Derivatives name the initramfs after whatever compressed it, and four of
        // the five spellings here share one kernel path -- which is why each branch
        // has to test both halves rather than just the kernel. Both of these were
        // read out of the images: PureOS 11 ships /casper/initrd.img and Zorin OS
        // 18.1 ships /casper/initrd.zstd, and neither would have been found by the
        // four above.
        ("/casper/vmlinuz", "/casper/initrd.img"),
        ("/casper/vmlinuz", "/casper/initrd.zstd"),
    ],
};

/// dracut's dmsquash-live: Fedora, RHEL, openSUSE.
///
/// The first pair is the current osbuild-era layout; the second is the older
/// `isolinux` one, still shipped by RHEL derivatives.
const DRACUT: KernelCandidates = KernelCandidates {
    pairs: &[
        ("/boot/x86_64/loader/linux", "/boot/x86_64/loader/initrd"),
        ("/isolinux/vmlinuz0", "/isolinux/initrd0.img"),
        ("/images/pxeboot/vmlinuz", "/images/pxeboot/initrd.img"),
        ("/boot/vmlinuz", "/boot/initrd"),
    ],
};

/// Debian live-boot.
const LIVE_BOOT: KernelCandidates = KernelCandidates {
    pairs: &[
        ("/live/vmlinuz", "/live/initrd.img"),
        // LMDE 7 ships an lzma initrd under that suffix and nothing else: its /live
        // holds vmlinuz, initrd.lz and the squashfs, read out of the published image's
        // ISO9660 directory. Without this pair its (persistent) entry tried every path
        // above and stopped at "No kernel found at any known path for this family."
        ("/live/vmlinuz", "/live/initrd.lz"),
        ("/live/vmlinuz-amd64", "/live/initrd.img-amd64"),
        ("/live/vmlinuz1", "/live/initrd1.img"),
        // grml keeps the squashfs under /live but the kernel under /boot, in a
        // directory named after the flavour. Read out of the images themselves:
        // grml-full-2026.09 has /boot/grmlfullamd64/{vmlinuz,initrd.img} and
        // grml-small-2026.09 has /boot/grmlsmallamd64/, and both of their own menu
        // entries name exactly those paths. The flavour is in the directory name, so
        // this is two pairs rather than one.
        (
            "/boot/grmlfullamd64/vmlinuz",
            "/boot/grmlfullamd64/initrd.img",
        ),
        (
            "/boot/grmlsmallamd64/vmlinuz",
            "/boot/grmlsmallamd64/initrd.img",
        ),
    ],
};

/// archiso.
const ARCHISO: KernelCandidates = KernelCandidates {
    pairs: &[
        (
            "/arch/boot/x86_64/vmlinuz-linux",
            "/arch/boot/x86_64/initramfs-linux.img",
        ),
        // archiso names both files after the kernel *package* it was built with --
        // `vmlinuz-%PACKAGE%` and `initramfs-%PACKAGE%.img` -- so a derivative that
        // ships a kernel other than `linux` lands on a path this list has to know.
        // Omarchy 4.0.4 builds with `linux-t2`, confirmed by reading the Rock Ridge
        // names out of its own ISO9660 directory: `/arch/boot/x86_64/vmlinuz-linux-t2`
        // and `initramfs-linux-t2.img`, and nothing else under `/arch/boot`. Reading
        // the plain ISO9660 names is not enough to establish that -- level 1 mangles
        // them to `VMLINUZ_LINUX_T2.` and `INITRAMFS_LINUX_T2.IMG`, which is not what
        // GRUB opens.
        (
            "/arch/boot/x86_64/vmlinuz-linux-t2",
            "/arch/boot/x86_64/initramfs-linux-t2.img",
        ),
        // CachyOS, same rule, two kernels: the desktop image carries
        // `vmlinuz-linux-cachyos` (and an `-lts` beside it, which this list does not
        // need because the non-LTS pair matches first), and the handheld image
        // carries `vmlinuz-linux-cachyos-deckify`. Both read out of the images.
        //
        // Enumerating per derivative does not scale, and the better mechanism exists:
        // GRUB expands a glob over file paths in a `for` loop, which grml's own
        // grub.cfg relies on (`for config in "${prefix}"/*_default.cfg`). A branch
        // that globbed `vmlinuz-*` and derived the initramfs name with `regexp` would
        // cover every derivative at once. It is not done here because the only honest
        // way to check generated GRUB script of that shape is to boot it, and the
        // list below is four lines.
        (
            "/arch/boot/x86_64/vmlinuz-linux-cachyos",
            "/arch/boot/x86_64/initramfs-linux-cachyos.img",
        ),
        (
            "/arch/boot/x86_64/vmlinuz-linux-cachyos-deckify",
            "/arch/boot/x86_64/initramfs-linux-cachyos-deckify.img",
        ),
        ("/arch/boot/x86_64/vmlinuz", "/arch/boot/x86_64/archiso.img"),
    ],
};

/// Where the payload partition is, as GRUB and the kernel each need to name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadLocation {
    /// Filesystem UUID of the payload partition.
    ///
    /// Required, not optional. dracut's `iso-scan` iterates `/dev/disk/by-uuid/*` and
    /// nothing else, so a payload filesystem with no UUID is invisible to it; and
    /// archiso's `img_dev=` wants a device path, for which by-uuid is the only stable
    /// one across machines.
    pub fs_uuid: String,
    /// Directory holding the images, relative to the payload root, with a leading
    /// slash and no trailing one.
    pub iso_dir: String,
}

impl PayloadLocation {
    /// Build a location, normalizing the directory.
    pub fn new(fs_uuid: impl Into<String>, iso_dir: impl Into<String>) -> Self {
        let mut dir = iso_dir.into();
        if !dir.starts_with('/') {
            dir.insert(0, '/');
        }
        while dir.len() > 1 && dir.ends_with('/') {
            dir.pop();
        }
        Self {
            fs_uuid: fs_uuid.into(),
            iso_dir: dir,
        }
    }

    /// Path of an image within the payload filesystem, as the kernel will see it.
    pub fn iso_path(&self, entry_path: &str) -> String {
        let trimmed = entry_path.trim_start_matches('/');
        if self.iso_dir == "/" {
            format!("/{trimmed}")
        } else {
            format!("{}/{}", self.iso_dir, trimmed)
        }
    }
}

/// How to render the menu.
#[derive(Debug, Clone)]
pub struct MenuOptions {
    /// Where the images live.
    pub payload: PayloadLocation,
    /// Seconds before the default entry boots. Zero disables the countdown: the menu
    /// stays up until a key is pressed.
    ///
    /// Zero is not what GRUB is given for that. In GRUB, `set timeout=0` boots the
    /// default entry at once with no menu shown, and `set timeout=-1` is what waits
    /// indefinitely -- the manual's words on the `timeout` variable are "If timeout is
    /// -1, GRUB waits indefinitely". This field used to be emitted verbatim, so the value
    /// documented here as disabling the countdown produced the opposite: a stick that
    /// booted its first image every time and never showed the others, which nobody who
    /// did not know to hold a key could reach. `generate` now writes `-1` for zero.
    ///
    /// An immediate boot is deliberately not offered. The menu is the whole point of a
    /// multi-boot stick, and a value that hides it is one more way to build a stick
    /// that looks broken on the machine it was carried to.
    pub timeout: u32,
    /// Emit a second entry per image with persistence parameters.
    pub offer_persistence: bool,
    /// Mapper name a persistence entry expects the container to be opened as.
    pub mapper_name: String,
    /// Path of the overlay file within the unlocked container.
    pub overlay_path: String,
    /// Emit an entry that checks every image's recorded SHA-256 before booting.
    ///
    /// Not the default, and not per-image, because hashing a 6 GB image takes minutes
    /// on USB and nobody wants that on every boot. It is offered as its own entry so
    /// that someone who suspects a failing stick, or who has just carried one across
    /// a border, can check it without a second machine.
    pub offer_verification: bool,
}

impl Default for MenuOptions {
    fn default() -> Self {
        Self {
            payload: PayloadLocation::new(String::new(), "/isos"),
            timeout: 10,
            offer_persistence: false,
            mapper_name: "oubliette".into(),
            overlay_path: OVERLAY_DIR.into(),
            offer_verification: false,
        }
    }
}

/// Why a menu could not be generated.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BootError {
    /// The payload filesystem UUID was empty.
    #[error(
        "the payload filesystem UUID is required: dracut's iso-scan searches \
         /dev/disk/by-uuid/* and nothing else, so an image on a filesystem without a \
         UUID cannot be found"
    )]
    MissingPayloadUuid,
    /// An image's path contained something that cannot be quoted safely.
    #[error("image path {0:?} contains a single quote, which cannot be quoted for GRUB")]
    UnquotablePath(String),
    /// An image's path cannot survive a kernel command line.
    #[error(
        "image path {path:?} contains {what}, which cannot survive the kernel command \
         line: every family here is told where its ISO is through a parameter such as \
         iso-scan/filename=, and that line is emitted unquoted -- the kernel splits it \
         on whitespace, and GRUB expands $name and reads ; and }} as syntax before the \
         kernel sees it at all.\n  \
         Give it a name without it, with `oubliette catalog-add --name <name>`."
    )]
    UnusablePath {
        /// The offending path.
        path: String,
        /// What is wrong with it, named so the message is actionable.
        what: &'static str,
    },
    /// An image's own volume identifier cannot survive a kernel command line.
    #[error(
        "image volume identifier {volume_id:?} contains {what}, which cannot survive \
         the kernel command line: dracut images are told which image to boot with \
         root=live:CDLABEL=<id>, and that line is emitted unquoted -- the kernel splits \
         it on whitespace, and GRUB expands $name and reads ; and }} as syntax before \
         the kernel sees it at all.\n  \
         This identifier is recorded inside the image, so it cannot be changed from \
         here; the image cannot be booted by this route."
    )]
    UnusableVolumeId {
        /// The offending identifier.
        volume_id: String,
        /// What is wrong with it.
        what: &'static str,
    },
    /// A dracut image had no volume identifier recorded.
    #[error(
        "image {0:?} needs a volume identifier for root=live:CDLABEL=, but none was \
         recorded; run catalog-add on it again so the ISO is probed"
    )]
    MissingVolumeId(String),
    /// Extra kernel parameters contained something that would not survive the line.
    #[error(
        "the extra kernel parameters for {path:?} contain {what}, which GRUB or the \
         kernel would read as something other than a parameter: {extra:?}"
    )]
    UnusableCmdlineExtra {
        /// The image the parameters belong to.
        path: String,
        /// The parameters as given.
        extra: String,
        /// What is wrong with them.
        what: &'static str,
    },
}

/// Escape a string for a GRUB single-quoted literal.
///
/// GRUB's single-quoted strings have no escape mechanism at all, so a single quote
/// cannot be represented. Rather than emit something that silently reparses, this is
/// an error — see [`BootError::UnquotablePath`].
fn grub_single_quote(s: &str) -> Result<String, BootError> {
    if s.contains('\'') {
        return Err(BootError::UnquotablePath(s.to_string()));
    }
    Ok(format!("'{s}'"))
}

/// Reject an image path that cannot be carried on a kernel command line.
///
/// Quoting it inside `grub.cfg` is not enough and was the bug here. `set iso_path=` was
/// correctly single-quoted, but the same path also goes into a kernel parameter --
/// `iso-scan/filename=`, `findiso=`, `img_loop=` -- and those are handed to the kernel
/// as one flat line that it splits on whitespace. An image called
/// `Windows 11 Pro.iso` produced a menu entry that passed `grub-script-check`, looked
/// right, and asked casper to find `/isos/Windows`.
///
/// So this refuses rather than mangles. The alternative, supporting spaces, means
/// getting quoting right through GRUB's parser, the kernel's own command-line parser,
/// and then the shell in each of five families' initramfs scripts; none of that is
/// verifiable from here, and a stick that fails to boot on another machine is the
/// expensive way to find out. The name on the stick is chosen by this tool, so there
/// is always a safe one available.
/// Takes either the on-stick name or the full payload path: the test is on characters,
/// so both answer the same question. The command-line tool calls it when a name is
/// chosen, so the refusal arrives at `catalog-add` rather than at `boot-install`.
pub fn check_path_usable(path: &str) -> Result<(), BootError> {
    match offending_character(path) {
        None => Ok(()),
        Some(what) => Err(BootError::UnusablePath {
            path: path.to_string(),
            what,
        }),
    }
}

/// Reject extra kernel parameters that would not survive being put on the line.
///
/// Unlike a path, these are *supposed* to contain spaces -- they are several
/// parameters -- so the whitespace check does not apply. What does apply is everything
/// GRUB or the kernel would read as structure rather than text: a newline ends the
/// `linux` command and starts another, `;` separates two commands, `$` and `{}` are
/// expanded by GRUB before the kernel ever sees them, and a quote or a backslash
/// changes how the rest of the line parses.
///
/// So this allows a conservative set rather than denying a list of known-bad
/// characters: letters, digits, space, and the punctuation that real parameters use
/// (`=` `.` `,` `_` `-` `:` `/` `+` `@` `%`). A parameter needing anything else can be
/// argued for when something real needs it, which is a better place to make that
/// decision than here.
pub fn check_cmdline_extra(path: &str, extra: &str) -> Result<(), BootError> {
    let bad = |what: &'static str| {
        Err(BootError::UnusableCmdlineExtra {
            path: path.to_string(),
            extra: extra.to_string(),
            what,
        })
    };
    if extra.trim().is_empty() {
        // An empty string would emit a double space and mean nothing. If an entry has
        // no extra parameters it should have no field, not a blank one.
        return bad("nothing but whitespace");
    }
    if extra.contains(|c: char| c.is_control()) {
        return bad("a control character");
    }
    if let Some(c) = extra
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == ' ' || "=.,_-:/+@%".contains(*c)))
    {
        // Named rather than quoted, because the message already quotes the whole
        // string and a bare character in prose reads as punctuation.
        return bad(match c {
            '\'' => "a single quote",
            '"' => "a double quote",
            '$' => "a dollar sign, which GRUB would expand",
            '{' | '}' => "a brace, which GRUB would expand",
            '\\' => "a backslash",
            ';' => "a semicolon, which GRUB would read as a command separator",
            _ => "a character outside the set allowed on a kernel command line",
        });
    }
    Ok(())
}

/// What, if anything, makes `s` unsafe to put on a GRUB command line.
///
/// The rule is [`oubliette_manifest::menu_unsafe_character`], and so is the reasoning:
/// the allow-list, the unquoted `linux` line, what GRUB expands and what the kernel
/// splits. It was written here and moved there so that the planner in
/// `oubliette-catalog`, which every install passes through and which depends on the
/// manifest crate rather than on this one, can refuse a name before a disk is written
/// instead of this crate refusing it after the disk has been partitioned and filled.
/// Both callers here still go through this function so the rule has one spelling in
/// this crate, and the tests below go on pinning it where it is applied.
fn offending_character(s: &str) -> Option<&'static str> {
    oubliette_manifest::menu_unsafe_character(s)
}

/// Reject a volume identifier that cannot be carried on a kernel command line.
///
/// dracut is told which image to use with `root=live:CDLABEL=<id>`, and the identifier
/// is whatever the image recorded in its primary volume descriptor. ISO9660 pads that
/// field with spaces and the parser trims the padding, but an identifier with a space
/// inside it survives -- the standard restricts the field to A-Z, 0-9 and underscore,
/// and real images ignore that routinely. One such identifier splits the kernel line
/// and dracut is asked for a label that is a prefix of the real one.
///
/// Unlike an image's name, this is not something the person running the tool chose, so
/// there is nothing for them to rename. Refusing still beats generating an entry that
/// cannot boot: the failure arrives here, with a reason, instead of on the machine the
/// stick was carried to.
fn check_volume_id_usable(volume_id: &str) -> Result<(), BootError> {
    match offending_character(volume_id) {
        None => Ok(()),
        Some(what) => Err(BootError::UnusableVolumeId {
            volume_id: volume_id.to_string(),
            what,
        }),
    }
}

/// A menu entry title, with characters GRUB would mis-parse replaced.
fn menu_title(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\'' | '"' | '{' | '}' | '$' | '\\' => '-',
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect()
}

/// Human label for an entry.
fn entry_label(iso: &IsoEntry) -> String {
    iso.label
        .clone()
        .or_else(|| iso.volume_id.clone())
        .unwrap_or_else(|| iso.path.clone())
}

/// Candidates for a recipe, if it boots a kernel directly.
fn candidates_for(recipe: BootRecipe) -> Option<&'static KernelCandidates> {
    match recipe {
        BootRecipe::Casper => Some(&CASPER),
        BootRecipe::Dracut => Some(&DRACUT),
        BootRecipe::LiveBoot => Some(&LIVE_BOOT),
        BootRecipe::Archiso => Some(&ARCHISO),
        BootRecipe::EfiChainload | BootRecipe::Unknown => None,
    }
}

/// Build the family's kernel command line, excluding the kernel path itself.
fn cmdline(iso: &IsoEntry, opts: &MenuOptions, persistent: bool) -> Result<String, BootError> {
    let iso_path = opts.payload.iso_path(&iso.path);
    let mut args: Vec<String> = Vec::new();
    // Anything that has to come after everything else, an image's own parameters
    // included. Only casper uses it, for its `---`.
    let mut tail: Vec<String> = Vec::new();

    match iso.recipe {
        BootRecipe::Casper => {
            // Not `iso-scan/filename=`, which is how casper is usually told where its
            // image is, and which it resolves in scripts/casper-premount/20iso_scan
            // through `find_path` -- a function that tries only the filesystems
            // `is_supported_fs` lists, `ext2|ext3|ext4|xfs|jfs|reiserfs|vfat|ntfs|
            // iso9660|btrfs|udf`, with no exFAT driver in the initrd either. The
            // payload is exFAT, so every casper entry stopped in the initramfs with
            // "Could not find the ISO". Read out of ubuntu-26.04.1-desktop-amd64.iso's
            // own initrd.
            //
            // Our hook, from the archive every casper entry now loads, reads this
            // instead: it asks the helper where the image's bytes are on the payload
            // and hands casper the partition and the offset, as LIVEMEDIA and
            // LIVEMEDIA_OFFSET in /conf/param.conf, which casper's `check_dev` loops
            // and mounts. See boot/initramfs/casper-premount.sh and
            // `oubliette_unlock::exfat`.
            args.push(format!("{CASPER_ISO_PARAM}={iso_path}"));
            // Named rather than left to the initrd's default. Ubuntu's own initrd
            // sets BOOT=casper when nothing else has, in
            // conf/conf.d/default-boot-to-casper.conf, and nothing obliges a
            // derivative's to carry that file: Rescuezilla 2.6.2's does not, and its
            // own entries pass boot=casper. Without it initramfs-tools runs its
            // `local` script instead of casper's, which stopped at "No root device
            // specified. Boot arguments must include a root= parameter." -- measured
            // booting Rescuezilla 2.6.2 from a stick under OVMF. Ubuntu's own loopback
            // .cfg can leave it out; a line written here for every casper image
            // cannot.
            args.push("boot=casper".into());
            if persistent {
                // casper has exactly three persistence parameters: persistent,
                // nopersistent and persistent-path. The volume is found by LABEL.
                args.push("persistent".into());
            }
            args.push("quiet".into());
            // `---`, three dashes, which is what Ubuntu's own loopback.cfg uses and
            // what docs/BOOT-CHAIN.md:29 quotes.
            //
            // This was `--`, which is the kernel's own separator: `parse_args` stops
            // at a standalone `--` and hands everything after it to init as argv,
            // never parsing it as a kernel parameter. So `quiet` and every parameter
            // an image added through `--cmdline-extra` reached `/init`'s argv instead
            // of the kernel. Measured on Linux 6.12.107 under qemu with an init that
            // prints its argv: with `... persistent -- quiet splash nomodeset` the
            // kernel consumed none of them, and all four arrived as ARGV[1..4]; with
            // `---` the same line gives `ARGV[2]=--- ARGV[3]=splash` and
            // `iso-scan/filename` in the environment, because `quiet` and `nomodeset`
            // were taken by the kernel.
            //
            // The cost was a boot that is not quiet -- printk suppression never
            // applied -- and, worse, any real kernel parameter a user supplied being
            // silently ignored, which is exactly the "mitigations off and it looks
            // fine" failure that flag's help text says it exists to prevent. casper
            // and initramfs-tools read /proc/cmdline directly, which carries the whole
            // line either way, so the live-session side of `quiet` and `splash` kept
            // working and hid it.
            //
            // `splash` is not a kernel parameter and belongs after the separator;
            // plymouth reads it from /proc/cmdline.
            tail.push("---".into());
            tail.push("splash".into());
        }
        BootRecipe::Dracut => {
            let label = iso
                .volume_id
                .as_deref()
                .ok_or_else(|| BootError::MissingVolumeId(iso.path.clone()))?;
            check_volume_id_usable(label)?;
            args.push(format!("iso-scan/filename={iso_path}"));
            args.push(format!("root=live:CDLABEL={label}"));
            args.push("rd.live.image".into());
            if persistent {
                // Deliberately the OLD parameter names. dracut-ng 110 renamed
                // rd.live.overlay to rd.overlay, but the new names do not work on
                // dracut-ng <110 -- and Fedora 43 ships 107, RHEL 9 ships 057. (Classic
                // dracut stopped at 059/060 and never reached 110; Fedora's `dracut`
                // package is dracut-ng.) The old
                // names still work on >=110 as deprecated fallbacks, so the old
                // spelling is the one that works everywhere.
                args.push(format!(
                    "rd.live.overlay=/dev/mapper/{}:{}",
                    opts.mapper_name, opts.overlay_path
                ));
                // Without this dracut prompts before falling back to a RAM overlay,
                // and a silent fallback is worse than a visible failure.
                args.push("rd.live.overlay.nouserconfirmprompt=1".into());
            }
            args.push("quiet".into());
        }
        BootRecipe::LiveBoot => {
            // live-boot's own parameter for an ISO file on a partition.
            args.push("boot=live".into());
            args.push("components".into());
            args.push(format!("findiso={iso_path}"));
            if persistent {
                args.push("persistence".into());
                // live-boot looks for a filesystem labeled `persistence` by default,
                // and the container's is labeled `writable` because casper has no
                // override and insists on that one. See PERSISTENCE_LABEL.
                args.push(format!("persistence-label={PERSISTENCE_LABEL}"));
            }
            args.push("quiet".into());
        }
        BootRecipe::Archiso => {
            args.push(format!(
                "img_dev=/dev/disk/by-uuid/{}",
                opts.payload.fs_uuid
            ));
            args.push(format!("img_loop={iso_path}"));
            // archiso needs the loop driver available before it looks for the image.
            args.push("earlymodules=loop".into());
        }
        BootRecipe::EfiChainload | BootRecipe::Unknown => {}
    }
    // Last of the real parameters, so an image's own can override a default the family
    // line set earlier. What makes that work is how the consumers read them, not the
    // kernel: the kernel hands every occurrence to userspace, and live-boot walks them
    // in order in a `case` loop, assigning as it goes, so a later `key=value`
    // overwrites an earlier one. dracut's parser resolves a repeated assignment the
    // same way. A parameter that is a bare flag is a different matter and does not
    // depend on this ordering -- see the note in the test below.
    //
    // Before `tail`, not after it. The kernel does not treat `---` specially, so a
    // parameter after it is still parsed and this is not what fixed the bug above --
    // but Ubuntu's convention is that what follows `---` is meant for the system being
    // installed rather than for this live session, and a parameter the user asked for
    // on *this* boot belongs on this side of it.
    if let Some(extra) = iso.extra_cmdline.as_deref() {
        check_cmdline_extra(&iso.path, extra)?;
        args.push(extra.trim().to_string());
    }
    args.extend(tail);
    Ok(args.join(" "))
}

/// The parameter a casper entry names its image with, for the hook in the archive.
///
/// See the casper arm of `cmdline`. Dotted, so the kernel takes it for a module's
/// parameter and neither warns about it nor hands it to init; it stays in
/// /proc/cmdline, which is where the hook reads it.
pub const CASPER_ISO_PARAM: &str = "oubliette.iso";

/// Whether an entry loads the oubliette archive as a second initrd.
///
/// Every persistence entry does, for the helper that unlocks the container; and every
/// casper entry does, persistent or not, because casper cannot find its image on the
/// exFAT payload without the hook in it.
fn loads_archive(iso: &IsoEntry, persistent: bool) -> bool {
    persistent || iso.recipe == BootRecipe::Casper
}

/// Emit one menu entry.
fn entry(iso: &IsoEntry, opts: &MenuOptions, persistent: bool) -> Result<String, BootError> {
    let iso_path = opts.payload.iso_path(&iso.path);
    let quoted = grub_single_quote(&iso_path)?;
    // Here rather than in cmdline(), which is the kernel-booting path only. Every
    // recipe -- including an image with its own loopback.cfg, and EFI chainload --
    // emits `loopback loop $iso_path` below, and GRUB word-splits a variable when it
    // expands it, so a spaced path breaks those two as well. Checking in cmdline()
    // covered the families that build a kernel line and missed the two that do not.
    check_path_usable(&iso_path)?;
    let label = entry_label(iso);
    let suffix = if persistent { " (persistent)" } else { "" };
    let mut out = String::new();

    // Unknown images are listed but refuse to boot, rather than guessing a command
    // line that will fail confusingly.
    //
    // Unless the image ships its own usable `loopback.cfg`, in which case there is
    // nothing to guess: `has_loopback_cfg` means `oubliette_iso` read the file and
    // confirmed it can be handed control, and the branch below does exactly that.
    // Without this condition an image whose only bootable thing was its own config
    // got the dead entry instead, discarding the one piece of information that would
    // have booted it -- and `EfiChainload`, which is checked after the loopback
    // branch, already has the ordering this restores.
    if iso.recipe == BootRecipe::Unknown && !iso.has_loopback_cfg {
        out.push_str(&format!(
            "menuentry '{}{}  [unrecognized]' {{\n",
            menu_title(&label),
            suffix
        ));
        out.push_str("    echo 'This image was not recognized, so no boot recipe is known.'\n");
        // Real commands, with their real flags. This said `oubliette catalog add
        // --iso <path>`, and there has never been a `catalog` subcommand: the parser
        // lives in `oubliette-cli`, which this crate cannot see, and nothing tied the
        // two together until `oubliette-cli`'s tests started feeding these lines to it.
        out.push_str(concat!(
            "    echo 'Probe it again with:  oubliette catalog-add --recipe <recipe> --iso <path>'\n",
            "    echo 'then refresh the menu: oubliette boot-install --recipe <recipe> --device <dev>'\n",
        ));
        out.push_str("    echo ''\n    echo 'Press a key to return to the menu.'\n");
        out.push_str("    read\n}\n");
        return Ok(out);
    }

    out.push_str(&format!(
        "menuentry '{}{}' {{\n",
        menu_title(&label),
        suffix
    ));
    out.push_str(&format!("    set iso_path={quoted}\n"));
    // Exported because an image's own loopback.cfg reads $iso_path from the
    // environment; this is the interface Ubuntu's file expects.
    out.push_str("    export iso_path\n");
    out.push_str("    loopback loop $iso_path\n");

    // The hand-off is for the plain entry only. A persistence entry has to take the
    // family route below, because the image's own menu cannot be told about our
    // container: `configfile` opens a new environment context, so there is nowhere to
    // put `rd.live.overlay=` or `persistent`, and no way to load the second initrd
    // that carries the helper.
    //
    // This condition used to be `has_loopback_cfg` alone, and `generate` separately
    // refused to emit a persistence entry for such an image at all. Between them, an
    // Ubuntu stick provisioned with encrypted persistence got a menu with no way to
    // reach it: the vault, the containers, the `writable` filesystem with its
    // `upper/`, `work/` and `persistence.conf`, and the archive on the ESP were all
    // created, and the owner had no entry to boot. Nothing said so, and the stick
    // looked complete. The entire casper persistence apparatus exists for this case --
    // `PERSISTENCE_LABEL` is `writable` because casper insists on that label,
    // `CASPER_UPPER_DIR` carries its own explanation, and the archive ships
    // `scripts/casper-premount/05oubliette` with the ORDER rewriter -- and none of it
    // could ever run.
    //
    // Dropping the condition in `generate` alone would have been worse than the
    // omission: `entry` returned here before any persistence handling, so the second
    // entry would have been a byte-identical hand-off titled "(persistent)", claiming
    // persistence and booting a plain live session.
    // Except casper's. Its loopback.cfg passes `iso-scan/filename=`, which casper
    // cannot resolve on an exFAT payload, and `configfile` leaves no way to load the
    // archive whose hook can; see the casper arm of `cmdline`.
    if iso.has_loopback_cfg && !persistent && iso.recipe != BootRecipe::Casper {
        // The image's authors already know the right command line. Use theirs.
        //
        // `$iso_path` is set above and is the documented interface: Ubuntu's
        // loopback.cfg puts it straight into `iso-scan/filename=`, and grml's
        // header.cfg turns it into `findiso=`. `$root` has to be the loop device so
        // the kernel and initrd paths inside the sourced config resolve against the
        // image.
        //
        // `$prefix` is deliberately not set, because setting it does nothing: GRUB's
        // `configfile` opens a new environment context and puts the host's own GRUB
        // directory back into `prefix` inside it. Measured under OVMF with a test
        // image whose loopback.cfg printed its environment, with
        // `set prefix=(loop)/boot/grub; export prefix` on the line immediately above:
        //
        //     DIAG-PREFIX=[(hd0,gpt1)/EFI/oubliette]
        //     DIAG-ROOT=[loop]
        //
        // An image whose loopback.cfg reads `${prefix}` therefore cannot be handed
        // control at all, and `oubliette_iso` reports `has_loopback_cfg = false` for
        // one -- so it arrives here by the family route instead, which is the whole
        // handling it needs. See `loopback_cfg_is_usable` there.
        //
        // $root is put back afterwards: `configfile` does not return when it boots
        // something, and leaving $root at (loop) when it does return would break every
        // entry below this one in the menu rather than just this one.
        //
        // It returns for more than one reason, which is what the line after it used to
        // assert. GRUB's `configfile` enters a *nested* menu, and `run_menu` returns -1
        // for Escape when nested is set, so backing out of the image's own submenu
        // returns GRUB_ERR_NONE and execution carries on to the next line. That line
        // said "it could not be read" -- about a menu that had just been read and
        // displayed. On a tool whose verification entry exists for "a stick you
        // suspect, or one that has been out of your hands", a spurious report of an
        // unreadable image is the whole of what the user is told after pressing
        // Escape. So the claim is now made only where it is true, from the file not
        // being there, and the shared tail says only that nothing was booted.
        out.push_str("    set oubliette_root=$root\n");
        out.push_str("    set root=(loop)\n");
        out.push_str("    export root\n");
        out.push_str("    if [ -f (loop)/boot/grub/loopback.cfg ]; then\n");
        out.push_str("        configfile /boot/grub/loopback.cfg\n");
        out.push_str("        set root=$oubliette_root\n");
        out.push_str("    else\n");
        out.push_str("        set root=$oubliette_root\n");
        out.push_str(
            "        echo 'The image carries its own boot menu, and it could not be read.'\n",
        );
        out.push_str("    fi\n");
        out.push_str("    echo 'Nothing was booted.'\n");
        out.push_str("    echo ''\n    echo 'Press a key to return to the menu.'\n");
        out.push_str("    read\n");
        out.push_str("}\n");
        return Ok(out);
    }

    if iso.recipe == BootRecipe::EfiChainload {
        out.push_str("    if [ -f (loop)/efi/boot/bootx64.efi ]; then\n");
        out.push_str("        chainloader (loop)/efi/boot/bootx64.efi\n");
        out.push_str("    elif [ -f (loop)/EFI/BOOT/BOOTX64.EFI ]; then\n");
        out.push_str("        chainloader (loop)/EFI/BOOT/BOOTX64.EFI\n");
        out.push_str("    else\n");
        out.push_str("        echo 'No EFI loader found in this image.'\n");
        out.push_str("        read\n");
        out.push_str("    fi\n}\n");
        return Ok(out);
    }

    let cands = candidates_for(iso.recipe).unwrap_or(&CASPER);
    let args = cmdline(iso, opts, persistent)?;

    // Probe for the kernel at boot rather than recording a path that will rot.
    //
    // Both halves of the pair are tested, not just the kernel. Testing only the kernel
    // made every pair after the first with the same kernel path unreachable: CASPER
    // lists /casper/vmlinuz three times, against initrd, initrd.lz and initrd.gz, and
    // the first branch always won. An Ubuntu-family image shipping vmlinuz with
    // initrd.lz -- which is what older releases and several derivatives ship -- got
    // `initrd (loop)/casper/initrd`, a file that is not there, so the entry failed at
    // boot on someone else's machine while looking correct here. The pairs were written
    // to cover exactly that case and could not.
    // A persistence entry loads a second initrd: our archive, which carries the helper
    // that recovers the container's LUKS2 header from the vault. The kernel unpacks
    // concatenated cpio archives in order, which is how microcode is shipped, so this
    // needs nothing of GRUB beyond passing two paths to `initrd`.
    let archive = if loads_archive(iso, persistent) {
        format!(" ($esp){}", initramfs::ARCHIVE_ESP_PATH)
    } else {
        String::new()
    };

    let mut chain = String::new();
    for (i, (kernel, initrd)) in cands.pairs.iter().enumerate() {
        let keyword = if i == 0 { "if" } else { "elif" };
        chain.push_str(&format!(
            "{keyword} [ -f (loop){kernel} -a -f (loop){initrd} ]; then\n"
        ));
        chain.push_str(&format!("    linux (loop){kernel} {args}\n"));
        chain.push_str(&format!("    initrd (loop){initrd}{archive}\n"));
    }
    chain.push_str("else\n");
    chain.push_str("    echo 'No kernel found at any known path for this family.'\n");
    chain.push_str("    echo 'Tried:'\n");
    for (kernel, initrd) in cands.pairs {
        // Both, because both are now required for a branch to be taken; listing only
        // the kernel would send someone looking for a kernel that is present.
        chain.push_str(&format!("    echo '  (loop){kernel} + (loop){initrd}'\n"));
    }
    chain.push_str("    read\n");
    chain.push_str("fi\n");

    if loads_archive(iso, persistent) {
        // Refuse rather than boot without the archive, which is the opposite of the
        // usual preference here. A casper entry without it cannot find its image, so
        // it is refused for the same reason in plainer form: the boot would end in
        // casper's own "Unable to find a medium containing a live file system".
        //
        // The reason is that the failure is invisible. A persistence entry passes
        // `rd.live.overlay=/dev/mapper/<name>` or `persistent`, and with no helper
        // nothing ever creates that device: dmsquash-live swallows the mount failure
        // with `|| :` and falls back to a RAM overlay, and this generator passes
        // `rd.live.overlay.nouserconfirmprompt=1` so it does not even ask. The session
        // then looks exactly like working persistence until the next boot, when
        // everything written during it is gone. Saying so here costs one message; the
        // alternative costs someone their work.
        out.push_str(&format!(
            "    if [ -f ($esp){} ]; then\n",
            initramfs::ARCHIVE_ESP_PATH
        ));
        for line in chain.lines() {
            out.push_str(&format!("        {line}\n"));
        }
        out.push_str("    else\n");
        out.push_str(
            "        echo 'This entry needs the oubliette helper, and it is not on the ESP'\n",
        );
        out.push_str(&format!(
            "        echo 'at {}.'\n",
            initramfs::ARCHIVE_ESP_PATH
        ));
        out.push_str("        echo ''\n");
        if persistent {
            out.push_str(
                "        echo 'Booting anyway would look like it worked and save nothing, so it'\n",
            );
            out.push_str("        echo 'is refused.'\n");
        } else {
            out.push_str(
                "        echo 'Without it this system cannot find its image on the stick.'\n",
            );
        }
        out.push_str("        echo 'Reinstall the boot chain with: oubliette boot-install'\n");
        out.push_str("        echo ''\n");
        out.push_str("        echo 'Press a key to return to the menu.'\n");
        out.push_str("        read\n");
        out.push_str("    fi\n");
    } else {
        for line in chain.lines() {
            out.push_str(&format!("    {line}\n"));
        }
    }
    out.push_str("}\n");
    Ok(out)
}

/// Generate the whole `grub.cfg`.
/// Name of the checksum list written beside the images.
///
/// Plain `sha256sum` format, because that is what GRUB's `hashsum --check` reads and
/// what any other tool on any other machine can check the same stick with. A format
/// of our own would have been one more thing only this project can read.
pub const SHA256SUMS_NAME: &str = "sha256sums";

/// Render the checksum list for a manifest's images.
///
/// `sha256sum` format is two spaces between the digest and the name. GRUB's parser
/// and coreutils both accept it; getting the separator wrong produces a file that
/// looks right and checks nothing.
pub fn sha256sums(manifest: &PublicManifest) -> String {
    let mut out = String::new();
    for iso in &manifest.isos {
        out.push_str(&format!("{}  {}\n", iso.sha256, iso.path));
    }
    out
}

/// A menu entry that checks every image against its recorded digest.
///
/// Uses GRUB's own `hashsum`, so the check happens before any of the image is handed
/// to a kernel, and needs nothing on the stick but the checksum list. It is slow --
/// every byte of every image is read -- which is exactly why this is a separate entry
/// rather than part of booting.
fn verification_entry(manifest: &PublicManifest, opts: &MenuOptions) -> String {
    let dir = opts.payload.iso_dir.trim_end_matches('/');
    let mut out = String::new();
    out.push_str("# Checks every image against the SHA-256 recorded when it was added.\n");
    out.push_str("# Separate from booting because it reads every byte of every image,\n");
    out.push_str("# which takes minutes on USB. Useful on a stick you suspect, or one\n");
    out.push_str("# that has been out of your hands.\n");
    out.push_str(&format!(
        "menuentry 'Check the {} image(s) on this stick' {{\n",
        manifest.isos.len()
    ));
    out.push_str("    insmod hashsum\n");
    out.push_str("    echo 'Reading every image. This takes a while.'\n");
    out.push_str("    echo ''\n");
    // An empty list is not a pass. GRUB's `check_list` walks the lines of the file and
    // returns success when it reaches the end having seen no mismatch, so a zero-byte
    // list succeeds having verified nothing -- and this entry then printed "All images
    // match what was recorded." Measured under OVMF with this project's own GRUB
    // build: `hashsum --check` over a zero-byte list returns success, while `[ -s ]`
    // reports false for it and true for a real one.
    //
    // Only an exactly-empty file does this: a list of NUL or 0xFF bytes, which is what
    // a failing or erased flash sector actually leaves behind, fails on "invalid hash
    // list" because exFAT keeps the length in the directory entry. So the case this
    // closes is a truncated write -- a `copy-images` that was interrupted by power
    // loss, ENOSPC or an I/O error -- rather than an attacker, who can write a correct
    // digest for a substituted image anyway and is not what this entry can detect.
    //
    // And a missing list is not an empty one. `-s` is false for both, and this said
    // "the list is empty" and "re-copy the images" about a stick that never had one:
    // the command-line path writes it only in `copy-images --recipe`, and re-copying
    // without --recipe writes it no more than the first copy did. `-e` tells the two
    // apart, and the missing case names the command that writes it.
    out.push_str(&format!(
        "    if [ ! -e ($payload){dir}/{SHA256SUMS_NAME} ]; then\n"
    ));
    out.push_str("        echo ''\n");
    out.push_str("        echo 'THERE IS NO CHECKSUM LIST ON THIS STICK.'\n");
    out.push_str("        echo 'Nothing could be verified. With the recipe the stick was'\n");
    out.push_str("        echo 'made from, write the list from another machine with:'\n");
    out.push_str("        echo 'oubliette copy-images --device <dev> --recipe <recipe>'\n");
    out.push_str(&format!(
        "    elif [ ! -s ($payload){dir}/{SHA256SUMS_NAME} ]; then\n"
    ));
    out.push_str("        echo ''\n");
    out.push_str("        echo 'THERE IS NO CHECKSUM LIST TO CHECK AGAINST.'\n");
    out.push_str("        echo 'The list is empty, so nothing could be verified. Write it'\n");
    out.push_str("        echo 'again from another machine with:'\n");
    out.push_str("        echo 'oubliette copy-images --device <dev> --recipe <recipe>'\n");
    out.push_str(&format!(
        "    elif hashsum --hash sha256 --prefix ($payload){dir} \\\n         \x20           --check ($payload){dir}/{SHA256SUMS_NAME} ; then\n"
    ));
    out.push_str("        echo ''\n");
    // Says what was established, and not more. A list that is missing an image's line
    // still passes with the remaining images checked, and GRUB cannot count the lines
    // it read, so this entry cannot promise every image was covered -- it can only
    // report that everything the list named matched. `hashsum --check` prints each
    // filename as it goes, so the reader can see which ones those were.
    out.push_str("        echo 'Every image named in the list matched its recorded'\n");
    out.push_str(&format!(
        "        echo 'SHA-256. This stick records {}; the names checked are'\n",
        manifest.isos.len()
    ));
    out.push_str("        echo 'listed above.'\n");
    out.push_str("    else\n");
    out.push_str("        echo ''\n");
    out.push_str("        echo 'AT LEAST ONE IMAGE DOES NOT MATCH.'\n");
    out.push_str("        echo 'Either the stick is failing, or an image was replaced.'\n");
    out.push_str("        echo 'Do not boot it. Re-copy the images and check again.'\n");
    out.push_str("    fi\n");
    out.push_str("    echo ''\n");
    out.push_str("    echo 'Press enter to return to the menu.'\n");
    out.push_str("    read\n");
    out.push_str("}\n");
    out
}

/// Generate the whole `grub.cfg` for a stick.
pub fn generate(manifest: &PublicManifest, opts: &MenuOptions) -> Result<String, BootError> {
    if opts.payload.fs_uuid.trim().is_empty() {
        return Err(BootError::MissingPayloadUuid);
    }

    let mut out = String::new();
    out.push_str("# Generated by oubliette. Edits will be overwritten.\n");
    out.push_str("#\n");
    out.push_str("# This is plain GRUB script for an unpatched upstream GRUB. Each entry\n");
    out.push_str("# loopback-mounts an unmodified ISO and then either hands control to the\n");
    out.push_str("# image's own /boot/grub/loopback.cfg or sets the command line that family\n");
    out.push_str("# documents for booting from an ISO file on a partition. Kernel paths are\n");
    out.push_str("# probed here rather than recorded, because they move between releases.\n");
    out.push_str("#\n");
    out.push_str("# See docs/BOOT-CHAIN.md for the evidence behind each recipe.\n\n");

    out.push_str("insmod part_gpt\ninsmod fat\ninsmod exfat\ninsmod iso9660\n");
    out.push_str("insmod loopback\ninsmod linux\ninsmod chain\ninsmod search_fs_uuid\n");
    out.push_str("insmod all_video\ninsmod gfxterm\n\n");

    // -1 for zero, not 0: GRUB reads `timeout=0` as "boot the default entry now, menu
    // unseen" and `timeout=-1` as "wait for a key". See `MenuOptions::timeout`.
    if opts.timeout == 0 {
        out.push_str("set timeout=-1\n");
    } else {
        out.push_str(&format!("set timeout={}\n", opts.timeout));
    }
    out.push_str("set default=0\n");
    out.push_str("set pager=1\n\n");

    // Find the payload partition by UUID and work from there, so the menu does not
    // depend on which device the firmware happened to enumerate the stick as.
    out.push_str("# Locate the payload partition by filesystem UUID: the stick may be any\n");
    out.push_str("# device number on any machine, so a hard-coded (hd0,gpt3) would not port.\n");
    out.push_str(&format!(
        "search --no-floppy --fs-uuid --set=payload {}\n",
        opts.payload.fs_uuid
    ));
    // Captured before $root is repointed, because this is the only moment it names the
    // partition the config was loaded from. A persistence entry needs it: the archive
    // that carries the unlock helper lives on the ESP beside grub.cfg, and `initrd`
    // resolves a bare path against $root -- which by then is the payload.
    out.push_str("# $root is the ESP while this file is being read, and the payload\n");
    out.push_str("# afterwards. The persistence entries need the ESP, so keep it.\n");
    out.push_str("set esp=$root\n");
    out.push_str("export esp\n\n");

    out.push_str("if [ -z \"$payload\" ]; then\n");
    out.push_str("    echo 'Could not find the oubliette payload partition by UUID.'\n");
    out.push_str(&format!(
        "    echo 'Looked for: {}'\n",
        opts.payload.fs_uuid
    ));
    out.push_str("    echo 'The stick may be damaged, or this is the wrong grub.cfg.'\n");
    out.push_str("    sleep 10\n");
    out.push_str("fi\n");
    out.push_str("set root=$payload\n\n");

    if manifest.isos.is_empty() {
        out.push_str("menuentry 'No images cataloged' {\n");
        out.push_str("    echo 'This stick has no ISO images yet.'\n");
        // Three commands, because that is what it takes: the recipe learns the image,
        // the stick receives it along with the public manifest, and the boot chain is
        // reinstalled so this menu is regenerated. The old text named one command
        // that does not exist (`catalog add`, with a `--device` that `catalog-add`
        // has never taken), which is the worst thing to tell someone standing at a
        // GRUB prompt with a stick that will not boot.
        out.push_str(concat!(
            "    echo 'Add one with:  oubliette catalog-add --recipe <recipe> --iso <file>'\n",
            "    echo 'then copy it:  oubliette copy-images --device <dev> --recipe <recipe> <file>'\n",
            "    echo 'then the menu: oubliette boot-install --recipe <recipe> --device <dev>'\n",
        ));
        out.push_str("    read\n}\n\n");
    }

    for iso in &manifest.isos {
        out.push_str(&entry(iso, opts, false)?);
        out.push('\n');
        // A persistence entry only makes sense for families that take one. An image
        // that ships its own loopback.cfg still gets one: `entry` hands off only for
        // the plain entry and builds the family line for this one. See there.
        if opts.offer_persistence && iso.supports_persistence() {
            out.push_str(&entry(iso, opts, true)?);
            out.push('\n');
        }
    }

    if opts.offer_verification && !manifest.isos.is_empty() {
        out.push_str(&verification_entry(manifest, opts));
        out.push('\n');
    }

    out.push_str("menuentry 'Reboot' {\n    reboot\n}\n\n");
    out.push_str("menuentry 'Shut down' {\n    halt\n}\n\n");
    out.push_str("menuentry 'UEFI firmware settings' {\n    fwsetup\n}\n");
    Ok(out)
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
    use oubliette_manifest::{KdfSpec, LayoutSpec};

    const SALT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const UUID: &str = "1234-ABCD";

    fn iso(path: &str, recipe: BootRecipe) -> IsoEntry {
        IsoEntry {
            path: path.into(),
            bytes: 2 * 1024 * 1024 * 1024,
            sha256: "a".repeat(64),
            recipe,
            volume_id: Some("TEST_LABEL".into()),
            has_loopback_cfg: false,
            label: None,
            extra_cmdline: None,
        }
    }

    fn manifest(isos: Vec<IsoEntry>) -> PublicManifest {
        PublicManifest {
            format_version: 1,
            name: "test".into(),
            layout: LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
            vault_slots: 8,
            kdf: KdfSpec::default(),
            vault_salt: SALT.into(),
            isos,
        }
    }

    fn opts() -> MenuOptions {
        MenuOptions {
            payload: PayloadLocation::new(UUID, "/isos"),
            ..Default::default()
        }
    }

    #[test]
    fn locates_the_payload_by_uuid_not_by_device_number() {
        // A hard-coded (hd0,gpt3) would break the moment the stick is plugged into a
        // machine that enumerates devices differently, which is the whole use case.
        let cfg =
            generate(&manifest(vec![iso("a.iso", BootRecipe::Casper)]), &opts()).expect("generate");
        assert!(cfg.contains(&format!(
            "search --no-floppy --fs-uuid --set=payload {UUID}"
        )));
        // Check executable lines only: the generated comments mention (hd0,gptN) in
        // order to explain why it is not used.
        let code: Vec<&str> = cfg
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect();
        assert!(
            !code.iter().any(|l| l.contains("(hd0,")),
            "hard-coded device number in an executable line"
        );
        assert!(cfg.contains("set root=$payload"));
    }

    #[test]
    fn a_missing_payload_uuid_is_refused_with_the_reason() {
        let mut o = opts();
        o.payload.fs_uuid = String::new();
        let err = generate(&manifest(vec![]), &o).expect_err("should refuse");
        assert_eq!(err, BootError::MissingPayloadUuid);
        assert!(
            err.to_string().contains("iso-scan"),
            "the error should say why"
        );
    }

    #[test]
    fn an_images_own_parameters_land_where_the_kernel_will_parse_them() {
        // The whole point of `--cmdline-extra`: a parameter the user asked for has to
        // reach the kernel. With the old `--` it reached `/init`'s argv instead, so a
        // `nomodeset` or an `mds=` was silently ignored -- the "mitigations off and it
        // looks fine" failure the flag exists to prevent.
        //
        // Measured on Linux 6.12.107 under qemu with an init that prints its argv.
        // The line this test pins -- `... quiet nomodeset --- splash` -- gives
        // `ARGV[1]=--- ARGV[2]=splash`, with `quiet` and `nomodeset` absent because the
        // kernel took them. The old form gave all four in argv and none to the kernel.
        let mut m = manifest(vec![iso("ubuntu.iso", BootRecipe::Casper)]);
        m.isos[0].extra_cmdline = Some("nomodeset".into());
        let cfg = generate(&m, &opts()).expect("generate");

        let line = cfg
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("linux ") && l.contains("casper"))
            .expect("a casper linux line");
        let (before, after) = line
            .split_once(" --- ")
            .unwrap_or_else(|| panic!("no three-dash separator in: {line}"));
        assert!(
            before.contains("nomodeset"),
            "the image's own parameter is not on the kernel's side of the separator: \
             {line}"
        );
        assert!(before.contains("quiet"), "{line}");
        // `splash` is not a kernel parameter; plymouth reads it from /proc/cmdline.
        assert!(after.contains("splash"), "{line}");
    }

    #[test]
    fn an_image_with_its_own_menu_still_gets_a_real_persistence_entry() {
        // An Ubuntu stick provisioned with encrypted persistence used to get a menu
        // with no way to reach it. `generate` refused to emit a persistence entry for
        // an image with its own loopback.cfg, and `entry` returned at the hand-off
        // before any persistence handling -- so the vault, the containers, the
        // `writable` filesystem and the archive on the ESP were all created and the
        // owner had no entry to boot. The whole casper persistence apparatus exists
        // for exactly this case.
        let mut m = manifest(vec![iso("ubuntu.iso", BootRecipe::Casper)]);
        m.isos[0].has_loopback_cfg = true;
        let mut o = opts();
        o.offer_persistence = true;
        let cfg = generate(&m, &o).expect("generate");

        assert!(
            cfg.contains("(persistent)"),
            "no persistence entry at all: {cfg}"
        );

        // And it must be a real kernel line, not a second copy of the hand-off. That
        // is the failure mode of fixing this in `generate` alone: an entry that claims
        // persistence and boots a plain live session.
        let persistent_block: String = cfg
            .split("menuentry ")
            .find(|b| b.starts_with('\'') && b.contains("(persistent)"))
            .expect("a persistent block")
            .to_string();
        assert!(
            persistent_block.contains("linux (loop)/casper/vmlinuz"),
            "the persistence entry does not build a kernel line: {persistent_block}"
        );
        assert!(
            !persistent_block.contains("configfile"),
            "the persistence entry hands off to the image's own menu, which cannot \
             know about our container: {persistent_block}"
        );
        // The parameters that make it persistent, and the second initrd carrying the
        // helper that recovers the header from the vault.
        //
        // As a whitespace-delimited argument of the kernel line, not as a substring of
        // the block. `contains("persistent")` was satisfied by the entry's own
        // `(persistent)` title -- the very string this block was *found* by, two
        // assertions above -- so it held however the command line was built. Deleting
        // `args.push("persistent")` from `cmdline` left all 59 tests in this crate
        // green, and left an entry titled "(persistent)" that boots an ordinary live
        // session: the container never opened, the user's changes gone at power-off,
        // and nothing anywhere saying so.
        let kernel_args: Vec<&str> = persistent_block
            .lines()
            .find(|l| l.trim_start().starts_with("linux (loop)"))
            .expect("the persistence entry must have a kernel line")
            .split_whitespace()
            .collect();
        assert!(
            kernel_args.contains(&"persistent"),
            "the persistence entry's kernel line does not pass casper's `persistent`, \
             so it would boot a plain live session: {persistent_block}"
        );
        assert!(
            !kernel_args.contains(&"nopersistent"),
            "the persistence entry passes casper's `nopersistent`: {persistent_block}"
        );
        assert!(
            persistent_block.contains(initramfs::ARCHIVE_ESP_PATH),
            "the persistence entry loads no archive: {persistent_block}"
        );

        // The plain entry does not hand off either, for casper alone: its loopback.cfg
        // passes iso-scan/filename=, which casper cannot resolve on the exFAT payload.
        // Other families still hand off; see
        // `an_image_with_its_own_loopback_cfg_is_handed_control`.
        let plain = cfg
            .split("menuentry ")
            .find(|b| b.starts_with('\'') && !b.contains("(persistent)") && b.contains("loop"))
            .unwrap_or_else(|| panic!("no plain entry in: {cfg}"));
        assert!(
            !plain.contains("configfile"),
            "the plain casper entry hands off to a loopback.cfg casper cannot follow: {plain}"
        );
        assert!(
            plain.contains(initramfs::ARCHIVE_ESP_PATH),
            "the plain casper entry does not load the archive whose hook finds its \
             image: {plain}"
        );
    }

    #[test]
    fn casper_names_its_image_for_the_hook_and_gets_the_triple_dash() {
        /* casper's own `iso-scan/filename=` cannot find an image on exFAT: its
         * `find_path` tries only the filesystems `is_supported_fs` lists, and the
         * initrd has no exFAT driver. So the entry names the image for our hook, which
         * finds it on the payload and hands casper the offset -- and the entry loads
         * the archive that hook is in, plain as well as persistent.
         *
         * Mutation: putting `iso-scan/filename=` back fails the first assertion;
         * loading the archive for persistence entries only fails the last. */
        let cfg = generate(
            &manifest(vec![iso("ubuntu.iso", BootRecipe::Casper)]),
            &opts(),
        )
        .expect("generate");
        let kernel_args: Vec<&str> = cfg
            .lines()
            .find(|l| l.trim_start().starts_with("linux (loop)/casper/vmlinuz"))
            .expect("a casper kernel line")
            .split_whitespace()
            .collect();
        assert!(
            kernel_args.contains(&"oubliette.iso=/isos/ubuntu.iso"),
            "{kernel_args:?}"
        );
        // And `boot=casper` by name: only Ubuntu's own initrd defaults to it, and a
        // derivative's -- Rescuezilla's -- otherwise runs initramfs-tools' `local`
        // script and asks for a root= nobody passed. Mutation: dropping it fails this.
        assert!(kernel_args.contains(&"boot=casper"), "{kernel_args:?}");
        assert!(
            !cfg.contains("iso-scan/filename"),
            "casper was told to look for its image on a filesystem it cannot read: {cfg}"
        );
        assert!(
            cfg.contains(&format!(
                "initrd (loop)/casper/initrd ($esp){}",
                initramfs::ARCHIVE_ESP_PATH
            )),
            "the plain entry does not load the archive whose hook finds its image: {cfg}"
        );
        // Three dashes, which is what this test has always been named for. The
        // assertion pinned `" -- quiet splash"`, which only the two-dash form
        // satisfies -- so the test, its own name and docs/BOOT-CHAIN.md:29 disagreed
        // with the code, and the assertion was the one that was wrong. `--` is the
        // kernel's separator: everything after it goes to init's argv and is never
        // parsed as a kernel parameter.
        assert!(cfg.contains(" quiet ---"), "{cfg}");
        assert!(
            !cfg.contains(" -- "),
            "the two-dash separator is back: {cfg}"
        );
        assert!(cfg.contains("linux (loop)/casper/vmlinuz"), "{cfg}");
        assert!(cfg.contains("initrd (loop)/casper/initrd"), "{cfg}");
    }

    #[test]
    fn dracut_gets_cdlabel_from_the_recorded_volume_id() {
        let cfg = generate(
            &manifest(vec![iso("fedora.iso", BootRecipe::Dracut)]),
            &opts(),
        )
        .expect("generate");
        assert!(cfg.contains("root=live:CDLABEL=TEST_LABEL"), "{cfg}");
        assert!(cfg.contains("rd.live.image"), "{cfg}");
        assert!(cfg.contains("iso-scan/filename=/isos/fedora.iso"), "{cfg}");
    }

    #[test]
    fn a_dracut_image_without_a_volume_id_is_refused() {
        // Guessing the label would produce an image that boots to a dracut shell.
        let mut e = iso("fedora.iso", BootRecipe::Dracut);
        e.volume_id = None;
        let err = generate(&manifest(vec![e]), &opts()).expect_err("should refuse");
        assert_eq!(err, BootError::MissingVolumeId("fedora.iso".into()));
    }

    #[test]
    fn live_boot_is_told_which_label_to_look_for() {
        // live-boot's default overlay label is `persistence`
        // (custom_overlay_label="persistence" in components/0001-init-vars.sh), and the
        // container's filesystem is labeled `writable` because casper insists on that
        // one and has no override. Without this parameter live-boot scans every device,
        // matches nothing, and boots with no persistence and no complaint.
        let mut o = opts();
        o.offer_persistence = true;
        let cfg = generate(&manifest(vec![iso("debian.iso", BootRecipe::LiveBoot)]), &o)
            .expect("generate");
        assert!(
            cfg.contains(&format!("persistence-label={PERSISTENCE_LABEL}")),
            "{cfg}"
        );
        // Only on the persistence entry: a plain live boot must not be told to go
        // looking for an overlay.
        let plain = generate(
            &manifest(vec![iso("debian.iso", BootRecipe::LiveBoot)]),
            &opts(),
        )
        .expect("generate");
        assert!(!plain.contains("persistence-label="), "{plain}");
    }

    #[test]
    fn dracut_persistence_uses_the_old_parameter_names() {
        // dracut-ng 110 renamed rd.live.overlay to rd.overlay, but the NEW names do
        // not work on <110, and Fedora 43 ships 107 while RHEL 9 ships 057. The old
        // names still work on >=110 as deprecated fallbacks, so they are the portable
        // choice. Getting this backwards boots to a RAM overlay that looks fine until
        // reboot.
        let mut o = opts();
        o.offer_persistence = true;
        let cfg =
            generate(&manifest(vec![iso("fedora.iso", BootRecipe::Dracut)]), &o).expect("generate");
        assert!(
            cfg.contains(&format!(
                "rd.live.overlay=/dev/mapper/oubliette:{OVERLAY_DIR}"
            )),
            "{cfg}"
        );
        assert!(
            !cfg.contains("rd.overlay="),
            "emitted the dracut-ng-110-only spelling: {cfg}"
        );
        // And the silent-RAM-fallback prompt is suppressed.
        assert!(
            cfg.contains("rd.live.overlay.nouserconfirmprompt=1"),
            "{cfg}"
        );
    }

    #[test]
    fn live_boot_gets_findiso_and_archiso_gets_img_dev() {
        let cfg = generate(
            &manifest(vec![
                iso("debian.iso", BootRecipe::LiveBoot),
                iso("arch.iso", BootRecipe::Archiso),
            ]),
            &opts(),
        )
        .expect("generate");
        assert!(cfg.contains("findiso=/isos/debian.iso"), "{cfg}");
        assert!(cfg.contains("boot=live components"), "{cfg}");
        assert!(
            cfg.contains(&format!("img_dev=/dev/disk/by-uuid/{UUID}")),
            "{cfg}"
        );
        assert!(cfg.contains("img_loop=/isos/arch.iso"), "{cfg}");
        assert!(cfg.contains("earlymodules=loop"), "{cfg}");
    }

    #[test]
    fn an_image_with_its_own_loopback_cfg_is_handed_control() {
        // grml's turns $iso_path into findiso=. Using theirs means we guess nothing,
        // so prefer it over our own command line.
        let mut e = iso("grml.iso", BootRecipe::LiveBoot);
        e.has_loopback_cfg = true;
        let cfg = generate(&manifest(vec![e]), &opts()).expect("generate");
        assert!(cfg.contains("configfile /boot/grub/loopback.cfg"), "{cfg}");
        // $iso_path must be exported, because that is the interface their file reads.
        assert!(cfg.contains("export iso_path"), "{cfg}");
        // And we must not also emit our own kernel line for it.
        assert!(!cfg.contains("linux (loop)/live/vmlinuz"), "{cfg}");

        // Except casper's. Ubuntu's loopback.cfg passes iso-scan/filename=, which
        // casper cannot resolve on the exFAT payload, so a casper image gets the
        // generated entry instead, whose hook can. Mutation: dropping the casper
        // exception from the hand-off fails this.
        let mut e = iso("ubuntu.iso", BootRecipe::Casper);
        e.has_loopback_cfg = true;
        let cfg = generate(&manifest(vec![e]), &opts()).expect("generate");
        assert!(!cfg.contains("configfile"), "{cfg}");
        assert!(cfg.contains("linux (loop)/casper/vmlinuz"), "{cfg}");
    }

    #[test]
    fn kernel_paths_are_probed_not_assumed() {
        // Fedora moved its kernel between releases; a recorded path would rot.
        let cfg = generate(
            &manifest(vec![iso("fedora.iso", BootRecipe::Dracut)]),
            &opts(),
        )
        .expect("generate");
        // Both halves of each pair are tested. Testing only the kernel is what made
        // the duplicate-kernel pairs unreachable; see the test below.
        let want = format!(
            "if [ -f (loop){} -a -f (loop){} ]",
            "/boot/x86_64/loader/linux", "/boot/x86_64/loader/initrd"
        );
        assert!(cfg.contains(&want), "{cfg}");
        assert!(
            cfg.contains("elif [ -f (loop)/isolinux/vmlinuz0 -a -f (loop)/isolinux/initrd0.img ]"),
            "{cfg}"
        );
        // And a failure says what it tried, instead of dropping to a bare prompt.
        assert!(cfg.contains("No kernel found at any known path"), "{cfg}");
        assert!(
            cfg.contains("echo '  (loop)/isolinux/vmlinuz0 + (loop)/isolinux/initrd0.img'"),
            "{cfg}"
        );
    }

    #[test]
    fn the_kernel_pairs_read_out_of_catalog_images_are_tried() {
        // What the images in the catalog actually ship, each read out of the published
        // ISO's own directory, against the family's candidates. A pair missing here is
        // an image whose generated entry cannot find its kernel, which nothing but a
        // boot shows. Mutation: dropping the LMDE pair fails this.
        for (image, recipe, kernel, initrd) in [
            (
                "LMDE 7",
                BootRecipe::LiveBoot,
                "/live/vmlinuz",
                "/live/initrd.lz",
            ),
            (
                "PureOS 11",
                BootRecipe::Casper,
                "/casper/vmlinuz",
                "/casper/initrd.img",
            ),
            (
                "Zorin OS 18.1",
                BootRecipe::Casper,
                "/casper/vmlinuz",
                "/casper/initrd.zstd",
            ),
            (
                "grml small",
                BootRecipe::LiveBoot,
                "/boot/grmlsmallamd64/vmlinuz",
                "/boot/grmlsmallamd64/initrd.img",
            ),
        ] {
            let cands = candidates_for(recipe).expect("a kernel-booting recipe");
            assert!(
                cands.pairs.contains(&(kernel, initrd)),
                "{image} ships {kernel} with {initrd}, which no {recipe:?} pair tries"
            );
        }
    }

    #[test]
    fn every_candidate_pair_is_reachable() {
        // The bug this guards: the probe tested only the kernel, so a pair whose kernel
        // path equals an earlier pair's could never be selected. CASPER lists
        // /casper/vmlinuz three times -- against initrd, initrd.lz and initrd.gz -- so
        // an Ubuntu-family image shipping vmlinuz with initrd.lz was handed
        // `initrd (loop)/casper/initrd`, which is not there, and the entry failed at
        // boot while looking right here.
        //
        // Asserted structurally rather than by matching text, so it keeps holding if
        // another family is added with overlapping kernel paths.
        for recipe in [
            BootRecipe::Casper,
            BootRecipe::Dracut,
            BootRecipe::LiveBoot,
            BootRecipe::Archiso,
        ] {
            let cands = candidates_for(recipe).expect("a kernel-booting recipe");
            let cfg = generate(&manifest(vec![iso("x.iso", recipe)]), &opts()).expect("generate");
            for (kernel, initrd) in cands.pairs {
                // Each pair must appear as its own condition naming both halves,
                // which is the only way a later pair can be distinguished from an
                // earlier one with the same kernel.
                let cond = format!("[ -f (loop){kernel} -a -f (loop){initrd} ]");
                assert!(
                    cfg.contains(&cond),
                    "{recipe:?}: no branch tests {cond}, so this pair is unreachable\n{cfg}"
                );
            }
        }
    }

    #[test]
    fn a_path_that_cannot_survive_the_kernel_command_line_is_refused() {
        // The path is correctly single-quoted for `set iso_path=`, which is what made
        // this hard to see: the same path also goes into iso-scan/filename= on a line
        // the kernel splits on whitespace, so `Windows 11 Pro.iso` asked casper to
        // find `/isos/Windows`. The generated file passed grub-script-check.
        for bad in [
            "Windows 11 Pro.iso",
            "tabbed\tname.iso",
            "newline\nname.iso",
        ] {
            let err = generate(&manifest(vec![iso(bad, BootRecipe::Casper)]), &opts())
                .expect_err("a path the kernel line cannot carry must be refused");
            assert!(
                matches!(err, BootError::UnusablePath { .. }),
                "{bad:?} gave {err:?}"
            );
            // The message has to say what to do about it.
            assert!(err.to_string().contains("--name"), "{err}");
        }
        // A name without whitespace is still fine.
        generate(
            &manifest(vec![iso("Windows-11-Pro.iso", BootRecipe::Casper)]),
            &opts(),
        )
        .expect("a safe name must still work");
    }

    #[test]
    fn the_loopback_handoff_puts_root_back_and_does_not_pretend_about_prefix() {
        // `configfile` returns when the file cannot be read, so leaving $root at
        // (loop) would break every entry below this one rather than just this one.
        let mut e = iso("grml.iso", BootRecipe::LiveBoot);
        e.has_loopback_cfg = true;
        let cfg = generate(&manifest(vec![e]), &opts()).expect("generate");
        for needle in [
            "set oubliette_root=$root",
            "set root=(loop)",
            "configfile /boot/grub/loopback.cfg",
            "set root=$oubliette_root",
        ] {
            assert!(cfg.contains(needle), "missing {needle:?} in\n{cfg}");
        }
        // Setting $prefix is pointless -- configfile overwrites it inside the new
        // context, measured under OVMF -- so it must not be emitted, or a reader
        // would take it for a working mechanism.
        assert!(
            !cfg.contains("set prefix="),
            "configfile resets $prefix, so setting it is misleading:\n{cfg}"
        );
        // The restore has to come after the hand-off, or it restores nothing.
        let handoff = cfg.find("configfile /boot/grub/loopback.cfg").unwrap();
        assert!(cfg.find("set oubliette_root=$root").unwrap() < handoff);
        assert!(cfg.find("set root=$oubliette_root").unwrap() > handoff);
    }

    #[test]
    fn an_image_that_switches_persistence_off_is_given_no_persistent_entry() {
        /* Tails' every kernel line says `nopersistence`, and live-boot honours it
         * wherever it sits, so a `(persistent)` entry for it asked for a passphrase,
         * unlocked the container and saved nothing. The same image without the word
         * still gets one, so it is the word that decides, not the family. */
        let mut o = opts();
        o.offer_persistence = true;
        let mut tails = iso("tails.iso", BootRecipe::LiveBoot);
        tails.extra_cmdline = Some("config nopersistence noprompt module=Tails".into());
        let cfg = generate(&manifest(vec![tails.clone()]), &o).expect("generate");
        assert!(!cfg.contains("(persistent)"), "{cfg}");
        assert!(
            !cfg.lines()
                .any(|l| l.contains("linux (loop)") && l.contains(" persistence ")),
            "a kernel line still asks for persistence: {cfg}"
        );
        tails.extra_cmdline = Some("config noprompt module=Tails".into());
        let cfg = generate(&manifest(vec![tails]), &o).expect("generate");
        assert!(cfg.contains("(persistent)"), "{cfg}");
    }

    #[test]
    fn extra_kernel_parameters_land_after_the_family_line() {
        // Order is the whole point: live-boot assigns `key=value` parameters in the
        // order it reads them, so an image's own have to come after the ones this
        // generator chose or they cannot override anything. What this asserts is that
        // position. It is not what settles persistence, despite the parameters below:
        // live-boot keeps `persistence` and `nopersistence` in two separate variables
        // and enables persistence only on `[ -n "$PERSISTENCE" ] && [ -z
        // "$NOPERSISTENCE" ]`, so `nopersistence` wins wherever it sits on the line.
        let mut e = iso("tails.iso", BootRecipe::LiveBoot);
        e.extra_cmdline = Some("module=Tails nopersistence mds=full,nosmt".into());
        let cfg = generate(&manifest(vec![e]), &opts()).expect("generate");
        let line = cfg
            .lines()
            .find(|l| l.contains("linux (loop)"))
            .expect("a kernel line");
        assert!(line.contains("module=Tails"), "{line}");
        assert!(line.contains("mds=full,nosmt"), "{line}");
        let findiso = line.find("findiso=").expect("the family parameter");
        let extra = line.find("module=Tails").expect("the extra parameters");
        assert!(
            findiso < extra,
            "the extra parameters must come last, got {line}"
        );
    }

    #[test]
    fn extra_parameters_that_would_not_survive_the_line_are_refused() {
        // Each of these would be read as structure rather than as a parameter: GRUB
        // expands `$` and `{}` before the kernel sees the line, `;` ends a command, a
        // newline ends the `linux` command outright, and a quote changes how the rest
        // parses. A blank one is refused too -- an entry with no extra parameters
        // should have no field, not an empty one.
        for bad in [
            "quiet $root",
            "quiet ${x}",
            "quiet; reboot",
            "quiet\nreboot",
            "module='Tails'",
            "module=\"Tails\"",
            "back\\slash",
            "   ",
        ] {
            let mut e = iso("x.iso", BootRecipe::LiveBoot);
            e.extra_cmdline = Some(bad.to_string());
            let err = generate(&manifest(vec![e]), &opts())
                .expect_err(&format!("{bad:?} must be refused"));
            assert!(
                matches!(err, BootError::UnusableCmdlineExtra { .. }),
                "{bad:?} gave {err:?}"
            );
        }
    }

    #[test]
    fn the_parameters_a_real_image_needs_are_accepted() {
        // Taken verbatim from Tails 7.15's own /EFI/debian/grub/grub.cfg. A character
        // class that rejects what a real image passes is no use, so the set is pinned
        // against one.
        let tails = "config nopersistence noprompt timezone=Etc/UTC splash \
                     noautologin module=Tails slab_nomerge slub_debug=FZ mce=0 \
                     vsyscall=none init_on_free=1 mds=full,nosmt \
                     page_alloc.shuffle=1 randomize_kstack_offset=on \
                     efi_pstore.pstore_disable=1 erst_disable \
                     spec_store_bypass_disable=on \
                     systemd.condition_needs_update=no \
                     proc_mem.force_override=ptrace";
        check_cmdline_extra("tails.iso", tails).expect("Tails' own parameters");
    }

    #[test]
    fn the_path_check_covers_the_recipes_that_build_no_kernel_line() {
        // The check started out in cmdline(), which only the kernel-booting families
        // reach. An image with its own loopback.cfg, and EFI chainload, skipped it --
        // and both still emit `loopback loop $iso_path`, which GRUB word-splits when it
        // expands the variable. So the check lives in entry() now, and this asserts the
        // two that used to slip past.
        let mut with_cfg = iso("Ubuntu 24.04.iso", BootRecipe::Casper);
        with_cfg.has_loopback_cfg = true;
        assert!(
            matches!(
                generate(&manifest(vec![with_cfg]), &opts()),
                Err(BootError::UnusablePath { .. })
            ),
            "an image with its own loopback.cfg must be checked too"
        );

        assert!(
            matches!(
                generate(
                    &manifest(vec![iso("Some Installer.iso", BootRecipe::EfiChainload)]),
                    &opts()
                ),
                Err(BootError::UnusablePath { .. })
            ),
            "EFI chainload must be checked too"
        );
    }

    #[test]
    fn a_volume_id_carrying_grub_syntax_is_refused() {
        // The identifier is read out of the image's primary volume descriptor, so it is
        // whatever a downloaded file says it is, and it lands in
        // `root=live:CDLABEL=<id>` on the `linux` line -- which is emitted unquoted.
        // Only whitespace and control characters were rejected before.
        //
        // Measured with GRUB's own parser on the config this would have produced:
        //
        //   id "FEDORA}"              -> grub-script-check: "syntax error", because the
        //                                `}` closed the menuentry block early and the
        //                                rest of the file no longer parses. The stick
        //                                does not boot at all.
        //   id "FEDORA; echo X; set"  -> grub-script-check: parses cleanly, and `echo X`
        //                                is a second GRUB command inside the entry. That
        //                                is arbitrary GRUB script running when the entry
        //                                is chosen, before any kernel is loaded.
        for bad in [
            "FEDORA}",
            "FEDORA{",
            "FEDORA$root",
            "FEDORA${prefix}",
            "FEDORA;echo",
            "FEDORA\\x",
            "FEDORA\"x",
            "FEDORA'x",
            "FEDORA|x",
            "FEDORA&x",
            "FEDORA(x)",
            "FEDORA<x",
            "FEDORA>x",
            "FEDORA#x",
            "FEDORA*",
            "FEDORA=x",
        ] {
            let mut e = iso("fedora.iso", BootRecipe::Dracut);
            e.volume_id = Some(bad.to_string());
            let err = generate(&manifest(vec![e]), &opts())
                .expect_err(&format!("volume id {bad:?} must be refused"));
            assert!(
                matches!(err, BootError::UnusableVolumeId { .. }),
                "{bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn an_image_name_carrying_grub_syntax_is_refused() {
        // The same hole by the other entrance. The on-stick name is single-quoted into
        // `set iso_path=`, where `$` is inert -- but the same path also goes into
        // `iso-scan/filename=` on the unquoted `linux` line, where it is not.
        for bad in [
            "fedora$root.iso",
            "fedora;echo.iso",
            "fedora}.iso",
            "fedora|x.iso",
            "fedora&x.iso",
            "fedora`x`.iso",
        ] {
            let err = generate(&manifest(vec![iso(bad, BootRecipe::Casper)]), &opts())
                .expect_err(&format!("image name {bad:?} must be refused"));
            assert!(
                matches!(
                    err,
                    BootError::UnusablePath { .. } | BootError::UnquotablePath(_)
                ),
                "{bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn the_names_and_identifiers_real_images_carry_are_still_accepted() {
        // The control, and the reason this is an allow-list rather than a wider deny
        // list: a set that is too tight refuses every real image and passes the two
        // cases above. These identifiers and names are the ones the shipped catalog and
        // real distributions actually use.
        for id in [
            "UBUNTU_24_04",
            "Fedora-WS-Live-42",
            "ARTIX_202608",
            "Fedora-S-dvd-x86_64-44",
            "DEBIAN_12_7_0_AMD64_NETINST",
            "Kali-Linux-2024.3-live-amd64",
            "TAILS_6.8",
            "openSUSE-Tumbleweed-KDE-Live",
        ] {
            let mut e = iso("image.iso", BootRecipe::Dracut);
            e.volume_id = Some(id.to_string());
            generate(&manifest(vec![e]), &opts())
                .unwrap_or_else(|e| panic!("volume id {id:?} is a real one and must work: {e}"));
        }
        for name in [
            "ubuntu-24.04.1-desktop-amd64.iso",
            "Fedora-Workstation-Live-x86_64-42-1.1.iso",
            "debian-12.7.0-amd64-netinst.iso",
            "kali-linux-2024.3-live-amd64.iso",
            "tails-amd64-6.8.img",
            "archlinux-2026.01.01-x86_64.iso",
            "NixOS-24.05~beta.iso",
        ] {
            generate(&manifest(vec![iso(name, BootRecipe::Casper)]), &opts())
                .unwrap_or_else(|e| panic!("image name {name:?} is a real one and must work: {e}"));
        }
    }

    #[test]
    fn a_volume_id_with_a_space_is_refused_for_dracut() {
        // dracut is told which image to boot with root=live:CDLABEL=<id>, and the id
        // comes from inside the image. ISO9660 pads the field with spaces and the
        // parser trims the padding, but a space inside survives -- so the kernel line
        // split and dracut was asked for a prefix of the real label.
        let mut spaced = iso("fedora.iso", BootRecipe::Dracut);
        spaced.volume_id = Some("Fedora WS Live 43".into());
        let err = generate(&manifest(vec![spaced]), &opts())
            .expect_err("a volume id the kernel line cannot carry must be refused");
        assert!(matches!(err, BootError::UnusableVolumeId { .. }), "{err:?}");
        // It has to say the identifier is inside the image, since renaming the file
        // will not help.
        assert!(err.to_string().contains("inside the image"), "{err}");

        let mut fine = iso("fedora.iso", BootRecipe::Dracut);
        fine.volume_id = Some("Fedora-WS-Live-43".into());
        generate(&manifest(vec![fine]), &opts()).expect("a usable volume id still works");
    }

    #[test]
    fn an_unrecognized_image_is_listed_but_refuses_to_boot() {
        // Better than guessing a recipe and failing confusingly at the kernel.
        let cfg = generate(
            &manifest(vec![iso("mystery.iso", BootRecipe::Unknown)]),
            &opts(),
        )
        .expect("generate");
        assert!(cfg.contains("[unrecognized]"), "{cfg}");
        assert!(cfg.contains("no boot recipe is known"), "{cfg}");
        assert!(
            !cfg.contains("linux (loop)"),
            "it should not try to boot: {cfg}"
        );
    }

    #[test]
    fn an_unrecognized_image_with_its_own_loopback_cfg_is_handed_control() {
        // `has_loopback_cfg` means `oubliette_iso` read the file and confirmed the
        // menu can hand control to it, which is not a guess -- it is the image's
        // authors' own command line. The `Unknown` early return came first, so that
        // information was discarded and the entry was the dead `[unrecognized]` one,
        // although the field's own documentation says "the boot menu should hand
        // control to it rather than construct a command line".
        let mut odd = iso("odd.iso", BootRecipe::Unknown);
        odd.has_loopback_cfg = true;
        let cfg = generate(&manifest(vec![odd]), &opts()).expect("generate");
        assert!(
            cfg.contains("configfile /boot/grub/loopback.cfg"),
            "the hand-off is missing: {cfg}"
        );
        assert!(
            !cfg.contains("[unrecognized]"),
            "it is recognized, by its own config: {cfg}"
        );
        // And the menu still restores $root afterwards, or every entry below this one
        // breaks when configfile returns.
        assert!(cfg.contains("set root=$oubliette_root"), "{cfg}");
    }

    #[test]
    fn persistence_entries_appear_only_where_the_family_takes_one() {
        let mut o = opts();
        o.offer_persistence = true;
        let cfg = generate(
            &manifest(vec![
                iso("ubuntu.iso", BootRecipe::Casper),
                iso("win.iso", BootRecipe::EfiChainload),
                iso("arch.iso", BootRecipe::Archiso),
            ]),
            &o,
        )
        .expect("generate");
        assert_eq!(cfg.matches("(persistent)").count(), 1, "{cfg}");
        // The argument, not the title. `cfg.contains("persistent")` was already true
        // from the `(persistent)` the line above counts, so it asserted nothing about
        // the command line -- see the longer note in the generate test above.
        assert!(
            cfg.lines()
                .filter(|l| l.trim_start().starts_with("linux "))
                .any(|l| l.split_whitespace().any(|a| a == "persistent")),
            "no kernel line passes casper's `persistent`: {cfg}"
        );
    }

    #[test]
    fn no_persistence_entries_when_not_asked_for() {
        let cfg = generate(
            &manifest(vec![iso("ubuntu.iso", BootRecipe::Casper)]),
            &opts(),
        )
        .expect("generate");
        assert!(!cfg.contains("(persistent)"), "{cfg}");
    }

    #[test]
    fn a_quote_in_a_path_is_refused_rather_than_mis_emitted() {
        // GRUB single-quoted strings have no escape mechanism, so a quote cannot be
        // represented. Emitting it anyway would silently reparse the rest of the line.
        let e = iso("it's.iso", BootRecipe::Casper);
        let err = generate(&manifest(vec![e]), &opts()).expect_err("should refuse");
        assert!(matches!(err, BootError::UnquotablePath(_)), "{err:?}");
    }

    #[test]
    fn menu_titles_cannot_break_out_of_the_entry() {
        let mut e = iso("x.iso", BootRecipe::Casper);
        e.label = Some("evil' }\nmenuentry 'pwned".into());
        let cfg = generate(&manifest(vec![e]), &opts()).expect("generate");
        // The property is that no new entry can be *started*, so count lines that
        // begin one. The word may appear inside a quoted title harmlessly, and
        // asserting on raw occurrences would be testing the wrong thing.
        let starts = cfg.lines().filter(|l| l.starts_with("menuentry ")).count();
        assert_eq!(
            starts, 4,
            "expected 1 image entry + 3 trailing entries:\n{cfg}"
        );
        // The quote and brace that would have closed the block are neutralized.
        assert!(!cfg.contains("evil'"), "{cfg}");
        assert!(!cfg.contains("' }"), "{cfg}");
        // And the injected text survives only as inert title characters on one line.
        let title_line = cfg
            .lines()
            .find(|l| l.contains("evil"))
            .expect("the title line");
        assert!(title_line.starts_with("menuentry '"), "{title_line}");
        assert_eq!(
            title_line.matches('\'').count(),
            2,
            "unbalanced quotes: {title_line}"
        );
    }

    #[test]
    fn an_empty_catalog_still_produces_a_usable_menu() {
        let cfg = generate(&manifest(vec![]), &opts()).expect("generate");
        assert!(cfg.contains("No images cataloged"), "{cfg}");
        assert!(cfg.contains("menuentry 'Reboot'"));
        assert!(cfg.contains("menuentry 'Shut down'"));
    }

    #[test]
    fn iso_paths_are_joined_without_doubling_slashes() {
        let p = PayloadLocation::new(UUID, "/isos/");
        assert_eq!(p.iso_dir, "/isos");
        assert_eq!(p.iso_path("fedora.iso"), "/isos/fedora.iso");
        assert_eq!(p.iso_path("/fedora.iso"), "/isos/fedora.iso");
        let root = PayloadLocation::new(UUID, "/");
        assert_eq!(root.iso_path("x.iso"), "/x.iso");
        let bare = PayloadLocation::new(UUID, "images");
        assert_eq!(bare.iso_dir, "/images");
    }

    #[test]
    fn a_timeout_of_zero_makes_grub_wait_rather_than_boot_at_once() {
        // `MenuOptions::timeout` says "Zero disables the countdown", and the field was
        // written into the config verbatim. GRUB disagrees about what zero means: `set
        // timeout=0` boots the default entry immediately with no menu shown, and `-1`
        // is the value that waits indefinitely. The old version of this test asserted
        // `set timeout=0` for zero, which pinned the bug rather than the promise.
        let mut o = opts();
        o.timeout = 0;
        let cfg = generate(&manifest(vec![]), &o).expect("generate");
        assert!(
            cfg.contains("set timeout=-1\n"),
            "zero must be written as GRUB's wait-indefinitely value, -1:\n{cfg}"
        );
        assert!(
            !cfg.contains("set timeout=0"),
            "set timeout=0 boots the first entry with no menu shown:\n{cfg}"
        );

        // Any other value is a countdown and is written as itself.
        let cfg = generate(&manifest(vec![]), &opts()).expect("generate");
        assert!(
            cfg.contains("set timeout=10\n"),
            "the default of ten seconds must be emitted as 10:\n{cfg}"
        );
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod verification_tests {
    use super::*;
    use oubliette_manifest::{KdfSpec, LayoutSpec};

    fn manifest(n: usize) -> PublicManifest {
        PublicManifest {
            format_version: 1,
            name: "t".into(),
            layout: LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
            vault_slots: 8,
            kdf: KdfSpec::default(),
            vault_salt: "00".repeat(32),
            isos: (0..n)
                .map(|i| oubliette_manifest::IsoEntry {
                    path: format!("image{i}.iso"),
                    bytes: 1024,
                    sha256: format!("{i}").repeat(64)[..64].to_string(),
                    recipe: BootRecipe::Dracut,
                    volume_id: Some("X".into()),
                    has_loopback_cfg: false,
                    label: None,
                    extra_cmdline: None,
                })
                .collect(),
        }
    }

    fn opts(verify: bool) -> MenuOptions {
        MenuOptions {
            payload: PayloadLocation::new("1A2B-3C4D", "/isos"),
            offer_verification: verify,
            ..Default::default()
        }
    }

    #[test]
    fn the_checksum_list_is_plain_sha256sum_format() {
        // Two spaces between digest and name. GRUB's hashsum and coreutils both
        // accept that; a single space produces a file that looks right and checks
        // nothing, which is the worst of the available outcomes.
        let text = sha256sums(&manifest(2));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let (digest, name) = line.split_once("  ").expect("two spaces");
            assert_eq!(digest.len(), 64, "{line}");
            assert!(digest.chars().all(|c| c.is_ascii_hexdigit()), "{line}");
            assert!(name.ends_with(".iso"), "{line}");
            assert!(!name.starts_with(' '), "three spaces, not two: {line}");
        }
    }

    #[test]
    fn verification_is_off_unless_asked_for() {
        // It reads every byte of every image. Nobody wants that by default.
        let cfg = generate(&manifest(1), &opts(false)).unwrap();
        assert!(!cfg.contains("hashsum"), "{cfg}");
    }

    #[test]
    fn the_entry_checks_against_the_list_next_to_the_images() {
        let cfg = generate(&manifest(3), &opts(true)).unwrap();
        assert!(cfg.contains("Check the 3 image(s) on this stick"), "{cfg}");
        assert!(cfg.contains("insmod hashsum"), "{cfg}");
        assert!(cfg.contains("--hash sha256"), "{cfg}");
        assert!(
            cfg.contains(&format!("($payload)/isos/{SHA256SUMS_NAME}")),
            "{cfg}"
        );
        assert!(cfg.contains("--prefix ($payload)/isos"), "{cfg}");
    }

    /// The verification entry's body, so assertions about it cannot accidentally
    /// match the kernel-probe chains in the boot entries, which also use `else`.
    fn verification_block(cfg: &str) -> String {
        let start = cfg
            .find("menuentry 'Check the")
            .expect("a verification entry");
        let rest = &cfg[start..];
        let end = rest.find("\n}\n").map(|i| i + 3).unwrap_or(rest.len());
        rest[..end].to_string()
    }

    #[test]
    fn a_failed_check_says_not_to_boot_it() {
        // The whole value of the entry is in what it tells someone on a mismatch.
        let cfg = generate(&manifest(1), &opts(true)).unwrap();
        let block = verification_block(&cfg);
        let failure = block
            .split("else")
            .nth(1)
            .expect("an else branch in the verification entry")
            .to_lowercase();
        assert!(failure.contains("does not match"), "{failure}");
        assert!(failure.contains("do not boot"), "{failure}");

        // And the success branch must not say anything so reassuring that a reader
        // mistakes a list that verified nothing for a pass.
        //
        // That is what this comment has always said, and the assertion under it used
        // to require the success text to contain "match what was recorded" -- the very
        // sentence the comment warns against, pinned in place. GRUB's `check_list`
        // returns success when it reaches the end of the file having seen no mismatch,
        // so a zero-byte list passed and this entry announced that all images matched
        // after verifying none. Measured under OVMF with this project's own GRUB
        // build.
        let whole = block.to_lowercase();
        assert!(
            !whole.contains("all images match"),
            "the entry still claims every image matched, which it cannot know: a list \
             missing one image's line passes with the rest checked, and GRUB cannot \
             count the lines it read: {whole}"
        );
        // An empty list has to be refused before `hashsum` is asked, since hashsum
        // reports success for one.
        assert!(
            whole.contains("-s ") && whole.contains("sha256sums"),
            "nothing checks that the checksum list has any content: {whole}"
        );
        let empty_branch = whole
            .split("elif")
            .next()
            .expect("a branch before the hashsum call");
        assert!(
            empty_branch.contains("nothing could be verified")
                || empty_branch.contains("no checksum list"),
            "the empty-list branch does not say that nothing was verified: \
             {empty_branch}"
        );
    }

    #[test]
    fn a_missing_checksum_list_is_told_apart_from_an_empty_one() {
        /* The command-line path writes the list only in `copy-images --recipe`, so a
         * stick provisioned and filled without it has none -- and the entry, testing
         * only `-s`, said the list was empty and to re-copy the images, which without
         * --recipe writes nothing either. Missing is asked first, with `-e`, and both
         * branches name the command that writes the list. That GRUB's `-e` answers
         * this way on a real payload is checked in tests/qemu_boot.sh. */
        let cfg = generate(&manifest(1), &opts(true)).unwrap();
        let block = verification_block(&cfg);
        let first = block.split("elif").next().expect("a first branch");
        assert!(
            first.contains("[ ! -e ") && first.contains(SHA256SUMS_NAME),
            "the first branch does not ask whether the list exists: {first}"
        );
        assert!(
            first
                .to_lowercase()
                .contains("no checksum list on this stick"),
            "{first}"
        );
        let empty = block.split("elif").nth(1).expect("a second branch");
        assert!(empty.contains("[ ! -s "), "{empty}");
        assert!(empty.to_lowercase().contains("empty"), "{empty}");
        for branch in [first, empty] {
            assert!(
                branch.contains("copy-images") && branch.contains("--recipe"),
                "a branch that finds no list does not say what writes one: {branch}"
            );
        }
    }

    #[test]
    fn no_verification_entry_when_there_is_nothing_to_verify() {
        let cfg = generate(&manifest(0), &opts(true)).unwrap();
        assert!(!cfg.contains("hashsum"), "{cfg}");
    }

    #[test]
    fn the_module_it_insmods_is_one_we_compile_in() {
        // grub-mkimage builds a monolithic image, so `insmod hashsum` looks for
        // hashsum.mod under $prefix on the ESP unless the module is already inside
        // the binary. It is not on the ESP, so without this the entry fails on its
        // first line. This test is the link between the two files.
        let cfg = generate(&manifest(1), &opts(true)).unwrap();
        for line in cfg.lines() {
            let line = line.trim();
            if let Some(module) = line.strip_prefix("insmod ") {
                assert!(
                    oubliette_sys::Sys::<oubliette_sys::DryRun>::grub_modules().contains(&module),
                    "grub.cfg does `insmod {module}` but Sys::grub_modules() does not \
                     compile it in, so it will not be found at boot"
                );
            }
        }
    }
}
