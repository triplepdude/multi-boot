#!/bin/bash
# Build the bootable installer image.
#
# The output is a hybrid ISO: write it to a USB stick with `dd` or balenaEtcher, boot
# a machine from it, and the graphical installer comes up. That indirection is the
# whole point of the design, and the reason for it is worth stating plainly.
#
# ## Why the installer ships as a bootable image
#
# Every privileged operation provisioning needs is a call to a Linux-only tool:
# cryptsetup, losetup, sgdisk, mkfs.exfat, blkid. A native installer for another
# platform is therefore not a port, it is a reimplementation of GPT, FAT32, exFAT and
# LUKS2 container creation — comparable in size to everything else in this repository
# put together, in the one place where a bug destroys data. Shipping a small Linux
# image that already has all of those tools gets the same result for the user, and
# the thing that has to be correct stays one implementation rather than two.
#
# ## What is in it, and why it is around a gigabyte
#
# See packages.list, which says for each group why it is there. The short version:
# most of the size is device firmware, and firmware is the difference between a
# machine that has WiFi and one that does not. There is no way to download it on a
# machine whose network card needs it.
#
# ## Reproducibility
#
# SOURCE_DATE_EPOCH is set from the last git commit when not supplied, and the build
# then goes out of its way to make every recorded date follow it. mksquashfs clamps
# the squashfs to it and mcopy overrides each file's mtime with it, so those two need
# nothing. Two tools do: xorriso, which applies it to the volume dates but writes each
# file's own mtime into its ISO9660 directory record, and mkfs.vfat, which does not
# read it at all -- see the two notes further down for what each one needed.
#
# Given the same root filesystem, two builds are byte-identical, and
# scripts/check-reproducible.sh measures that rather than taking it on trust. What is
# still not pinned is the root filesystem itself, because Debian's archive does not
# promise the same package versions tomorrow — point OUBLIETTE_MIRROR at a
# snapshot.debian.org timestamp to fix those too. See docs/OPENNESS.md for the split.
#
# ## Usage
#
#   sudo rustup target add x86_64-unknown-linux-musl   # once, and as root: see below
#   sudo ./image/build.sh                       # build out/oubliette-installer.iso
#   sudo OUBLIETTE_FREE_FIRMWARE_ONLY=1 ./image/build.sh    # omit non-free firmware
#   sudo OUBLIETTE_SKIP_GROUPS=ui ./image/build.sh   # no graphical stack, ~400 MB smaller
#   sudo OUBLIETTE_MIRROR=http://snapshot.debian.org/archive/debian/20261001T000000Z \
#        ./image/build.sh                       # pin to an archive snapshot
#   ./image/build.sh --print-settings           # what a build would use, then stop

set -euo pipefail

# --help prints the header above, exactly as scripts/ci.sh does; any other argument is
# refused rather than ignored. This script used to read none of its arguments at all,
# so `--help` started the real run -- and a mistyped flag did the same, silently.
#
# The header is every comment line from the second line down to the first line that is
# not one, found by looking rather than by a line range: this used to be `sed -n
# '2,48p'`, and tests/dm_in_vm.sh's copy of the same idea was `2,63p` against a header
# that had grown to seventy lines, so its --help stopped in the middle of a sentence
# and dropped the paragraph that says what the script needs. tests/harness_checks.sh
# compares each script's --help against its header.
#
# --print-settings runs everything up to the point where a build would need root --
# the defaults, the normalization and the checks on every knob, and the timestamp --
# prints what it arrived at, and stops. It exists so those first forty lines can be
# tested without an image build, which is where two of their bugs lived: a skip list
# with a space after the comma that passed validation and skipped nothing, and a
# timestamp that fell back to 0 in silence under the documented sudo.
PRINT_SETTINGS=0
for arg in "$@"; do
    case "$arg" in
        -h | --help)
            awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"
            exit 0
            ;;
        --print-settings)
            PRINT_SETTINGS=1
            ;;
        *)
            echo "unknown argument: $arg (try --help)" >&2
            exit 2
            ;;
    esac
done

# ------------------------------------------------------------------ settings

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"

: "${OUBLIETTE_SUITE:=trixie}"
: "${OUBLIETTE_MIRROR:=http://deb.debian.org/debian}"
: "${OUBLIETTE_OUT:=$REPO/out}"
: "${OUBLIETTE_WORK:=$OUBLIETTE_OUT/work}"
: "${OUBLIETTE_NAME:=oubliette-installer}"
# The ISO9660 volume identifier. live-boot finds the medium by looking for this, so
# it must match what the kernel command line says.
: "${OUBLIETTE_VOLID:=OUBLIETTE}"
: "${OUBLIETTE_FREE_FIRMWARE_ONLY:=0}"
: "${OUBLIETTE_SKIP_GROUPS:=}"
# Spaces are dropped from the skip list before anything reads it. `ui, tools` -- the
# way anyone writes a list -- used to pass the check below, because that check splits
# on commas and then lets the shell split on the space, so it saw `ui` and `tools`;
# but read_packages matches `,group,` against the raw string, in which the second
# group was ` tools`, and skipped nothing. A full image built, the option looked
# honoured, and nothing said otherwise. One normalization here, read by both.
OUBLIETTE_SKIP_GROUPS="${OUBLIETTE_SKIP_GROUPS// /}"
: "${OUBLIETTE_KEEP_WORK:=0}"
# Skip the bootstrap and reuse an existing chroot. For iterating on the parts after
# it -- the squashfs, the boot menu, the ESP, the image -- without re-downloading
# every package. It implies OUBLIETTE_KEEP_WORK.
: "${OUBLIETTE_REUSE_ROOT:=0}"
# zstd at level 19: about 15% smaller than xz here and several times faster to
# decompress, which matters because every file read on a live system goes through it.
: "${OUBLIETTE_COMPRESSION:=zstd}"
: "${OUBLIETTE_COMPRESSION_LEVEL:=19}"

COMPONENTS="main,non-free-firmware"
if [ "$OUBLIETTE_FREE_FIRMWARE_ONLY" = "1" ]; then
    COMPONENTS="main"
fi

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m warning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m error:\033[0m %s\n' "$*" >&2; exit 1; }

# The timestamp every file in the image is dated with, when the caller did not choose
# one: the last commit's.
#
# Read with `-c safe.directory`, because the documented way to run this is `sudo
# ./image/build.sh` from a checkout the user owns, and git run as root refuses such a
# checkout outright -- "fatal: detected dubious ownership in repository" -- unless the
# directory is listed as safe. This used to be `git log ... 2>/dev/null || echo 0`,
# which turned that refusal into an epoch of 0: every file in the image dated 1 January
# 1970, the reproducibility check comparing two such builds happily, and nothing on the
# screen to say the date had not come from the commit. Measured here as root against a
# checkout owned by another user: plain `git log` exits 128 with that message, and the
# old expression printed 0.
#
# The fallback is kept only for a tree that is not a checkout at all -- a tarball --
# where 0 is the one deterministic answer and the warning says it was taken. A checkout
# git still refuses, or any other git failure, stops the build with git's own words,
# because an image dated wrongly in silence is the thing this block exists to prevent.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    if [ -e "$REPO/.git" ]; then
        git_err=$(mktemp)
        if ! SOURCE_DATE_EPOCH=$(git -c "safe.directory=$REPO" -C "$REPO" log -1 --format=%ct \
            2> "$git_err"); then
            git_said=$(tr '\n' ' ' < "$git_err")
            rm -f "$git_err"
            die "SOURCE_DATE_EPOCH is not set and git could not read the last commit of \
$REPO: ${git_said:-no message}. Set SOURCE_DATE_EPOCH to the Unix time the image should \
be dated with, or make the checkout readable to git."
        fi
        rm -f "$git_err"
    else
        warn "SOURCE_DATE_EPOCH is not set and $REPO is not a git checkout, so every \
file in the image will be dated 1 January 1970 (SOURCE_DATE_EPOCH=0)"
        SOURCE_DATE_EPOCH=0
    fi
fi
export SOURCE_DATE_EPOCH

# Everything below needs the work tree to be safe to delete. A bind mount left inside
# it would make `rm -rf` descend into the host's own /dev, so nothing removes the work
# tree without calling this first, and the chroot mounts are torn down by a trap as
# well. Lazy unmount, because a leaked mount is already an abnormal state and the aim
# here is to make deletion safe rather than to diagnose it.
unmount_under_work() {
    [ -r /proc/self/mounts ] || return 0
    awk -v d="$OUBLIETTE_WORK/" 'index($2, d) == 1 {print $2}' /proc/self/mounts \
        | sort -r | while IFS= read -r mp; do umount -l "$mp" 2>/dev/null || true; done
}

# /proc and /sys for a bare chroot. mmdebstrap provides these for its own hooks; the
# OUBLIETTE_REUSE_ROOT path has to, because systemctl refuses to work out whether it is
# looking at a running system or a tree without them and says so on every call
# ("Your mileage may vary") before guessing.
chroot_fs_up() {
    mount -t proc proc "$ROOT/proc"
    mount -t sysfs sysfs "$ROOT/sys"
}
chroot_fs_down() {
    umount "$ROOT/sys" 2>/dev/null || true
    umount "$ROOT/proc" 2>/dev/null || true
}

# The list of files the overlay installs, relative to the root. Kept in the work tree
# rather than inside the root, so it never ships in the image; a reused build needs the
# same work tree anyway, since that is where the root it is reusing lives.
OVERLAY_MANIFEST="$OUBLIETTE_WORK/overlay.manifest"
overlay_files() {
    # LC_ALL=C so that the list this produces is the same list on any machine: it is
    # compared against the copy a previous run left in the work tree, and that work tree
    # outlives the environment that wrote it.
    ( cd "$HERE/overlay" && find . \( -type f -o -type l \) | sed 's|^\./||' \
        | LC_ALL=C sort )
}

# ------------------------------------------------------------------ preflight

# Spelled once. It appeared in both cargo invocations below and nowhere else, so the
# preflight check added here would have been free to drift away from what is actually
# built.
MUSL_TARGET=x86_64-unknown-linux-musl

# The modules the image's own GRUB binary is built from.
#
# A separate list from `Sys::grub_modules()` in oubliette-sys, and legitimately so:
# that one builds the GRUB that goes onto a provisioned stick, which loopback-mounts
# ISO images, and this one builds the GRUB that boots this installer image off its own
# squashfs. They need different things. What they share is that a name in either list
# which the host's grub-efi-amd64-bin does not carry is a build that dies at
# grub-mkimage, so both are checked -- that one by `boot::check_grub_modules`, this one
# in the preflight below.
GRUB_MODULES=(
    part_gpt part_msdos fat iso9660
    normal linux linux16 chain configfile
    search search_fs_uuid search_fs_file search_label test echo
    all_video video video_fb gfxterm gfxmenu gzio efi_gop
    loadenv minicmd reboot halt ls cat help boot
)

# Modules that newer GRUB has removed, included when the host still has them.
#
# `efi_uga` is the UGA draw protocol, the fallback for UEFI firmware predating GOP.
# GRUB 2.14 dropped it: checked by listing the modules in both packages, where
# Debian trixie's grub-efi-amd64-bin 2.12-9+deb13u2 ships 269 modules including
# efi_uga, and sid's 2.14-4 ships 293 without it -- and of everything this script asks
# for, that is the only name 2.14 no longer has.
#
# Optional rather than removed, because it costs nothing on a host that has it and
# only matters on firmware old enough to lack GOP. `efi_gop` above is the modern path
# and `all_video` pulls in whatever video drivers the host's GRUB actually ships, so
# nothing is lost where it is absent.
GRUB_MODULES_OPTIONAL=(efi_uga)

# The three switches must be 0 or 1. Each is compared against "1" where it is used,
# so OUBLIETTE_FREE_FIRMWARE_ONLY=yes meant *off*: a full image with the non-free
# firmware in it, built without a word for someone who had asked for the opposite, and
# the value nobody would read as off was the easiest one to type.
for switch in OUBLIETTE_FREE_FIRMWARE_ONLY OUBLIETTE_KEEP_WORK OUBLIETTE_REUSE_ROOT; do
    case "${!switch}" in
        0 | 1) ;;
        *) die "$switch must be 0 or 1, not '${!switch}'" ;;
    esac
done

# The volume id goes to xorriso at the very end, which is where a lowercase or over-long
# one used to be complained about. ISO9660 allows up to 32 of A-Z, 0-9 and underscore,
# and live-boot finds the medium by exactly this string.
case "$OUBLIETTE_VOLID" in
    *[!A-Z0-9_]* | '' | ?????????????????????????????????*)
        die "OUBLIETTE_VOLID must be 1 to 32 characters of A-Z, 0-9 and _, \
not '$OUBLIETTE_VOLID'" ;;
esac

# Every group named in OUBLIETTE_SKIP_GROUPS must be one packages.list declares. The
# parser matches each package's group against the list by name, so a misspelled group
# -- gui for ui -- matched nothing, skipped nothing, and built the full image in
# silence; the only check was that some package survived.
if [ -n "$OUBLIETTE_SKIP_GROUPS" ]; then
    declared=$(grep -oE '^@[A-Za-z0-9_-]+' "$HERE/packages.list" | cut -c2- | tr '\n' ' ')
    for wanted in ${OUBLIETTE_SKIP_GROUPS//,/ }; do
        case " $declared " in
            *" $wanted "*) ;;
            *) die "OUBLIETTE_SKIP_GROUPS names '$wanted', which packages.list does not \
declare. The groups are: ${declared% }" ;;
        esac
    done
fi

# Both compression knobs checked here, before the bootstrap. They are first used by
# mksquashfs, which runs after twenty-odd minutes of installing a Debian system, and that
# is when `-Xcompression-level abc` used to fail -- with mksquashfs's own message, naming
# neither the variable nor what it accepts. zstd is the default and gets its real range;
# the others get the one check that is cheap to be sure of.
case "$OUBLIETTE_COMPRESSION" in
    gzip | lzo | lz4 | xz | zstd) ;;
    *) die "OUBLIETTE_COMPRESSION must be gzip, lzo, lz4, xz or zstd, \
not '$OUBLIETTE_COMPRESSION'" ;;
esac
case "$OUBLIETTE_COMPRESSION_LEVEL" in
    *[!0-9]* | '') die "OUBLIETTE_COMPRESSION_LEVEL must be a whole number, \
not '$OUBLIETTE_COMPRESSION_LEVEL'" ;;
esac
if [ "$OUBLIETTE_COMPRESSION" = zstd ] &&
    { [ "$OUBLIETTE_COMPRESSION_LEVEL" -lt 1 ] || [ "$OUBLIETTE_COMPRESSION_LEVEL" -gt 22 ]; }; then
    die "OUBLIETTE_COMPRESSION_LEVEL for zstd is 1 to 22, not $OUBLIETTE_COMPRESSION_LEVEL"
fi

# Everything a build would use, as KEY=value, once every check above has had its say.
if [ "$PRINT_SETTINGS" = 1 ]; then
    for name in OUBLIETTE_SUITE OUBLIETTE_MIRROR OUBLIETTE_OUT OUBLIETTE_WORK \
        OUBLIETTE_NAME OUBLIETTE_VOLID OUBLIETTE_FREE_FIRMWARE_ONLY OUBLIETTE_SKIP_GROUPS \
        OUBLIETTE_KEEP_WORK OUBLIETTE_REUSE_ROOT OUBLIETTE_COMPRESSION \
        OUBLIETTE_COMPRESSION_LEVEL SOURCE_DATE_EPOCH; do
        printf '%s=%s\n' "$name" "${!name}"
    done
    exit 0
fi

[ "$(id -u)" = 0 ] || die "this needs root: mmdebstrap installs packages into a chroot."

missing=()
for tool in mmdebstrap mksquashfs xorriso grub-mkimage mkfs.vfat mmd mcopy cargo; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
[ ${#missing[@]} -eq 0 ] || die "missing tools: ${missing[*]}
On Debian or Ubuntu:
  apt-get install mmdebstrap squashfs-tools xorriso grub-common grub-efi-amd64-bin \\
                  dosfstools mtools"

[ -d /usr/lib/grub/x86_64-efi ] || die "no GRUB x86_64-efi modules.
  apt-get install grub-efi-amd64-bin"

# Every module this script will ask grub-mkimage for, before the slow part.
#
# The directory check above is not enough: it passed, mmdebstrap spent three minutes
# bootstrapping, the root filesystem was compressed, and only then did the build die
# with
#
#     grub-mkimage: error: cannot open `.../efi_uga.mod': No such file or directory.
#
# on a host whose GRUB is 2.14, which no longer ships that module.
GRUB_MODULE_DIR=/usr/lib/grub/x86_64-efi
grub_missing=()
for m in "${GRUB_MODULES[@]}"; do
    [ -f "$GRUB_MODULE_DIR/$m.mod" ] || grub_missing+=("$m")
done
if [ ${#grub_missing[@]} -ne 0 ]; then
    die "this host's GRUB does not have: ${grub_missing[*]}
Those are in $GRUB_MODULE_DIR on a machine with grub-efi-amd64-bin installed. If they
are genuinely gone from a newer GRUB, move them to GRUB_MODULES_OPTIONAL in this
script -- but check first that the image still boots without them."
fi

# The optional ones, kept only if they are there.
GRUB_MODULES_FINAL=("${GRUB_MODULES[@]}")
grub_dropped=()
for m in "${GRUB_MODULES_OPTIONAL[@]}"; do
    if [ -f "$GRUB_MODULE_DIR/$m.mod" ]; then
        GRUB_MODULES_FINAL+=("$m")
    else
        grub_dropped+=("$m")
    fi
done
[ ${#grub_dropped[@]} -eq 0 ] ||
    warn "this host's GRUB has no ${grub_dropped[*]}, so the image is built without \
it. That is expected on GRUB 2.14 and later, and only affects UEFI firmware too old \
to support GOP."

# And that grub-mkimage actually links that list, which existence cannot establish.
# Thirteen milliseconds, against the minutes the bootstrap takes.
grub_probe=$(mktemp -d)
if ! grub-mkimage -O x86_64-efi -p /EFI/BOOT -o "$grub_probe/probe.efi" \
        "${GRUB_MODULES_FINAL[@]}" 2> "$grub_probe/err"; then
    probe_err=$(cat "$grub_probe/err")
    rm -rf "$grub_probe"
    die "grub-mkimage cannot build from this host's modules:
$probe_err"
fi
rm -rf "$grub_probe"

# The musl target, proved by compiling for it rather than by asking rustup.
#
# `cargo` being on PATH says nothing about whether it can build for musl, and that is
# the one target everything in this image is built for. The checks above would pass,
# mmdebstrap would spend several minutes downloading a Debian root filesystem, and the
# build would then die at the cargo step with
#
#     error[E0463]: can't find crate for `core`
#     note: the `x86_64-unknown-linux-musl` target may not be installed
#
# naming whichever dependency happened to compile first -- serde_core, typenum, subtle
# -- rather than the actual cause.
#
# It is easy to hit, because this script runs as root and rustup is per-user. A target
# added as your own user lives in ~/.rustup, and `sudo` resets HOME to /root, so cargo
# reads /root/.rustup and finds no musl there. CI did see it, on the day GitHub's
# ubuntu-latest became 26.04: that sudo ignores -E, so `sudo -E env "PATH=$PATH"` kept
# the runner's cargo but not its rustup home, and this probe stopped the build a second
# in rather than after the bootstrap. Every elevation now goes through
# scripts/as-root.sh, which passes both homes as arguments to env.
#
# Compiled rather than inferred, for the same reason the GRUB check above looks for the
# module directory: `rustup target list --installed` describes rustup's bookkeeping,
# and what matters is whether the sysroot this toolchain resolves to actually has the
# standard library for the target. Run from $REPO so rust-toolchain.toml selects the
# same toolchain the cargo invocations below will use.
rust_probe=$(mktemp -d)
printf 'fn main() {}\n' > "$rust_probe/probe.rs"
if ! ( cd "$REPO" && rustc --target "$MUSL_TARGET" --crate-type bin \
        -o "$rust_probe/probe" "$rust_probe/probe.rs" ) 2> "$rust_probe/err"; then
    probe_err=$(cat "$rust_probe/err")
    rm -rf "$rust_probe"
    die "cannot compile for $MUSL_TARGET, which every binary in this image needs.

rustc said:
$probe_err

This script runs as root, and rustup is per-user: a target added as your own user
lives in ~/.rustup, while sudo sets HOME=/root and so reads /root/.rustup. Either add
it for root:

    sudo rustup target add $MUSL_TARGET

or keep your own rustup when elevating, through the wrapper that names it -- some sudo
builds ignore -E and reset HOME:

    ./scripts/as-root.sh ./image/build.sh

In use now: $(command -v rustc), $(rustc -vV 2>/dev/null | sed -n 's/^release: /rustc /p'), \
HOME=$HOME, RUSTUP_HOME=${RUSTUP_HOME:-\$HOME/.rustup}"
fi
rm -rf "$rust_probe"

# ------------------------------------------------------------------ the archive keys
#
# apt will not install from an archive it cannot verify, and the build host's keyring
# may not carry the keys for the suite being built -- an Ubuntu host, for instance,
# ships Debian keys that are several releases old, so a trixie build fails with
# NO_PUBKEY and nothing that says what to do about it.
#
# When the host cannot verify the suite, the keys are fetched from Debian's own key
# server over HTTPS and then checked against the fingerprints below. The pinning is
# the part that matters: TLS alone would make this build trust whatever that host
# served, so the fingerprints are recorded here, in the repository, where a change to
# them is a reviewable diff.
#
# The Debian 13 archive, security-archive and stable-release keys, plus the Debian 12
# archive key: trixie's InRelease carries three signatures and one of them is still
# made with bookworm's key, which is normal across a release transition. Each
# fingerprint below was checked against the key IDs the archive's own InRelease file
# is signed with, and with all four keys present every signature on it verifies.
TRIXIE_KEY_FILES=(
    archive-key-12.asc
    archive-key-13.asc
    archive-key-13-security.asc
    release-13.asc
)
TRIXIE_FINGERPRINTS=(
    B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8  # 12/bookworm archive key
    4CB50190207B4758A3F73A796ED0E7B82643E131  # ... its signing subkey
    04B54C3CDCA79751B16BC6B5225629DF75B188BD  # 13/trixie archive key
    B8E5F13176D2A7A75220028078DBA3BC47EF2265  # ... its signing subkey
    5E04A1E3223A19A20706E20F9904613D4CCE68C6  # 13/trixie security archive key
    89C87ACEA5DD6B8E6A7068808E9F831205B4BA95  # ... its signing subkey
    41587F7DB8C774BCCF131416762F67A0B2C39DE4  # 13/trixie stable release key
)

: "${OUBLIETTE_KEYRING:=}"

ensure_keyring() {
    # Nothing is fetched from the archive when the chroot is being reused.
    if [ "$OUBLIETTE_REUSE_ROOT" = "1" ]; then
        return
    fi
    # An explicit keyring is taken as given: someone who passed one has already
    # decided what to trust.
    if [ -n "$OUBLIETTE_KEYRING" ]; then
        [ -r "$OUBLIETTE_KEYRING" ] || die "OUBLIETTE_KEYRING=$OUBLIETTE_KEYRING is not readable"
        say "using the keyring given in OUBLIETTE_KEYRING"
        return
    fi

    if [ "$OUBLIETTE_SUITE" != "trixie" ]; then
        # No pinned fingerprints for another suite, so the host's keyring is all
        # there is. Said out loud rather than silently assumed.
        warn "no pinned archive keys for '$OUBLIETTE_SUITE'; relying on this host's keyring"
        return
    fi

    # Does the host already trust the suite? Cheapest test is to ask apt to verify
    # the real InRelease file with the system keyring.
    local probe="$OUBLIETTE_WORK/keycheck"
    mkdir -p "$probe"
    if curl -sfL --max-time 60 "$OUBLIETTE_MIRROR/dists/$OUBLIETTE_SUITE/InRelease" \
            -o "$probe/InRelease" 2>/dev/null &&
       gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg \
            "$probe/InRelease" >/dev/null 2>&1; then
        say "this host's keyring verifies $OUBLIETTE_SUITE"
        rm -rf "$probe"
        return
    fi

    say "fetching Debian's archive keys (this host's keyring does not cover $OUBLIETTE_SUITE)"
    command -v gpg >/dev/null || die "gpg is needed to verify the archive keys"

    local keydir="$OUBLIETTE_WORK/keys"
    mkdir -p "$keydir"
    local fetched=0 k
    for k in "${TRIXIE_KEY_FILES[@]}"; do
        if curl -sfL --max-time 60 "https://ftp-master.debian.org/keys/$k" \
                -o "$keydir/$k"; then
            fetched=$((fetched + 1))
        else
            warn "could not fetch $k"
        fi
    done
    [ "$fetched" -gt 0 ] || die "could not fetch any archive keys from ftp-master.debian.org.
Supply one yourself instead:
  OUBLIETTE_KEYRING=/path/to/debian-archive-keyring.gpg ./image/build.sh"

    OUBLIETTE_KEYRING="$keydir/trixie.gpg"
    rm -f "$OUBLIETTE_KEYRING"

    # Dearmored, not imported into a keyring.
    #
    # `gpg --keyring FILE --import` is the obvious way to write this and it produces
    # the wrong thing: modern GnuPG (2.4.4 here) creates a GnuPG *keybox* database,
    # and apt refuses one --
    #
    #     W: The key(s) in the keyring .../keys/trixie.gpg are ignored as the file has
    #        an unsupported filetype.
    #
    # after which it falls back to the host's keyring, finds no Debian keys there and
    # stops with NO_PUBKEY for every signature. On an Ubuntu host building trixie that
    # is the whole point of this function, so the build died exactly where this code
    # exists to prevent.
    #
    # It took a newer apt to show it: apt 2.8 accepts a keybox with only a deprecation
    # warning, and the apt in trixie and later does not. Dearmoring produces the
    # legacy binary keyring that every version accepts, and that apt's own
    # documentation prescribes.
    if ! cat "$keydir"/*.asc | gpg --dearmor > "$OUBLIETTE_KEYRING" 2> "$keydir/dearmor.err"; then
        die "could not dearmor the fetched keys: $(cat "$keydir/dearmor.err")"
    fi
    [ -s "$OUBLIETTE_KEYRING" ] || die "dearmoring the fetched keys produced nothing"

    # Checked against what apt will accept, not against what gpgv will accept.
    #
    # This is why the bug survived: the verification below uses gpgv, which reads a
    # keybox happily and reported three good signatures on the archive's own InRelease.
    # The self-check passed and the consumer rejected the file. A keybox carries "KBXf"
    # at offset 8, which is the one thing apt looks at and gpgv does not.
    printf 'KBXf' > "$keydir/.keybox-magic"
    if head -c 12 "$OUBLIETTE_KEYRING" | tail -c 4 |
        cmp -s - "$keydir/.keybox-magic"; then
        die "the keyring came out as a GnuPG keybox, which apt will not read.
This should not happen now that it is written with --dearmor; if it does, the gpg on
this host is doing something unexpected and the build would otherwise fail later with
NO_PUBKEY."
    fi
    rm -f "$keydir/.keybox-magic"

    # Every fingerprint that arrived.
    local got
    got=$(gpg --no-default-keyring --keyring "$OUBLIETTE_KEYRING" --list-keys \
          --with-colons 2>/dev/null | awk -F: '$1=="fpr"{print $10}' | sort -u)
    [ -n "$got" ] || die "the fetched keys contained no usable key material"

    # Refuse anything not on the pinned list. A key server that served an extra key
    # is exactly the case this is here to catch, so an unexpected one is fatal rather
    # than a warning.
    local unexpected=""
    while IFS= read -r fpr; do
        local known=0 want
        for want in "${TRIXIE_FINGERPRINTS[@]}"; do
            [ "$fpr" = "$want" ] && known=1 && break
        done
        [ "$known" = 1 ] || unexpected="$unexpected $fpr"
    done <<< "$got"
    if [ -n "$unexpected" ]; then
        die "ftp-master.debian.org served a key that is not pinned in this script:$unexpected
Nothing was installed. Either the pinned list in image/build.sh is out of date, or
this is not Debian's key material."
    fi

    # And require that the keyring actually verifies the archive, so a build cannot
    # proceed on a keyring that is pinned but useless.
    #
    # The test is "at least one good signature", which is apt's own rule, rather than
    # gpgv's exit status: gpgv fails if ANY signature is uncheckable, so one extra
    # signature from a future release's key -- which the archive adds unilaterally --
    # would otherwise break every build until this script was updated.
    if [ -s "$probe/InRelease" ]; then
        local good
        good=$(gpgv --keyring "$OUBLIETTE_KEYRING" "$probe/InRelease" 2>&1 |
               grep -c 'Good signature' || true)
        [ "${good:-0}" -ge 1 ] || die "the fetched keys do not verify $OUBLIETTE_SUITE's InRelease"
        say "$good of the archive's signatures verify against the pinned keys"
    fi

    say "archive keys verified against the pinned fingerprints"
    rm -rf "$probe"
}

# A full build needs room for the chroot (~4 GB), the squashfs (~1 GB) and the ISO.
avail=$(df -B1 --output=avail "$(dirname "$OUBLIETTE_OUT")" | tail -1)
need=$((9 * 1024 * 1024 * 1024))
if [ "$avail" -lt "$need" ]; then
    die "need about 9 GiB free under $(dirname "$OUBLIETTE_OUT"), have $((avail / 1024 / 1024 / 1024)) GiB"
fi

# ------------------------------------------------------------------ the package set

# Read packages.list, honoring @groups and OUBLIETTE_SKIP_GROUPS.
read_packages() {
    local skip=",${OUBLIETTE_SKIP_GROUPS},"
    local group="" line
    while IFS= read -r line; do
        line="${line%%#*}"
        line="$(printf '%s' "$line" | tr -d '[:space:]')"
        [ -n "$line" ] || continue
        case "$line" in
            @*)
                group="${line#@}"
                continue
                ;;
        esac
        # Only a package that is actually in a group can be skipped by group.
        #
        # This was an unconditional `case "$skip" in *",$group,"*)`, and `group` starts
        # empty -- so for any line before the first `@group`, the pattern was `*",,"*`,
        # which matches the `,,` that `skip` reduces to when `OUBLIETTE_SKIP_GROUPS` is
        # empty. That is the default, so by default every package listed before the
        # first group was dropped, and setting any group at all brought them back.
        # Measured on a three-line list: with no groups skipped, `ungrouped-package`
        # vanished and only `in-base` was installed.
        #
        # Latent in the file as it stands, whose first `@base` comes before any
        # package -- so nothing is missing from the image today. It is left guarded
        # rather than left alone because the failure is a package silently absent from
        # a bootable image, found at boot rather than at build time, and adding one
        # line at the top of packages.list is all it would take.
        if [ -n "$group" ]; then
            case "$skip" in
                *",$group,"*) continue ;;
            esac
        fi
        printf '%s\n' "$line"
    done < "$HERE/packages.list"
}

mapfile -t PACKAGES < <(read_packages)
[ ${#PACKAGES[@]} -gt 0 ] || die "no packages selected; check OUBLIETTE_SKIP_GROUPS"

# With nothing skipped, every package in the list has to survive the reader.
#
# Checked here, against the real file and the real function, rather than in a test that
# would have to carry its own copy of `read_packages` and so could pass while this one
# rotted. The reader dropped every package listed before the first `@group` whenever
# `OUBLIETTE_SKIP_GROUPS` was empty -- which is the default -- and the symptom would
# have been a package quietly missing from a bootable image, found at boot rather than
# here. The file as it stands has no such line, so this is a guard against the next one.
if [ -z "$OUBLIETTE_SKIP_GROUPS" ]; then
    declared=$(grep -cE '^[[:space:]]*[^#@[:space:]]' "$HERE/packages.list" || true)
    [ "$declared" = "${#PACKAGES[@]}" ] || die \
        "packages.list declares $declared packages but the reader selected \
${#PACKAGES[@]} with no groups skipped; a package is being dropped"
fi

if [ "$OUBLIETTE_FREE_FIRMWARE_ONLY" = "1" ]; then
    # Dropped rather than left to fail: these live only in non-free-firmware, so with
    # that component gone apt would stop with "unable to locate package" and the
    # reason would not be obvious.
    filtered=()
    dropped=()
    for p in "${PACKAGES[@]}"; do
        case "$p" in
            firmware-*) dropped+=("$p") ;;
            *) filtered+=("$p") ;;
        esac
    done
    PACKAGES=("${filtered[@]}")
    warn "OUBLIETTE_FREE_FIRMWARE_ONLY: omitting ${dropped[*]}.
         Expect no WiFi and no display on most GPUs made after about 2015."
fi

if [ "$OUBLIETTE_REUSE_ROOT" = "1" ]; then
    [ -d "$OUBLIETTE_WORK/root/usr" ] || die "OUBLIETTE_REUSE_ROOT=1 but $OUBLIETTE_WORK/root is not a root filesystem.
Run a full build first."
    OUBLIETTE_KEEP_WORK=1
else
    unmount_under_work
    rm -rf "$OUBLIETTE_WORK"
fi
mkdir -p "$OUBLIETTE_WORK" "$OUBLIETTE_OUT"
ensure_keyring

say "building $OUBLIETTE_NAME from Debian $OUBLIETTE_SUITE"
echo "    mirror       $OUBLIETTE_MIRROR"
echo "    components   $COMPONENTS"
echo "    packages     ${#PACKAGES[@]}"
echo "    timestamp    $SOURCE_DATE_EPOCH"

# ------------------------------------------------------------------ our binaries

say "building the oubliette binaries"
# Statically linked against musl so they do not depend on the build host's glibc
# being older than the image's. Nothing here links to C, so no cross C toolchain is
# needed.
( cd "$REPO" && cargo build --release --target "$MUSL_TARGET" \
    -p oubliette-cli -p oubliette-installer )
( cd "$REPO" && cargo build --profile initramfs --target "$MUSL_TARGET" \
    -p oubliette-unlock )

BIN_DIR="$REPO/target/$MUSL_TARGET/release"
UNLOCK_BIN="$REPO/target/$MUSL_TARGET/initramfs/oubliette-unlock"
for b in "$BIN_DIR/oubliette" "$BIN_DIR/oubliette-installer" "$UNLOCK_BIN"; do
    [ -x "$b" ] || die "expected $b to have been built"
done

# ------------------------------------------------------------------ the root filesystem

ROOT="$OUBLIETTE_WORK/root"
mkdir -p "$ROOT"

# Written to a file because it runs inside the chroot, where the build script's
# variables do not exist.
CUSTOMIZE="$OUBLIETTE_WORK/customize.sh"
cat > "$CUSTOMIZE" <<'HOOK'
#!/bin/sh
# Runs inside the chroot, after packages are installed.
set -eu

# The hostname a machine shows while it is being installed from.
echo oubliette > /etc/hostname
printf '127.0.0.1\tlocalhost oubliette\n' > /etc/hosts

# No password on the console shell. The image is read-only and holds no secrets, and
# shipping a password would mean publishing it.
passwd -d root >/dev/null 2>&1 || true

# C.UTF-8 only. Generating every locale adds roughly 200 MB for no benefit to a tool
# that runs once.
if [ -f /etc/locale.gen ]; then
    echo 'C.UTF-8 UTF-8' > /etc/locale.gen
    locale-gen >/dev/null 2>&1 || true
fi
printf 'LANG=C.UTF-8\n' > /etc/default/locale

systemctl enable oubliette-installer.service >/dev/null
systemctl enable oubliette-kiosk.service >/dev/null
systemctl enable NetworkManager.service >/dev/null
systemctl enable systemd-resolved.service >/dev/null
systemctl enable getty@tty2.service >/dev/null
# Inert unless `oubliette.selftest` is on the kernel command line.
systemctl enable oubliette-selftest.service >/dev/null
# Inert unless `oubliette.selftest.install=<disk>` is: it erases that disk, through the
# installer's own API, for tests/image_boot.sh to boot afterwards.
systemctl enable oubliette-selftest-install.service >/dev/null

# systemd-resolved owns resolv.conf; on a read-only root the symlink has to exist
# before boot or name resolution silently does not work.
ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf

# Nothing in a live installer should be updating itself mid-install.
systemctl mask apt-daily.timer apt-daily-upgrade.timer \
    systemd-timesyncd.service >/dev/null 2>&1 || true

# No login prompt on the serial port.
#
# The kernel command line names console=ttyS0 so that a machine where the installer
# does not come up can be diagnosed from outside it. systemd's getty generator reads
# that and helpfully offers a login there too -- and since root has no password, that
# is a root shell over the serial port.
#
# A passwordless shell on Alt+F2 is deliberate and documented: anyone who can press it
# is already holding the machine. A serial port is not the same bargain. On server
# hardware it is commonly wired to a BMC, which is reachable over the network by
# whoever administers the lights-out controller. Output goes out; nothing comes in.
systemctl mask serial-getty@ttyS0.service serial-getty@ttyS1.service \
    >/dev/null 2>&1 || true

if command -v plymouth-set-default-theme >/dev/null; then
    plymouth-set-default-theme spinner >/dev/null 2>&1 || true
fi

# The initramfs must be rebuilt after live-boot is installed, or it has no hook for
# finding the squashfs and the kernel panics on a root that does not exist.
#
# OUBLIETTE_INITRAMFS_IS_CURRENT is set only by the OUBLIETTE_REUSE_ROOT path, where
# live-boot is already in the initramfs and nothing being re-applied reaches it. See
# the comment there for why skipping it is what keeps that path out of /proc.
if [ "${OUBLIETTE_INITRAMFS_IS_CURRENT:-0}" = 1 ]; then
    echo "keeping the existing initramfs"
else
    update-initramfs -u -k all
fi

# Build the linker cache now, and record that /etc is current.
#
# Otherwise systemd-update-done sees /etc/.updated missing or older than /usr and
# runs ldconfig at every boot -- 20 seconds of a progress spinner, measured, before
# the installer can appear. On a read-only live system the result is thrown away
# afterwards, so it is pure waiting. Doing it here is a one-off cost at build time.
ldconfig
touch /etc/.updated /var/.updated

# ldconfig's auxiliary cache is removed, not kept. It records a (device, inode, size,
# ctime) tuple per library so that a later ldconfig can skip files that have not
# changed -- an optimization for a system that runs ldconfig repeatedly, which a
# read-only live image never does. The linker reads /etc/ld.so.cache, which is kept
# and which is byte-identical between builds.
#
# It also has to go for the image to be reproducible at all: those tuples differ
# between two builds of the same tree, and this file was the single remaining
# difference between them once the overlay was being re-applied properly -- 3235 of
# its 28228 bytes, which the compressor then spread over 1.7 MB of the image. The
# older build hid it by never re-running ldconfig on a reused root, so the file was
# inherited unchanged rather than being right.
rm -rf /var/cache/ldconfig

# Shrink what is about to be squashed. apt lists and docs are of no use on a live
# system and are a surprising fraction of the total.
apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc /usr/share/man \
       /usr/share/info /usr/share/locale/??* /usr/share/locale/??_* 2>/dev/null || true
HOOK
chmod +x "$CUSTOMIZE"

if [ "$OUBLIETTE_REUSE_ROOT" = "1" ]; then

say "reusing the existing root filesystem (OUBLIETTE_REUSE_ROOT=1)"

# Reuse exists to skip Debian's bootstrap, which is the slow part. It must not also
# freeze the files this repository owns, which is what it used to do: the overlay, the
# binaries and the customize step all ran as mmdebstrap hooks, so a reused root kept
# whatever the first build had put there. Editing a unit file and rebuilding then
# produced an image that still ran the old one, with nothing saying so.
#
# That is not hypothetical. It is how an image whose units were still named lode-*
# came to be built, booted and measured after the project had been renamed to
# oubliette. The image boot test is what caught it: oubliette-selftest.service never
# ran, because in that root it was still called lode-selftest.service.
#
# So the overlay and the binaries are re-applied below. What copying cannot do is
# notice a file the overlay has stopped providing: a rename leaves the old unit behind
# and its enable symlink with it. Rather than guess at cleaning that up, a changed file
# set is refused outright. One full build is cheap and certain; an image that boots the
# wrong unit is neither.
if [ ! -f "$OVERLAY_MANIFEST" ]; then
    die "no overlay manifest in $OUBLIETTE_WORK, so there is no way to tell which of
this root's files the overlay no longer provides.
Build once without OUBLIETTE_REUSE_ROOT."
fi
overlay_files > "$OUBLIETTE_WORK/overlay.now"
if ! cmp -s "$OVERLAY_MANIFEST" "$OUBLIETTE_WORK/overlay.now"; then
    # `|| true` because `cmp -s` has already established that the files differ, so
    # `diff` is certain to exit 1 -- and under `set -euo pipefail` that non-zero
    # pipeline, in an if *body* rather than a condition, ends the script on this line.
    # The `die` below never ran: the reader got two bare indented lines on stderr, no
    # `error:` header, and never the one sentence that says what to do about it.
    # Reproduced with a two-line fixture under the same flags.
    diff "$OVERLAY_MANIFEST" "$OUBLIETTE_WORK/overlay.now" \
        | sed -n 's/^< /         gone: /p; s/^> /         new:  /p' >&2 || true
    die "the overlay's file list has changed since this root was built (above).
A reused root cannot be corrected for added or removed files.
Build once without OUBLIETTE_REUSE_ROOT."
fi
rm -f "$OUBLIETTE_WORK/overlay.now"

say "re-applying the overlay and the binaries"
cp -a "$HERE/overlay/." "$ROOT/"
install -D -m 0755 "$BIN_DIR/oubliette" "$ROOT/usr/bin/oubliette"
install -D -m 0755 "$BIN_DIR/oubliette-installer" "$ROOT/usr/bin/oubliette-installer"
install -D -m 0755 "$UNLOCK_BIN" "$ROOT/usr/lib/oubliette/oubliette-unlock"

# The customize step again, so an edited unit is actually enabled and the hostname,
# the masks and the locale follow the tree.
#
# One difference from the bootstrap path: the initramfs is left alone. The rebuild
# there exists to pick up live-boot, and a reused root already has it in the
# initramfs; nothing the overlay installs reaches one. Rebuilding it anyway would be
# the one step in this path whose output is not known to be reproducible, since
# initramfs-tools stamps what it generates, so a second build could differ from the
# first for no reason anybody asked for.
say "re-running the customize step"
cp "$CUSTOMIZE" "$ROOT/tmp/customize.sh"
trap 'chroot_fs_down' EXIT
chroot_fs_up
chroot "$ROOT" env OUBLIETTE_INITRAMFS_IS_CURRENT=1 /tmp/customize.sh
chroot_fs_down
trap - EXIT
rm -f "$ROOT/tmp/customize.sh"

else

say "bootstrapping the root filesystem (this is the slow part)"

# Hooks run in the order given. mmdebstrap expands $1 in a hook itself, passing it the
# chroot's path, so the two hooks that use it are single-quoted to reach it unexpanded.
# shellcheck disable=SC2016
HOOKS=(
    --customize-hook="sync-in '$HERE/overlay' /"
    --customize-hook="upload '$BIN_DIR/oubliette' /usr/bin/oubliette"
    --customize-hook="upload '$BIN_DIR/oubliette-installer' /usr/bin/oubliette-installer"
    --customize-hook='mkdir -p "$1/usr/lib/oubliette"'
    --customize-hook="upload '$UNLOCK_BIN' /usr/lib/oubliette/oubliette-unlock"
    --customize-hook='chmod 0755 "$1/usr/bin/oubliette" "$1/usr/bin/oubliette-installer" "$1/usr/lib/oubliette/oubliette-unlock"'
    --customize-hook="copy-in '$CUSTOMIZE' /tmp"
    --customize-hook='chroot "$1" /tmp/customize.sh'
    --customize-hook='rm "$1/tmp/customize.sh"'
)

KEYRING_ARGS=()
if [ -n "$OUBLIETTE_KEYRING" ]; then
    KEYRING_ARGS=(--keyring "$OUBLIETTE_KEYRING")
fi

mmdebstrap \
    "${KEYRING_ARGS[@]}" \
    --variant=important \
    --components="$COMPONENTS" \
    --include="$(IFS=,; echo "${PACKAGES[*]}")" \
    --aptopt='Acquire::Retries "3"' \
    --aptopt='APT::Install-Recommends "false"' \
    --dpkgopt='path-exclude=/usr/share/doc/*' \
    --dpkgopt='path-exclude=/usr/share/man/*' \
    "${HOOKS[@]}" \
    "$OUBLIETTE_SUITE" "$ROOT" "$OUBLIETTE_MIRROR"

fi

# Record which files the overlay owns, for the benefit of a later reused build. After
# both paths, so a root built today can be checked against the overlay tomorrow.
overlay_files > "$OVERLAY_MANIFEST"

# Tell the running system which volume identifier its own medium carries.
#
# The installer must never offer the disk it booted from as a target, and it finds that
# disk in the mount table: live-boot mounts the medium at /run/live/medium and the
# mount names the partition. Under `toram` -- the second entry in the menu below --
# that stops being true. live-boot copies the medium into a tmpfs and then, in
# copy_live_to, unmounts the medium and moves the tmpfs onto the same mountpoint, so
# nothing in the mount table names the stick at all and it was offered like any other
# disk.
#
# The volume id is still written on the stick after that unmount, and it is how
# live-boot found the medium to begin with. So it is recorded here, where it is known,
# for crates/oubliette-cli/src/disks.rs to read. Written after the overlay is applied
# and deliberately not part of it: it is a build-time value, not a file this repository
# can ship, and the overlay manifest above would flag it as drift on every reused
# build. See disks::MEDIUM_VOLID_FILE -- the path is shared and this is the only thing
# that writes it.
say "recording the medium's volume id for the installer to recognize"
mkdir -p "$ROOT/etc/oubliette"
printf '%s\n' "$OUBLIETTE_VOLID" > "$ROOT/etc/oubliette/medium-volid"
if [ "$(cat "$ROOT/etc/oubliette/medium-volid")" != "$OUBLIETTE_VOLID" ]; then
    die "could not record the medium's volume id in $ROOT/etc/oubliette/medium-volid.
Without it the installer cannot recognize the disk it booted from when the menu's
toram entry is used, and would offer that disk as a target."
fi

# The libraries the browser loads by name, which apt cannot be asked for.
#
# libepoxy resolves GL at runtime with dlopen -- libEGL.so.1, libGL.so.1,
# libGLESv2.so.2, libOpenGL.so.0 -- so none of them is a link-time dependency of cog
# or WPE WebKit. apt installed everything those packages declared and left libgles2
# out, which no dependency check could notice: the image was complete by apt's
# reckoning and the browser could not render. On a real machine WPE's renderer
# printed "Couldn't open libGLESv2.so.2" and crashed in a loop, and the DRM platform
# turned the same missing library into a NULL dereference and a SIGSEGV with no
# message at all.
#
# So the finished root filesystem is asked directly, by the name the loader will use,
# rather than by package. ldconfig's own cache is the thing that answers at runtime,
# which is why it is what gets consulted here.
#
# Asked only of a root that has the browser in it. These libraries arrive with the @ui
# group and nothing else needs them, so on `OUBLIETTE_SKIP_GROUPS=ui` -- a build this
# script's own usage text and image/README.md both advertise, for an image with no
# graphical stack and about 400 MB smaller -- all three were legitimately absent and
# this check killed the build, after mmdebstrap had spent minutes bootstrapping a
# multi-gigabyte chroot, with a message blaming apt for a dependency gap on an image
# that deliberately installs no browser. `die` exits before the cleanup at the end of
# this script, so the chroot was left behind too.
#
# Gated on `cog` being in the finished filesystem rather than on the group name, for the
# same reason the check itself reads ldconfig's cache rather than a package list: what
# the root contains is the question, and it is the only form of the gate that is also
# right on the `OUBLIETTE_REUSE_ROOT=1` path, where `PACKAGES` is never handed to apt
# and so says nothing about what the reused root has in it.
if [ -x "$ROOT/usr/bin/cog" ]; then
    say "checking the libraries the browser loads by name"
    chroot "$ROOT" ldconfig
    # Into a file, then grepped: the same pipefail trap as the squashfs check below,
    # the other way round. `grep -q` exiting at a match left ldconfig with SIGPIPE
    # whenever the listing outran the pipe, and a present library was then counted
    # missing.
    chroot "$ROOT" /sbin/ldconfig -p > "$OUBLIETTE_WORK/ldconfig.list" 2> /dev/null || true
    missing_gl=()
    for lib in libEGL.so.1 libGLESv2.so.2 libgbm.so.1; do
        grep -q "	$lib " "$OUBLIETTE_WORK/ldconfig.list" || missing_gl+=("$lib")
    done
    if [ ${#missing_gl[@]} -ne 0 ]; then
        die "the image has no ${missing_gl[*]}, which WPE WebKit loads by name at runtime.
Nothing in packages.list declares a dependency on them -- libepoxy dlopens them -- so
apt will not pull them in on its own. libGLESv2.so.2 comes from libgles2,
libEGL.so.1 from libegl1, libgbm.so.1 from libgbm1."
    fi
else
    say "no browser in this root, so its dlopened libraries are not required"
fi

# What went in, recorded next to the image. Someone auditing a built image should not
# have to unpack it to find out.
say "recording the manifest"
# Architecture is last so that the section stays field 3, which the non-free check
# below and the one in CI both read. It is here because a package URL that does not
# say `arch=all` or `arch=amd64` does not identify a Debian package: both exist under
# the same name and version. scripts/sbom.py turns these four fields into the deb
# half of sbom.cdx.json.
# LC_ALL=C, because this file is copied into the image and so its order is part of the
# image's bytes. glibc's collation ignores `-` and `.`, which is a different order from
# the byte order C gives: under en_US.UTF-8 `init-system-helpers` sorts after
# `initramfs-tools-core`, under C it sorts before. Two builders would produce two
# different images from identical inputs, and check-reproducible.sh could never see it,
# because it builds twice on one machine and so always in one locale.
# shellcheck disable=SC2016  # ${Package} is dpkg-query's own format syntax.
chroot "$ROOT" dpkg-query -W -f='${Package}\t${Version}\t${Section}\t${Architecture}\n' \
    | LC_ALL=C sort > "$OUBLIETTE_OUT/$OUBLIETTE_NAME.packages"
nonfree=$(awk -F'\t' '$3 ~ /non-free/ {print $1"="$2}' "$OUBLIETTE_OUT/$OUBLIETTE_NAME.packages")
if [ -n "$nonfree" ]; then
    # Printed, not just filed. The one place this project is not fully free software
    # is device firmware, and it should be impossible to ship it without noticing.
    warn "this image contains non-free firmware:"
    printf '%s\n' "$nonfree" | sed 's/^/           /' >&2
fi

# The bill of materials describes image/packages.lock, not this file, so that checking
# it needs neither root nor a mirror. That split is only honest if drift is visible:
# Debian's archive moves, so an unpinned build legitimately resolves different versions
# than the last recorded one, and the lock is what review sees. A warning rather than a
# failure, because a build is not wrong for having newer packages -- but nobody should
# have to notice this by diffing four hundred lines by hand.
if [ -r "$REPO/image/packages.lock" ]; then
    recorded=$(grep -v '^#' "$REPO/image/packages.lock" | grep -c '[^[:space:]]' || true)
    # Both sides are re-sorted here, so neither file's on-disk order decides anything
    # and this compares sets of lines. LC_ALL=C anyway, for the reason given where the
    # manifest is written: it keeps the comparison the same comparison on any machine,
    # and keeps it in the one order scripts/sbom.py also writes, so a future change
    # that stops re-sorting one side does not quietly start reporting drift that is
    # only the builder's locale.
    if ! grep -v '^#' "$REPO/image/packages.lock" \
        | grep '[^[:space:]]' \
        | LC_ALL=C sort \
        | diff -q - <(LC_ALL=C sort "$OUBLIETTE_OUT/$OUBLIETTE_NAME.packages") \
            >/dev/null 2>&1
    then
        built=$(grep -c '[^[:space:]]' "$OUBLIETTE_OUT/$OUBLIETTE_NAME.packages" || true)
        warn "image/packages.lock is not what this build installed \
($recorded recorded, $built built)."
        if [ "$OUBLIETTE_FREE_FIRMWARE_ONLY" = "1" ] || [ -n "$OUBLIETTE_SKIP_GROUPS" ]; then
            # Asked for less than a full image, so of course the sets differ, and
            # recording this one would commit a partial package set as though it were
            # what the project ships. Said here rather than left to the reader, because
            # the advice below is wrong for exactly the builds that chose these options.
            warn "this build left packages out on purpose, so do NOT record it:"
            warn "    the lock describes a full build, which this is not."
        else
            warn "the bill of materials still describes the old set. To update both:"
            # With the suite, because sbom.py writes it into the lock's header and
            # otherwise takes its own default -- which is right for a default build
            # and silently wrong for any other.
            warn "    scripts/sbom.py --record $OUBLIETTE_OUT/$OUBLIETTE_NAME.packages \
--suite $OUBLIETTE_SUITE"
        fi
    fi
fi

# Newest by version, in case a package upgrade left two kernels installed.
newest() {
    find "$ROOT/boot" -maxdepth 1 -name "$1" -printf '%f\n' | LC_ALL=C sort -V | tail -1
}
KERNEL="$(newest 'vmlinuz-*')"
INITRD="$(newest 'initrd.img-*')"
if [ -z "$KERNEL" ] || [ -z "$INITRD" ]; then
    die "no kernel was installed into the image"
fi
say "kernel $KERNEL"

# ------------------------------------------------------------------ the squashfs

STAGE="$OUBLIETTE_WORK/stage"
mkdir -p "$STAGE/live" "$STAGE/EFI/BOOT"

say "compressing the root filesystem ($OUBLIETTE_COMPRESSION -$OUBLIETTE_COMPRESSION_LEVEL)"
# The kernel and initramfs are left out: both are copied alongside the squashfs just
# below, because the bootloader has to read them before any of this is mounted, so a
# second copy inside it is dead weight. /boot's other two files, config-* and
# System.map-*, stay; they come to 277 KiB and excluding them would be churn.
#
# -wildcards is load-bearing and its absence is silent. Without it mksquashfs treats
# `boot/vmlinuz-*` as a literal pathname, matches nothing, excludes nothing, and says
# nothing -- which is how this build shipped the kernel and the initramfs twice for as
# long as it has existed: 96.5 MB of the 690 MB image, and the initramfs does not
# compress, so nearly all of it was real. The assertion below is there because the
# failure is invisible: the image still boots, it is just 14% larger than it says.
mksquashfs "$ROOT" "$STAGE/live/filesystem.squashfs" \
    -comp "$OUBLIETTE_COMPRESSION" -Xcompression-level "$OUBLIETTE_COMPRESSION_LEVEL" \
    -b 1M -no-recovery -noappend -quiet \
    -wildcards -e boot/vmlinuz-\* boot/initrd.img-\*

# Measured, not assumed. unsquashfs ships with mksquashfs, so this costs a metadata
# read and nothing else. Listed into a file and grepped there, not piped: `grep -q`
# exits at its first match, unsquashfs then dies of SIGPIPE writing the rest of a
# listing of hundreds of thousands of names, and under pipefail the pipeline's status
# is 141 -- so the `if` was false in exactly the case it exists to catch, and the
# guard could never fire.
unsquashfs -l "$STAGE/live/filesystem.squashfs" > "$OUBLIETTE_WORK/squashfs.list" 2>/dev/null ||
    die "unsquashfs could not list $STAGE/live/filesystem.squashfs"
if grep -qE 'boot/(vmlinuz|initrd\.img)-' "$OUBLIETTE_WORK/squashfs.list"; then
    die "the squashfs still contains the kernel or the initramfs, so the exclusion
above is not working and the image would carry both twice. Check that -wildcards
precedes -e."
fi

cp "$ROOT/boot/$KERNEL" "$STAGE/live/vmlinuz"
cp "$ROOT/boot/$INITRD" "$STAGE/live/initrd.img"
cp "$OUBLIETTE_OUT/$OUBLIETTE_NAME.packages" "$STAGE/packages.txt"

# ------------------------------------------------------------------ the boot chain

# `boot=live` hands over to live-boot, which finds the medium by its volume id.
# `quiet splash` is what plymouth watches for. `toram` is offered rather than default:
# it needs as much RAM as the squashfs is large, but it frees the USB port and makes
# everything afterwards fast.
#
# The two `console=` parameters are there for diagnosis. If the installer does not
# come up on an unfamiliar machine, a serial log is often the only thing that can be
# captured from outside it, and on hardware with no serial port the parameter is
# simply inert. The order matters: the last `console=` becomes /dev/console, so tty0
# is named last to keep the screen as the system console on real hardware.
#
# This is output only: the customize hook masks serial-getty, because systemd would
# otherwise read console=ttyS0 and offer a login there, and root has no password.
CMDLINE="boot=live components quiet splash console=ttyS0,115200 console=tty0"

say "generating the boot menu"
cat > "$STAGE/EFI/BOOT/grub.cfg" <<EOF
# The installer image's own boot menu. Generated by image/build.sh.
set default=0
set timeout=5
set gfxmode=auto
terminal_output console

insmod all_video
insmod gzio
insmod part_gpt
insmod part_msdos
insmod iso9660

# The image's own ISO9660 filesystem, found by its volume id, so that the paths below
# do not depend on where GRUB was started from. Through El Torito -- a disc, or
# firmware that reads El Torito on a USB disk, as OVMF does -- GRUB's root is that
# filesystem already. Started from the appended ESP instead -- firmware that boots the
# stick as a hard disk only, a boot entry that names the partition, a boot picker --
# it is the ESP, which holds this file and BOOTX64.EFI and nothing else, and every
# entry stopped at "file /live/vmlinuz not found". Measured under OVMF with El Torito
# switched off on a copy of the image.
search --no-floppy --set=root --label $OUBLIETTE_VOLID

menuentry "Install with oubliette" {
    linux /live/vmlinuz $CMDLINE
    initrd /live/initrd.img
}

menuentry "Install with oubliette (copy to RAM first)" {
    linux /live/vmlinuz $CMDLINE toram
    initrd /live/initrd.img
}

menuentry "Install with oubliette (no graphics)" {
    # For a machine whose GPU has no kernel driver, or where the screen stays black.
    # systemd.mask= rather than a different target, so the server still runs and the
    # console says how to reach it.
    linux /live/vmlinuz $CMDLINE systemd.mask=oubliette-kiosk.service nomodeset
    initrd /live/initrd.img
}

menuentry "Leave the installer: boot the next device" {
    # Hand back to the firmware, which goes on to the next entry in its boot order --
    # usually the internal disk. This used to set root to (hd0) and chainload Windows'
    # boot manager from it, which could not work: (hd0) is a whole disk, where GRUB
    # finds no filesystem on a GPT disk, and under OVMF it was this stick anyway. On a
    # machine without Windows the path named nothing at all.
    exit
}
EOF

say "building BOOTX64.EFI from GRUB's modules"
# Compiled here from the modules in grub-efi-amd64-bin rather than copied from
# anywhere prebuilt, which is the same rule the provisioning path follows.
# The list the preflight checked and proved grub-mkimage can link, so a module this
# host does not have has already been reported by name rather than arriving here.
grub-mkimage \
    -O x86_64-efi \
    -p /EFI/BOOT \
    -o "$STAGE/EFI/BOOT/BOOTX64.EFI" \
    "${GRUB_MODULES_FINAL[@]}"

# ------------------------------------------------- normalizing the staging dates

# xorriso applies SOURCE_DATE_EPOCH to the volume dates, but each file's ISO9660
# directory record carries that file's own mtime, and every file in the staging tree
# was generated by this script moments ago. Without this, those records hold the wall
# clock at the instant the build reached each file, and two builds differ by exactly
# the seconds between them -- which is what scripts/check-reproducible.sh measured,
# across four regions of the two ISO9660 directory trees.
#
# mcopy needs no help here (it overrides the source mtime with SOURCE_DATE_EPOCH),
# so this is only about the ISO. It still runs before the ESP is built rather than
# just before xorriso, because the ESP's contents come out of the same tree and
# there is no reason for the two to disagree about a file's date.
say "normalizing staging timestamps"
find "$STAGE" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +

# The EFI system partition, as a FAT image appended to the ISO. This is what makes
# the result bootable both as a CD and as a USB stick written with dd: firmware that
# boots the stick as a disk finds it as an MBR partition of the EFI type, and firmware
# that reads El Torito boots the same BOOTX64.EFI from the ISO9660 tree. It is an MBR
# entry and not a GPT one, deliberately: the installer tells its own medium from a
# stick that has since been provisioned by the GPT header the provisioned one has and
# the medium does not. The grub.cfg above finds the ISO9660 filesystem by its volume
# id, so either way in reaches the kernel.
say "building the EFI system partition"
ESP="$OUBLIETTE_WORK/esp.img"
# FAT32, and at least 48 MiB.
#
# The size is not cosmetic. FAT32 needs more than 65524 clusters to be valid at all,
# which at 512-byte sectors is about 33 MiB, and mkfs.vfat refuses anything smaller
# with "attempting to create a too small or a too large filesystem" -- a message that
# does not mention clusters and sends you looking in the wrong place. FAT16 would fit
# in less, but the UEFI specification names FAT32 for the EFI system partition, and
# the few megabytes saved are not worth depending on firmware being lenient.
esp_content_mib=$(( $(du -sm "$STAGE/EFI" | cut -f1) + 8 ))
esp_mib=48
[ "$esp_content_mib" -gt "$esp_mib" ] && esp_mib="$esp_content_mib"
rm -f "$ESP"
# mkfs.vfat does not read SOURCE_DATE_EPOCH, and gets the date in twice. Both of
# these were found by scripts/check-reproducible.sh rather than reasoned about in
# advance, and each is one line here for a reason worth keeping written down.
#
# -i pins the FAT32 volume serial. Without it mkfs.vfat derives one from the clock
# per run, and writes it to both the boot sector and its backup copy.
#
# There is deliberately no -n, so this filesystem carries no volume label. Asking for
# one makes mkfs.vfat add a label entry to the root directory stamped with the wall
# clock, and nothing can pin that: no option sets it, SOURCE_DATE_EPOCH is not read,
# and an mlabel afterwards does exactly the same thing. Those were the last two bytes
# standing between two builds and an identical digest. Nothing looks this partition
# up by name -- the firmware finds it by its GPT type GUID, and live-boot finds the
# medium by the ISO9660 volume id -- so the label was costing reproducibility and
# buying nothing. The ESP that `oubliette provision` writes to a real stick does keep
# its label: that one is created on a device at install time, where there is no build
# to reproduce.
esp_serial=$(printf '%08x' $(( SOURCE_DATE_EPOCH & 0xffffffff )))
mkfs.vfat -C -F 32 -i "$esp_serial" "$ESP" $(( esp_mib * 1024 )) >/dev/null
mmd -i "$ESP" ::/EFI ::/EFI/BOOT
mcopy -o -i "$ESP" "$STAGE/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -o -i "$ESP" "$STAGE/EFI/BOOT/grub.cfg" ::/EFI/BOOT/grub.cfg

# ------------------------------------------------------------------ the image

ISO="$OUBLIETTE_OUT/$OUBLIETTE_NAME.iso"
say "assembling $ISO"
rm -f "$ISO"
# Its output goes to a log and its exit status is checked, rather than being piped
# straight into `grep -v`.
#
# The pipeline used to end in `| grep -vE '...' || true`. The `|| true` is needed
# because `grep -v` exits 1 when it filters everything out, which is the normal case --
# but under `set -o pipefail` it was also swallowing xorriso's own exit status, so a
# failed xorriso reported a successful build. The only thing standing behind it was
# `[ -s "$ISO" ]`, which catches a missing or empty file and not a half-written one.
# And on the path where it mattered most the `grep -v` threw away every xorriso
# diagnostic, so the one build that needed its error output was the one that printed
# none.
xorriso_log="$OUBLIETTE_WORK/xorriso.log"
if ! xorriso -as mkisofs \
    -iso-level 3 \
    -volid "$OUBLIETTE_VOLID" \
    -full-iso9660-filenames \
    -rational-rock \
    -partition_offset 16 \
    -append_partition 2 0xef "$ESP" \
    -eltorito-alt-boot \
    -e --interval:appended_partition_2:all:: \
    -no-emul-boot \
    -isohybrid-gpt-basdat \
    -o "$ISO" \
    "$STAGE" > "$xorriso_log" 2>&1; then
    # Everything, unfiltered: this is the case the filter was hiding.
    cat "$xorriso_log" >&2
    die "xorriso failed to assemble the image"
fi
grep -vE '^(xorriso|libisofs|libisoburn|Drive|Media|Added|xorriso :)' "$xorriso_log" || true

[ -s "$ISO" ] || die "xorriso produced no image"

# Named as the file beside it, not by the path it was built at. `sha256sum -c` opens the
# name the line carries, and an absolute one -- $OUBLIETTE_OUT defaults to the checkout's
# out/ -- failed for anyone who checked a copy: every macOS check INSTALLING.md describes,
# since the image cannot be built there, the workflow's uploaded checksum, and this one
# once the image had moved. Relative to the directory both files are in, the check works
# wherever the pair goes, run from that directory.
(cd "$OUBLIETTE_OUT" && sha256sum "$OUBLIETTE_NAME.iso") | tee "$ISO.sha256"

if [ "$OUBLIETTE_KEEP_WORK" != "1" ]; then
    say "cleaning up the build tree (OUBLIETTE_KEEP_WORK=1 to keep it)"
    unmount_under_work
    rm -rf "$OUBLIETTE_WORK"
fi

size=$(stat -c %s "$ISO")
say "done: $ISO ($((size / 1024 / 1024)) MiB)"
cat <<EOF

Write it to a USB stick:

    sudo dd if=$ISO of=/dev/sdX bs=4M status=progress conv=fsync

or open it with balenaEtcher. Then boot the machine from that stick; the installer
comes up on its own.

To try it without hardware:

    ./tests/image_boot.sh
EOF
