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
#   sudo ./image/build.sh                       # build out/oubliette-installer.iso
#   sudo OUBLIETTE_FREE_FIRMWARE_ONLY=1 ./image/build.sh    # omit non-free firmware
#   sudo OUBLIETTE_SKIP_GROUPS=ui ./image/build.sh   # no graphical stack, ~400 MB smaller
#   sudo OUBLIETTE_MIRROR=http://snapshot.debian.org/archive/debian/20261001T000000Z \
#        ./image/build.sh                       # pin to an archive snapshot

set -euo pipefail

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
: "${OUBLIETTE_KEEP_WORK:=0}"
# Skip the bootstrap and reuse an existing chroot. For iterating on the parts after
# it -- the squashfs, the boot menu, the ESP, the image -- without re-downloading
# every package. It implies OUBLIETTE_KEEP_WORK.
: "${OUBLIETTE_REUSE_ROOT:=0}"
# zstd at level 19: about 15% smaller than xz here and several times faster to
# decompress, which matters because every file read on a live system goes through it.
: "${OUBLIETTE_COMPRESSION:=zstd}"
: "${OUBLIETTE_COMPRESSION_LEVEL:=19}"

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(cd "$REPO" && git log -1 --format=%ct 2>/dev/null || echo 0)"
fi
export SOURCE_DATE_EPOCH

COMPONENTS="main,non-free-firmware"
if [ "$OUBLIETTE_FREE_FIRMWARE_ONLY" = "1" ]; then
    COMPONENTS="main"
fi

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m warning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m error:\033[0m %s\n' "$*" >&2; exit 1; }

# ------------------------------------------------------------------ preflight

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
    cat "$keydir"/*.asc | gpg --no-default-keyring --keyring "$OUBLIETTE_KEYRING" \
        --quiet --import 2>/dev/null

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
        case "$skip" in
            *",$group,"*) continue ;;
        esac
        printf '%s\n' "$line"
    done < "$HERE/packages.list"
}

mapfile -t PACKAGES < <(read_packages)
[ ${#PACKAGES[@]} -gt 0 ] || die "no packages selected; check OUBLIETTE_SKIP_GROUPS"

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
( cd "$REPO" && cargo build --release --target x86_64-unknown-linux-musl \
    -p oubliette-cli -p oubliette-installer )
( cd "$REPO" && cargo build --profile initramfs --target x86_64-unknown-linux-musl \
    -p oubliette-unlock )

BIN_DIR="$REPO/target/x86_64-unknown-linux-musl/release"
UNLOCK_BIN="$REPO/target/x86_64-unknown-linux-musl/initramfs/oubliette-unlock"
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
update-initramfs -u -k all

# Build the linker cache now, and record that /etc is current.
#
# Otherwise systemd-update-done sees /etc/.updated missing or older than /usr and
# runs ldconfig at every boot -- 20 seconds of a progress spinner, measured, before
# the installer can appear. On a read-only live system the result is thrown away
# afterwards, so it is pure waiting. Doing it here is a one-off cost at build time.
ldconfig
touch /etc/.updated /var/.updated

# Shrink what is about to be squashed. apt lists and docs are of no use on a live
# system and are a surprising fraction of the total.
apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc /usr/share/man \
       /usr/share/info /usr/share/locale/??* /usr/share/locale/??_* 2>/dev/null || true
HOOK
chmod +x "$CUSTOMIZE"

if [ "$OUBLIETTE_REUSE_ROOT" = "1" ]; then

say "reusing the existing root filesystem (OUBLIETTE_REUSE_ROOT=1)"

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
    --customize-hook="upload '$REPO/boot/initramfs/oubliette-askpass' /usr/lib/oubliette/oubliette-askpass"
    --customize-hook='chmod 0755 "$1/usr/bin/oubliette" "$1/usr/bin/oubliette-installer" "$1/usr/lib/oubliette/oubliette-unlock" "$1/usr/lib/oubliette/oubliette-askpass"'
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

# What went in, recorded next to the image. Someone auditing a built image should not
# have to unpack it to find out.
say "recording the manifest"
# shellcheck disable=SC2016  # ${Package} is dpkg-query's own format syntax.
chroot "$ROOT" dpkg-query -W -f='${Package}\t${Version}\t${Section}\n' \
    | sort > "$OUBLIETTE_OUT/$OUBLIETTE_NAME.packages"
nonfree=$(awk -F'\t' '$3 ~ /non-free/ {print $1"="$2}' "$OUBLIETTE_OUT/$OUBLIETTE_NAME.packages")
if [ -n "$nonfree" ]; then
    # Printed, not just filed. The one place this project is not fully free software
    # is device firmware, and it should be impossible to ship it without noticing.
    warn "this image contains non-free firmware:"
    printf '%s\n' "$nonfree" | sed 's/^/           /' >&2
fi

# Newest by version, in case a package upgrade left two kernels installed.
newest() {
    find "$ROOT/boot" -maxdepth 1 -name "$1" -printf '%f\n' | sort -V | tail -1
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
# /boot is excluded: the kernel and initramfs are copied out alongside the squashfs
# because the bootloader has to read them before any of this is mounted, so a copy
# inside it would be dead weight.
mksquashfs "$ROOT" "$STAGE/live/filesystem.squashfs" \
    -comp "$OUBLIETTE_COMPRESSION" -Xcompression-level "$OUBLIETTE_COMPRESSION_LEVEL" \
    -b 1M -no-recovery -noappend -quiet \
    -e boot/vmlinuz-\* boot/initrd.img-\*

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
insmod iso9660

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

menuentry "Boot from the first hard disk" {
    insmod chain
    set root=(hd0)
    chainloader /EFI/Microsoft/Boot/bootmgfw.efi
}
EOF

say "building BOOTX64.EFI from GRUB's modules"
# Compiled here from the modules in grub-efi-amd64-bin rather than copied from
# anywhere prebuilt, which is the same rule the provisioning path follows.
grub-mkimage \
    -O x86_64-efi \
    -p /EFI/BOOT \
    -o "$STAGE/EFI/BOOT/BOOTX64.EFI" \
    part_gpt part_msdos fat iso9660 normal linux linux16 chain configfile \
    search search_fs_uuid search_fs_file search_label test echo \
    all_video video video_fb gfxterm gfxmenu gzio efi_gop efi_uga \
    loadenv minicmd reboot halt ls cat help boot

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
# the result bootable both as a CD and as a USB stick written with dd: the firmware
# finds a real ESP in the GPT rather than having to understand El Torito.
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
xorriso -as mkisofs \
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
    "$STAGE" 2>&1 | grep -vE '^(xorriso|libisofs|libisoburn|Drive|Media|Added|xorriso :)' || true

[ -s "$ISO" ] || die "xorriso produced no image"

sha256sum "$ISO" | tee "$ISO.sha256"

if [ "$OUBLIETTE_KEEP_WORK" != "1" ]; then
    say "cleaning up the build tree (OUBLIETTE_KEEP_WORK=1 to keep it)"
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
