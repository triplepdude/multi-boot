#!/bin/sh
# Boot a provisioned stick under real UEFI firmware and check the chain works.
#
# This closes what was the project's biggest untested claim. Everything else is checked
# by unit tests, GRUB's own config parser and loop-device integration tests, none of
# which answer the only question that matters: does a machine boot it.
#
# What the chain has to do, and what this asserts at each step:
#   1. firmware finds /EFI/BOOT/BOOTX64.EFI            -> "GNU GRUB" appears
#   2. GRUB finds and loads its own grub.cfg           -> our menu entry appears
#   3. GRUB locates the payload partition by UUID      -> no "not found" for the image
#   4. GRUB loopback-mounts the unmodified ISO         -> ...
#   5. GRUB sources the image's own loopback.cfg       -> the ISO's OWN entry appears
#   6. $esp still names the ESP after $root is repointed -> the unlock archive is found
#
# Step 5 is the one worth having. The entry title comes from inside the ISO, so seeing
# it proves the loopback hand-off worked -- and that hand-off is the whole mechanism
# this design rests on, in place of any image patching or initramfs injection.
#
# The test ISO carries a stub kernel, so booting past step 5 is not expected; the chain
# up to and including sourcing the distro's own config is what is being verified.
#
# Needs root, qemu-system-x86_64 and OVMF. Skips otherwise unless OUBLIETTE_REQUIRE_QEMU=1.
#
# # Stages
#
# The work falls into three parts with different needs, and OUBLIETTE_QEMU_BOOT_STAGE
# runs one of them alone:
#
#   iso         build the live-boot-shaped test image, to OUBLIETTE_QEMU_BOOT_ISO.
#               Needs xorriso and nothing else.
#   provision   catalog that image and provision a stick around it, left at
#               OUBLIETTE_QEMU_BOOT_STICK. Needs root, device-mapper and the tools
#               provisioning shells out to -- and no firmware, no QEMU.
#   boot        boot OUBLIETTE_QEMU_BOOT_STICK under the firmware and check it.
#               Needs qemu-system-x86_64 and OVMF, and no root.
#
# Unset, all three run here in one go, which is what the workflow does. The split
# exists for tests/dm_in_vm.sh, on a host with no device-mapper: it builds the image
# here, provisions inside a machine that has device-mapper, and boots the result back
# here -- so the one check that harness could not recover, because booting a stick
# inside the machine would be QEMU inside QEMU with no hardware virtualization under
# either, now runs with the firmware where the firmware is.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUBLIETTE="${OUBLIETTE:-$ROOT/target/debug/oubliette}"
UNLOCK="${UNLOCK:-$ROOT/target/x86_64-unknown-linux-musl/initramfs/oubliette-unlock}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"

STAGE="${OUBLIETTE_QEMU_BOOT_STAGE:-all}"
TEST_ISO="${OUBLIETTE_QEMU_BOOT_ISO-}"
STICK="${OUBLIETTE_QEMU_BOOT_STICK-}"
# How long the firmware gets to show GRUB and GRUB to reach the image's own config.
# Sixty seconds covers it under TCG on the machines this has run on; a slower one can
# ask for more rather than fail on the clock.
BOOT_TIMEOUT="${OUBLIETTE_QEMU_BOOT_TIMEOUT:-60}"

# Usage errors, before anything is probed: a stage this script does not have, a stage
# without the path it works on, a timeout that is not a number.
case "$STAGE" in
    all | iso | provision | boot) ;;
    *)
        echo "FAIL: OUBLIETTE_QEMU_BOOT_STAGE must be iso, provision or boot, or unset for all three, not '$STAGE'" >&2
        exit 2
        ;;
esac
case "$BOOT_TIMEOUT" in
    *[!0-9]* | '')
        echo "FAIL: OUBLIETTE_QEMU_BOOT_TIMEOUT must be a whole number of seconds, not '$BOOT_TIMEOUT'" >&2
        exit 2
        ;;
esac
case "$STAGE" in
    iso)
        [ -n "$TEST_ISO" ] || {
            echo "FAIL: the iso stage needs OUBLIETTE_QEMU_BOOT_ISO, where to write the image" >&2
            exit 2
        }
        ;;
    provision)
        { [ -n "$TEST_ISO" ] && [ -n "$STICK" ]; } || {
            echo "FAIL: the provision stage needs OUBLIETTE_QEMU_BOOT_ISO, the image to catalog, and OUBLIETTE_QEMU_BOOT_STICK, where to leave the stick" >&2
            exit 2
        }
        [ -r "$TEST_ISO" ] || {
            echo "FAIL: OUBLIETTE_QEMU_BOOT_ISO=$TEST_ISO is not readable" >&2
            exit 2
        }
        ;;
    boot)
        [ -n "$STICK" ] || {
            echo "FAIL: the boot stage needs OUBLIETTE_QEMU_BOOT_STICK, the stick to boot" >&2
            exit 2
        }
        [ -r "$STICK" ] || {
            echo "FAIL: OUBLIETTE_QEMU_BOOT_STICK=$STICK is not readable" >&2
            exit 2
        }
        ;;
esac

require() {
    if [ "${OUBLIETTE_REQUIRE_QEMU:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_QEMU=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

# What each stage needs, and nothing a stage does not: the boot stage runs where there
# is no root and no device-mapper, the provision stage where there is no firmware.
# mtype is on the list now; it always was used, under the mtools package the others
# come from.
case "$STAGE" in
    all) needs_root=yes; tools="qemu-system-x86_64 xorriso losetup sgdisk mkfs.vfat mkfs.exfat mkfs.ext4 cryptsetup blkid grub-mkimage mcopy mmd mtype partprobe" ;;
    iso) needs_root=no; tools="xorriso" ;;
    provision) needs_root=yes; tools="losetup sgdisk mkfs.vfat mkfs.exfat mkfs.ext4 cryptsetup blkid grub-mkimage mcopy mmd mtype partprobe" ;;
    boot) needs_root=no; tools="qemu-system-x86_64" ;;
esac
if [ "$needs_root" = yes ]; then
    [ "$(id -u)" = "0" ] || require "not root"
fi
for t in $tools; do
    command -v "$t" >/dev/null 2>&1 || require "$t is not installed"
done

if [ "$STAGE" = all ] || [ "$STAGE" = provision ]; then
    # Provisioning creates a filesystem inside every container, which can only be
    # written through the device-mapper mapping. A container usually cannot, so this is
    # a skip like the others rather than a failure. The same question provisioning
    # itself asks: see tests/lib-device-mapper.sh.
    # shellcheck source=tests/lib-device-mapper.sh
    . "$ROOT/tests/lib-device-mapper.sh"
    if ! device_mapper_usable; then
        require "device-mapper is not usable: $(device_mapper_reason)"
    fi
    [ -x "$OUBLIETTE" ] || require "$OUBLIETTE is not built (cargo build -p oubliette-cli)"
    # Passed explicitly below rather than left to be found relative to the working
    # directory, because the boot chain now refuses to write persistence entries
    # without it.
    [ -x "$UNLOCK" ] || require "$UNLOCK is not built (cargo build -p oubliette-unlock --profile initramfs --target x86_64-unknown-linux-musl)"
fi
if [ "$STAGE" = all ] || [ "$STAGE" = boot ]; then
    [ -r "$OVMF_CODE" ] || require "$OVMF_CODE is not readable (install ovmf)"
    [ -r "$OVMF_VARS" ] || require "$OVMF_VARS is not readable (install ovmf)"
fi

WORK=$(mktemp -d)
LOOP=""
cleanup() {
    if [ -n "$LOOP" ]; then
        losetup -d "$LOOP" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

checks=0
ok() {
    checks=$((checks + 1))
    echo "ok - $1"
}
fail() {
    echo "FAIL: $1" >&2
    [ -f "$WORK/qemu.log" ] && {
        echo "--- serial console ---" >&2
        sed -e 's/\x1b\[[0-9;]*[A-Za-z]//g' "$WORK/qemu.log" | tr -s ' ' >&2
    }
    exit 1
}

MIB=$((1024 * 1024))

# --- the test image ---------------------------------------------------------------
# Skipped in the provision stage, which is handed one; written where the iso stage is
# told to put it. The heredocs below stay at the margin: a heredoc body is the file's
# text, not this script's, and its terminator must start the line.
if [ "$STAGE" = provision ]; then
    skip_iso=yes
else
    skip_iso=no
    [ -n "$TEST_ISO" ] || TEST_ISO="$WORK/test.iso"
fi
if [ "$skip_iso" = no ]; then
# A live-boot-shaped ISO that ships its own loopback.cfg, the way grml's does.
#
# It was casper-shaped, like Ubuntu's, until casper entries stopped handing off to the
# image's loopback.cfg: Ubuntu's passes iso-scan/filename=, which casper cannot resolve
# on the exFAT payload, so the generator now writes casper's entry itself (see the
# casper arm of `cmdline` in crates/oubliette-boot). The hand-off this test exists to
# watch is still how every other family's plain entry boots, so it is watched with one.
mkdir -p "$WORK/tree/live" "$WORK/tree/boot/grub" "$WORK/tree/EFI/BOOT"
echo stub > "$WORK/tree/live/vmlinuz"
echo stub > "$WORK/tree/live/initrd.img"
echo stub > "$WORK/tree/live/filesystem.squashfs"
cat > "$WORK/tree/boot/grub/loopback.cfg" <<'CFG'
menuentry "OUBLIETTE-LOOPBACK-REACHED" {
    linux /live/vmlinuz boot=live findiso=${iso_path} quiet
    initrd /live/initrd.img
}
CFG
dd if=/dev/zero of="$WORK/tree/EFI/BOOT/BOOTX64.EFI" bs=1k count=32 status=none
xorriso -as mkisofs -quiet -V "Oubliette Test Image" -o "$TEST_ISO" "$WORK/tree" 2>/dev/null ||
    fail "could not build the test ISO"
ok "built a live-boot-shaped test ISO carrying its own loopback.cfg"
if [ "$STAGE" = iso ]; then
    echo
    echo "$checks checks passed: the test image is at $TEST_ISO"
    exit 0
fi
fi

# --- the stick --------------------------------------------------------------------
if [ "$STAGE" = boot ]; then
    skip_stick=yes
else
    skip_stick=no
fi
if [ "$skip_stick" = no ]; then
cat > "$WORK/recipe.toml" <<EOF
format_version = 1
name = "qemu-boot"
vault_slots = 8

[layout]
device_bytes = $((1024 * MIB))
esp_bytes = $((64 * MIB))
legacy_bios = false
alignment = $((4 * MIB))

[kdf]
m_cost_kib = 16384
t_cost = 2
p_cost = 1

[[container]]
name = "work"
bytes = $((64 * MIB))
slot = 0
role = "normal"
EOF
printf 'work-passphrase\n' > "$WORK/pw.txt"

"$OUBLIETTE" catalog-add --recipe "$WORK/recipe.toml" --iso "$TEST_ISO" \
    --name test.iso > "$WORK/catalog.log" 2>&1 ||
    { cat "$WORK/catalog.log" >&2; fail "catalog-add failed"; }
grep -q "LiveBoot" "$WORK/catalog.log" || fail "the image was not identified as live-boot"
grep -q "own loopback:   true" "$WORK/catalog.log" ||
    fail "its own loopback.cfg was not detected"
ok "cataloged the image as live-boot with its own loopback.cfg"

truncate -s $((1024 * MIB)) "$WORK/stick.img"
LOOP=$(losetup -fP --show "$WORK/stick.img")
"$OUBLIETTE" provision --recipe "$WORK/recipe.toml" --device "$LOOP" --yes \
    --passphrase-file "$WORK/pw.txt" --unlock-helper "$UNLOCK" \
    > "$WORK/provision.log" 2>&1 ||
    { cat "$WORK/provision.log" >&2; fail "provisioning failed"; }
ok "provisioned the stick"

partprobe "$LOOP" 2>/dev/null || true
i=0
while [ ! -b "${LOOP}p2" ] && [ "$i" -lt 50 ]; do
    i=$((i + 1))
    sleep 0.2
done
[ -b "${LOOP}p2" ] || fail "the payload partition node never appeared"

# The payload is exFAT and mtools cannot write exFAT, which is the open gap that stops
# `oubliette` copying images itself. For this test, reformat it as FAT32 so the image
# can be placed, then reinstall the boot chain so grub.cfg carries the new UUID.
mkfs.vfat -F32 -n OUBL-DATA "${LOOP}p2" >/dev/null 2>&1 || fail "could not format the payload"
MTOOLS_SKIP_CHECK=1 mmd -i "${LOOP}p2" ::/isos 2>/dev/null || true
MTOOLS_SKIP_CHECK=1 mcopy -o -i "${LOOP}p2" "$TEST_ISO" ::/isos/test.iso 2>/dev/null ||
    fail "could not copy the image onto the payload"
"$OUBLIETTE" boot-install --recipe "$WORK/recipe.toml" --device "$LOOP" \
    --unlock-helper "$UNLOCK" > "$WORK/bootinstall.log" 2>&1 ||
    { cat "$WORK/bootinstall.log" >&2; fail "boot-install failed"; }
ok "placed the image and reinstalled the boot chain"

# Step 6. The persistence entries load the unlock archive from `($esp)`, a variable the
# generated config sets from $root at parse time because that is the only moment $root
# names the partition grub.cfg was read from -- a few lines later it is repointed at the
# payload, and `initrd` resolves a bare path against whatever $root is then. Whether
# that capture actually works is a question about real GRUB, not about the generator:
# `configfile` was already found to reset $prefix in its new environment context, which
# is the same class of surprise.
#
# Checked by appending a probe to the installed config rather than by selecting a
# persistence entry from the menu, which would mean driving GRUB's cursor over a serial
# line and depending on how many entries precede it. The probe runs at parse time, in
# exactly the state the persistence entries see: after `set esp=$root`, and after $root
# has been repointed. `set esp` itself is the generator's own line, unmodified.
MTOOLS_SKIP_CHECK=1 mtype -i "${LOOP}p1" ::/EFI/oubliette/grub.cfg > "$WORK/grub.cfg" \
    2>/dev/null || fail "could not read grub.cfg back off the ESP"
# shellcheck disable=SC2016  # matching the literal text GRUB will read.
grep -q '^set esp=\$root' "$WORK/grub.cfg" ||
    fail "the generated config does not capture the ESP into \$esp"
cat >> "$WORK/grub.cfg" <<'PROBE'

# Appended by tests/qemu_boot.sh. Not part of the generated config.
echo "OUBLIETTE-ESP-IS [$esp] ROOT-IS [$root]"
if [ -f ($esp)/EFI/oubliette/oubliette.img ]; then
    echo "OUBLIETTE-ARCHIVE-FOUND"
else
    echo "OUBLIETTE-ARCHIVE-NOT-FOUND"
fi
if [ -e ($payload)/isos/test.iso ]; then
    echo "OUBLIETTE-E-SEES-THE-IMAGE"
fi
if [ ! -e ($payload)/isos/sha256sums ]; then
    echo "OUBLIETTE-E-MISSES-THE-LIST"
fi
PROBE
MTOOLS_SKIP_CHECK=1 mcopy -o -i "${LOOP}p1" "$WORK/grub.cfg" ::/EFI/oubliette/grub.cfg \
    2>/dev/null || fail "could not write the probe back to the ESP"

losetup -d "$LOOP"
LOOP=""

if [ "$STAGE" = provision ]; then
    mv "$WORK/stick.img" "$STICK" || fail "could not leave the stick at $STICK"
    ok "left the provisioned stick at $STICK for the boot stage"
    echo
    echo "$checks checks passed: the stick is provisioned and waits to be booted"
    exit 0
fi
STICK="$WORK/stick.img"
fi

# --- the boot ---------------------------------------------------------------------
cp "$OVMF_VARS" "$WORK/vars.fd"
timeout "$BOOT_TIMEOUT" qemu-system-x86_64 \
    -machine q35 -m 1024 -nographic -no-reboot \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,unit=1,file=$WORK/vars.fd" \
    -drive "format=raw,file=$STICK,if=none,id=usbstick" \
    -device qemu-xhci -device usb-storage,drive=usbstick \
    -serial mon:stdio > "$WORK/qemu.log" 2>&1 || true

# Strip the ANSI escapes GRUB's console emits before matching.
sed -e 's/\x1b\[[0-9;]*[A-Za-z]//g' "$WORK/qemu.log" | tr -s ' ' > "$WORK/console.txt"

grep -q "GNU GRUB" "$WORK/console.txt" ||
    fail "GRUB never started: the firmware did not load /EFI/BOOT/BOOTX64.EFI"
ok "the firmware loaded BOOTX64.EFI and GRUB started"

grep -q "Oubliette Test Image" "$WORK/console.txt" ||
    fail "our generated menu entry did not appear, so grub.cfg was not found or not parsed"
ok "GRUB loaded our generated menu"

grep -q "Shut down" "$WORK/console.txt" || fail "the menu is incomplete"
ok "the full menu rendered"

if grep -q "not found" "$WORK/console.txt"; then
    fail "GRUB could not find the image: the payload partition was not located by UUID"
fi
ok "GRUB located the payload partition by filesystem UUID and found the image"

grep -q "OUBLIETTE-LOOPBACK-REACHED" "$WORK/console.txt" ||
    fail "the ISO's own loopback.cfg was never sourced: the loopback hand-off failed"
ok "GRUB loopback-mounted the unmodified ISO and sourced its own loopback.cfg"

grep -q "OUBLIETTE-ARCHIVE-FOUND" "$WORK/console.txt" ||
    fail "GRUB could not find the unlock archive at (\$esp)/EFI/oubliette/oubliette.img, so every encrypted-persistence entry would refuse to boot. What the firmware saw:
$(grep -o 'OUBLIETTE-ESP-IS .\{0,40\}' "$WORK/console.txt" | head -1)"
ok "\$esp still names the ESP after \$root is repointed, and the unlock archive is there"

# The check entry asks `[ ! -e ... ]` before `[ ! -s ... ]`, to tell a stick that has
# no checksum list from one whose list is empty: this payload has an image and no list,
# so real GRUB has to see the one and miss the other, on the payload's own device.
grep -q "OUBLIETTE-E-SEES-THE-IMAGE" "$WORK/console.txt" ||
    fail "GRUB's -e did not find an image that is on the payload"
grep -q "OUBLIETTE-E-MISSES-THE-LIST" "$WORK/console.txt" ||
    fail "GRUB's -e found a checksum list that is not on the payload"
ok "GRUB's -e tells a file on the payload from one that is not there"

if grep -q "error:" "$WORK/console.txt"; then
    echo "note: the console contains an error line:" >&2
    grep -o "error:[^ ]* [^|]\{0,60\}" "$WORK/console.txt" | head -3 >&2
    fail "the boot chain reported an error"
fi
ok "the boot chain reported no errors"

echo
echo "$checks checks passed"
