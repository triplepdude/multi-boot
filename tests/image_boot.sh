#!/bin/sh
# Boot the installer image under real UEFI firmware and check it comes up.
#
# The image is what a user actually runs, so "it builds" is not the claim worth
# testing. What matters is the chain from firmware to a working installer to a stick
# that boots, and this checks it in three runs because no single run can cover all of
# that honestly.
#
# Run 1 -- the boot chain, through the firmware, exactly as a stick boots:
#   1. the firmware finds /EFI/BOOT/BOOTX64.EFI in the appended ESP -> GRUB appears
#   2. GRUB loads the generated menu                               -> our entry appears
#   3. the kernel boots and live-boot finds the squashfs            -> systemd starts
#
# Run 2 -- what the booted system does, with the kernel and initramfs taken out of
# the image and two kernel arguments added:
#   4. the installer's server answers on loopback
#   5. the API serves the catalog
#   6. a request without the per-run token, and one from a foreign origin, are refused
#   7. disk enumeration blocks the live medium and offers the blank disk
#   8. device firmware is present, NetworkManager is up, a DRM device exists
#   9. the installer, asked through its own API the way the page asks, takes the blank
#      disk from nothing to a provisioned stick carrying a small test image
#
# Run 3 -- that stick, under the firmware, as the USB stick it would be:
#  10. GRUB comes up from the ESP the installer wrote, with the menu it generated
#  11. the default entry finds the payload by UUID, loopback-mounts the unmodified
#      image and sources the image's own loopback.cfg
#
# The split between 1 and 2 is because GRUB owns the kernel command line in run 1, so
# there is no way to ask for the self-test; and adding a test entry to the shipped menu
# would mean the image under test was not the image that ships. Run 2 therefore gives
# up testing GRUB in exchange for being able to ask the running system questions --
# using the command line out of the image's own menu, so what it boots is still what
# ships. Run 3 exists because 9 only says the installer believes it finished: the
# planner, the provisioner and the menu generator are each tested on their own, and
# what none of that answers is whether the disk the installer leaves behind boots.
# No run modifies the image.
#
# Needs root, qemu-system-x86_64, OVMF, xorriso, mkfs.ext4 and a built image. Skips
# otherwise unless OUBLIETTE_REQUIRE_IMAGE=1.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ISO="${OUBLIETTE_IMAGE:-$ROOT/out/oubliette-installer.iso}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
# The image decompresses a large squashfs and runs a browser. 2 GiB is the point below
# which failures stop being about the image and start being about memory.
MEMORY="${OUBLIETTE_IMAGE_MEMORY:-2048}"
BOOT_TIMEOUT="${OUBLIETTE_IMAGE_BOOT_TIMEOUT:-180}"
# Run 2's whole budget: boot, the self-test's questions, and the install, after which
# the machine powers itself off -- so a run that works ends well inside this, and only
# one that wedges runs it out. The install is Argon2id at the shipped cost for every
# keyslot, under emulation, which is where the minutes go.
PROBE_TIMEOUT="${OUBLIETTE_IMAGE_PROBE_TIMEOUT:-2700}"
# Run 3 is GRUB alone, which is quick even emulated; the stub kernel never boots.
STICK_TIMEOUT="${OUBLIETTE_IMAGE_STICK_TIMEOUT:-120}"

require() {
    if [ "${OUBLIETTE_REQUIRE_IMAGE:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_IMAGE=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

[ "$(id -u)" = "0" ] || require "not root"
for t in qemu-system-x86_64 xorriso mkfs.vfat mcopy mkfs.ext4; do
    command -v "$t" >/dev/null 2>&1 || require "$t is not installed"
done
[ -r "$OVMF_CODE" ] || require "$OVMF_CODE is not readable (install ovmf)"
[ -r "$OVMF_VARS" ] || require "$OVMF_VARS is not readable (install ovmf)"
[ -r "$ISO" ] || require "$ISO does not exist (run image/build.sh first)"

WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

checks=0
ok() {
    checks=$((checks + 1))
    echo "ok - $1"
}
LOG="$WORK/serial.log"
console() {
    sed -e 's/\x1b\[[0-9;]*[A-Za-z]//g' -e 's/\r//g' "$LOG" 2>/dev/null
}
fail() {
    echo "FAIL: $1" >&2
    # The self-test's and the install's own lines first: they are the account of what
    # the booted system did, and the eighty-line tail that follows is usually the
    # shutdown, which says nothing about why. Run 148 on GitHub failed with the error
    # in a line this did not print.
    if console | grep -qF 'oubliette-selftest'; then
        echo "--- the booted system's own report ---" >&2
        console | grep -F 'oubliette-selftest' | tail -60 | cut -c1-2000 >&2
    fi
    echo "--- serial console (last 80 lines) ---" >&2
    console | tail -80 >&2
    exit 1
}
saw() { console | grep -qF "$1"; }

# A blank disk for the installer to find, and then to write. Without one, "does it
# refuse the live medium but still offer a real target" has nothing to assert against.
truncate -s 8G "$WORK/target.img"

# And an image for it to install: the same live-boot-shaped stub tests/qemu_boot.sh boots,
# carrying its own loopback.cfg, so the hand-off into it can be seen from the console.
# It travels on a disk of its own, labeled for the install stage to find by name rather
# than by whatever device letter QEMU's attachment order produced. A file on a
# filesystem rather than the ISO as a raw disk, because the installer examines a path
# and refuses anything that is not a regular file -- right for an installer, so this
# accommodates it.
mkdir -p "$WORK/isos" "$WORK/tree/live" "$WORK/tree/boot/grub" "$WORK/tree/EFI/BOOT"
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
xorriso -as mkisofs -quiet -V "Oubliette Test Image" -o "$WORK/isos/test.iso" "$WORK/tree" \
    2>/dev/null || fail "could not build the test ISO"
truncate -s 64M "$WORK/isos.img"
mkfs.ext4 -q -L OUBLIETTE_ISOS -d "$WORK/isos" "$WORK/isos.img" >/dev/null 2>&1 ||
    fail "could not put the test ISO on a disk for the installer to read"

# QEMU's exit code is not the verdict. The image is an installer waiting for someone,
# so it never shuts down by itself and a timeout is the expected end of a good run;
# only the console contents decide.
run_qemu() {
    _timeout="$1"
    shift
    cp "$OVMF_VARS" "$WORK/vars.fd"
    : > "$LOG"
    set +e
    timeout "$_timeout" qemu-system-x86_64 \
        -machine q35,accel=tcg \
        -m "$MEMORY" \
        -smp 2 \
        -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF_CODE" \
        -drive if=pflash,format=raw,unit=1,file="$WORK/vars.fd" \
        -drive file="$ISO",format=raw,if=none,id=usbstick,readonly=on \
        -device usb-ehci,id=ehci \
        -device usb-storage,bus=ehci.0,drive=usbstick \
        -drive file="$WORK/target.img",format=raw,if=none,id=target \
        -device virtio-blk-pci,drive=target,serial=OUBLIETTE-TARGET \
        -device virtio-gpu-pci \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0 \
        -serial "file:$LOG" \
        -display none \
        -no-reboot \
        "$@" \
        2>"$WORK/qemu.err"
    _rc=$?
    set -e
    if [ "$_rc" -ne 0 ] && [ "$_rc" -ne 124 ]; then
        echo "qemu exited $_rc" >&2
        [ -s "$WORK/qemu.err" ] && cat "$WORK/qemu.err" >&2
        fail "qemu did not run"
    fi
    [ -s "$LOG" ] || fail "nothing was written to the serial console at all"
}

# =============================================================== run 1: the boot chain

echo "run 1: booting $ISO ($(du -m "$ISO" | cut -f1) MiB) through the firmware"

# The image is read again at the start of run 2. If something rebuilds it in between
# -- which is easy to do by accident while iterating -- run 2 extracts a kernel and an
# initramfs from a half-written file and fails in a way that looks like a bug in
# live-boot: BOOT falls back to `local` and the boot ends at an initramfs prompt
# saying "No root device specified". That cost an hour once, so it is checked.
ISO_BEFORE=$(sha256sum "$ISO" | cut -d' ' -f1)

run_qemu "$BOOT_TIMEOUT"

saw "GNU GRUB" || fail "the firmware never loaded BOOTX64.EFI from the appended ESP"
ok "the firmware loaded BOOTX64.EFI from the ESP appended to the image"

saw "Install with oubliette" || fail "GRUB did not load the generated menu"
ok "GRUB loaded the generated menu"

# GRUB must have handed over rather than dropped to its own prompt. The menu boots
# with `quiet splash`, so a healthy kernel says very little and a strict assertion on
# kernel output here would be an assertion about log levels. What the kernel and the
# userspace do is checked in run 2, against this same command line.
if console | grep -qE "error:|Press any key to continue|grub rescue|grub>"; then
    fail "GRUB reported an error instead of booting the entry"
fi
ok "GRUB executed the entry without dropping to a prompt"

# systemd reports a setting it does not understand and then carries on without it, so
# a misplaced key in one of our units is silently inert. That is how StartLimitBurst
# in [Service] went unnoticed: the restart limit it was meant to impose simply did not
# exist. Any such warning naming a file of ours fails the run.
if console | grep -E "Unknown key|Unknown lvalue|Failed to parse" | grep -q "oubliette-"; then
    echo "FAIL: systemd rejected part of one of our unit files:" >&2
    console | grep -E "Unknown key|Unknown lvalue|Failed to parse" | grep "oubliette-" >&2
    exit 1
fi
ok "systemd accepted every setting in our unit files"

# A bare `if` with no `else` is not a check. This one reported one fewer passing check
# when the kernel never started, which is indistinguishable from a shorter run -- so a
# console that never got past GRUB still finished run 1 reporting success, and the
# file's own header claims "the kernel boots and live-boot finds the squashfs ->
# systemd starts" as property 3 of this run. The two checks above it are negative-only
# and are both satisfied by a console with no kernel output at all: one fails on error
# patterns, the other only on a systemd warning that also names a file of ours.
#
# Not "Linux version", though, which is what this looked for first and could never
# find: CMDLINE in image/build.sh carries `quiet`, and `quiet` suppresses exactly that
# line. Every successful boot of this image failed the check. It was written against a
# console log composed by hand rather than against a real boot, which is the same
# mistake as a test that cannot fail -- only inverted, so it cannot pass.
#
# What proves the kernel booted on a quiet boot is userspace running: systemd cannot
# be PID 1 without a kernel under it. "Linux version" stays in the pattern because a
# boot with `quiet` removed does print it, and that is a legitimate way to run this.
if ! console | grep -qE "Linux version [0-9]|systemd\[1\]|\[  OK  \]|Reached target"; then
    echo "FAIL: the boot never reached userspace -- GRUB ran and nothing came after." >&2
    echo "The last 30 lines of the console:" >&2
    console | tail -30 >&2
    exit 1
fi
ok "the kernel booted and userspace came up"

# And that this image's own reason for existing started, which is the rest of
# property 3: live-boot had to find and mount /live/filesystem.squashfs for the unit
# to exist at all, so this covers that too, and it is specific to this image rather
# than to any Linux that boots.
if ! console | grep -qE "Started oubliette-installer\.service|Starting oubliette-installer\.service"; then
    echo "FAIL: userspace came up but oubliette-installer.service never started." >&2
    echo "Either live-boot did not find /live/filesystem.squashfs, or the unit is" >&2
    echo "not enabled in the image." >&2
    echo "The last 30 lines of the console:" >&2
    console | tail -30 >&2
    exit 1
fi
ok "oubliette-installer.service started, so the squashfs mounted and the unit is enabled"

# ============================================================ run 2: the booted system

# The kernel and initramfs come out of the image under test, so run 2 is still testing
# the built artifact rather than a separately assembled one.
echo
echo "run 2: asking the booted system questions"
if [ "$(sha256sum "$ISO" | cut -d' ' -f1)" != "$ISO_BEFORE" ]; then
    fail "$ISO changed while this test was running.
Something rebuilt it between run 1 and run 2, so the two runs would be testing
different images. Re-run this once the build has finished."
fi
ok "the image is the same one run 1 booted"
xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$WORK/vmlinuz" \
    -extract /live/initrd.img "$WORK/initrd.img" >/dev/null 2>&1 ||
    fail "could not extract the kernel and initramfs from the image"
if [ ! -s "$WORK/vmlinuz" ] || [ ! -s "$WORK/initrd.img" ]; then
    fail "the image does not carry /live/vmlinuz and /live/initrd.img"
fi
ok "took the kernel and initramfs out of the image under test"

# The command line comes out of the image's own grub.cfg rather than being written
# here. That is the point: run 1 proves GRUB loads the menu, and this proves the
# command line in that menu boots into a working installer. A line invented by the
# test would prove neither.
xorriso -osirrox on -indev "$ISO" -extract /EFI/BOOT/grub.cfg "$WORK/grub.cfg" \
    >/dev/null 2>&1 || fail "could not extract grub.cfg from the image"
SHIPPED=$(sed -n 's|^[[:space:]]*linux[[:space:]]\+/live/vmlinuz[[:space:]]\+||p' \
    "$WORK/grub.cfg" | head -1)
[ -n "$SHIPPED" ] || fail "no 'linux /live/vmlinuz' line found in the image's grub.cfg"
ok "using the image's own command line: $SHIPPED"

# The checks that have to run inside the image are a unit in the image:
# oubliette-selftest.service, gated on `oubliette.selftest` on the kernel command line and
# inert without it. That is a feature rather than a test hook -- someone whose screen
# stayed black can boot with it and get the facts that decide why -- and it avoids
# three failure modes that `systemd.run=` has, each of which cost a run here:
#
#   - systemd.run= builds a Type=oneshot unit, and when its main process exits
#     systemd kills the rest of the unit's cgroup. A probe backgrounded with
#     `setsid ... &` returns immediately and is then killed, so nothing is reported.
#   - Its success action defaults to `exit`, which in PID 1 means poweroff: the
#     machine shut down at 45 seconds.
#   - Run in the foreground instead, it blocks the unit the boot is waiting on.
#
# The install stage is a second unit on the same gate pattern, named the target by the
# stable name udev gives the serial set above, so it cannot depend on which disk came
# up as vda. It powers the machine off when it is done, which is what ends this run.
#
# `plymouth.enable=0` keeps the splash from taking the console, and the extra
# `console=ttyS0` is last so it becomes /dev/console and the units' output lands on
# the serial port this script reads. The shipped line names tty0 last, which is right
# for a screen.
APPEND="$(printf '%s' "$SHIPPED" | sed 's/\bquiet\b//; s/\bsplash\b//')"
APPEND="$APPEND oubliette.selftest=1"
APPEND="$APPEND oubliette.selftest.install=/dev/disk/by-id/virtio-OUBLIETTE-TARGET"
APPEND="$APPEND plymouth.enable=0 console=ttyS0,115200"

run_qemu "$PROBE_TIMEOUT" \
    -kernel "$WORK/vmlinuz" \
    -initrd "$WORK/initrd.img" \
    -append "$APPEND" \
    -drive file="$WORK/isos.img",format=raw,if=none,id=isos \
    -device virtio-blk-pci,drive=isos

saw "oubliette-selftest" || fail "oubliette-selftest.service never ran"

exp() { console | sed -n "s/^.*oubliette-selftest $1: \\(.*\\)\$/\\1/p" | tail -1; }

saw "oubliette-selftest done: ok" || fail "the self-test started but did not finish"
ok "oubliette-selftest.service ran to completion inside the booted image"

[ "$(exp server)" = "200" ] || fail "the installer server answered '$(exp server)', not 200"
ok "the installer's server answers on loopback"

# Without device-mapper the installer refuses to provision at all, so this asserts the
# booted image can actually map a container.
#
# What it does not prove is that /etc/modules-load.d/oubliette.conf did the work:
# opening the control node faults dm_mod in by itself, which is the whole reason the
# probe opens rather than greps, so a typo in that file would leave this green. The
# file is belt and braces; this checks the belt. A test that claimed more would be
# worse than one that claims this.
[ "$(exp device-mapper)" = "usable" ] ||
    fail "device-mapper is '$(exp device-mapper)' in the booted image, so \
\`oubliette provision\` would refuse. /etc/modules-load.d/oubliette.conf should have \
loaded dm_mod and dm_crypt."
ok "device-mapper is usable in the booted image, so provisioning can furnish containers"

# The image must carry no GPT header at LBA 1.
#
# That offset is the only thing telling an installer medium apart from a stick that was
# written from one and has since been provisioned: both keep the same ISO9660 volume
# identifier for good, because provisioning never clears byte 32768. See
# disks::has_gpt. A build that started writing a real GPT here would make every
# provisioned stick read as the medium again -- blocked on every machine, with a
# message that is false -- and nothing in the Rust tests can see the built artifact.
if dd if="$ISO" bs=1 skip=512 count=8 2>/dev/null | grep -qa "EFI PART"; then
    fail "the image now carries a GPT header at byte 512.
disks::has_gpt uses that offset to tell the installer medium apart from a stick that was
already provisioned -- both keep the same volume id forever. With a GPT here, every
stick ever made with this tool is identified as the disk the installer booted from.
Either stop writing a GPT, or give has_gpt a different discriminator."
fi
ok "the image has no GPT at byte 512, so a provisioned stick stays distinguishable"

# The disk the installer booted from must never be offered as a target, and the rule
# that finds it reads the mount table: live-boot mounts the medium and the mount names
# the partition. The menu's `toram` entry breaks that -- live-boot unmounts the medium
# and moves a tmpfs onto the same mountpoint -- so the disk is also identified by the
# ISO9660 volume id written on it, which build.sh records in the image.
#
# What this proves: the file is in the built image, carrying the id the image was
# built with, so the identification has something to work from. What it does not
# prove is the toram boot itself. That would need a third run with enough RAM to hold
# the whole medium, which 2 GiB is not, and a run that fails for want of memory
# reports nothing about this code. The scan that reads the id, and that the reason
# reaches the disk list, are unit-tested in crates/oubliette-cli/src/disks.rs against
# a medium the mount table does not name. A test that claimed more would be worse
# than one that claims this.
volid="$(exp medium-volid)"
case "$volid" in
    "" | absent)
        fail "the image has no /etc/oubliette/medium-volid, so on a toram boot the \
installer cannot recognize the disk it booted from and would offer it as a target. \
image/build.sh writes it; see disks::MEDIUM_VOLID_FILE."
        ;;
esac
ok "the image records its own volume id ($volid), so the medium can be recognized"

# And that the disk list actually refuses it on this boot, by whichever of the two
# rules applies here.
case "$(exp disks)" in
    *"booted from"*) ok "the installer refuses the disk it booted from" ;;
    *)
        fail "the installer's disk list does not mark the disk it booted from:
$(exp disks)"
        ;;
esac

[ "$(exp mkfs-ext4)" = "yes" ] ||
    fail "mkfs.ext4 is missing from the image, and provisioning runs it after the \
disk has been repartitioned"
ok "mkfs.ext4 is in the image"

[ "$(exp partx)" = "yes" ] ||
    fail "partx is missing from the image, and provisioning uses it to tell the kernel \
the partitions it just wrote"
ok "partx is in the image"

[ "$(exp token-length)" = "32" ] ||
    fail "the page carried a '$(exp token-length)'-character token, expected 32"
ok "the page carries a 32-character per-run token"

[ "$(exp untokened)" = "403" ] ||
    fail "an /api request with no token got $(exp untokened), not 403"
ok "an API request without the token is refused"

[ "$(exp foreign-origin)" = "403" ] ||
    fail "an /api request from a foreign origin got $(exp foreign-origin), not 403"
ok "an API request from a foreign origin is refused even with the token"

cat_count=$(exp catalog)
[ "${cat_count:-0}" -ge 1 ] || fail "the catalog API returned '$cat_count' entries"
ok "the catalog API serves $cat_count operating systems"

disks=$(exp disks)
case "$disks" in
    *"booted from"*)
        ok "the disk the installer booted from is blocked, with the reason given" ;;
    *)  fail "the live medium was not blocked as an install target: $disks" ;;
esac
case "$disks" in
    *'"blocked":null'*)
        ok "a usable target disk is still offered" ;;
    *)  fail "no usable target disk was offered: $disks" ;;
esac

fw=$(exp firmware)
[ "${fw:-0}" -ge 10 ] || fail "only '$fw' firmware directories are present"
ok "device firmware is present ($fw entries under /lib/firmware)"

[ "$(exp network-manager)" = "active" ] || fail "NetworkManager is '$(exp network-manager)'"
ok "NetworkManager is running"

case "$(exp oubliette)" in
    *oubliette*) ok "the oubliette binary runs: $(exp oubliette)" ;;
    *)           fail "oubliette did not run: $(exp oubliette)" ;;
esac

# A login prompt on the serial port would be a passwordless root shell reachable
# through a BMC on server hardware, which is not the same bargain as the deliberate
# one on Alt+F2.
case "$(exp serial-getty)" in
    masked) ok "the serial port is output only: serial-getty is masked" ;;
    *)      fail "serial-getty@ttyS0 is '$(exp serial-getty)', not masked" ;;
esac

case "$(exp drm)" in
    *card*) ok "a DRM device is present for the kiosk to draw on ($(exp drm))" ;;
    *)      fail "no DRM device appeared, so the graphical interface cannot start" ;;
esac

# Looser than the rest, deliberately. Under emulation with software rendering the
# browser can still be starting when the probe runs, so "not failed" is the honest
# assertion; that it drew the right pixels is not something to claim from a serial
# line.
case "$(exp kiosk)" in
    active|activating) ok "the kiosk browser is running ($(exp kiosk))" ;;
    *)                 fail "the kiosk browser is '$(exp kiosk)'; see the console above" ;;
esac

# ========================================== still run 2: the install, as it reported it
# oubliette-selftest-install.service ran after the self-test, in the same boot, and
# powered the machine off when it had a verdict. Its lines have the self-test's shape
# with its own prefix, and are read the same way.
inst() { console | sed -n "s/^.*oubliette-selftest-install $1: \\(.*\\)\$/\\1/p" | tail -1; }

saw "oubliette-selftest-install:" || fail "oubliette-selftest-install.service never ran"
case "$(inst probe)" in
    *'"recipe":"live-boot"'*) ok "the installer examined the test image and recognized live-boot" ;;
    *) fail "the installer did not recognize the test image: $(inst probe)" ;;
esac
# The OS's own container is named for the image, then the decoy, then the duress
# passphrase that opens it: the three kinds of thing the vault can hold.
case "$(inst containers)" in
    *test*decoy*duress*) ok "the plan has the image's own container, a decoy and a duress passphrase" ;;
    *) fail "the plan did not name the expected containers: $(inst containers)" ;;
esac
case "$(inst accepted)" in
    *'"started":true'*) ok "the install request was accepted" ;;
    *) fail "the install request was refused: $(inst accepted)" ;;
esac
phases=$(console | sed -n 's/^.*oubliette-selftest-install phase: \(.*\)$/\1/p' | tr '\n' ' ')
case "$(inst install)" in
    done) ok "the install ran to completion through the API (phases: ${phases% })" ;;
    *) fail "the install did not finish: $(inst install)
phases seen: ${phases% }
error: $(inst error)
state: $(inst state)" ;;
esac

# ===================================================== run 3: the stick it left behind
# What tests/qemu_boot.sh asks of a stick the command-line tool provisioned is asked
# here of one the installer did, from inside the image: GRUB comes up from the ESP it
# wrote, the menu it generated names the image, GRUB finds the payload by UUID, and
# the default entry loopback-mounts the unmodified image and sources its own
# loopback.cfg. The stub kernel in the test image is not expected to boot; the hand-off
# is the claim, because it is the mechanism everything else here rests on.
echo
echo "run 3: booting the disk the installer wrote, as a USB stick, through the firmware"
cp "$OVMF_VARS" "$WORK/vars.fd"
: > "$LOG"
set +e
timeout "$STICK_TIMEOUT" qemu-system-x86_64 \
    -machine q35,accel=tcg \
    -m 1024 \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,unit=1,file="$WORK/vars.fd" \
    -drive file="$WORK/target.img",format=raw,if=none,id=stick \
    -device qemu-xhci \
    -device usb-storage,drive=stick \
    -serial "file:$LOG" \
    -display none \
    -no-reboot \
    2>"$WORK/qemu.err"
_rc=$?
set -e
if [ "$_rc" -ne 0 ] && [ "$_rc" -ne 124 ]; then
    echo "qemu exited $_rc" >&2
    [ -s "$WORK/qemu.err" ] && cat "$WORK/qemu.err" >&2
    fail "qemu did not run for the installed stick"
fi
[ -s "$LOG" ] || fail "the installed stick wrote nothing to the serial console at all"

saw "GNU GRUB" || fail "the firmware never loaded BOOTX64.EFI from the stick the installer wrote"
ok "the firmware loaded GRUB from the ESP the installer wrote"
saw "Oubliette Test Image" || fail "the installed menu does not name the image, so grub.cfg was not found or not parsed"
ok "GRUB loaded the menu the installer generated, and it names the image"
saw "Shut down" || fail "the installed menu is incomplete"
ok "the installed menu rendered in full"
if saw "not found"; then
    fail "GRUB could not find the image on the installed stick: the payload was not located by UUID"
fi
ok "GRUB located the installed payload partition by UUID and found the image"
saw "OUBLIETTE-LOOPBACK-REACHED" ||
    fail "the image's own loopback.cfg was never sourced from the installed stick: the loopback hand-off failed"
ok "GRUB loopback-mounted the unmodified image from the installed stick and sourced its own loopback.cfg"
if console | grep -q "error:"; then
    console | grep -o "error:[^ ]* [^|]\{0,60\}" | head -3 >&2
    fail "the installed stick's boot chain reported an error"
fi
ok "the installed stick's boot chain reported no errors"

echo
echo "$checks checks passed: the installer image boots under UEFI firmware, installs a stick through its own API, and that stick boots."
