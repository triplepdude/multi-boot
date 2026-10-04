#!/bin/sh
# Boot the installer image under real UEFI firmware and check it comes up.
#
# The image is what a user actually runs, so "it builds" is not the claim worth
# testing. What matters is the chain from firmware to a working installer, and this
# checks it in two runs because no single run can cover both ends honestly.
#
# Run 1 -- the boot chain, through the firmware, exactly as a stick boots:
#   1. the firmware finds /EFI/BOOT/BOOTX64.EFI in the appended ESP -> GRUB appears
#   2. GRUB loads the generated menu                               -> our entry appears
#   3. the kernel boots and live-boot finds the squashfs            -> systemd starts
#
# Run 2 -- what the booted system does, with the kernel and initramfs taken out of
# the image and an extra kernel argument added:
#   4. the installer's server answers on loopback
#   5. the API serves the catalogue
#   6. a request without the per-run token is refused
#   7. disk enumeration blocks the live medium and offers the blank disk
#   8. device firmware is present, NetworkManager is up, a DRM device exists
#
# The split is because GRUB owns the kernel command line in run 1, so there is nowhere
# to put a probe; and adding a test entry to the shipped menu would mean the image
# under test was not the image that ships. Run 2 therefore gives up testing GRUB in
# exchange for being able to ask the running system questions. Neither run modifies
# the image.
#
# Needs root, qemu-system-x86_64, OVMF and a built image. Skips otherwise unless
# LODE_REQUIRE_IMAGE=1.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ISO="${LODE_IMAGE:-$ROOT/out/lodestone-installer.iso}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
# The image decompresses a large squashfs and runs a browser. 2 GiB is the point below
# which failures stop being about the image and start being about memory.
MEMORY="${LODE_IMAGE_MEMORY:-2048}"
BOOT_TIMEOUT="${LODE_IMAGE_BOOT_TIMEOUT:-180}"
PROBE_TIMEOUT="${LODE_IMAGE_PROBE_TIMEOUT:-420}"

require() {
    if [ "${LODE_REQUIRE_IMAGE:-}" = "1" ]; then
        echo "FAIL: LODE_REQUIRE_IMAGE=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

[ "$(id -u)" = "0" ] || require "not root"
for t in qemu-system-x86_64 xorriso mkfs.vfat mcopy; do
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
    echo "--- serial console (last 80 lines) ---" >&2
    console | tail -80 >&2
    exit 1
}
saw() { console | grep -qF "$1"; }

# A blank disk for the installer to find. Without one, "does it refuse the live medium
# but still offer a real target" has nothing to assert against.
truncate -s 8G "$WORK/target.img"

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
        -device virtio-blk-pci,drive=target \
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
run_qemu "$BOOT_TIMEOUT"

saw "GNU GRUB" || fail "the firmware never loaded BOOTX64.EFI from the appended ESP"
ok "the firmware loaded BOOTX64.EFI from the ESP appended to the image"

saw "Install with lodestone" || fail "GRUB did not load the generated menu"
ok "GRUB loaded the generated menu"

# GRUB must have handed over rather than dropped to its own prompt. The menu boots
# with `quiet splash`, so a healthy kernel says very little and a strict assertion on
# kernel output here would be an assertion about log levels. What the kernel and the
# userspace do is checked in run 2, against this same command line.
if console | grep -qE "error:|Press any key to continue|grub rescue|grub>"; then
    fail "GRUB reported an error instead of booting the entry"
fi
ok "GRUB executed the entry without dropping to a prompt"

if console | grep -qE "Linux version [0-9]"; then
    ok "the kernel started: $(console | grep -oE "Linux version [0-9][^ ]*" | head -1)"
fi

# ============================================================ run 2: the booted system

# The kernel and initramfs come out of the image under test, so run 2 is still testing
# the built artefact rather than a separately assembled one.
echo
echo "run 2: asking the booted system questions"
xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$WORK/vmlinuz" \
    -extract /live/initrd.img "$WORK/initrd.img" >/dev/null 2>&1 ||
    fail "could not extract the kernel and initramfs from the image"
if [ ! -s "$WORK/vmlinuz" ] || [ ! -s "$WORK/initrd.img" ]; then
    fail "the image does not carry /live/vmlinuz and /live/initrd.img"
fi
ok "took the kernel and initramfs out of the image under test"

# The probe goes on its own small FAT disk rather than into the kernel command line.
# The command line has a 2 KiB limit and would need several layers of quoting; a
# labelled filesystem needs neither.
cat > "$WORK/probe.sh" <<'PROBE'
#!/bin/sh
# Runs inside the booted image. Reports over the serial console.
say() { echo "LODE-TEST $1: $2"; }

URL=http://127.0.0.1:7865
i=0
while [ "$i" -lt 90 ]; do
    curl -sf -o /dev/null --max-time 2 "$URL/" && break
    sleep 2
    i=$((i + 1))
done

say server "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$URL/")"
TOKEN=$(curl -s --max-time 10 "$URL/" | sed -n 's/.*data-token="\([a-f0-9]*\)".*/\1/p')
say token-length "${#TOKEN}"
say untokened "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$URL/api/disks")"
say foreign-origin "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
    -H "X-Lode-Token: $TOKEN" -H 'Origin: http://evil.example' "$URL/api/disks")"
say catalogue "$(curl -s --max-time 10 -H "X-Lode-Token: $TOKEN" "$URL/api/catalogue" |
    grep -o '"id":' | wc -l)"
say disks "$(curl -s --max-time 10 -H "X-Lode-Token: $TOKEN" "$URL/api/disks")"
say firmware "$(ls /lib/firmware 2>/dev/null | wc -l)"
say nm "$(systemctl is-active NetworkManager.service)"
say drm "$(ls /dev/dri 2>/dev/null | tr '\n' ' ')"
say kiosk "$(systemctl is-active lode-kiosk.service)"
say lodestone "$(lodestone --version 2>&1 | head -1)"
say DONE ok
PROBE

mkfs.vfat -C -F 32 -n LODEPROBE "$WORK/probe.img" 49152 >/dev/null
mcopy -o -i "$WORK/probe.img" "$WORK/probe.sh" ::/probe.sh

# The command line comes out of the image's own grub.cfg rather than being written
# here. That is the point: run 1 proves GRUB loads the menu, and this proves the
# command line in that menu actually boots into a working installer. A line invented
# by the test would prove neither.
xorriso -osirrox on -indev "$ISO" -extract /EFI/BOOT/grub.cfg "$WORK/grub.cfg" \
    >/dev/null 2>&1 || fail "could not extract grub.cfg from the image"
SHIPPED=$(sed -n 's|^[[:space:]]*linux[[:space:]]\+/live/vmlinuz[[:space:]]\+||p' \
    "$WORK/grub.cfg" | head -1)
[ -n "$SHIPPED" ] || fail "no 'linux /live/vmlinuz' line found in the image's grub.cfg"
ok "using the image's own command line: $SHIPPED"

# `quiet` is dropped so a failure in run 2 is diagnosable, and systemd.run= is added
# to carry the probe. systemd.run comes from systemd-run-generator, which is already
# in the image; nothing is installed for the test.
#
# The probe is detached with setsid and `&`, which is not a style choice.
# systemd.run= builds a Type=oneshot unit that the boot waits for, so a probe that
# blocks in the foreground waiting for the installer's server deadlocks against it:
# the server is wanted by multi-user.target, which cannot be reached until the
# oneshot finishes. Observed as a boot that goes silent at
# "Starting kernel-command-line.service" and never returns. Detaching lets the boot
# carry on and the probe watch it from the side.
APPEND="$(printf '%s' "$SHIPPED" | sed 's/\bquiet\b//; s/\bsplash\b//')"
#
# systemd.run_success_action=none is required, not tidiness. The generator defaults it
# to `exit`, which in PID 1 means poweroff: the detached probe returns immediately,
# the unit succeeds, and the machine shuts down at about 45 seconds with the probe
# killed before it could report anything. Observed exactly that.
APPEND="$APPEND systemd.run_success_action=none systemd.run_failure_action=none"
APPEND="$APPEND systemd.run=\"sh -c 'mkdir -p /mnt/probe; mount -L LODEPROBE /mnt/probe; setsid sh /mnt/probe/probe.sh > /dev/ttyS0 2>&1 &'\""

run_qemu "$PROBE_TIMEOUT" \
    -drive file="$WORK/probe.img",format=raw,if=none,id=probe \
    -device virtio-blk-pci,drive=probe \
    -kernel "$WORK/vmlinuz" \
    -initrd "$WORK/initrd.img" \
    -append "$APPEND"

saw "LODE-TEST" || fail "the in-image probe never ran"

exp() { console | sed -n "s/^.*LODE-TEST $1: \\(.*\\)\$/\\1/p" | tail -1; }

saw "LODE-TEST DONE" || fail "the probe started but did not finish"
ok "the probe ran to completion inside the booted image"

[ "$(exp server)" = "200" ] || fail "the installer server answered '$(exp server)', not 200"
ok "the installer's server answers on loopback"

[ "$(exp token-length)" = "32" ] ||
    fail "the page carried a '$(exp token-length)'-character token, expected 32"
ok "the page carries a 32-character per-run token"

[ "$(exp untokened)" = "403" ] ||
    fail "an /api request with no token got $(exp untokened), not 403"
ok "an API request without the token is refused"

[ "$(exp foreign-origin)" = "403" ] ||
    fail "an /api request from a foreign origin got $(exp foreign-origin), not 403"
ok "an API request from a foreign origin is refused even with the token"

cat_count=$(exp catalogue)
[ "${cat_count:-0}" -ge 1 ] || fail "the catalogue API returned '$cat_count' entries"
ok "the catalogue API serves $cat_count operating systems"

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

[ "$(exp nm)" = "active" ] || fail "NetworkManager is '$(exp nm)'"
ok "NetworkManager is running"

case "$(exp lodestone)" in
    *lodestone*) ok "the lodestone binary runs: $(exp lodestone)" ;;
    *)           fail "lodestone did not run: $(exp lodestone)" ;;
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

echo
echo "$checks checks passed: the installer image boots under UEFI firmware and comes up."
