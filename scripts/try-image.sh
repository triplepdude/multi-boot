#!/bin/sh
# Boot the installer image in a virtual machine and drive it by hand.
#
# tests/image_boot.sh boots the same image headless and asks it questions. This is for
# the other thing: seeing the interface, clicking through it, and watching an install
# happen -- on a machine that is not a USB stick you care about.
#
# Two shapes, because the installer behaves differently in each:
#
#   default          two USB sticks. The image read-only on the first, a blank disk on
#                    the second. This is the normal install, and the only one the tests
#                    cover.
#   --single-stick   one USB stick, writable, holding a copy of the image. Boot the
#                    menu's "copy to RAM first" entry and the installer may then write
#                    the stick it came from. Nothing is copied to RAM without that
#                    entry, so without it the stick stays mounted and is refused.
#
# Works under WSL2. See docs/EMULATING.md for the Windows side of it.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)

IMAGE="${OUBLIETTE_IMAGE:-$ROOT/out/oubliette-installer.iso}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
WORK="${OUBLIETTE_TRY_DIR:-$ROOT/out/try}"

single_stick=0
toram=0
memory=""
target_size="16G"
display=""
keep=0

die() {
    echo "try-image: $*" >&2
    exit 1
}

usage() {
    sed -n '2,/^set -eu/p' "$0" | sed 's/^# \{0,1\}//; /^set -eu$/d'
    cat <<'USAGE'
Options:
  --single-stick      one writable stick holding a copy of the image, no second disk
  --toram             boot straight into the copy-to-RAM entry, without the menu
  --memory MB         guest memory (default: 4096, or image size + 2048 for one stick)
  --target-size SIZE  size of the blank second stick (default: 16G)
  --vnc               serve the screen over VNC on localhost:5900 instead of a window
  --keep              reuse the writable copy and the target disk from last time
  --help              this

Examples:
  scripts/try-image.sh                         # the normal two-stick install
  scripts/try-image.sh --single-stick          # pick "copy to RAM first" in the menu
  scripts/try-image.sh --single-stick --toram  # the same, without touching the menu
USAGE
}

# `need_value FLAG REST...` dies unless FLAG is followed by a value that is not itself a
# flag. The `${2:?message}` form it replaces refused a missing value, but took a
# following flag as the value: `--memory --vnc` carried on with memory=--vnc, and
# `--memory abc` reached a numeric comparison before failing, with the shell's "Illegal
# number" followed by a sentence saying abc was below the 2048 MiB floor. Checked inline
# rather than through a command substitution, because `die` inside $(...) exits only the
# subshell and the assignment would quietly receive an empty string.
need_value() {
    [ $# -ge 2 ] || die "$1 needs a value. Try --help."
    case "$2" in
        -?*) die "$1 needs a value, and $2 looks like another flag" ;;
    esac
}

while [ $# -gt 0 ]; do
    case "$1" in
        --single-stick) single_stick=1 ;;
        --toram) toram=1; single_stick=1 ;;
        --memory)
            need_value "$@"
            memory="$2"
            case "$memory" in
                *[!0-9]* | '') die "--memory needs a whole number of MB, not $memory" ;;
            esac
            shift ;;
        --target-size) need_value "$@"; target_size="$2"; shift ;;
        --vnc) display="vnc" ;;
        --keep) keep=1 ;;
        --help | -h) usage; exit 0 ;;
        *) die "unknown argument $1. Try --help." ;;
    esac
    shift
done

# ----------------------------------------------------------------- what we need

command -v qemu-system-x86_64 > /dev/null 2>&1 ||
    die "qemu-system-x86_64 is not installed.
  Debian and Ubuntu, WSL included:  sudo apt install qemu-system-x86 ovmf"
[ -r "$OVMF_CODE" ] ||
    die "$OVMF_CODE is not readable.
  This is the UEFI firmware the virtual machine boots. On Debian and Ubuntu:
      sudo apt install ovmf
  If it is installed somewhere else, set OVMF_CODE and OVMF_VARS."
[ -r "$OVMF_VARS" ] || die "$OVMF_VARS is not readable (install ovmf)"
[ -r "$IMAGE" ] ||
    die "$IMAGE does not exist.
  Build it first:  ./image/build.sh
  Or point OUBLIETTE_IMAGE at one you already have."

image_mib=$(( $(wc -c < "$IMAGE") / 1024 / 1024 ))

# ------------------------------------------------------------------- the guest

# Hardware virtualization where it is available, which is the difference between
# minutes and tens of minutes: this image decompresses a squashfs of a few hundred
# megabytes and then runs a browser. Under WSL2 /dev/kvm needs nested virtualization,
# which recent Windows 11 builds have on by default and older ones do not.
if [ -w /dev/kvm ]; then
    accel="kvm"
    cpu="host"
    echo "try-image: using KVM"
else
    accel="tcg"
    cpu="qemu64"
    echo "try-image: no writable /dev/kvm, falling back to software emulation."
    echo "           Everything below still works and takes several times longer."
    if grep -qi microsoft /proc/version 2> /dev/null; then
        echo "           On WSL2, add this to %USERPROFILE%\\.wslconfig and run"
        echo "           \`wsl --shutdown\`:"
        echo "               [wsl2]"
        echo "               nestedVirtualization=true"
    fi
fi

# 2048 MiB is the floor tests/image_boot.sh records: below it, failures stop being
# about the image and start being about memory.
if [ -z "$memory" ]; then
    if [ "$single_stick" = 1 ]; then
        # The whole medium goes into a tmpfs, so the guest needs room for it on top of
        # the running system. Downloads are staged in RAM too -- the installer refuses
        # up front when they will not fit, naming the figure.
        memory=$(( image_mib + 2048 ))
        [ "$memory" -ge 3072 ] || memory=3072
    else
        memory=4096
    fi
fi
[ "$memory" -ge 2048 ] || die "--memory $memory is below the 2048 MiB floor; the image
  decompresses a squashfs and runs a browser, and below that the failures are about
  memory rather than about anything this is meant to show."

# A real image is several hundred megabytes. Anything much smaller means OUBLIETTE_IMAGE
# is pointing at the wrong file, which is worth saying before a boot that cannot work.
# A warning rather than a refusal: a future image could legitimately be smaller.
if [ "$image_mib" -lt 64 ]; then
    echo "try-image: $IMAGE is only ${image_mib} MiB, which is far smaller than a real"
    echo "           installer image. Is OUBLIETTE_IMAGE pointing at the right file?"
fi

# A window if there is a display, VNC if not. WSLg supplies one; a WSL install without
# it, or an ssh session, does not.
if [ -z "$display" ]; then
    if [ -n "${WAYLAND_DISPLAY:-}" ] || [ -n "${DISPLAY:-}" ]; then
        display="window"
    else
        display="vnc"
        echo "try-image: no DISPLAY or WAYLAND_DISPLAY, so serving the screen over VNC."
        echo "           Use --vnc to ask for this on purpose and silence this."
    fi
fi

case "$display" in
    window) display_args="-display gtk,show-cursor=on" ;;
    vnc)
        display_args="-vnc 127.0.0.1:0"
        echo "try-image: connect a VNC viewer to 127.0.0.1:5900"
        if grep -qi microsoft /proc/version 2> /dev/null; then
            echo "           From Windows that is localhost:5900 -- WSL2 forwards it."
        fi
        ;;
    *) die "unknown display mode $display" ;;
esac

# ------------------------------------------------------------------- the disks

mkdir -p "$WORK"
STICK="$WORK/stick.img"
TARGET="$WORK/target.img"
VARS="$WORK/vars.fd"
cp "$OVMF_VARS" "$VARS"

if [ "$single_stick" = 1 ]; then
    # A copy, and writable. The image itself is never the thing booted here: the whole
    # point of this mode is that the installer rewrites the disk it booted from, and
    # doing that to out/oubliette-installer.iso would mean rebuilding it every time.
    if [ "$keep" = 1 ] && [ -s "$STICK" ]; then
        echo "try-image: reusing $STICK"
    else
        echo "try-image: copying the image to $STICK (${image_mib} MiB, writable)"
        cp "$IMAGE" "$STICK"
    fi
else
    if [ "$keep" = 1 ] && [ -s "$TARGET" ]; then
        echo "try-image: reusing $TARGET"
    else
        echo "try-image: making a blank $target_size second stick at $TARGET"
        rm -f "$TARGET"
        truncate -s "$target_size" "$TARGET"
    fi
    # The image read-only, exactly as a stick written with dd behaves, and the blank
    # one as a second USB device rather than a virtio disk -- so the installer sees two
    # removable sticks and its list looks like it will on real hardware.
fi

# -------------------------------------------------------------- boot it

kernel=""
initrd=""
append=""
if [ "$toram" = 1 ]; then
    command -v xorriso > /dev/null 2>&1 ||
        die "--toram reads the kernel out of the image, which needs xorriso.
  sudo apt install xorriso
  Without it, boot normally and pick \"copy to RAM first\" in the menu instead."
    echo "try-image: taking the kernel and its command line out of the image"
    xorriso -osirrox on -indev "$IMAGE" \
        -extract /live/vmlinuz "$WORK/vmlinuz" \
        -extract /live/initrd.img "$WORK/initrd.img" \
        -extract /EFI/BOOT/grub.cfg "$WORK/grub.cfg" > /dev/null 2>&1 ||
        die "could not read /live/vmlinuz out of $IMAGE"
    # The image's own command line, from its own menu, so this boots what ships rather
    # than something invented here. `quiet splash` dropped so the copy to RAM is
    # visible -- it is the slow part and otherwise looks like a hang.
    shipped=$(sed -n 's|^[[:space:]]*linux[[:space:]]\{1,\}/live/vmlinuz[[:space:]]\{1,\}||p' \
        "$WORK/grub.cfg" | head -1)
    [ -n "$shipped" ] || die "no 'linux /live/vmlinuz' line in the image's grub.cfg"
    cmdline=$(printf '%s' "$shipped" |
        sed 's/\([[:space:]]\)quiet\([[:space:]]\|$\)/\1\2/; s/\([[:space:]]\)splash\([[:space:]]\|$\)/\1\2/' |
        tr -s ' ' | sed 's/^ *//; s/ *$//')
    kernel="$WORK/vmlinuz"
    initrd="$WORK/initrd.img"
    append="$cmdline toram"
    echo "try-image: command line: $append"
fi

echo "try-image: ${memory} MiB, ${accel}, $( [ "$single_stick" = 1 ] && echo "one writable stick" || echo "image plus a blank stick" )"
if [ "$single_stick" = 1 ] && [ "$toram" = 0 ]; then
    echo
    echo "    Pick the SECOND menu entry: \"Install with oubliette (copy to RAM first)\"."
    echo "    The first entry leaves the stick mounted, and the installer will refuse"
    echo "    to write it -- which is the whole point of the check."
    echo
fi

# Built as positional parameters and run without `eval`.
#
# `eval` re-parses the whole command line, which throws away the quoting it was given:
# every path interpolated below -- the two OVMF files, the serial log, the sticks -- was
# re-split on whitespace, so one with a space in it became two QEMU arguments and the
# run failed with something unrecognizable. `set --` is the POSIX way to carry a list
# of arguments without that, and `"$@"` hands them over exactly as built.
#
# The kernel command line is the case `eval` was really here for: one argument that
# contains spaces. It is now simply quoted, which is both correct and shorter than the
# escaping it replaced.
set -- \
    -machine "q35,accel=$accel" \
    -cpu "$cpu" \
    -m "$memory" \
    -smp 2 \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,unit=1,file=$VARS" \
    -device usb-ehci,id=ehci

# The disks, appended rather than built into a string first.
#
# A string cannot carry these: it bundles flags and paths together, and splitting it on
# whitespace afterwards cannot tell one from the other, so a stick or an image whose
# path contains a space came apart into two arguments. The comment above the two
# branches that set $STICK, $IMAGE and $TARGET explains why each shape looks as it does;
# this is the same choice, expressed where the arguments are actually assembled.
if [ "$single_stick" = 1 ]; then
    set -- "$@" \
        -drive "file=$STICK,format=raw,if=none,id=stick" \
        -device usb-storage,bus=ehci.0,drive=stick,removable=on
else
    set -- "$@" \
        -drive "file=$IMAGE,format=raw,if=none,id=stick,readonly=on" \
        -device usb-storage,bus=ehci.0,drive=stick,removable=on \
        -drive "file=$TARGET,format=raw,if=none,id=target" \
        -device usb-storage,bus=ehci.0,drive=target,removable=on
fi

set -- "$@" \
    -device virtio-gpu-pci \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0 \
    -serial "file:$WORK/serial.log"

# shellcheck disable=SC2086
# Split deliberately, and safe to split: $display_args is one of two fixed literals set
# at the top -- `-display gtk,show-cursor=on` or `-vnc 127.0.0.1:0` -- with nothing from
# the environment or the command line in it.
for a in $display_args; do set -- "$@" "$a"; done

set -- "$@" -no-reboot

if [ -n "$kernel" ]; then
    # `-append` takes the whole command line as one argument, spaces and all.
    set -- "$@" -kernel "$kernel" -initrd "$initrd" -append "$append"
fi

qemu-system-x86_64 "$@"

echo "try-image: the serial console is at $WORK/serial.log"
