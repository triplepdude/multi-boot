#!/bin/bash
# Run the suites that need device-mapper inside a virtual machine that has it.
#
# Five of this project's checks exercise the thing it is for -- provisioning a stick,
# unlocking a container, running the duress chain, copying payloads, booting a
# provisioned stick -- and all five need device-mapper: four ask for it directly and the
# exFAT one reaches it through NO_EXFAT, which starts as NO_DM. A machine without it
# skips all five, and `scripts/ci.sh` says so rather than printing `ok`. That is honest
# but it is not a test run: on a container whose kernel has no dm_mod there is no way to
# find out whether provisioning works, which is most of what there is to find out.
#
# This recovers all five. The first four run inside the machine whole. The fifth,
# tests/qemu_boot.sh, is split: its test image is built here, the stick is provisioned
# inside the machine, and the stick is brought back out and booted under the firmware
# here -- see "What the fifth needs" below. All five pass, which is the claim worth
# making about a harness like this one and was not true of the first two attempts at it.
#
# There is a kernel with device-mapper already in this repository's output, though:
# the installer image's own. tests/image_boot.sh proves it, by asking the booted image
# whether it can map a container and getting "usable" back. So the suites can run after
# all -- not on this machine, but one boot away from it.
#
# # What this does
#
# Boots the image's kernel and initramfs under QEMU, exactly as run 2 of
# tests/image_boot.sh does, and hands the booted system the test scripts and the
# host-built binaries on a second disk. The scripts then run as root in a live Debian
# with dm_mod, losetup, cryptsetup and the rest, and report on the serial console.
#
# Nothing is cross-compiled and nothing is rebuilt inside the machine. The binaries are
# this host's: glibc is forward compatible, the host's is older than the image's, and
# the scripts' `ensure_current` only rebuilds when cargo is present, which inside the
# machine it is not. So the rebuild happens here, before the binaries are packed: the
# same `ensure_current` each suite would run, for the command-line tool, the static
# helper and the archive dumper. It did not, once. The runner tested that each binary
# existed and copied it, and then built the end-to-end test binary -- a build that, as
# a side effect, also rebuilt the command-line tool, after the copy had been taken. A
# run on a tree whose last commit changed provisioning carried the previous commit's
# tool into the machine, where a suite failed with the previous commit's message, and
# the failure was chased as if it were the current code's. What runs is now the same
# binary `scripts/ci.sh` would have run, on a kernel that can carry it, and current.
#
# # Why systemd.run=, which tests/image_boot.sh deliberately does not use
#
# That file lists three reasons it rejected `systemd.run=` for the image's self-test:
# the unit's cgroup is killed when its main process exits, the default success action
# in PID 1 is poweroff, and a foreground command blocks the unit the boot waits on.
# None of those is a problem here, and two are the point. These suites are synchronous
# from start to finish, so there is nothing backgrounded to be killed; the run *is* the
# boot, so blocking it is correct; and a machine that powers itself off when the tests
# finish is exactly what a harness wants. The image needs a unit of its own because its
# self-test has to coexist with a normal boot. This does not.
#
# # What the fifth needs
#
# tests/qemu_boot.sh boots a provisioned stick under UEFI firmware. Running it whole in
# the machine would mean QEMU inside QEMU with no hardware virtualization under either,
# which is not a test anyone would wait for, and for a long time it stayed skipped on a
# host without device-mapper. It has three stages now, and this runs each where it can
# run: the test image is built here with xorriso, which the image does not carry; the
# machine provisions the stick around it and leaves the stick on the scratch disk; and
# once the machine has powered off, debugfs lifts the stick off that disk without
# mounting it -- mounting would need a loop device, the thing this host lacks -- and the
# boot stage runs here, with the firmware, as the workflow runs it.
#
# Emulation is the cost. There is no /dev/kvm in the environment this was written for,
# so everything runs under TCG, and Argon2id at the shipped cost -- 256 MiB and four
# iterations, per keyslot, deliberately -- is the slowest thing in it. Measured there:
# about seven minutes for duress_e2e, nine for initramfs_archive, ten for payload_e2e
# and nineteen for end_to_end, against seconds on real hardware. The timeout below is
# per suite and generous against those.
#
# Needs qemu-system-x86_64, OVMF, xorriso, a built image, and the three binaries the
# suites use: the command-line tool, the static musl unlock helper, and the archive
# builder. No root: the tests need to be root inside the machine, where they already
# are, and nothing here touches this host's devices. Skips unless
# OUBLIETTE_REQUIRE_DM_VM=1.

set -eu

# --help prints the header above, as scripts/ci.sh does. The first argument is otherwise
# the suite to run, read further down; before this, `--help` was taken for a suite name
# and the script went on to build the test binaries and boot a machine to look for it.
#
# The header is every comment line from the second line to the first that is not one.
# This was `sed -n '2,63p'` while the header ran to line seventy, so --help stopped in
# the middle of the paragraph on emulation and never printed the one that says what the
# script needs and which variable makes a skip a failure. A line range is a count that
# nothing keeps current; tests/harness_checks.sh now compares the output with the file.
case "${1:-}" in
    -h | --help)
        awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"
        exit 0
        ;;
esac

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ISO="${OUBLIETTE_IMAGE:-$ROOT/out/oubliette-installer.iso}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
OUBLIETTE="${OUBLIETTE:-$ROOT/target/debug/oubliette}"
UNLOCK="${UNLOCK:-$ROOT/target/x86_64-unknown-linux-musl/initramfs/oubliette-unlock}"
DUMP="${DUMP_ARCHIVE:-$ROOT/target/debug/examples/dump_archive}"
# Argon2id at the shipped cost wants 256 MiB per derivation and the live system wants
# the rest. 4 GiB is where a run stops failing for memory and starts failing for bugs.
MEMORY="${OUBLIETTE_DM_VM_MEMORY:-4096}"
# Per suite, not for the whole run. See the note on emulation above.
SUITE_TIMEOUT="${OUBLIETTE_DM_VM_TIMEOUT:-5400}"
# The suites create a 2 GiB disk at the largest, one at a time, and delete it after.
# Sparse, so this costs what it uses.
SCRATCH_SIZE="${OUBLIETTE_DM_VM_SCRATCH:-8G}"

# All three checked here, before anything is built. A bad one used to surface only when
# QEMU was launched -- after the test binaries were compiled and the payload packed --
# as QEMU's own complaint about `-m abc`, naming neither the variable nor what it wanted.
case "$MEMORY" in
    *[!0-9]* | '')
        echo "FAIL: OUBLIETTE_DM_VM_MEMORY must be a whole number of MiB, not '$MEMORY'" >&2
        exit 2 ;;
esac
case "$SUITE_TIMEOUT" in
    *[!0-9]* | '')
        echo "FAIL: OUBLIETTE_DM_VM_TIMEOUT must be a whole number of seconds, not '$SUITE_TIMEOUT'" >&2
        exit 2 ;;
esac
# Digits with one optional K, M, G or T, which is what truncate -s is given.
case "${SCRATCH_SIZE%[KMGT]}" in
    *[!0-9]* | '')
        echo "FAIL: OUBLIETTE_DM_VM_SCRATCH must be a size like 8G, not '$SCRATCH_SIZE'" >&2
        exit 2 ;;
esac

# Default: every dm-gated suite. Override by naming them as arguments. The suites that
# exist, named once: the default when none is asked for, the list a request is checked
# against, and the list the refusal prints.
KNOWN="end_to_end duress_e2e initramfs_archive payload_e2e qemu_boot"
SUITES=${*:-$KNOWN}

# Every requested name checked here, before anything is built or booted. A misspelled
# one used to be discovered inside the machine, where the runner reports it as a skip
# and the host counts that skip as a failure: the test binaries were built and a kernel
# booted to learn that payload_e2e had been typed with a hyphen. A name is the one
# thing this script can check for free, so it is checked first.
for s in $SUITES; do
    ok=0
    for k in $KNOWN; do
        [ "$s" = "$k" ] && ok=1
    done
    [ "$ok" = 1 ] || { echo "FAIL: no suite named '$s'. The suites are: $KNOWN" >&2; exit 2; }
done

require() {
    if [ "${OUBLIETTE_REQUIRE_DM_VM:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_DM_VM=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

[ -r "$ISO" ] || require "$ISO does not exist (run image/build.sh first)"
# debugfs is e2fsprogs', and is how the fifth suite's stick comes back off the scratch
# disk without a loop device to mount it with.
for t in qemu-system-x86_64 xorriso tar truncate debugfs; do
    command -v "$t" >/dev/null 2>&1 || require "$t is not installed"
done
[ -r "$OVMF_CODE" ] || require "$OVMF_CODE is not readable (install ovmf)"
[ -r "$OVMF_VARS" ] || require "$OVMF_VARS is not readable (install ovmf)"
# Rebuilt before they are packed, not merely checked for -- see the header. A host
# without cargo gets whatever is built, as the suites themselves would.
# shellcheck source=tests/lib-rebuild.sh
. "$ROOT/tests/lib-rebuild.sh"
ensure_current "$OUBLIETTE" build -p oubliette-cli ||
    require "$OUBLIETTE is not built (cargo build -p oubliette-cli)"
ensure_current "$UNLOCK" build -p oubliette-unlock --profile initramfs \
    --target x86_64-unknown-linux-musl ||
    require "$UNLOCK is not built (cargo build -p oubliette-unlock \
--profile initramfs --target x86_64-unknown-linux-musl)"
# tests/initramfs_archive.sh builds the concatenated initramfs with this, and used to
# do it through `cargo run`, which is the one thing in these suites that needed a
# toolchain at test time rather than a built binary. It takes DUMP_ARCHIVE the way the
# other two take OUBLIETTE and UNLOCK, so carrying it is all that is needed.
ensure_current "$DUMP" build -p oubliette-boot --example dump_archive ||
    require "$DUMP is not built (cargo build -p oubliette-boot --example dump_archive)"

WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

say() { printf '==> %s\n' "$*"; }
fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# ------------------------------------------------------------------ the machine's parts

# Kernel, initramfs and command line all come out of the image, so this tests the
# built artifact rather than a separately assembled one -- the same reasoning, and the
# same three extractions, as run 2 of tests/image_boot.sh.
xorriso -osirrox on -indev "$ISO" \
    -extract /live/vmlinuz "$WORK/vmlinuz" \
    -extract /live/initrd.img "$WORK/initrd.img" \
    -extract /EFI/BOOT/grub.cfg "$WORK/grub.cfg" >/dev/null 2>&1 ||
    fail "could not extract the kernel, initramfs and grub.cfg from $ISO"
if [ ! -s "$WORK/vmlinuz" ] || [ ! -s "$WORK/initrd.img" ]; then
    fail "the image does not carry /live/vmlinuz and /live/initrd.img"
fi
SHIPPED=$(sed -n 's|^[[:space:]]*linux[[:space:]]\+/live/vmlinuz[[:space:]]\+||p' \
    "$WORK/grub.cfg" | head -1)
[ -n "$SHIPPED" ] || fail "no 'linux /live/vmlinuz' line found in the image's grub.cfg"
say "booting the image's own kernel, on its own command line"

# The payload disk is a tar with no filesystem on it. `tar xf /dev/disk/...` reads a
# block device as happily as a file and stops at the end-of-archive marker, which saves
# needing a filesystem the host can write -- mounting one would need a loop device, and
# a loop device is the thing this machine is being booted to get.
PAY="$WORK/payload"
mkdir -p "$PAY/tests" "$PAY/target/debug/examples" \
    "$PAY/target/x86_64-unknown-linux-musl/initramfs" "$PAY/bin" "$PAY/lib"
cp "$ROOT"/tests/*.sh "$PAY/tests/"
# The runner decides whether a suite exists by testing -x, so a lost execute bit would
# be reported as a missing suite rather than as the packaging mistake it is.
chmod +x "$PAY"/tests/*.sh
cp "$OUBLIETTE" "$PAY/target/debug/oubliette"
cp "$UNLOCK" "$PAY/target/x86_64-unknown-linux-musl/initramfs/oubliette-unlock"
# Laid out at the path the suite defaults to, relative to its own $ROOT, so nothing in
# the machine has to set DUMP_ARCHIVE.
cp "$DUMP" "$PAY/target/debug/examples/dump_archive"

# The fifth suite's test image, built here because the machine has no xorriso. Its own
# iso stage builds it, so there is one description of that image.
case " $SUITES " in
    *" qemu_boot "*)
        mkdir -p "$PAY/qemu-boot"
        OUBLIETTE_QEMU_BOOT_STAGE=iso OUBLIETTE_QEMU_BOOT_ISO="$PAY/qemu-boot/test.iso" \
            OUBLIETTE_REQUIRE_QEMU=1 sh "$ROOT/tests/qemu_boot.sh" > "$WORK/qemu-boot-iso.log" 2>&1 ||
            { cat "$WORK/qemu-boot-iso.log" >&2; fail "could not build the test image for qemu_boot"; }
        ;;
esac

# The one tool the suites need that the image does not carry: tests/payload_e2e.sh
# builds two ISOs to copy onto the stick. Shipped with its own libraries rather than
# assuming the image has them, and reached through PATH, so the script needs no
# knowledge of any of this.
if command -v xorriso >/dev/null 2>&1; then
    cp "$(command -v xorriso)" "$PAY/bin/xorriso.real"
    ldd "$(command -v xorriso)" | awk '$3 ~ /^\// {print $3}' |
        grep -vE 'ld-linux|/libc\.so|/libm\.so|/libgcc_s\.so|/libpthread\.so|/libdl\.so' |
        while IFS= read -r lib; do cp "$lib" "$PAY/lib/"; done
    cat > "$PAY/bin/xorriso" <<'WRAP'
#!/bin/sh
exec env LD_LIBRARY_PATH="/mnt/dmvm/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    /mnt/dmvm/bin/xorriso.real "$@"
WRAP
    chmod +x "$PAY/bin/xorriso"
fi

# The runner, which is what actually executes inside the machine. Everything it prints
# with a DMVM prefix is this harness's protocol; everything else is the suites' own
# output, kept on the console because a failure is unreadable without it.
cat > "$PAY/run.sh" <<'RUNNER'
#!/bin/sh
# Runs as root in the booted live system, from /mnt/dmvm, which the kernel command
# line has already made: the scratch disk formatted, mounted there, and this payload
# unpacked into it. $1 is the suite to run.
set -u
suite="$1"
root=/mnt/dmvm

echo "DMVM boot ok"
# Printed because the one thing that broke here was a mount option: /run is noexec on
# this image, so a payload unpacked there cannot execute -- not the scripts and not
# the binaries they are carrying. Having the options on the console turns that from a
# bisect into a glance.
echo "DMVM diag $(awk '$2 == "/run" || $2 == "/mnt/dmvm" { print $2" ("$4")" }' \
    /proc/mounts | tr '\n' ' ')"
[ -e /dev/mapper/control ] ||
    { echo "DMVM fatal /dev/mapper/control is missing"; exit 1; }
dmsetup version >/dev/null 2>&1 || { echo "DMVM fatal device-mapper is unusable"; exit 1; }
echo "DMVM dm ok"

# The suites create disk images of up to 2 GiB and mktemp honors TMPDIR. /tmp here is
# a tmpfs sized from RAM, so without this the largest suite fails for memory in a way
# that looks like a bug.
mkdir -p "$root/work" || { echo "DMVM fatal could not make $root/work"; exit 1; }
TMPDIR="$root/work"
export TMPDIR
PATH="$root/bin:$PATH"
export PATH
# Belt to the mount's braces: tar preserves modes, but a payload that arrived without
# them would fail as "no such suite" rather than as the packaging bug it is.
chmod +x "$root"/run.sh "$root"/tests/*.sh "$root"/bin/* 2>/dev/null || true
echo "DMVM scratch ok"

# These turn a suite's own "skipping: ..." into the failure it is here: this machine
# was booted to provide exactly what they ask for, so a skip means the harness is
# wrong, not that the check is unavailable. Both names are set because the suites do
# not share one -- payload_e2e.sh reads the exFAT one.
OUBLIETTE_REQUIRE_E2E=1
OUBLIETTE_REQUIRE_EXFAT=1
export OUBLIETTE_REQUIRE_E2E OUBLIETTE_REQUIRE_EXFAT

case "$suite" in
    end_to_end)
        bin="$root/tests/end_to_end-bin"
        if [ ! -x "$bin" ]; then
            echo "DMVM result $suite skip 0 (no test binary in the payload)"
        else
            "$bin" --test-threads=1
            rc=$?
            if [ "$rc" = 0 ]; then
                echo "DMVM result $suite ok $rc"
            else
                echo "DMVM result $suite fail $rc"
            fi
        fi
        ;;
    qemu_boot)
        # The provision stage only: the image came in the payload, the stick goes out
        # on the scratch disk for the host to boot. See the header.
        script="$root/tests/qemu_boot.sh"
        if [ ! -x "$script" ]; then
            echo "DMVM result $suite skip 0 (no $script)"
        else
            mkdir -p "$root/out"
            # OUBLIETTE_REQUIRE_QEMU is the flag this script's require() reads; without
            # it a missing tool inside the machine would print "skipping" and exit 0,
            # and the line below would report the stage ok. The two flags exported above
            # are the other suites' names for the same thing.
            OUBLIETTE_REQUIRE_QEMU=1 OUBLIETTE_QEMU_BOOT_STAGE=provision \
                OUBLIETTE_QEMU_BOOT_ISO="$root/qemu-boot/test.iso" \
                OUBLIETTE_QEMU_BOOT_STICK="$root/out/qemu-boot-stick.img" "$script"
            rc=$?
            # So the stick is on the disk, not in the page cache, when the host reads
            # the disk after the machine powers off.
            sync
            if [ "$rc" = 0 ]; then
                echo "DMVM result $suite ok $rc"
            else
                echo "DMVM result $suite fail $rc"
            fi
        fi
        ;;
    *)
        script="$root/tests/$suite.sh"
        if [ ! -x "$script" ]; then
            echo "DMVM result $suite skip 0 (no $script)"
        else
            "$script"
            rc=$?
            if [ "$rc" = 0 ]; then
                echo "DMVM result $suite ok $rc"
            else
                echo "DMVM result $suite fail $rc"
            fi
        fi
        ;;
esac

echo "DMVM done"
RUNNER
chmod +x "$PAY/run.sh"

# The Rust suite is a test binary rather than a script. Built here if cargo can,
# because the machine has no cargo; absent, the runner reports it skipped and says why
# rather than passing silently.
if command -v cargo >/dev/null 2>&1; then
    say "building the end-to-end test binary"
    # The path is taken from cargo's own JSON rather than guessed, because
    # target/debug/deps holds one end_to_end-HASH per build configuration and the
    # newest by mtime is not reliably the one just built. jq is not assumed: the
    # executable field is extracted with sed, from the line that also names this
    # target, so a different crate's artifact cannot be picked up.
    E2E=$(cd "$ROOT" && cargo test -p oubliette-cli --test end_to_end --no-run \
        --message-format=json 2>/dev/null |
        grep -F '"name":"end_to_end"' |
        sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)
    if [ -n "${E2E:-}" ] && [ -x "$E2E" ]; then
        cp "$E2E" "$PAY/tests/end_to_end-bin"
        say "carrying $(basename "$E2E")"
    else
        say "could not build the end-to-end test binary; it will report as skipped"
    fi
fi

# -------------------------------------------------------------------------- the run

truncate -s "$SCRATCH_SIZE" "$WORK/scratch.img"
LOG="$WORK/serial.log"

# Where the per-suite consoles go, decided now rather than after a suite has run: out/
# is created by the image build, which runs as root, and this harness deliberately does
# not -- so on a tree whose out/ a root build owns, writing there fails. Finding that
# out an hour into emulation, with the console that would explain it in the file that
# could not be written, is the one failure mode worth spending six lines on.
LOGDIR="$ROOT/out"
if ! mkdir -p "$LOGDIR" 2>/dev/null || ! : > "$LOGDIR/.dmvm-writable" 2>/dev/null; then
    LOGDIR=$(mktemp -d)
    say "$ROOT/out is not writable, so the consoles go to $LOGDIR"
fi
rm -f "$LOGDIR/.dmvm-writable" 2>/dev/null || true
console() { sed -e 's/\x1b\[[0-9;]*[A-Za-z]//g' -e 's/\r//g' "$LOG" 2>/dev/null; }

run_suite() {
    _suite="$1"
    tar cf "$WORK/payload.tar" -C "$PAY" .
    # QEMU wants a raw disk whose size is a multiple of the sector size. tar pads to
    # 10240, which already is one, but the file is rounded here rather than relied on.
    truncate -s "$(((($(stat -c%s "$WORK/payload.tar") + 511) / 512) * 512))" \
        "$WORK/payload.tar"
    cp "$OVMF_VARS" "$WORK/vars.fd"
    : > "$LOG"

    # Spaces inside systemd.run= are grouped by the double quotes, which systemd's
    # command-line parser honors; `\x20` is a dracut convention and systemd does not
    # decode it, which costs a run to discover. The inner command does only enough to
    # reach the runner, so that everything else can be edited without touching a
    # kernel command line.
    #
    # The payload is unpacked onto the scratch disk rather than into /run, which was
    # the obvious place and is wrong: /run is noexec on this image, so neither the test
    # scripts nor the binaries they carry can be executed from it -- `exec: Permission
    # denied`, which reads like a lost mode bit and is not one. The scratch disk is also
    # where the suites need room anyway, so one filesystem serves both.
    _scratch=/dev/disk/by-id/virtio-oubscratch
    _inner="mkdir -p /mnt/dmvm;"
    _inner="$_inner mkfs.ext4 -q -F $_scratch;"
    _inner="$_inner mount $_scratch /mnt/dmvm;"
    _inner="$_inner tar xf /dev/disk/by-id/virtio-oubpayload -C /mnt/dmvm;"
    _inner="$_inner exec /mnt/dmvm/run.sh $_suite"
    _append="$(printf '%s' "$SHIPPED" | sed 's/\bquiet\b//; s/\bsplash\b//')"
    _append="$_append plymouth.enable=0 console=ttyS0,115200"
    _append="$_append systemd.run=\"/bin/sh -c '$_inner'\""
    _append="$_append systemd.run_success_action=poweroff"
    _append="$_append systemd.run_failure_action=poweroff"

    set +e
    timeout "$SUITE_TIMEOUT" qemu-system-x86_64 \
        -machine q35,accel=tcg \
        -m "$MEMORY" \
        -smp 2 \
        -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF_CODE" \
        -drive if=pflash,format=raw,unit=1,file="$WORK/vars.fd" \
        -drive file="$ISO",format=raw,if=none,id=usbstick,readonly=on \
        -device usb-ehci,id=ehci \
        -device usb-storage,bus=ehci.0,drive=usbstick \
        -drive file="$WORK/scratch.img",format=raw,if=none,id=scratch \
        -device virtio-blk-pci,drive=scratch,serial=oubscratch \
        -drive file="$WORK/payload.tar",format=raw,if=none,id=payload,readonly=on \
        -device virtio-blk-pci,drive=payload,serial=oubpayload \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0 \
        -kernel "$WORK/vmlinuz" \
        -initrd "$WORK/initrd.img" \
        -append "$_append" \
        -serial "file:$LOG" \
        -display none \
        -no-reboot \
        2>"$WORK/qemu.err"
    _rc=$?
    set -e
    if [ "$_rc" -ne 0 ] && [ "$_rc" -ne 124 ]; then
        [ -s "$WORK/qemu.err" ] && cat "$WORK/qemu.err" >&2
        fail "qemu exited $_rc running $_suite"
    fi
    [ -s "$LOG" ] || fail "nothing was written to the serial console running $_suite"
}

passed=0
failed=0
skipped=0
for suite in $SUITES; do
    say "$suite"
    run_suite "$suite"
    # Kept outside $WORK, which the exit trap deletes. A suite that fails after an hour
    # of emulation is not something anyone wants to reproduce to read the console, and
    # the 60 lines printed below are rarely the 60 that matter.
    cp "$LOG" "$LOGDIR/dm_in_vm-$suite.log"

    # The verdict is the console's, never qemu's exit code: a timeout is how a good run
    # of tests/image_boot.sh ends too, and a machine that powered off cleanly after a
    # failing suite exits 0.
    if ! console | grep -qF "DMVM boot ok"; then
        echo "--- serial console (last 60 lines) ---" >&2
        console | tail -60 >&2
        fail "$suite: the machine never reached the runner"
    fi
    if ! console | grep -qF "DMVM dm ok"; then
        fail "$suite: device-mapper was not usable inside the machine, which is \
the one thing it was booted for"
    fi
    line=$(console | sed -n "s/^.*DMVM result $suite \(.*\)$/\1/p" | tail -1)
    if [ -z "$line" ]; then
        echo "--- serial console (last 60 lines) ---" >&2
        console | tail -60 >&2
        fail "$suite: started but never reported a result (timed out at \
${SUITE_TIMEOUT}s?)"
    fi
    verdict=${line%% *}
    case "$verdict" in
        ok)
            if [ "$suite" = qemu_boot ]; then
                # The machine's half is done: the stick is on the scratch disk. This
                # half boots it, here, with the firmware. debugfs reads the ext4 image
                # directly; the machine unmounted it cleanly on its way down.
                stick="$WORK/qemu-boot-stick.img"
                if ! debugfs -R "dump /out/qemu-boot-stick.img $stick" "$WORK/scratch.img" \
                    > "$WORK/debugfs.log" 2>&1 || [ ! -s "$stick" ]; then
                    failed=$((failed + 1))
                    echo "  FAIL  $suite (the machine provisioned the stick, but it could not be read off the scratch disk)"
                    cat "$WORK/debugfs.log" >&2
                    continue
                fi
                if ! OUBLIETTE_QEMU_BOOT_STAGE=boot OUBLIETTE_QEMU_BOOT_STICK="$stick" \
                    OUBLIETTE_REQUIRE_QEMU=1 sh "$ROOT/tests/qemu_boot.sh" > "$WORK/qemu-boot-host.log" 2>&1; then
                    failed=$((failed + 1))
                    echo "  FAIL  $suite (the stick the machine provisioned did not boot here)"
                    sed 's/^/      /' "$WORK/qemu-boot-host.log" >&2
                    continue
                fi
                rm -f "$stick"
            fi
            passed=$((passed + 1))
            echo "  ok    $suite"
            ;;
        skip)
            # Counted as a failure, not reported and forgotten. A suite only reports
            # skip from inside the machine when its script or binary is not in the
            # payload, which is a packaging mistake here -- and the machine was booted
            # precisely to supply what these suites ask for, so there is nothing left
            # for a skip to legitimately mean. Letting one pass is how this harness
            # would print its success sentence, and scripts/ci.sh print ok, for checks
            # that never ran.
            skipped=$((skipped + 1))
            failed=$((failed + 1))
            echo "  FAIL  $suite (reported skip, which inside the machine is a \
packaging mistake: ${line#skip })"
            ;;
        *)
            failed=$((failed + 1))
            echo "  FAIL  $suite ($line)"
            echo "--- $suite, last 60 console lines ---" >&2
            console | tail -60 >&2
            echo "--- the whole console: $LOGDIR/dm_in_vm-$suite.log ---" >&2
            ;;
    esac
done

echo
echo "$passed passed, $failed failed, $skipped skipped"
[ "$failed" -eq 0 ] || exit 1
[ "$passed" -gt 0 ] || require "no suite ran"
echo "$passed of the device-mapper suites pass inside a machine that has \
device-mapper."
