#!/bin/sh
# The whole duress chain, against a real device, through the static helper.
#
# This is the test that caught the bug worth catching: provisioning read the FIRST line
# of --passphrase-file once per container, so all three containers were sealed with the
# same passphrase -- which made the duress passphrase identical to the real one. Every
# unit test passed. Only driving the real helper against a real stick showed it.
#
# Needs root (loop devices, sgdisk) and the provisioning tools. Skips otherwise unless
# OUBLIETTE_REQUIRE_E2E=1.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUBLIETTE="${OUBLIETTE:-$ROOT/target/debug/oubliette}"
UNLOCK="${UNLOCK:-$ROOT/target/x86_64-unknown-linux-musl/initramfs/oubliette-unlock}"

require() {
    if [ "${OUBLIETTE_REQUIRE_E2E:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_E2E=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

[ "$(id -u)" = "0" ] || require "not root"
for t in losetup sgdisk mkfs.vfat mkfs.exfat mkfs.ext4 cryptsetup blkid grub-mkimage mcopy mtype; do
    command -v "$t" >/dev/null 2>&1 || require "$t is not installed"
done

# Provisioning creates a filesystem inside every container, which can only be written
# through the device-mapper mapping. A container usually cannot, so this is a skip like
# the others rather than a failure. The same question provisioning itself asks: see
# tests/lib-device-mapper.sh.
# shellcheck source=tests/lib-device-mapper.sh
. "$ROOT/tests/lib-device-mapper.sh"
if ! device_mapper_usable; then
    require "device-mapper is not usable: $(device_mapper_reason)"
fi
[ -x "$OUBLIETTE" ] || require "$OUBLIETTE is not built (cargo build -p oubliette-cli)"
[ -x "$UNLOCK" ] || require "$UNLOCK is not built (cargo build -p oubliette-unlock --profile initramfs --target x86_64-unknown-linux-musl)"

# A binary older than its sources fails deep and describes the symptom rather than the
# cause; the rebuild, and the reasoning, live in tests/lib-rebuild.sh.
# shellcheck source=tests/lib-rebuild.sh
. "$ROOT/tests/lib-rebuild.sh"

# Reported directly rather than through fail(), which is defined further down and tears
# down a loop device and a work tree that do not exist yet.
if ! ensure_current "$OUBLIETTE" build -p oubliette-cli; then
    echo "FAIL: $OUBLIETTE is missing or could not be rebuilt." >&2
    echo "      Run: cargo build -p oubliette-cli" >&2
    exit 1
fi
if ! ensure_current "$UNLOCK" build -p oubliette-unlock --profile initramfs \
    --target x86_64-unknown-linux-musl; then
    echo "FAIL: $UNLOCK is missing or could not be rebuilt." >&2
    echo "      Run: cargo build -p oubliette-unlock --profile initramfs \\" >&2
    echo "             --target x86_64-unknown-linux-musl" >&2
    exit 1
fi

# The helper finds the stick through /dev/disk/by-uuid, and udev owns that directory.
# Its persistent-storage rules do not exclude loop devices, so for a loop partition it
# creates the by-uuid link itself, and when it processes a remove event it deletes
# whatever link is at that path -- the one this test plants included -- then re-creates
# it on the add event that follows, once blkid has run. A partition table re-read, which
# sgdisk and partprobe do during provisioning, produces exactly that pair; measured in
# the device-mapper machine with udev 257, the link was missing in 2 of 20 polls over
# the second after one. A helper run in that gap finds no stick and reports no role,
# which is how GitHub's run 133 failed this test at the third passphrase after two had
# worked a moment earlier.
#
# So the test runs in a mount namespace of its own with a private, empty
# /dev/disk/by-uuid: the link planted below is the only thing there, and nothing udev
# does to the real directory reaches it. Re-executed here rather than wrapped by the
# caller, so `sudo ./tests/duress_e2e.sh` stays the documented way to run it. The
# variable is how the re-executed copy knows not to do it again. Before the work
# directory exists, because exec runs no EXIT trap: the first version re-executed after
# mktemp and left one empty directory behind on every run.
if [ "${OUBLIETTE_TEST_PRIVATE_BY_UUID:-}" != "1" ]; then
    command -v unshare > /dev/null 2>&1 || require "unshare is not installed"
    mkdir -p /dev/disk/by-uuid
    export OUBLIETTE_TEST_PRIVATE_BY_UUID=1
    # shellcheck disable=SC2016  # the inner sh expands these, which is the point.
    exec unshare -m sh -c \
        'mount -t tmpfs -o mode=0755 tmpfs /dev/disk/by-uuid && exec "$0" "$@"' "$0" "$@"
fi

WORK=$(mktemp -d)
LOOP=""
cleanup() {
    # Only the mappings and mountpoint this script makes, by their own distinctive
    # names. A cleanup that closed "oubliette" -- the production mapper name from
    # boot.conf -- would tear down a container the operator had open on their own
    # machine.
    umount "$WORK/mnt" 2>/dev/null || true
    for m in duress-e2e-cover duress-e2e-panic duress-e2e-after; do
        cryptsetup close "$m" 2>/dev/null || true
    done
    # The helper attaches a bounded loop device per open and `cryptsetup close` does not
    # detach it, so each open leaves one behind. Only the ones backed by this test's own
    # image, found by backing file rather than by `losetup -D`, which would detach every
    # loop device on the machine.
    if [ -n "${WORK:-}" ] && [ -e "$WORK/stick.img" ]; then
        for l in $(losetup -j "$WORK/stick.img" -O NAME --noheadings 2>/dev/null || true); do
            losetup -d "$l" 2>/dev/null || true
        done
    fi
    # And any loop device the helper attached that is still there: `--open` detaches
    # its own lazily, so it goes when its mapping is closed, but a test that fails
    # with a mapping open leaves both. `losetup -j` on the image does not list them:
    # their backing file is the partition node, not the image. Asked through the
    # partition nodes, then.
    if [ -n "$LOOP" ]; then
        for p in "$LOOP"p*; do
            [ -e "$p" ] || continue
            for l in $(losetup -j "$p" -O NAME --noheadings 2>/dev/null || true); do
                losetup -d "$l" 2>/dev/null || true
            done
        done
        losetup -d "$LOOP" 2>/dev/null || true
    fi
    if [ -n "${UUID:-}" ]; then
        rm -f "/dev/disk/by-uuid/$UUID" 2>/dev/null || true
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
    exit 1
}

MIB=$((1024 * 1024))
cat > "$WORK/recipe.toml" <<EOF
format_version = 1
name = "duress-e2e"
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
slot = 3
role = "normal"

[[container]]
name = "cover"
bytes = $((64 * MIB))
slot = 0
role = "decoy"

# The duress passphrase is a second passphrase for the decoy above, not a volume of
# its own: no size, and "opens" names what it opens. A duress entry with an extent of
# its own opened a volume nobody had prepared, and destroyed the decoy when it ran.
[[container]]
name = "panic"
bytes = 0
slot = 7
role = "duress"
opens = "cover"
EOF

printf 'work-passphrase\ncover-passphrase\npanic-passphrase\n' > "$WORK/pw.txt"

truncate -s $((1024 * MIB)) "$WORK/stick.img"
LOOP=$(losetup -fP --show "$WORK/stick.img")
"$OUBLIETTE" provision --recipe "$WORK/recipe.toml" --device "$LOOP" --yes \
    --passphrase-file "$WORK/pw.txt" > "$WORK/provision.log" 2>&1 ||
    { cat "$WORK/provision.log" >&2; fail "provisioning failed"; }
ok "provisioned a stick with two volumes and three passphrases"

MTOOLS_SKIP_CHECK=1 mtype -i "${LOOP}p1" ::/EFI/oubliette/boot.conf > "$WORK/boot.conf" 2>/dev/null ||
    fail "boot.conf was not installed on the ESP"
[ -s "$WORK/boot.conf" ] || fail "boot.conf is empty"
ok "boot.conf was installed on the ESP for the initramfs hooks"

UUID=$(grep '^OUBLIETTE_PAYLOAD_UUID=' "$WORK/boot.conf" | cut -d= -f2)
[ -n "$UUID" ] || fail "boot.conf has no payload UUID"
# Planted in this test's private /dev/disk/by-uuid, mounted at the top: see there for
# why it must be the test's own.
ln -sf "${LOOP}p2" "/dev/disk/by-uuid/$UUID"

# The helper's stderr and exit status are kept, for a failure to show. Run 133 on
# GitHub failed here with "panic passphrase did not report 'duress'" and nothing else
# to go on: the two passphrases before it had worked, role_of had discarded the
# helper's stderr, and the message described the symptom and nothing of the cause.
role_of() {
    if printf '%s' "$1" | "$UNLOCK" --config "$WORK/boot.conf" --print-role 2> "$WORK/role.err"; then
        :
    else
        echo "(the helper exited $?)" >> "$WORK/role.err"
    fi
}
helper_said() {
    sed 's/^/  helper: /' "$WORK/role.err" 2> /dev/null
}
# expect_role <passphrase> <role> [what it means when wrong]
expect_role() {
    got=$(role_of "$1")
    [ "$got" = "$2" ] || fail "${3:-$1 did not report $2}
  $1 reported '$got', wanted '$2'
$(helper_said)"
}
# expect_no_role <passphrase> <what it means when something was reported>
expect_no_role() {
    got=$(role_of "$1")
    [ -z "$got" ] || fail "$2
  $1 reported '$got', wanted nothing
$(helper_said)"
}

# THE regression check: each passphrase opens, with the role it was sealed with. The
# decoy reports `normal`: it is sealed as an ordinary volume, because its passphrase is
# the one a person is told to hand over and whoever holds it reads this byte. That the
# work and cover passphrases open different volumes is checked below, by writing
# through one and reading through the other.
expect_role work-passphrase normal
expect_role cover-passphrase normal "the decoy reported something other than an ordinary volume"
expect_role panic-passphrase duress
ok "each passphrase opens with the role it was sealed with"

expect_no_role definitely-not-a-passphrase "a wrong passphrase reported a role"
ok "a wrong passphrase reports nothing"

# THE check this file was missing, and the one the bug lived behind.
#
# A duress passphrase must open *the decoy's volume* -- the one with the plausible
# content in it. It used to open a volume of its own: `plan` gave the duress entry its
# own extent, its own LUKS2 header and its own empty filesystem, so what opened under
# coercion was a volume nobody had ever written to, and the duress wipe then destroyed
# the decoy that had been prepared.
#
# Every test of the duress *policy* built its vault by hand and sealed the duress slot
# with the decoy's extent -- the correct arrangement -- so none of them could see that
# the planner produced a different one. The only way to catch it is to write through one
# passphrase and read through the other.
open_as() {
    printf '%s' "$1" | "$UNLOCK" --config "$WORK/boot.conf" --open --mapper "$2" \
        > /dev/null 2>&1
}
close_mapper() {
    cryptsetup close "$1" 2>/dev/null || true
}

mkdir -p "$WORK/mnt"
open_as cover-passphrase duress-e2e-cover || fail "the decoy passphrase did not open"
mount "/dev/mapper/duress-e2e-cover" "$WORK/mnt" || fail "the decoy volume did not mount"
echo "the plausible content" > "$WORK/mnt/decoy-marker"
sync
umount "$WORK/mnt"
close_mapper duress-e2e-cover
ok "wrote a marker into the decoy through the decoy passphrase"

# Closing the mapping is all it takes to let go of the stick. The helper detaches its
# loop device right after the open, which the kernel turns into "go away when the
# mapping does"; it used to leave it attached, bound to the persistence partition at
# the container's exact offset and size, for `losetup -a` and sysfs to show for the
# rest of the session. udev may still hold the loop device for a moment after the
# close, so this waits a little for the release.
left=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
    left=$(losetup -j "${LOOP}p3" -O NAME --noheadings 2> /dev/null || true)
    [ -z "$left" ] && break
    sleep 1
done
[ -z "$left" ] || fail "the helper's loop device outlived the volume it was built for:
$(losetup -a 2> /dev/null)"
ok "the helper's loop device goes away when the volume is closed"

# The duress passphrase is deliberately NOT opened here. `--open` runs the duress
# action first and unconditionally -- that is the whole of what the initramfs hooks
# call -- so opening with the duress passphrase performs the wipe. Reading the marker
# back through it belongs after the wipe section below, where that is what is being
# tested anyway.

# A duress passphrase that is not duress must do nothing.
printf 'work-passphrase' | "$UNLOCK" --config "$WORK/boot.conf" --execute-duress >/dev/null 2>&1
expect_role cover-passphrase normal "--execute-duress acted on a non-duress passphrase"
ok "--execute-duress does nothing for a non-duress passphrase"

# Now the real thing.
printf 'panic-passphrase' | "$UNLOCK" --config "$WORK/boot.conf" --execute-duress \
    > "$WORK/duress.out" 2> "$WORK/duress.err" || fail "--execute-duress failed"
ok "the duress action ran"

[ ! -s "$WORK/duress.out" ] || fail "a duress unlock printed to stdout: $(cat "$WORK/duress.out")"
[ ! -s "$WORK/duress.err" ] || fail "a duress unlock printed to stderr: $(cat "$WORK/duress.err")"
ok "the duress action printed nothing on either stream"

expect_no_role work-passphrase "the real passphrase still opens a slot after duress"
expect_no_role cover-passphrase "the decoy passphrase still opens a slot after duress"
ok "the other passphrases open nothing after the duress wipe"

# Still opens, and as an ordinary passphrase. It stopping would look abnormal when
# repeated; it still reporting `duress` would be proof, for whoever is given it
# afterwards, that a wipe was triggered. The scrub re-seals the slot it keeps.
expect_role panic-passphrase normal \
    "after the wipe the duress passphrase must still open, as an ordinary passphrase"
ok "the duress passphrase still works, as an ordinary one, so repeating it looks unremarkable"

# And it still opens the decoy, with the decoy's content. This is the whole sentence
# DURESS.md makes: "after a duress unlock, the decoy opens with the duress passphrase
# and nothing else".
open_as panic-passphrase duress-e2e-after ||
    fail "the duress passphrase no longer opens anything after the wipe"
mount "/dev/mapper/duress-e2e-after" "$WORK/mnt" ||
    fail "the duress passphrase opened something unmountable after the wipe"
[ "$(cat "$WORK/mnt/decoy-marker" 2>/dev/null)" = "the plausible content" ] ||
    fail "after the duress wipe the decoy's content is gone, so the coercion visibly failed"
umount "$WORK/mnt"
close_mapper duress-e2e-after
ok "after the wipe, the duress passphrase still opens the decoy with its content intact"

# And the vault must still look like random bytes.
#
# The whole six-byte magic, not the four-byte prefix. The vault is 16 MiB of CSPRNG
# output and ciphertext by design, so a four-byte sequence occurs in it by chance:
# 2^24 windows times two patterns at 2^-32 is 0.78% of runs reporting a deniability
# failure that did not happen, on a perfectly good stick. In CI that is a red build
# teaching people to re-run rather than read. `LUKS2_MAGIC_PRIMARY` and
# `LUKS2_MAGIC_SECONDARY` in oubliette-vault are `LUKS\xba\xbe` and `SKUL\xba\xbe`,
# which is what a real header actually starts with and what the crate's own
# `find_luks_magic` looks for; at six bytes the chance of a false hit is about one in
# eight million runs.
#
# Counted with `grep -o | wc -l`, because `grep -c` counts matching *lines*: the old
# message said "occurrences" and would have reported 1 for a line containing two.
# Written to a file rather than spelled inline, because this script is POSIX sh and
# `$'\xba'` is a bashism. Two lines, two patterns; neither byte is a newline.
printf 'LUKS\272\276\nSKUL\272\276\n' > "$WORK/luks.pat"
magic=$(dd if="${LOOP}p3" bs=1M count=16 2>/dev/null |
    LC_ALL=C grep -aof "$WORK/luks.pat" | wc -l | tr -d ' ')
[ "${magic:-0}" = "0" ] || fail "the scrubbed vault contains $magic LUKS magic occurrence(s)"
ok "the vault exposes no LUKS magic after scrubbing"

echo
echo "$checks checks passed"
