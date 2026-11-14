#!/bin/sh
# The initramfs archive: read by GNU cpio, then driven against a real stick.
#
# Three things are checked here, and none of them can be checked by a unit test.
#
# 1. **GNU cpio agrees with our writer.** The unit tests in `oubliette-boot/src/cpio.rs`
#    parse the archive with a second parser written beside the first, which catches a
#    self-inconsistent writer but not a shared misreading of the `newc` format. GNU
#    cpio is a third implementation, and the one the kernel's own unpacker was written
#    against.
#
# 2. **The ORDER rewrite actually makes the hook run.** initramfs-tools does not glob
#    its hook directories: `run_scripts()` sources `ORDER` and nothing else, so a hook
#    present in the directory but absent from ORDER never runs and never warns. The
#    whole casper and live-boot path therefore rests on `/conf/conf.d/oubliette`
#    rewriting that file, which is shell operating on absolute paths and cannot be
#    unit-tested at all.
#
# 3. **The hook unlocks a real container.** Which is the bug this feature shipped with
#    and nearly shipped again: the hooks used to call the helper with no stdin, so it
#    read end-of-file, treated it as an empty passphrase, and reported that persistence
#    could not be unlocked while nothing at all was wrong with the vault.
#
# Checks 2 and 3 run inside a chroot built by tests/initramfs_sandbox.sh, because the
# hooks use the absolute paths they will have at boot and there is no honest way to test
# them other than to give them those paths.
#
# Check 1 needs only cpio. Checks 2 and 3 need root (loop devices, mounts, sgdisk) and
# the provisioning tools, and skip otherwise unless OUBLIETTE_REQUIRE_E2E=1.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUBLIETTE="${OUBLIETTE:-$ROOT/target/debug/oubliette}"
UNLOCK="${UNLOCK:-$ROOT/target/x86_64-unknown-linux-musl/initramfs/oubliette-unlock}"
# The archive builder, as a built binary rather than a `cargo run`. It is the only
# thing here that used to need cargo at test time, which meant this suite could not run
# anywhere the other two could -- tests/dm_in_vm.sh carries built binaries into a
# machine that has device-mapper, and has no cargo in it. Overridable and defaulted the
# same way as the two above, so a tree laid out like this one needs no environment.
DUMP_ARCHIVE="${DUMP_ARCHIVE:-$ROOT/target/debug/examples/dump_archive}"

require() {
    if [ "${OUBLIETTE_REQUIRE_E2E:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_E2E=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

# Ask cargo whether a binary is current, rather than comparing timestamps; one copy of
# that, with its reasoning, in tests/lib-rebuild.sh.
# shellcheck source=tests/lib-rebuild.sh
. "$ROOT/tests/lib-rebuild.sh"

command -v cpio > /dev/null 2>&1 || require "cpio is not installed"
if ! ensure_current "$UNLOCK" build -p oubliette-unlock --profile initramfs \
    --target x86_64-unknown-linux-musl; then
    echo "FAIL: $UNLOCK is missing or could not be rebuilt." >&2
    echo "      Run: cargo build -p oubliette-unlock --profile initramfs \\" >&2
    echo "             --target x86_64-unknown-linux-musl" >&2
    exit 1
fi
if ! ensure_current "$DUMP_ARCHIVE" build -p oubliette-boot --example dump_archive; then
    echo "FAIL: $DUMP_ARCHIVE is missing or could not be rebuilt." >&2
    echo "      Run: cargo build -p oubliette-boot --example dump_archive" >&2
    exit 1
fi

WORK=$(mktemp -d)
LOOP=""
SANDBOX_MAPPER=""
cleanup() {
    # The sandbox's mounts die with the unshare, but a device-mapper name does not:
    # it is global, so a mapping the sandbox opened and did not close outlives it, and
    # it holds the loop device below open. Closing it first is what makes the detach
    # that follows actually work -- and what stops the next run of this script finding
    # a stale mapper over a loop device whose backing file has been deleted.
    # Only a mapping over this test's own loop device. $SANDBOX_MAPPER is the
    # production name from boot.conf, and closing it blind would tear down a container
    # the operator has unlocked under that name on the machine running the tests.
    if [ -n "${SANDBOX_MAPPER:-}" ] && [ -n "$LOOP" ] &&
        cryptsetup status "$SANDBOX_MAPPER" 2> /dev/null | grep -q "$LOOP"; then
        cryptsetup close "$SANDBOX_MAPPER" 2> /dev/null || true
    fi
    # What else outlives it: the loop devices the helper attached over the stick's
    # partitions for the container extents, and the stick's own loop device.
    #
    # Only those. This used to detach every loop device that was not attached when the
    # script started -- `losetup -a` minus a snapshot -- which is every loop device any
    # other process attached while the test ran: another test in the same CI job, a
    # snap being mounted, a person's own image. Asked by backing device instead: the
    # helper's loops are over "$LOOP"p<n>, and `losetup -j` lists exactly the devices
    # backed by a given path, so a loop that belongs to someone else is never named.
    # tests/duress_e2e.sh does the same, for the same reason.
    if [ -n "$LOOP" ]; then
        for p in "$LOOP"p*; do
            [ -e "$p" ] || continue
            for l in $(losetup -j "$p" -O NAME --noheadings 2> /dev/null || true); do
                losetup -d "$l" 2> /dev/null || true
            done
        done
        losetup -d "$LOOP" 2> /dev/null || true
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

# --- 1. GNU cpio reads what we wrote -----------------------------------------------

# A placeholder configuration: the archive builder only requires it to be non-blank,
# and the real one from a provisioned stick is used for the checks below that need it.
printf 'OUBLIETTE_PAYLOAD_UUID=1A2B-3C4D\n' > "$WORK/placeholder.conf"

dump_archive() {
    (cd "$ROOT" && "$DUMP_ARCHIVE" "$UNLOCK" "$1") > "$2"
}

dump_archive "$WORK/placeholder.conf" "$WORK/first.img" ||
    fail "building the archive failed"
[ -s "$WORK/first.img" ] || fail "the archive is empty"
ok "the archive builds"

size=$(wc -c < "$WORK/first.img" | tr -d ' ')
[ $((size % 512)) -eq 0 ] ||
    fail "the archive is $size bytes, which is not a multiple of 512. A concatenated \
archive that does not end four-byte aligned costs the kernel the start of the next one."
ok "the archive ends on a 512-byte boundary, so it can be concatenated"

dump_archive "$WORK/placeholder.conf" "$WORK/second.img"
cmp -s "$WORK/first.img" "$WORK/second.img" ||
    fail "two builds over the same inputs produced different bytes"
ok "two builds produce identical bytes"

# `cpio -t` is the point of this section: a different implementation of the format,
# and the one the kernel's unpacker was written against.
cpio -t < "$WORK/first.img" > "$WORK/listing" 2> "$WORK/listing.err" ||
    fail "cpio could not list the archive: $(cat "$WORK/listing.err")"
grep -qi 'premature\|error\|corrupt' "$WORK/listing.err" &&
    fail "cpio complained: $(cat "$WORK/listing.err")"
ok "GNU cpio lists the archive without complaint"

sort -o "$WORK/listing" "$WORK/listing"
cat > "$WORK/expected" << 'EOF'
conf
conf/conf.d
conf/conf.d/oubliette
etc
etc/oubliette
etc/oubliette/boot.conf
scripts
scripts/casper-premount
scripts/casper-premount/05oubliette
scripts/live-premount
scripts/live-premount/05oubliette
usr
usr/lib
usr/lib/dracut/hooks/initqueue/settled/00-oubliette.sh
usr/lib/oubliette
usr/lib/oubliette/oubliette-unlock
usr/lib/oubliette/prompt.sh
var
var/lib
var/lib/dracut
var/lib/dracut/hooks
var/lib/dracut/hooks/initqueue
var/lib/dracut/hooks/initqueue/settled
var/lib/dracut/hooks/initqueue/settled/00-oubliette.sh
EOF
sort -o "$WORK/expected" "$WORK/expected"
diff -u "$WORK/expected" "$WORK/listing" > "$WORK/listing.diff" 2>&1 ||
    fail "the archive does not contain exactly the expected paths:
$(cat "$WORK/listing.diff")"
ok "the archive contains exactly the expected paths and nothing else"

mkdir -p "$WORK/unpacked"
(cd "$WORK/unpacked" && cpio -idm --quiet < "$WORK/first.img") 2> "$WORK/unpack.err" ||
    fail "cpio could not unpack the archive: $(cat "$WORK/unpack.err")"
ok "GNU cpio unpacks the archive"

mode_of() { stat -c '%a' "$WORK/unpacked/$1"; }
for entry in \
    'usr/lib/oubliette/oubliette-unlock 755' \
    'usr/lib/oubliette/prompt.sh 644' \
    'var/lib/dracut/hooks/initqueue/settled/00-oubliette.sh 755' \
    'etc/oubliette/boot.conf 644' \
    'scripts/casper-premount/05oubliette 755' \
    'scripts/live-premount/05oubliette 755' \
    'conf/conf.d/oubliette 644'; do
    path=${entry% *}
    want=${entry#* }
    got=$(mode_of "$path")
    [ "$got" = "$want" ] || fail "$path unpacked as mode $got, expected $want"
done
ok "every file unpacks with the mode it was written with"

cmp -s "$UNLOCK" "$WORK/unpacked/usr/lib/oubliette/oubliette-unlock" ||
    fail "the helper did not survive the round trip byte for byte"
ok "the helper round-trips byte for byte"

# What is in the archive has to parse as POSIX sh. A syntax error in a hook is a boot
# with no persistence and no explanation.
for script in \
    "$WORK/unpacked/usr/lib/oubliette/prompt.sh" \
    "$WORK/unpacked/usr/lib/dracut/hooks/initqueue/settled/00-oubliette.sh" \
    "$WORK/unpacked/scripts/casper-premount/05oubliette" \
    "$WORK/unpacked/conf/conf.d/oubliette"; do
    sh -n "$script" || fail "$script does not parse as POSIX sh"
done
ok "every script in the archive parses as POSIX sh"

# --- 2 and 3 run the real hooks in a sandbox ---------------------------------------
#
# Both need root, for the mount namespace and the chroot. Only phase 3 needs a
# provisioned stick, and provisioning now needs device-mapper -- every container gets a
# filesystem created inside it, which can only be written through the mapping. A
# container usually has no device-mapper, so when it is missing the sandbox still runs
# with a placeholder configuration and does everything that does not need a vault: the
# ORDER rewrite and the hook's plumbing, which is where the bug this feature shipped
# with lived.

[ "$(id -u)" = "0" ] || require "not root, so the hooks cannot be run in a sandbox"
for t in unshare chroot mount; do
    command -v "$t" > /dev/null 2>&1 || require "$t is not installed"
done

# shellcheck source=tests/lib-device-mapper.sh
. "$ROOT/tests/lib-device-mapper.sh"

# Whether a stick can be provisioned at all. Anything short of that degrades to the
# tier that needs none of it, rather than skipping the script: a host missing one
# provisioning tool should still get the ORDER and plumbing checks, which is where the
# bug this feature shipped with lived.
HAVE_STICK=yes
stick_blocker=""
if ! device_mapper_usable; then
    stick_blocker="device-mapper is not usable: $(device_mapper_reason)"
else
    for t in losetup sgdisk mkfs.vfat mkfs.exfat mkfs.ext4 cryptsetup blkid mtype; do
        command -v "$t" > /dev/null 2>&1 ||
            stick_blocker="$stick_blocker${stick_blocker:+, }$t is not installed"
    done
fi

if [ -n "$stick_blocker" ]; then
    HAVE_STICK=no
    if [ "${OUBLIETTE_REQUIRE_E2E:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_E2E=1 but no stick can be provisioned:" >&2
        echo "      $stick_blocker" >&2
        exit 1
    fi
    echo "note: $stick_blocker," >&2
    echo "      so the checks that need a provisioned stick are skipped." >&2
    echo "      The ORDER rewrite and the hook's plumbing still run." >&2
fi

if [ "$HAVE_STICK" = "no" ]; then
    # The placeholder archive carries the real helper and the real hooks, which is
    # everything the sandbox needs when there is no vault to talk to.
    printf 'OUBLIETTE_MAPPER=oubliette\n' >> "$WORK/placeholder.conf"
    dump_archive "$WORK/placeholder.conf" "$WORK/sandbox.img" ||
        fail "building the placeholder archive failed"
    if unshare -m sh "$ROOT/tests/initramfs_sandbox.sh" outside \
        "$WORK/sandbox" "$WORK/sandbox.img" no "" \
        "$ROOT/tests/initramfs_sandbox.sh"; then
        ok "the hooks behave in a sandbox (without a stick: $stick_blocker)"
    else
        fail "the in-sandbox checks failed (their own output is above)"
    fi
    echo
    echo "$checks checks passed"
    exit 0
fi

if ! ensure_current "$OUBLIETTE" build -p oubliette-cli; then
    echo "FAIL: $OUBLIETTE is missing or could not be rebuilt." >&2
    echo "      Run: cargo build -p oubliette-cli" >&2
    exit 1
fi

MIB=$((1024 * 1024))
cat > "$WORK/recipe.toml" << EOF
format_version = 1
name = "initramfs-archive"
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

# The duress passphrase is a second passphrase for the decoy above, with no volume of
# its own: see ContainerSpec::opens.
[[container]]
name = "panic"
bytes = 0
slot = 7
role = "duress"
opens = "cover"

# A read-only passphrase for the work volume: the same mechanism pointed the other way,
# a second passphrase for a volume another entry owns, which the helper maps read-only.
# The hooks have to notice that mapping, because neither casper nor dracut can use a
# read-only overlay device as it comes.
[[container]]
name = "glance"
bytes = 0
slot = 5
role = "read-only"
opens = "work"
EOF

# One line per entry, in recipe order, which is what --passphrase-file has to contain.
printf 'work-passphrase\ncover-passphrase\npanic-passphrase\nglance-passphrase\n' > "$WORK/pw.txt"

truncate -s $((1024 * MIB)) "$WORK/stick.img"
LOOP=$(losetup -fP --show "$WORK/stick.img")
"$OUBLIETTE" provision --recipe "$WORK/recipe.toml" --device "$LOOP" --yes \
    --passphrase-file "$WORK/pw.txt" --unlock-helper "$UNLOCK" \
    > "$WORK/provision.log" 2>&1 ||
    {
        cat "$WORK/provision.log" >&2
        fail "provisioning failed"
    }
ok "provisioned a stick, passing the helper with --unlock-helper"

# The real configuration, off the stick rather than written by this script: the archive
# the hooks are about to use must be the one provisioning would have installed.
MTOOLS_SKIP_CHECK=1 mtype -i "${LOOP}p1" ::/EFI/oubliette/boot.conf > "$WORK/boot.conf" \
    2> /dev/null || fail "boot.conf was not installed on the ESP"
[ -s "$WORK/boot.conf" ] || fail "boot.conf is empty"

# And the archive provisioning installed, read back off the ESP rather than rebuilt, so
# what the sandbox unpacks is the bytes a machine would load.
MTOOLS_SKIP_CHECK=1 mtype -i "${LOOP}p1" ::/EFI/oubliette/oubliette.img \
    > "$WORK/stick.img.cpio" 2> /dev/null ||
    fail "the initramfs archive was not installed on the ESP"
[ -s "$WORK/stick.img.cpio" ] || fail "the installed archive is empty"
ok "the archive provisioning installed is readable off the ESP"

# The name the hooks will map the container under, so cleanup can close it even if the
# sandbox dies partway through.
SANDBOX_MAPPER=$(grep '^OUBLIETTE_MAPPER=' "$WORK/boot.conf" | cut -d= -f2)

UUID=$(grep '^OUBLIETTE_PAYLOAD_UUID=' "$WORK/boot.conf" | cut -d= -f2)
[ -n "$UUID" ] || fail "boot.conf has no payload UUID"
# The helper finds the stick through /dev/disk/by-uuid. The link used to be planted
# out here, in the real directory, which udev owns and rewrites as it processes the
# events provisioning left behind -- see tests/duress_e2e.sh for the measured gap. The
# sandbox now mounts a private by-uuid of its own and plants the link there, from the
# two arguments after the script's own path, where nothing udev does can reach it.
cp "$WORK/pw.txt" "$WORK/test-pw"
if unshare -m sh "$ROOT/tests/initramfs_sandbox.sh" outside \
    "$WORK/sandbox" "$WORK/stick.img.cpio" yes "$WORK/test-pw" \
    "$ROOT/tests/initramfs_sandbox.sh" "$UUID" "${LOOP}p2"; then
    ok "the hooks behave in a sandbox built from the installed archive"
else
    fail "the in-sandbox checks failed (their own output is above)"
fi

echo
echo "$checks checks passed"
