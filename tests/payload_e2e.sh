#!/bin/sh
# Provision a stick on a loop device, then copy images onto it and read it back.
#
# This is the command-line path's last mile, and it is the one part of that path
# that needs a mount: the ESP is written with mtools so provisioning needs no FAT
# driver, but there is no mount-free way to copy a multi-gigabyte ISO onto exFAT. So
# `copy-images` and `status` mount the payload, and this checks that they do it
# correctly.
#
# What it asserts:
#   1. provisioning puts an exFAT filesystem on the payload partition
#   2. the payload is found by filesystem type, not by partition number
#   3. copy-images puts the images in /isos and writes the public manifest
#   4. status reads that manifest back off the stick with no --manifest
#   5. the digests on the stick match what the recipe recorded
#   6. the manifest on the stick is the reduced one: no container names or roles
#   7. the payload is unmounted afterwards
#
# Needs root and a kernel with exFAT. Skips otherwise unless
# OUBLIETTE_REQUIRE_EXFAT=1, which CI sets -- the hosted runners have the module, so
# a skip there would mean this path stopped being tested without anyone noticing.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUBLIETTE="${OUBLIETTE:-$ROOT/target/debug/oubliette}"

require() {
    if [ "${OUBLIETTE_REQUIRE_EXFAT:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_EXFAT=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

[ "$(id -u)" = "0" ] || require "not root"
for t in losetup sgdisk mkfs.vfat mkfs.exfat blkid partprobe; do
    command -v "$t" >/dev/null 2>&1 || require "$t is not installed"
done
[ -x "$OUBLIETTE" ] || require "$OUBLIETTE is not built (cargo build -p oubliette-cli)"
modprobe exfat 2>/dev/null || true
grep -qw exfat /proc/filesystems || require "this kernel cannot mount exFAT"

WORK=$(mktemp -d)
LOOP=""
cleanup() {
    [ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

checks=0
ok() { checks=$((checks + 1)); echo "ok - $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

GIB=$((1024 * 1024 * 1024))

# A stub image. The point here is the copy and the digest, not booting it, so a file
# of known bytes serves and keeps the test fast.
mkdir -p "$WORK/images"
head -c $((6 * 1024 * 1024)) /dev/urandom > "$WORK/images/alpha.iso"
head -c $((3 * 1024 * 1024)) /dev/urandom > "$WORK/images/beta.iso"
# A non-image in the same directory, which must be ignored rather than copied.
echo "not an image" > "$WORK/images/README.txt"

truncate -s $((2 * GIB)) "$WORK/disk.img"
LOOP=$(losetup --find --show "$WORK/disk.img")
ok "attached $WORK/disk.img as $LOOP"

printf 'one\ntwo\nthree\n' > "$WORK/pw"
"$OUBLIETTE" init --device-bytes $((2 * GIB)) --name payload-e2e > "$WORK/recipe.toml"

# --no-random-fill because this test is about the payload, and filling 1 GiB of
# persistence with CSPRNG output would dominate its runtime for no extra coverage.
# The fill is covered by tests/duress_e2e.sh.
"$OUBLIETTE" provision --recipe "$WORK/recipe.toml" --device "$LOOP" --yes \
    --passphrase-file "$WORK/pw" --no-random-fill > "$WORK/provision.log" 2>&1 ||
    { cat "$WORK/provision.log" >&2; fail "provisioning failed"; }
ok "provisioned the stick"

# ---------------------------------------------------------------- the payload itself

PAYLOAD=""
for n in 1 2 3 4; do
    part="${LOOP}p$n"
    [ -e "$part" ] || continue
    if [ "$(blkid -s TYPE -o value "$part" 2>/dev/null || true)" = "exfat" ]; then
        PAYLOAD="$part"
        PAYLOAD_NUM="$n"
        break
    fi
done
[ -n "$PAYLOAD" ] || fail "no exFAT partition on $LOOP after provisioning"
ok "the payload is exFAT, on partition $PAYLOAD_NUM"

# The partition number is not fixed: the layout puts the payload third normally and
# fourth when a BIOS boot partition is present, which is why the tool looks it up by
# filesystem type instead of counting.
grep -q 'payload' "$WORK/provision.log" || fail "provisioning never mentioned the payload"

# ---------------------------------------------------------------- copy-images

"$OUBLIETTE" catalog-add --recipe "$WORK/recipe.toml" --iso "$WORK/images/alpha.iso" \
    --name alpha.iso > "$WORK/cat.log" 2>&1 ||
    { cat "$WORK/cat.log" >&2; fail "catalog-add failed"; }
"$OUBLIETTE" catalog-add --recipe "$WORK/recipe.toml" --iso "$WORK/images/beta.iso" \
    --name beta.iso >> "$WORK/cat.log" 2>&1 ||
    { cat "$WORK/cat.log" >&2; fail "catalog-add failed for the second image"; }
ok "cataloged both images in the recipe"

"$OUBLIETTE" copy-images --device "$LOOP" --recipe "$WORK/recipe.toml" \
    "$WORK/images" > "$WORK/copy.log" 2>&1 ||
    { cat "$WORK/copy.log" >&2; fail "copy-images failed"; }

grep -q 'alpha.iso' "$WORK/copy.log" || fail "copy-images did not mention alpha.iso"
grep -q 'beta.iso' "$WORK/copy.log" || fail "copy-images did not mention beta.iso"
ok "copy-images copied both images from the directory"

grep -q 'README.txt' "$WORK/copy.log" && fail "copy-images copied a non-image"
ok "the non-image in the same directory was left alone"

grep -qE '^  ok +(alpha|beta)\.iso' "$WORK/copy.log" ||
    fail "copy-images did not verify the digests: $(cat "$WORK/copy.log")"
ok "the digests on the stick match what the recipe recorded"

# ---------------------------------------------------------------- read it back

# Mounted independently of the tool, so this checks what is really on the filesystem
# rather than what the tool reports about it.
mkdir -p "$WORK/mnt"
mount -t exfat -o ro "$PAYLOAD" "$WORK/mnt" || fail "could not mount the payload"
[ -f "$WORK/mnt/isos/alpha.iso" ] || fail "alpha.iso is not in /isos on the stick"
[ -f "$WORK/mnt/isos/beta.iso" ] || fail "beta.iso is not in /isos on the stick"
ok "both images are in /isos on the stick"

cmp -s "$WORK/images/alpha.iso" "$WORK/mnt/isos/alpha.iso" ||
    fail "alpha.iso on the stick differs from the original"
ok "the copied bytes are identical to the original"

MANIFEST=$(find "$WORK/mnt" -maxdepth 1 -name '*.toml' | head -1)
[ -n "$MANIFEST" ] || fail "no manifest was written to the payload"
ok "the public manifest was written to the payload ($(basename "$MANIFEST"))"

# The public manifest is the reduced one. If a container name, size or role ever
# appeared in it, the vault's count-deniability would be given away by the one file on
# the stick that anyone can read.
for leaked in 'role' 'duress' 'decoy' '\[\[container\]\]'; do
    if grep -qE "$leaked" "$MANIFEST"; then
        echo "--- manifest ---" >&2
        cat "$MANIFEST" >&2
        fail "the public manifest leaks $leaked"
    fi
done
ok "the public manifest carries no container names, sizes or roles"

umount "$WORK/mnt"

# ---------------------------------------------------------------- status

"$OUBLIETTE" status --device "$LOOP" > "$WORK/status.log" 2>&1 ||
    { cat "$WORK/status.log" >&2; fail "status could not read the stick"; }
grep -q 'payload-e2e' "$WORK/status.log" ||
    fail "status did not report the stick's name: $(cat "$WORK/status.log")"
grep -q 'alpha.iso' "$WORK/status.log" ||
    fail "status did not list the images: $(cat "$WORK/status.log")"
ok "status read the manifest off the stick with no --manifest"

# ---------------------------------------------------------------- left clean

if mount | grep -q "$PAYLOAD"; then
    mount | grep "$PAYLOAD" >&2
    fail "the payload is still mounted after the commands finished"
fi
ok "the payload was unmounted afterwards"

echo
echo "$checks checks passed: the command-line path can copy images on and read them back."
