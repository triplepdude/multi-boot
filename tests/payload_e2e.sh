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
#   8. an image cataloged under another name (--name) lands under that name, which
#      is the one the menu and SHA256SUMS use, and not under the source file's
#
# Needs root and some way to mount exFAT. Skips otherwise unless
# OUBLIETTE_REQUIRE_EXFAT=1, which CI sets so that a skip there cannot quietly mean
# this path stopped being tested.
#
# "Some way" is the correction. This used to require the kernel driver and assert in
# passing that the hosted runners have it. They do not, and neither does the container
# this was written in, so the script skipped every single time it ran and the path it
# covers was never actually exercised anywhere. exfat-fuse mounts the same filesystem
# from user space, CI installs it, and the tool now picks whichever is present.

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
for t in losetup sgdisk mkfs.vfat mkfs.exfat mkfs.ext4 cryptsetup blkid partprobe xorriso; do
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

# A binary older than its sources fails deep and describes the symptom rather than the
# cause; the rebuild, and the reasoning, live in tests/lib-rebuild.sh. Best effort here:
# the binary was already checked for above, and a failed rebuild leaves it as it was.
# shellcheck source=tests/lib-rebuild.sh
. "$ROOT/tests/lib-rebuild.sh"
ensure_current "$OUBLIETTE" build -p oubliette-cli || true
modprobe exfat 2>/dev/null || true
# EXFAT_T is this script's own mount type, for the independent checks further down.
# It must be worked out the same way the tool works it out, or the test passes on a
# kernel-driver machine and fails everywhere else for a reason that has nothing to do
# with what it is testing.
if grep -qw exfat /proc/filesystems; then
    EXFAT_T=exfat
    echo "exFAT: using the kernel driver" >&2
elif [ -x /sbin/mount.exfat-fuse ] || [ -x /usr/sbin/mount.exfat-fuse ]; then
    EXFAT_T=exfat-fuse
    echo "exFAT: no kernel driver, using exfat-fuse" >&2
else
    require "nothing here can mount exFAT (no kernel driver and no exfat-fuse)"
fi

WORK=$(mktemp -d)
LOOP=""
cleanup() {
    # The umount comes first, and it is not redundant with the one further down. Every
    # `fail` between the mount of the payload and that umount -- ten of them, including
    # every check on what is really on the filesystem -- exits through here with the
    # payload still mounted. `losetup -d` then refuses, because the device still carries
    # a mounted filesystem, and `rm -rf` unlinks the backing file from under a live
    # mount: a stuck mountpoint over a deleted image and a leaked loop device, on the
    # developer's machine, needing manual cleanup before the suite can be run again.
    umount "$WORK/mnt" 2>/dev/null || true
    umount "$WORK/desktop" 2>/dev/null || true
    [ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

checks=0
ok() { checks=$((checks + 1)); echo "ok - $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

GIB=$((1024 * 1024 * 1024))

# Two small but real ISO9660 images. They are never booted -- what is under test is
# the copy, the digest and the manifest -- but they do have to be genuine, because
# catalog-add parses them and rejects anything without "CD001" at offset 32769. A file
# of random bytes was used here originally, on the assumption that the contents did not
# matter; it fails at the first catalog-add, which went unnoticed for as long as the
# script was skipping before it got that far.
mkdir -p "$WORK/images" "$WORK/src/alpha" "$WORK/src/beta"
head -c $((5 * 1024 * 1024)) /dev/urandom > "$WORK/src/alpha/payload.bin"
head -c $((2 * 1024 * 1024)) /dev/urandom > "$WORK/src/beta/payload.bin"
xorriso -as mkisofs -quiet -V ALPHA -o "$WORK/images/alpha.iso" "$WORK/src/alpha" 2>/dev/null
xorriso -as mkisofs -quiet -V BETA -o "$WORK/images/beta.iso" "$WORK/src/beta" 2>/dev/null
for i in alpha beta; do
    [ -s "$WORK/images/$i.iso" ] || fail "could not build the $i test image"
done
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

# provision mints a vault salt and saves it into the recipe, which is what the rest of
# this test needs: `copy-images --recipe` verifies digests and cannot do that without it.
#
# This block used to scrape the salt out of provision's stdout and prepend it to the
# recipe by hand, with a comment explaining that provision "tells you to save it in your
# recipe rather than editing the file for you", and that doing it by hand was the only
# way to test the workflow users are actually told to follow. That instruction was the
# bug: nothing wrote the salt down, so `boot-install` later had none and silently
# substituted zeroes. provision writes it now, so the workaround is gone and what is
# asserted instead is that the tool did it.
SALT=$(awk -F'"' '/^vault_salt =/ { print $2; exit }' "$WORK/recipe.toml")
[ ${#SALT} -eq 64 ] ||
    fail "provision did not save the minted vault salt into the recipe (got ${SALT:-nothing})"
# And it is the salt provision reported, not some other value.
grep -q "$SALT" "$WORK/provision.log" ||
    fail "the salt in the recipe is not the one provision printed"
ok "provision saved the minted vault salt into the recipe"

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

# ---------------------------------------------------------------- before the manifest

# Provisioning writes no public manifest -- only `copy-images --recipe` puts one on the
# payload -- so at this point `status` has nothing to read. It used to say the stick
# was "probably not an oubliette stick", about one it had just watched being made,
# and named nothing to run. It must fail, and say what writes the file.
if "$OUBLIETTE" status --device "$LOOP" > "$WORK/status0.log" 2>&1; then
    fail "status read a stick that has no manifest on it yet: $(cat "$WORK/status0.log")"
fi
for said in 'copy-images --device' '--recipe'; do
    grep -q -- "$said" "$WORK/status0.log" ||
        fail "status did not say what writes the missing manifest: $(cat "$WORK/status0.log")"
done
grep -q 'not an oubliette stick' "$WORK/status0.log" &&
    fail "status still calls a freshly provisioned stick not an oubliette stick"
ok "before copy-images --recipe, status says the manifest is missing and what writes it"

# ---------------------------------------------------------------- copy-images

# --force because these are valid ISO9660 but match no known boot recipe, which
# catalog-add refuses by default and tells you to override. That refusal is correct and
# is covered elsewhere; here it is in the way of testing the copy.
#
# The second image is cataloged under a name other than its file's. The recipe, the
# menu and SHA256SUMS then all say beta-renamed.iso, and copy-images used to write
# beta.iso regardless: the menu entry asked the kernel for a file that was not on the
# stick, the verification loop stepped over the entry it could not find without a word,
# and the command reported success. The copy now resolves the source to its entry --
# by digest, since no entry is named beta.iso -- and writes the recipe's name.
"$OUBLIETTE" catalog-add --recipe "$WORK/recipe.toml" --iso "$WORK/images/alpha.iso" \
    --name alpha.iso --force > "$WORK/cat.log" 2>&1 ||
    { cat "$WORK/cat.log" >&2; fail "catalog-add failed"; }
"$OUBLIETTE" catalog-add --recipe "$WORK/recipe.toml" --iso "$WORK/images/beta.iso" \
    --name beta-renamed.iso --force >> "$WORK/cat.log" 2>&1 ||
    { cat "$WORK/cat.log" >&2; fail "catalog-add failed for the second image"; }
ok "cataloged both images in the recipe, the second under another name"

# What the stick's own device was asked to read while copy-images ran, for the check
# of its verification below. Field 3 of the stat file counts 512-byte sectors read.
sectors_read() { awk '{ print $3 }' "/sys/block/$(basename "$LOOP")/stat"; }
read_before=$(sectors_read)
"$OUBLIETTE" copy-images --device "$LOOP" --recipe "$WORK/recipe.toml" \
    "$WORK/images" > "$WORK/copy.log" 2>&1 ||
    { cat "$WORK/copy.log" >&2; fail "copy-images failed"; }
read_after=$(sectors_read)

grep -q 'alpha.iso' "$WORK/copy.log" || fail "copy-images did not mention alpha.iso"
grep -q 'beta-renamed.iso' "$WORK/copy.log" ||
    fail "copy-images did not mention beta-renamed.iso: $(cat "$WORK/copy.log")"
ok "copy-images copied both images from the directory"

grep -q 'beta.iso is listed in the recipe as beta-renamed.iso' "$WORK/copy.log" ||
    fail "copy-images did not say it was renaming beta.iso: $(cat "$WORK/copy.log")"
ok "copy-images said which name the recipe gives the second image"

grep -q 'README.txt' "$WORK/copy.log" && fail "copy-images copied a non-image"
ok "the non-image in the same directory was left alone"

grep -qE '^  ok +alpha\.iso' "$WORK/copy.log" ||
    fail "copy-images did not verify alpha.iso: $(cat "$WORK/copy.log")"
grep -qE '^  ok +beta-renamed\.iso' "$WORK/copy.log" ||
    fail "copy-images did not verify beta-renamed.iso: $(cat "$WORK/copy.log")"
grep -q 'missing' "$WORK/copy.log" &&
    fail "copy-images reported an entry missing from the stick: $(cat "$WORK/copy.log")"
ok "the digests on the stick match what the recipe recorded, under the recipe's names"

# And they were read from the stick to get there. The check used to hash the copies
# through the mount that had just written them, where after `sync` every page is clean
# but still in memory, and it read nothing from the device: a stick that lost or
# misplaced the writes passed. The copy itself only writes here -- it reads the images
# from $WORK -- so the device has to have been asked for at least every byte of them.
image_bytes=$(($(stat -c %s "$WORK/images/alpha.iso") + $(stat -c %s "$WORK/images/beta.iso")))
read_bytes=$(((read_after - read_before) * 512))
[ "$read_bytes" -ge "$image_bytes" ] ||
    fail "copy-images verified the images without reading them back from the stick: \
$read_bytes bytes were read from $LOOP while it ran, against $image_bytes bytes of images"
ok "the verification read the images back from the stick, not from memory"

# With the recipe and no images, copy-images writes the manifest and the checksum
# list and checks what is already there -- the way to finish a stick whose images were
# copied without --recipe, which before needed every image named and copied again.
"$OUBLIETTE" copy-images --device "$LOOP" --recipe "$WORK/recipe.toml" \
    > "$WORK/copy-none.log" 2>&1 ||
    { cat "$WORK/copy-none.log" >&2; fail "copy-images --recipe with no images failed"; }
for image in alpha.iso beta-renamed.iso; do
    grep -q "ok *$image" "$WORK/copy-none.log" ||
        fail "copy-images --recipe with no images did not check $image, already there: \
$(cat "$WORK/copy-none.log")"
done
ok "copy-images --recipe with no images checks the images already on the stick"

# ---------------------------------------------------------------- read it back

# Mounted independently of the tool, so this checks what is really on the filesystem
# rather than what the tool reports about it.
mkdir -p "$WORK/mnt"
mount -t "$EXFAT_T" -o ro "$PAYLOAD" "$WORK/mnt" || fail "could not mount the payload"
[ -f "$WORK/mnt/isos/alpha.iso" ] || fail "alpha.iso is not in /isos on the stick"
[ -f "$WORK/mnt/isos/beta-renamed.iso" ] ||
    fail "beta-renamed.iso is not in /isos on the stick: $(ls "$WORK/mnt/isos")"
ok "both images are in /isos on the stick"

# Under the recipe's name only. A copy under the source's name as well would be a
# second multi-gigabyte file nothing on the stick refers to.
[ ! -e "$WORK/mnt/isos/beta.iso" ] ||
    fail "beta.iso is on the stick under the source file's name, which the menu never asks for"
ok "the renamed image is on the stick under the recipe's name and not the source's"

cmp -s "$WORK/images/alpha.iso" "$WORK/mnt/isos/alpha.iso" ||
    fail "alpha.iso on the stick differs from the original"
cmp -s "$WORK/images/beta.iso" "$WORK/mnt/isos/beta-renamed.iso" ||
    fail "beta-renamed.iso on the stick differs from the original beta.iso"
ok "the copied bytes are identical to the originals"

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

# ---------------------------------------------------------------- another stick's recipe

# The payload now carries this stick's manifest, and with it the vault salt provisioning
# minted for it. A recipe with another salt is another stick's: written here, its
# manifest would leave `status` and `unlock` reading the wrong salt and every passphrase
# refused. copy-images must refuse it before copying anything.
OTHER_SALT=$(printf 'ab%.0s' $(seq 32))
sed "s/^vault_salt = .*/vault_salt = \"$OTHER_SALT\"/" "$WORK/recipe.toml" > "$WORK/other.toml"
grep -q "^vault_salt = \"$OTHER_SALT\"" "$WORK/other.toml" || fail "could not make a recipe with another salt"
if "$OUBLIETTE" copy-images --device "$LOOP" --recipe "$WORK/other.toml" "$WORK/images" \
    > "$WORK/copy-other.log" 2>&1; then
    fail "copy-images wrote another recipe's manifest over this stick's: $(cat "$WORK/copy-other.log")"
fi
grep -q 'carries the manifest of another recipe' "$WORK/copy-other.log" ||
    fail "copy-images refused another stick's recipe for the wrong reason: $(cat "$WORK/copy-other.log")"
grep -q 'copying' "$WORK/copy-other.log" &&
    fail "copy-images copied images before refusing another stick's recipe: $(cat "$WORK/copy-other.log")"
ok "copy-images refuses a recipe whose salt is not the stick's, before copying anything"

# ---------------------------------------------------------------- under another mount

# A desktop mounts the payload read-write the moment provisioning makes it, and that
# mount keeps the filesystem -- and the pages just written -- alive through anything
# copy-images does with its own. Its read-only remount for the check then fails
# outright, since the kernel will not have one filesystem mounted read-only and
# read-write at once, and it used to fail the command after a copy that had worked.
# It now says what its check can and cannot read, and finishes. That is the kernel's
# driver, which shares one filesystem between the mounts; exfat-fuse is the other
# branch, below.
if [ "$EXFAT_T" = exfat ]; then
    mkdir -p "$WORK/desktop"
    mount -t exfat "$PAYLOAD" "$WORK/desktop" ||
        fail "could not mount the payload a second time, as a desktop would"
    "$OUBLIETTE" copy-images --device "$LOOP" --recipe "$WORK/recipe.toml" \
        "$WORK/images" > "$WORK/copy2.log" 2>&1 ||
        { cat "$WORK/copy2.log" >&2; fail "copy-images failed with the payload also mounted"; }
    grep -q "is also mounted at $WORK/desktop" "$WORK/copy2.log" ||
        fail "copy-images did not say that another mount answers its check: \
$(cat "$WORK/copy2.log")"
    grep -q 'ok *alpha.iso' "$WORK/copy2.log" ||
        fail "copy-images did not verify alpha.iso under the second mount: \
$(cat "$WORK/copy2.log")"
    umount "$WORK/desktop"
    ok "with the payload mounted elsewhere too, copy-images finishes and says what it read"
else
    # exfat-fuse: there a second mount is a second driver, each with its own picture of
    # the allocation bitmap, and whichever writes later can overwrite what the other
    # wrote. copy-images refuses it, before it mounts anything. Taken only where the
    # kernel has no exFAT driver -- which, as of the workflow's Ubuntu 26.04 runners
    # and the VM harness's Debian 13, is nowhere these suites run, so the decision
    # itself is held by a unit test in crates/oubliette-cli/src/payload.rs.
    mkdir -p "$WORK/desktop"
    mount -t "$EXFAT_T" "$PAYLOAD" "$WORK/desktop" ||
        fail "could not mount the payload a second time with exfat-fuse, as a desktop would"
    if "$OUBLIETTE" copy-images --device "$LOOP" --recipe "$WORK/recipe.toml" \
        "$WORK/images" > "$WORK/copy2.log" 2>&1; then
        umount "$WORK/desktop"
        fail "copy-images mounted a second exfat-fuse driver over a mounted payload: \
$(cat "$WORK/copy2.log")"
    fi
    if ! grep -q "is mounted already, at $WORK/desktop" "$WORK/copy2.log"; then
        umount "$WORK/desktop"
        fail "copy-images refused the mounted payload for the wrong reason: $(cat "$WORK/copy2.log")"
    fi
    umount "$WORK/desktop"
    ok "with the payload mounted by exfat-fuse elsewhere, copy-images refuses a second driver"
fi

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
