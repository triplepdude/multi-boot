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

# A binary older than the sources it was built from is the worst kind of test input: it
# fails somewhere deep and the failure describes the symptom rather than the cause.
# Renaming the on-disk slot magic produced exactly that -- provisioning wrote the new
# magic, a helper built before the rename looked for the old one, and the test reported
# "work passphrase did not report 'normal'", which reads like broken crypto.
#
# cargo decides, not a timestamp comparison. The first version of this check compared
# the binary's mtime against every .rs under crates/, which fires whenever any
# unrelated crate is touched -- editing oubliette-boot made it declare the
# oubliette-unlock helper stale, which it was not, because cargo knows the helper does
# not depend on it. Asking cargo to build is idempotent, costs nothing when the binary
# is current, and uses the real dependency graph instead of guessing at one.
# $1 is the binary; everything after it is the cargo invocation that produces it.
ensure_current() {
    binary="$1"
    shift
    if command -v cargo >/dev/null 2>&1; then
        # Idempotent: no output and no work when the binary is already current. A
        # failure here (no musl target, say) is not fatal on its own -- the test only
        # needs the binary to exist, and the check below says so if it does not.
        cargo "$@" >/dev/null 2>&1 || true
    fi
    [ -x "$binary" ]
}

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

WORK=$(mktemp -d)
LOOP=""
cleanup() {
    if [ -n "$LOOP" ]; then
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

[[container]]
name = "panic"
bytes = $((64 * MIB))
slot = 7
role = "duress"
EOF

printf 'work-passphrase\ncover-passphrase\npanic-passphrase\n' > "$WORK/pw.txt"

truncate -s $((1024 * MIB)) "$WORK/stick.img"
LOOP=$(losetup -fP --show "$WORK/stick.img")
"$OUBLIETTE" provision --recipe "$WORK/recipe.toml" --device "$LOOP" --yes \
    --passphrase-file "$WORK/pw.txt" > "$WORK/provision.log" 2>&1 ||
    { cat "$WORK/provision.log" >&2; fail "provisioning failed"; }
ok "provisioned a stick with three containers"

MTOOLS_SKIP_CHECK=1 mtype -i "${LOOP}p1" ::/EFI/oubliette/boot.conf > "$WORK/boot.conf" 2>/dev/null ||
    fail "boot.conf was not installed on the ESP"
[ -s "$WORK/boot.conf" ] || fail "boot.conf is empty"
ok "boot.conf was installed on the ESP for the initramfs hooks"

UUID=$(grep '^OUBLIETTE_PAYLOAD_UUID=' "$WORK/boot.conf" | cut -d= -f2)
[ -n "$UUID" ] || fail "boot.conf has no payload UUID"
# The helper finds the stick through /dev/disk/by-uuid, which udev does not populate
# for a loop device here, so stand the link up ourselves.
mkdir -p /dev/disk/by-uuid
ln -sf "${LOOP}p2" "/dev/disk/by-uuid/$UUID"

role_of() {
    printf '%s' "$1" | "$UNLOCK" --config "$WORK/boot.conf" --print-role 2>/dev/null || true
}

# THE regression check: three distinct passphrases must give three distinct roles.
[ "$(role_of work-passphrase)" = "normal" ] || fail "work passphrase did not report 'normal'"
[ "$(role_of cover-passphrase)" = "decoy" ] || fail "cover passphrase did not report 'decoy'"
[ "$(role_of panic-passphrase)" = "duress" ] || fail "panic passphrase did not report 'duress'"
ok "each passphrase opens its own container with its own role"

[ -z "$(role_of definitely-not-a-passphrase)" ] || fail "a wrong passphrase reported a role"
ok "a wrong passphrase reports nothing"

# A duress passphrase that is not duress must do nothing.
printf 'work-passphrase' | "$UNLOCK" --config "$WORK/boot.conf" --execute-duress >/dev/null 2>&1
[ "$(role_of cover-passphrase)" = "decoy" ] || fail "--execute-duress acted on a non-duress passphrase"
ok "--execute-duress does nothing for a non-duress passphrase"

# Now the real thing.
printf 'panic-passphrase' | "$UNLOCK" --config "$WORK/boot.conf" --execute-duress \
    > "$WORK/duress.out" 2> "$WORK/duress.err" || fail "--execute-duress failed"
ok "the duress action ran"

[ ! -s "$WORK/duress.out" ] || fail "a duress unlock printed to stdout: $(cat "$WORK/duress.out")"
[ ! -s "$WORK/duress.err" ] || fail "a duress unlock printed to stderr: $(cat "$WORK/duress.err")"
ok "the duress action printed nothing on either stream"

[ -z "$(role_of work-passphrase)" ] || fail "the real passphrase still opens a slot after duress"
[ -z "$(role_of cover-passphrase)" ] || fail "the decoy passphrase still opens a slot after duress"
ok "the other passphrases open nothing after the duress wipe"

[ "$(role_of panic-passphrase)" = "duress" ] ||
    fail "the duress passphrase stopped working, so repeating it would look abnormal"
ok "the duress passphrase still works, so repeating it looks unremarkable"

# And the vault must still look like random bytes.
magic=$(dd if="${LOOP}p3" bs=1M count=16 2>/dev/null | grep -ac 'LUKS\|SKUL' || true)
[ "${magic:-0}" = "0" ] || fail "the scrubbed vault contains $magic LUKS magic occurrence(s)"
ok "the vault exposes no LUKS magic after scrubbing"

echo
echo "$checks checks passed"
