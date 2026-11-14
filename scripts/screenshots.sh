#!/bin/sh
# Regenerate docs/screenshots/ from the real installer UI.
#
# The images in docs/screenshots are the only binary files in this repository, and
# everything else here is reproducible from source, so they should be too. This is how
# they were made, and running it again should produce the same pages.
#
# # What is real and what is staged
#
# Real: the `oubliette-installer` binary, the page, the stylesheet, the behavior of
# every control, and the catalog -- the operating systems, sizes, release dates and
# SHA-256 prefixes on screen are the ones in crates/oubliette-installer/catalog.toml.
#
# Staged: the disk list, and only that. A screenshot taken on a developer's machine
# would otherwise show their own disks by path, which is both a poor illustration and
# somebody's hardware inventory. So the installer is run inside a mount namespace with
# a tmpfs over /sys holding three invented block devices. /sys/block is the only thing
# the enumeration reads, the namespace means the real /sys is untouched, and the UI is
# not told it is being staged -- it enumerates, sorts and renders exactly as it would
# with those devices really attached.
#
# Also staged: the passphrases typed in, which are nonsense; the three systems picked,
# which are chosen to span three initramfs families; and the clock, which the disk list
# stamps onto the page it renders -- without pinning it no two runs of this script could
# ever produce the same image, which is the whole claim above.
#
# # What it needs
#
# Root, for the mount namespace. Node with Playwright, and a Chromium for it to drive.
# Nothing here is needed to build or use oubliette; it is a documentation tool, which
# is why it is not in the test suite and not in CI.

set -eu

# --help prints the header above, exactly as scripts/ci.sh does; any other argument is
# refused rather than ignored. This script used to read none of its arguments at all,
# so `--help` started the real run -- and a mistyped flag did the same, silently.
for arg in "$@"; do
    case "$arg" in
        -h | --help)
            sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "unknown argument: $arg (this script takes none; try --help)" >&2
            exit 2
            ;;
    esac
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="${OUT:-$ROOT/docs/screenshots}"
PORT="${PORT:-8749}"
INSTALLER="${INSTALLER:-$ROOT/target/debug/oubliette-installer}"
# The symlink the build environment keeps pointing at its current Chromium; the
# versioned directory behind it moves with every browser update, and a default that
# named one such directory stopped working the first time it did.
CHROMIUM="${CHROMIUM:-/opt/pw-browsers/chromium}"
PLAYWRIGHT="${PLAYWRIGHT:-/opt/node-tools/node_modules/playwright/index.js}"

die() {
    echo "FAIL: $1" >&2
    exit 1
}

[ "$(id -u)" = "0" ] || die "this needs root: the disk list is staged in a mount namespace"
command -v unshare > /dev/null 2>&1 || die "unshare is not installed (util-linux)"
command -v node > /dev/null 2>&1 || die "node is not installed"
[ -r "$PLAYWRIGHT" ] || die "no playwright at $PLAYWRIGHT (set PLAYWRIGHT=)"
[ -x "$CHROMIUM" ] || die "no chromium at $CHROMIUM (set CHROMIUM=)"

if [ ! -x "$INSTALLER" ]; then
    command -v cargo > /dev/null 2>&1 || die "$INSTALLER is missing and cargo is not here"
    (cd "$ROOT" && cargo build -p oubliette-installer) || die "could not build the installer"
fi

WORK=$(mktemp -d)
cleanup() {
    if [ -n "${SERVER_PID:-}" ]; then
        kill "$SERVER_PID" 2> /dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

# --- the staged sysfs, and the installer on top of it -------------------------------

cat > "$WORK/stage.sh" << 'STAGE'
#!/bin/sh
# Runs inside the mount namespace: a synthetic /sys, then the real installer.
set -eu
mount --make-rprivate / 2>/dev/null || true
mount -t tmpfs tmpfs /sys
mkdir -p /sys/block

# $1 name, $2 size GiB, $3 removable, $4 rotational, $5 vendor, $6 model
disk() {
    d="/sys/block/$1"
    mkdir -p "$d/device" "$d/queue"
    # /sys/block/*/size is in 512-byte sectors whatever the device's own block size is.
    echo $(($2 * 1024 * 1024 * 1024 / 512)) > "$d/size"
    echo "$3" > "$d/removable"
    echo "$4" > "$d/queue/rotational"
    echo "$5" > "$d/device/vendor"
    echo "$6" > "$d/device/model"
}

disk sdb 64 1 0 SanDisk "Extreme Pro"
disk sdc 128 1 0 Samsung "Bar Plus"
disk nvme0n1 1024 0 0 Samsung "SSD 990 PRO"

exec "$1" --port "$2" --print-token
STAGE

unshare -m sh "$WORK/stage.sh" "$INSTALLER" "$PORT" > "$WORK/server.log" 2>&1 &
SERVER_PID=$!

# Wait for it rather than sleeping a fixed amount.
i=0
while [ "$i" -lt 100 ]; do
    grep -q '^oubliette installer:' "$WORK/server.log" 2> /dev/null && break
    i=$((i + 1))
    sleep 0.1
done
grep -q '^oubliette installer:' "$WORK/server.log" ||
    die "the installer did not start: $(cat "$WORK/server.log")"

# --- drive it ----------------------------------------------------------------------

mkdir -p "$OUT"
PLAYWRIGHT="$PLAYWRIGHT" CHROMIUM="$CHROMIUM" PORT="$PORT" OUT="$OUT" \
    node "$ROOT/scripts/screenshots.mjs" ||
    die "the capture failed"

echo
echo "wrote:"
ls -1 "$OUT"
