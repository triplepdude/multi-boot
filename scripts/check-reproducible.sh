#!/bin/bash
# Build the installer image twice and compare, so "reproducible" is a measurement
# rather than a claim.
#
# # What this proves, and what it does not
#
# It reuses one bootstrapped root filesystem for both builds. That is deliberate, and
# it splits the question honestly in two:
#
#   1. Given the same root filesystem, is the image byte-identical? That is what this
#      script answers, and it is the part image/build.sh is responsible for:
#      mksquashfs, grub-mkimage, mkfs.vfat and xorriso all have to produce the same
#      bytes twice, with no embedded timestamps, no UUID generated per run and no
#      directory-order dependence.
#
#   2. Is the root filesystem itself reproducible? That depends on Debian's archive
#      serving the same package versions, which it does not promise -- it is a moving
#      target by design. Pinning it needs OUBLIETTE_MIRROR pointed at a
#      snapshot.debian.org timestamp, and the build supports that but does not
#      default to it.
#
# Conflating the two would let a failure in the part we control hide behind a change
# in the part we do not, and would make a passing run meaningless.
#
# Needs root and a previous build to reuse. Skips otherwise unless
# OUBLIETTE_REQUIRE_REPRODUCIBLE=1.

set -euo pipefail

# --help prints the header above, exactly as scripts/ci.sh does; any other argument is
# refused rather than ignored. This script used to read none of its arguments at all,
# so `--help` started the real run -- and a mistyped flag did the same, silently.
for arg in "$@"; do
    case "$arg" in
        -h | --help)
            sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "unknown argument: $arg (this script takes none; try --help)" >&2
            exit 2
            ;;
    esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
OUT="${OUBLIETTE_OUT:-$REPO/out}"
WORK="${OUBLIETTE_WORK:-$OUT/work}"

require() {
    if [ "${OUBLIETTE_REQUIRE_REPRODUCIBLE:-}" = "1" ]; then
        echo "FAIL: OUBLIETTE_REQUIRE_REPRODUCIBLE=1 but $1" >&2
        exit 1
    fi
    echo "skipping: $1" >&2
    exit 0
}

[ "$(id -u)" = 0 ] || require "not root"
[ -d "$WORK/root/usr" ] || require "no bootstrapped root at $WORK/root (run image/build.sh first)"

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

# Both builds must be told the same timestamp. Without this the default is the last
# commit, which is stable within a checkout -- but being explicit is what makes the
# comparison meaningful rather than coincidental.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
say "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"

ISO="$OUT/oubliette-installer.iso"

build() {
    OUBLIETTE_REUSE_ROOT=1 "$REPO/image/build.sh" > "$OUT/repro-$1.log" 2>&1 ||
        { tail -20 "$OUT/repro-$1.log" >&2; echo "FAIL: build $1 failed" >&2; exit 1; }
    sha256sum "$ISO" | cut -d' ' -f1
}

say "first build"
FIRST=$(build one)
cp "$ISO" "$OUT/repro-one.iso"
echo "    $FIRST"

say "second build"
SECOND=$(build two)
echo "    $SECOND"

if [ "$FIRST" = "$SECOND" ]; then
    say "identical: the image is reproducible given the same root filesystem"
    rm -f "$OUT/repro-one.iso"
    echo
    echo "    $FIRST"
    echo
    echo "What is still not pinned: the package versions in the root filesystem."
    echo "Point OUBLIETTE_MIRROR at a snapshot.debian.org timestamp to fix those too."
    exit 0
fi

echo "FAIL: the two builds differ" >&2
echo "  first  $FIRST" >&2
echo "  second $SECOND" >&2
echo >&2

# A bare "they differ" is not actionable, so say where. cmp finds the first
# differing byte; for anything structural, diffoscope is worth the install.
if command -v cmp >/dev/null; then
    echo "first difference:" >&2
    cmp "$OUT/repro-one.iso" "$ISO" >&2 || true
fi
if command -v diffoscope >/dev/null; then
    echo "running diffoscope (this is slow):" >&2
    diffoscope --max-text-report-size 20000 "$OUT/repro-one.iso" "$ISO" >&2 || true
else
    echo "install diffoscope for a structural diff of the two images." >&2
fi
exit 1
