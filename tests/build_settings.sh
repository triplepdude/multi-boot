#!/bin/sh
# What image/build.sh decides before it needs root, through `--print-settings`.
#
# The first forty lines of a build -- the defaults, the normalization and the check on
# every knob, and the timestamp the image is dated with -- used to be reachable only by
# starting a build, which needs root and half an hour. Two bugs lived there for that
# reason. `OUBLIETTE_SKIP_GROUPS='ui, tools'` passed the check that every named group
# exists, because that check split on commas and let the shell split the rest on the
# space, and then skipped nothing, because the package reader matched `,group,` against
# the raw string in which the second group was ` tools`. And under the documented `sudo
# ./image/build.sh`, git run as root refused the user-owned checkout -- "detected
# dubious ownership" -- and `|| echo 0` dated every file in the image 1 January 1970
# without a word.
#
# `--print-settings` runs that prelude and prints what it arrived at, so this script can
# look. No root is needed, except for the one case that is about root: a checkout owned
# by another user, which only root can make and which is reported as not run otherwise.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD="$ROOT/image/build.sh"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

checks=0
ok() {
    checks=$((checks + 1))
    echo "ok - $1"
}
fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# One line of a KEY=value listing, or nothing.
setting() { grep "^$2=" "$1" | cut -d= -f2-; }

# A list with a space after the comma is the list anyone types. It has to reach the
# package reader without the space, or the reader skips nothing.
env OUBLIETTE_SKIP_GROUPS='ui, tools' bash "$BUILD" --print-settings \
    > "$WORK/spaced" 2> "$WORK/spaced.err" ||
    fail "a skip list with a space after the comma was refused: $(cat "$WORK/spaced.err")"
got=$(setting "$WORK/spaced" OUBLIETTE_SKIP_GROUPS)
[ "$got" = "ui,tools" ] ||
    fail "OUBLIETTE_SKIP_GROUPS='ui, tools' reached the build as [$got]; the package \
reader matches ',group,' against this and would have skipped nothing"
ok "a space after the comma in OUBLIETTE_SKIP_GROUPS is dropped before anything reads it"

# The check on group names still runs in this mode, so the test above is not passing
# because validation was skipped along with the build.
if env OUBLIETTE_SKIP_GROUPS='gui' bash "$BUILD" --print-settings \
    > /dev/null 2> "$WORK/gui.err"; then
    fail "a group packages.list does not declare was accepted"
fi
grep -q "names 'gui'" "$WORK/gui.err" ||
    fail "the refusal does not name the group: $(cat "$WORK/gui.err")"
ok "a group packages.list does not declare is still refused, by name"

# The timestamp is the checkout's last commit.
want=$(git -C "$ROOT" log -1 --format=%ct)
got=$(setting "$WORK/spaced" SOURCE_DATE_EPOCH)
[ "$got" = "$want" ] ||
    fail "SOURCE_DATE_EPOCH came out as [$got]; the last commit is $want"
ok "SOURCE_DATE_EPOCH is the last commit's time"

# The prelude in a tree that is not a checkout. build.sh finds its repository from its
# own location, so a copy of image/ under an empty directory is such a tree.
mkdir -p "$WORK/plain/image"
cp "$BUILD" "$ROOT/image/packages.list" "$WORK/plain/image/"
bash "$WORK/plain/image/build.sh" --print-settings > "$WORK/plain.out" 2> "$WORK/plain.err" ||
    fail "a tree that is not a checkout was refused: $(cat "$WORK/plain.err")"
[ "$(setting "$WORK/plain.out" SOURCE_DATE_EPOCH)" = "0" ] ||
    fail "a tree with no git history should date the image 0, got \
[$(setting "$WORK/plain.out" SOURCE_DATE_EPOCH)]"
grep -q 'not a git checkout' "$WORK/plain.err" ||
    fail "the fallback to 0 was silent; stderr was: $(cat "$WORK/plain.err")"
ok "a tree that is not a checkout is dated 0, and says so"

# The case this is really about: root, and a checkout owned by someone else. git
# refuses it ("detected dubious ownership") unless told the directory is safe, and
# before build.sh said so the refusal became an epoch of 0 in silence. Only root can
# make a directory someone else owns, so elsewhere this is reported rather than skipped
# in silence.
if [ "$(id -u)" = 0 ] && id nobody > /dev/null 2>&1; then
    mkdir -p "$WORK/theirs/image"
    cp "$BUILD" "$ROOT/image/packages.list" "$WORK/theirs/image/"
    (
        cd "$WORK/theirs" &&
            git init -q &&
            git -c user.name=t -c user.email=t@example.invalid add -A &&
            git -c user.name=t -c user.email=t@example.invalid commit -q -m 'a checkout'
    ) || fail "could not make a checkout to hand to another user"
    want=$(git -C "$WORK/theirs" log -1 --format=%ct)
    chown -R nobody "$WORK/theirs"
    # Confirm the premise, so the check below is about the fix and not about a git
    # that happens to trust the directory.
    if git -C "$WORK/theirs" log -1 --format=%ct > /dev/null 2> "$WORK/premise.err"; then
        echo "note: git did not refuse a checkout owned by another user, so the dubious-ownership case cannot be exercised here" >&2
    else
        grep -q 'dubious ownership' "$WORK/premise.err" ||
            fail "git refused the checkout for a reason other than ownership: $(cat "$WORK/premise.err")"
        bash "$WORK/theirs/image/build.sh" --print-settings > "$WORK/theirs.out" 2> "$WORK/theirs.err" ||
            fail "as root, a checkout owned by another user stopped the prelude: $(cat "$WORK/theirs.err")"
        got=$(setting "$WORK/theirs.out" SOURCE_DATE_EPOCH)
        [ "$got" = "$want" ] ||
            fail "as root, a checkout owned by another user dated the image [$got] rather \
than its commit $want -- the silent fallback this check exists for"
        ok "under sudo, a checkout git distrusts still dates the image by its commit"
    fi
else
    echo "note: not root, or no 'nobody' user, so the checkout-owned-by-another-user case is not exercised" >&2
fi

echo
echo "$checks checks passed"
