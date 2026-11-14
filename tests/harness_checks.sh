#!/bin/sh
# Checks on the plumbing the other checks stand on.
#
# Two things, both of which went wrong without any check noticing. The scripts that
# print their own header for --help did it with a line range -- `sed -n '2,63p'` --
# that nothing kept current, so tests/dm_in_vm.sh's help stopped mid-sentence seven
# lines short of the paragraph that says what it needs. And the end-to-end scripts
# rebuild a stale binary by asking cargo, from the current directory, so run from
# anywhere but the workspace root the rebuild failed, `|| true` hid the failure, and the
# stale binary was used: the exact thing the rebuild exists to prevent.

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)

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

# --- --help prints the whole header -----------------------------------------------
#
# The header is the comment block at the top of the file, from the second line to the
# blank line that ends it. Found here with sed, by the blank line; the scripts find it
# with awk, by the first line that is not a comment. Two methods, so a mistake in one
# shows up as a difference rather than as agreement.
for script in scripts/ci.sh image/build.sh tests/dm_in_vm.sh; do
    sed -n '2,/^$/p' "$ROOT/$script" | sed '$d' | sed 's/^# \{0,1\}//' > "$WORK/header"
    [ -s "$WORK/header" ] || fail "$script has no header comment to print"
    bash "$ROOT/$script" --help > "$WORK/help" 2>&1 || fail "$script --help exited $?"
    if ! cmp -s "$WORK/header" "$WORK/help"; then
        fail "$script --help does not print its whole header:
$(diff "$WORK/header" "$WORK/help" | head -20)"
    fi
    ok "$script --help prints its whole header ($(wc -l < "$WORK/header" | tr -d ' ') lines)"
done

# --- the rebuild runs from the workspace -------------------------------------------
#
# tests/lib-rebuild.sh's ensure_current, called from / with a cargo stand-in first on
# PATH that records where it was invoked, and a binary that does not exist so the
# function returns 1 right after the rebuild. What is measured is the directory cargo
# saw. The three end-to-end scripts source that library, so this covers all three; the
# scripts themselves cannot be driven here, because each skips before the rebuild on a
# machine without device-mapper.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/cargo" << 'STUB'
#!/bin/sh
pwd > "$CARGO_STUB_LOG"
exit 0
STUB
chmod 0755 "$WORK/bin/cargo"
status=0
(
    cd / &&
        CARGO_STUB_LOG="$WORK/cargo.cwd" PATH="$WORK/bin:$PATH" ROOT="$ROOT" \
            sh -c '. "$ROOT/tests/lib-rebuild.sh" && ensure_current /nonexistent/oubliette build -p oubliette-cli'
) || status=$?
[ "$status" = "1" ] ||
    fail "ensure_current returned $status for a binary that does not exist, expected 1"
[ -s "$WORK/cargo.cwd" ] || fail "ensure_current never invoked cargo"
[ "$(cat "$WORK/cargo.cwd")" = "$ROOT" ] ||
    fail "ensure_current invoked cargo from $(cat "$WORK/cargo.cwd") rather than from \
the workspace root $ROOT, so run from anywhere else the rebuild fails and the stale \
binary is used"
ok "ensure_current rebuilds from the workspace root wherever the test is run from"

for script in tests/duress_e2e.sh tests/payload_e2e.sh tests/initramfs_archive.sh; do
    # shellcheck disable=SC2016  # the literal `$ROOT` is what the scripts must say.
    grep -q '^\. "\$ROOT/tests/lib-rebuild.sh"$' "$ROOT/$script" ||
        fail "$script does not source tests/lib-rebuild.sh, so it has its own rebuild \
that this check does not cover"
    if grep -qE '^\s*(\(cd [^)]*&& )?cargo (build|test)' "$ROOT/$script"; then
        fail "$script still runs cargo directly rather than through ensure_current"
    fi
done
ok "every end-to-end script rebuilds through the shared library"

echo
echo "$checks checks passed"
