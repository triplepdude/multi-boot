#!/bin/sh
# Rebuild a binary a test is about to use, if its sources moved on. Sourced by the
# end-to-end tests; the caller sets ROOT to the workspace root first.
#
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
#
# One copy, here, because three scripts carried their own and two of the three ran
# cargo from the current directory. cargo looks for Cargo.toml upward from where it is
# run, so `sh tests/duress_e2e.sh` from /tmp made the rebuild fail with "could not find
# Cargo.toml", `|| true` hid that, and the stale binary already on disk was used -- the
# exact outcome the rebuild exists to prevent, and silently. tests/harness_checks.sh
# runs this function from / with a cargo stand-in that records where it was invoked.

# shellcheck shell=sh

# Usage: ensure_current <binary> <cargo arguments...>
#
# Returns 0 when the binary exists afterwards. A failure of the build itself is not
# fatal on its own -- no musl target, say -- because the test only needs the binary to
# exist, and the caller says so if it does not.
ensure_current() {
    _ensure_binary="$1"
    shift
    if command -v cargo > /dev/null 2>&1; then
        (cd "${ROOT:?ensure_current needs ROOT}" && cargo "$@") > /dev/null 2>&1 || true
    fi
    [ -x "$_ensure_binary" ]
}
