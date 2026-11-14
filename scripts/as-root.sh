#!/bin/sh
# Run a command as root with what the checks need kept: PATH, the invoking user's
# rustup and cargo homes, and every OUBLIETTE_* variable.
#
# `sudo -E env "PATH=$PATH"` was the elevation everywhere, in the workflow and in
# scripts/ci.sh, and -E was doing the real work: carrying the OUBLIETTE_REQUIRE_* flags
# that turn a test's "skipping: no device-mapper" into a failure, OUBLIETTE_KEEP_WORK
# for the image build, and the rustup home a root cargo resolves its targets from.
# Ubuntu 26.04's sudo prints "preserving the entire environment is not supported, '-E'
# is ignored" and does exactly that, so on the day GitHub's ubuntu-latest moved to it
# every one of those variables silently stopped arriving. The reproducibility check on
# run 131 found no bootstrapped root -- build.sh had cleaned up, never having seen
# OUBLIETTE_KEEP_WORK -- and skipped itself, and OUBLIETTE_REQUIRE_REPRODUCIBLE, which
# exists to make that skip a failure, had not arrived either. The step was green.
#
# So the variables are passed as arguments to env, which no sudo drops, and there is
# one implementation of the elevation for both runners to drift from together. Each
# value is one argument whatever it contains; the names come from a pattern that
# admits only [A-Z0-9_], which is what makes the eval below safe.
set -eu

if [ "$(id -u)" = "0" ]; then
    exec env "PATH=$PATH" "$@"
fi

value=
for name in $(env | sed -n 's/^\(OUBLIETTE_[A-Z0-9_]*\)=.*/\1/p'); do
    eval "value=\$$name"
    set -- "$name=$value" "$@"
done

exec sudo -E env "PATH=$PATH" "RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}" \
    "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "$@"
