#!/bin/sh
# Run everything .github/workflows/ci.yml runs, here, on this machine.
#
# # Why this exists
#
# GitHub Actions is metered on a private repository, and a full run of that workflow is
# about thirty minutes of runner time -- twenty-three of them the image job, which
# bootstraps a Debian system and boots it three times under emulated firmware -- the
# third time as a stick it installed from inside the second. A month's free
# allowance is about sixty-six pushes of that shape, and when it ran out nothing ran at
# all. This is the same checking without the meter.
#
# # The one thing this must never do
#
# The workflow says it, about itself:
#
#     Fail rather than skip. [...] a silent skip in CI is worse than no CI: it reports
#     green while testing nothing.
#
# A second implementation of that workflow is an excellent way to do exactly what it
# warns against, and the first version of this script did: it printed `ok` for the
# reproducibility check on every `--with-image` run, because the workflow sets
# OUBLIETTE_REQUIRE_REPRODUCIBLE as a *step* environment variable and this script read
# only the top-level block, so the check found no bootstrapped root, skipped itself,
# and exited 0. An adversarial audit found that and twenty-four more.
#
# What is structural about this version:
#
#   * One table, `checks()`, drives both running and `--manifest`. What the script
#     reports is what the script runs, because there is only one list.
#   * `--manifest` prints that table in a machine-readable form, and
#     `scripts/check-ci-parity.py` compares it against a real YAML parse of the
#     workflow -- commands AND environment variables, step-level ones included. The
#     old parity check grepped this file's text, which a display name could satisfy,
#     so a check could be deleted and parity still passed.
#   * A check with no command is a failure, not a pass. `if "$@"` with an empty "$@"
#     is a null command and succeeds, so a lost line continuation used to turn a check
#     green.
#   * Capability probes run with the privilege the checks they gate will run with.
#     Probing device-mapper as the invoking user while the test runs under sudo
#     reported "no device-mapper" on machines that have it.
#
# Usage:
#   scripts/ci.sh                 every job but the image build
#   scripts/ci.sh --with-image    and the image build, about half an hour
#   scripts/ci.sh --with-dm-vm    and the device-mapper suites, inside a machine that
#                                 has device-mapper -- about an hour without /dev/kvm
#   scripts/ci.sh --require-all   a skipped check is a failure
#   scripts/ci.sh --list          what would run, and what each needs
#   scripts/ci.sh --manifest      the table, for check-ci-parity.py

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

WITH_IMAGE=0
WITH_DM_VM=0
REQUIRE_ALL=0
MODE=run

PASSED=0
FAILED=0
SKIPPED=0
FAILED_NAMES=""
SKIPPED_NAMES=""
IMAGE_BUILT=no

# --- the environment the workflow sets ------------------------------------------------
#
# Every OUBLIETTE_* the workflow sets, wherever it sets it. The two at the end are step
# environments on the image job, which is how they were missed: OUBLIETTE_KEEP_WORK
# keeps the bootstrapped root that the reproducibility check needs, and without
# OUBLIETTE_REQUIRE_REPRODUCIBLE that check skips itself and exits 0.
#
# check-ci-parity.py reads both this list and the workflow, and fails when the workflow
# sets one that is not here.

REQUIRE_FLAGS="OUBLIETTE_REQUIRE_CRYPTSETUP OUBLIETTE_REQUIRE_E2E \
OUBLIETTE_REQUIRE_XORRISO OUBLIETTE_REQUIRE_GRUB OUBLIETTE_REQUIRE_QEMU \
OUBLIETTE_REQUIRE_IMAGE OUBLIETTE_REQUIRE_EXFAT OUBLIETTE_REQUIRE_NODE \
OUBLIETTE_REQUIRE_REPRODUCIBLE OUBLIETTE_KEEP_WORK OUBLIETTE_REQUIRE_PRIVILEGED"

# --- output ---------------------------------------------------------------------------

if [ -t 1 ]; then
    C_OK=$(printf '\033[32m'); C_BAD=$(printf '\033[31m')
    C_SKIP=$(printf '\033[33m'); C_HEAD=$(printf '\033[1m'); C_OFF=$(printf '\033[0m')
else
    C_OK=''; C_BAD=''; C_SKIP=''; C_HEAD=''; C_OFF=''
fi

section() {
    [ "$MODE" = "run" ] || return 0
    printf '\n%s== %s ==%s\n' "$C_HEAD" "$1" "$C_OFF"
}

say_ok() {
    PASSED=$((PASSED + 1))
    printf '  %sok%s    %s\n' "$C_OK" "$C_OFF" "$1"
}

say_fail() {
    FAILED=$((FAILED + 1))
    FAILED_NAMES="${FAILED_NAMES}
  $1"
    printf '  %sFAIL%s  %s\n' "$C_BAD" "$C_OFF" "$1"
}

say_skip() {
    SKIPPED=$((SKIPPED + 1))
    SKIPPED_NAMES="${SKIPPED_NAMES}
  $1 -- needs $2"
    printf '  %sskip%s  %s %s(needs %s)%s\n' "$C_SKIP" "$C_OFF" "$1" "$C_SKIP" "$2" "$C_OFF"
}

# --- privilege ------------------------------------------------------------------------

is_root() {
    [ "$(id -u)" = "0" ]
}

have() {
    command -v "$1" > /dev/null 2>&1
}

# Run a command with the privilege the checks run with. Probes go through this too: the
# first version probed /dev/mapper/control as the invoking user while the tests it
# gated ran under sudo, so a machine with working device-mapper was told it had none.
#
# scripts/as-root.sh does the elevating, for this script and the workflow alike, and
# says why PATH, the rustup and cargo homes and every OUBLIETTE_* variable are passed
# as arguments rather than left to `sudo -E`: Ubuntu 26.04's sudo ignores -E, and the
# REQUIRE flags that turn a test's skip into a failure stopped arriving with it.
as_root() {
    "$ROOT/scripts/as-root.sh" "$@"
}

# --- capability probes ------------------------------------------------------------------

# Read-only and guarded by -c, exactly as the workflow's own probe is: the `3<>` form
# would create a regular file at that path on a machine without the control node and
# then answer "usable" for the rest of the run. See tests/lib-device-mapper.sh.
have_device_mapper() {
    as_root sh -c '[ -c /dev/mapper/control ] && exec 3< /dev/mapper/control' 2> /dev/null
}

have_exfat_mount() {
    grep -qw exfat /proc/filesystems 2> /dev/null && return 0
    [ -x /sbin/mount.exfat-fuse ] || [ -x /usr/sbin/mount.exfat-fuse ]
}

have_musl_target() {
    rustup target list --installed 2> /dev/null | grep -q x86_64-unknown-linux-musl
}

have_ovmf() {
    ls /usr/share/*/OVMF_CODE*.fd > /dev/null 2>&1
}

# --- the checks themselves --------------------------------------------------------------

# `git ls-files | grep ... || true` hides a failure of git itself: the pipeline's status
# is grep's, and `|| true` flattens "no match" and "git died" into the same 0. So the
# listing is taken first, on its own, and an empty listing from a working git is told
# apart from git not working.
no_prebuilt_binaries() {
    listing=$(git ls-files) || {
        echo "git ls-files failed, so nothing was checked"
        return 1
    }
    [ -n "$listing" ] || {
        echo "git ls-files returned nothing, which cannot be right in this repository"
        return 1
    }
    hits=$(printf '%s\n' "$listing" | grep -Ei '\.(efi|exe|dll|so|a|o|bin|img|iso|ko)$') || true
    if [ -n "$hits" ]; then
        echo "prebuilt binary artifacts committed to the tree:"
        echo "$hits"
        return 1
    fi
    echo "no prebuilt binaries in tree"
}

shellcheck_everything() {
    found=$(find boot scripts image tests -type f \
        \( -name '*.sh' -o -path '*/usr/local/bin/*' \) \
        2> /dev/null) || true
    if [ -z "$found" ]; then
        # The workflow prints "no shell scripts yet" and passes. Here that would mean
        # the find broke, since this repository certainly has them.
        echo "found no shell scripts, which cannot be right in this repository"
        return 1
    fi
    echo "$found"
    # shellcheck disable=SC2086
    shellcheck $found
}

build_the_image() {
    as_root env OUBLIETTE_KEEP_WORK=1 ./image/build.sh
}

# A wrapper function cannot be compared with the workflow's command text, so the check
# that uses one says which workflow step it stands for. The claim is checked:
# check-ci-parity.py fails if the named step does not exist, so a renamed step shows up
# here rather than silently covering nothing.
covers() {
    [ "$MODE" = "manifest" ] && printf 'for %s\n' "$1"
    return 0
}

# --- running one check -------------------------------------------------------------------

# run_check <name> <what-is-missing-or-empty> <command...>
run_check() {
    name=$1
    missing=$2
    shift 2

    if [ "$#" -eq 0 ]; then
        # An empty command is a mistake in this script, not a passing check. `if "$@"`
        # with nothing in "$@" is a null command and succeeds, so this used to print
        # `ok` -- which is how a dropped line continuation turns a check green.
        say_fail "$name (this script invoked it with no command -- a bug in scripts/ci.sh)"
        return 0
    fi

    if [ "$MODE" = "manifest" ]; then
        printf 'cmd %s\n' "$*"
        return 0
    fi

    if [ "$MODE" = "list" ]; then
        if [ -n "$missing" ]; then
            printf '  %-58s needs %s\n' "$name" "$missing"
        else
            printf '  %-58s ready\n' "$name"
        fi
        return 0
    fi

    if [ -n "$missing" ]; then
        if [ "$REQUIRE_ALL" = "1" ]; then
            say_fail "$name (--require-all, and this machine has no $missing)"
        else
            say_skip "$name" "$missing"
        fi
        return 0
    fi

    if "$@" > "$LOG" 2>&1; then
        say_ok "$name"
    else
        say_fail "$name"
        printf '%s--- last 25 lines ---%s\n' "$C_BAD" "$C_OFF"
        tail -25 "$LOG" | sed 's/^/      /'
    fi
}

# --- arguments ------------------------------------------------------------------------

for arg in "$@"; do
    case "$arg" in
        --with-image) WITH_IMAGE=1 ;;
        --with-dm-vm) WITH_IMAGE=1; WITH_DM_VM=1 ;;
        --require-all) REQUIRE_ALL=1 ;;
        --list) MODE=list ;;
        --manifest) MODE=manifest; WITH_IMAGE=1 ;;
        -h | --help)
            # Every comment line of the header, to the first line that is not one.
            # Not a line range: the two scripts that copied this idea drifted from
            # their headers, one of them by seven lines. See tests/harness_checks.sh.
            awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"
            exit 0
            ;;
        *)
            echo "unknown argument: $arg" >&2
            echo "try --help" >&2
            exit 2
            ;;
    esac
done

LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT

# Exported for every suite below, so one that cannot find its tools fails here exactly
# as it would on a runner. What this script decides is whether to invoke a suite at all.
for flag in $REQUIRE_FLAGS; do
    export "$flag=1"
done

if [ "$MODE" = "manifest" ]; then
    for flag in $REQUIRE_FLAGS; do
        printf 'env %s\n' "$flag"
    done
fi

# --- what this machine can do -----------------------------------------------------------

NO_CARGO=''; NO_PYTHON=''; NO_SHELLCHECK=''; NO_DENY=''; NO_NODE=''
NO_GRUB=''; NO_XORRISO=''; NO_CRYPTSETUP=''; NO_QEMU=''; NO_MUSL=''; NO_MMDEBSTRAP=''
NO_ROOT=''; NO_LOOP=''; NO_DM=''; NO_EXFAT=''; NO_MTOOLS=''

if [ "$MODE" != "manifest" ]; then
    have cargo || NO_CARGO='cargo'
    have python3 || NO_PYTHON='python3'
    have shellcheck || NO_SHELLCHECK='shellcheck'
    have cargo-deny || NO_DENY='cargo-deny'
    have node || NO_NODE='node'
    have grub-script-check || NO_GRUB='grub-script-check'
    have xorriso || NO_XORRISO='xorriso'
    have cryptsetup || NO_CRYPTSETUP='cryptsetup'
    { have qemu-system-x86_64 && have_ovmf; } || NO_QEMU='qemu-system-x86_64 and OVMF'
    have_musl_target || NO_MUSL='the x86_64-unknown-linux-musl target'
    have mmdebstrap || NO_MMDEBSTRAP='mmdebstrap'
    have mtype || NO_MTOOLS='mtools'

    { is_root || have sudo; } || NO_ROOT='root or sudo'
    NO_LOOP="$NO_ROOT"
    [ -n "$NO_LOOP" ] || have losetup || NO_LOOP='losetup'
    NO_DM="$NO_LOOP"
    [ -n "$NO_DM" ] || have_device_mapper || NO_DM='device-mapper (/dev/mapper/control)'
    NO_EXFAT="$NO_DM"
    [ -n "$NO_EXFAT" ] || have_exfat_mount || NO_EXFAT='a way to mount exFAT'
fi

if [ "$MODE" = "run" ]; then
    printf '%soubliette: the CI workflow, run here%s\n' "$C_HEAD" "$C_OFF"
    printf 'repository %s at %s\n' "$ROOT" "$(git rev-parse --short HEAD 2> /dev/null || echo '?')"
    [ "$REQUIRE_ALL" = "1" ] && printf 'a skipped check counts as a failure (--require-all)\n'
fi

# --- job: format, lint, unit tests -------------------------------------------------------

section 'format, lint, unit tests'
run_check 'formatting' "$NO_CARGO" cargo fmt --all -- --check
run_check 'clippy, warnings denied' "$NO_CARGO" \
    cargo clippy --workspace --all-targets -- -D warnings
run_check 'unit tests' "${NO_CARGO:-$NO_NODE}" cargo test --workspace --lib --bins
# Through `env` rather than a wrapper function, and not because of how it reads: a
# wrapper is a command check-ci-parity.py cannot see, and this one is a single command
# with an environment variable in front of it. Weakening it inside a function -- taking
# off -D warnings, so a broken link prints instead of failing -- left parity green,
# which is how a check gets quietly downgraded. `env` keeps it in the manifest, where
# the comparison is against the workflow's own text.
run_check 'the docs build with no broken links' "$NO_CARGO" \
    env 'RUSTDOCFLAGS=-D warnings' cargo doc --workspace --no-deps --document-private-items

# --- job: documentation checks -------------------------------------------------------------

section 'documentation checks'
run_check 'relative links resolve' "$NO_PYTHON" python3 scripts/check-doc-links.py
run_check 'counted claims match the repository' "$NO_PYTHON" python3 scripts/check-doc-facts.py
run_check 'no message carries a run of spaces' "$NO_PYTHON" python3 scripts/check-messages.py
run_check 'shell functions defined before called' "$NO_PYTHON" python3 scripts/check-shell-order.py
run_check 'python sources compile with warnings as errors' "$NO_PYTHON" python3 scripts/check-python-warnings.py
run_check 'the image units say what they mean' "$NO_PYTHON" python3 scripts/check-units.py
run_check 'the bill of materials matches its lockfiles' "$NO_PYTHON" python3 scripts/sbom.py --check
# Only the self-check: the verifier itself needs a dozen publishers to be up, and is
# kept out of CI for that reason. Its examples need no network.
run_check 'the catalog verifier recognizes its own examples' "$NO_PYTHON" \
    python3 scripts/verify-catalog.py --self-check
# Self-referential on purpose: this is the check that notices when a check has been
# added to the workflow and not to this script, and running this script is where a
# person is most likely to find out.
run_check 'the local runner covers the workflow' "$NO_PYTHON" python3 scripts/check-ci-parity.py

# --- job: shell scripts ---------------------------------------------------------------------

section 'shell scripts'
covers 'shellcheck'
run_check 'shellcheck every script' "$NO_SHELLCHECK" shellcheck_everything
# The plumbing the other checks stand on: --help prints a whole header, and the
# end-to-end scripts rebuild from the workspace wherever they are run from.
run_check 'the harness: help text and the rebuild helper' '' ./tests/harness_checks.sh
# What image/build.sh decides before it needs root, without building an image.
run_check 'the image build settings, before a build' '' ./tests/build_settings.sh

# --- job: dependency policy -------------------------------------------------------------------

section 'dependency policy'
# The workflow runs cargo-deny through EmbarkStudios' action; the same check, locally,
# is the tool it wraps.
covers 'cargo-deny'
run_check 'cargo-deny' "${NO_CARGO:-$NO_DENY}" cargo deny check
covers 'no prebuilt binaries in tree'
run_check 'no prebuilt binaries in tree' '' no_prebuilt_binaries

# --- job: integration against real cryptsetup -----------------------------------------------------

section 'integration against real cryptsetup'
run_check 'generated GRUB configs parse' "${NO_CARGO:-$NO_GRUB}" \
    cargo test -p oubliette-boot --test grub_syntax
run_check 'probe real ISO images' "${NO_CARGO:-$NO_XORRISO}" \
    cargo test -p oubliette-iso --test real_images
# Needs nothing but cargo, and takes about a second at the default round count. The
# images here are generated rather than downloaded, which is why this is not gated on
# xorriso like the check above it.
run_check 'probe hostile ISO images' "$NO_CARGO" \
    cargo test -p oubliette-iso --test fuzz_probe
# The planner's own assert_consistent is the oracle; this drives it across a wide input
# space and adds the properties it cannot see, which are the ones comparing a layout
# against the request that produced it -- Layout does not keep the device size.
run_check 'planned layouts hold their invariants' "$NO_CARGO" \
    cargo test -p oubliette-layout --test fuzz_plan
run_check 'cryptsetup interop' "${NO_CARGO:-$NO_CRYPTSETUP}" \
    cargo test -p oubliette-vault --test cryptsetup_interop
# The same binary, through the wrappers provisioning and unlocking call. Whether
# cryptsetup reads a passphrase to the end or to the first newline is a question the
# dry runner cannot answer, and the two wrappers used to get different answers.
run_check 'cryptsetup interop, through Sys' "${NO_CARGO:-$NO_CRYPTSETUP}" \
    cargo test -p oubliette-sys --test cryptsetup_interop
# Every build before anything runs as root. What cargo compiles under sudo is owned by
# root afterwards, and the next plain `cargo build` fails on it with "Permission
# denied" -- which is how the workflow went red on run 124, with the helper's build
# after the loop-device suite. The suite is compiled here as the invoking user too, so
# that the root run below finds it fresh and compiles nothing.
run_check 'build the command-line tool' "$NO_CARGO" cargo build -p oubliette-cli
run_check 'build the static initramfs helper' "${NO_CARGO:-$NO_MUSL}" \
    cargo build -p oubliette-unlock --profile initramfs --target x86_64-unknown-linux-musl
run_check 'build the loop-device suite' "$NO_CARGO" \
    cargo test -p oubliette-cli --test end_to_end --no-run
run_check 'Ctrl-C at a passphrase prompt gives the terminal back' "${NO_CARGO:-$NO_PYTHON}" \
    python3 -I tests/prompt_ctrl_c.py target/debug/oubliette
run_check 'build the unit tests the next check runs as root' "$NO_CARGO" \
    cargo test -p oubliette-cli --lib --bins --no-run
# The two refusal tests the unit-test check above skips without root or mtools, run
# where they cannot skip: OUBLIETTE_REQUIRE_PRIVILEGED, exported with the rest, makes
# a skip a failure as root.
run_check 'the unit tests that need root and mtools' "${NO_CARGO:-${NO_ROOT:-$NO_MTOOLS}}" \
    as_root cargo test -p oubliette-cli --lib --bins -- \
    boot_install_refuses_a_disk_that_was_not_provisioned_unless_yes \
    a_scratch_directory_someone_else_owns_is_refused
# The initramfs archive suite reads its archive through this example. The suite builds
# it itself when it runs here, but on the host --with-dm-vm exists for, the suite is
# skipped for want of device-mapper and the machine has no cargo, so the harness found
# the binary missing and the one check that was supposed to recover the suite failed.
run_check 'build the archive dumper' "$NO_CARGO" \
    cargo build -p oubliette-boot --example dump_archive
run_check 'end to end on a loop device' "${NO_CARGO:-$NO_DM}" \
    as_root cargo test -p oubliette-cli --test end_to_end -- --test-threads=1
run_check 'the duress chain, through the static helper' "$NO_DM" as_root ./tests/duress_e2e.sh
# Device-mapper, not merely root: its last phase unpacks the archive into a chroot and
# runs the casper hook there, and that hook opens a container. Nine checks before it
# would still run, but it is invoked with OUBLIETTE_REQUIRE_E2E set, which turns the
# gap into the failure it is on a runner -- and printing `ok` for a run that stopped
# short is the thing this script exists not to do.
run_check 'the initramfs archive, through GNU cpio' "$NO_DM" as_root ./tests/initramfs_archive.sh
run_check 'copy images onto a stick and read them back' "$NO_EXFAT" as_root ./tests/payload_e2e.sh
run_check 'boot a provisioned stick under UEFI firmware' "${NO_DM:-$NO_QEMU}" \
    as_root ./tests/qemu_boot.sh

# --- job: build the installer image and boot it ------------------------------------------------

section 'build the installer image and boot it'
if [ "$WITH_IMAGE" = "0" ]; then
    say_skip 'the whole image job' '--with-image (about half an hour)'
else
    IMAGE_GATE="${NO_MMDEBSTRAP:-$NO_ROOT}"
    covers 'build the image'
    failed_before_image=$FAILED
    run_check 'build the image' "$IMAGE_GATE" build_the_image
    # Both of these read what the build produced, so a build that did not run or did
    # not pass leaves them with nothing to read. The workflow gets this for free --
    # a failed step ends the job -- and here it has to be said out loud, or they report
    # on an image from some previous run, or on no image at all. Judged by whether the
    # build check itself went red, not by the total: a formatting nit an hour earlier
    # used to skip the boot test of an image that had just been built and passed.
    if [ "$MODE" = "run" ] && [ -z "$IMAGE_GATE" ] && [ "$FAILED" -eq "$failed_before_image" ]; then
        IMAGE_BUILT=yes
    fi
    [ "$MODE" = "run" ] || IMAGE_BUILT=yes
    NO_IMAGE=''
    [ "$IMAGE_BUILT" = "yes" ] || NO_IMAGE='an image this run actually built'
    run_check 'boot the image under UEFI firmware' "${NO_IMAGE:-${NO_QEMU:-$NO_ROOT}}" \
        as_root ./tests/image_boot.sh
    run_check 'the image is reproducible from the same root' "${NO_IMAGE:-$NO_ROOT}" \
        as_root ./scripts/check-reproducible.sh
    # The five checks above that device-mapper gates -- four on $NO_DM directly and the
    # exFAT one through it, since NO_EXFAT starts as NO_DM -- are recovered here, by
    # booting the image's kernel, which has device-mapper as tests/image_boot.sh
    # establishes, and running them in there. tests/qemu_boot.sh is the one that
    # cannot run in there whole, since booting a stick under firmware inside the
    # machine would be QEMU inside QEMU; the harness provisions its stick in the
    # machine and boots it out here. Opt-in because without /dev/kvm it is slow --
    # measured at seven minutes for the duress chain, ten for the payload copy and
    # nineteen for the loop-device suite, nearly all of it Argon2id at the shipped cost
    # of 256 MiB and four iterations per keyslot. Needs no root,
    # unlike every other check in this job: the tests are root inside the machine.
    if [ "$WITH_DM_VM" = "0" ]; then
        say_skip 'the device-mapper suites in a virtual machine' \
            '--with-dm-vm (about an hour without /dev/kvm)'
    else
        run_check 'the device-mapper suites in a virtual machine' \
            "${NO_IMAGE:-$NO_QEMU}" env OUBLIETTE_REQUIRE_DM_VM=1 ./tests/dm_in_vm.sh
    fi
fi

# --- what happened -----------------------------------------------------------------------------

if [ "$MODE" != "run" ]; then
    exit 0
fi

# The checks that ran as root may have written into target/: the test scripts build
# the binaries they need when they find them missing, and the image build compiles the
# installer's binaries. Handed back, so the next plain `cargo build` is not the one
# that discovers a root-owned directory in there.
if ! is_root && [ -d target ]; then
    as_root chown -R "$(id -u):$(id -g)" target
fi

section 'summary'
printf '  %s%s passed%s' "$C_OK" "$PASSED" "$C_OFF"
[ "$FAILED" -gt 0 ] && printf ', %s%s failed%s' "$C_BAD" "$FAILED" "$C_OFF"
[ "$SKIPPED" -gt 0 ] && printf ', %s%s skipped%s' "$C_SKIP" "$SKIPPED" "$C_OFF"
printf '\n'

[ "$FAILED" -gt 0 ] && printf '\n%sfailed:%s%s\n' "$C_BAD" "$C_OFF" "$FAILED_NAMES"
[ "$SKIPPED" -gt 0 ] &&
    printf '\n%sskipped -- these were NOT checked:%s%s\n' "$C_SKIP" "$C_OFF" "$SKIPPED_NAMES"

if [ "$FAILED" -gt 0 ]; then
    printf '\n%sred.%s\n' "$C_BAD" "$C_OFF"
    exit 1
fi

if [ "$SKIPPED" -gt 0 ]; then
    # Deliberately not zero. "Everything passed" and "everything that ran passed" are
    # different answers, and a script that returns the same code for both is how a gap
    # gets read as coverage.
    printf '\n%sgreen, as far as it went: %s of %s checks ran.%s\n' \
        "$C_SKIP" "$PASSED" "$((PASSED + SKIPPED))" "$C_OFF"
    exit 2
fi

printf '\n%sgreen. all %s checks ran and passed.%s\n' "$C_OK" "$PASSED" "$C_OFF"
