#!/bin/sh
# Run everything .github/workflows/ci.yml runs, here, on this machine.
#
# The workflow is the specification and this is a second implementation of it, which
# means the two can drift. The sections below are in the workflow's own order and name
# the jobs it names, so a reader can hold them side by side; `scripts/check-ci-parity.py`
# fails when a command appears in one and not the other.
#
# # Why this exists
#
# GitHub Actions is metered on a private repository, and a full run of that workflow is
# about thirty minutes of runner time -- twenty-three of them the image job, which
# bootstraps a Debian system and boots it twice under emulated firmware. A month's free
# allowance is about sixty-six pushes of that shape. This is the same checking without
# the meter, and it is also faster to iterate against than a push.
#
# # On skipping
#
# The workflow sets OUBLIETTE_REQUIRE_* so that a suite which cannot find its tools
# fails rather than skipping, for the reason written in the workflow: a silent skip
# reports green while testing nothing. A developer machine genuinely does not have
# everything a hosted runner has -- device-mapper inside a container is the usual one --
# so this cannot simply inherit that and be usable.
#
# What it does instead: every check whose prerequisites are present runs with the
# require flag set, so an internal skip is still a failure. A check whose prerequisites
# are absent is recorded as skipped, by name, with the capability it wanted, and the
# summary at the end says how many were skipped and exits 2. Green with skips and green
# with everything are different outcomes and never print the same line.
#
# `--require-all` turns every skip into a failure, which is what to use on a machine
# that is supposed to have the lot.
#
# Usage:
#   scripts/ci.sh                 every job but the image build
#   scripts/ci.sh --with-image    and the image build, which takes about half an hour
#   scripts/ci.sh --require-all   a skipped check is a failure
#   scripts/ci.sh --list          print the checks and what each one needs, run nothing

set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

WITH_IMAGE=0
REQUIRE_ALL=0
LIST_ONLY=0

PASSED=0
FAILED=0
SKIPPED=0
FAILED_NAMES=""
SKIPPED_NAMES=""

# --- output -------------------------------------------------------------------------

if [ -t 1 ]; then
    C_OK=$(printf '\033[32m'); C_BAD=$(printf '\033[31m')
    C_SKIP=$(printf '\033[33m'); C_HEAD=$(printf '\033[1m'); C_OFF=$(printf '\033[0m')
else
    C_OK=''; C_BAD=''; C_SKIP=''; C_HEAD=''; C_OFF=''
fi

section() {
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

# --- what this machine can do -------------------------------------------------------

have() {
    command -v "$1" > /dev/null 2>&1
}

is_root() {
    [ "$(id -u)" = "0" ]
}

# Read-only and guarded by -c, exactly as the workflow's own probe is: the `3<>` form
# would create a regular file at that path on a machine without the control node, and
# then answer "usable" for the rest of the run. See tests/lib-device-mapper.sh.
have_device_mapper() {
    [ -c /dev/mapper/control ] && (exec 3< /dev/mapper/control) 2> /dev/null
}

have_exfat_mount() {
    grep -qw exfat /proc/filesystems 2> /dev/null && return 0
    [ -x /sbin/mount.exfat-fuse ] || [ -x /usr/sbin/mount.exfat-fuse ]
}

have_musl_target() {
    rustup target list --installed 2> /dev/null | grep -q x86_64-unknown-linux-musl
}

# --- running a check ----------------------------------------------------------------

# run <name> <capability-description-or-empty> <command...>
#
# An empty second argument means the prerequisites are met. A non-empty one names what
# is missing and the check is skipped -- unless --require-all, where a missing
# prerequisite is a failure, because on a machine that is supposed to have everything,
# not having it is the finding.
run_check() {
    name=$1
    missing=$2
    shift 2
    if [ -n "$missing" ]; then
        if [ "$REQUIRE_ALL" = "1" ]; then
            say_fail "$name (--require-all, and this machine has no $missing)"
        else
            say_skip "$name" "$missing"
        fi
        return 0
    fi
    if [ "$LIST_ONLY" = "1" ]; then
        printf '  %s\n' "$name"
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

# The require flags the workflow sets. Exported for every suite this runs, so that a
# suite finding its tools missing fails here exactly as it would there; what this script
# decides is whether to invoke the suite at all.
export_require_flags() {
    OUBLIETTE_REQUIRE_CRYPTSETUP=1
    OUBLIETTE_REQUIRE_E2E=1
    OUBLIETTE_REQUIRE_XORRISO=1
    OUBLIETTE_REQUIRE_GRUB=1
    OUBLIETTE_REQUIRE_QEMU=1
    OUBLIETTE_REQUIRE_IMAGE=1
    OUBLIETTE_REQUIRE_EXFAT=1
    OUBLIETTE_REQUIRE_NODE=1
    export OUBLIETTE_REQUIRE_CRYPTSETUP OUBLIETTE_REQUIRE_E2E OUBLIETTE_REQUIRE_XORRISO
    export OUBLIETTE_REQUIRE_GRUB OUBLIETTE_REQUIRE_QEMU OUBLIETTE_REQUIRE_IMAGE
    export OUBLIETTE_REQUIRE_EXFAT OUBLIETTE_REQUIRE_NODE
}

no_prebuilt_binaries() {
    hits=$(git ls-files | grep -Ei '\.(efi|exe|dll|so|a|o|bin|img|iso|ko)$' || true)
    if [ -n "$hits" ]; then
        echo "prebuilt binary artifacts committed to the tree:"
        echo "$hits"
        return 1
    fi
    echo "no prebuilt binaries in tree"
}

shellcheck_everything() {
    found=$(find boot scripts image tests -type f \
        \( -name '*.sh' -o -name 'oubliette-askpass' -o -path '*/usr/local/bin/*' \) \
        2> /dev/null || true)
    if [ -z "$found" ]; then
        echo "no shell scripts yet"
        return 0
    fi
    echo "$found"
    # shellcheck disable=SC2086
    shellcheck $found
}

rustdoc_builds() {
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
}

as_root() {
    if is_root; then
        env "PATH=$PATH" "$@"
    else
        sudo -E env "PATH=$PATH" "$@"
    fi
}

# --- arguments ----------------------------------------------------------------------

for arg in "$@"; do
    case "$arg" in
        --with-image) WITH_IMAGE=1 ;;
        --require-all) REQUIRE_ALL=1 ;;
        --list) LIST_ONLY=1 ;;
        -h | --help)
            sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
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

export_require_flags

# --- what is available --------------------------------------------------------------

NO_CARGO=''
have cargo || NO_CARGO='cargo'
NO_PYTHON=''
have python3 || NO_PYTHON='python3'
NO_SHELLCHECK=''
have shellcheck || NO_SHELLCHECK='shellcheck'
NO_DENY=''
have cargo-deny || NO_DENY='cargo-deny'
NO_NODE=''
have node || NO_NODE='node'
NO_GRUB=''
have grub-script-check || NO_GRUB='grub-script-check'
NO_XORRISO=''
have xorriso || NO_XORRISO='xorriso'
NO_CRYPTSETUP=''
have cryptsetup || NO_CRYPTSETUP='cryptsetup'
NO_QEMU=''
{ have qemu-system-x86_64 && ls /usr/share/*/OVMF_CODE*.fd > /dev/null 2>&1; } ||
    NO_QEMU='qemu-system-x86_64 and OVMF'
NO_MUSL=''
have_musl_target || NO_MUSL='the x86_64-unknown-linux-musl target'
NO_MMDEBSTRAP=''
have mmdebstrap || NO_MMDEBSTRAP='mmdebstrap'

# The root-only capabilities. Each is reported as the thing it actually needs, so a
# skip names something a reader can go and install or arrange.
NO_ROOT=''
{ is_root || have sudo; } || NO_ROOT='root or sudo'
NO_LOOP="$NO_ROOT"
[ -n "$NO_LOOP" ] || have losetup || NO_LOOP='losetup'
NO_DM="$NO_LOOP"
[ -n "$NO_DM" ] || have_device_mapper || NO_DM='device-mapper (/dev/mapper/control)'
NO_EXFAT="$NO_DM"
[ -n "$NO_EXFAT" ] || have_exfat_mount || NO_EXFAT='a way to mount exFAT'

printf '%soubliette: the CI workflow, run here%s\n' "$C_HEAD" "$C_OFF"
printf 'repository %s at %s\n' "$ROOT" "$(git rev-parse --short HEAD 2> /dev/null || echo '?')"
if [ "$REQUIRE_ALL" = "1" ]; then
    printf 'a skipped check counts as a failure (--require-all)\n'
fi

# --- job: format, lint, unit tests ---------------------------------------------------

section 'format, lint, unit tests'
run_check 'cargo fmt --all -- --check' "$NO_CARGO" cargo fmt --all -- --check
run_check 'cargo clippy --workspace --all-targets -- -D warnings' "$NO_CARGO" \
    cargo clippy --workspace --all-targets -- -D warnings
run_check 'cargo test --workspace --lib --bins' "${NO_CARGO:-$NO_NODE}" \
    cargo test --workspace --lib --bins
run_check 'the docs build with no broken links' "$NO_CARGO" rustdoc_builds

# --- job: documentation checks -------------------------------------------------------

section 'documentation checks'
run_check 'relative links resolve' "$NO_PYTHON" python3 scripts/check-doc-links.py
run_check 'counted claims in the docs match the repository' "$NO_PYTHON" \
    python3 scripts/check-doc-facts.py
run_check 'no message carries a run of spaces mid-sentence' "$NO_PYTHON" \
    python3 scripts/check-messages.py
run_check 'shell functions are defined before they are called' "$NO_PYTHON" \
    python3 scripts/check-shell-order.py
# Self-referential on purpose: this is the check that notices when a check has been
# added to the workflow and not to this script, and the place a person is most likely
# to find out is while running this script.
run_check 'the local runner covers every check the workflow runs' "$NO_PYTHON" \
    python3 scripts/check-ci-parity.py

# --- job: shell scripts --------------------------------------------------------------

section 'shell scripts'
run_check 'shellcheck' "$NO_SHELLCHECK" shellcheck_everything
run_check 'shellcheck the test harness' "$NO_SHELLCHECK" shellcheck tests/askpass_hook.sh
run_check 'the duress hook behaves, against a stubbed helper' '' \
    ./tests/askpass_hook.sh boot/initramfs/oubliette-askpass

# --- job: dependency policy ----------------------------------------------------------

section 'dependency policy'
run_check 'cargo-deny' "${NO_CARGO:-$NO_DENY}" cargo deny check
run_check 'no prebuilt binaries in tree' '' no_prebuilt_binaries

# --- job: integration against real cryptsetup ----------------------------------------

section 'integration against real cryptsetup'
run_check 'validate generated GRUB configs with GRUB own parser' "${NO_CARGO:-$NO_GRUB}" \
    cargo test -p oubliette-boot --test grub_syntax
run_check 'probe real ISO images' "${NO_CARGO:-$NO_XORRISO}" \
    cargo test -p oubliette-iso --test real_images
run_check 'cryptsetup interop' "${NO_CARGO:-$NO_CRYPTSETUP}" \
    cargo test -p oubliette-vault --test cryptsetup_interop
run_check 'end to end on a loop device' "${NO_CARGO:-$NO_DM}" \
    as_root cargo test -p oubliette-cli --test end_to_end -- --test-threads=1
run_check 'build the command-line tool' "$NO_CARGO" cargo build -p oubliette-cli
run_check 'build the static initramfs helper' "${NO_CARGO:-$NO_MUSL}" \
    cargo build -p oubliette-unlock --profile initramfs --target x86_64-unknown-linux-musl
run_check 'the whole duress chain, through the static helper' "$NO_DM" \
    as_root ./tests/duress_e2e.sh
# Device-mapper, not merely root: its last phase unpacks the archive into a chroot and
# runs the casper hook there, and that hook opens a container. The script does report
# the gap itself and the nine checks before it still run -- but it is invoked here with
# OUBLIETTE_REQUIRE_E2E set, which turns that report into the failure it is on a runner.
# Running it anyway and printing "ok" for a run that stopped short is the exact thing
# this script is written not to do.
run_check 'the initramfs archive, through GNU cpio and the real hooks' "$NO_DM" \
    as_root ./tests/initramfs_archive.sh
run_check 'copy images onto a stick and read them back' "$NO_EXFAT" \
    as_root ./tests/payload_e2e.sh
run_check 'boot a provisioned stick under UEFI firmware' "${NO_DM:-$NO_QEMU}" \
    as_root ./tests/qemu_boot.sh

# --- job: build the installer image and boot it --------------------------------------

section 'build the installer image and boot it'
if [ "$WITH_IMAGE" = "0" ]; then
    say_skip 'the whole image job' '--with-image (it takes about half an hour)'
else
    run_check 'build the image' "${NO_MMDEBSTRAP:-$NO_ROOT}" as_root ./image/build.sh
    run_check 'boot it under UEFI firmware' "${NO_QEMU:-$NO_ROOT}" as_root ./tests/image_boot.sh
    run_check 'the image is reproducible from the same root filesystem' "$NO_ROOT" \
        as_root ./scripts/check-reproducible.sh
fi

# --- what happened -------------------------------------------------------------------

section 'summary'
printf '  %s%s passed%s' "$C_OK" "$PASSED" "$C_OFF"
[ "$FAILED" -gt 0 ] && printf ', %s%s failed%s' "$C_BAD" "$FAILED" "$C_OFF"
[ "$SKIPPED" -gt 0 ] && printf ', %s%s skipped%s' "$C_SKIP" "$SKIPPED" "$C_OFF"
printf '\n'

if [ "$FAILED" -gt 0 ]; then
    printf '\n%sfailed:%s%s\n' "$C_BAD" "$C_OFF" "$FAILED_NAMES"
fi

if [ "$SKIPPED" -gt 0 ]; then
    printf '\n%sskipped -- these were NOT checked:%s%s\n' "$C_SKIP" "$C_OFF" "$SKIPPED_NAMES"
fi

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
