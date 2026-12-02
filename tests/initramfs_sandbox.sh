#!/bin/sh
# A chroot faithful enough to run the initramfs hooks in, and the checks that need it.
#
# Called by tests/initramfs_archive.sh, never on its own. Two modes:
#
#   outside <root> <archive> <have-stick: yes|no> <passphrase-file> <self>
#       Builds the sandbox, unpacks the archive into it, and re-runs itself inside.
#       Must already be in a mount namespace -- the caller supplies `unshare -m`.
#   inside <have-stick: yes|no>
#       The checks. Absolute paths throughout, because that is the point.
#
# `have-stick` is passed rather than inferred from whether /etc/test-pw turned up. It
# used to be inferred, and that made a genuinely missing passphrase file look like a
# deliberate no-stick run: the vault, label, unlock, furnishing and duress checks were
# all skipped and the script still exited 0, so OUBLIETTE_REQUIRE_E2E=1 no longer
# guaranteed the security-critical tier had run. Told explicitly, a missing file is an
# error.
#
# # Why a chroot rather than a rewritten copy of the hooks
#
# Every path the hooks use is absolute and fixed at boot: /etc/oubliette/boot.conf,
# /usr/lib/oubliette/oubliette-unlock, /scripts/casper-premount/ORDER, /proc/cmdline. A
# test that rewrote those to point into a temporary directory would be testing a
# different script. So the sandbox gives them the paths they will really have.
#
# The pieces worth explaining:
#
# - **/dev is devtmpfs**, which is what an initramfs has, and it creates the loop and
#   device-mapper nodes the helper needs as they appear. Made rprivate first, so the
#   /dev/console shadow below cannot propagate back to the host's /dev.
# - **/dev/console is shadowed by a read-only bind.** prompt.sh prefers /dev/console
#   and falls back to stdin when it is not both readable and writable -- the fallback
#   exists for exactly this case, a harness with no console of its own. `test -w`
#   consults the mount, not just the mode bits, so a read-only bind makes it false even
#   for root. Writing a prompt to the real console and reading the answer back off it
#   needs a pty; the fallback path is the same read, and it is testable.
# - **/usr/lib is a real directory in the tmpfs** with the host's arch library directory
#   bound inside it, rather than a bind of the whole of /usr. The archive installs
#   /usr/lib/oubliette, and a bind of /usr would have put that on the host.
# - **Every tool the checks call is resolved on the host first**, and the directory its
#   real binary lives in is bound if nothing above made it visible. Ubuntu 26.04's
#   coreutils are the Rust rewrite: one multi-call binary under /usr/lib/cargo/bin, with
#   /usr/bin/cut and the rest as symlinks to it. Bind /usr/bin without that directory
#   and the links dangle, so inside the sandbox sh said "cut: not found" -- while grep,
#   a real binary from another package, worked. GitHub's ubuntu-latest became 26.04
#   and the first `cut` in the checks was where this failed.

# shellcheck shell=sh

set -eu

MODE="${1:?usage: initramfs_sandbox.sh outside <root> <archive> <yes|no> <pw> <self> [<uuid> <node>] | inside <yes|no>}"

# Every external command the checks below run. One list, read by both halves: the
# outside binds what each one needs, and the inside refuses to start with one missing
# -- naming it -- rather than failing at its first use, deep in a check, with the
# shell's "not found".
NEEDED="blkid blockdev cat chmod cmp cp cryptsetup cut date grep losetup mkdir mknod mount mv rm sed sh tr umount wc"

# --- building the sandbox ----------------------------------------------------------

if [ "$MODE" = "outside" ]; then
    R="${2:?root}"
    ARCHIVE="${3:?archive}"
    HAVE_STICK="${4:?yes or no}"
    PW="${5-}"
    SELF="${6:?path to this script}"
    # The payload partition's filesystem UUID and the node it lives on, for the by-uuid
    # link the helper finds the stick by. Both or neither.
    STICK_UUID="${7-}"
    STICK_NODE="${8-}"

    case "$HAVE_STICK" in
    yes)
        [ -n "$PW" ] || {
            echo "FAIL: have-stick is yes but no passphrase file was given" >&2
            exit 1
        }
        [ -r "$PW" ] || {
            echo "FAIL: have-stick is yes but $PW is not readable" >&2
            exit 1
        }
        ;;
    no) ;;
    *)
        echo "FAIL: have-stick must be yes or no, got $HAVE_STICK" >&2
        exit 1
        ;;
    esac

    mkdir -p "$R"
    mount -t tmpfs tmpfs "$R"
    mkdir -p "$R/usr/bin" "$R/usr/sbin" "$R/usr/lib" "$R/usr/lib64" "$R/usr/share" \
        "$R/etc" "$R/dev" "$R/proc" "$R/run" "$R/sys" "$R/tmp"
    # A merged-/usr layout, as every distribution this can boot on now has.
    ln -s usr/bin "$R/bin"
    ln -s usr/lib "$R/lib"
    ln -s usr/lib64 "$R/lib64"
    ln -s usr/sbin "$R/sbin"

    mount --bind -o ro /usr/bin "$R/usr/bin"
    mount --bind -o ro /usr/sbin "$R/usr/sbin"
    mount --bind -o ro /usr/share "$R/usr/share"
    [ -d /usr/lib64 ] && mount --bind -o ro /usr/lib64 "$R/usr/lib64"
    # Whatever the host calls its arch library directory: Debian's multiarch name, or
    # lib64 on a Fedora-shaped host, or neither on a musl one.
    for libdir in /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
        if [ -d "$libdir" ]; then
            mkdir -p "$R$libdir"
            mount --bind -o ro "$libdir" "$R$libdir"
        fi
    done
    # The dynamic loader reads this, and the bound-in binaries are dynamically linked.
    # The helper itself is static and needs none of it.
    [ -r /etc/ld.so.cache ] && cp /etc/ld.so.cache "$R/etc/ld.so.cache"

    # Where each tool really is, and whether the binds above show it. A symlink in
    # /usr/bin whose target is under some other directory -- see the header -- is
    # visible but dangling, so the test is on the resolved path. The target's
    # directory is bound read-only like the rest; the archive's own /usr/lib/oubliette
    # is written after this and is nothing a host tool resolves into.
    for t in $NEEDED; do
        found=$(command -v "$t" 2> /dev/null) || continue
        real=$(readlink -f "$found" 2> /dev/null) || continue
        [ -n "$real" ] || continue
        [ -e "$R$real" ] && continue
        dir=${real%/*}
        mkdir -p "$R$dir"
        mount --bind -o ro "$dir" "$R$dir"
    done

    mount -t devtmpfs devtmpfs "$R/dev"
    mount --make-rprivate "$R/dev"

    # /dev/disk/by-uuid is the sandbox's own. devtmpfs is one instance however many
    # times it is mounted, so the directory under it is the host's, which udev owns and
    # rewrites as it works through the events provisioning left: a link planted out
    # there vanished for part of the second after a partition table re-read, measured
    # in the device-mapper machine, and a helper that looked in that moment found no
    # stick. A tmpfs over the directory, in this mount namespace, is visible to the
    # hooks and to nothing else, and the one link in it is the caller's.
    mkdir -p "$R/dev/disk/by-uuid"
    mount -t tmpfs -o mode=0755 tmpfs "$R/dev/disk/by-uuid"
    if [ -n "$STICK_UUID" ]; then
        ln -s "$STICK_NODE" "$R/dev/disk/by-uuid/$STICK_UUID"
    fi
    mount -t proc proc "$R/proc"

    # /sys, because the hooks ask it whether the mapping they made is read-only: the
    # kernel names every device-mapper device in /sys/block/dm-N/dm/name and flags it
    # in /sys/block/dm-N/ro, and every initramfs mounts sysfs before its hooks run. In
    # the no-stick tier a tmpfs goes over /sys/block so the checks can plant a mapping
    # that does not exist, read-only or not, and drive the hooks' decision without
    # device-mapper. The real tier keeps the kernel's own.
    mount -t sysfs sysfs "$R/sys"
    if [ "$HAVE_STICK" = "no" ]; then
        mount -t tmpfs -o mode=0755 tmpfs "$R/sys/block"
    fi

    # /proc/cmdline, shadowed by a file the checks rewrite between runs. The bind
    # follows the inode, so rewriting the file changes what the hooks read.
    echo "BOOT_IMAGE=/casper/vmlinuz boot=casper quiet" > "$R/etc/fake-cmdline"
    mount --bind "$R/etc/fake-cmdline" "$R/proc/cmdline"

    # See the header: read-only, so prompt.sh takes its stdin fallback.
    echo "no console in a sandbox" > "$R/etc/no-console"
    mount --bind "$R/etc/no-console" "$R/dev/console"
    mount -o remount,bind,ro "$R/dev/console"

    # The archive, unpacked exactly as the kernel would unpack it over the
    # distribution's own initramfs: relative paths, from the root.
    (cd "$R" && cpio -idm --quiet < "$ARCHIVE")

    if [ "$HAVE_STICK" = "yes" ]; then
        cp "$PW" "$R/etc/test-pw"
    fi
    cp "$SELF" "$R/sandbox.sh"
    chmod 0755 "$R/sandbox.sh"

    exec chroot "$R" /bin/sh /sandbox.sh inside "$HAVE_STICK"
fi

if [ "$MODE" != "inside" ]; then
    echo "FAIL: unknown mode $MODE" >&2
    exit 1
fi

# --- the checks --------------------------------------------------------------------

checks=0
ok() {
    checks=$((checks + 1))
    echo "  ok - $1"
}
fail() {
    echo "  FAIL: $1" >&2
    exit 1
}

HOOK=/scripts/casper-premount/05oubliette
CONF=/etc/oubliette/boot.conf
HELPER=/usr/lib/oubliette/oubliette-unlock

# Before any check uses one, so a missing tool is reported here with its cause rather
# than at its first use, deep in a check, as the shell's bare "not found". dash's
# `command -v` already refuses a dangling symlink, so when it refuses, the link in
# /usr/bin is followed anyway to say where it points.
for t in $NEEDED; do
    if found=$(command -v "$t" 2> /dev/null) && [ -x "$(readlink -f "$found")" ]; then
        continue
    fi
    # -m, not -f: the target's directory is exactly what is missing, and -f wants it.
    link=$(readlink -m "/usr/bin/$t" 2> /dev/null || true)
    fail "$t is not runnable in the sandbox${link:+ (/usr/bin/$t resolves to $link, which the sandbox does not have)}"
done

[ -x "$HOOK" ] || fail "$HOOK did not unpack, or did not unpack executable"
[ -r "$CONF" ] || fail "$CONF did not unpack"
[ -x "$HELPER" ] || fail "$HELPER did not unpack, or did not unpack executable"

PROMPT_TEXT="Passphrase for encrypted persistence"
MAPPER=$(grep '^OUBLIETTE_MAPPER=' "$CONF" | cut -d= -f2)
[ -n "$MAPPER" ] || fail "boot.conf names no mapper"

# Told, not inferred. Without a stick, everything up to and including the hook's
# plumbing still runs; only the checks that need a real vault are left out, and the end
# of this script says which.
HAVE_STICK="${2:?inside needs yes or no}"
WORK_PASS=""
COVER_PASS=""
PANIC_PASS=""
GLANCE_PASS=""
if [ "$HAVE_STICK" = "yes" ]; then
    [ -r /etc/test-pw ] || fail "have-stick is yes but /etc/test-pw did not reach the sandbox"
    WORK_PASS=$(sed -n 1p /etc/test-pw)
    COVER_PASS=$(sed -n 2p /etc/test-pw)
    PANIC_PASS=$(sed -n 3p /etc/test-pw)
    GLANCE_PASS=$(sed -n 4p /etc/test-pw)
    [ -n "$WORK_PASS" ] || fail "/etc/test-pw reached the sandbox empty"
    [ -n "$GLANCE_PASS" ] || fail "/etc/test-pw has no fourth line, the read-only passphrase"
fi

# A device-mapper name is global: it outlives this chroot and the mount namespace
# around it. Every `fail` below used to exit straight past the `cryptsetup close` at
# the end, leaving a mapping over a loop device whose backing file the parent then
# deleted -- and the next run saw that stale mapper, returned without unlocking the new
# stick, and failed somewhere unrelated. The trap closes it on every exit path.
#
# Only one this script opened, though. $MAPPER is the production name from boot.conf,
# so an unconditional close would tear down a container the operator happens to have
# unlocked under that name on the machine running the tests -- which is their data,
# not ours to unmap. WE_OPENED_MAPPER is set only after a hook here actually opens it.
WE_OPENED_MAPPER=no
close_mapper() {
    if [ "$WE_OPENED_MAPPER" = "yes" ] && [ -e "/dev/mapper/${MAPPER:-}" ]; then
        umount /tmp/furnished 2> /dev/null || true
        cryptsetup close "$MAPPER" 2> /dev/null || true
    fi
}
trap close_mapper EXIT

# How many times the person was asked for a passphrase during the last run.
prompts() { grep -c "$PROMPT_TEXT" /tmp/err 2> /dev/null || true; }

# Run the hook with whatever is on stdin, capturing both streams. Never fails the
# script: the exit status is what several checks below are about.
run_hook() {
    set +e
    "$HOOK" > /tmp/out 2> /tmp/err
    hook_status=$?
    set -e
}

role_of() {
    printf '%s' "$1" | "$HELPER" --config "$CONF" --print-role 2> /dev/null || true
}

# --- the ORDER rewrite -------------------------------------------------------------
#
# The mechanism the whole casper and live-boot path rests on. Done with stubs so the
# check is about ORDER and the sourcing, not about unlocking; the real hook is put back
# afterwards.

cp "$HOOK" /tmp/real-hook
cat > /scripts/casper-premount/ORDER << 'EOF'
/scripts/casper-premount/20iso_scan "$@"
[ -e /conf/param.conf ] && . /conf/param.conf
/scripts/casper-premount/30driver_updates "$@"
[ -e /conf/param.conf ] && . /conf/param.conf
EOF
for stub in 05oubliette 20iso_scan 30driver_updates; do
    printf '#!/bin/sh\necho %s >> /tmp/ran\n' "$stub" > "/scripts/casper-premount/$stub"
    chmod 0755 "/scripts/casper-premount/$stub"
done
# live-premount deliberately has no ORDER, which is the normal case: a real Debian
# live-boot image ships no `/scripts/live-premount` at all, so the only reason the
# directory exists is that our own archive created it. It must be given a complete
# ORDER, because `run_scripts` returns early only when the directory is *absent* and
# otherwise sources `$dir/ORDER` unconditionally -- and a failed `.` exits a
# non-interactive POSIX shell, which in a real boot is init dying and the kernel
# panicking with "Attempted to kill init". This check used to assert the opposite.
rm -f /scripts/live-premount/ORDER

# As initramfs-tools' init sources it, early, long before the premount stage.
# shellcheck disable=SC1091  # it exists only inside the archive.
. /conf/conf.d/oubliette

[ "$(sed -n 1p /scripts/casper-premount/ORDER)" = '/scripts/casper-premount/05oubliette "$@"' ] ||
    fail "the hook is not first in ORDER:
$(cat /scripts/casper-premount/ORDER)"
[ "$(sed -n 2p /scripts/casper-premount/ORDER)" = '[ -e /conf/param.conf ] && . /conf/param.conf' ] ||
    fail "the param.conf line initramfs-tools writes after every entry is missing"
ok "the hook is prepended to ORDER, with the param.conf line after it"

grep -q '20iso_scan' /scripts/casper-premount/ORDER ||
    fail "rewriting ORDER dropped casper's own iso_scan entry"
grep -q '30driver_updates' /scripts/casper-premount/ORDER ||
    fail "rewriting ORDER dropped casper's own driver_updates entry"
[ "$(wc -l < /scripts/casper-premount/ORDER | tr -d ' ')" = "6" ] ||
    fail "ORDER should have six lines after the rewrite, has $(wc -l < /scripts/casper-premount/ORDER)"
ok "the entries the release already had survive, in their original order"

[ -f /scripts/live-premount/ORDER ] ||
    fail "a stage directory with no ORDER was left without one, which panics init"
[ "$(sed -n 1p /scripts/live-premount/ORDER)" = '/scripts/live-premount/05oubliette "$@"' ] ||
    fail "the written ORDER does not invoke the hook:
$(cat /scripts/live-premount/ORDER)"
[ "$(sed -n 2p /scripts/live-premount/ORDER)" = '[ -e /conf/param.conf ] && . /conf/param.conf' ] ||
    fail "the written ORDER is missing the param.conf line"
[ "$(wc -l < /scripts/live-premount/ORDER | tr -d ' ')" = "2" ] ||
    fail "the written ORDER should be exactly the two lines, has $(wc -l < /scripts/live-premount/ORDER)"
ok "a stage directory with no ORDER is given a complete one"

# And the thing that actually went wrong: init has to survive the premount stage.
#
# Run in a fresh `sh -c` holding a copy of initramfs-tools' real `run_scripts`, because
# that is initramfs-tools' init: a non-interactive POSIX shell with no `set -e`. This
# script runs under `set -eu`, which would end the subshell on the hook's own exit
# status and hide the distinction being measured.
#
# The marker, not the exit status. A hook that returns nonzero is ordinary -- the real
# one does here, with no stick to unlock -- and init carries on. The bug was the shell
# *terminating*: `.` is a special builtin, so when it cannot open ORDER the shell exits
# on the spot and never reaches the next line.
_survived=$(
    sh -c '
        run_scripts() {
            initdir=${1}
            [ ! -d "${initdir}" ] && return
            shift
            . "${initdir}/ORDER"
        }
        run_scripts /scripts/live-premount > /dev/null 2>&1
        echo SURVIVED
    ' 2> /dev/null
)
[ "$_survived" = "SURVIVED" ] ||
    fail "the shell did not survive run_scripts over the live-premount stage, which in \
a real boot is init dying and the kernel panicking with 'Attempted to kill init'"
ok "init survives the premount stage over a directory the archive created"

cp /scripts/casper-premount/ORDER /tmp/order-once
# shellcheck disable=SC1091
. /conf/conf.d/oubliette
cmp -s /tmp/order-once /scripts/casper-premount/ORDER ||
    fail "sourcing /conf/conf.d/oubliette twice changed ORDER a second time"
ok "sourcing it again is a no-op"

# And the part that matters: run_scripts() sources ORDER, so this is what boot does.
#
# Without errexit, as initramfs-tools' init runs: every ORDER entry is followed by
# `[ -e /conf/param.conf ] && . /conf/param.conf`, which is false whenever no boot
# script has written parameters -- so the last line of a freshly generated ORDER
# returns 1, and sourcing it under `set -e` would abort. That is not a fault in ORDER;
# it is why init does not use errexit.
rm -f /tmp/ran
set +e
# shellcheck disable=SC1091
. /scripts/casper-premount/ORDER
set -e
[ "$(sed -n 1p /tmp/ran)" = "05oubliette" ] ||
    fail "sourcing ORDER did not run the hook first:
$(cat /tmp/ran 2> /dev/null || echo '(nothing ran)')"
[ "$(wc -l < /tmp/ran | tr -d ' ')" = "3" ] ||
    fail "sourcing ORDER ran $(wc -l < /tmp/ran) scripts, expected 3"
ok "sourcing ORDER the way run_scripts does runs the hook, first, and the rest after"

cp /tmp/real-hook "$HOOK"
chmod 0755 "$HOOK"
rm -f /scripts/casper-premount/20iso_scan /scripts/casper-premount/30driver_updates

# --- the hook's plumbing, with the helper stubbed out ------------------------------
#
# This tier needs no device-mapper, so it runs everywhere, and it is where the bug this
# feature shipped with would have been caught: the hooks used to invoke the helper with
# no stdin at all, so it read end-of-file, took that for an empty passphrase, and
# reported that persistence could not be unlocked while nothing was wrong with the
# vault. What has to be checked is that the passphrase a person types arrives on the
# helper's stdin, intact, and nowhere else -- never in argv, which is world-readable
# through /proc.

cp "$HELPER" /tmp/real-helper
cat > "$HELPER" << 'STUB'
#!/bin/sh
# Stands in for oubliette-unlock: records its arguments and what arrived on stdin, says
# on stderr whatever /tmp/stub-err holds, as the real one says why it failed, and exits
# with whatever /tmp/stub-status says, so the retry loop can be driven. Asked
# where an image is, it answers from /tmp/stub-where, or fails the way the real one
# does for a fragmented image when /tmp/stub-where-status is not 0.
printf '%s\n' "$*" >> /tmp/stub-argv
case "$*" in
*--locate-iso*)
    if [ "$(cat /tmp/stub-where-status 2> /dev/null || echo 0)" = "0" ]; then
        cat /tmp/stub-where
        exit 0
    fi
    echo "oubliette-unlock: /isos/u.iso is stored in pieces on the payload partition" >&2
    exit 1
    ;;
esac
cat >> /tmp/stub-stdin
printf '\n' >> /tmp/stub-stdin
if [ -s /tmp/stub-err ]; then
    cat /tmp/stub-err >&2
fi
exit "$(cat /tmp/stub-status)"
STUB
chmod 0755 "$HELPER"

reset_stub() {
    echo "$1" > /tmp/stub-status
    : > /tmp/stub-argv
    : > /tmp/stub-stdin
    : > /tmp/stub-err
}

# Whether the stick is there, as both hooks see it: /dev/disk/by-uuid/<payload uuid>,
# the link the helper finds the stick by. Both hooks wait for it before asking for
# anything, so from here on the checks say when it arrives and when it is gone. In the
# real tier it is the caller's symlink to the loop partition; in the no-stick tier a
# block node is planted, because the hooks test the type of what the path resolves to
# and the decision under test is theirs, not the device's. Leaving moves whichever it is
# aside rather than deleting it, so arriving can put the same thing back.
PAYLOAD_UUID=$(grep '^OUBLIETTE_PAYLOAD_UUID=' "$CONF" | cut -d= -f2)
[ -n "$PAYLOAD_UUID" ] ||
    fail "boot.conf names no payload UUID, so the hooks have nothing to wait for"
BY_UUID="/dev/disk/by-uuid/$PAYLOAD_UUID"
PLANTED_NODE=no
stick_arrives() {
    if [ -e /tmp/by-uuid-link ]; then
        mv /tmp/by-uuid-link "$BY_UUID"
    elif ! [ -e "$BY_UUID" ]; then
        mknod "$BY_UUID" b 7 250 || fail "could not plant a block node at $BY_UUID"
        PLANTED_NODE=yes
    fi
}
stick_leaves() {
    if [ -e "$BY_UUID" ]; then
        mv "$BY_UUID" /tmp/by-uuid-link
    fi
}

# Nothing asked for persistence. The hook must not prompt, must not call the helper, and
# must not fail: one file is the hook for casper and for live-boot, and on a plain live
# boot it has no business doing anything at all.
echo "BOOT_IMAGE=/casper/vmlinuz boot=casper quiet" > /etc/fake-cmdline
reset_stub 0
run_hook < /dev/null
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status on a non-persistent boot"
[ "$(prompts)" = "0" ] || fail "the hook prompted on a boot that asked for no persistence"
[ ! -s /tmp/stub-argv ] || fail "the hook called the helper on a non-persistent boot"
ok "a boot that asks for no persistence is left alone"

# From here on the stick is there, unless a check says otherwise.
stick_arrives

# live-boot spells the parameter `persistence`; casper spells it `persistent`. The same
# file is installed as a hook for both, so both have to be recognized.
for spelling in persistent persistence; do
    echo "BOOT_IMAGE=/casper/vmlinuz boot=casper $spelling quiet" > /etc/fake-cmdline
    reset_stub 0
    printf 'a passphrase\n' > /tmp/typed
    run_hook < /tmp/typed
    [ -s /tmp/stub-argv ] || fail "the hook ignored a boot that asked for '$spelling'"
done
ok "both spellings of the parameter are recognized"

# --- the image, for casper ----------------------------------------------------------
#
# casper cannot mount the exFAT payload, so a casper entry names its image with
# `oubliette.iso=` and the hook asks the helper where that image's bytes are, then
# hands casper the partition and the offset in /conf/param.conf, which casper's ORDER
# sources after every premount script. The helper is the stub here: what is under test
# is the hook's side of the hand-over. The helper's side is tested against real exFAT
# volumes in crates/oubliette-unlock.
echo "/dev/sdz2 1234567" > /tmp/stub-where
echo 0 > /tmp/stub-where-status
rm -f /conf/param.conf
echo "BOOT_IMAGE=/casper/vmlinuz boot=casper oubliette.iso=/isos/u.iso quiet" > /etc/fake-cmdline
reset_stub 0
run_hook < /dev/null
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status locating an image:
$(cat /tmp/err)"
[ "$(prompts)" = "0" ] || fail "the hook prompted on a boot that asked for no persistence"
grep -qx 'LIVEMEDIA=/dev/sdz2' /conf/param.conf 2> /dev/null ||
    fail "casper was not handed the partition the image is on:
$(cat /conf/param.conf 2> /dev/null)"
grep -qx 'LIVEMEDIA_OFFSET=1234567' /conf/param.conf ||
    fail "casper was not handed the offset of the image:
$(cat /conf/param.conf)"
case "$(sed -n 1p /tmp/stub-argv)" in
*"--config $CONF"*"--locate-iso /isos/u.iso"*) ;;
*) fail "the helper was not asked where /isos/u.iso is: [$(sed -n 1p /tmp/stub-argv)]" ;;
esac
ok "an image the entry names is located, and casper is handed the partition and the offset"

# One that cannot be booted from: the helper's reason reaches the screen, casper is
# handed nothing, and nobody is asked for a passphrase for a system that will not start.
echo 1 > /tmp/stub-where-status
rm -f /conf/param.conf
echo "BOOT_IMAGE=/casper/vmlinuz boot=casper oubliette.iso=/isos/u.iso persistent quiet" \
    > /etc/fake-cmdline
reset_stub 0
printf 'a passphrase\n' > /tmp/typed
run_hook < /tmp/typed
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status when the image could not be found"
if grep -q 'LIVEMEDIA' /conf/param.conf 2> /dev/null; then
    fail "casper was handed a location for an image that was not found"
fi
grep -q 'oubliette: /isos/u.iso is stored in pieces' /tmp/err ||
    fail "the reason the image cannot be booted did not reach the screen:
$(cat /tmp/err)"
[ "$(prompts)" = "0" ] ||
    fail "the hook asked for a passphrase for a system that cannot boot"
ok "an image that cannot be booted from is named with the reason, and nothing is asked"

# Both: the image first, then the passphrase.
echo 0 > /tmp/stub-where-status
rm -f /conf/param.conf
reset_stub 0
run_hook < /tmp/typed
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status locating and unlocking"
case "$(sed -n 1p /tmp/stub-argv)" in
*--locate-iso*) ;;
*) fail "the image was not located before the unlock: [$(cat /tmp/stub-argv)]" ;;
esac
case "$(sed -n 2p /tmp/stub-argv)" in
*--open*) ;;
*) fail "the unlock did not follow the image's location: [$(cat /tmp/stub-argv)]" ;;
esac
[ "$(prompts)" = "1" ] || fail "locating and unlocking drew $(prompts) prompts, expected 1"
grep -qx 'LIVEMEDIA_OFFSET=1234567' /conf/param.conf ||
    fail "a persistent entry did not hand casper the image's offset"
ok "a persistent entry locates its image before it prompts for the passphrase"
rm -f /conf/param.conf

# The passphrase itself. Deliberately awkward: spaces, a dollar sign and quotes, so
# that word splitting or an unquoted expansion anywhere along the way shows up here.
# shellcheck disable=SC2016  # the dollar sign is literal on purpose.
AWKWARD='a pass phrase with $dollar and "quotes"'
echo "BOOT_IMAGE=/casper/vmlinuz boot=casper persistent quiet" > /etc/fake-cmdline
reset_stub 0
printf '%s\n' "$AWKWARD" > /tmp/typed
run_hook < /tmp/typed
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status although the unlock succeeded"
[ "$(prompts)" = "1" ] || fail "a successful unlock drew $(prompts) prompts, expected 1"
[ "$(wc -l < /tmp/stub-argv | tr -d ' ')" = "1" ] ||
    fail "a successful unlock called the helper $(wc -l < /tmp/stub-argv) times, expected 1"
got=$(sed -n 1p /tmp/stub-stdin)
[ "$got" = "$AWKWARD" ] ||
    fail "the helper was handed [$got] on stdin, but [$AWKWARD] was typed"
ok "the passphrase reaches the helper on stdin, byte for byte"

argv=$(sed -n 1p /tmp/stub-argv)
case "$argv" in
*"--config $CONF"*) ;;
*) fail "the helper was not told which configuration to use: [$argv]" ;;
esac
case "$argv" in
*--open*) ;;
*) fail "the helper was not asked to open anything: [$argv]" ;;
esac
case "$argv" in
*"--mapper $MAPPER"*) ;;
*) fail "the helper was not told the mapper name from boot.conf: [$argv]" ;;
esac
case "$argv" in
*"$AWKWARD"*)
    fail "the passphrase appeared in the helper's arguments, which are world-readable \
through /proc: [$argv]"
    ;;
*) ;;
esac
ok "the helper is invoked with the configuration, the mapper and no passphrase in argv"

# A helper that refuses: three attempts, then the boot continues without persistence.
reset_stub 1
printf 'one\ntwo\nthree\nfour\n' > /tmp/three
run_hook < /tmp/three
[ "$hook_status" = "0" ] ||
    fail "the hook exited $hook_status after three refusals. A premount hook that exits \
non-zero takes the boot with it, and failing to unlock persistence must cost the \
session's persistence, not the session."
[ "$(prompts)" = "3" ] || fail "three refusals drew $(prompts) prompts, expected 3"
[ "$(wc -l < /tmp/stub-argv | tr -d ' ')" = "3" ] ||
    fail "three refusals called the helper $(wc -l < /tmp/stub-argv) times, expected 3"
[ "$(sed -n 1p /tmp/stub-stdin)" = "one" ] || fail "the first attempt sent the wrong line"
[ "$(sed -n 3p /tmp/stub-stdin)" = "three" ] || fail "the third attempt sent the wrong line"
ok "a refused passphrase is retried three times, each with the next line typed"

# A passphrase that opened its slot on a system that cannot map the container -- no
# cryptsetup in the initramfs, as on Fedora's and Debian's live initrds. The helper says
# why and exits 3, and asking again would cost another Argon2id derivation for the same
# answer, so the loop stops after the one prompt.
reset_stub 3
run_hook < /tmp/three
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status when the container could not be mapped"
[ "$(prompts)" = "1" ] ||
    fail "a passphrase the helper could not map drew $(prompts) prompts, expected 1: \
each further one is another Argon2id derivation for the same answer"
[ "$(wc -l < /tmp/stub-argv | tr -d ' ')" = "1" ] ||
    fail "the helper was called $(wc -l < /tmp/stub-argv) times after it said it cannot map"
ok "a passphrase this system cannot map is asked for once, not three times"

# --- the casper hook waits for the stick -------------------------------------------
#
# ORDER puts the hook first in the premount stage, and casper runs that stage before
# its own sixty-second wait for the live medium, so on a slow USB bus the hook ran
# before udev had produced the by-uuid link the helper finds the stick through. The
# helper then failed with "stick not found" before it had read a passphrase, three
# times, and the person was told persistence could not be unlocked. The hook now waits
# for the link, bounded by rootdelay= from the command line -- initramfs-tools' own
# convention, 30 seconds by default -- which the sandbox sets to 2 so the bound can be
# measured without waiting out the default. /proc/cmdline is the shadow file here, so
# the hook reads the parameter exactly as it would at boot.

stick_leaves
echo "BOOT_IMAGE=/casper/vmlinuz boot=casper persistent rootdelay=2 quiet" > /etc/fake-cmdline
reset_stub 0
printf 'typed too early\n' > /tmp/typed
began=$(date +%s)
run_hook < /tmp/typed
took=$(($(date +%s) - began))
[ "$hook_status" = "0" ] ||
    fail "the casper hook exited $hook_status when the stick never appeared; a premount \
hook that exits non-zero takes the boot with it"
[ "$(prompts)" = "0" ] ||
    fail "the casper hook prompted before the payload partition existed, spending an \
attempt on a stick that has not arrived"
[ ! -s /tmp/stub-argv ] ||
    fail "the casper hook called the helper before the payload partition existed"
grep -q 'did not appear' /tmp/err ||
    fail "the casper hook gave up on the stick without saying so:
$(cat /tmp/err)"
[ "$took" -ge 2 ] ||
    fail "the casper hook gave up after ${took}s, but rootdelay=2 asks it to wait 2"
[ "$took" -le 12 ] ||
    fail "the casper hook waited ${took}s with rootdelay=2 on the command line; the \
bound is not being honoured"
ok "the casper hook waits for the stick, bounded by rootdelay=, and says so when it never comes"

# The stick arrives while the hook is waiting: one prompt, one call, as if it had been
# there all along. The move happens in the background a second in, from the place
# stick_leaves put it, which is the same in both tiers.
reset_stub 0
printf 'a passphrase\n' > /tmp/typed
(
    sleep 1
    mv /tmp/by-uuid-link "$BY_UUID"
) &
began=$(date +%s)
run_hook < /tmp/typed
wait
took=$(($(date +%s) - began))
[ "$hook_status" = "0" ] || fail "the casper hook exited $hook_status after the stick arrived"
[ "$(prompts)" = "1" ] ||
    fail "the stick arrived during the wait and the casper hook drew $(prompts) prompts, expected 1"
[ "$(wc -l < /tmp/stub-argv | tr -d ' ')" = "1" ] ||
    fail "the stick arrived during the wait and the casper hook called the helper \
$(wc -l < /tmp/stub-argv) times, expected 1"
[ "$(sed -n 1p /tmp/stub-stdin)" = "a passphrase" ] ||
    fail "the casper hook handed the helper [$(sed -n 1p /tmp/stub-stdin)] after waiting"
[ "$took" -ge 1 ] ||
    fail "the casper hook took ${took}s, so it did not wait for the stick to arrive"
[ -e "$BY_UUID" ] || fail "the background arrival did not put the stick back"
ok "a stick that arrives during the wait is unlocked with one prompt, as if it had been there"

echo "BOOT_IMAGE=/casper/vmlinuz boot=casper persistent quiet" > /etc/fake-cmdline

# --- the dracut hook, sourced the way dracut's queue sources it --------------------
#
# The casper hook above is executed once. dracut's initqueue *sources* every job in its
# settled queue, on every pass of its loop until the root is found, from a service whose
# stdin is /dev/null. So the dracut hook is driven here the same way: `.` from a fresh
# sh, once per pass, with the typed lines on that shell's stdin -- which is where
# prompt.sh's fallback reads from when /dev/console is not writable, as in this sandbox.
#
# Until these checks existed the dracut hook got `sh -n` and nothing else, and it sat in
# a stage that runs after dmsquash-live-root has already settled for a RAM overlay; the
# stage is held by a unit test in crates/oubliette-boot, and what is measured here is
# the behaviour that stage demands of a hook sourced repeatedly: that it waits for the
# stick instead of spending its attempts before udev has produced the device, that it
# asks once per boot and not once per pass, that the passphrase reaches the helper on
# stdin, and that the sourcing shell survives every outcome -- an `exit` in a sourced
# job is the end of dracut-initqueue, and of the boot.

DHOOK=/var/lib/dracut/hooks/initqueue/settled/00-oubliette.sh
[ -x "$DHOOK" ] || fail "$DHOOK did not unpack, or did not unpack executable"
# cpio -d created the parent directory the kernel would not, so the <=057 spelling is
# here too, and it has to be the same bytes.
LEGACY_DHOOK=/usr/lib/dracut/hooks/initqueue/settled/00-oubliette.sh
if [ -e "$LEGACY_DHOOK" ]; then
    cmp -s "$DHOOK" "$LEGACY_DHOOK" || fail "the two spellings of the dracut hook differ"
fi

# One pass of dracut's queue over the hook: sourced, never executed, stdin as given.
# SURVIVED is printed after the dot so that a hook which `exit`s is told apart from one
# that returns; the status alone cannot, when both are 0.
pass_over_dracut_hook() {
    set +e
    sh -c '. "$1"; echo SURVIVED' sh "$DHOOK" > /tmp/out 2> /tmp/err
    set -e
    grep -qx SURVIVED /tmp/out ||
        fail "sourcing the dracut hook ended the shell that sourced it, which in a real \
boot is dracut-initqueue dying:
$(cat /tmp/err)"
}

# No stick yet: the by-uuid link is not there. Nothing may be asked and nothing
# remembered, because the next pass has to be free to ask when the stick arrives.
rm -f /run/oubliette/asked
stick_leaves
reset_stub 0
printf 'typed too early\n' > /tmp/typed
pass_over_dracut_hook < /tmp/typed
[ "$(prompts)" = "0" ] ||
    fail "the dracut hook prompted before the payload partition existed, spending an \
attempt on a stick that has not arrived"
[ ! -s /tmp/stub-argv ] ||
    fail "the dracut hook called the helper before the payload partition existed"
[ ! -e /run/oubliette/asked ] ||
    fail "the dracut hook marked the passphrase as asked for on a pass where it could not ask"
ok "the dracut hook waits for the stick instead of asking before udev has produced it"

# The stick arrives.
stick_arrives
reset_stub 0
printf '%s\n' "$AWKWARD" > /tmp/typed
pass_over_dracut_hook < /tmp/typed
[ "$(prompts)" = "1" ] ||
    fail "with the stick present the dracut hook drew $(prompts) prompts, expected 1"
[ "$(wc -l < /tmp/stub-argv | tr -d ' ')" = "1" ] ||
    fail "with the stick present the dracut hook called the helper $(wc -l < /tmp/stub-argv) times, expected 1"
got=$(sed -n 1p /tmp/stub-stdin)
[ "$got" = "$AWKWARD" ] ||
    fail "the dracut hook handed the helper [$got] on stdin, but [$AWKWARD] was typed"
argv=$(sed -n 1p /tmp/stub-argv)
case "$argv" in
*"--config $CONF "*"--open"*"--mapper $MAPPER"*) ;;
*) fail "the dracut hook invoked the helper as [$argv], without the configuration, --open and the mapper from boot.conf in that order" ;;
esac
case "$argv" in
*"$AWKWARD"*) fail "the passphrase appeared in the helper's arguments from the dracut hook: [$argv]" ;;
*) ;;
esac
[ -e /run/oubliette/asked ] || fail "the dracut hook did not remember that it asked"
ok "once the stick is there, the dracut hook asks once and the passphrase reaches the helper on stdin"

# The pass after. The queue keeps looping until the root is found, and a stub helper
# maps nothing, so there is no /dev/mapper/<name> to notice: only the memory of having
# asked keeps this pass quiet.
reset_stub 0
printf 'asked again\n' > /tmp/typed
pass_over_dracut_hook < /tmp/typed
[ "$(prompts)" = "0" ] || fail "the dracut hook asked again on the pass after it had asked"
[ ! -s /tmp/stub-argv ] ||
    fail "the dracut hook called the helper again on the pass after it had asked"
ok "the pass after is silent: one set of attempts per boot, not per pass"

# Three refusals: the attempts are spent on one pass, the boot goes on, the person is
# told, and the passes after stay quiet. The notice reaches stderr here because
# /dev/console is read-only in the sandbox, which is the fallback for exactly that.
rm -f /run/oubliette/asked
reset_stub 1
printf 'one\ntwo\nthree\nfour\n' > /tmp/three
pass_over_dracut_hook < /tmp/three
[ "$(prompts)" = "3" ] ||
    fail "three refusals drew $(prompts) prompts from the dracut hook, expected 3"
[ "$(wc -l < /tmp/stub-argv | tr -d ' ')" = "3" ] ||
    fail "three refusals called the helper $(wc -l < /tmp/stub-argv) times from the dracut hook, expected 3"
grep -q 'persistence not unlocked' /tmp/err ||
    fail "three refusals produced no notice that persistence is off:
$(cat /tmp/err)"
reset_stub 0
pass_over_dracut_hook < /tmp/three
[ "$(prompts)" = "0" ] || fail "the dracut hook asked again after three refusals"
ok "three refusals cost the session's persistence, say so, and are not asked again"
rm -f /run/oubliette/asked

# --- plymouth owns the display -----------------------------------------------------
#
# The persistence entries boot with `splash`, so on the machines this is for plymouth
# has the console in graphics mode and the keyboard in raw mode when the hooks run: a
# prompt written to /dev/console is drawn nowhere and a read from it gets nothing typed.
# prompt.sh asks plymouth first -- `--ping` to know it is there, `ask-for-password
# --prompt=` to have it draw the prompt and print the passphrase -- and the notices go
# to `display-message` as well as the console. A stub plymouth stands in here: the
# sandbox root is a tmpfs and /usr/bin a read-only bind, so it lives under /opt and is
# put first on PATH for these checks only. It answers the ping with whatever
# /opt/plymouth-stub/ping holds, records every prompt and message it is given, and
# prints the passphrase in /opt/plymouth-stub/answer, with no newline, as plymouth does.

mkdir -p /opt/plymouth-stub
cat > /opt/plymouth-stub/plymouth << 'STUB'
#!/bin/sh
case "${1:-}" in
--ping)
    exit "$(cat /opt/plymouth-stub/ping)"
    ;;
ask-for-password)
    for arg in "$@"; do
        case "$arg" in
        --prompt=*) printf '%s\n' "${arg#--prompt=}" >> /opt/plymouth-stub/asked ;;
        esac
    done
    printf '%s' "$(cat /opt/plymouth-stub/answer)"
    ;;
display-message)
    for arg in "$@"; do
        case "$arg" in
        --text=*) printf '%s\n' "${arg#--text=}" >> /opt/plymouth-stub/messages ;;
        esac
    done
    ;;
*)
    echo "plymouth stub: unexpected invocation: $*" >&2
    exit 2
    ;;
esac
STUB
chmod 0755 /opt/plymouth-stub/plymouth
reset_plymouth() {
    echo "$1" > /opt/plymouth-stub/ping
    printf '%s' "$2" > /opt/plymouth-stub/answer
    : > /opt/plymouth-stub/asked
    : > /opt/plymouth-stub/messages
}
asks() { wc -l < /opt/plymouth-stub/asked | tr -d ' '; }
SANDBOX_PATH=$PATH
PATH="/opt/plymouth-stub:$PATH"
export PATH

# plymouth answers the ping: the passphrase comes from it, the console is not written
# to and stdin is not read. The decoy line on stdin is what the console path would have
# taken, so its absence from the helper's stdin is the proof that path did not run.
SPLASH_PASS='from the splash screen'
reset_plymouth 0 "$SPLASH_PASS"
reset_stub 0
printf 'typed at the console\n' > /tmp/typed
run_hook < /tmp/typed
[ "$hook_status" = "0" ] || fail "the casper hook exited $hook_status with plymouth answering"
got=$(sed -n 1p /tmp/stub-stdin)
[ "$got" = "$SPLASH_PASS" ] ||
    fail "the helper was handed [$got], but plymouth answered [$SPLASH_PASS] -- the \
hook read the console, which under a splash screen gets nothing anyone types"
[ "$(asks)" = "1" ] ||
    fail "with plymouth running the casper hook asked it $(asks) times, expected 1"
[ "$(sed -n 1p /opt/plymouth-stub/asked)" = "$PROMPT_TEXT: " ] ||
    fail "the prompt handed to plymouth was [$(sed -n 1p /opt/plymouth-stub/asked)], \
expected [$PROMPT_TEXT: ]"
[ "$(prompts)" = "0" ] ||
    fail "with plymouth running the casper hook still wrote the prompt to the console, \
where the splash screen hides it"
ok "when plymouth owns the display, the passphrase is asked for and read through it"

# Refusals through plymouth: one ask per attempt, and the notice reaches the splash
# screen too, since a line on the console is drawn nowhere while it is up.
reset_plymouth 0 "$SPLASH_PASS"
reset_stub 1
run_hook < /dev/null
[ "$hook_status" = "0" ] || fail "the casper hook exited $hook_status after refusals through plymouth"
[ "$(asks)" = "3" ] ||
    fail "three refusals through plymouth drew $(asks) asks, expected 3"
grep -q 'persistence not unlocked' /opt/plymouth-stub/messages ||
    fail "the notice that persistence is off did not reach plymouth's splash screen:
$(cat /opt/plymouth-stub/messages)"
# And only that: a wrong passphrase is silent in the helper, deliberately, and must stay
# silent on the splash rather than put an empty message there three times.
[ "$(wc -l < /opt/plymouth-stub/messages | tr -d ' ')" = "1" ] ||
    fail "three silent refusals put more than the one notice on the splash:
$(cat /opt/plymouth-stub/messages)"
ok "refusals through plymouth are retried through it, and the notice reaches the splash"

# A failure that is not the passphrase is the helper's own message on stderr -- no
# cryptsetup in the initrd, a persistence partition that is not there, cryptsetup
# without the memory for the keyslot. It went to the console, which the splash hides,
# so all anybody saw was three prompts and "persistence not unlocked", exactly as for
# three wrong passphrases. It reaches the splash now, and still the console.
reset_plymouth 0 "$SPLASH_PASS"
reset_stub 1
echo "oubliette-unlock: the persistence partition /dev/sdz3 does not exist" > /tmp/stub-err
run_hook < /dev/null
[ "$hook_status" = "0" ] || fail "the casper hook exited $hook_status after the helper failed"
grep -q 'the persistence partition /dev/sdz3 does not exist' /opt/plymouth-stub/messages ||
    fail "the helper's own message did not reach plymouth's splash, so under it a \
failure that is not the passphrase looks like a wrong one:
$(cat /opt/plymouth-stub/messages)"
grep -q 'the persistence partition /dev/sdz3 does not exist' /tmp/err ||
    fail "the helper's message no longer reaches the console: $(cat /tmp/err)"
ok "the helper's own message reaches the splash, and the console as before"

rm -f /run/oubliette/asked
reset_plymouth 0 "$SPLASH_PASS"
reset_stub 1
echo "oubliette-unlock: the persistence partition /dev/sdz3 does not exist" > /tmp/stub-err
pass_over_dracut_hook < /dev/null
grep -q 'the persistence partition /dev/sdz3 does not exist' /opt/plymouth-stub/messages ||
    fail "the dracut hook did not put the helper's message on the splash:
$(cat /opt/plymouth-stub/messages)"
ok "the dracut hook puts the helper's message on the splash too"
rm -f /run/oubliette/asked

# The dracut hook sources the same prompt, from a shell whose stdin is nothing useful.
rm -f /run/oubliette/asked
reset_plymouth 0 "$SPLASH_PASS"
reset_stub 0
pass_over_dracut_hook < /tmp/typed
[ "$(asks)" = "1" ] ||
    fail "with plymouth running the dracut hook asked it $(asks) times, expected 1"
[ "$(sed -n 1p /tmp/stub-stdin)" = "$SPLASH_PASS" ] ||
    fail "the dracut hook handed the helper [$(sed -n 1p /tmp/stub-stdin)], but \
plymouth answered [$SPLASH_PASS]"
ok "the dracut hook asks through plymouth too"
rm -f /run/oubliette/asked

# Nothing answers the ping: the console path, exactly as before.
reset_plymouth 1 "never used"
reset_stub 0
run_hook < /tmp/typed
[ "$(asks)" = "0" ] || fail "plymouth was not running and the casper hook asked it anyway"
[ "$(prompts)" = "1" ] ||
    fail "without plymouth the casper hook drew $(prompts) console prompts, expected 1"
[ "$(sed -n 1p /tmp/stub-stdin)" = "typed at the console" ] ||
    fail "without plymouth the helper was handed [$(sed -n 1p /tmp/stub-stdin)]"
ok "when plymouth is not running, the console path is what runs"

PATH=$SANDBOX_PATH
export PATH

# --- a read-only mapping, decided on a planted sysfs entry ------------------------
#
# A read-only passphrase makes the helper map the volume read-only, and neither
# family's scripts can take that as it comes: casper's setup_overlay mounts /cow with
# `rw` spelled out and panics when the mount fails, and dracut's do_live_overlay hands a
# read-only device to overlayfs as the upper layer unless rd.live.overlay.readonly is
# set. So after a successful unlock the casper hook closes a read-only mapping and says
# so, and the dracut hook writes the parameter into /etc/cmdline.d. Both decide by
# reading /sys/block/dm-N/dm/name and /sys/block/dm-N/ro, which in this tier is a
# private tmpfs over /sys/block where a mapping can be planted without device-mapper.
# The stub helper maps nothing, so the close that follows the decision fails here;
# what is measured is the decision. The real tier below does the same with a real
# read-only mapping, where the close is measured too.

if [ "$HAVE_STICK" = "no" ]; then
    mkdir -p "/sys/block/dm-9/dm" "/sys/block/dm-9/slaves"
    echo "$MAPPER" > /sys/block/dm-9/dm/name
    echo 1 > /sys/block/dm-9/ro
    rm -f /etc/cmdline.d/90-oubliette-readonly.conf

    reset_stub 0
    printf 'a read-only passphrase\n' > /tmp/typed
    run_hook < /tmp/typed
    [ "$hook_status" = "0" ] ||
        fail "the casper hook exited $hook_status on a read-only mapping; a premount hook \
that exits non-zero takes the boot with it"
    grep -q 'read-only' /tmp/err ||
        fail "the casper hook kept a read-only mapping without a word, and casper's \
setup_overlay will panic mounting it rw:
$(cat /tmp/err)"
    [ "$(wc -l < /tmp/stub-argv | tr -d ' ')" = "1" ] ||
        fail "the read-only decision changed how often the helper was called: $(wc -l < /tmp/stub-argv)"
    ok "the casper hook notices a read-only mapping and says the session will not be saved"

    rm -f /run/oubliette/asked
    reset_stub 0
    pass_over_dracut_hook < /tmp/typed
    [ -f /etc/cmdline.d/90-oubliette-readonly.conf ] ||
        fail "the dracut hook left no /etc/cmdline.d/90-oubliette-readonly.conf for a \
read-only mapping, so dmsquash-live-root will hand the device to overlayfs as a writable upper"
    grep -qx 'rd.live.overlay.readonly=1' /etc/cmdline.d/90-oubliette-readonly.conf ||
        fail "the dracut hook's cmdline.d file does not say rd.live.overlay.readonly=1:
$(cat /etc/cmdline.d/90-oubliette-readonly.conf)"
    ok "the dracut hook turns a read-only mapping into rd.live.overlay.readonly=1 for dmsquash-live-root"

    # And a writable mapping leaves both hooks as they were.
    echo 0 > /sys/block/dm-9/ro
    rm -f /etc/cmdline.d/90-oubliette-readonly.conf /run/oubliette/asked
    reset_stub 0
    run_hook < /tmp/typed
    grep -q 'read-only' /tmp/err &&
        fail "the casper hook called a writable mapping read-only:
$(cat /tmp/err)"
    reset_stub 0
    pass_over_dracut_hook < /tmp/typed
    [ ! -e /etc/cmdline.d/90-oubliette-readonly.conf ] ||
        fail "the dracut hook asked for a read-only overlay over a writable mapping"
    ok "a writable mapping is left alone by both hooks"

    rm -rf /sys/block/dm-9
    rm -f /run/oubliette/asked
fi

# A busy close is retried, not reported. udev's probe of a mapping that was just
# created holds it open for a moment, and `cryptsetup close` in that moment says
# "still in use" and exits 5 -- after which casper would find the read-only mapping
# the hook had just said it was closing, and panic mounting it rw. A cryptsetup
# that is busy once and then free, and a udevadm that records being asked, stand in
# for that moment; prompt.sh is sourced on its own, since the close is its function
# and the hooks around it are measured above.
#
# Outside both tiers' blocks, because it needs no stick and no device-mapper: it used to
# sit in the no-stick tier, which runs only where device-mapper is missing, so GitHub's
# runner and the device-mapper machine -- both of which run the real tier -- never ran
# it. It closes a name that nothing maps, because the helper detaches the loop devices
# it finds under the name it is given, and in the real tier the shared name can be a
# live mapping.
mkdir -p /tmp/busybin
cat > /tmp/busybin/cryptsetup << 'FAKE'
#!/bin/sh
printf '%s\n' "$*" >> /tmp/busy-argv
if [ "$1" = close ] && [ "$(grep -c '^close ' /tmp/busy-argv)" -lt 2 ]; then
    echo "Device $2 is still in use." >&2
    exit 5
fi
exit 0
FAKE
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> /tmp/busy-argv\n' > /tmp/busybin/udevadm
chmod 0755 /tmp/busybin/cryptsetup /tmp/busybin/udevadm
# Run in a subshell each time, so the fakes on PATH and the sourced functions
# reach nothing else here.
close_with_fakes() {
    PATH="/tmp/busybin:$PATH"
    export PATH
    # shellcheck disable=SC1091  # prompt.sh exists only inside the sandbox.
    . /usr/lib/oubliette/prompt.sh
    oubliette_close_mapping oubliette-busy-close-check
}
: > /tmp/busy-argv
if ! (close_with_fakes); then
    fail "a close that was busy once was reported as a failure rather than retried:
$(cat /tmp/busy-argv)"
fi
[ "$(grep -c '^close ' /tmp/busy-argv)" = "2" ] ||
    fail "the busy close should have been tried twice; the calls were:
$(cat /tmp/busy-argv)"
grep -q '^settle' /tmp/busy-argv ||
    fail "udev was not waited for before the close; the calls were:
$(cat /tmp/busy-argv)"
# And a close that fails for another reason is not retried: nothing about a
# mapping that is not there changes in ten seconds.
cat > /tmp/busybin/cryptsetup << 'FAKE'
#!/bin/sh
printf '%s\n' "$*" >> /tmp/busy-argv
echo "Device $2 is not active." >&2
exit 4
FAKE
: > /tmp/busy-argv
if (close_with_fakes) 2> /dev/null; then
    fail "closing a mapping that is not active was reported as success"
fi
[ "$(grep -c '^close ' /tmp/busy-argv)" = "1" ] ||
    fail "a close that failed for a reason other than busy was retried; the calls were:
$(cat /tmp/busy-argv)"
ok "a busy close is retried after waiting for udev, and any other failure is not"
rm -rf /tmp/busybin /tmp/busy-argv

# And a helper that is missing entirely must not take the boot down either.
mv "$HELPER" /tmp/stub-helper
run_hook < /dev/null
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status with no helper installed"
reset_stub 0
pass_over_dracut_hook < /tmp/three
[ "$(prompts)" = "0" ] || fail "the dracut hook prompted with no helper installed"
ok "a missing helper costs persistence, not the boot, for both hooks"

cp /tmp/real-helper "$HELPER"
chmod 0755 "$HELPER"
# The node planted for the no-stick tier would send the real helper to a device that
# does not exist; the real tier has the real link.
if [ "$PLANTED_NODE" = "yes" ]; then
    rm -f "$BY_UUID"
fi

# --- the real helper, against the real vault ---------------------------------------
#
# No device-mapper needed for this part: --print-role recovers the header from the
# vault and validates the passphrase against it without mapping anything. It does need
# a stick to have been provisioned, which needs device-mapper, so both tiers below stop
# here together.

if [ "$HAVE_STICK" = "no" ]; then
    echo "  -- no provisioned stick, so the vault and mapping checks are skipped"
    echo "  ($checks in-sandbox checks passed)"
    exit 0
fi

[ "$(role_of "$WORK_PASS")" = "normal" ] ||
    fail "the work passphrase does not report 'normal' through the unpacked helper"
# A decoy is sealed as an ordinary volume: its passphrase is the one a person is told
# to hand over, and whoever holds it reads this byte. See RoleSpec::sealed_as.
[ "$(role_of "$COVER_PASS")" = "normal" ] ||
    fail "the cover passphrase does not report 'normal' through the unpacked helper. \
A decoy that reports 'decoy' tells whoever it is handed to that a real volume exists."
[ "$(role_of "$PANIC_PASS")" = "duress" ] ||
    fail "the panic passphrase does not report 'duress' through the unpacked helper"
[ "$(role_of "$GLANCE_PASS")" = "read-only" ] ||
    fail "the read-only passphrase does not report 'read-only' through the unpacked helper"
[ -z "$(role_of 'definitely-not-a-passphrase')" ] ||
    fail "a wrong passphrase reported a role"
ok "the helper from the archive opens every role of the stick it was installed for"

# --- the real unlock, where device-mapper exists -----------------------------------
#
# `cryptsetup open` needs device-mapper, which a container usually cannot do. Tested by
# opening /dev/mapper/control rather than by grepping /proc/devices, for the reasons in
# tests/lib-device-mapper.sh: the two disagree in both directions. Read-only and guarded
# by `-c`, also for the reason given there -- the read-write form creates the node it is
# testing for. This file cannot source that library: it runs inside a chroot that holds
# only what the archive unpacked. Which tier ran is printed rather than left implicit,
# so a skipped check never reads like a passed one.

if ! { [ -c /dev/mapper/control ] && (exec 3< /dev/mapper/control) 2> /dev/null; }; then
    echo "  -- /dev/mapper/control cannot be opened, so the mapping checks are skipped"
    echo "  ($checks in-sandbox checks passed)"
    exit 0
fi
echo "  -- device-mapper is usable, so the mapping checks run too"

echo "BOOT_IMAGE=/casper/vmlinuz boot=casper persistent quiet" > /etc/fake-cmdline
printf '%s\n' "$WORK_PASS" > /tmp/right
run_hook < /tmp/right
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status with the right passphrase:
$(cat /tmp/err)"
[ -b "/dev/mapper/$MAPPER" ] ||
    fail "/dev/mapper/$MAPPER is not a block device after a correct passphrase:
$(cat /tmp/err)"
WE_OPENED_MAPPER=yes
ok "the right passphrase opens the container at /dev/mapper/$MAPPER"

# casper finds the overlay through /dev/disk/by-label/writable and accepts any block
# device it finds there, which is why no part of casper needs patching. The label has to
# be right for that to work. live-boot is told to look for the same one, because casper
# has no override and live-boot does.
label=$(blkid -s LABEL -o value "/dev/mapper/$MAPPER" 2> /dev/null || true)
[ "$label" = "writable" ] ||
    fail "the unlocked filesystem is labeled '$label', but casper's find_cow_device \
looks for /dev/disk/by-label/writable"
ok "the unlocked filesystem carries the label casper looks for"

# And what each family needs to find *inside* it. None of the three creates any of
# this: dracut's do_live_overlay() falls back to a RAM overlay when the overlay
# directory and its ovlwork sibling are not already there, and live-boot closes an
# overlay it found if there is no readable persistence.conf. So provisioning puts them
# there, and this is the check that it did.
mkdir -p /tmp/furnished
mount -t ext4 "/dev/mapper/$MAPPER" /tmp/furnished ||
    fail "could not mount the unlocked container"
inside_ok=yes
for entry in overlayfs ovlwork upper work; do
    [ -d "/tmp/furnished/$entry" ] || {
        echo "  missing /$entry" >&2
        inside_ok=no
    }
done
[ -r /tmp/furnished/persistence.conf ] || {
    echo "  missing /persistence.conf" >&2
    inside_ok=no
}
conf=$(cat /tmp/furnished/persistence.conf 2> /dev/null || true)

# Not `|| true`. A busy unmount here used to be hidden, and then the cryptsetup close
# further down failed and reported itself as the problem -- the wrong step -- while
# every duress check after it never ran.
umount /tmp/furnished || fail "could not unmount the container after inspecting it"

[ "$inside_ok" = "yes" ] ||
    fail "the container's filesystem is missing what the initramfs families look for"
ok "the container carries both overlay directories, casper's upper and work, and persistence.conf"

# `/ union` is live-boot's spelling for "make the whole root persistent". Anything else
# there and live-boot mounts the overlay and then persists nothing in particular.
case "$conf" in
*"/ union"*) ;;
*) fail "persistence.conf says [$conf], but live-boot needs a '/ union' line" ;;
esac
ok "persistence.conf asks live-boot to union the whole root"

# THE regression check for the bug a code review caught after this shipped.
#
# casper does not use the container's root as its overlay. It mounts the container at
# /cow and, if /cow/upper does not already exist, moves everything at the root into it
# before mounting overlayfs with upperdir=/cow/upper. Its exclusion list covers
# lost+found, upper, log, crash and install-logs-*, and nothing else -- so a container
# furnished without `upper` loses /overlayfs, /ovlwork and persistence.conf on its
# first casper persistence boot, and dracut and live-boot then find nothing. dracut
# falls back to a RAM overlay and, because the generated menu passes
# rd.live.overlay.nouserconfirmprompt=1, says nothing about it.
#
# Replayed verbatim from scripts/casper rather than described, so this fails if the
# directory stops being created.
mount -t ext4 "/dev/mapper/$MAPPER" /tmp/furnished ||
    fail "could not re-mount the container for the casper replay"
(
    cd /tmp/furnished || exit 1
    if [ ! -d /tmp/furnished/upper ]; then
        mkdir -p /tmp/furnished/upper
        for cow_content in /tmp/furnished/*; do
            case "$cow_content" in
            /tmp/furnished/lost+found | /tmp/furnished/upper | /tmp/furnished/log | /tmp/furnished/crash | /tmp/furnished/install-logs-*)
                continue
                ;;
            esac
            mv "$cow_content" /tmp/furnished/upper
        done
    fi
)
survived=yes
for entry in overlayfs ovlwork persistence.conf; do
    [ -e "/tmp/furnished/$entry" ] || {
        echo "  casper's migration moved /$entry into /upper" >&2
        survived=no
    }
done
umount /tmp/furnished || fail "could not unmount after the casper replay"
[ "$survived" = "yes" ] ||
    fail "casper's first-boot migration would move the other families' markers out of \
the container root, so dracut and live-boot would silently fall back to a RAM overlay"
ok "casper's first-boot migration is a no-op, so every family's markers stay put"

# Already open: the hook must notice and return without asking for anything.
run_hook < /tmp/three
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status when the mapper already existed"
[ "$(prompts)" = "0" ] ||
    fail "the hook prompted again although /dev/mapper/$MAPPER was already open"
ok "an already-open container is left alone, with no second prompt"

cryptsetup close "$MAPPER" || fail "could not close $MAPPER"

# The same unlock through the dracut hook, sourced as the queue sources it. This is the
# path the Fedora family takes, and until this check existed nothing ran it past
# `sh -n`: the hook could be in the wrong stage -- it was -- with a green suite.
rm -f /run/oubliette/asked
printf '%s\n' "$WORK_PASS" > /tmp/right
pass_over_dracut_hook < /tmp/right
[ -b "/dev/mapper/$MAPPER" ] ||
    fail "/dev/mapper/$MAPPER is not a block device after the dracut hook was given the \
right passphrase:
$(cat /tmp/err)"
WE_OPENED_MAPPER=yes
[ "$(prompts)" = "1" ] ||
    fail "the dracut hook drew $(prompts) prompts for a correct passphrase, expected 1"
ok "the dracut hook opens the container at /dev/mapper/$MAPPER"

# The pass after: the mapping exists, so nothing is asked, memory or no memory.
rm -f /run/oubliette/asked
pass_over_dracut_hook < /dev/null
[ "$(prompts)" = "0" ] ||
    fail "the dracut hook prompted again although /dev/mapper/$MAPPER was already open"
ok "an open container keeps every later pass of the queue quiet"

cryptsetup close "$MAPPER" || fail "could not close $MAPPER after the dracut hook opened it"

# The read-only passphrase, through each hook, with a real read-only mapping. Before the
# duress unlock below, which scrubs this slot along with the others.
#
# casper first: the hook must close the mapping, loop device included, and say why,
# because casper's setup_overlay mounts /cow with `rw` spelled out and panics when the
# mount of a read-only device fails. The loop devices are counted through sysfs before
# and after, so a device left bound to the stick at the container's offset -- the one
# artifact that says a hidden container exists -- shows up as a count that grew.
loops() {
    _loops=0
    for _loop in /sys/block/loop*/loop; do
        [ -e "$_loop" ] && _loops=$((_loops + 1))
    done
    echo "$_loops"
}
loops_before=$(loops)
printf '%s\n' "$GLANCE_PASS" > /tmp/glance
run_hook < /tmp/glance
[ "$hook_status" = "0" ] || fail "the casper hook exited $hook_status for the read-only passphrase:
$(cat /tmp/err)"
[ "$(prompts)" = "1" ] ||
    fail "the read-only passphrase drew $(prompts) prompts from the casper hook, expected 1"
grep -q 'read-only' /tmp/err ||
    fail "the casper hook said nothing about the mapping being read-only:
$(cat /tmp/err)"
[ ! -e "/dev/mapper/$MAPPER" ] ||
    fail "/dev/mapper/$MAPPER is still there after the casper hook opened it read-only; \
casper's setup_overlay will panic trying to mount it rw"
# The device can outlive the detach by a moment. `losetup --detach` on a loop device
# that something still has open -- udev's probe of it, typically, and on a machine
# where another suite just left udev busy, often -- sets autoclear and returns, and
# the device goes when that holder closes it. The hook has done its part the moment it
# asks; what is measured is that the device goes, within a bound no boot would notice.
# GitHub run 160 counted one loop device too many on the instant and failed a hook
# that had detached it.
_loops_waited=0
while [ "$(loops)" != "$loops_before" ] && [ "$_loops_waited" -lt 5 ]; do
    sleep 1
    _loops_waited=$((_loops_waited + 1))
done
[ "$(loops)" = "$loops_before" ] ||
    fail "the casper hook closed the read-only mapping but left its loop device attached \
($loops_before loop devices before, $(loops) five seconds after)"
ok "the casper hook closes a read-only mapping, loop device included, and says so"

# dracut: the mapping stays, read-only, and dmsquash-live-root is told so.
rm -f /run/oubliette/asked /etc/cmdline.d/90-oubliette-readonly.conf
pass_over_dracut_hook < /tmp/glance
[ -b "/dev/mapper/$MAPPER" ] ||
    fail "/dev/mapper/$MAPPER is not a block device after the dracut hook was given the \
read-only passphrase:
$(cat /tmp/err)"
WE_OPENED_MAPPER=yes
[ "$(blockdev --getro "/dev/mapper/$MAPPER")" = "1" ] ||
    fail "the read-only passphrase produced a writable mapping"
grep -qx 'rd.live.overlay.readonly=1' /etc/cmdline.d/90-oubliette-readonly.conf 2> /dev/null ||
    fail "the dracut hook opened the mapping read-only and did not write \
rd.live.overlay.readonly=1 to /etc/cmdline.d, so overlayfs will be handed a read-only upper"
ok "the dracut hook keeps a read-only mapping and asks dmsquash-live-root for a read-only overlay"

cryptsetup close "$MAPPER" || fail "could not close $MAPPER after the read-only unlock"
rm -f /etc/cmdline.d/90-oubliette-readonly.conf

# Duress, at the boot prompt. --open applies the policy itself, before it opens
# anything, so that nothing in this readable hook behaves differently for a duress
# passphrase -- which is the point, because anything that did would advertise the
# feature to whoever reads the stick.
printf '%s\n' "$PANIC_PASS" > /tmp/panic
run_hook < /tmp/panic
[ "$hook_status" = "0" ] || fail "the hook exited $hook_status for a duress passphrase:
$(cat /tmp/err)"
[ -b "/dev/mapper/$MAPPER" ] ||
    fail "the duress passphrase did not open a container. It has to look exactly like \
an ordinary unlock, or entering it under duress announces what it is."
ok "the duress passphrase unlocks like any other, at the boot prompt"

[ -z "$(role_of "$WORK_PASS")" ] ||
    fail "the real passphrase still opens a slot after a duress unlock at the prompt"
[ -z "$(role_of "$COVER_PASS")" ] ||
    fail "the decoy passphrase still opens a slot after a duress unlock at the prompt"
[ -z "$(role_of "$GLANCE_PASS")" ] ||
    fail "the read-only passphrase still opens a slot after a duress unlock at the prompt"
ok "the other passphrases open nothing afterwards"

# Still opens, and as an ordinary passphrase: a duress unlock re-seals the slot it
# keeps, so whoever is given this passphrase afterwards cannot read back that a wipe
# was triggered.
panic_after=$(role_of "$PANIC_PASS")
[ -n "$panic_after" ] ||
    fail "the duress passphrase stopped working, so repeating it would look abnormal"
[ "$panic_after" = "normal" ] ||
    fail "after the duress unlock its passphrase still reports '$panic_after', which is \
proof that a wipe was triggered"
ok "the duress passphrase still works, as an ordinary one, so repeating it looks unremarkable"

cryptsetup close "$MAPPER" 2> /dev/null || true

echo "  ($checks in-sandbox checks passed)"
