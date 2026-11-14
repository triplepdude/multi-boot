#!/bin/sh
# dracut initqueue hook, run from the settled queue: make the unlocked persistence
# container available as the overlay device before dmsquash-live-root looks for it.
#
# Sourced by dracut, not executed, so this must `return` and never `exit`. Sourced on
# every pass of the initqueue loop, too, so everything below has to be cheap and
# idempotent until the moment the stick is there, and silent after the one time it asks.
#
# Why the settled queue, and not pre-mount where this used to be. dmsquash-live-root is
# not a hook: `dmsquash-live-genrules.sh` writes a udev rule that queues it with
# `initqueue --settled --onetime --unique` the moment the root device appears, and
# `dracut-initqueue.sh` then sources every job in `initqueue/settled/*.sh`, in glob
# order, once udev is quiet. `dracut-pre-mount.service` carries
# `After=dracut-initqueue.service`, so a pre-mount hook runs after the whole queue has
# drained -- after dmsquash-live-root has run `do_live_overlay`, found no
# `/dev/mapper/oubliette` to mount, swallowed the failure with `|| :` and settled for a
# RAM overlay. The unlock then happened to a device nothing would use, every boot. The
# `After=cryptsetup.target` the old comment leaned on is real and beside the point: it
# orders rd.luks unlocks, which never apply here because the container has no header on
# the medium for them to find.
#
# A job in the settled queue runs in the same loop as dmsquash-live-root, and the loop
# runs the jobs sorted by name. This file is installed as `00-oubliette.sh`, which sorts
# before `dmsquash-live-root.sh` and before `iso-scan.sh` -- the job that finds the ISO
# on the payload partition and loop-mounts it, which is what makes the root device
# appear in the first place. So on the pass where the stick has turned up, the order is:
# this hook unlocks, iso-scan finds the image, and on the next pass dmsquash-live-root
# finds the mapping already there. crates/oubliette-boot/src/initramfs.rs has a test
# that keeps the name sorting ahead of both.

# shellcheck shell=sh
# shellcheck disable=SC1091  # dracut-lib.sh exists only inside the initramfs.

[ -f /etc/oubliette/boot.conf ] || return 0
. /etc/oubliette/boot.conf

OUBLIETTE_UNLOCK="/usr/lib/oubliette/oubliette-unlock"
[ -x "$OUBLIETTE_UNLOCK" ] || return 0

: "${OUBLIETTE_MAPPER:=oubliette}"

# Already unlocked, by an earlier pass of this hook or by something else.
if [ -b "/dev/mapper/$OUBLIETTE_MAPPER" ]; then
    return 0
fi

# Asked already this boot, and every attempt was refused. The queue keeps looping until
# the root is found, and a hook that asked again on every pass would turn three attempts
# into an interrogation that never ends. The marker lives under /run, which is this
# boot's tmpfs and nothing else's.
if [ -e /run/oubliette/asked ]; then
    return 0
fi

# Nothing to unlock until the stick is there. The helper finds it through this very
# link, and before udev has processed the USB enumeration there is nothing to find:
# prompting then would spend the one set of attempts on a stick that has not arrived.
# Return and let the next pass look again -- iso-scan does exactly the same for the
# image, which lives on the same partition. A boot.conf with no UUID at all falls
# through to the helper, whose own message says what is missing.
if [ -n "${OUBLIETTE_PAYLOAD_UUID:-}" ] &&
    ! [ -b "/dev/disk/by-uuid/$OUBLIETTE_PAYLOAD_UUID" ]; then
    return 0
fi

mkdir -p /run/oubliette
: > /run/oubliette/asked

# The prompt lives in prompt.sh, shared with the casper hook, because the helper reads
# its passphrase from stdin and never prompts. This hook used to call `--open` with no
# input at all, which meant the helper read end-of-file under systemd, took it for an
# empty passphrase, and reported that persistence could not be unlocked while nothing
# was wrong with the vault.
#
# The duress policy stays the helper's: `--open` scrubs the other slots itself when the
# passphrase it matched is a duress one, so nothing here behaves differently for one.
# That matters beyond tidiness -- this script is readable on the stick, and a branch
# here that mentioned duress would advertise the feature the vault exists to hide.
# Tell the person, on the console if there is one and on stderr if there is not.
#
# The message has to reach a screen, so stderr alone will not do: under systemd this
# hook's stderr is the service's, which goes to the journal nobody is looking at. But
# the redirection must not matter either -- a read-only or absent /dev/console is a
# reason to say it somewhere else, never a reason to lose the boot over a message about
# a lost overlay. The subshell is what makes that true: a redirection that fails inside
# it fails the subshell and nothing further.
#
# And to plymouth, when it is running, because then the console is a splash screen and
# a line written to it is drawn nowhere: `display-message` puts the text on the splash,
# which is how dmsquash-live-root reports its own fallback to a RAM overlay. The
# console line is still written, for the log and for the moment the splash goes away.
oubliette_notice() {
    if command -v plymouth > /dev/null 2>&1 && plymouth --ping > /dev/null 2>&1; then
        plymouth display-message --text="oubliette: $1" 2> /dev/null || true
    fi
    (echo "oubliette: $1" > /dev/console) 2> /dev/null || echo "oubliette: $1" >&2
}

if [ -r /usr/lib/oubliette/prompt.sh ]; then
    . /usr/lib/oubliette/prompt.sh
    oubliette_unlock_loop /etc/oubliette/boot.conf "$OUBLIETTE_MAPPER" || {
        # A failure here must not wedge the boot. dmsquash-live-root will fall back to
        # a RAM overlay, so say plainly that persistence is not active rather than
        # letting the user discover it after a reboot.
        oubliette_notice "persistence not unlocked; this session will not be saved"
        return 0
    }

    # A read-only passphrase maps the volume read-only, and dracut has a mode for
    # exactly that, which nothing else would switch on. Without
    # rd.live.overlay.readonly, do_live_overlay mounts the device -- util-linux mount
    # falls back to read-only when the kernel refuses read-write -- links its
    # /overlayfs directory to /run/overlayfs and hands that to the overlayfs mount as
    # the upper layer, which the kernel refuses because the upper is read-only: the
    # root never mounts and the boot ends in the emergency shell. With the parameter,
    # the same script links the directory to /run/overlayfs-r instead and
    # dmsquash-generator builds `lowerdir=/run/overlayfs-r:/run/rootfsbase` under a
    # RAM upper, so the session sees everything saved so far and writes nothing back.
    #
    # The parameter is given the way dracut takes parameters at runtime, as a file in
    # /etc/cmdline.d: getcmdline() in dracut-lib.sh reads every *.conf there ahead of
    # /proc/cmdline, and getarg() calls getcmdline() afresh on every call -- read off
    # dracut-lib.sh in both 057 (RHEL 9) and 060, so the file alone is enough for
    # either. CMDLINE is unset as well, which costs nothing and covers a dracut that
    # cached it; dracut's own init.sh unsets it the same way before switch_root.
    # dmsquash-live-root runs on a later pass of this same queue, as a child of the
    # shell this hook is sourced into, so it sees both.
    if oubliette_mapping_is_read_only "$OUBLIETTE_MAPPER"; then
        mkdir -p /etc/cmdline.d
        echo "rd.live.overlay.readonly=1" > /etc/cmdline.d/90-oubliette-readonly.conf
        unset CMDLINE
        oubliette_notice "this passphrase opens persistence read-only; changes made \
this session will not be saved"
    fi
else
    oubliette_notice "prompt.sh is missing; persistence not unlocked"
    return 0
fi

return 0
