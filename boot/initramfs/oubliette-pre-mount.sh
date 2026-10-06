#!/bin/sh
# dracut pre-mount hook: make the unlocked persistence container available as the
# overlay device dmsquash-live-root expects.
#
# Sourced by dracut, not executed, so this must `return` and never `exit`.
#
# Why pre-mount: dracut-pre-mount.service is ordered `After=cryptsetup.target`, so a
# LUKS unlock has already happened by here. And why it matters that this runs before
# dmsquash-live-root -- that script swallows its overlay mount failure with `|| :` and
# falls back to a RAM overlay, which looks like working persistence until the next
# reboot.

# shellcheck shell=sh
# shellcheck disable=SC1091  # dracut-lib.sh exists only inside the initramfs.

[ -f /etc/oubliette/boot.conf ] || return 0
. /etc/oubliette/boot.conf

OUBLIETTE_UNLOCK="/usr/lib/oubliette/oubliette-unlock"
[ -x "$OUBLIETTE_UNLOCK" ] || return 0

: "${OUBLIETTE_MAPPER:=oubliette}"

# Already unlocked by something else, e.g. rd.luks.* handled it.
if [ -b "/dev/mapper/$OUBLIETTE_MAPPER" ]; then
    return 0
fi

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
oubliette_notice() {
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
else
    oubliette_notice "prompt.sh is missing; persistence not unlocked"
    return 0
fi

return 0
