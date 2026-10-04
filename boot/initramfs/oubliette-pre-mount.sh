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

# The helper prompts, probes the vault, and maps the container it finds. It is
# responsible for the duress policy too, so this hook stays a thin caller.
"$OUBLIETTE_UNLOCK" --config /etc/oubliette/boot.conf --open --mapper "$OUBLIETTE_MAPPER" || {
    # A failure here must not wedge the boot. dmsquash-live-root will fall back to a
    # RAM overlay, so say plainly that persistence is not active rather than letting
    # the user discover it after a reboot.
    echo "oubliette: persistence not unlocked; this session will not be saved" >&2
    return 0
}

return 0
