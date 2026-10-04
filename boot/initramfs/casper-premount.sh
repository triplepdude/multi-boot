#!/bin/sh
# casper premount hook: installed as /scripts/casper-premount/05oubliette.
#
# casper needs no patching for encrypted persistence, which is the useful discovery
# here. find_cow_device() in scripts/casper-helpers checks /dev/disk/by-label/<label>
# FIRST and accepts any block device found there, and setup_overlay() only requires
# `[ -b "$cowprobe" ]`. So all that is needed is for the unlocked container's
# filesystem -- labeled `writable` -- to exist as a block device before casper looks.
# Nothing about casper's persistence logic changes.
#
# Must run before casper's own setup_overlay, hence the 05 prefix.
#
# # Dropping this file in is NOT enough, and the prefix is not what orders it
#
# initramfs-tools does not glob the hook directory at runtime. Its run_scripts(), in
# /usr/share/initramfs-tools/scripts/functions, is the whole of:
#
#     run_scripts() { initdir=${1}; [ ! -d "${initdir}" ] && return; shift;
#                     . "${initdir}/ORDER"; }
#
# -- verified by reading that file inside a Debian 13 initramfs, not from
# documentation. So the execution order comes entirely from the generated ORDER file,
# and a script present in the directory but absent from ORDER never runs at all. It
# does not warn; persistence simply does not appear.
#
# Anything installing this hook into an existing initramfs must therefore rewrite
# ORDER as well, prepending:
#
#     /scripts/casper-premount/05oubliette "$@"
#     [ -e /conf/param.conf ] && . /conf/param.conf
#
# and it must do so by reading the ORDER already in the target image rather than from
# a hardcoded list, because the rest of its contents differ between releases.
#
# Two alternatives avoid ORDER entirely, and are worth preferring where they fit:
# every file in /conf/conf.d/ is sourced by init, and /conf/param.conf is sourced
# after each boot script runs.

# shellcheck shell=sh
# shellcheck disable=SC1091  # casper-functions exists only inside the initramfs.

PREREQ=""
prereqs() { echo "$PREREQ"; }
case "${1:-}" in
prereqs)
    prereqs
    exit 0
    ;;
esac

[ -f /etc/oubliette/boot.conf ] || exit 0
. /etc/oubliette/boot.conf

OUBLIETTE_UNLOCK="/usr/lib/oubliette/oubliette-unlock"
[ -x "$OUBLIETTE_UNLOCK" ] || exit 0

: "${OUBLIETTE_MAPPER:=oubliette}"

# casper only reaches here when `persistent` was asked for.
if ! grep -qw persistent /proc/cmdline; then
    exit 0
fi

if [ -b "/dev/mapper/$OUBLIETTE_MAPPER" ]; then
    exit 0
fi

"$OUBLIETTE_UNLOCK" --config /etc/oubliette/boot.conf --open --mapper "$OUBLIETTE_MAPPER" || {
    echo "oubliette: persistence not unlocked; this session will not be saved" >&2
    exit 0
}

exit 0
