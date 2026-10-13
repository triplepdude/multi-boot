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
# ORDER as well. That is done, and it is done at runtime rather than at build time:
# boot/initramfs/conf.d-oubliette.sh ships as /conf/conf.d/oubliette, which init
# sources long before the premount stage, and which prepends this hook to the ORDER
# that is actually in the image. Reading it at runtime is what makes it
# release-independent -- an appended archive can replace a file the distribution
# shipped but cannot append to one, so a baked-in copy of ORDER would silently drop
# whichever hooks that release has and ours does not.
#
# The same file is installed as /scripts/live-premount/05oubliette for the Debian
# live-boot family, which uses the same initramfs-tools machinery and the same ORDER
# mechanism. The check below accepts either spelling -- casper's `persistent` and
# live-boot's `persistence` -- because this one file serves both and has no way to
# tell which hook directory invoked it.
#
# This paragraph used to say the check was "skipped there, because live-boot spells
# the parameter `persistence`". Nothing is skipped anywhere, and nothing could be:
# there is one `grep -qwE 'persistent|persistence'` and no way to distinguish the two
# installations. The inline comment above that grep has always described the real
# behavior, so the two comments in this file contradicted each other -- and this is
# the one file on the stick that is readable without a passphrase and is meant to
# document the mechanism. Acting on the wrong one -- "restoring" the skip, or dropping
# the `persistence` alternative as redundant -- breaks persistence on Debian live
# silently, because an unmatched cmdline makes this hook exit 0 and live-boot falls
# back to a non-persistent overlay.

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

# Only act when persistence was asked for. casper spells the parameter `persistent`
# and live-boot spells it `persistence`, and this one file is installed as a hook for
# both, so either will do.
if ! grep -qwE 'persistent|persistence' /proc/cmdline; then
    exit 0
fi

if [ -b "/dev/mapper/$OUBLIETTE_MAPPER" ]; then
    exit 0
fi

# As in the dracut hook: the prompt is in prompt.sh because the helper reads stdin and
# never prompts, and the duress policy is the helper's so that nothing in this
# readable script behaves differently for a duress passphrase.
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
        oubliette_notice "persistence not unlocked; this session will not be saved"
        exit 0
    }
else
    oubliette_notice "prompt.sh is missing; persistence not unlocked"
    exit 0
fi

exit 0
