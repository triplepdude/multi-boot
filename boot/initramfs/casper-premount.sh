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
# It also finds casper's image, on every casper entry, persistent or not. casper's own
# iso-scan cannot read the exFAT payload -- see "The image this entry boots" below --
# so the entry names the image with oubliette.iso= and this hands casper the partition
# and the image's offset on it. Before 20iso_scan, which therefore has nothing to do.
#
# # Being first means being early, and the stick may not be there yet
#
# ORDER puts this hook first in the premount stage, and casper's mountroot runs that
# stage before its own wait for the live medium -- the sixty-pass `find_livefs` loop in
# scripts/casper, one second a pass, which is what gives a slow USB bus time to
# enumerate. So this hook can run before udev has produced
# /dev/disk/by-uuid/<payload uuid>, and that link is exactly where the helper looks for
# the stick, before it has even read the passphrase. Run then, the helper failed with
# "stick not found", the loop spent all three attempts on a stick that had not arrived,
# and the person was told persistence could not be unlocked while nothing was wrong.
# Hence the wait below, bounded by rootdelay= the way initramfs-tools' own device wait
# is, before anything is asked.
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

read -r oubliette_cmdline < /proc/cmdline || oubliette_cmdline=""

# The image this entry boots, when the entry asks this hook to find it.
#
# casper cannot find it itself. Its `iso-scan/filename=` goes through `find_path`,
# which tries only filesystems `is_supported_fs` lists -- and exFAT, which the payload
# always is, is not among them, nor does the initrd carry a driver for it. So every
# casper entry on a stick stopped in the initramfs with "Could not find the ISO". The
# menu now passes `oubliette.iso=<path>` instead, and this asks the helper where that
# image's bytes are on the payload partition, and hands casper the partition and the
# offset as LIVEMEDIA and LIVEMEDIA_OFFSET in /conf/param.conf -- the file casper's
# ORDER sources after every premount script, and the same hand-over its own
# 20iso_scan makes. casper's `check_dev` then loops the partition at that offset and
# mounts the ISO9660 filesystem it finds there. See src/exfat.rs in oubliette-unlock.
#
# Only casper's command lines carry it; for live-boot, which runs this same file, this
# is always empty.
oubliette_iso=""
# The command line is a list of words, so word splitting is the point here.
# shellcheck disable=SC2086
for oubliette_word in $oubliette_cmdline; do
    case "$oubliette_word" in
    oubliette.iso=*) oubliette_iso=${oubliette_word#oubliette.iso=} ;;
    esac
done

# Persistence is asked for by name. casper spells the parameter `persistent` and
# live-boot spells it `persistence`, and this one file is installed as a hook for both,
# so either will do.
oubliette_persist=no
if grep -qwE 'persistent|persistence' /proc/cmdline; then
    oubliette_persist=yes
fi

# Nothing to do on a boot that asks for neither.
if [ -z "$oubliette_iso" ] && [ "$oubliette_persist" = no ]; then
    exit 0
fi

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

# Wait for the stick before asking for anything. The helper finds it through this very
# link, and this hook runs before casper's own wait for the medium (see the header), so
# on a slow bus the link is not there yet and three attempts would be spent on nothing.
#
# The bound is rootdelay=, or its alias roottimeout=, from the kernel command line:
# initramfs-tools' own convention for "how long mountroot waits for root to appear",
# documented in initramfs-tools(7) with a default of 30 seconds, which is the default
# here too. Its scripts/local takes the larger of 30 and the value; here the value is
# the bound itself, so that someone who sets it short gets a short wait rather than a
# floor they cannot lower. A fractional value is truncated, anything that is not a
# number is ignored, and the last one on the line wins, as in init.
#
# `udevadm settle` first, where there is one: it returns as soon as udev has worked
# through the events it already holds, which on a machine where the stick is enumerated
# but not yet processed is the whole of the wait. It cannot see a device the bus has
# not reported yet, so the poll after it is what covers a slow enumeration. Its own
# timeout is the same bound, so it cannot stretch the wait past it on its own.
#
# A boot.conf with no UUID at all falls through to the helper, whose own message says
# what is missing. If the link never appears, say so and leave persistence off -- the
# session boots without it, which is the outcome the three failed attempts produced,
# minus the three futile prompts and the misleading message about the passphrase.
if [ -n "${OUBLIETTE_PAYLOAD_UUID:-}" ]; then
    oubliette_link="/dev/disk/by-uuid/$OUBLIETTE_PAYLOAD_UUID"
    oubliette_wait=30
    # shellcheck disable=SC2086
    for oubliette_word in $oubliette_cmdline; do
        case "$oubliette_word" in
        rootdelay=* | roottimeout=*)
            oubliette_value=${oubliette_word#*=}
            oubliette_value=${oubliette_value%%.*}
            case "$oubliette_value" in
            '' | *[!0-9]*) ;;
            *) oubliette_wait=$oubliette_value ;;
            esac
            ;;
        esac
    done
    if ! [ -b "$oubliette_link" ] && command -v udevadm > /dev/null 2>&1; then
        udevadm settle --timeout="$oubliette_wait" 2> /dev/null || true
    fi
    oubliette_waited=0
    while ! [ -b "$oubliette_link" ] && [ "$oubliette_waited" -lt "$oubliette_wait" ]; do
        sleep 1
        oubliette_waited=$((oubliette_waited + 1))
    done
    if ! [ -b "$oubliette_link" ]; then
        if [ -n "$oubliette_iso" ]; then
            oubliette_notice "the stick's payload partition did not appear within \
${oubliette_wait}s, so $oubliette_iso cannot be found on it"
        else
            oubliette_notice "the stick's payload partition did not appear within \
${oubliette_wait}s; persistence not unlocked and this session will not be saved"
        fi
        exit 0
    fi
fi

# Find the image first: without it there is no system to boot, and nothing to ask a
# passphrase for. A failure is the helper's message, which names the image and what
# to do -- copy it again, when it is stored in pieces -- and casper then stops with
# its own "Unable to find a medium containing a live file system" after it.
if [ -n "$oubliette_iso" ]; then
    if oubliette_where=$("$OUBLIETTE_UNLOCK" --config /etc/oubliette/boot.conf \
        --locate-iso "$oubliette_iso" 2> /tmp/oubliette-locate.err < /dev/null); then
        mkdir -p /conf
        echo "LIVEMEDIA=${oubliette_where% *}" >> /conf/param.conf
        echo "LIVEMEDIA_OFFSET=${oubliette_where#* }" >> /conf/param.conf
    else
        oubliette_why=$(cat /tmp/oubliette-locate.err 2> /dev/null)
        oubliette_notice "${oubliette_why#oubliette-unlock: }"
        exit 0
    fi
fi

if [ "$oubliette_persist" = no ] || [ -b "/dev/mapper/$OUBLIETTE_MAPPER" ]; then
    exit 0
fi

# As in the dracut hook: the prompt is in prompt.sh because the helper reads stdin and
# never prompts, and the duress policy is the helper's so that nothing in this
# readable script behaves differently for a duress passphrase.
if [ -r /usr/lib/oubliette/prompt.sh ]; then
    . /usr/lib/oubliette/prompt.sh
    oubliette_unlock_loop /etc/oubliette/boot.conf "$OUBLIETTE_MAPPER" || {
        oubliette_notice "persistence not unlocked; this session will not be saved"
        exit 0
    }

    # A read-only passphrase maps the volume read-only, and casper cannot use that:
    # setup_overlay in scripts/casper runs
    #
    #     mount -t ${cow_fstype} -o ${cow_mountopt} ${cowdevice} /cow || panic "Can not mount $cowdevice on /cow"
    #
    # with cow_mountopt="rw,noatime" spelled out, so the kernel refuses the mount of a
    # read-only device with EACCES and panic drops the boot into casper's rescue shell
    # -- and had the mount gone through, `mount -t overlay -o upperdir=/cow/upper,...`
    # a few lines later would have been refused instead, since overlayfs will not take
    # a read-only upper. Either way the whole boot was lost to a passphrase whose only
    # promise was that nothing would be written. So the mapping is closed, loop devices
    # included, and the person is told; casper then finds no /dev/disk/by-label/writable
    # and boots on a RAM overlay, which is what a live system does without persistence.
    #
    # live-boot, which runs this same file from /scripts/live-premount, is the one
    # exception: with `persistence-read-only` on its command line it mounts the medium
    # `ro,noatime` and uses it as it is (9990-misc-helpers.sh, mount_persistence_media).
    # The menu this project generates never passes that parameter, but someone who
    # typed it has asked for exactly a read-only volume, so the mapping is left for them.
    if oubliette_mapping_is_read_only "$OUBLIETTE_MAPPER" &&
        ! grep -qw 'persistence-read-only' /proc/cmdline; then
        oubliette_notice "this passphrase opens persistence read-only, and this system \
needs a writable volume; persistence not unlocked and this session will not be saved"
        oubliette_close_mapping "$OUBLIETTE_MAPPER" ||
            oubliette_notice "the read-only mapping could not be closed"
        exit 0
    fi
else
    oubliette_notice "prompt.sh is missing; persistence not unlocked"
    exit 0
fi

exit 0
