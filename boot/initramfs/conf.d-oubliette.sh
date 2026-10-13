#!/bin/sh
# Installed as /conf/conf.d/oubliette, inside an initramfs-tools initramfs.
#
# This exists to do the one thing an appended cpio archive cannot do on its own: get a
# hook script into initramfs-tools' ORDER file.
#
# # Why ORDER has to be rewritten at all
#
# initramfs-tools does not glob a hook directory at runtime. Its run_scripts(), in
# /usr/share/initramfs-tools/scripts/functions, is the whole of:
#
#     run_scripts() { initdir=${1}; [ ! -d "${initdir}" ] && return; shift;
#                     . "${initdir}/ORDER"; }
#
# -- read out of a Debian 13 initramfs rather than taken from documentation. So the
# execution order is entirely the generated ORDER file, and a script present in a hook
# directory but absent from ORDER never runs. It does not warn. Persistence simply does
# not appear, which looks exactly like a wrong passphrase.
#
# An appended archive can replace a file the distribution shipped, because the kernel
# unpacks each concatenated archive in turn and the last one wins. But it cannot
# *append to* one: whatever we shipped would have to contain the distribution's own
# ORDER, and that differs between releases, so baking in a copy would silently drop
# whichever hooks that release has and ours does not.
#
# # Why here
#
# /conf/conf.d/* is sourced by init, early, and it is the only point in
# initramfs-tools that a dropped-in file reaches without being listed somewhere. By
# the time the premount stage runs this has already executed, so ORDER is already
# rewritten -- and it is rewritten from the ORDER actually in this image, at runtime,
# which is what makes it release-independent.
#
# It is sourced into init's own shell, so every variable here is prefixed and unset
# afterwards, and nothing here exits.

# shellcheck shell=sh

# A stage directory with no ORDER is this script's problem, not something to skip.
#
# This loop used to require an existing ORDER (`[ -f ... ] || continue`), which looks
# conservative and was the opposite. Our own archive *creates*
# `/scripts/live-premount`, and a Debian live-boot image does not have that directory:
# checked against a real one, `scripts/` holds only functions, init-bottom,
# init-premount, init-top, live, local, local-premount, nfs and panic, and the five
# ORDER files it ships are for other stages. So the archive left a stage directory
# that exists with no ORDER in it, and `run_scripts` bails out only when the directory
# is *absent*:
#
#     run_scripts() { initdir=${1}; [ ! -d "${initdir}" ] && return; shift;
#                     . "${initdir}/ORDER"; }
#
# `.` is a special builtin, and when it cannot open its argument a non-interactive
# POSIX shell exits. `/scripts/live` calls `run_scripts /scripts/live-premount` from
# `mount_premount`, so init died there and the kernel panicked with "Attempted to kill
# init" -- on an image that boots perfectly without this archive. Reproduced with the
# real `run_scripts` and the real directory layout: dash exits 2 with ".: cannot open
# .../ORDER" and never reaches the next line; with the directory absent it survives.
# Only bash tolerates it.
#
# So: write a complete ORDER where there is none, and prepend to one that exists.
# Never replace an existing ORDER wholesale -- a casper image ships its own with
# casper's hooks in it, and overwriting that is the same mistake in the other
# direction.
for _oubliette_dir in /scripts/casper-premount /scripts/live-premount; do
    [ -d "$_oubliette_dir" ] || continue
    [ -x "$_oubliette_dir/05oubliette" ] || continue

    # Idempotent: a second sourcing, or an image that somehow already lists the hook,
    # must not prepend it twice.
    if [ -f "$_oubliette_dir/ORDER" ] &&
        grep -q '05oubliette' "$_oubliette_dir/ORDER" 2> /dev/null; then
        continue
    fi

    # The second line is what initramfs-tools itself writes after every entry: each
    # boot script may add parameters to /conf/param.conf, and they are only picked up
    # if it is sourced afterwards. casper's iso-scan does exactly that.
    {
        printf '%s "$@"\n' "$_oubliette_dir/05oubliette"
        printf '%s\n' '[ -e /conf/param.conf ] && . /conf/param.conf'
        # Whatever the image had, when it had anything. Written as an `if` rather than
        # `[ -f ] && cat`, because the group's exit status is the last command's and a
        # false test would leave the `&& mv` below unreached -- which would write
        # ORDER.oubliette and never move it into place, i.e. the panic again.
        if [ -f "$_oubliette_dir/ORDER" ]; then
            cat "$_oubliette_dir/ORDER"
        fi
    } > "$_oubliette_dir/ORDER.oubliette" 2> /dev/null &&
        mv "$_oubliette_dir/ORDER.oubliette" "$_oubliette_dir/ORDER"
done

unset _oubliette_dir
