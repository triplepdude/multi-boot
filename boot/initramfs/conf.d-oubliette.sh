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

for _oubliette_dir in /scripts/casper-premount /scripts/live-premount; do
    [ -f "$_oubliette_dir/ORDER" ] || continue
    [ -x "$_oubliette_dir/05oubliette" ] || continue

    # Idempotent: a second sourcing, or an image that somehow already lists the hook,
    # must not prepend it twice.
    if grep -q '05oubliette' "$_oubliette_dir/ORDER" 2> /dev/null; then
        continue
    fi

    # The second line is what initramfs-tools itself writes after every entry: each
    # boot script may add parameters to /conf/param.conf, and they are only picked up
    # if it is sourced afterwards. casper's iso-scan does exactly that.
    {
        printf '%s "$@"\n' "$_oubliette_dir/05oubliette"
        printf '%s\n' '[ -e /conf/param.conf ] && . /conf/param.conf'
        cat "$_oubliette_dir/ORDER"
    } > "$_oubliette_dir/ORDER.oubliette" 2> /dev/null &&
        mv "$_oubliette_dir/ORDER.oubliette" "$_oubliette_dir/ORDER"
done

unset _oubliette_dir
