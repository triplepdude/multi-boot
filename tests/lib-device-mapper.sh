#!/bin/sh
# Is device-mapper actually usable here? Sourced by every test that provisions.
#
# One copy, because four would drift, and because this is the same question
# `check_device_mapper` in crates/oubliette-cli/src/provision.rs asks -- a test that
# skipped on a different condition than the code refuses on would either skip where
# provisioning works or run where it cannot.
#
# # Why opening the node rather than grepping /proc/devices
#
# The two answer different questions and the easy one is wrong both ways.
#
# A machine where device-mapper works can have no `device-mapper` line: kmod ships
# `dm_mod mapper/control c10:236` in modules.devname and systemd creates that node at
# boot precisely so the first open() autoloads the module, so on an ordinary host with
# a plain root nothing has loaded dm_mod yet while cryptsetup would work perfectly.
#
# A machine where it does not work can have the line: /proc/devices is global kernel
# state and is not namespaced, so inside an unprivileged container on an LVM or LUKS
# host it lists device-mapper while the container has no control node and no
# CAP_SYS_ADMIN.
#
# Opening the node tests the capability instead of a proxy for it, and the open is what
# triggers the autoload.
#
# # Why `3<` and not `3<>`
#
# `3<>` was the first version of this and it was worse than the grep it replaced.
# POSIX gives `[n]<>word` O_RDWR **and O_CREAT**, so on a host with no control node the
# probe reported "usable" and left a 0-byte regular file at /dev/mapper/control --
# which then satisfies every later probe, and breaks device-mapper for real, because
# libdevmapper opens that path expecting a character device. A test that sabotages the
# machine it decides to skip on is not a test. `3<` is O_RDONLY with no O_CREAT, and
# opening a character device for reading is enough to fault the module in.
#
# The `-c` guard is not redundant with the open: it is what makes a leftover regular
# file -- from the buggy version above, or from anything else -- report unusable
# instead of usable.

# shellcheck shell=sh

# Succeeds when a container can be mapped here. No output. Creates nothing.
device_mapper_usable() {
    [ -c /dev/mapper/control ] || return 1
    # A subshell, so the descriptor and any failure stay local.
    (exec 3< /dev/mapper/control) 2> /dev/null
}

# Why it is not usable, for a skip message. Empty when it is.
device_mapper_reason() {
    if device_mapper_usable; then
        printf ''
    elif [ ! -e /dev/mapper/control ]; then
        printf 'there is no /dev/mapper/control (try: modprobe dm_mod)'
    elif [ ! -c /dev/mapper/control ]; then
        printf '/dev/mapper/control exists but is not a character device'
    else
        printf '/dev/mapper/control cannot be opened (a container usually needs --privileged)'
    fi
}
