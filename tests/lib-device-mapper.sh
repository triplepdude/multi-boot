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
# Opening it read-write -- which is how libdevmapper opens it, and the mode the
# autoload hinges on -- tests the capability instead of a proxy for it.

# shellcheck shell=sh

# Succeeds when a container can be mapped here. No output.
device_mapper_usable() {
    # A subshell, so the file descriptor and any failure stay local.
    (exec 3<> /dev/mapper/control) 2> /dev/null
}

# Why it is not usable, for a skip message. Empty when it is.
device_mapper_reason() {
    if device_mapper_usable; then
        printf ''
    elif [ ! -e /dev/mapper/control ]; then
        printf 'there is no /dev/mapper/control (try: modprobe dm_mod)'
    else
        printf '/dev/mapper/control exists but cannot be opened (a container usually needs --privileged)'
    fi
}
