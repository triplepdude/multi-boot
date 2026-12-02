#!/bin/sh
# The passphrase prompt, shared by the initramfs hooks, and the little the two hooks
# need beyond it. Sourced, not executed.
#
# Installed as /usr/lib/oubliette/prompt.sh.
#
# # Why the hooks prompt rather than the helper
#
# oubliette-unlock reads the passphrase from stdin and never prompts, deliberately: its
# contract is that a passphrase arrives on stdin and never in argv, which is
# world-readable through /proc. Suppressing terminal echo from inside it would mean a
# termios call in a binary that is kept small on purpose, so the prompt lives here,
# where `stty` is a shell builtin away.
#
# That division is also why the hooks cannot simply call `--open` with no input, which
# is what they used to do: inside an initramfs service stdin is not the console, so the
# helper read end-of-file, treated it as an empty passphrase, and reported that
# persistence could not be unlocked. Nothing was wrong with the vault.
#
# # Why it asks plymouth first
#
# The persistence entries the menu generates boot with `splash` after the `---`
# separator, deliberately, so that plymouth shows a splash screen. When it does,
# plymouth owns the display: it has the console in graphics mode and the keyboard in
# raw mode, and a prompt written to /dev/console draws nothing anyone can see while a
# `read` from it gets nothing anyone types. That was every casper persistence boot, and
# every Fedora one. Debian's own cryptsetup askpass and dracut's dmsquash-live-root
# handle it the same way, which is the way used here: `plymouth --ping` says whether
# plymouthd is running, and `plymouth ask-for-password --prompt=<text>` has plymouth draw
# the prompt, take the keystrokes with echo off, and print the entered passphrase on its
# stdout with no newline after it. When nothing answers the ping -- a boot without
# `splash`, a machine with no plymouth in its initramfs, this project's own sandbox --
# the console path below is what runs, as before.
#
# # Why it reads /dev/console rather than stdin, when plymouth is not there
#
# A dracut initqueue hook runs inside dracut-initqueue.service, whose stdin is
# `StandardInput=null` and not the terminal the person is looking at. /dev/console is,
# on every machine this can boot on, because the kernel guarantees it. casper's hooks
# usually do have a terminal, but reading the same way in both places means one code
# path to be wrong in.

# shellcheck shell=sh

# Whether plymouth is up and owns the display. A missing binary and a plymouthd that is
# not running look the same from here, and both mean the console is ours to use.
oubliette_plymouth_running() {
    command -v plymouth > /dev/null 2>&1 && plymouth --ping > /dev/null 2>&1
}

# Read one passphrase, with echo suppressed, and print it on stdout: through plymouth
# when it owns the display, from the console otherwise.
#
# Arguments: the prompt to show.
oubliette_prompt() {
    _oubliette_prompt_text="${1:-Passphrase: }"

    # plymouth prints the passphrase itself, with no newline, so its stdout is this
    # function's. If it fails anyway -- plymouthd quit between the ping and the ask --
    # fall through to the console, which by then is free again.
    if oubliette_plymouth_running; then
        if _oubliette_pass=$(plymouth ask-for-password --prompt="$_oubliette_prompt_text"); then
            printf '%s' "$_oubliette_pass"
            unset _oubliette_pass _oubliette_prompt_text
            return 0
        fi
    fi

    if [ -r /dev/console ] && [ -w /dev/console ]; then
        printf '%s' "$_oubliette_prompt_text" > /dev/console
        stty -echo < /dev/console 2> /dev/null || true
        IFS= read -r _oubliette_pass < /dev/console
        stty echo < /dev/console 2> /dev/null || true
        printf '\n' > /dev/console
    else
        # No console to read: a serial-only machine with console= pointing elsewhere,
        # or a test harness. Fall back to stdin so this is still usable rather than
        # silently returning nothing.
        printf '%s' "$_oubliette_prompt_text" >&2
        stty -echo 2> /dev/null || true
        IFS= read -r _oubliette_pass
        stty echo 2> /dev/null || true
        printf '\n' >&2
    fi

    printf '%s' "$_oubliette_pass"
    unset _oubliette_pass _oubliette_prompt_text
}

# Say what the helper said, where the person can see it: on the console, and on
# plymouth's splash when plymouth owns the display, where a line on
# the console is drawn nowhere. That is why the hooks' own notices go through
# `display-message`, and the helper's message went only to the console: under the
# splash every persistence entry boots with, a failure that had nothing to do with the
# passphrase -- no cryptsetup in the initrd, a persistence partition that is not there,
# cryptsetup without the memory for the keyslot -- showed as three prompts and then
# "persistence not unlocked", like three wrong passphrases. One line on the splash, the
# first, since a theme draws a message on one; the helper's are one line already.
#
# Arguments: what the helper printed on stderr. Nothing to say for nothing, which is
# what a wrong passphrase prints.
oubliette_say_helper() {
    [ -n "$1" ] || return 0
    # The console, as the hooks' own notices are written: under dracut this function's
    # stderr is the initqueue service's, which goes to the journal, so a boot without
    # the splash had the helper's message nowhere on screen either. stderr only when
    # the console cannot be written, and the subshell keeps a failed redirection from
    # going any further.
    (printf '%s\n' "$1" > /dev/console) 2> /dev/null || printf '%s\n' "$1" >&2
    if oubliette_plymouth_running; then
        _oubliette_line=${1%%
*}
        plymouth display-message --text="$_oubliette_line" 2> /dev/null || true
        unset _oubliette_line
    fi
}

# Unlock the persistence container, prompting up to three times.
#
# Arguments: the config path, then the mapper name.
#
# Returns 0 if the container is open, 1 if it is not. Never exits: a hook that exits
# takes the boot with it, and failing to unlock persistence must cost the session's
# persistence, not the session.
#
# The duress policy is the helper's, not this script's. `--open` scrubs the other slots
# itself when the passphrase it matched is a duress one, so there is nothing here that
# behaves differently for a duress passphrase -- which is the point, because this script
# is readable on the stick and anything it did differently would advertise the feature.
oubliette_unlock_loop() {
    _oubliette_conf="$1"
    _oubliette_mapper="$2"
    _oubliette_helper="/usr/lib/oubliette/oubliette-unlock"
    _oubliette_try=1

    while [ "$_oubliette_try" -le 3 ]; do
        # stdout is discarded because the helper prints `/dev/mapper/<name>` on
        # success and nothing here needs it. stderr is not, which it used to be, and
        # that threw away the only message anybody gets. On a Fedora-family initrd --
        # a supported target, which ships no `cryptsetup` -- the correct passphrase
        # produced `NoCryptsetup`, whose message says in so many words that probing
        # works and mapping does not; `2>&1` sent it to /dev/null, the loop re-prompted
        # twice more at full Argon2id cost, and all the user saw was "persistence not
        # unlocked". The same erasure covered a stick that is not plugged in, a missing
        # persistence partition, an unreadable boot.conf, a bad vault salt and
        # cryptsetup's own stderr. Two comments elsewhere assert the opposite -- the
        # helper captures cryptsetup's stderr "because the error below reports it ... in
        # an initramfs, where that message is all anybody gets", and docs/DURESS.md says
        # the helper "then reports plainly that it cannot map the container".
        #
        # Safe for deniability, which is why it was worth checking rather than assuming:
        # on the `--open` path nothing behaves differently for a duress passphrase. The
        # scrub is the helper's and it is silent, and `execute_duress` cannot fail once
        # `probe_all` has succeeded on the same buffer, so there is no message that
        # appears only for a duress passphrase.
        #
        # Taken in a command substitution rather than left on the console, so that it
        # can be shown on the splash as well: see oubliette_say_helper. The `2>&1`
        # comes before the `> /dev/null`, so it is stderr that is kept and stdout that
        # is dropped, and only the helper's: the prompt's own stderr, the console
        # fallback's prompt text, is not redirected. No file is used, so nothing is
        # left in /run for the booted system to inherit. The status of an assignment
        # from a command substitution is the substitution's, which is the pipeline's
        # last command, the helper.
        if _oubliette_said=$(oubliette_prompt "Passphrase for encrypted persistence: " |
            "$_oubliette_helper" --config "$_oubliette_conf" --open \
                --mapper "$_oubliette_mapper" 2>&1 > /dev/null); then
            oubliette_say_helper "$_oubliette_said"
            unset _oubliette_conf _oubliette_mapper _oubliette_helper _oubliette_try \
                _oubliette_said
            return 0
        else
            _oubliette_status=$?
        fi
        oubliette_say_helper "$_oubliette_said"
        # 3 is the helper's CANNOT_MAP: the passphrase was right and this initramfs
        # cannot map the container -- no cryptsetup, as in Fedora's live initrd and
        # Debian's. Asking again would spend another Argon2id derivation on the same
        # answer, and the helper has already said why on stderr, so the loop stops.
        if [ "$_oubliette_status" = 3 ]; then
            unset _oubliette_conf _oubliette_mapper _oubliette_helper _oubliette_try \
                _oubliette_status _oubliette_said
            return 1
        fi
        _oubliette_try=$((_oubliette_try + 1))
    done

    unset _oubliette_conf _oubliette_mapper _oubliette_helper _oubliette_try \
        _oubliette_status _oubliette_said
    return 1
}

# # The mapping, after the unlock
#
# A `read-only` passphrase -- a second passphrase for a volume another entry owns, see
# RoleSpec::ReadOnly in crates/oubliette-manifest -- makes the helper map the container
# read-only: `losetup --read-only` and `cryptsetup open --readonly`, chosen by the role
# byte sealed in the vault slot (crates/oubliette-unlock/src/main.rs, the `read_only`
# line in the --open arm). Neither family's live scripts expect that. casper's
# setup_overlay runs `mount -t ${cow_fstype} -o rw,noatime ${cowdevice} /cow || panic`,
# with rw spelled out, so the kernel refuses with EACCES and the boot ends in casper's
# panic shell; dracut's do_live_overlay mounts it read-only and then, without
# rd.live.overlay.readonly, tries to use it as an overlayfs upper, which the kernel
# refuses too. So both hooks look at the mapping they just made, and these are the few
# lines they share for it. The questions are asked of sysfs rather than of a tool,
# because sysfs is mounted in every initramfs and needs nothing installed: the kernel
# names every device-mapper device in /sys/block/dm-N/dm/name and says whether it is
# read-only in /sys/block/dm-N/ro.

# Print the sysfs directory of the device-mapper device named $1. Returns 1 and prints
# nothing when there is no such mapping.
oubliette_mapping_sysfs() {
    for _oubliette_dm in /sys/block/dm-*; do
        [ -r "$_oubliette_dm/dm/name" ] || continue
        IFS= read -r _oubliette_dm_name < "$_oubliette_dm/dm/name" || continue
        if [ "$_oubliette_dm_name" = "$1" ]; then
            printf '%s' "$_oubliette_dm"
            unset _oubliette_dm _oubliette_dm_name
            return 0
        fi
    done
    unset _oubliette_dm _oubliette_dm_name
    return 1
}

# Whether the mapping named $1 is read-only. A mapping that cannot be found, or whose
# flag cannot be read, is treated as writable: the hooks already handled "no mapping"
# before they got here, and the cost of a wrong answer there is the boot it was going
# to have anyway.
oubliette_mapping_is_read_only() {
    _oubliette_sys=$(oubliette_mapping_sysfs "$1") || {
        unset _oubliette_sys
        return 1
    }
    IFS= read -r _oubliette_ro < "$_oubliette_sys/ro" 2> /dev/null || _oubliette_ro=0
    unset _oubliette_sys
    if [ "$_oubliette_ro" = "1" ]; then
        unset _oubliette_ro
        return 0
    fi
    unset _oubliette_ro
    return 1
}

# Close the mapping named $1 and detach the loop devices it was built on.
#
# The loop devices matter as much as the mapping. The helper attaches one, bounded to
# the container's extent on the persistence partition, and builds the mapping on it;
# `cryptsetup close` alone leaves that loop device attached, and in a casper boot /dev
# is carried into the running system, so `losetup -a` there would show a device sitting
# on the stick at the one offset that says a hidden container exists. The slaves are
# read off sysfs before the close, because the directory goes with the mapping.
# `cryptsetup` and `losetup` are both here when this runs: the open that made the
# mapping needed both.
oubliette_close_mapping() {
    _oubliette_loops=""
    if _oubliette_sys=$(oubliette_mapping_sysfs "$1"); then
        for _oubliette_slave in "$_oubliette_sys"/slaves/loop*; do
            [ -e "$_oubliette_slave" ] || continue
            _oubliette_loops="$_oubliette_loops /dev/${_oubliette_slave##*/}"
        done
    fi
    unset _oubliette_sys _oubliette_slave
    # `cryptsetup close` tries the removal once, and the moment this runs is the moment
    # udev is most likely to hold the mapping: the open that just created it queued a
    # change event, and udev's probes -- blkid among them -- keep the device open while
    # they run. With the device open the close says "Device NAME is still in use." and
    # exits 5, and the mapping this function exists to remove stays. For casper that is
    # a read-only /dev/disk/by-label/writable left for setup_overlay to mount rw and
    # panic on, which is the boot this close was closing it to save. So udev is waited
    # for first, where udevadm exists, and a busy close is retried once a second for ten
    # seconds. Any other failure is returned as it was, because waiting changes nothing
    # about a mapping that is not there. The provisioner does the same in Rust, in
    # Sys::luks_close, for the same race after a mkfs.
    if command -v udevadm > /dev/null 2>&1; then
        udevadm settle --timeout=10 2> /dev/null || true
    fi
    _oubliette_tries=0
    until cryptsetup close "$1"; do
        _oubliette_status=$?
        _oubliette_tries=$((_oubliette_tries + 1))
        if [ "$_oubliette_status" -ne 5 ] || [ "$_oubliette_tries" -ge 10 ]; then
            unset _oubliette_loops _oubliette_tries _oubliette_status
            return 1
        fi
        sleep 1
    done
    unset _oubliette_tries _oubliette_status
    # A list of device paths, so the splitting is the point.
    # shellcheck disable=SC2086
    for _oubliette_loop in $_oubliette_loops; do
        losetup --detach "$_oubliette_loop" 2> /dev/null || true
    done
    unset _oubliette_loops _oubliette_loop
    return 0
}
