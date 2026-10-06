#!/bin/sh
# The passphrase prompt, shared by the initramfs hooks. Sourced, not executed.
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
# # Why it reads /dev/console rather than stdin
#
# A dracut pre-mount hook runs under systemd, whose stdin for the service is not the
# terminal the person is looking at. /dev/console is, on every machine this can boot on,
# because the kernel guarantees it. casper's hooks usually do have a terminal, but
# reading the same way in both places means one code path to be wrong in.

# shellcheck shell=sh

# Read one passphrase from the console with echo suppressed, and print it on stdout.
#
# Arguments: the prompt to show.
oubliette_prompt() {
    _oubliette_prompt_text="${1:-Passphrase: }"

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
        if oubliette_prompt "Passphrase for encrypted persistence: " |
            "$_oubliette_helper" --config "$_oubliette_conf" --open \
                --mapper "$_oubliette_mapper" > /dev/null 2>&1; then
            unset _oubliette_conf _oubliette_mapper _oubliette_helper _oubliette_try
            return 0
        fi
        _oubliette_try=$((_oubliette_try + 1))
    done

    unset _oubliette_conf _oubliette_mapper _oubliette_helper _oubliette_try
    return 1
}
