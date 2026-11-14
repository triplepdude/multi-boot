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
        # appears only for a duress passphrase. The askpass's `--execute-duress` call
        # keeps its own redirect for a different reason: it runs where the distribution
        # asked for the passphrase, and the helper's own error messages -- a missing
        # partition, a malformed boot.conf -- would be the one thing on that screen the
        # unmodified askpass never prints.
        if oubliette_prompt "Passphrase for encrypted persistence: " |
            "$_oubliette_helper" --config "$_oubliette_conf" --open \
                --mapper "$_oubliette_mapper" > /dev/null; then
            unset _oubliette_conf _oubliette_mapper _oubliette_helper _oubliette_try
            return 0
        fi
        _oubliette_try=$((_oubliette_try + 1))
    done

    unset _oubliette_conf _oubliette_mapper _oubliette_helper _oubliette_try
    return 1
}
