#!/bin/bash
# dracut module-setup.sh for oubliette.
#
# Installed as /usr/lib/dracut/modules.d/91oubliette/module-setup.sh. Bash rather than
# POSIX sh because dracut sources these with bash and provides bash-only helpers
# (inst, inst_hook, inst_simple).
#
# Three things are installed: the askpass diversion that performs the duress check, a
# pre-mount hook, and the prompt loop that hook sources.
#
# pre-mount is the correct stage and not an arbitrary choice --
# dracut-pre-mount.service carries `After=...cryptsetup.target`, so by then a LUKS
# unlock has happened and /dev/mapper/<name> exists. Running earlier means
# dmsquash-live-root finds no overlay device and silently falls back to a RAM overlay,
# because that mount failure is swallowed with `|| :`.

# shellcheck disable=SC2317  # dracut sources this; functions are called by dracut.
# shellcheck disable=SC2154  # moddir and hostonly are set by dracut before sourcing.

check() {
    # Never build into a host-only initramfs: this is for portable media by definition.
    [[ $hostonly ]] && return 1
    return 255
}

depends() {
    echo "crypt dm"
    return 0
}

install() {
    inst_hook pre-mount 05 "$moddir/oubliette-pre-mount.sh"

    # The prompt loop the hook sources, which was missing. Without it the hook is
    # installed and useless: it tests `[ -r /usr/lib/oubliette/prompt.sh ]`, finds
    # nothing, prints "prompt.sh is missing; persistence not unlocked" and returns 0 --
    # after which dmsquash-live-root falls back to a RAM overlay and the session saves
    # nothing at all, with no passphrase ever asked for. The helper and boot.conf were
    # both being installed, so everything was in place except the one file that asks
    # the question.
    #
    # Unconditional, like the hook it belongs to. prompt.sh ships beside this file, as
    # oubliette-askpass does.
    inst_simple "$moddir/prompt.sh" /usr/lib/oubliette/prompt.sh

    # The duress check, at the point a passphrase is typed.
    if [[ -x /usr/lib/oubliette/oubliette-unlock ]]; then
        inst_simple /usr/lib/oubliette/oubliette-unlock /usr/lib/oubliette/oubliette-unlock
    fi
    if [[ -r /etc/oubliette/boot.conf ]]; then
        inst_simple /etc/oubliette/boot.conf /etc/oubliette/boot.conf
    fi

    # Divert askpass if the distro ships one.
    if [[ -x /lib/cryptsetup/askpass ]]; then
        inst_simple /lib/cryptsetup/askpass /lib/cryptsetup/askpass.real
        inst_simple "$moddir/oubliette-askpass" /lib/cryptsetup/askpass
    fi

    # stty, for suppressing echo without a termios call.
    inst_multiple -o stty
}

installkernel() {
    # Not hostonly: the modules must be present whatever machine this boots on.
    hostonly='' instmods dm_crypt loop overlay
}
