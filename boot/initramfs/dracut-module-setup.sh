#!/bin/bash
# dracut module-setup.sh for oubliette.
#
# Installed as /usr/lib/dracut/modules.d/91oubliette/module-setup.sh. Bash rather than
# POSIX sh because dracut sources these with bash and provides bash-only helpers
# (inst, inst_hook, inst_simple).
#
# Three things are installed: an initqueue hook in the settled queue, the prompt loop
# that hook sources, and the helper with its boot.conf.
#
# Not installed, and it used to be: a diversion of /lib/cryptsetup/askpass, with the
# distribution's binary moved to askpass.real and a script of this project's in its
# place, described here as "the duress check, at the point a passphrase is typed". That
# path is Debian's. /lib/cryptsetup/askpass is the helper cryptsetup-initramfs's
# cryptroot scripts call inside an initramfs-tools initramfs; dracut has no such file
# and calls no such path -- its crypt module prompts through systemd-ask-password and
# cryptsetup's own tty prompt, and grep over every module shipped with dracut 060 finds
# the word askpass nowhere. So in a dracut initramfs the diversion was two files nothing
# ever ran, and the claim that it performed the duress check there was false. The script
# has since left the tree altogether: nothing on either family installed it, and no
# distribution prompt asks for a oubliette passphrase in the first place, since the
# container has no LUKS header on the medium for a crypttab to name. The duress policy
# on this family is applied by the helper itself: `--open`, which the initqueue hook
# calls through prompt.sh, scrubs the other slots before it maps anything when the
# passphrase it matched is a duress one.
#
# The settled queue is the one stage that is early enough, and this used to be wrong.
# dmsquash-live-root is itself a settled initqueue job -- `dmsquash-live-genrules.sh`
# queues it from a udev rule the moment the root device appears -- and
# `dracut-initqueue.sh` sources the jobs in `initqueue/settled/` in glob order. A
# pre-mount hook, where this was, runs from `dracut-pre-mount.service`, which is
# `After=dracut-initqueue.service`: the queue had drained, dmsquash-live-root had found
# no `/dev/mapper/<name>`, swallowed the mount failure with `|| :` and taken a RAM
# overlay, and the unlock that followed opened a device nothing would use. Priority 00
# makes the installed name sort before `dmsquash-live-root.sh` and `iso-scan.sh`, so on
# the pass where the stick has appeared the unlock comes first; the hook's own header
# walks through the passes.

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
    inst_hook initqueue/settled 00 "$moddir/oubliette-initqueue.sh"

    # The prompt loop the hook sources, which was missing. Without it the hook is
    # installed and useless: it tests `[ -r /usr/lib/oubliette/prompt.sh ]`, finds
    # nothing, prints "prompt.sh is missing; persistence not unlocked" and returns 0 --
    # after which dmsquash-live-root falls back to a RAM overlay and the session saves
    # nothing at all, with no passphrase ever asked for. The helper and boot.conf were
    # both being installed, so everything was in place except the one file that asks
    # the question.
    #
    # Unconditional, like the hook it belongs to. prompt.sh ships beside this file in
    # boot/initramfs.
    inst_simple "$moddir/prompt.sh" /usr/lib/oubliette/prompt.sh

    # The helper, which recovers the header from the vault and applies the duress
    # policy itself on `--open`, and the configuration that tells it where the stick is.
    if [[ -x /usr/lib/oubliette/oubliette-unlock ]]; then
        inst_simple /usr/lib/oubliette/oubliette-unlock /usr/lib/oubliette/oubliette-unlock
    fi
    if [[ -r /etc/oubliette/boot.conf ]]; then
        inst_simple /etc/oubliette/boot.conf /etc/oubliette/boot.conf
    fi

    # stty, for suppressing echo without a termios call.
    inst_multiple -o stty
}

installkernel() {
    # Not hostonly: the modules must be present whatever machine this boots on.
    hostonly='' instmods dm_crypt loop overlay
}
