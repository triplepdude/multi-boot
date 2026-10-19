# Reporting a vulnerability

This is a tool that formats disks, holds encryption keys and offers a duress
passphrase, so a bug in it can cost someone data or worse. If you find one, please
report it privately first.

**How:** use GitHub's private vulnerability reporting on this repository — the
"Report a vulnerability" button under the Security tab. It reaches the maintainer
without a public issue. (Maintainer: that button exists only once private reporting is
enabled under Settings → Code security; until it is, this document asks for something
that cannot be done.)

**What counts.** Anything that lets the tool do something its documentation says it
will not: write a disk it should have refused, open a container with the wrong
passphrase, reveal how many containers a vault holds at the logical block layer, leak a
passphrase into a file or a log, serve the installer's page to another origin, or
accept a catalog that fails its signature. A test that passes while the property it
names is broken counts too; several have been found and are recorded in the history.

**What does not.** The limits written down in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)
are known and deliberate, not bugs: that a duress wipe cannot reliably erase flash,
that deniability does not survive raw-NAND forensics or a second disk image, that a
prior image defeats the wipe, that triggering it may be an offense. A report that
restates one of those is welcome as a documentation correction if the document is
wrong, but it is not a vulnerability.

**What to include.** The version or commit, what you did, what happened, and what you
expected — the same things a good bug report carries. A proof of concept against an
image file or a loop device is ideal; nothing here needs a real stick to reproduce.

There is no bounty. There is a prompt, serious reading of what you send.
