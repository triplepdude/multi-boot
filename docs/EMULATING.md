# Running the installer in a virtual machine

You do not need a USB stick to see the installer, click through it, or watch an install
happen. `scripts/try-image.sh` boots the built image under emulated UEFI firmware with
the screen in a window, and gives it virtual disks to install onto.

This is for trying things. [tests/image_boot.sh](../tests/image_boot.sh) boots the same
image headless and asks it questions; that is what CI runs, and it is the thing to
extend if you want a check rather than a look.
[tests/dm_in_vm.sh](../tests/dm_in_vm.sh) boots it for a third reason: to borrow its
kernel's device-mapper and run the test suites that need one, on a host that has none.
See [INSTALLING.md](INSTALLING.md) for when that is worth the emulation.

```sh
sudo ./image/build.sh       # once, about 9 GiB of disk and twenty-odd minutes
scripts/try-image.sh        # the normal install: the image, plus a blank stick
```

`scripts/try-image.sh --help` lists the rest.

## It works under WSL2

Everything below was built and run from WSL. Three things are worth knowing.

**Hardware virtualization.** Without it, QEMU emulates every instruction, and this image
decompresses a squashfs and then runs a browser — minutes become tens of minutes. WSL2
can pass it through, but only with nested virtualization enabled. Put this in
`%USERPROFILE%\.wslconfig` and run `wsl --shutdown` from PowerShell:

```ini
[wsl2]
nestedVirtualization=true
memory=12GB
```

Then `test -w /dev/kvm` inside WSL should succeed. The script checks that it is
*writable*, not merely present, so a `/dev/kvm` owned by `root:kvm` that your user is
not in the group for still falls back to software emulation. The script says which it is
using on every run, so there is no guessing.

Recent Windows 11 builds have nested virtualization on by default; older ones and
Windows 10 do not support it at all, in which case software emulation is the only
option and the script falls back to it on its own.

**Memory.** WSL2 takes half the host's RAM by default, and the guest comes out of that.
The `memory=` line above is what makes a 4 GiB guest possible on a 16 GiB machine. The
single-stick mode below genuinely needs more, because the whole installer medium is
copied into the guest's RAM — but `try-image.sh` does not ask for more by default, so
pass `--memory` yourself for it.

**A screen.** WSLg gives WSL a Wayland display, so the script opens a normal window. On
a WSL install without it, or over ssh, the script serves the screen over VNC on
`127.0.0.1:5900` instead and says so — connect any VNC viewer on Windows to
`localhost:5900`, which WSL2 forwards.

If the window fails to open with a GTK error, install `qemu-system-gui`.

## Installing onto one stick, with the installer on it

The installer normally refuses to write the disk it booted from, for the obvious reason:
it is reading its own filesystem off that disk, and rewriting the partition table from
under itself destroys the running installer part way through an install. That is why
[INSTALLING.md](INSTALLING.md) says you need two sticks.

The menu's second entry — **"Install with oubliette (copy to RAM first)"** — changes the
situation. live-boot copies the whole medium into a tmpfs, unmounts the stick, and runs
from memory. Nothing is reading the stick any more, so writing it is safe, and one stick
is enough.

```sh
scripts/try-image.sh --single-stick          # then pick the second menu entry
scripts/try-image.sh --single-stick --toram  # the same, skipping the menu
```

In this mode the script copies the image to `out/try/stick.img` and attaches that
**writable** as the only disk, so the install really does overwrite the thing it booted
from. The image itself is left alone.

What to expect:

- The copy to RAM is the slow part, and under software emulation it looks like a hang.
  The script drops `quiet splash` from the command line in `--toram` mode so you can
  watch it.
- Pick the **first** entry instead and the installer will refuse the stick, naming it as
  the disk it booted from. That is the check working, not a bug.
- Afterwards, boot the result: `scripts/try-image.sh --single-stick --keep` reuses
  `out/try/stick.img`, which is now a provisioned stick rather than an installer.

### What one stick costs

Worth knowing before doing this to real hardware rather than a file.

**Memory.** The medium is in RAM, and downloaded images are staged in RAM too, because
the staging directory on a live system is a tmpfs. So a single-stick install of a 6 GiB
image wants roughly the medium plus 6 GiB plus the running system. The installer checks
this before writing anything and refuses with the actual figures rather than failing
part way.

`try-image.sh` does not raise its memory default for this mode, though: it gives
single-stick the image's size plus 2 GiB with a 3 GiB floor, against a flat 4 GiB for
the two-stick run — so with the current image it asks for rather less, not more. Pass
`--memory` if you want more.

**No way back.** With two sticks, an install that fails leaves the installer intact and
you try again. With one, a failure part way through has already overwritten the
installer: you are left with a stick that is neither a working installer nor a finished
oubliette stick, and you need another machine to write a fresh image. Everything up to
the first write is still refusable — the installer does every check it can before
touching the disk — but once the partition table is rewritten there is no retry on that
hardware.

Two sticks remain the recommendation. One stick is for when two is not an option.
