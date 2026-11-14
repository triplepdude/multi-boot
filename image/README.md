# The installer image

A bootable Debian live image carrying the graphical installer. Build it with
`sudo ./build.sh`; see [docs/INSTALLING.md](../docs/INSTALLING.md) for how to use the
result.

## Why the installer is an image rather than an application

Every privileged operation provisioning needs is a call to a Linux-only tool:
`cryptsetup`, `losetup`, `sgdisk`, `mkfs.exfat`, `blkid`, `partprobe`, `udevadm`. A
native installer for Windows or macOS is therefore not a port — it is a
reimplementation of GPT writing, FAT32 and exFAT formatting, and LUKS2 container
creation, in portable Rust, including the anti-forensic keyslot splitter. That is
comparable in size to everything else in this repository put together, in the one
place where a bug destroys someone's data silently.

Shipping a small Linux image that already has every tool gets the user the same
result, and keeps the code that must not corrupt data as a single implementation with
a single test suite. The cost is honest and worth stating: it is one extra step for a
first-time user, and it means writing a stick to prepare a stick.

## What is in it, and why

[`packages.list`](packages.list) is the list, grouped, with the reason for each group
written next to it. The three things the image has to do:

**Find drivers for whatever hardware it is plugged into.** A kernel contains drivers;
what it does not contain is the firmware those drivers push onto the device when they
bind. Without it the driver attaches and then fails — no WiFi, no display on most
recent GPUs. There is no way to fetch it later on a machine whose network card is the
thing that needs it, so it ships: `firmware-linux` plus the four WiFi vendor packages
and `wireless-regdb`.

**Get on the internet.** NetworkManager with `wpasupplicant`, which does DHCP, WPA2
and WPA3 and falls back from ethernet to WiFi without configuration. Plus `rfkill` and
`iw`, because a radio switched off in firmware is a common and confusing cause of
"there is no WiFi here", and `ca-certificates`, without which every HTTPS download
fails with a certificate error rather than anything that points at the cause.

**Look like finished software.** The graphical stack is one kiosk browser and Mesa:
`cog`, built on WPE WebKit — the embedded build rather than the desktop one — using
its `drm` platform module to draw directly onto a KMS device. No X server, no desktop
environment, no login manager — and no Wayland compositor where that backend works.
Where it does not, there is one in reserve: `cage`, four megabytes with wlroots, which
`oubliette-kiosk` falls back to as `cage -- cog --platform=wl` after cog's own DRM
backend fails. It crashes on some GPUs, which is why the fallback exists. Plymouth
covers the twenty seconds before it appears.

That last choice is also what keeps the installer's own dependency graph small: the
interface is HTML and CSS rendered by the image's browser, so the rendering engine is
a package rather than three hundred crates in `Cargo.lock`.

## Size

About 570 MiB, and most of it is device firmware. The figure moves with Debian's
package versions, so treat it as the order of magnitude rather than a constant — it was
567 MiB when this was last measured, down from 658 MiB once the kernel and initramfs
stopped being included in the squashfs as well as beside it.

Two ways to make it smaller:

```sh
# No non-free firmware. Expect no WiFi and no display on most GPUs made after
# about 2015 -- which is to say, expect it not to work on a laptop.
sudo OUBLIETTE_FREE_FIRMWARE_ONLY=1 ./build.sh

# No graphical stack. The server still runs, on loopback, so use the command-line
# tool from the console -- there is no ssh server to forward a port over. About
# 400 MB smaller.
sudo OUBLIETTE_SKIP_GROUPS=ui ./build.sh
```

## The one place this is not free software

Device firmware. `build.sh` enables Debian's `non-free-firmware` component, and that
is the only non-free thing in the image.

It is deliberate and it is bounded. The blobs are data loaded onto a peripheral, not
code in the host's trust path, and the alternative is an installer that does not work
on laptops. Three things keep it from being quiet about it:

- Every build prints the non-free packages it included, with versions, at the end.
- The full package list is written next to the image as `*.packages`, so an image can
  be audited without unpacking it. [`packages.lock`](packages.lock) is that file as a
  build last recorded it, committed so that the bill of materials can be regenerated
  and checked without building an image; `scripts/sbom.py --record` updates it.
- `OUBLIETTE_FREE_FIRMWARE_ONLY=1` omits the lot, and warns about what will stop working.

## Build options

| variable | default | what it does |
|---|---|---|
| `OUBLIETTE_SUITE` | `trixie` | Debian suite |
| `OUBLIETTE_MIRROR` | `deb.debian.org` | archive to build from; point at snapshot.debian.org to pin versions |
| `OUBLIETTE_KEYRING` | *(auto)* | archive keyring; see below |
| `OUBLIETTE_FREE_FIRMWARE_ONLY` | `0` | omit non-free firmware |
| `OUBLIETTE_SKIP_GROUPS` | *(none)* | comma-separated groups from `packages.list` to leave out |
| `OUBLIETTE_COMPRESSION` | `zstd` | squashfs compressor |
| `OUBLIETTE_COMPRESSION_LEVEL` | `19` | its level; higher is a smaller image and a slower build |
| `OUBLIETTE_KEEP_WORK` | `0` | keep the chroot and staging tree for inspection |
| `OUBLIETTE_REUSE_ROOT` | `0` | rebuild from the previous root filesystem — see below |
| `OUBLIETTE_OUT` | `out/` | where the image and its `.packages` and `.sha256` are written |
| `OUBLIETTE_WORK` | `$OUBLIETTE_OUT/work` | the chroot and staging tree: what `KEEP_WORK` keeps and `REUSE_ROOT` reuses |
| `OUBLIETTE_NAME` | `oubliette-installer` | basename of the image and the files beside it |
| `OUBLIETTE_VOLID` | `OUBLIETTE` | ISO9660 volume id. live-boot finds the medium by it, so it must match the kernel command line: change both or neither |
| `SOURCE_DATE_EPOCH` | last commit | every date recorded in the image: squashfs, ISO, ESP |

### Archive keys

apt will not install from an archive it cannot verify, and a build host's keyring may
not cover the suite being built — an Ubuntu host ships Debian keys several releases
old, so a trixie build fails with `NO_PUBKEY` and nothing saying what to do.

When that happens the script fetches Debian's archive keys from
`ftp-master.debian.org` over HTTPS and checks them against fingerprints pinned in
`build.sh`. The pinning is the part that matters: TLS alone would mean trusting
whatever that host served, whereas the fingerprints are in the repository where a
change to them is a reviewable diff. A key that is not on the list is fatal, not a
warning. Pass `OUBLIETTE_KEYRING=/path/to/keyring.gpg` to supply your own instead.

## Rebuilding without bootstrapping again

Bootstrapping Debian is most of the build. `OUBLIETTE_REUSE_ROOT=1` reuses the root
filesystem left behind by a previous `OUBLIETTE_KEEP_WORK=1` build, which turns a
ten-minute rebuild into roughly the time it takes to compress the result.

It reuses Debian's work, not ours. The overlay, the three binaries and the customize
step are all re-applied, so an edited unit file or a rebuilt binary does reach the
image. That is worth stating because it was not always true: those steps used to run
only as part of the bootstrap, so a reused root silently kept the previous build's
copies, and an image was built, booted and measured whose units still had their
pre-rename names.

The one thing it cannot do is notice a file the overlay has stopped providing —
copying files in cannot remove one, and a rename leaves the old unit behind along
with its enable symlink. So the overlay's file list is recorded with each build, and
a build that finds the list has changed stops and tells you to run a full one once.
Expect that after adding, removing or renaming anything under `image/overlay/`.

## Reproducibility

Given the same root filesystem, two builds of this image are **byte-for-byte
identical**. `scripts/check-reproducible.sh` builds it twice and compares the digests,
so that is measured rather than asserted — on every tag, and whenever the image job is
asked for from the Actions tab, which is where it runs since it stopped running on
every push.

`SOURCE_DATE_EPOCH` defaults to the last commit's timestamp, and getting every
recorded date to follow it took more than setting the variable. `mksquashfs` clamps
to it and `mcopy` overrides each file's mtime with it, but two tools needed help:

- `xorriso` applies it to the volume dates only. Each file's ISO9660 directory record
  carries that file's own mtime, so every file this script generates would otherwise
  record the moment the build reached it. The staging tree is touched to
  `SOURCE_DATE_EPOCH` before the image is assembled.
- `mkfs.vfat` does not read it at all, and gets it wrong twice. It invents a volume
  serial per run from the clock, which is pinned here with `-i`; and `-n` would add a
  volume *label* entry to the root directory stamped with the clock, which no option
  and no later `mlabel` can pin — so the ESP is deliberately built without a label.
  Nothing looks it up by name: firmware finds it by GPT type GUID.

What is still not pinned is the root filesystem itself: Debian's archive does not
promise the same package versions tomorrow. Point `OUBLIETTE_MIRROR` at a
snapshot.debian.org timestamp to fix those too.
[docs/OPENNESS.md](../docs/OPENNESS.md) records the split.

## Nothing prebuilt

`BOOTX64.EFI` is compiled during the build from the modules in `grub-efi-amd64-bin`.
The `oubliette`, `oubliette-installer` and `oubliette-unlock` binaries are compiled from this
repository, statically against musl so they do not depend on the build host's glibc
being older than the image's. Nothing in `image/` is a committed binary, and CI fails
the build if one appears.

## Logins, and what is deliberately open

Root has no password, and `getty@tty2` logs in automatically. That is intentional: the
image is read-only and holds no secrets, anyone who can press Alt+F2 is already
holding the machine, and the alternative is publishing a password. It is also what
makes the text fallback useful when the graphical interface will not start.

The serial port is treated differently. The kernel command line names
`console=ttyS0` so a machine where the installer does not come up can be diagnosed
from outside it, but `serial-getty@ttyS0` is masked, because systemd would otherwise
offer a login there as well — and on server hardware a serial port is often wired to
a BMC, which is reachable by whoever administers the lights-out controller rather
than by someone standing at the machine. Output goes out; nothing comes in.

## The self-test

`oubliette-selftest.service` is gated on `oubliette.selftest` on the kernel command line and is
inert without it. Asked for, it prints whether the server answered, whether the two
API refusals work, how many firmware directories are present, whether NetworkManager
is up, which network interfaces exist, and whether there is a DRM device — the facts
that decide why the installer did not appear, on the console, without needing a
working browser to read a journal.

It exists for the person holding the machine. `tests/image_boot.sh` also greps it,
which is why each line is a fixed `oubliette-selftest <name>: <value>` rather than prose:
one format, parsed in one place.

## Testing it

```sh
sudo ../tests/image_boot.sh
```

Three runs under OVMF. The first goes through the firmware exactly as a stick does and
checks the appended ESP, GRUB and the generated menu. The second takes the kernel and
initramfs out of the image, boots them with the command line from the image's own
`grub.cfg`, asks the running system eighteen questions through the self-test, and then
has it install onto a blank disk through its own API, the way the page does --
`oubliette-selftest-install.service`, gated on `oubliette.selftest.install=<disk>`,
takes a small casper-shaped test image from a second disk, plans a stick with its own
persistence, a decoy and a duress passphrase, runs the install and reports each phase.
The third boots the disk that install wrote, as a USB stick, and expects GRUB, the
generated menu and the hand-off into the image's own `loopback.cfg`. That last run is
the one that says the image does its job; everything before it says the parts are
there.

`cog` also ships a `headless` platform module, which *would* be the way to exercise the
interface where there is no display at all. Nothing here uses it yet: the boot test
runs cog through its `drm` platform under QEMU.
