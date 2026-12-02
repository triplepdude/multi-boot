# Installing

Two ways to make a stick: the graphical installer, which is a small bootable image you
run on any machine, or the `oubliette` command-line tool on a Linux system you already
have.

Both do the same thing and share the same code. The installer exists because the
command-line tool needs about a dozen Linux-only tools present and working, and the
image is a guaranteed place where they all are.

## Before anything else

**Read [THREAT-MODEL.md](THREAT-MODEL.md).** It says what this protects against and
what it does not, and several of the limits come from how USB flash storage works
rather than from any choice made here. If you intend to rely on the duress passphrase,
[DURESS.md](DURESS.md) is not optional reading either: in some jurisdictions triggering
it is itself an offense.

**Two sticks is the easy way.** One to run the installer from, one to install onto.
Neither path will write the disk it booted from while it is still reading it: the
graphical installer grays that row out and says why, and `oubliette provision` refuses
the device and says which of the two sticks to name instead.

**One stick works too, with a step.** Boot the menu's second entry, *"Install with
oubliette (copy to RAM first)"*. live-boot copies the whole image into memory and
unmounts the stick, so nothing is reading it any more and the installer will offer it —
with what it costs on the row beside it, because an install that fails part way has
already overwritten the installer and there is no second stick to retry from. On the
command line that one needs `--overwrite-installer` as well as `--yes`.

Pick the *first* entry and try the same thing and it is refused, because there the
stick is still mounted. That is the check working rather than a fault.

[EMULATING.md](EMULATING.md) runs either route in a virtual machine, so you can see
what happens before doing it to hardware.

## The graphical installer

### 1. Build the image

No prebuilt image is published yet, so build it. You need a Linux machine with about
9 GiB free:

```sh
sudo apt-get install mmdebstrap squashfs-tools xorriso grub-common \
                     grub-efi-amd64-bin dosfstools mtools gpg curl
git clone https://github.com/triplepdude/multi-boot
cd multi-boot
sudo ./image/build.sh
```

Everything in the image is linked statically against musl, so you also need Rust with
that target. Add it **for root**, because the build runs under `sudo` and rustup is
per-user — a target added as yourself lives in `~/.rustup`, while `sudo` sets
`HOME=/root` and so reads `/root/.rustup`:

```sh
sudo rustup target add x86_64-unknown-linux-musl
```

If your Rust is installed only for your own user, keep it when elevating instead,
through the wrapper every check here elevates with. It passes your `PATH`, your rustup
and cargo homes and every `OUBLIETTE_*` setting as arguments, because some `sudo`
builds, Ubuntu 26.04's among them, ignore `-E` and reset `HOME`:

```sh
./scripts/as-root.sh ./image/build.sh
```

The build checks this before it starts and says which of the two you need, so a
missing target costs you a second rather than the several minutes it takes to download
a Debian root filesystem first.

That produces `out/oubliette-installer.iso`, about 570 MiB, alongside a `.packages`
file listing the name, version, section and architecture of every package in it, and a
`.sha256`. The build prints the
non-free firmware it included — see [the image's own README](../image/README.md) for
why there is any, and how to leave it out.

### 2. Write it to a stick

The image is a hybrid ISO: an ISO9660 filesystem with El Torito for discs, and an EFI
system partition in its partition table for firmware that boots it as a disk, so it
boots whether it is written as a disk image or burned to a disc. Writing it to a USB stick
is the normal case, and every tool below does the same thing: copy the bytes to the
raw device.

**Whichever you use, identify the target disk before you write.** All of these will
overwrite whatever you point them at, and the mistake is unrecoverable.

#### Windows

The easiest route is [Rufus](https://rufus.ie/), which is a single small executable
and needs no installation:

1. Plug in the stick. Run Rufus.
2. Pick it under **Device**. Rufus only lists removable drives, which is most of why
   it is the safe choice here — it will not offer you your system disk.
3. **Select** the `.iso`.
4. If Rufus offers an **Image option** menu, set it to **DD Image** rather than
   *ISO Image*: that writes the image byte for byte, which is what the tests here
   exercise.

   Recent Rufus versions may not offer that menu for this image at all — it appears
   only for images Rufus classifies as writable both ways, and it does not classify
   this one that way. **Leave the defaults and press Start.**
   ISO mode extracts the files onto a FAT32 partition it creates, and that works here:
   the extracted tree keeps `/EFI/BOOT/BOOTX64.EFI`, `grub.cfg` and `/live` together on
   one partition, which is all the boot menu's relative paths need. Confirmed twice —
   under UEFI firmware against a stick built that way, and on real hardware.
5. Press **Start** and accept the warning that the drive will be erased.

[balenaEtcher](https://etcher.balena.io/) is the other tool people reach for, and at
the time of writing it is worth skipping. Recent versions fail on opening *any* image
with

```
Error opening source
Error: (0 , h.requestMetadata) is not a function
```

which is a fault inside Etcher itself rather than anything about the file — the same
message is reported for unrelated images on Windows, macOS and Linux (balena-io/etcher
issues #4150 and #4138), with no fix released. Running it as administrator or renaming
the file helps some people and not others. Rufus above does the same job.

Two Windows tools to avoid for this image. **The built-in "Burn disc image"** writes
an optical disc, not a stick. And **UNetbootin** and similar "make it bootable"
helpers copy the files out of the image and install a bootloader of their own, which
replaces the one in here and produces a stick that does not boot.

To check which disk is which before writing, open PowerShell and run:

```powershell
Get-Disk | Format-Table Number, FriendlyName, @{n='GB';e={[int]($_.Size/1GB)}}, BusType
```

The stick is the one whose `BusType` is `USB`.

#### Linux

```sh
# Identify the target. The stick is the one that appeared when you plugged it in.
lsblk -o NAME,SIZE,MODEL,TRAN,MOUNTPOINTS

sudo dd if=out/oubliette-installer.iso of=/dev/sdX bs=4M status=progress conv=fsync
```

`dd` writes to whatever you name without asking, so read that `lsblk` output rather
than assuming. `conv=fsync` matters: without it `dd` can return before the data has
left the kernel's cache, and a stick pulled immediately afterwards is incomplete.

GNOME Disks ("Restore Disk Image…") works if you would rather not use `dd`.
[balenaEtcher](https://etcher.balena.io/) is reported to fail on opening any image in
recent versions; see the note under Windows above.

#### macOS

```sh
diskutil list                       # find the stick; note its disk number
diskutil unmountDisk /dev/diskN     # unmount, but do not eject
sudo dd if=out/oubliette-installer.iso of=/dev/rdiskN bs=4m
```

`rdiskN` rather than `diskN` is the raw device and is several times faster. Run
`diskutil eject /dev/diskN` when it finishes.

#### Verifying what you wrote

The build wrote a `.sha256` beside the image. Checking the file before writing it
catches a truncated or corrupted build. The checksum names the image as the file beside
it, so check from the directory that holds the two, wherever you have copied them:

```sh
cd out
sha256sum -c oubliette-installer.iso.sha256     # Linux
shasum -a 256 -c oubliette-installer.iso.sha256 # macOS
```

```powershell
Get-FileHash .\oubliette-installer.iso -Algorithm SHA256   # Windows
```

### 3. Boot it

Plug it in, and pick it from the firmware's boot menu — usually F12, F11, Esc or F2 at
power-on, varying by manufacturer.

**Secure Boot has to be off.** The bootloader in this image is unsigned, and the
project will not ship the kind of signed shim that makes an unsigned loader boot
anyway; the reasoning is in [BOOT-CHAIN.md](BOOT-CHAIN.md#secure-boot-what-we-will-not-do).
Turn it off in firmware setup, or sign the image with your own key.

The menu offers four entries:

| entry | when to use it |
|---|---|
| **Install with oubliette** | normally |
| **copy to RAM first** | to free the USB port; needs as much RAM as the image is large |
| **no graphics** | the screen stayed black, or the machine's GPU has no driver |
| **Leave the installer: boot the next device** | you got here by accident: the firmware goes on to the next device in its boot order |

### 4. Use it

The installer appears on its own. It goes through six steps — disk, systems,
encryption, passphrases, review, install — and nothing is written until you type the
device path into the confirmation box on the review step.

**On networking.** The sidebar says whether the machine has a route. If it does not,
and you need one, press Alt+F2 for a root shell and use `nmtui` to join a WiFi
network, then switch back with Alt+F1. A missing network is not a dead end: the
"use an image you already have" box takes a path to an ISO on any disk the machine can
read, which is also how you install something not in the catalog.

**On the catalog.** 72 systems are on offer, 523 MB to 8.7 GB, grouped by initramfs
family: 26 in the Ubuntu family, 22 in the Debian family, 20 Fedora and RHEL, and 4
Arch. Everything that boots from an ISO file at all belongs to one of those four; see
[the boot chain](BOOT-CHAIN.md) for why that is the division that matters.

Two ways to narrow the list. The buttons above it filter by what a system is for —
Security, Forensics, Rescue, Privacy, Lightweight, Libre, Gaming, Education and so on,
and pressing two asks for either. The box beside them matches text in a name, a
description, a desktop or a family name, and two words ask for both. So Rescue finds
nine, `kde` finds the Plasma editions across all four families, and
`lightweight debian` finds the small Debian-family images.

Each entry is pinned to an exact version with the SHA-256 its publisher recorded. That
means the list goes stale: when a distribution makes a point release, the URL starts
returning a different file and the download is rejected. That is the intended behavior,
not a bug — the digest is the only thing standing between a hostile mirror and a booted
image. Use your own ISO, or pass a newer catalog — which needs a detached signature beside
it, so that is `oubliette catalog-sign` and then
`oubliette-installer --catalog mine.toml --trust-catalog-key <key>`, or
`--unsigned-catalog` to accept the risk explicitly. The default trust list is empty,
so an unsigned catalog is refused rather than quietly accepted.

Three entries are worth knowing about before you pick them:

- **Kali Linux** is pinned to 2025.3, which is the last release Kali published over
  HTTPS — newer ones are distributed by BitTorrent only, and nothing here downloads
  torrents. It is a live system with `apt`, so it updates itself once booted. If you
  want the current release, fetch the torrent yourself and use the "image you already
  have" box.
- **Tails** runs here with no persistence at all. Tails keeps its own encrypted
  Persistent Storage on the stick it was installed to, and that cannot exist on this
  layout, so it boots amnesic every time — which is Tails' own default and its safest
  mode. The installer offers it no encrypted persistence either, and the menu writes it
  no `(persistent)` entry: Tails' own `nopersistence` would make any such container go
  unused. It also boots with Tails' own kernel hardening parameters, copied from the boot
  configuration inside its ISO, rather than with the generic ones for its family. Worth
  knowing: Tails' own FAQ discourages sharing a USB stick with other live systems.
- **Ubuntu MATE** is pinned to 24.04.5 rather than 26.04, because Ubuntu MATE published
  no 26.04 image.

**Checking the catalog yourself.** `python3 scripts/verify-catalog.py` fetches each
publisher's checksum file and compares every entry against it — digest and size, 72 for
72 the last time it ran. An entry whose publisher shipped no SHA-256 when it was written
carries a `digest_note` saying what its digest was checked against instead, shown on the
card as a caution; none does today, and the tool looks for a SHA-256 for such an entry
anyway, so a note the publisher has made stale is reported rather than kept. `--deep`
additionally streams any entry that records an OpenPGP signature and verifies it, and
any entry with a note and redoes the check the note describes. It needs the network, so
it is not part of the build.

**On passphrases.** One per container, and they must all differ. Unlocking tries every
vault slot and takes the first that opens, so two containers sharing a passphrase
means one silently opens the other's volume — which would make a duress passphrase
open the real data. The installer refuses it, and so does the command-line tool.

Letters, digits, space and ASCII punctuation only, and the step says so above the
fields. The boot prompt reads the console under whatever keymap that system's initramfs
loaded — for most systems the kernel's built-in US layout, since nothing on the stick
loads another — so a character another layout produces may have no key there, and a
stick sealed with one could never be unlocked at boot. Both the page and the installer
behind it refuse such a passphrase, naming the container; see
[the keymap note](#unlocking-persistence-at-boot) for what that means on a non-US
keyboard.

**Write down the vault salt.** It is printed in the log during the install. It is not
secret, but it is required: without it the vault cannot be probed at all, and the
stick is unopenable.

### If the interface does not appear

The console prints what to do, including the `journalctl` line for the actual error.
The usual cause is a GPU with no kernel driver; boot the "no graphics" entry and
provision from the command line as below, or press Alt+F2 for a shell.

The web interface is not reachable from another machine. It binds loopback, and the
image ships no ssh server — a passwordless-root system whose job is formatting disks
has no business running a network login service. There is no port to forward.

To get the facts that decide it without needing a working browser, add
`oubliette.selftest=1` to the kernel command line — press `e` on the menu entry in GRUB,
append it to the `linux` line, then F10. The image prints a short report to the
screen:

```
oubliette-selftest server: 200
oubliette-selftest firmware: 142
oubliette-selftest network-manager: active
oubliette-selftest interfaces: enp0s3 wlp2s0
oubliette-selftest drm: card0 renderD128
oubliette-selftest kiosk: failed
```

That is usually enough to tell which of the four things went wrong: the server did not
start, the firmware is missing, there is no network interface, or there is no DRM
device for the interface to draw on. Adding `console=ttyS0,115200` as well sends the
same report to a serial port, which is how to capture it from another machine.

## The command-line tool

For a Linux machine that already has the tooling. Nothing here needs a USB stick to try
— the whole thing works against a file.

```sh
cargo build --release
O=./target/release/oubliette

# And the helper the stick's own initramfs runs to unlock persistence. It is linked
# statically against musl so that it runs inside any distribution's initramfs, and
# provision and boot-install put it on the stick -- and refuse without it, dry runs
# included. They look for it here, relative to where you run them, so run them from
# the checkout, or pass --unlock-helper <path>.
rustup target add x86_64-unknown-linux-musl
cargo build -p oubliette-unlock --profile initramfs --target x86_64-unknown-linux-musl
```

You need, on `PATH`: `cryptsetup`, `sgdisk`, `losetup`, `mkfs.vfat`, `mkfs.exfat`,
`mkfs.ext4`, `blkid`, `partx`, `mount`, `umount`, `grub-mkimage`, `mmd` and `mcopy`.
On Debian or Ubuntu:

```sh
sudo apt-get install cryptsetup-bin gdisk dosfstools exfatprogs e2fsprogs mtools \
                     grub-common grub-efi-amd64-bin util-linux
```

**You also need device-mapper**, which is not a package but a kernel capability.
Provisioning creates a filesystem inside each encrypted container, and that can only be
written through the mapping, so `provision` checks it before touching the disk and
refuses if it cannot. On a normal machine it is there, or `sudo modprobe dm_mod` puts
it there. Inside a container it usually needs `--privileged`. The check is
`/dev/mapper/control` being openable — not what `/proc/devices` says, which is wrong in
both directions.

`provision` verifies the device-mapper capability and every program it *requires*
before it writes anything, because several of them are only reached at the very end,
after the multi-gigabyte random fill. A missing one should cost you a message, not a
disk. `partx` is the one exception: it is run best-effort to tell the kernel the
partitions of the table just written, provisioning waits for the partition nodes either way
and says so honestly if they never appear, so it is not required and a host without it
still works.

`exfatprogs` supplies `mkfs.exfat`; it does not mount anything. If your kernel has no
exFAT driver, add `exfat-fuse` as well — see [Put the images on it](#put-the-images-on-it).

### Look before you write

```sh
# A starter recipe. It is PRIVATE: it records which slot holds which container and
# what each passphrase is for, which is exactly what the vault hides.
$O init --device-bytes $((64 * 1024 ** 3)) --name mine > mine.toml

# What it would do, without touching anything.
$O plan --recipe mine.toml

# Probe an image: family, volume id, whether it ships its own loopback.cfg, SHA-256.
$O catalog-add --recipe mine.toml --iso ~/Downloads/fedora.iso

# The boot menu that produces: the text boot-install will write, entry for entry.
$O boot-menu --recipe mine.toml --payload-uuid 1A2B-3C4D
```

### Write it

```sh
# --dry-run prints the exact commands the live path would run. Same code, side
# effects off.
sudo $O provision --recipe mine.toml --device /dev/sdX --dry-run

# For real. --yes is required; without it this refuses rather than prompting,
# because a prompt in a script is a prompt someone pipes `yes` into.
sudo $O provision --recipe mine.toml --device /dev/sdX --yes
```

Provisioning asks for one passphrase per container, in recipe order. To script it, put
them in a file one per line and pass `--passphrase-file`; it requires exactly as many
passphrases as there are containers and refuses duplicates. Blank lines are skipped. A
line may end in `\n`, `\r\n` or a bare `\r`: that one ending is stripped and nothing
else is, so a passphrase may end in a space. A passphrase may contain only letters,
digits, space and ASCII punctuation. Not a control character — a tab, or a carriage
return left over from a file whose Windows line endings were converted twice — because
the boot prompt could never deliver one: it reads a line from the console, and the
console acts on control characters rather than passing them on. And nothing outside
ASCII, because the prompt reads that console under whatever keymap the initramfs
loaded, usually the kernel's built-in US layout, which may have no key for the
character (see [the keymap note](#unlocking-persistence-at-boot)). Provisioning refuses
such a file naming the line and the character class, before anything is written, and
the interactive prompt refuses the same way before asking for the passphrase to be
repeated. `unlock --passphrase-file` reads the same kind of file and takes the first
passphrase in it, and `unlock --passphrase-stdin` reads one line by the same rule, so the
file that provisioned a stick opens its first container either way; `unlock` warns about
a passphrase that breaks the rule but tries it, since a stick may have been written
before the rule existed.

### Put the images on it

```sh
# A directory copies every .iso in it. --recipe also verifies each image against the
# SHA-256 the recipe recorded -- read back from the stick, which is remounted read-only
# for it, not from what this machine still holds in memory -- and writes the public
# manifest onto the stick. If your desktop has mounted the stick's payload too, unmount
# it there first: while it stays mounted the check reads memory, and says so. An image
# cataloged under another name (catalog-add --name) goes onto the stick under that
# name, which is the one the menu asks for; the copy finds its entry by digest and says
# so. An image the recipe does not list is copied under its own name, and the output
# says the menu will not list it.
#
# Use --recipe: the manifest it writes is what `status`, `unlock` and the boot menu's
# check entry read, and nothing else on the command-line path writes it -- provisioning
# only prints it. Images already copied without --recipe need not be copied again:
# `copy-images --device /dev/sdX --recipe mine.toml`, naming no images, writes the
# manifest and the checksum list and checks the images that are there.
sudo $O copy-images --device /dev/sdX --recipe mine.toml ~/Downloads/isos/

# After adding an image to the recipe, rebuild the boot chain so the menu lists it.
# This overwrites the first partition's bootloader, so it refuses a disk whose ESP
# does not carry /EFI/oubliette/boot.conf -- the file provisioning writes -- and names
# the disk, the partition and the file; and one whose boot.conf was written for
# another recipe, a different vault salt, slot count or KDF, which would leave every
# passphrase for that stick refused at boot. --yes overrides both, for an ESP you
# wiped on purpose; --dry-run shows what would be written and asks nothing of the disk.
sudo $O boot-install --recipe mine.toml --device /dev/sdX
```

This is the one command here that mounts the payload partition — `status` mounts it
too unless you pass `--manifest`, and provisioning mounts the ext4 filesystem it
creates inside each container. The ESP is written with mtools, so
provisioning needs no FAT driver on the host, but there is no mount-free way to copy a
multi-gigabyte ISO onto exFAT — so this mounts the payload, which needs root and some
way to mount exFAT.

Either will do. Most distributions build the kernel driver in, and `modprobe exfat` is
tried for you. If your kernel was built without `CONFIG_EXFAT_FS`, install `exfat-fuse`
and it is used instead — no kernel rebuild, and nothing else changes. If neither is
present the error names both rather than blaming the stick.

### Open it again

```sh
# What is on a stick, read off the stick. Needs root and exFAT, as above;
# the same kernel-or-exfat-fuse choice applies.
# --manifest <path> reads a local copy instead and mounts nothing.
sudo $O status --device /dev/sdX

# Unlock. Prints the same thing whatever role the passphrase has, deliberately: see
# DURESS.md.
sudo $O unlock --device /dev/sdX
```

## Booting the finished stick

Same as above: firmware boot menu, Secure Boot off. The generated menu lists each
image, an unlock entry for each image whose family takes one — casper, dracut and
live-boot — and an entry that verifies every image on the stick.

Which images boot and by what mechanism is in [BOOT-CHAIN.md](BOOT-CHAIN.md). In
short, four initramfs families work without any modification to the image:

| family | distributions |
|---|---|
| dracut | Fedora, RHEL, openSUSE and relatives |
| casper | Ubuntu and derivatives |
| live-boot | Debian |
| archiso | Arch |

An image from outside those is still copied onto the stick and still listed, but
labeled as unrecognized rather than guessed at.

### Unlocking persistence at boot

Pick an operating system's **(persistent)** entry and the boot stops to ask
for a passphrase before the system starts. Type the one for the container you want;
three tries, then the boot carries on *without* persistence rather than failing.

The container's LUKS2 header is not on the stick — that is what the vault is for — so
no distribution's own initramfs can find it. The menu therefore loads a small second
initrd from the ESP alongside the distribution's, which the kernel concatenates exactly
as it does CPU microcode, and which carries the unlock helper and a hook for each
initramfs family. The ISO itself is never touched or modified.

Things worth knowing:

- **It works only where the image's own initramfs can map the container.** The second
  initrd brings the unlock helper and the prompt, not `cryptsetup` or the kernel's
  dm-crypt module; the helper finds the container without them, but opening it means
  talking to dm-crypt through the image's own. Ubuntu's casper initrd has both, and so
  do Kali's and grml's. Debian's own live images have neither, and Fedora's,
  AlmaLinux's and Rocky's have no `cryptsetup`: on those the **(persistent)** entry
  asks once, says that the container cannot be mapped here, and boots without
  persistence. The installer still offers persistence for every image of those
  families, so choose none for them.
- **Getting it wrong costs the session's persistence, not the session.** Three wrong
  passphrases and the system boots as a plain live session. Nothing is destroyed and
  nothing is revealed; you can reboot and try again.
- **The prompt reads the console under the keymap that initramfs loaded**, and nothing
  on the stick loads one, so for most systems that is the kernel's built-in US layout.
  This is why provisioning and the installer accept only letters, digits, space and
  ASCII punctuation in a passphrase: those are the characters every keymap can produce.
  It also means that on a keyboard with another layout the keys may not say what they
  type — on a German keyboard Y and Z trade places, and on most layouts the punctuation
  moves. Type the passphrase as a US keyboard would read your keys, or choose one from
  the characters whose keys sit in the same place on both layouts. Nothing says which
  keymap is active, and the prompt does not say why a passphrase did not match, so a
  passphrase refused three times on a non-US keyboard is worth retrying this way before
  anything else.
- **The container already has a filesystem in it**, created by the installer, labeled
  `writable` and carrying what each live-system family looks for — including two
  directories that belong to Ubuntu's casper rather than to this tool, because casper
  relocates anything else it finds at the root on its first persistent boot and would
  otherwise move the other families' markers out from under them. You do not have to
  format anything, and the same container works across families. This is also why
  provisioning needs device-mapper on the machine doing it: a filesystem can only be
  written into an encrypted container through the mapping. If it is missing,
  provisioning says so and stops before touching the disk.
- **A persistence entry refuses to boot if that second initrd is missing from the
  stick.** This is deliberate and it is the less friendly of two options: a live system
  that cannot find its overlay quietly falls back to one in RAM, which looks exactly
  like working persistence until the next boot throws the work away. Refusing says so
  while there is still time to do something about it. If you see that message, the
  stick was written by a build without the unlock helper; write it again.

The duress passphrase works at this prompt exactly as it does anywhere else, and looks
exactly like any other unlock. [DURESS.md](DURESS.md) is the whole of it.

### Checking the images on a finished stick

The menu carries an entry called **Check the N image(s) on this stick**. It reads
every image and compares it against the SHA-256 recorded when the image was added,
using GRUB's own `hashsum` — so the check happens before any of the image is handed
to a kernel.

It is a separate entry rather than part of booting because it reads every byte of
every image, which takes minutes over USB. Worth doing on a stick you suspect of
failing, or one that has been out of your hands.

The list it reads is `/isos/sha256sums` in plain `sha256sum` format, written by
`copy-images --recipe` and by the graphical installer; a stick filled without
`--recipe` has none, and the entry says so and names the command that writes it. That
means the same stick can be checked from any other machine without this tool:

```sh
cd /path/to/mounted/payload/isos && sha256sum -c sha256sums
```

If the list is missing, the entry reports a failed check. Unverifiable is not
verified.

## Checking what you have

```sh
./scripts/ci.sh                 # everything CI runs, except the image build
./scripts/ci.sh --with-image    # and the image build, about half an hour more
```

Run it as yourself. It uses `sudo` for the checks that need root, asks for your password
at the first of them, and hands `target/` back to you at the end; run under `sudo` as a
whole, it builds as root and leaves `target/` owned by root, which the next plain
`cargo build` then cannot write.

That is the same list of checks `.github/workflows/ci.yml` runs, though grouped in a
different order, and `scripts/check-ci-parity.py` fails if a check is added to the
workflow and not to the script. It checks that one direction only: a check the script
runs and the workflow does not is not something it reports. A check it cannot run here — device-mapper is the usual one, and a container
needs `--privileged` for it — is reported by name with what it wanted, counted
separately in the summary, and makes the script exit 2 rather than 0: "everything
passed" and "everything that ran passed" are different answers.

Or run the pieces directly:

```sh
cargo test --workspace                                  # the whole suite
sudo ./tests/duress_e2e.sh                              # the duress chain, real device
sudo ./tests/initramfs_archive.sh                       # the boot-time unlock, in a chroot
sudo ./tests/payload_e2e.sh                             # copy images on, read them back
sudo ./tests/qemu_boot.sh                               # boots a stick under UEFI firmware
sudo ./tests/image_boot.sh                              # boots the installer image,
                                                        # installs with it, boots that
./tests/dm_in_vm.sh                                     # the five above, in a machine
                                                        # with device-mapper
```

The tests that need root use loop devices, not your disks.

`tests/dm_in_vm.sh` is for the machine that cannot run the rest. Five of those checks
need device-mapper — four directly, and the exFAT one because it needs a loop device
too — and a container without `--privileged`, or a host whose kernel has no `dm_mod`,
skips all five, which is most of what there is to test. The installer
image's own kernel has device-mapper, though, as `tests/image_boot.sh` establishes by
asking it. So this boots that kernel under QEMU, hands the booted system the test
scripts and the binaries this host built, and runs them in there. It needs no root:
the tests are root inside the machine, and nothing it does touches your devices.

It is not in the default run and `scripts/ci.sh --with-dm-vm` is how to ask for it,
because the cost is emulation. Without `/dev/kvm` every Argon2id derivation — 256 MiB
and four iterations, per keyslot, deliberately — runs under TCG, so budget tens of
minutes per suite instead of the seconds these take on real hardware — measured, on a
machine with no `/dev/kvm`: `duress_e2e` takes about seven minutes, `payload_e2e` ten,
and `end_to_end` nineteen, nearly all of it Argon2id. It recovers all five.
`tests/qemu_boot.sh` boots a provisioned stick under UEFI firmware, and running that
inside the machine would mean QEMU inside QEMU with no hardware virtualization under
either, so it is split: the machine provisions the stick, and the harness lifts it off
the machine's disk afterwards and boots it here, with the firmware.
[OPENNESS.md](OPENNESS.md) describes what is checked mechanically and what is still
only written down.
