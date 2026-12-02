# The boot chain

The design, the evidence for it, and what is now built. Every claim about a
distribution's initramfs or about the UEFI specification below was checked against a
primary source — upstream code, the specification text, or a real ISO parsed byte by
byte — and the source is named.

## The question that decides the project

Booting an unmodified ISO image, without extracting it first, is the hard part of any
multi-boot stick. The established way to do it is a lot of machinery: a patched GRUB
carrying custom commands, a UEFI application that publishes a virtual CD-ROM over the
image's extent map, and an injected initramfs that overrides the ISO9660 directory
record of the distribution's own initrd so the loader reads an appended region instead.

The question is whether any of that is still necessary in 2026. Mostly, it is not —
and establishing that is what kept this project small.

### Modern Linux ISOs need no injection at all

Both of the two most common live-ISO families already support "the ISO is a file on a
partition" as a documented kernel parameter, and one of them ships a GRUB fragment that
does it for you.

**Ubuntu / casper.** `ubuntu-24.04.5.1-desktop-amd64.iso` contains
`/boot/grub/loopback.cfg`, whose menu entries are exactly:

```
linux  /casper/vmlinuz  iso-scan/filename=${iso_path} --- quiet splash
initrd /casper/initrd
```

`loopback.cfg` is a GRUB convention: a config a host bootloader `source`s after
`loopback`-mounting the image, and `${iso_path}` is the variable it expects the host to
have set. Ubuntu ships the file *for this purpose*. casper implements its side in
`scripts/casper-premount/20iso_scan`, which parses `iso-scan/filename=` itself and sets
`LIVEMEDIA` in `/conf/param.conf`.

**And on this stick, casper cannot use it.** `20iso_scan` resolves the path with
`find_path` from `scripts/casper-helpers`, which tries only a partition whose filesystem
passes `is_supported_fs`:

```
ext2|ext3|ext4|xfs|jfs|reiserfs|vfat|ntfs|iso9660|btrfs|udf)
```

The payload is exFAT, which is not on the list, and the initrd carries no exFAT module
to mount it with if it were -- both read out of `ubuntu-26.04.1-desktop-amd64.iso`'s
own `/casper/initrd`. So every casper entry stopped in the initramfs with "Could not
find the ISO", the plain entries that handed off to `loopback.cfg` included, and the
boot test, whose kernel is a stub, never got far enough to see it.

casper has a second way in that needs no filesystem driver. Given `LIVEMEDIA=<device>`
and `LIVEMEDIA_OFFSET=<bytes>` in `/conf/param.conf` -- the hand-over `20iso_scan`
itself makes -- `check_dev` puts a loop device over that device at that offset and
mounts the ISO9660 filesystem it finds there. An image stored in one run on the payload
partition is an ISO9660 filesystem at some offset into it. So a casper entry is written
by the generator rather than handed to `loopback.cfg`: it passes
`oubliette.iso=/isos/<name>` instead of `iso-scan/filename=`, and loads the oubliette
archive as a second initrd, plain or persistent. The archive's premount hook asks
`oubliette-unlock --locate-iso` where the image's bytes are -- it reads the exFAT
boot sector, the directory entries down the path and the file's cluster run, and
refuses an image stored in pieces -- and writes the partition and the offset to
`/conf/param.conf`. casper then loops and mounts the image exactly as it would one
`20iso_scan` had found. See `crates/oubliette-unlock/src/exfat.rs`.

**Fedora / dracut.** `iso-scan/filename=` is documented in `dracut.cmdline.7` and
implemented by `parse-iso-scan.sh` (hook `cmdline/31`) plus `/sbin/iso-scan`. A working
command line for `Fedora-Workstation-Live-43-1.6.x86_64.iso`, whose shipped initrd was
confirmed to contain both `usr/bin/iso-scan` and
`var/lib/dracut/hooks/cmdline/31-parse-iso-scan.sh`:

```
iso-scan/filename=/isos/Fedora-Workstation-Live-43-1.6.x86_64.iso
root=live:CDLABEL=Fedora-WS-Live-43 rd.live.image
```

**Debian live-boot** has `findiso=`; **archiso** has `img_dev=` and `img_loop=`.

One wrinkle in the archiso family, which cost a boot: archiso names the kernel and the
initramfs after the kernel *package*, `vmlinuz-%PACKAGE%` and
`initramfs-%PACKAGE%.img`. Arch's own image ships `linux`, so the paths are
`/arch/boot/x86_64/vmlinuz-linux` and `initramfs-linux.img`; Omarchy 4.0.4 ships
`linux-t2`, so they are `vmlinuz-linux-t2` and `initramfs-linux-t2.img` and there is
nothing else under `/arch/boot`. The candidate list in `oubliette-boot` therefore grows
one pair per derivative that changes kernel, and the generated menu entry prints every
pair it tried so that a miss says which paths were looked for.

Establishing that needs the image's **Rock Ridge** names, not its ISO9660 ones.
ISO9660 level 1 upper-cases a name and replaces anything outside `A-Z0-9_` with an
underscore, so Omarchy's kernel is recorded as `VMLINUZ_LINUX_T2.` --- which is not a
path GRUB opens. GRUB reads the Rock Ridge `NM` entry from the directory record's
system use area, so that is what the catalog was checked against.

### A directory name is not a family

The probe decides an image's family from paths inside it, and two of those paths were
too loose to carry the claim.

`/LiveOS` was read as dracut. **Artix Linux** puts its live system there too and is not
dracut: `artix-plasma-openrc-20260813-x86_64.iso` has `/LiveOS/livefs.img` and
`/LiveOS/rootfs.img`, a `.artix` marker at the top level, no `/arch`, and its own GRUB
config asks for `label=ARTIX_202608 overlay=livefs` --- artools, a fifth family, which
knows nothing of `root=live:CDLABEL=` or `rd.live.image`. Fedora 44, AlmaLinux 10.2 and
Rocky 10.2 all have `/LiveOS/squashfs.img` and nothing else there. So the marker is now
that file: it is what dmsquash-live actually opens, which makes the marker claim exactly
what the recipe needs rather than something weaker that happens to correlate.

`/images/pxeboot` was read as dracut on its own, which made every Fedora and RHEL
*installer* a live image. `Fedora-Server-netinst-x86_64-44-1.7.iso` has
`.discinfo EFI/ boot/ images/` at the top level, `/images/{eltorito.img, install.img,
pxeboot/}` below it, and no `/LiveOS` anywhere; Anaconda's initrd wants `inst.stage2=`,
so the dracut line could never have booted it. That marker is gone. Such an image now
falls through to an EFI chainload, which starts the installer --- which is what it is
for. `/images/pxeboot/vmlinuz` stays in the dracut *kernel* candidates, because
AlmaLinux's and Nobara's live images really do keep their kernel there.

Both of these failed the same way, and it is the expensive way: a menu entry that looks
right and does not boot, on a machine the stick was carried to.

So the plan for Linux is: `loopback` the ISO in GRUB, hand the image's own
`loopback.cfg` to `configfile` where it has a usable one, otherwise generate a
per-family command line. `configfile` rather than `source`, and the difference is
load-bearing: `configfile` opens a new environment context, which is why a
`loopback.cfg` mentioning `$prefix` is treated as unusable and gets the generated
command line instead. No
patched GRUB, no custom modules, no rewriting of ISO9660 directory records.

Two constraints come with `iso-scan`, and both are real:

- dracut's `/sbin/iso-scan` iterates **`/dev/disk/by-uuid/*` only**. A payload
  filesystem with no filesystem UUID is invisible to it, so provisioning must ensure one
  exists. It also mounts read-only, while casper's `find_path` mounts the hosting
  partition read-write at `/isodevice`.
- casper excludes `/sys/block/loop*` from its scan, so the ISO cannot itself live on a
  loop device. It can live on an already-unlocked dm-crypt device.
- casper's `find_path` cannot read the exFAT payload at all, which is why casper does
  not use `iso-scan` here; see the casper section above.

### Encrypted persistence also needs no patching

This is the part that matters most here, and it falls out of two upstream
implementation details.

**casper.** `find_cow_device()` in `scripts/casper-helpers` checks
`/dev/disk/by-label/<label>` **first**, and accepts any block device found there.
`setup_overlay()` then only requires `[ -b "${cowprobe}" ]`. So a LUKS-backed casper
persistence volume needs no change to casper whatsoever: unlock the container before
casper's premount stage so the inner filesystem appears as `/dev/mapper/<name>` with its
`writable` label, and boot with `persistent`. The only thing to inject is the unlock
step, not any persistence logic — though the filesystem inside has to be laid out to
suit all three families at once, which is its own section below.

Worth knowing: casper's *file*-based persistence (a `casper-rw` file rather than a
labeled partition) only works on vfat — `find_cow_device()` filters
`case "$(get_fstype ${devname})" in vfat) :;; *) continue;; esac`. Another reason this
project uses a raw partition and a labeled filesystem inside a container.

**dracut.** `rd.live.overlay=` hands its device spec straight to
`mount -n -t auto "$devspec" /run/initramfs/overlayfs`, so it accepts
`/dev/mapper/<name>`. Combined with the `crypt` module — which *is* present in shipped
live initrds, because `dmsquash-live`'s `check()` is `[[ $hostonly ]] && return 1`, so a
live ISO is inherently non-hostonly and gets LUKS support for free — an unmodified
Fedora live ISO can do encrypted persistence with nothing but kernel parameters:

```
rd.luks.uuid=<uuid> rd.luks.name=<uuid>=oubliette
rd.live.overlay=/dev/mapper/oubliette:/overlayfs
```

Three traps here, all of which have bitten people:

1. **The parameter names changed in dracut-ng 110**: `rd.live.overlay` became
   `rd.overlay`, and friends. The old names still work in ≥110 as deprecated
   fallbacks, but the **new names do not work on <110** — and Fedora 43 ships
   dracut 107, RHEL 9 ships 057. So emit the *old* names. The recipe must be chosen
   from the image's dracut version, not from the latest documentation.

   Say *dracut-ng* and mean it: classic `dracut/dracut` stopped at 059/060 and never
   reached 110, so there is no non-ng "dracut 110". Fedora's `dracut` package is
   dracut-ng, which is why Fedora 43 can ship 107 at all.
2. **A failed overlay mount is swallowed** with `|| :`. If the dm-crypt mapping is not
   ready when `dmsquash-live-root` runs, dracut silently falls back to a RAM overlay and
   the user's persistence appears to work until reboot. And `dmsquash-live-root` is not
   a hook stage: it is a job in the **settled initqueue**, queued by a udev rule the
   moment the root device appears and sourced by `dracut-initqueue.sh` in name order
   with every other job there. Any injected unlock must therefore be a settled
   initqueue job itself, named to sort before `dmsquash-live-root.sh` and before
   `iso-scan.sh`. The `pre-mount` stage, which this project used first because its unit
   carries `After=...cryptsetup.target`, is also `After=dracut-initqueue.service` — the
   queue has drained and the RAM overlay is already chosen by the time it runs.
3. **There is no `/usr/sbin/cryptsetup` in Fedora's live initrd** — only
   `systemd-cryptsetup` and `libcryptsetup.so.12`. An injected script cannot call
   `cryptsetup luksOpen` unless it ships the binary.

dracut-ng 111 added a first-class `rd.overlay.crypt=` via an `overlayfs-crypt` module. It
is too new for anything shipped: of the live images checked, Fedora 43 is dracut 107 and
Gentoo is 112 but omits the module. Worth supporting when it lands; not worth waiting
for.

### Where injection is still needed, it is small and documented

For dracut, extra kernel parameters can be added by a second initrd containing nothing
but `/etc/cmdline.d/99-oubliette.conf`. `getcmdline()` in `dracut-lib.sh` composes
`CMDLINE="$CMDLINE_ETC_D $CMDLINE_ETC $CMDLINE_PROC $CMDLINE_RUN"`, and
`dracut.usage.adoc` blesses the recipe explicitly. GRUB supports multiple `initrd`
arguments, so the addendum is simply appended.

So the injection is a cpio archive, not a busybox userland that unpacks the
distribution's initramfs and swaps device nodes underneath it.

If a hook script is needed — to perform a LUKS unlock before `dmsquash-live-root` — the
directory depends on the dracut version, and this is a genuine trap:
`/lib/dracut/hooks` for ≤102 (RHEL 9), `/var/lib/dracut/hooks` for ≥103 (Fedora 41–43),
with `/etc/dracut/hooks` only from 110. A hook dropped in the wrong one is silently
ignored. Hook scripts are **sourced**, so they must `return`, not `exit`.

There is a second trap inside the first, and the archive fell into it. On ≥102 the
`/lib/dracut/hooks` spelling still works, because dracut creates the real directory at
`/var/lib/dracut/hooks` and then symlinks the old path to it for compatibility — and
since `/lib` is itself a link to `usr/lib` on a merged-`/usr` host, that compatibility
link lands at `usr/lib/dracut/hooks`. So the old path is not a directory any more, and
a cpio **directory** entry at a symlink's path is a conflict the kernel resolves by
deleting the link: `do_name` calls `clean_path`, which unlinks before `init_mkdir`.
The archive declared `usr/lib/dracut/hooks` a directory, which replaced the link with
a fresh empty one holding only our own hook, so dracut's `hookdir=/lib/dracut/hooks`
could no longer see a single hook the distribution shipped — including
`31-parse-iso-scan.sh` and `parse-dmsquash-live.sh`. No root was found and the boot
ended in the emergency shell.

Measured on Linux 6.12.107 under qemu against a fixture laid out as ≥103 does it.
Without the archive, `/usr/lib/dracut/hooks` is a symlink and `/lib/dracut/hooks` lists
both `cmdline` and `pre-mount`; with it, the path became a real directory and `cmdline`
was gone. The hook now goes to `var/lib/dracut/hooks/initqueue/settled/`, which every dracut
makes as a real directory, and the ≤057 spelling is shipped as a *file* with no
directory entry above it — so on ≥102 it follows the distribution's symlink to the same
place, and on an initramfs with no dracut the kernel skips it and carries on.

### Nothing creates the thing inside the container, so provisioning does

The unlock gets you a block device. Every one of the three families then looks for a
POSIX filesystem on it, each wants something different, and **none of them creates
anything**. Read out of each one's source:

**casper** accepts any block device at `/dev/disk/by-label/writable`. There is no
parameter to change the label, so `writable` is the one everything else has to
accommodate.

What it then does with the filesystem is the part worth getting right, and it is not
what the label suggests. casper mounts the container at `/cow` and, in
`scripts/casper`, **moves everything at the root into `upper/`** before mounting
overlayfs:

```sh
if [ ! -d /cow/upper ]; then
    mkdir -p /cow/upper
    for cow_content in /cow/*
    do
        case "$cow_content" in
        /cow/lost+found|/cow/upper|/cow/log|/cow/crash|/cow/install-logs-*) continue ;;
        esac
        mv "$cow_content" /cow/upper
    done
fi
mkdir -p /cow/work
...
mount -t overlay -o "upperdir=/cow/upper,lowerdir=$mounts,workdir=/cow/work" "/cow" "$rootmnt"
```

The exclusion list does not cover `/overlayfs`, `/ovlwork` or `persistence.conf`. So a
container furnished without `upper/` loses all three on its **first** casper
persistence boot, and dracut and live-boot then find nothing — dracut silently, because
the generated menu passes `rd.live.overlay.nouserconfirmprompt=1`. Provisioning
therefore creates `upper/` and `work/` as well, which makes `[ ! -d /cow/upper ]` false
and stops the migration ever running. `tests/initramfs_sandbox.sh` replays that loop
verbatim against a freshly provisioned container and asserts the other families'
markers survive it.

This was missed first time round: an earlier revision of this document asserted casper
"uses the filesystem's root as the overlay", which is true only of casper from before
it moved to overlayfs, and the code was written to match the document.

**dracut.** `do_live_overlay()` in `90dmsquash-live/dmsquash-live-root.sh` mounts the
device from `rd.live.overlay=<dev>:<path>` and then requires `<path>` to exist already,
in one of two forms:

```sh
if [ -f /run/initramfs/overlayfs$pathspec -a -w /run/initramfs/overlayfs$pathspec ]; then
    ...                     # a writable regular file, loop-mounted
elif [ -d /run/initramfs/overlayfs$pathspec ] \
    && [ -d /run/initramfs/overlayfs$pathspec/../ovlwork ]; then
    ...                     # a directory, with a sibling ovlwork
```

If neither is there, `setup` stays unset and it prints *"Unable to find a persistent
overlay; using a temporary one. All root filesystem changes will be lost on
shutdown."* — the silent-looking failure this project passes
`rd.live.overlay.nouserconfirmprompt=1` to stop it merely prompting about.

The **directory** form is used here. The file form is a fixed-size dm-snapshot COW
device that stops accepting writes when it fills; a directory grows with the container
and needs no size decided at provisioning time. With the overlay at `/overlayfs`, the
`$pathspec/../ovlwork` test resolves to `/ovlwork`, so that name is dracut's choice and
not ours.

**live-boot** matches the filesystem label against `custom_overlay_label`, which
`components/0001-init-vars.sh` sets to `persistence` and `persistence-label=`
overrides — so the generated menu passes `persistence-label=writable`. It then needs a
readable `persistence.conf` (`persistence_list="persistence.conf"`, same file), or it
closes the overlay it just found: its own comment reads *"Close unused overlays (e.g.
due to missing $persistence_list)"*. `/ union` is its spelling for making the whole
root persistent. Its other defaults need no help: `PERSISTENCE_ENCRYPTION` defaults to
`none`, which is what permits an already-opened mapping, `PERSISTENCE_METHOD` to
`overlay`, and `PERSISTENCE_STORAGE` to `filesystem,file`.

So one ext4 labeled `writable`, holding `/overlayfs`, `/ovlwork`, `/upper`, `/work`
and `persistence.conf`, satisfies all three — two of those five being casper's and not
ours. `oubliette provision` creates it inside each
container immediately after formatting it, while the bounded loop device and the
detached header are both still to hand.

**This is why provisioning needs device-mapper.** A filesystem can only be written into
a LUKS container through the mapping, so "usable encrypted persistence" and
"provisioning needs device-mapper" are the same statement; there is no version of this
that avoids it. Provisioning establishes it *before* writing the partition table,
because the formatting happens at the very end and finding out then would mean a wiped
disk and nothing to show for it.

It checks by opening `/dev/mapper/control`, not by reading `/proc/devices`. The latter
is wrong in both directions: silent on an ordinary host where nothing has faulted the
module in yet, and affirmative inside a container on a device-mapper host, where it is
global kernel state and the container still cannot map anything. The node is also
required to be a character device, because a regular file at that path opens perfectly
and means device-mapper is broken rather than present.

### What the archive actually contains

Built by `oubliette-boot`'s `initramfs` module, written to
`/EFI/oubliette/oubliette.img` on the ESP, and named as a second `initrd` by every
persistence entry in the generated menu. Eight files:

| path | why |
|---|---|
| `/usr/lib/oubliette/oubliette-unlock` | the helper. Statically linked against musl, so it needs none of the distribution's libraries |
| `/usr/lib/oubliette/prompt.sh` | the passphrase prompt, shared by both hooks |
| `/etc/oubliette/boot.conf` | salt, KDF parameters, payload UUID. Public information; [ARCHITECTURE.md](ARCHITECTURE.md) says why |
| `/var/lib/dracut/hooks/initqueue/settled/00-oubliette.sh` | dracut's initqueue loop sources every `.sh` in its settled queue in name order, and `dmsquash-live-root` runs from that same queue, so `00-` puts the unlock ahead of it; see trap 2 above. The `var/lib` spelling because that is the real directory on ≥102 and `usr/lib/dracut/hooks` is the compatibility symlink to it; see the trap above |
| `/usr/lib/dracut/hooks/initqueue/settled/00-oubliette.sh` | the same hook where ≤057 looks for it, written as a file with no directory entry of its own |
| `/scripts/casper-premount/05oubliette` | casper's hook stage, before `find_cow_device` |
| `/scripts/live-premount/05oubliette` | live-boot's equivalent, the same file |
| `/conf/conf.d/oubliette` | rewrites initramfs-tools' `ORDER` at runtime, which is the only way the two hooks above ever run |

Six details that were measured rather than assumed, each of which costs a boot, or a
session's persistence, if got wrong:

- **`/usr/lib`, not `/lib`.** `/lib` is a symlink in a Fedora initramfs, and a cpio
  entry for a *directory* at a symlink's path is a conflict.
- **The archive must end four-byte aligned**, or the kernel reads the start of the next
  concatenated archive as padding and loses it — which, for a second initrd, means
  losing the distribution's own. It is padded to 512, as GNU cpio pads.
- **`ORDER` is rewritten at runtime, from the `ORDER` in the image.** An appended
  archive can replace a file the distribution shipped but cannot append to one, so a
  baked-in copy would silently drop whichever hooks that release has and ours does not.
  `/conf/conf.d/*` is sourced by `init` before the premount stage, which is where that
  rewrite happens.
- **Both hooks wait for the stick before they ask.** The helper finds it through
  `/dev/disk/by-uuid/<payload uuid>`, before it reads a passphrase, and neither hook
  runs after the distribution's own device wait: the dracut hook is a settled-queue job
  sourced on every pass, so it returns until the link is there, as `iso-scan` does for
  the image; the casper hook is first in the premount stage, which casper runs *before*
  its sixty-second loop for the live medium, so on a slow USB bus it used to run before
  udev had produced the link, the helper failed with "stick not found" three times, and
  the person was told persistence could not be unlocked. It now polls for the link,
  after a `udevadm settle`, bounded by `rootdelay=` (or its alias `roottimeout=`) from
  the kernel command line -- initramfs-tools' convention for how long to wait for a
  device, 30 seconds when absent -- and if the link never appears it says so on the
  console and exits 0 without prompting. `tests/initramfs_sandbox.sh` drives that with
  `rootdelay=2` and a link that arrives a second in.
- **A read-only mapping is not something either family can mount as it comes.** A
  `read-only` passphrase makes the helper map the volume read-only, by the role byte in
  its vault slot. casper's `setup_overlay` then runs `mount -t ext4 -o rw,noatime
  /dev/mapper/<name> /cow || panic`, with `rw` spelled out, and the boot ends in its
  panic shell; dracut's `do_live_overlay` mounts it read-only (util-linux falls back)
  and hands the directory to overlayfs as the upper layer, which the kernel refuses, and
  the boot ends in the emergency shell. So after a successful unlock both hooks read
  `/sys/block/dm-N/ro` for their mapping. The casper hook closes a read-only one, loop
  device and all, and says so -- unless live-boot's `persistence-read-only` is on the
  command line, since live-boot can use it then. The dracut hook writes
  `rd.live.overlay.readonly=1` to `/etc/cmdline.d/90-oubliette-readonly.conf`, which
  `getarg` reads afresh on every call, so `dmsquash-live-root` links the volume to
  `/run/overlayfs-r` and the generator builds `lowerdir=/run/overlayfs-r:/run/rootfsbase`
  under a RAM upper. See [DURESS.md](DURESS.md#the-read-only-passphrase).
- **The hooks prompt; the helper never does.** `oubliette-unlock` reads the passphrase
  from stdin and nothing else, so it never appears in `argv`, which is world-readable
  through `/proc`. The prompt asks plymouth first, when `plymouth --ping` says it is
  running: the persistence entries boot with `splash`, deliberately, and plymouth then
  owns the display -- console in graphics mode, keyboard in raw mode -- so a prompt
  written to `/dev/console` is drawn nowhere and a read from it gets nothing typed.
  `plymouth ask-for-password --prompt=` has plymouth draw the prompt and print the
  passphrase, which is how Debian's own cryptsetup askpass handles the same situation;
  the hooks' notices go to `plymouth display-message` for the same reason, and so does
  the first line of whatever the helper says on stderr, which is only ever a failure
  that is not the passphrase -- a wrong passphrase is silent. Without
  plymouth the prompt reads `/dev/console` rather than stdin, because a dracut
  initqueue hook runs inside `dracut-initqueue.service`, whose stdin is
  `StandardInput=null` and not the terminal the person is looking at.

Nothing in the archive branches on a duress passphrase. It is readable on the stick
without any passphrase at all, so anything there that treated one differently would
advertise the feature; the policy is the helper's, applied on `--open`. That is the
whole of the duress check at boot, on both families, and there is no second mechanism
to look for. A container has no LUKS header on the medium, so no distribution's own
cryptroot prompt ever asks for its passphrase; the `/lib/cryptsetup/askpass` diversion
this tree once carried -- Debian's hook point, which dracut never calls and which an
appended archive cannot divert, since it cannot move a file aside -- was installed by
nothing and has been removed. [DURESS.md](DURESS.md) has the history.

`tests/initramfs_archive.sh` hands the archive to GNU cpio, then unpacks it into a
chroot and runs the casper hook there with the absolute paths it will have at boot.

## Windows is the genuinely hard case

Here the virtual-block-device approach is not redundant, and the honest finding is that
the obvious alternative does not work.

**The mechanism, and why it is sound.** UEFI 2.10 §13.3.2 *requires* firmware to parse
El Torito and produce a logical `EFI_BLOCK_IO_PROTOCOL` device for each El Torito
volume, and §13.3.2.1 says a boot catalog entry with Platform ID `0xEF` is interpreted
as an EFI System Partition rather than loaded and jumped to. So a driver that publishes
`EFI_BLOCK_IO_PROTOCOL` over an ISO file gets the El Torito and FAT layering **from the
firmware**, provided it then calls `ConnectController()` — installing the protocol alone
does not trigger it. That the firmware really does produce the expected
`MEDIA_CDROM_DP` node is the part to verify on real machines rather than assume.

**Why `wimboot` is not a substitute.** wimboot does publish a virtual block device, but
its inputs are *files* — `bootmgfw.efi`, `BCD`, `boot.sdi`, `boot.wim` — and nothing in
it parses ISO9660. More fundamentally, its virtual disk lives only in boot services:
once WinPE calls `ExitBootServices` and loads its own storage stack, the device is gone,
so Windows Setup cannot reach `\sources\install.wim`. It boots WinPE; it does not boot a
Windows installer ISO. Tools that do get there rely on a Windows-side helper running
after the installer has started.

**So, two mechanisms, and neither is built yet.** Extract-to-partition would be the
default for Windows installer ISOs: it works with Secure Boot on and needs no driver
of ours. The virtual block device would be the optional path for people who want the
no-extraction experience and will enroll a key to get it. Nothing in the tree extracts
anything today: a Windows installer ISO is recognized by `SOURCES/INSTALL.WIM` and
gets the chainload recipe — `loopback` plus `chainloader (loop)/efi/boot/bootx64.efi`
— which boots WinPE and, for the reason just given, does not reach
`\sources\install.wim`.

**Rust is viable for the driver.** `uefi` 0.41 exposes
`uefi::boot::install_protocol_interface`, `connect_controller` and friends, and
`uefi_raw::protocol::block::BlockIoProtocol` is `#[repr(C)]` with public fields — so the
provider can be constructed directly. Both crates are MIT OR Apache-2.0. One thing to
get right: Rust's `*-unknown-uefi` targets emit PE subsystem `EFI_APPLICATION` (10), and
a resident driver must be subsystem `EFI_BOOT_SERVICE_DRIVER` (11), set with
`-C link-arg=/subsystem:efi_boot_service_driver`. Per UEFI 2.10 §7.4.5 the driver must
return `EFI_SUCCESS` to stay resident, and must not return an error after installing
protocol handlers.

Reads should be served from the ISO file's **extent map**, resolved once while a
`SimpleFileSystem` handle for the payload partition is still available, then satisfied
through the parent device's BlockIo at raw LBAs. `EFI_RAM_DISK_PROTOCOL` is the wrong
tool: it requires the whole image resident in RAM.

For the device path, do not reuse `MEDIA_RAM_DISK_DP` when the backing is not actually a
RAM range. OpenCorePkg's `OcAppleDiskImageLib` — BSD-licensed, and the closest
permissive precedent — deliberately builds a synthetic vendor/memmap/filepath path
instead.

## Secure Boot: what we will not do

There is a well-trodden way to make an unsigned bootloader work with Secure Boot
enabled, and this project rejects it. The technique is to locate
`EFI_SECURITY_ARCH_PROTOCOL` and `EFI_SECURITY2_ARCH_PROTOCOL` and **overwrite their
function pointers** — `FileAuthenticationState` and `FileAuthentication` — with an
implementation that returns success unconditionally. Everything then boots, including
anything an attacker substitutes. Variants of it reach the firmware through a
third-party shim plus an allow-all preloader, gate the next stage on an embedded hash
rather than a signature, ship a bootloader with no SBAT section so it cannot be
revoked, and ask the user to enroll a shared self-signed CA with a decades-long
lifetime.

This project will not do any of that. Disabling the platform's image authentication to
boot a stick is not "supporting Secure Boot", it is turning it off while leaving it
looking on, and a long-lived shared trust anchor is worse than no trust anchor because
it is indistinguishable from a legitimate one.

The constraint that forces the alternative: **an unsigned UEFI driver cannot be loaded
under Secure Boot by any legitimate route.** Firmware `LoadImage` enforces db/dbx and
returns `EFI_SECURITY_VIOLATION`; shim's MOK lists are consulted only by shim itself,
never by firmware `LoadImage`, and shim will not keep a driver resident anyway.

So the plan of record is **user-enrolled keys**, with `sbctl` (MIT, Morten Linderud):

```sh
sbctl status            # confirm Setup Mode, after clearing PK in firmware setup
sbctl create-keys
sbctl enroll-keys -m    # -m keeps the Microsoft UEFI CA in db
# reboot, enable Secure Boot in firmware setup
sbctl sign -s /path/to/oubliette-blockio.efi
```

`-m` is effectively mandatory on real hardware: without the Microsoft CA in `db`, signed
option ROMs and some firmware components stop validating, which can leave a machine
unbootable. The key is the user's own, lives only on their machine, and signs only what
they choose.

Three honest consequences. This is per-machine, which is awkward for a tool whose point
is portability. It requires firmware access and a willingness to clear the platform key.
And the fallback — "turn Secure Boot off for this stick" — is a legitimate choice we
will state plainly rather than engineer around.

The Linux path needs none of this: a signed distro shim and kernel from the ISO chain
normally, because we add no driver to that path.

## Legacy BIOS

Not worth building. Intel directed removal of the CSM by 2020 and 2020+ platforms ship
UEFI Class 3 with no legacy support at all. Syslinux MEMDISK, the BIOS analog of the
virtual block device, is RAM-only and explicitly loses the drive once Windows NT+ or
most Linux distros load protected-mode storage drivers.

The layout planner already supports an optional BIOS boot partition
(`legacy_bios = true`) so a plain GRUB BIOS path can be added for pre-2014 hardware
without repartitioning. INT 13h virtualization is out of scope.

### A trap in initramfs-tools: the hook directory is not globbed

Worth stating separately because it silently defeats the obvious implementation.
`run_scripts()`, in `/usr/share/initramfs-tools/scripts/functions`, is the whole of:

```sh
run_scripts() { initdir=${1}; [ ! -d "${initdir}" ] && return; shift
                . "${initdir}/ORDER"; }
```

Read out of a real Debian 13 initramfs rather than from documentation. The order of
execution comes entirely from the generated `ORDER` file, so the numeric prefix on a
hook's filename has no effect at runtime, and a hook present in the directory but
absent from `ORDER` **never runs** — with no warning. The symptom is that encrypted
persistence just does not appear.

Anything installing a hook into an existing initramfs must rewrite `ORDER` too, and
must do it by reading the `ORDER` already in the target image rather than from a
hardcoded list: its other entries differ between releases. Two routes sidestep it
where they fit — every file in `/conf/conf.d/` is sourced by `init`, and
`/conf/param.conf` is sourced after each boot script runs.

This does not apply to dracut, which does enable a stage by the presence of a file:
`dracut-pre-mount.service` carries `ConditionDirectoryNotEmpty=|` for each hook
directory, and `dracut-initqueue.service` runs whenever a `cmdline` hook called
`need_initqueue` — which `parse-dmsquash-live.sh` does, through `wait_for_dev`, on
every live boot.

## Resulting plan

| | mechanism | injection |
|---|---|---|
| Ubuntu/casper | `loopback` + `oubliette.iso=`; the archive's hook finds the image on the exFAT payload and hands casper `LIVEMEDIA` and `LIVEMEDIA_OFFSET`. The image must be stored in one run | the second `initrd`, on every casper entry |
| Fedora/dracut | `loopback` + `iso-scan/filename=` + `root=live:CDLABEL=` | none |
| Debian live-boot | `loopback` + `findiso=` | none |
| archiso | `loopback` + `img_dev=`/`img_loop=` | none |
| encrypted persistence, dracut | a settled initqueue job, sorted ahead of `dmsquash-live-root`, recovers the header from the vault and unlocks, then `rd.live.overlay=/dev/mapper/…`. Not `rd.luks.uuid=`: there is no LUKS2 header on the medium for it to find. **Needs `cryptsetup` and `losetup` already in the image's own initrd** — the addendum ships neither, and Fedora's initrd has neither -- AlmaLinux's and Rocky's have no `cryptsetup` either -- so there the helper reports that it cannot map the container and persistence stays unmounted | a second `initrd`, appended by the menu |
| encrypted persistence, casper | unlock before premount so the `writable` label appears, then `persistent` | the same second `initrd`: a `casper-premount` script **and a rewritten `ORDER`** |
| encrypted persistence, live-boot | `persistence` + `persistence-label=writable`, and a `persistence.conf` inside the container. **Needs `cryptsetup` and dm-crypt in the image's own initrd**, as dracut does: Kali's and grml's have both, and Debian's own live images have neither -- not even the dm-crypt module -- so there the helper reports that it cannot map the container | the same second `initrd`, as a `live-premount` script |
| Windows installer | **not built**: recognized, then chainloaded as WinPE, which cannot reach `\sources\install.wim` | n/a |
| Windows, no extraction | our own signed BlockIo driver, user-enrolled key | n/a |
| legacy BIOS | GRUB BIOS path only, optional | out of scope |

What this costs: no support for the long tail of images that need per-image quirks, and
no no-extraction Windows path without the user enrolling a key. What it buys: no
patched bootloader, no prebuilt binaries at all, no Secure Boot bypass, and an
injection story small enough to read in one sitting.

## Open questions

- Whether `EFI_RAM_DISK_PROTOCOL` exists on typical OEM firmware (optional in EDK2, not
  required by the spec). Only relevant if we ever want that path; enumerate
  `gEfiRamDiskProtocolGuid` on real machines to find out.
- Whether `sbctl sign`/`sbsign` cleanly handle a PE with subsystem 11, and whether EDK2
  treats a `Driver####` image on removable media as fixed or removable for verification
  policy.
- How a virtual block device can keep serving `\sources\install.wim` after
  `ExitBootServices`, and whether that requires a kernel-mode Windows driver (and
  therefore driver signing).
- Whether shim 15.8/16.x still refuses RSA-4096 certificates in MokList; the claim
  traces to a 2017 blog post and was not confirmed.

## Sources

Upstream code: dracut-ng 112 (`modules.d/90dmsquash-live/*`, `modules.d/90crypt/*`,
`modules.d/80base/dracut-lib.sh`, `modules.d/77dracut-systemd/*`, `man/*.adoc`,
`NEWS.md`); casper 26.10.1 (`scripts/casper`, `scripts/casper-helpers`,
`scripts/casper-premount/20iso_scan`); lorax (`src/pylorax/creator.py`); EDK2
(`MdeModulePkg/Universal/Disk/PartitionDxe/ElTorito.c`, `MdePkg/.../PartitionInfo.h`);
shim (`verify.c`, `mok.c`); iPXE (`interface/efi/efi_block.c`, `src/efiblock.c` of
wimboot); OpenCorePkg (`Library/OcAppleDiskImageLib/OcAppleDiskImageBlockIo.c`).

Existing multi-boot tools were read as a **behavioral reference only** — to work out
what the problem requires — and never as a source of code. See
[OPENNESS.md](OPENNESS.md).

Specifications: UEFI 2.10 §3.1.1, §3.5, §7.3.2, §7.4.1, §7.4.2, §7.4.5, §13.3.2,
§13.3.2.1, §13.9, §13.17, §13.18, §32.6.1.

Real media, parsed directly: `Fedora-Workstation-Live-43-1.6.x86_64.iso`,
`ubuntu-24.04.5.1-desktop-amd64.iso`, openSUSE Tumbleweed and Gentoo minimal live
images.
