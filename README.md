# multi-boot - Work in progress, currently not functional

A multi-boot USB tool with encrypted, multi-container persistence, a duress
passphrase, and portability of one encrypted workload across many x86_64 machines.

The tool is called **oubliette**: that is the crate prefix and the name of the binary.

> **Status: early, but it builds a bootable stick and has a graphical installer.**
>
> `oubliette provision` writes a GPT, a FAT32 ESP and an exFAT payload partition,
> fills the persistence region with CSPRNG output, creates LUKS2 containers and seals
> their headers into a vault that does not give away how many containers it holds —
> then builds GRUB from source with `grub-mkimage` and installs it with a generated
> menu that boots unmodified ISO images. All of that is verified against real
> `cryptsetup`, real loop devices, real `xorriso`-built ISOs and GRUB's own config
> parser.
>
> **It boots.** `tests/qemu_boot.sh` provisions a stick, boots it under OVMF — real
> UEFI firmware — and checks the whole chain: the firmware loads `BOOTX64.EFI`, GRUB
> loads our generated menu, locates the payload partition by filesystem UUID, finds
> the image, loopback-mounts it, and sources the ISO's *own* `loopback.cfg`. That last
> step is the one worth having, because the menu entry it prints comes from inside the
> image — which is what proves the hand-off worked.
>
> **Encrypted persistence unlocks at boot.** A container sealed into the vault has no
> LUKS2 header on the medium, so nothing a distribution ships can find it. The menu
> loads a second initrd — the kernel concatenates it, exactly as it does CPU microcode
> — carrying a statically linked `oubliette-unlock`, a passphrase prompt, and a hook
> for dracut, casper and live-boot. The image on the stick is not touched. Three wrong
> passphrases cost the session's persistence, not the session. Opening the container
> needs `cryptsetup` and dm-crypt in the image's own initramfs: Ubuntu's has them,
> Debian's and Fedora's own live images do not, and there persistence stays off.
>
> **There is an installer.** `image/build.sh` produces a bootable Debian live image
> that comes up into a graphical installer: pick operating systems, choose how each is
> encrypted, confirm, done.
>
> **No physical machine has booted one yet.** Everything is verified under emulated
> UEFI firmware, which is not the same thing.

## Getting started

**[docs/INSTALLING.md](docs/INSTALLING.md)** — build the installer, write it to a
stick, use it. Or drive the command-line tool directly.

**[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)** — read this before relying on any of
it. Several of the limits come from how USB flash storage works rather than from any
choice made here.

## The graphical installer

Something that behaves like balenaEtcher or Raspberry Pi Imager: pick operating
systems from a list or supply your own ISOs, choose how each one is encrypted, press
go.

| | |
|---|---|
| ![Choosing a disk: three devices listed with size and model, removable ones first](docs/screenshots/01-choose-disk.png) | ![Choosing operating systems: the catalog grouped by initramfs family, with filter chips](docs/screenshots/02-choose-systems.png) |
| **1. Pick the disk.** Removable first and smallest first, because the stick someone just plugged in is almost always both. Anything mounted is listed but refused, with the reason. | **2. Pick the systems.** All 72, grouped by family, filterable by what they are for. Each card carries its size, release date and how its digest is checked. |
| ![Encryption: per-system container choice, and the duress passphrase toggle](docs/screenshots/03-encryption.png) | ![Review: disk, downloads, images, containers and vault slots, with a type-to-confirm box](docs/screenshots/04-review.png) |
| **3. Choose the encryption.** Its own container, a shared one, or none — per system. The duress passphrase is here, with what it does spelled out before it can be turned on. | **4. Review, then confirm.** Every download with its SHA-256, every container with its size, role and vault slot. The device path has to be typed before anything is erased. |

These are real captures of the real interface, not mock-ups: the binary, the page, the
stylesheet and the catalog are exactly what ships, and the operating systems, sizes and
digest prefixes on screen come straight from
[`catalog.toml`](crates/oubliette-installer/catalog.toml). The only staged part is the
list of disks, which is three invented devices in a throwaway `/sys` — a real capture
would otherwise be a photograph of somebody's hardware. `scripts/screenshots.sh`
regenerates them, byte for byte, and says what it stages and why.

Per-OS encryption is a first-class choice — one container per operating system, so a
passphrase surrendered for one reveals nothing about the others — as is a single shared
container, or none.

The list is 72 systems, 523 MB to 8.7 GB, grouped by initramfs family and filterable by
what they are for. Ubuntu and its flavors, Linux Mint, Zorin, Trisquel, PureOS; Debian's
eight desktops, Kali Linux, Parrot OS, Tails, LMDE, Devuan, Refracta; Fedora Workstation
and eleven of its spins, AlmaLinux, Rocky and Nobara; Arch, Omarchy and CachyOS; and,
because a stick like this is mostly carried for the day something is broken, grml,
Clonezilla, GParted, Rescuezilla and CAINE.

Each is pinned to an exact version with the SHA-256 its publisher published, and
[`scripts/verify-catalog.py`](scripts/verify-catalog.py) re-checks every entry against
that publisher's own file rather than asking anyone to take the list on trust: 72 of 72
agreed the last time it ran. `crates/oubliette-installer/catalog.toml` is the list, and
it says in its own header where each digest came from, how an entry whose publisher
ships no SHA-256 would have to be marked and why none is today, and what is left out on
purpose.

It ships as a small bootable Linux image rather than as a native application, and the
reason is worth being plain about: every privileged operation here is a call to a
Linux-only tool (`cryptsetup`, `losetup`, `sgdisk`, `mkfs.exfat`, `blkid`). A Windows
installer is not a user-interface problem, it is a reimplementation of GPT, FAT32,
exFAT and LUKS2 container creation — comparable in size to everything else here, in
the one place where a bug destroys data silently. Shipping an image that already has
every tool gets the user the same result and keeps that code as one implementation.

The image is built from Debian, carries full device firmware so it finds drivers on
unfamiliar hardware, brings up ethernet or WiFi by itself, and renders its interface
with a kiosk browser drawing straight onto a KMS device — no X server, no desktop, and
a compositor only in reserve, for the GPUs whose drivers make that backend crash.
[image/README.md](image/README.md) explains what is in it and why, and what the one
non-free part is.

## How the encryption is put together

Three measured facts about LUKS2 shape the whole design. None of them were assumed;
the first and the third are checked by a test, and the second was measured against
`cryptsetup 2.7.0` — nothing here writes a LUKS2 token, so nothing here can test it.

**A LUKS2 header announces itself in cleartext.** `LUKS\xba\xbe` at offset 0,
`SKUL\xba\xbe` at offset 16384. A region holding N detached headers can be counted with
`grep`, so it offers no secrecy about how many containers exist.

**Token metadata is plaintext.** `cryptsetup token export --header H` returns the token
JSON with no passphrase at all. Duress policy stored in a token would be a labeled map
of which passphrase does what, readable by anyone holding the stick.

**Every keyslot unwraps the same volume key.** Two passphrases on one container cannot
open two different plaintexts, so multiple containers are structurally required.

So each container's detached header is sealed into a fixed-size slot of a **vault**:

```
persistence partition (no filesystem, uniformly random to an observer)
┌──────────────────────────┬────────────────────┬────────────────────┐
│ vault: N × 2 MiB slots   │ container 0        │ container 1        │
│ each either a sealed     │ LUKS2 ciphertext   │ LUKS2 ciphertext   │
│ header or random fill    │                    │                    │
└──────────────────────────┴────────────────────┴────────────────────┘
        the partition is exactly this long: the vault plus the containers,
        each rounded up to the alignment, and nothing after them

slot i = [ nonce, 24 B ][ tag, 32 B ][ XChaCha20 keystream ⊕ sealed plaintext ]
         keys: one Argon2id over the public vault salt, then HKDF per slot
         sealed plaintext: magic, version, role, header length, data extent, header
```

Unlocking probes every slot, decrypting each with a key derived from the typed
passphrase and looking for our own magic. A match yields the role, the LUKS2 header and
the extent it belongs to. Unused slots are indistinguishable from used ones without the
corresponding passphrase, so **the number of real containers is not observable** — only
the vault's capacity, which a fixed-size region of random bytes already implies.

The role is sealed in the slot rather than inside the volume, deliberately: a duress
passphrase has to be actionable *before* anything is mounted, or learning "you should
not have opened this" requires having already opened it.

Containers are bounded by a size-limited loop device, not by LUKS2. `luksFormat`
rejects both `--size` and `--device-size`, so a detached header's data segment is always
"whole device"; a container given only an offset would map to the end of the partition
and overwrite its neighbor. `losetup --offset --sizelimit` makes the kernel enforce the
bound, and leaves the header recording offset 0 with no length — so it carries no clue
about where the container lives.

## Duress

Four roles, and which one a passphrase has is sealed with it:

- `normal` — the real volume, read-write.
- `read-only` — the real volume, mapped read-only, for a machine you do not trust to
  write. A second passphrase for that volume, so it costs no space; the mapping is
  enforced by the kernel, not by cryptography. See [docs/DURESS.md](docs/DURESS.md).
- `decoy` — a volume with plausible, unimportant content. **Hand this passphrase over
  if you want to comply without destroying anything.**
- `duress` — opens the decoy *and* scrubs every other vault slot, which revokes the real
  volume's passphrase.

A duress unlock prints exactly what a normal unlock prints, and a failed unlock says
only "no volume opened with that passphrase" — distinguishing "wrong passphrase" from
"that slot was scrubbed" would let someone detect a wipe by trying the real passphrase
afterwards.

**Read [docs/DURESS.md](docs/DURESS.md) before relying on any of this.** In short: it
destroys key material, not ciphertext; it is useless against an adversary who imaged the
stick first; and on USB flash the overwrite may not destroy the old physical blocks at
all, because the flash translation layer is free to retain them and there is no portable
way to compel an erase. In some jurisdictions triggering it is itself an offense.

## How the booting works

No patched bootloader, no virtual CD-ROM driver, no rewriting of the distro's
initramfs. Modern Linux ISOs already support being booted from a file on a partition,
and say so in their own documentation — Ubuntu even ships `/boot/grub/loopback.cfg`
inside its ISO doing exactly that. So the generated menu `loopback`-mounts the image
and either hands control to the image's own config or sets the command line that
family documents:

| family | how | injection needed |
|---|---|---|
| Ubuntu / casper | `oubliette.iso=`: casper cannot read the exFAT payload, so a hook finds the image's offset on it and hands casper the partition and the offset | the second initrd, on every casper entry |
| Fedora / dracut | `iso-scan/filename=` + `root=live:CDLABEL=` | none |
| Debian live-boot | `findiso=` | none |
| archiso | `img_dev=` + `img_loop=` | none |

Two details that matter. The payload partition is found by **filesystem UUID**, not
device number, because the stick is a different device on every machine. And kernel
paths are **probed at boot** with `if [ -f ... ]` chains rather than recorded, because
they move between releases — Fedora's kernel went from `/isolinux/vmlinuz0` to
`/boot/x86_64/loader/linux`.

[docs/BOOT-CHAIN.md](docs/BOOT-CHAIN.md) has the evidence for every recipe, and the
Secure Boot position: user-enrolled keys via `sbctl`, never a bypass.

## What a user can verify

Everything here is built from source. Nothing executable is committed, and a CI step
rejects any committed `.efi`, `.exe`, `.so`, `.a`, `.bin`, `.img`, `.iso` or `.ko`, so
the policy cannot quietly lapse. The bootloader a user ends up with is compiled by
`grub-mkimage` during the install from the modules on the machine doing it. Test
fixtures needing binary input are generated at test time rather than committed. The
only binary files in the tree are the four screenshots above, which run nothing and
which `scripts/screenshots.sh` regenerates byte for byte.

The dependency graph is deliberately small enough to read — 78 third-party crates,
with the cryptography from RustCrypto and no C dependencies at all. The installer's
interface is HTML and CSS rendered by the image's own browser, and its HTTP server is
about 900 lines written here rather than taken from a crate, which is what keeps a
graphical installer from multiplying that graph several times over.

[docs/OPENNESS.md](docs/OPENNESS.md) records what is enforced mechanically and what is
still missing. The installer image is byte-for-byte reproducible from a given root
filesystem, and `scripts/check-reproducible.sh` builds it twice to prove it; pinning
the Debian package versions that root filesystem is made of is the part still
outstanding.

## Layout of the repository

| crate | what it does |
|---|---|
| `oubliette-vault` | the count-deniable header vault. No primitives implemented here; RustCrypto only |
| `oubliette-layout` | pure partition and container layout planning, no side effects |
| `oubliette-manifest` | the private recipe and the reduced public manifest, kept apart by construction |
| `oubliette-sys` | typed, recordable wrappers around `cryptsetup`, `sgdisk`, `losetup`, `mkfs` |
| `oubliette-cli` | the `oubliette` binary |
| `oubliette-iso` | ISO9660 probing and boot-recipe detection, written as an untrusted-input parser |
| `oubliette-boot` | generates the GRUB menu; every config validated by `grub-script-check` |
| `oubliette-unlock` | the static helper that runs inside a distro's initramfs, 509 KiB |
| `oubliette-catalog` | the installer's planner: OS catalog, per-OS encryption, space arithmetic |
| `oubliette-installer` | the graphical installer: a loopback web UI over the planner and provisioner |

`image/` builds the bootable installer image. `boot/` holds the initramfs hooks that
run inside a booted distribution. `tests/` holds the harnesses that need root.
`scripts/` holds the checks CI runs and the tools that maintain the catalog, the bill
of materials and the screenshots.

**On the name.** `oubliette` is a working name, and the crate prefix and the binary
are not the only places it appears: it is also the on-disk slot magic `OUBLSLOT` and
the vault's two HKDF labels — change either and every existing slot stops being
readable — the GRUB prefix `/EFI/oubliette`, the initramfs paths under
`/usr/lib/oubliette/`, and every `OUBLIETTE_*` environment variable the scripts and
tests read. Renaming it is a real change, which is why it has not been done lightly.

Documentation: [INSTALLING](docs/INSTALLING.md) to use it,
[THREAT-MODEL](docs/THREAT-MODEL.md) and [DURESS](docs/DURESS.md) for what it does and
does not protect, [ARCHITECTURE](docs/ARCHITECTURE.md) and
[BOOT-CHAIN](docs/BOOT-CHAIN.md) for how, [OPENNESS](docs/OPENNESS.md) for what is
auditable, and [SECURITY](SECURITY.md) for how to report a vulnerability.

## License

Apache-2.0. See [LICENSE](LICENSE).
