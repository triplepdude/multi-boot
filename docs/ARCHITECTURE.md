# Architecture

This describes what is built and why. Where a decision came from a measurement rather
than from reasoning, the measurement is given, because the measurements are the part
that would be expensive to rediscover.

Companion documents: [THREAT-MODEL.md](THREAT-MODEL.md) for what any of this protects
against, [DURESS.md](DURESS.md) for the duress passphrase specifically,
[OPENNESS.md](OPENNESS.md) for the dependency policy, and
[INSTALLING.md](INSTALLING.md) for using any of it.

## Constraints that shaped everything

The project has to satisfy four requirements at once, and they pull against each other:

1. **Multi-boot from unmodified ISO images.** Built: the generated menu
   `loopback`-mounts an image and either hands off to its own `loopback.cfg` or sets
   the command line its family documents. See [BOOT-CHAIN.md](BOOT-CHAIN.md).
2. **Encrypted persistence, more than one container.**
3. **A duress passphrase.**
4. **One encrypted workload that boots on many different x86_64 machines.**

Requirement 4 is the one that quietly constrains the rest. It rules out TPM-based
unlocking, because a TPM seals to one machine's measurements — so unlocking is by
passphrase or FIDO2 token only. It caps the Argon2id cost, because a container needing
1 GiB of RAM to unlock will not unlock on the 2 GiB machine you carry it to. And it
rules out anything that depends on host-specific state.

## Three measured facts about LUKS2

Everything in the container layer follows from these. All were measured against
`cryptsetup 2.7.0`, and the first and the third each have a test that fails if they stop
being true. The second is a measurement only: nothing here writes a LUKS2 token, so
there is nothing for a test to read back.

### A LUKS2 header announces itself in cleartext

```
offset     0:  4c 55 4b 53 ba be    "LUKS\xba\xbe"   primary header
offset 16384:  53 4b 55 4c ba be    "SKUL\xba\xbe"   secondary header
```

Both are plaintext at fixed offsets. A region holding N raw detached headers can
therefore be counted with `grep`, which means raw multi-header regions provide **zero**
secrecy about how many containers exist. `oubliette_vault::find_luks_magic` is this
adversary's tool, kept in the library so our own tests can run it against our own
output.

### LUKS2 token metadata is plaintext

```console
$ cryptsetup token import --token-id 0 --header H H <<< '{"type":"policy","keyslots":["0"],"policy":"duress-wipe"}'
$ cryptsetup token export --token-id 0 --header H H     # no passphrase asked for
{"type":"policy","keyslots":["0"],"policy":"duress-wipe"}
```

Tokens are the natural-looking place to record "this keyslot is the duress keyslot",
and they are unusable for it. Anyone holding the stick reads the policy. Duress policy
had to go somewhere an adversary cannot read.

### Every keyslot bound to the data segment unwraps the same volume key

Confirmed by extracting the volume key through two different passphrases on a two-slot
container and comparing digests: identical. So two such passphrases cannot open two
different plaintexts, and multiple containers are structurally required rather than a
stylistic choice.

Stated carefully, though, because "one key per container" is slightly too strong. LUKS2
permits multiple digests, multiple segments, and `--unbound` keyslots carrying an
independent key — `cryptsetup luksAddKey --unbound --key-size 512` works and `luksDump`
duly reports `(unbound)`. None of it helps here: every one of those structures is
recorded in the header's **unencrypted JSON**, so it hides nothing from anyone holding
the device. The conclusion stands; the reason is narrower than it first appears.

## The vault

A fixed-size region at the front of the persistence partition, holding `N` slots of
2 MiB. Every slot exists from provisioning onwards. A slot is either a sealed LUKS2
detached header or untouched CSPRNG fill, and the two are not distinguishable without
that slot's passphrase.

```
slot i on disk (2 MiB, uniformly random to an observer)
┌────────────────────┬──────────────────┬────────────────────────────────────┐
│ nonce, 24 B        │ tag, 32 B        │ XChaCha20 keystream ⊕ sealed       │
│ cleartext          │ cleartext        │ plaintext                          │
└────────────────────┴──────────────────┴────────────────────────────────────┘

sealed plaintext (recoverable only with this slot's passphrase)
┌──────────┬───┬────┬────┬────────┬──────────┬──────────┬─────────────┬──────────┐
│"OUBLSLOT"│ v │role│rsvd│ len u32│ offset u64│ length u64│ LUKS2 header│ random   │
│   8 B    │1 B│1 B │2 B │  4 B   │   8 B    │   8 B    │  len bytes  │ padding  │
└──────────┴───┴────┴────┴────────┴──────────┴──────────┴─────────────┴──────────┘
```

Key derivation, from a 32-byte **public** vault salt stored in the on-stick manifest.
The expensive step runs exactly once per attempt, however many slots exist:

```
master_key = Argon2id(passphrase, vault_salt, m, t, p)[..32]              once
slot_key_i = HKDF-SHA256(ikm = master_key, info = "oubliette:vault:slot" ‖ LE32(i))
```

One shared salt rather than one per slot, which is the structure Shufflecake (Catena et
al., ACM CCS 2023) uses and for the same reason. The obvious alternative — a separate
Argon2id key per slot — makes an unlock attempt cost N full KDF evaluations. Measured
against `cryptsetup`'s own default parameters that is roughly 2–2.7 s and 1 GiB per
evaluation, so eight slots is ~20 s, or 8 GiB if run concurrently. In an initramfs on a
2 GiB machine that is not merely slow, it does not work.

The security ratio is unchanged: an attacker testing one candidate passphrase also pays
one Argon2id plus N cheap checks. But the *absolute* cost affordable within a given
unlock budget rises by about N×, and probing no longer gets more expensive as slots are
added. Since the KDF cost **is** the count-deniability parameter, spending it once and
spending it heavily beats spreading it thinly — which is why the default is 256 MiB
rather than the 64 MiB the per-slot design had to settle for.

`Unlocker` holds the derived master key and every slot operation takes one, so the
per-slot-KDF mistake is not expressible in the API.

Rejecting a slot costs **no keystream at all**: the tag is checked first, and a slot
whose tag does not match is rejected before anything is decrypted. A slot that passes
the tag has its preamble decrypted and checked on its own — XChaCha20 is a stream
cipher, so that is 32 bytes rather than a 2 MiB pass — and only then its header, and
then only `header_len` bytes. Without that, probing would be O(slots × slot size) and a
32-slot vault would stream 64 MiB per attempt.

Two tests pin both properties: that total unlock cost does not grow with slot count, and
that a 64-slot probe costs less than twice what four full slot-body decryptions cost
**in the same build**. That second bound is relative on purpose. It was an absolute
5 ms, which held in release and failed in CI at 6.003 ms, so it is now measured against
full passes in whatever profile is running — which is the honest form of the claim, since a debug
build is several times slower than a release one and no fixed millisecond figure is true
of both.

Deriving each slot's key from one public salt also means the vault stores no per-slot
metadata at all — no salt table, no occupancy map, nothing whose size would betray how
many slots are in use. The salt has to be public: probing needs it before any secret is
known.

Unlocking probes every slot and looks for the `OUBLSLOT` magic. A hit yields the role,
the extent and the header. The honest claim is precisely this: **the number of real
containers is not observable; the vault's maximum capacity is.** A fixed-size region of
high-entropy bytes already implies the latter and we do not pretend otherwise.

### Why a stream cipher, and what the tag covers

Slots are encrypted with raw XChaCha20, not an AEAD, and the preamble carries a separate
32-byte HMAC-SHA256 tag verified before anything in the slot is decrypted.

This used to say no tag was needed, for two reasons that were both wrong where it
counted:

- **"A tag would make slots longer than their plaintext."** It does not. A slot is a
  fixed size chosen with room to spare, and the tag sits inside it between the nonce and
  the ciphertext. The slot arithmetic is unchanged.
- **"Integrity is already inherited: LUKS2 checksums its own metadata."** LUKS2
  checksums the LUKS2 header. The role byte and the data extent are *our* fields and
  nothing checksummed them — and a raw stream cipher makes every plaintext byte
  malleable by anyone holding the stick, with no key. `Normal` is 0 and `Duress` is 2,
  so flipping one bit at a fixed, published offset turned the owner's own slot into a
  duress slot: they would boot, type their real passphrase, and watch nothing happen
  while every other slot was scrubbed. A duress unlock is indistinguishable from a
  normal one by design, which is what made it silent.

The tag covers the nonce and the *encrypted* preamble — 56 bytes, encrypt-then-MAC,
under a key with its own HKDF label — and not the whole slot, and that is a cost decision
with a test behind it: over two megabytes it would be an HMAC per slot on every probe,
measured at 7.8 seconds for a 64-slot vault. The LUKS2 header is still left to LUKS2's
own checksums, which is where the original argument held — corrupting header bytes is a
denial of service indistinguishable from a failing stick, not a way to make the tool act.

A tag mismatch reads as "no match", exactly like a wrong passphrase and a scrubbed slot,
so it adds no signal an examiner could use.

Nonce reuse is the real hazard with a stream cipher: re-sealing a slot under the same
key and nonce would let an observer XOR two versions together and recover plaintext
structure. So a fresh random 24-byte nonce is drawn on **every** seal, and
`seal_slot` has no way to express "reuse the old nonce". The nonce is stored in the
clear at the head of the slot, which costs nothing: random bytes at the head of a slot
are exactly what an unused slot looks like.

### Two KDFs, doing different jobs

| | vault wrap KDF | LUKS2 keyslot KDF |
|---|---|---|
| evaluated | once per unlock attempt | once, after a slot is identified |
| default | 256 MiB, t=4 | 256 MiB, t=4 |
| protects | which slots are real, i.e. the container count | the volume key against offline brute force |

Both are capped by the same hard constraint, and it is a refusal rather than a slowdown.
Argon2's memory cost is stored and **required** at unlock: a machine that cannot
allocate it reports

```
Not enough available memory to open a keyslot.
```

and does not open the container. Confirmed by formatting a keyslot at 2 GiB and opening
it under `ulimit -v 524288`. For a stick whose purpose is booting on whatever machine is
in front of you, a high memory cost is a stick that will not open when it matters, so
256 MiB is a deliberate ceiling rather than a default nobody examined. `cryptsetup`'s
own default is 1 GiB, which is right for a fixed internal disk.

### Why the role is sealed in the slot

A duress passphrase must be actionable *before* anything is mounted. Putting the role
inside the encrypted volume — the obvious alternative once tokens were ruled out —
would mean learning "you should not have opened this" only by having already opened it.
The role is one byte in the sealed preamble, invisible without the passphrase, and
available the moment a slot is recovered.

## Container placement, and why the kernel enforces it

`luksFormat` rejects **both** `--size` and `--device-size`:

```console
$ cryptsetup luksFormat --header H --offset 131072 --size 65536 ... DATA
cryptsetup: Option --size is not allowed with luksFormat action.
$ cryptsetup luksFormat --header H --offset 131072 --device-size 100663296 ... DATA
cryptsetup: Option --device-size is not allowed with luksFormat action.
```

So with a detached header the data segment is always `length: (whole device)`. A
container placed at an offset inside a shared partition would map all the way to the end
of that partition — and a read-write mount would corrupt whatever came after it.

The fix is to bound the device instead of the container:

```sh
losetup --find --show --offset <extent.offset> --sizelimit <extent.length> /dev/sdX4
cryptsetup luksFormat --type luks2 --header <tmpfs>/h.hdr ... /dev/loopN
```

The kernel enforces the bound, and the header then records `offset: 0, length: (whole
device)` — **no location information at all**. That is strictly better than the
`--offset` approach it replaced: a harder bound and less metadata.

As defense in depth the extent is also sealed into the slot beside its header, because
`cryptsetup --test-passphrase` reads only the header and never the data device. A
passphrase that opens a header says nothing about which ciphertext that header is for.
Nothing in LUKS2 prevents a mismatch, so we prevent it.

## Partition layout

```
┌──────────┬───────────────┬──────────────────────┬────────────────────────────┐
│ 1  ESP   │ 2 BIOS boot   │ 3  payload (exFAT)   │ 4  persistence (raw)       │
│ FAT32    │ (optional)    │ ISOs + manifest      │ vault + LUKS2 containers   │
└──────────┴───────────────┴──────────────────────┴────────────────────────────┘
```

- **ESP first, and partition 1.** The arrangement firmware is least likely to mishandle.
  Pinned by a test rather than left to the order of pushes. FAT32 because that is what
  UEFI guarantees firmware can read on removable media.
- **exFAT payload.** ISO images routinely exceed FAT32's 4 GiB per-file limit, and exFAT
  is the one large-file filesystem Linux, Windows and macOS all read unaided.
- **Persistence is a raw partition, not a file in the payload filesystem.** A file
  would be friendlier to manage. But a filesystem records names and sizes, and
  `persistence.luks, 64 GiB` in a directory listing defeats the vault entirely. It also
  avoids needing an exFAT driver in every distro's initramfs, and lets us align
  containers to erase blocks. The costs — resizing means repartitioning, Windows sees an
  unknown partition — are real and accepted.
- **Typed "Linux filesystem data"** despite holding no filesystem. Microsoft basic data
  would make Windows offer to format it, and an accidental yes destroys the user's data.
  Looking odd to a forensic examiner is the smaller problem.
- **4 MiB alignment** throughout, covering the 2–4 MiB erase blocks common on flash.

Geometry is measured, not guessed. Usable LUKS2 keyslots scale with the keyslots area at
roughly one per 256 KiB:

| `--luks2-keyslots-size` | header footprint | usable keyslots |
|---|---|---|
| 512k | 544 KiB | 2 |
| 1024k | 1056 KiB | 4 |
| **1536k** | **1568 KiB** | **6** |
| 2048k | 2080 KiB | 8 |

Two is too cramped for a stick that wants a primary passphrase, a FIDO2 enrollment, a
recovery key and room to rotate any of them. 1536k gives six, for a 1568 KiB header in a
2 MiB slot with room for padding. Eight slots is a 16 MiB vault — the whole question is
cheap.

## The uniform-random fill

A LUKS2 data area already looks random. *Unallocated* space does not. So for the vault's
count-deniability to mean anything, provisioning overwrites the **entire** persistence
partition with CSPRNG output: every vault slot that holds no sealed header, and every
byte of every container region, before any container exists.

This is the slow step: a full write pass, which on USB 2 is tens of minutes for a large
stick. `oubliette plan` states the estimate up front, because a silent half-hour looks
like a hang. `--no-random-fill` exists and prints, every time, that the stick's
count-deniability does not hold.

Ordering matters and is asserted: the fill happens before the vault is written, or it
would erase it. And because a LUKS2 container with a detached header writes *nothing* to
its data device at format time, each container's ciphertext region stays exactly as the
fill left it — uniformly random, and indistinguishable from the random fill in the
unused vault slots and from a neighboring container's ciphertext. (Not from "slack":
`oubliette-layout` sizes persistence to exactly the vault plus the containers, so there
is no leftover region, and `Layout::persistence_slack` is always zero. What a container
sits next to is another container, or the vault.) That property is free, but only if the
fill comes first.

## Two manifests, kept apart by construction

A single manifest describing the stick, written to the stick, would undo the vault. A
readable file saying `name = "real", slot = 5, role = "duress"` hands over a labeled map
of exactly what the vault hides, with no passphrase required — worse than the plaintext
token we already rejected, because it names the slots.

- **`Recipe`** is private and stays with the operator: container names, sizes, slot
  assignments, roles. This is what makes a stick reproducible.
- **`PublicManifest`** goes on the stick and carries only what is already observable
  without it — the vault salt and KDF parameters, which are required to attempt an
  unlock at all; the geometry, which is in the partition table; and the ISO catalog,
  whose files are sitting right there.

`Recipe::public_manifest` is the only path between them and copies each field
explicitly, so a newly added private field has nowhere to leak to. A test asserts it
against the serialized bytes, including that no container *size* appears — sizes alone
would reveal how persistence is divided.

Publishing `vault_slots` is deliberate: it states capacity, which a 16 MiB region of
random bytes already implies, and says nothing about occupancy.

## Getting the unlock into someone else's initramfs

A container's LUKS2 header is in the vault, not on the medium, so `rd.luks.uuid=` has
nothing to find and no distribution's own initramfs can unlock one. Something has to
recover the header first, which raises the question of how a binary gets *into* an
initramfs built by a distribution we are not running.

Three approaches were rejected before the fourth. Rebuilding the initramfs means
running the distribution's tooling, which means running the distribution. Injecting
into the ISO means rewriting an ISO9660 directory record to point at an appended region
— exactly the machinery this project set out to avoid. Patching GRUB means shipping a
bootloader binary nobody can reproduce.

The fourth is already a supported kernel feature. `initrd` in GRUB takes more than one
file, and the kernel unpacks each concatenated cpio archive in turn, with a later
entry at the same path replacing an earlier one. That is how every distribution ships
CPU microcode. So the menu loads the distribution's initrd and then a 523 KiB archive
of ours from the ESP (measured; almost all of it the statically linked helper), and the image on the payload partition is never touched — it
stays a byte-for-byte copy of what its publisher signed, which is also what lets
`hashsum` verify it on the stick.

What goes in the archive, and the four details that cost a boot if got wrong, are in
[BOOT-CHAIN.md](BOOT-CHAIN.md#what-the-archive-actually-contains). Two consequences
belong here, because they are design decisions rather than mechanism:

- **The archive is written by a deterministic cpio writer of our own**, not by GNU
  cpio. GNU cpio stamps each entry with the source file's mtime and the inode numbers
  the filesystem handed out, so two runs over the same tree differ — and the rest of
  this project is reproducible and measured to be.
- **A persistence entry refuses to boot when the archive is absent.** The friendlier
  behavior would be to boot anyway, and it is the wrong one: `dmsquash-live` swallows a
  failed overlay mount with `|| :` and falls back to an overlay in RAM, and
  `rd.live.overlay.nouserconfirmprompt=1` means it does not even ask. The session then
  looks exactly like working persistence until the next boot throws the work away.
- **Provisioning requires device-mapper**, and says so before it writes anything. Each
  container needs a filesystem created *inside* it — none of the three initramfs
  families will make one, and each looks for something different in the same place —
  and a filesystem can only be written into a LUKS container through the mapping. So
  "usable encrypted persistence" and "provisioning needs device-mapper" are one
  statement rather than a choice. The check runs before the partition table is written,
  because the formatting is the last step and failing then would leave a wiped disk and
  nothing else. It opens `/dev/mapper/control` rather than reading `/proc/devices`: the
  latter is wrong in both directions — silent on an ordinary host where the module has
  simply not autoloaded yet, and affirmative inside a container on a dm-using host,
  where it is global kernel state and the container still cannot map anything. Every
  external program provisioning *depends on* is checked in the same pre-flight —
  `partx` excepted, since it is run best-effort and a host without it still
  provisions — for the same reason: `mkfs.ext4`, `mount` and `umount` are reached
  only after the fill.
  [BOOT-CHAIN.md](BOOT-CHAIN.md#nothing-creates-the-thing-inside-the-container-so-provisioning-does)
  has what each family needs and where that was read from.

  It costs nothing in deniability and gains something. The filesystem is written
  *through* the mapping, so what lands on the medium is ciphertext, which is
  indistinguishable from the CSPRNG fill around it exactly as the container's later
  contents are. And a decoy container is more plausible with a filesystem in it than
  without: one that opens onto unformatted bytes is not a volume anyone was using.

## Everything privileged goes through one trait

`oubliette_sys::Runner` has two implementations: `Live` executes, `DryRun` records. That buys
a dry run which is the same code with the side effects removed rather than a second
implementation left to drift, and it makes "did we pass `--sizelimit`?" a unit test
instead of something discovered by losing a container.

Passphrases reach commands on stdin, every one of them. A container with a second
passphrase gets two headers formatted from one volume key, and the key -- drawn by the
tool, since `--volume-key-file` takes a path -- is written to the same RAM-backed
scratch as the detached headers and scrubbed with them once the second header is made.
`Invocation` has no variant for a passphrase
argument — the mistake is unrepresentable rather than discouraged — and `Secret`'s
`Debug` impl redacts, so panic messages and test failures leak nothing.

Decrypted headers must exist as files, because `cryptsetup --header` takes a path. They
go to `/run` or `/dev/shm`, 0600, zeroed before unlink, and the tool says so plainly when
it has had to fall back to disk. On a journaling disk filesystem the scrub is not
reliable, and the honest fix is to not be there.

## What testing found that reasoning did not

Recorded because it is the argument for the integration tests existing at all.

- **`sgdisk` has no byte suffix.** Only `K`, `M`, `G`, `T`, `P`; a bare number is a
  sector count. Byte values with a `B` suffix were silently read as sectors, putting a
  4 MiB offset at sector 4194304 and failing on a 1 GiB device with "could not create
  partition 1". The unit tests asserted the same wrong format and therefore agreed with
  it. Only the end-to-end test caught it. `create_partition` now converts against the
  device's real logical sector size and refuses a non-integral boundary.
- **Writing a GPT does not create `/dev/sdb1`.** The kernel holds the old table until
  told; `sgdisk` says so on every run. Provisioning had no reread step, so it wrote a
  good table and failed at the first `mkfs` with "No such file or directory" — which
  reads like a planner bug. It now tells the kernel the partitions itself with `partx`
  and polls sysfs for the nodes with a timeout naming which is missing. It asked udev to
  settle for a while too, and so did the `partprobe` it ran before that, with no
  timeout of its own: both waited on a queue that provisioning's own lock on the disk
  keeps from draining, and every run spent two minutes there.
- **`--test-passphrase` does not bind a header to its data.** An early test asserted
  that a header from one slot would refuse another slot's data file. It failed, and the
  test was wrong: `cryptsetup` reads only the header. That is why the extent is sealed
  beside it.
- **A scratch tag of `..` escaped the scratch directory.** Namespacing scratch dirs
  needed a tag sanitizer; allowing `.` for ordinary names let `..` through a character
  filter untouched. `.` is now excluded outright, removing the class of problem rather
  than special-casing its two spellings.

## What is not built

Stated plainly, because an architecture document that describes intentions as though
they were code is worse than no document.

- **No physical machine has booted a provisioned stick.** The whole chain is verified
  under OVMF, which is real UEFI firmware but not real hardware: no option ROMs, one
  well-behaved AHCI controller, and a GPU that always has a driver.
- **FIDO2 enrollment does not exist.** The design calls for it — a token's unlock key
  mixes in no host identifier, so unlike a TPM it does not bind the stick to one
  machine — but nothing is implemented.
- **No catalog signing key has been published.** The mechanism exists and is tested:
  detached Ed25519 signatures, verified before the catalog is parsed, failing closed
  on an empty trust list. What does not exist yet is a published key, so
  `TRUSTED_CATALOG_KEYS` is empty and a supplied catalog is refused unless the user
  pins a key or accepts the risk explicitly. That is a release step, not a code gap.
- **Package versions in the image are not pinned.** The image itself is byte-for-byte
  reproducible from a given root filesystem, and `scripts/check-reproducible.sh`
  measures it, but the root filesystem depends on what Debian's archive serves that
  day. `OUBLIETTE_MIRROR` can point at a snapshot.debian.org timestamp; it is not the
  default. [OPENNESS.md](OPENNESS.md) says what is and is not true.
- **Legacy BIOS is out of scope**, and so is a Secure Boot bypass. Both are decisions
  rather than omissions; [BOOT-CHAIN.md](BOOT-CHAIN.md) argues each.
