# The duress passphrase

Read [THREAT-MODEL.md](THREAT-MODEL.md) alongside this. This document explains what the
feature does and how it is built; that one explains the limits, which are substantial
and in places come from the storage medium rather than from the design.

## Four roles, not two

A duress feature that is just "a second passphrase that wipes" answers one question
badly. There are really two different situations, and they want different answers:

| role | what happens | when you would use it |
|---|---|---|
| `normal` | opens the real volume, read-write | ordinary use |
| `read-only` | opens the real volume, mapped read-only. A second passphrase for it, not a volume of its own. | a machine you do not trust to write |
| `decoy` | opens a plausible, unimportant volume. **Destroys nothing.** | you want to comply and keep your data |
| `duress` | opens the decoy **and** scrubs every other vault slot | you want the real volume's key gone |

The distinction between `decoy` and `duress` is the useful part. If what you want is to
satisfy someone looking over your shoulder, hand over the **decoy** passphrase: a volume
opens, it has plausible content, and nothing is destroyed — so if you were wrong about
needing it, you have lost nothing. Reach for `duress` only when you actually want the
key material gone, and only having read what that does and does not accomplish.

The research consensus is blunt about which of these has a real argument behind it: a
decoy that opens instead is the only mechanism in this family with a genuine security
case. Key destruction is a fallback with serious caveats, not the headline feature.

## How it works

### The role is sealed with the key, not stored on the stick

A duress passphrase must be actionable **before anything is mounted**. If the policy
lived inside the encrypted volume, learning "you should not have opened this" would
require having already opened it.

LUKS2 tokens are the natural-looking place and they are unusable:
`cryptsetup token export --header H` returns the token JSON **with no passphrase**. A
policy stored there is a labeled map of which passphrase is the duress one, readable by
anyone holding the stick. Confirmed by experiment, not assumed.

So the role is one byte in the sealed slot preamble, inside the encrypted vault slot. An
adversary cannot read it without the passphrase; the person who typed the passphrase
gets it the moment the slot is recovered, before any mount.

Which means whoever *holds* a passphrase can read its byte too, with
`oubliette-unlock --print-role` or the vault crate, and two of the four roles must not
say what they are to that reader:

- **A decoy is sealed as `normal`.** Its passphrase is the one you hand over, and a slot
  that said `decoy` would tell its new holder that a real volume exists, which is the
  one thing a decoy is for hiding. Nothing at unlock time treats a decoy differently
  from a normal volume, so nothing is lost. Sticks provisioned before this change carry
  a `decoy` byte until they are provisioned again.
- **A duress unlock re-seals the slot it keeps as `normal`**, in the same write as the
  scrub. Before the duress passphrase is used its slot says `duress` -- the helper has
  to know -- but afterwards it is an ordinary passphrase for the decoy's volume, so
  whoever is given it later cannot read back that a wipe was triggered.

**What a decoy does not hide: that it is not alone.** The role byte is not the only thing
the decoy's holder can read. The persistence partition is sized to exactly the vault and
the containers in it, placed one after another, and its size is in the partition table.
Whoever opens the decoy knows its size and where it sits; subtracting the vault and the
decoy from the partition leaves the size of everything else, and the decoy's offset says
how much of that comes before it. With the starter recipe on a 64 GiB stick that is a
20 GiB partition holding a 16 MiB vault and a 4 GiB decoy that starts 16 GiB in. So
handing over the decoy keeps the real volume's contents and passphrase from them, not the
fact that there is more on the stick. A layout that gave persistence the rest of the
stick, filled it with random bytes and put the decoy first would close this; this one
does not, and [THREAT-MODEL.md](THREAT-MODEL.md) says so too.

### What a duress unlock does, in order

1. Derive the master key (one Argon2id evaluation) and probe every slot with
   `probe_all`, so the work done does not depend on which slot matched.
2. The matched slot's role is `Duress`.
3. **Scrub first.** Every slot except the one about to open is overwritten with CSPRNG
   output, and the vault is written back. This happens *before* the volume opens, so if
   the process is interrupted the moment something appears on screen, the revocation has
   already landed.
4. Open the decoy volume exactly as a normal unlock would.
5. Print exactly what a normal unlock prints.

Step 5 is not cosmetic. In the one real prosecution arising from a duress wipe, the wipe
was **observable** — court filings describe the screen going blank and the phone
appearing to restart — and that observability is part of what was charged. A duress
unlock here produces the same output as any other: a mapper path on stdout, nothing
else.

For the same reason, a failed unlock reports only:

```
no volume opened with that passphrase
```

It does not distinguish "wrong passphrase" from "that slot was scrubbed". If it did,
anyone could detect that a duress wipe had happened by trying the real passphrase
afterwards, which would defeat the whole point.

### Why scrubbing a whole slot rather than being clever

A LUKS2 header can be made unopenable by destroying far less than all of it — the
cryptographic minimum is the per-keyslot Argon2 salt, 88 bytes per keyslot, in **both**
metadata copies. That last part is the trap: overwriting only the primary 4096-byte
binary header leaves the container openable, because `cryptsetup` transparently falls
back to the secondary copy at offset 16384.

`scrub_slot` overwrites the entire 2 MiB slot with CSPRNG output, which covers both
metadata copies, every keyslot, and the padding, with no cleverness to get wrong. It is
also the only option consistent with the vault's appearance: a slot must look like
random fill afterwards, not like a partially-destroyed header.

### On reporting the scrub

The scrub's write is `fsync`'d, and whether that succeeded is returned on the unlock
outcome as `scrub_durable`. It is deliberately **not printed**, and the tension is worth
stating rather than glossing.

A failed scrub means the duress passphrase did not do its job, which is exactly the sort
of thing a user should be told. But a duress unlock that prints something a normal unlock
does not announces the feature to whoever is standing there — and a user under coercion
cannot act on the information anyway. So the caller gets it programmatically and the CLI
stays silent. A failed write is recorded, not propagated as an error, for the same
reason: aborting would change the observable behavior.

And note what a successful acknowledgment does **not** mean. It means the kernel
accepted the writes. On USB flash it does not mean the previous bytes are gone — the
flash translation layer writes out of place and may retain them, which is the limitation
no host-side code can fix.

**What the output does not hide: the write itself.** The screen is the same, and the
work done before the write is the same, but only a duress unlock writes anything: the
whole 16 MiB vault, `fsync`'d, before the volume opens. On a slow stick that is a pause
a normal or decoy unlock never has, and a stick with an activity light shows it, as does
anything recording the device's I/O. Someone who has watched the same stick open with
the same passphrase before, or who knows what to look for, can tell. Making every unlock
write the vault back would close that, at the cost of a 16 MiB write on every boot and
an unlock that fails, or behaves differently, on a write-protected stick; this does not
do it.

### How one volume has two passphrases

A duress passphrase is not a volume. It is a second passphrase for the decoy, and that
is what makes it work: what opens under coercion has to be the plausible content you put
there, not a region nobody prepared. A `read-only` passphrase works the same way, for
whichever volume it names — see below.

So a duress entry in the recipe has no size and names the container it opens:

```toml
[[container]]
name = "panic"
bytes = 0
slot = 7
role = "duress"
opens = "cover"
```

Provisioning draws the decoy's volume key itself and formats **two headers** from it with
`cryptsetup luksFormat --volume-key-file`: one for the decoy's passphrase, one for the
duress passphrase. Both wrap the same volume key, so both passphrases open the same
volume and read the same bytes, and each vault slot seals the header made for its own
passphrase.

Each is an ordinary fresh header: one keyslot, keyslot 0, epoch 3 — exactly what a
volume with a single passphrase dumps as. That is the point. It used to be done by
adding a second keyslot to the decoy's header and then splitting it into two copies,
each with the other's keyslot killed, and the copies gave it away: both at epoch 5,
against a lone volume's 3, and the duress copy holding its passphrase in keyslot 1.
Anybody given either passphrase could recover its header and read in `cryptsetup
luksDump` that a second passphrase existed. Measured against cryptsetup 2.7.0; the
interop tests in `oubliette-sys` and the end-to-end suite check the shape of every
header now.

### The read-only passphrase

`read-only` is the same mechanism pointed the other way: a second passphrase for a
volume you *do* care about, which maps it read-only. Declared the same way, and like a
duress entry it has no size and costs nothing on the stick:

```toml
[[container]]
name = "view"
bytes = 0
slot = 2
role = "read-only"
opens = "work"
```

The vault slot records the role, so the helper and `oubliette unlock` map the container
read-only without being asked to — the same byte, read at the same moment, as the one
that makes a duress passphrase scrub. The header is split exactly as above, so the
read-only copy names only the read-only passphrase and the read-write copy only the
read-write one.

**At the boot prompt** a read-only passphrase does not give a read-only persistent
session on every family, because the live scripts were not written for a read-only
overlay device. casper's `setup_overlay` mounts the persistence device on `/cow` with
`rw` spelled out and panics when that fails, so the casper hook closes a read-only
mapping — loop device included — tells you this system needs a writable volume, and
lets the session boot on a RAM overlay. dracut has a mode for it: the dracut hook
writes `rd.live.overlay.readonly=1` into `/etc/cmdline.d`, and `dmsquash-live-root`
then uses the volume as a read-only lower layer under a RAM upper, so the session sees
everything saved so far and writes nothing back. On a running system, `oubliette
unlock` with the read-only passphrase maps the volume read-only and you mount it as you
like.

**What this does and does not protect.** The read-only mapping is enforced by the
kernel: nothing that goes through it can write, so a machine that would mount the
filesystem and quietly replay a journal, run a repair, or update access times cannot. It
is not a cryptographic restriction. Both headers unwrap the same volume key, so
somebody holding the read-only passphrase who runs `cryptsetup` themselves can map the
same volume read-write. It protects your data from software you do not trust to behave,
not from a person you do not trust at all. If that is the threat, do not put the volume
in front of them.

This role used to be documented in four places and implemented in none of them: a
`read-only` entry could not name a volume, so it was provisioned as an ordinary
container with an extent of its own, an empty filesystem, and a passphrase that opened
that rather than your data. Validation now refuses a `read-only` entry that does not say
what it opens.

### What survives a duress unlock

Only the duress slot itself. That means the decoy's *own* passphrase is revoked too —
after a duress unlock, the decoy opens with the duress passphrase and nothing else. This
is deliberate: scrubbing everything but the slot that opened is the most conservative
rule, revokes the most, and avoids a subtle extent-comparison rule that could get the
decoy wrong. A test asserts it, so it cannot drift silently.

The slot that survives is re-sealed as `normal` (see "The role is sealed with the key"
above), so typing the duress passphrase again opens the decoy and scrubs nothing.

## What it does not do

The detail is in [THREAT-MODEL.md](THREAT-MODEL.md). The four that matter most:

1. **It does not destroy ciphertext**, only the means of decrypting it.
2. **On USB flash the overwrite may not destroy the old copy.** The flash translation
   layer writes out of place; Wei et al. measured 0.57–84.9% retention after
   region-scoped overwrites on USB drives. `cryptsetup` itself downgrades its keyslot
   wipe to a single random pass on non-rotational media. This project claims only to
   *attempt* an overwrite and to record whether the writes were acknowledged — the most
   a host can honestly know. See "On reporting the scrub" below for why that is
   recorded rather than printed.
3. **It is useless against an adversary who imaged the stick first.** They hold the
   original vault and the real passphrase still opens their copy. A header backup
   defeats it just as completely.
4. **It may be a criminal offense.** Both refusing disclosure (UK RIPA §53) and
   destroying evidence to prevent seizure (18 U.S.C. §2232, charged in 2025 over exactly
   this feature on a phone) are live risks.

## Prior art, and why this is built differently

**Kali's nuke password** is the best-known Linux implementation, and the one this
design borrows its hook point from, so it is worth setting out properly.

It began as a C patch to cryptsetup 1.6.1 adding a `luksAddNuke` action. Upstream
rejected it — Kali's own bug 0005373 records the maintainer attempting the merge and
receiving "a clear rejection" — and Kali stopped shipping it in 2019.3. What replaced
it is `cryptsetup-nuke-password`: a POSIX shell wrapper that **diverts
`/lib/cryptsetup/askpass`**, compares the typed string against a hash in
`/etc/cryptsetup-nuke-password/password_hash`, and on a match runs
`cryptsetup --batch-mode erase "$CRYPTTAB_SOURCE"`.

**The hook point is the good idea, and it has nothing to hook here.** Where a
distribution's own initramfs asks for a LUKS passphrase, wrapping the prompt works
without patching cryptsetup and without a custom initramfs, and this tree carried such
a wrapper for a time: a diversion of `/lib/cryptsetup/askpass` that handed every
passphrase typed there to `oubliette-unlock --execute-duress`. It is gone, for two
reasons that compound. The hook point is Debian's, not everyone's:
`/lib/cryptsetup/askpass` is the prompt helper that `cryptsetup-initramfs`'s cryptroot
scripts call, inside an initramfs built by initramfs-tools, and dracut never calls
`/lib/cryptsetup/askpass` — its crypt module prompts through `systemd-ask-password` and
cryptsetup's own tty prompt, and the word appears in none of the modules dracut 060
ships. And on either family that prompt never asks for a oubliette passphrase at all: a
container has no LUKS header on the medium, so no `crypttab` can name it and no
cryptroot prompt is ever raised for it. The one prompt that takes the passphrase is
this project's own, `boot/initramfs/prompt.sh`, and what runs behind it is the helper.
So nothing installed the diversion — the archive `boot-install` appends to a
distribution's initrd cannot move a file aside, the dracut module had nothing to divert,
and the installer image carried a copy at a path nothing called — and the check it was
credited with is the helper's own: `oubliette-unlock --open`, which both hooks call
through `prompt.sh`, applies the policy before it maps anything. That is also what makes
Fedora's live initrd workable at all, since it ships no `cryptsetup` binary — only
`libcryptsetup.so.12` and `systemd-cryptsetup` — and probing the vault and scrubbing it
need none.

**Four places the Kali design leaks, and what is done differently here.** These are not
criticisms of the people who wrote it — it is a pragmatic tool built after upstream
said no — but they are the reasons this is not a copy:

| | Kali | here |
|---|---|---|
| Passphrase check | sha512crypt at glibc's default **5000 rounds** | Argon2id, 256 MiB, as costly as a real unlock |
| Does a duress passphrase exist? | `password_hash` sits in cleartext in the **unencrypted initramfs on /boot**, so its presence advertises the feature | no marker anywhere; the role is a byte sealed inside an encrypted vault slot |
| What is destroyed | `cryptsetup erase` — keyslots only, and its man page notes a header backup defeats it | the whole 2 MiB slot, covering **both** LUKS2 metadata copies |
| What the coercer sees | a volume fails to open | a decoy opens, indistinguishable from a normal unlock |

The first two compound: sha512crypt at 5000 rounds is orders of magnitude cheaper than
Argon2id, so an adversary who images the stick can brute-force the nuke password
offline — and once they have it, the hash file tells them it *was* a nuke password.

The third matters more than it looks. Overwriting only a LUKS2 header's primary 4096
bytes leaves the container openable, because cryptsetup transparently falls back to the
secondary copy at offset 16384. Scrubbing the whole slot avoids needing to be clever
about which 88 bytes per keyslot are cryptographically load-bearing.

**What this does not improve on, and cannot.** Kali's fundamental limitation is the
medium, and it is ours too: on flash, the overwrite may not destroy the old blocks.
`cryptsetup` itself silently degrades its keyslot wipe from the 40-pass
`CRYPT_WIPE_SPECIAL` pattern to a **single** random pass on any non-rotational device,
which is correct — more passes on flash achieve nothing — but means the thorough
sounding wipe is not what runs on a USB stick.

**Upstream cryptsetup has a written, reasoned refusal** to add either a nuke option
(FAQ §5.21) or plausible-deniability support (§5.18). Those arguments are correct about
LUKS2 used directly, and they are the reason the headers here are sealed inside an
encrypted vault rather than written to disk as headers. The vault supplies what LUKS2
deliberately does not.

**Shufflecake** (ACM CCS 2023, ETH Zurich / Kudelski) is the reference construction for
this family, and this design follows its shape: a fixed-size array of slots,
indistinguishable from random, with one shared KDF salt so that probing costs one
expensive derivation rather than N. It is GPLv2+, so it is a design reference here, not
a dependency.

**GrapheneOS** ships the most honestly-described duress feature in current use, and its
caveats were worth copying in spirit: it says plainly that the wipe is irreversible,
cannot be interrupted, and does not fire from every prompt.

**VeraCrypt hidden volumes** are the closest thing to a deniable precedent, and
`cryptsetup` can *open* them (`--type tcrypt --tcrypt-hidden`) but cannot create them —
there is no `tcryptFormat`. So reusing VeraCrypt's format was not an option without
depending on VeraCrypt itself.

## Choosing passphrases

- The decoy volume — which both the decoy passphrase and the duress passphrase open,
  since a duress entry has no volume of its own — should have **genuinely plausible
  content**. A volume
  containing nothing, or obviously synthetic files, is worse than no decoy — the
  cryptsetup FAQ's point about a stale cover filesystem being "glaringly obvious"
  applies. Mount the decoy occasionally and use it.
- The duress passphrase should be **easy to produce under stress and hard to type by
  accident**. It is the one you will enter while being watched.
- Do not make the duress passphrase a near-miss of the real one. A typo should not wipe
  your keys.
- The vault KDF runs once per attempt, so passphrase entropy is what stands between an
  attacker and the container count. LUKS2 has no retry counter and no lockout.

## Configuring it

In the **private** recipe, which never goes on the stick:

```toml
[[container]]
name = "work"
bytes = 68719476736
slot = 3
role = "normal"

[[container]]
name = "cover"
bytes = 17179869184
slot = 0
role = "decoy"

[[container]]
name = "panic"
bytes = 0
slot = 7
role = "duress"
opens = "cover"

[[container]]
name = "view"
bytes = 0
slot = 2
role = "read-only"
opens = "work"
```

Validation refuses a `duress` role with no `decoy` declared; a `duress` or `read-only`
entry that does not say what it opens; one that names a container which does not exist,
or one that is itself a second passphrase rather than a volume; one that asks for a size
of its own; a `duress` entry pointed at anything but a decoy; and two entries pointed at
the same volume, because provisioning makes one second header per volume, so only one
second passphrase per volume is provisioned. A duress passphrase that opens nothing fails
*visibly*, which tells the person applying the coercion that they have found something —
worse than having no duress passphrase at all. A second passphrase that was asked for at
the prompt and sealed into nothing is the same failure arrived at from the other side.

## Never test the duress passphrase on a stick you care about

Typing it anywhere it is accepted — the stick's boot prompt, `oubliette unlock` on a
running system, or `oubliette-unlock --open` or `--execute-duress` run by hand — scrubs
every other vault slot immediately and irreversibly, the slot holding the real volume's
passphrase included. Those are the only places: a container has no LUKS header on the
medium, so no distribution's own LUKS prompt ever asks for a oubliette passphrase. There
is no confirmation, by design: a prompt that asked "are you sure?" would advertise the
feature to whoever is watching you type.

So test it on a stick provisioned for the purpose, not on the one carrying your data.
The scrub happens *before* anything is opened, so there is no window in which the
container is available and the other slots are not yet revoked.

What interrupting it does is **not predictable**, and this used to say it did not save
the slot. Every slot to be destroyed is overwritten in memory first, and the whole vault
— eight slots, 16 MiB — is then written back in a single pass from its start and
fsynced. Power cut partway through that pass leaves the slots it had not yet reached
exactly as they were, which for a vault written in slot order means the later ones; cut
before the fsync lands, and the rewrite may not have reached the medium at all. So
pulling the stick is neither a reliable way to rescue a slot nor a reliable way to
destroy one.

Nor is a *completed* scrub a guarantee at the hardware level: on flash, wear levelling
may leave the old blocks readable whatever the host writes, which is why `unlock` records
only whether the write and fsync succeeded — the most a host can know — and reports
nothing, since a duress unlock has to look exactly like an ordinary one.

## Status

The duress policy, the scrub, and the indistinguishable output are implemented and
tested, including against a real device, and **duress at boot time is implemented on
both boot paths** — by one mechanism, not two. `boot/initramfs/prompt.sh` is sourced by
the casper/live-boot hook and by the dracut initqueue hook alike, and it runs
`oubliette-unlock --open`, which identifies the matched slot's role and scrubs the
others itself before opening anything (`crates/oubliette-unlock/src/main.rs`). The
scripts do nothing different for a duress passphrase, deliberately: they are readable on
the stick, so anything they branched on would advertise the feature. The helper derives
the key once per attempt and probes every slot with it whatever the role, so a
passphrase's role does not change how many derivations it costs.

There is no second path, and this section used to describe one: a diversion of Debian's
`/lib/cryptsetup/askpass`, credited with running the check "where the distribution
prompts for a LUKS passphrase". No artifact of this project ever installed it, and no
distribution prompt ever asks for a oubliette passphrase — see "Prior art" above — so
the check it was credited with ran nowhere, and the file is gone. So that this cannot be
written again, `scripts/check-doc-facts.py` refuses a file under `boot/initramfs/` that
neither the appended archive nor the dracut module installs, and a document that names
one which is not in the tree.

`tests/duress_e2e.sh` drives the whole chain through the real static musl helper.

Earlier still, this section said the opposite: that boot-time duress was still to come
and that revocation only happened from the command line on an already-running system.
That was true of an earlier tree, and it was not updated when the helper gained the
policy. It is the most dangerous kind of stale documentation — a reader who believed it
would conclude that trying the duress passphrase at the boot prompt was inert, and would
destroy the real volume's passphrase finding out otherwise. Hence the warning above it,
and the test in `crates/oubliette-unlock/src/main.rs` that now pins this page to the
code and to `prompt.sh` so the three cannot drift apart again. (The old wording is not
quoted here, because that test matches on the shape of the claim and a quotation of it
would trip.)

What remains a real constraint is narrower than that section claimed. Probing the vault
and running the scrub need **no `cryptsetup` whatsoever** — both are done against the
raw device in pure Rust, which is why the helper is a static musl binary with no
library dependencies. Only `--open` shells out, for `losetup` and `cryptsetup`, and
Fedora's live initrd ships no `cryptsetup` binary — only `libcryptsetup.so.12` and
`systemd-cryptsetup`. So on such an initrd a duress passphrase still revokes the other
slots and then reports plainly that it cannot map the container. The revocation is the
part that has to work at a border, and it does.
