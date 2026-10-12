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
| `read-only` | opens the real volume, mapped read-only | a machine you do not trust to write |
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

### How one volume has two passphrases

A duress passphrase is not a volume. It is a second passphrase for the decoy, and that
is what makes it work: what opens under coercion has to be the plausible content you put
there, not a region nobody prepared.

So a duress entry in the recipe has no size and names the container it opens:

```toml
[[container]]
name = "panic"
bytes = 0
slot = 7
role = "duress"
opens = "cover"
```

Provisioning gives the decoy's LUKS2 header a second keyslot for the duress passphrase.
Both keyslots wrap the same volume key, so both passphrases open the same volume and
read the same bytes.

It does not then seal that two-keyslot header into both vault slots. Each vault slot gets
a **copy of the header carrying only its own keyslot** — the decoy's copy keeps the
decoy's keyslot, the duress copy keeps the duress one. Otherwise anybody who extracted
either copy and ran `cryptsetup luksDump` on it would see two keyslots, which is to say
that a second passphrase opens this volume. With the split, each copy dumps as an
ordinary single-passphrase volume.

Measured against cryptsetup 2.7.0 with this project's header geometry: after killing the
opposite keyslot in each copy, each copy reports exactly one keyslot, authenticates only
its own passphrase, and dumps a volume key identical to the other's.

### What survives a duress unlock

Only the duress slot itself. That means the decoy's *own* passphrase is revoked too —
after a duress unlock, the decoy opens with the duress passphrase and nothing else. This
is deliberate: scrubbing everything but the slot that opened is the most conservative
rule, revokes the most, and avoids a subtle extent-comparison rule that could get the
decoy wrong. A test asserts it, so it cannot drift silently.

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

**The hook point is the good idea, and we use it.** Every initramfs that unlocks a LUKS
volume asks for a passphrase somehow, so wrapping the prompt works without patching
cryptsetup and without a custom initramfs. It also solves a problem that had no other
clean answer here: Fedora's live initrd ships no `cryptsetup` binary at all, only
`libcryptsetup.so.12` and `systemd-cryptsetup`, so a hook that tried to call
`cryptsetup luksOpen` would have nothing to call. `boot/initramfs/oubliette-askpass` is that
diversion, and `tests/askpass_hook.sh` drives it against a stubbed helper.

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

- The decoy and duress volumes should have **genuinely plausible content**. A volume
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
```

Validation refuses a `duress` role with no `decoy` declared, a `duress` entry that does
not say what it opens, one that names a container which does not exist, and one that
asks for a size of its own. A duress passphrase that
opens nothing fails *visibly*, which tells the person applying the coercion that they
have found something — worse than having no duress passphrase at all.

## Status

The duress policy, the scrub, and the indistinguishable output are implemented and
tested, including against a real device. What is **not** implemented is duress at boot
time: the scrub currently happens from the CLI on a running system. For it to matter at
a border it has to happen in the initramfs, before anything mounts — which is why the
role is sealed in the slot. Note the open
problem that Fedora's live initrd ships no `cryptsetup` binary.
