# Threat model

What this project protects against, what it does not, and where the limits come from the
storage medium rather than from the design. Read this before relying on any of it.

Every limitation below is sourced. That is deliberate: a threat model full of unsourced
hedging is as useless as one full of unsourced confidence.

## The short version

- **Against a thief who takes the stick:** the encryption does its job. LUKS2,
  Argon2id, aes-xts-plain64 with a 512-bit volume key — which is AES-256, since XTS
  uses two keys. Pinned explicitly rather than inherited from the provisioning host, so
  this line is a statement about the software and not about whichever machine happened
  to write the stick. Nothing here is novel and nothing needs to be.
- **Against an examiner with one disk image, reading at the block layer:** the number of
  containers is hidden, so long as the persistence region was filled with random bytes.
  That is the vault's contribution and it holds. `--no-random-fill` gives it up, and
  provisioning says so in as many words when you pass it.
- **Against an examiner who can read the raw NAND:** the number of containers is
  **not** reliably hidden. The flash translation layer leaks, and no block-layer design
  can fix that.
- **Against whoever is handed the decoy passphrase:** the decoy does not hide that it
  is not alone. The persistence partition is sized to exactly the vault and the
  containers in it, one after another, and its size is in the partition table: the
  decoy's holder subtracts the vault and the decoy and has the size of everything else,
  and the decoy's own place in the partition shows how much of that comes before it.
  What it keeps from them is the other volumes' contents and passphrases, not their
  existence. Even with no passphrase at all, the partition's size gives away how many
  bytes of containers there are, if not how many containers.
- **Against anyone who imaged the stick before you used a duress passphrase:** the
  duress wipe achieves nothing. They hold the original vault.
- **Against anyone who can image the stick twice:** deniability is gone. The design is
  single-snapshot secure only, and that bound is inherent, not an implementation gap.
- **Against a legal system that can compel disclosure:** this is not a legal defense,
  and a wipe may be a separate offense. See below.

## What the design does achieve

### Confidentiality of container contents

Standard LUKS2. One passphrase, Argon2id at 256 MiB, a 512-bit volume key,
`aes-xts-plain64`. No primitive is implemented in this project; the crypto is
`cryptsetup`'s and RustCrypto's.

The cipher and key size are passed to `luksFormat` rather than left to cryptsetup's
compiled-in default. The default is this on Debian and Ubuntu, but it is not promised,
and a stick is provisioned by whatever host is to hand. The key size carries a second
job: `LUKS2_KEYSLOT_COST` is derived from it, so a host defaulting to a different size
would change how many keyslots a header of our geometry holds. An interop test formats
a real header and asserts `luksDump` reports both values back.

### The number of real containers, at the logical block layer

This is the part that needed building. Two measured properties of LUKS2 make the naive
approaches leak:

- A LUKS2 header announces itself in cleartext: `LUKS\xba\xbe` at offset 0 and
  `SKUL\xba\xbe` at offset 16384. A region of N raw detached headers is countable with
  `grep`.
- Token metadata is plaintext. `cryptsetup token export` returns it with no passphrase,
  so policy stored there is a labeled map of which passphrase does what.

The cryptsetup FAQ (§5.18) and the LUKS2 specification are explicit that LUKS is not
designed for deniability, and upstream has declined to add it. That assessment is
correct *for LUKS2 used directly*, which is why the headers here are sealed inside an
encrypted, fixed-size, uniformly random vault rather than written to disk as headers.
The vault is the layer that provides what LUKS2 does not.

The resulting claim, stated as precisely as it can be: **a reader of the block device
cannot tell how many of the vault's slots hold real containers.** `find_luks_magic`
is the adversary's own tool, kept in the library so the test suite runs it against our
output; if it ever finds anything, those tests fail.

### A duress passphrase that opens something plausible

Covered in detail in [DURESS.md](DURESS.md). Briefly: a decoy opens, the behavior is
indistinguishable from a normal unlock, and other slots are scrubbed.

### Portable unlocking

No TPM, ever. A TPM seals to one machine's measurements, which is the opposite of what
this project is for. FIDO2 with `hmac-secret` *would* be portable, because the unlock key is
`HMAC-SHA256(token_internal_key, salt_from_header)` with no host identifier mixed in.
It is not implemented: the vault's geometry reserves a keyslot for an enrollment and
nothing enrolls one. See [ARCHITECTURE.md](ARCHITECTURE.md).

## What it does not achieve

### Secure erasure on flash. This is the big one.

A duress wipe overwrites key material. On a consumer USB stick, **the overwrite may not
destroy the old copy.** The flash translation layer writes out of place and remaps,
leaving prior contents in retired physical blocks that are reachable by chip-off or
vendor-mode access.

This is measured, not theoretical. Wei, Grupp, Spada and Swanson (USENIX FAST 2011)
found **0.57–84.9% of data retained** after region-scoped overwrites on USB drives, and
53–64% retained after a hundred passes over free space on a USB key. USB keys have no
ATA secure-erase command to fall back on. The cryptsetup FAQ (§5.19) names the same
failure mode specifically for LUKS: header and keyslots can end up in the device's
internal spare pools.

Worse, `cryptsetup` itself **downgrades its keyslot wipe on non-rotational media**: the
40-pass `CRYPT_WIPE_SPECIAL` pattern becomes a single random pass. Correct — more passes
on flash achieve nothing — but it means the thorough-sounding wipe is not what runs on a
USB stick.

So: this project does not claim to securely erase anything. It claims to **attempt** an
overwrite and, from `oubliette unlock` on a running system, to record whether the
writes were acknowledged, which is the most a host can honestly know. The initramfs
helper — which is the path a duress passphrase is actually typed on, at the boot
prompt — performs the same overwrite and keeps no such record, there being nowhere at
boot to return it to. That acknowledgment is returned on the unlock outcome rather than
printed, because a duress unlock that printed something a normal unlock does not would
announce the feature to whoever is watching — see [DURESS.md](DURESS.md), "On reporting
the scrub".

### Deniability against raw-NAND forensics

The count-deniability claim is scoped to the logical block layer, and that scoping is
load-bearing rather than lawyerly.

"The Block-based Mobile PDE Systems Are Not Secure — Experimental Attacks" (arXiv
2203.16349) ran VeraCrypt hidden volumes over a real open-source FTL on a USB
development board and recovered **three distinct raw-NAND signatures proving a hidden
volume existed**. The one that generalizes: a flash block in which only *some* pages
fail to decrypt under the decoy key, which cannot happen without a second, hidden mode
of writing — a block is either in use by the visible filesystem or it is not.

Critically, those signatures depend only on the FTL's log-structured page allocation
plus possession of the decoy key. **Not** on multiple snapshots, and **not** on
host-OS artifacts. One image of the raw NAND is enough.

Jia, Xia, Chen and Liu (DEFTL, ACM CCS 2017) make the structural argument: block-layer
hidden volumes are broken on NAND because the FTL does out-of-place writes beneath them.
VeraCrypt's own security requirements name wear-leveling on USB flash drives explicitly
as a deniability break.

So the honest statement is: hidden at the block layer, **not** hidden against an
examiner with the equipment and inclination to read raw NAND. A design that moved into
the FTL could do better; this one cannot, and neither can VeraCrypt or Shufflecake.

### Multi-snapshot security

None. If an adversary images the stick at two points in time, differences between the
images reveal activity in regions the decoy does not explain. Shufflecake, the reference
construction for this family, proves single-snapshot security and **explicitly bounds
itself there**. This design inherits that bound.

Practically: a stick that is imaged at a border crossing, returned, used, and imaged
again is not protected. Neither is one backed up to a service that keeps versions.

### Anything against a prior image

A duress wipe destroys key material on the stick in front of you. If an image was taken
first, the original vault still exists and the real passphrase still opens their copy.
The same is true of a header backup: `cryptsetup luksHeaderBackup` followed by
`luksHeaderRestore` reinstates the original passphrases completely, which was confirmed
against an already-erased header.

### Tamper evidence

The LUKS2 specification is explicit (§1.2) that the format assumes no trusted element,
and that an attacker with physical access "can modify or corrupt part of the visible
metadata or ciphertext data, mangle offsets, encryption parameters, or even replace the
whole header". A duress design built on LUKS2 can therefore detect tampering after the
fact at best; it cannot prevent it, and it is not tamper-evident.

### Rate limiting

LUKS2 has no retry counter and no lockout. The only rate limit on guessing is the KDF
cost itself. For the vault that is one Argon2id evaluation per attempt, which is the
number to reason about when choosing a passphrase.

### The host machine

Running a portable encrypted workload means trusting the machine it runs on. A
compromised host reads the volume key out of memory, and nothing on the stick can
prevent that.

Hibernation, swap and suspend-to-RAM are named leak channels: all three can write the
volume key to the host's disk. EFF's border guidance is to physically power off rather
than suspend or hibernate, and `cryptsetup luksSuspend` — which freezes IO and wipes the
key from memory — is the right lock primitive for a portable stick, not a screen lock.

The tools' own process memory is the same channel at a smaller scale, and one part of
it is accepted rather than fixed. Every buffer this project owns that holds a
passphrase, the master key, a slot key or a recovered header is wiped when it is
dropped, the cipher wipes its own key, and the Argon2 working memory is wiped too. What
is not wiped is the keyed state inside the HKDF that derives each slot's keys from the
master key and the HMAC that authenticates a slot: the `hkdf`, `hmac`, `sha2` and
`digest` crates at the versions pinned in `Cargo.lock` offer no `zeroize` feature at
all, so that state is freed as it stands. Hand-rolling HMAC over `sha2` would not
close it either: the extract step hashes the master key as a message, so it sits in the
hasher's own block buffer until the hash is finalised, and that buffer is `sha2`'s. What
that leaves in freed heap is a copy of key-derivation state
inside a process that holds the master key in the clear for as long as it runs; a host
that can read the one can read the other, so no attacker is added and nothing on the
stick changes. It is written down so that "every buffer is wiped" is read as the claim
about this project's buffers that it is, and not as a claim about the whole process.

### Biometrics and coercion of the person

Out of scope entirely. The design assumes the passphrase is in the user's head.

## Legal exposure, which is not a technical matter

Stated because a tool that ships a duress feature without mentioning this is being
careless with its users.

**Refusing to disclose a key can itself be an offense.** UK RIPA 2000 Part III §53
makes knowingly failing to comply with a §49 disclosure notice a criminal offense, with
up to two years, or five in a national-security or child-indecency case — and §53(5A)
carries a possession presumption that shifts practical burden onto the defendant.

**Triggering a duress wipe can be a separate offense.** This is no longer hypothetical.
In January 2025 a US citizen allegedly gave CBP a GrapheneOS duress password at Atlanta
Hartsfield-Jackson; the device wiped, and he was charged under 18 U.S.C. §2232
(destruction of property to prevent seizure). Court filings describe the wipe as
observable: "the screen went blank, flashed several times, and the phone appeared to
restart."

That case is instructive beyond its outcome. The wipe was **visible to the officer
watching**, which is why this project's duress unlock prints exactly what a normal
unlock prints and why `NoMatch` says nothing more than "no volume opened with that
passphrase". But no amount of output discipline helps if the device is in someone else's
hands when it fires.

**The practitioner consensus is not to rely on any of this.** EFF's border guidance:
power fully off, use strong encryption, disable biometrics, travel with minimal data —
and it warns that a wipe is itself a question-raising event. The cryptsetup FAQ (§5.21),
declining to add a nuke option, reaches the same conclusion from the cryptographic side:
do not take data you do not want to reveal into such a situation. There is usually no
need to physically transport it at all.

## Claims this project will and will not make

Lifted directly from the research, because the distinction is the point.

**Defensible, because each is verifiable by a user and falsifiable by a reviewer:**

- Entering the duress passphrase opens a different container instead of the real one.
- The tool attempts to erase key material and records whether the writes were
  acknowledged (returned programmatically, not printed, for the reason given in
  DURESS.md).
- No plaintext marker at the logical block layer distinguishes a used slot from an
  unused one. (Checkable with `hexdump`. It is exactly the property LUKS2 fails.)
- The slot array is a fixed size regardless of how many containers exist.
- From one image and no passphrase, the vault does not say how many containers there
  are. (Their total size it does not hide: see the decoy bullet at the top.)

**Dishonest, and not made here:**

- "Securely wipes" or "unrecoverable" — contradicted by Wei et al. and by cryptsetup's
  own downgrade of its wipe on non-rotational media.
- "Plausible deniability", unqualified — the cryptsetup FAQ's argument stands: "I do not
  have a hidden partition" is no more plausible than "I forgot my key".
- "Undetectable", or "they cannot prove a hidden volume exists" — contradicted by arXiv
  2203.16349 on exactly this hardware class.
- "Safe at borders" — contradicted by the Atlanta prosecution described above and by
  RIPA §53.
- Any claim of multi-snapshot security.
- That a decoy hides the existence of another volume from whoever holds the decoy's
  passphrase -- the single-snapshot property in Shufflecake's sense. The partition's
  size gives the other volumes' total away; see the top of this page.

## If you actually need this

The honest advice, which costs this project nothing to give:

1. **Do not carry the data.** Fetch it over the network at the destination. This defeats
   every attack above, including the ones no design can address.
2. If you must carry it, carry a stick with nothing interesting on it and no duress
   passphrase at all. A decoy you never need is better than a wipe you have to explain.
3. If you use a duress passphrase, understand that it is a **key-destruction** feature
   with unreliable erasure on flash, no protection against a prior image, and
   potential legal consequences of its own.

## Sources

Wei, Grupp, Spada, Swanson, "Reliably Erasing Data From Flash-Based Solid State Drives"
(USENIX FAST 2011). Czeskis, St. Hilaire, Koscher, Gribble, Kohno, Schneier, "Defeating
Encrypted and Deniable File Systems" (HotSec 2008). Hargreaves and Chivers (IFIP CMS
2010). Kedziora, Chow, Susilo (ATIS 2017). Jia, Xia, Chen, Liu, "DEFTL" (ACM CCS 2017).
"The Block-based Mobile PDE Systems Are Not Secure — Experimental Attacks" (arXiv
2203.16349). Catena et al., "Shufflecake" (ACM CCS 2023; arXiv 2310.04589).
cryptsetup FAQ §§1.1, 5.12, 5.18, 5.19, 5.21 and the LUKS2 on-disk format
specification §§1.2, 3.3, 3.4. VeraCrypt, "Security Requirements for Hidden Volumes".
EFF, "Digital Privacy at the U.S. Border" and the 2025 journalist security checklist.
UK RIPA 2000 §53. 18 U.S.C. §2232. GrapheneOS feature documentation.
