# Openness and auditability

The goal for this project is to be as open as a tool of this kind can be: everything
built from source, a dependency graph small enough to actually read, and eventually a
release whose bytes anyone can reproduce. This document records what that means in
practice and what is enforced mechanically rather than merely intended.

## Why this is a design concern and not a footnote

A multi-boot USB tool runs before the operating system does. It writes a bootloader, it
asks for a passphrase, and on some paths it would publish a block device to the
firmware. Code in that position deserves to be readable by the people relying on it,
and "readable" means more than a license file — it means you can get from the published
artifact back to source you have seen.

It is also, in practice, the thing that keeps tools of this kind out of distribution
repositories. Committed binaries accumulate for ordinary reasons — a build is slow, a
toolchain is awkward, a component "almost never changes" — and each one is a place
where the published artifact and the readable source quietly stop corresponding. A
project can be entirely sincere about its license and still be unverifiable.

That is a statement about what a user can check, not a judgment about anyone's
intentions, and it is the specific failure this project is built to avoid.

## What is enforced in CI

Each of these fails the build rather than living in a document.

**No prebuilt binaries in the tree.** A CI step rejects any committed `.efi`, `.exe`,
`.dll`, `.so`, `.a`, `.o`, `.bin`, `.img`, `.iso` or `.ko`. This is the single most
valuable control, because it is what makes everything else auditable: if the whole tree
is source, the whole tree can be read. Test fixtures that need binary input — ISO
images, LUKS headers, disk images — are **generated at test time** by `xorriso`,
`cryptsetup` and `/dev/urandom`, never committed.

**A small dependency graph.** 78 third-party crates, 88 entries in `Cargo.lock`
including our own ten. Small enough that a reviewer could read all of it. Every addition
is a decision rather than a convenience: `oubliette-layout` depends on
`thiserror` and nothing else, and `oubliette-sys` adds only `zeroize`.

The graphical installer is where that policy was most at risk, because a GUI toolkit
multiplies a graph like this several times over — the options surveyed ran from about
200 extra crates for a pure-Rust toolkit upwards. It was resolved by not taking a
toolkit at all: the interface is HTML and CSS rendered by a browser that comes from
the installer image as a package, and the HTTP server that serves it is about 750
lines in `oubliette-installer`, written here precisely so that the one network-facing
surface in a program that formats disks is readable in full. The whole installer added
three crates: `serde_json`, `itoa` and `zmij`, all from serde's maintainers, with
`serde` already a dependency.

**Permissive licenses only.** `deny.toml` allows Apache-2.0, MIT, BSD-2/3-Clause, ISC,
Unicode-3.0 and Zlib. Verified against the real graph with `cargo-deny`: every crate is
covered.

**crates.io only; no git or unknown-registry sources.** `unknown-git = "deny"` and
`unknown-registry = "deny"`. A git dependency is not reproducible without pinning and is
not auditable by version.

**A committed `Cargo.lock`,** so builds resolve to the same versions.

**No primitive implemented here.** The vault's cryptography comes from RustCrypto
(`argon2`, `chacha20`, `hkdf`, `sha2`) plus `subtle`. Catalog signatures come from
`ed25519-dalek`, which is dalek-cryptography rather than RustCrypto — the distinction is
worth keeping straight, since it is a different set of maintainers and it brings
`curve25519-dalek`, `signature` and `fiat-crypto` with it. That chain is most of the
twelve crates the graph grew by when signing was added. The project's own crypto code is
a thin, documented wrapper, and the reasoning for every part of it — including what the
slot tag covers and what it deliberately leaves to LUKS2 — is in
`crates/oubliette-vault/src/lib.rs`.

**`openssl-sys` is banned outright.** Every primitive here comes from a pure-Rust crate,
so a dependency on the system OpenSSL means something unintended crept in. Better to fail the build than to
find out later.

**Advisories and yanked crates fail the build**, via `cargo-deny` with `yanked = "deny"`.
An advisory can be ignored only by an entry in `deny.toml` that carries, beside it, the
evidence that the affected code is not compiled here. There is one: RUSTSEC-2026-0620,
an arithmetic bug in curve25519-dalek's AVX-512 backend, which version 4.1.3 builds only
on a nightly compiler, while `rust-toolchain.toml` pins stable. The entry says what would
retire it.

**A bill of materials that cannot go stale.** `sbom.cdx.json` is CycloneDX 1.5, generated
by `scripts/sbom.py`, and a CI step regenerates it and fails if the committed file differs.
It describes the whole artifact in one document: 490 components, 88 from `Cargo.lock` and
402 from `image/packages.lock`.

The Rust half carries each crate's license and, for the 78 that come from crates.io, the
SHA-256 of the exact `.crate` file Cargo would fetch — so a downstream can verify those
bytes without taking this repository's word for them. Our own ten appear with no hash and
no package URL, because there is no published artifact to hash and nowhere to fetch them
from; saying so is more useful than leaving them out of a document someone is comparing
against the lockfile.

The Debian half carries a `pkg:deb` package URL per package in the installer image —
name, version, architecture and release, which is what advisory tooling matches against —
and the archive section, which is where the one fact worth knowing lives: a section under
`non-free` is the only place this project is not free software. It carries no hashes,
because the `.deb` files are installed and discarded during the build and a digest
fetched from the archive afterwards would describe what the archive serves now rather
than what went into the image. It carries no licenses, because Debian ships those as
`copyright` files that are machine readable only when a package happens to use DEP-5, and
guessing an SPDX expression for the rest would put unread claims in a document whose
point is that its claims have been checked. `image/packages.lock` is committed and
written by `scripts/sbom.py --record` from the manifest a build leaves beside the image,
so regenerating and checking the document needs no root, no mirror and no nine-minute
build.

It has no timestamp and no serial number, both of which CycloneDX makes optional. A file
whose bytes change on every run cannot be diffed and cannot be checked for staleness,
which would cost both of the things it is for. What is lost is that the file does not say
when it was made; the commit that changes it does, and that record also says why.

**The documents are checked against the code.** Six scripts under `scripts/` run in CI
and fail the build. `check-doc-facts.py` recomputes the counted claims in these
documents from the repository, so the dependency numbers above are verified rather than
asserted — that count had gone stale three times before it existed, each time caught by
a person reading rather than by anything checking. `check-doc-links.py` resolves every
relative link and anchor. `check-messages.py` catches a user-facing message whose line
continuation was eaten, which leaves indentation in the middle of a sentence and is
visible only to someone for whom something has already gone wrong. `check-shell-order.py`
finds a shell function called above its own definition — exit 127 at runtime, invisible
until that branch runs — across every file in the tree with a shell shebang, not just the
ones named `*.sh`. `check-units.py` decides from the image's own `systemctl enable` lines
whether its systemd units say what they mean: a key in the wrong section is ignored by
systemd, and an `After=` on a unit nothing starts is ordering that never happens. It reads
the drop-ins too: a `<unit>.d/*.conf` for a unit nothing starts changes nothing, and one
that gives a service a second `ExecStart=` without first clearing the one it ships with is
a unit systemd refuses. And `check-ci-parity.py` checks that `scripts/ci.sh` runs
everything the workflow runs, so the answer is obtainable without a runner.
`verify-catalog.py` is kept out of CI because it needs the publishers to be up, but its
`--self-check` runs there, holding the script's own examples to it through a fake curl, so
the one tool that re-checks the shipped digests cannot quietly lose the distinction between
a bad digest, a dead URL and a server that never answered.

What none of them do is check prose. A sentence that describes the design wrongly passes
every one of them, which is why the claims in these documents are worth re-reading
against the code from time to time; the last such pass corrected forty of them.

**Tool versions are recorded.** `oubliette-vault`'s geometry constants were measured against
a specific `cryptsetup`, and CI prints the versions it used so a future divergence has an
obvious first place to look.

## What the tool depends on at runtime

It shells out rather than binding libraries, so these matter as much as the Rust graph:

| tool | project | why |
|---|---|---|
| `cryptsetup` | cryptsetup | LUKS2 |
| `sgdisk` | gdisk | GPT |
| `losetup` | util-linux | bounded loop devices |
| `mkfs.vfat` | dosfstools | the ESP |
| `mkfs.exfat` | exfatprogs | the payload partition |
| `mkfs.ext4` | e2fsprogs | the filesystem inside each persistence container |
| `mount`, `umount` | util-linux | writing each family's overlay markers into a container |
| `blkid` | util-linux | reading back the filesystem UUID the boot chain finds the stick by |
| `sync` | coreutils | flushing writes before the device is released |
| `mmd`, `mcopy` | mtools | writing GRUB and its config into the ESP without mounting it |
| `partx` | util-linux | telling the kernel the partitions of the table just written — best-effort, not required |
| GRUB | GNU GRUB | the bootloader |

Plus one kernel capability rather than a package: **device-mapper**. A filesystem can
only be written into a LUKS container through the mapping, so provisioning cannot do
without it, and it checks before it writes anything.

All are standard, widely packaged, and built from source by every distribution that ships
them. Shelling out is deliberate: `cryptsetup` the binary is what distributions audit,
ship and patch, and matching its behavior exactly matters more here than avoiding a few
subprocesses on a path that runs rarely.

## License compatibility, and reading other projects

This project is Apache-2.0. Several of the most useful references are copyleft —
Shufflecake is GPLv2+, wimboot and iPXE are GPL-2.0+, `efifs` is GPLv3+, and the
established multi-boot tools are GPL as well. Those have been used as **behavioral
references only**: read to understand what the problem requires, never as a source of
code. Where a design here resembles one of them, it is because the constraints are the
same, and the document that explains it says so and cites the original.

Permissively-licensed precedents are called out where they exist, because they are the
ones a contributor could legitimately borrow from — OpenCorePkg's `OcAppleDiskImageLib`
(BSD) for a file-backed block device, for instance.

## The installer image, which is the hardest case

Everything above is about a Rust dependency graph. The installer image is a different
problem: it is a whole Debian system, and shipping one means shipping just over four
hundred packages someone else built.

What is true of it:

- **Nothing prebuilt comes from this repository.** `BOOTX64.EFI` is compiled during
  the build from the modules in `grub-efi-amd64-bin`. The three `oubliette` binaries
  are compiled from this tree. Nothing under `image/` is a committed binary, and the
  CI check above covers that directory like any other.
- **The package list is a readable file with reasons.** `image/packages.list` names
  every package and says, per group, why it is there. Nothing arrives because it
  happened to be in a base image.
- **Every build records what went into it.** A `*.packages` file is written next to
  the image with the exact name, version, section and architecture of every one of
  them — 402 for a full build with firmware — so an image can be audited without being
  unpacked. `scripts/sbom.py --record` turns that file into `image/packages.lock`, which
  is what the bill of materials describes.
- **The image is byte-for-byte reproducible from the same root filesystem, and this
  is measured.** `scripts/check-reproducible.sh` builds it twice and compares digests;
  CI fails if they differ. Getting there meant finding the places `SOURCE_DATE_EPOCH`
  does not reach on its own — per-file ISO9660 directory dates, the FAT volume serial,
  and a FAT volume label entry that no tool can pin — each of which the measurement
  found and reasoning had not. Pinning the package *versions* needs `OUBLIETTE_MIRROR`
  pointed at a snapshot.debian.org timestamp, which the build supports but does not
  default to.
- **The archive keys are pinned by fingerprint.** A build host whose keyring does not
  cover the suite fetches Debian's keys over HTTPS, and then checks them against
  fingerprints recorded in `image/build.sh`. TLS alone would mean trusting whatever
  that host served; a fingerprint in the repository is a reviewable diff. An
  unexpected key is fatal, not a warning.

And the part that is not:

- **The image contains non-free device firmware.** This is the only non-free thing in
  the project, and it is a deliberate exception rather than an oversight. The blobs
  are data loaded onto a peripheral at probe time, not code in the host's trust path,
  and without them most WiFi chipsets and most GPUs made after about 2015 do not
  work — which would make an installer that cannot install on a laptop. Three things
  keep the exception from being quiet: every build prints the non-free packages with
  versions at the end, the full list is written beside the image, and
  `OUBLIETTE_FREE_FIRMWARE_ONLY=1` omits all of it and warns about what stops working.
- **Debian's binary packages are trusted, not verified.** They are signed by the
  archive and reproducible by Debian's own infrastructure, which is a far better
  position than a vendor's unexplained blob, but it is not the same as having built
  them.

## What would make this stronger

Honest about what is not done:

- **Reproducible builds, fully.** The half that `image/build.sh` is answerable for
  now passes: given one bootstrapped root filesystem, two builds produce an identical
  digest, and `scripts/check-reproducible.sh` measures that rather than taking it on
  trust — on every tag, whenever the image job is asked for from the Actions tab, and
  locally under `scripts/ci.sh --with-image`. It used to run on every push, and that
  is the one thing about it that changed: the job it belongs to spends about
  twenty-three minutes bootstrapping a Debian system, which exhausted a metered
  allowance and left *nothing* running at all. A check that runs on every release is
  worth more than one that ran on every push until the month it stopped.

  The half that remains is the root filesystem itself, and that needs Debian's archive
  to serve the same package versions — which it does not promise, by design. Pinning it
  means pointing `OUBLIETTE_MIRROR` at a snapshot.debian.org timestamp, which the
  build supports but does not default to. The script deliberately does not conflate
  the two: a failure in the part we control must not be able to hide behind a change
  in the part we do not. Until the default is a pinned snapshot, "reproducible" here
  means "reproducible from the same packages", which is a weaker claim than it sounds
  and is why this entry is still on this list.
- **`cargo-vet` review records.** `cargo-deny` checks licenses, sources and advisories;
  it does not establish that a human has *read* anything. `cargo-vet` tracks exactly
  that, and importing the Mozilla and Google audit sets would cover much of this graph.
- **Hashes and licenses for the Debian half of the bill of materials.** The 402 packages
  are described by package URL and section but by neither, for the reasons given above.
  Both are recoverable, and neither cheaply: the digests would mean capturing them from
  apt during the build, before the `.deb` files are discarded, and the licenses would mean
  reading four hundred `copyright` files rather than guessing from them. A build pinned at
  a `snapshot.debian.org` timestamp is the cheaper half of the first, since it makes the
  exact bytes fetchable again from the archive.
- **Vendored dependencies.** `cargo vendor` committed would make the graph auditable
  without network access, at the cost of a much larger tree.
- **Signed releases**, once there are releases.
- **A published, reproducible installer image.** Today the image is built locally by
  whoever wants one, which sidesteps the question of trusting a published artifact by
  not publishing any. That is a reasonable position for an unfinished project and a
  poor one for a finished tool.
- **A published catalog signing key.** The signing mechanism is built and tested:
  detached Ed25519 signatures, verified before the catalog is parsed, with an empty
  trust list failing closed rather than open. What is missing is a key, which is a
  release step: generate one with `oubliette catalog-keygen`, keep the secret
  offline, and add the public half to `TRUSTED_CATALOG_KEYS`.

## Policy

1. No *executable* binary artifacts in the repository. Enforced in CI, which rejects a
   committed `.efi`, `.exe`, `.dll`, `.so`, `.a`, `.o`, `.bin`, `.img`, `.iso` or `.ko`.
   Test fixtures needing binary input are generated at test time rather than committed.
   The
   one exception is the four PNGs in `docs/screenshots`, which are documentation rather
   than anything that runs, and which `scripts/screenshots.sh` regenerates byte for
   byte from the installer itself.
2. Permissive licenses only. Enforced by `cargo-deny`.
3. crates.io only, no git dependencies. Enforced by `cargo-deny`.
4. All cryptographic primitives from established, permissively-licensed libraries.
5. Every new dependency justified in the commit that adds it.
6. Copyleft projects are behavioral references, never code sources, and are cited where
   they informed a design.
7. Where something cannot be verified, it is written down rather than assumed.
8. The installer image's only non-free content is device firmware, it is named in
   every build's output, and there is a switch to leave it out.
