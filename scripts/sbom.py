#!/usr/bin/env python3
"""Generate the CycloneDX software bill of materials, or check the committed one is current.

    scripts/sbom.py            regenerate sbom.cdx.json
    scripts/sbom.py --check    fail if the committed file is not what this would write

`docs/OPENNESS.md` lists an SBOM as one of the things that would make this project
stronger and did not exist. This is it. What it is for is the thing that document keeps
coming back to: a reviewer being able to get from the published artifact back to source
they have seen. A dependency graph small enough to read is only auditable if you can
*see* it change, and five hundred entries are not something anyone diffs by eye.

# Why it is a committed file and not a build step

So it can be diffed in review, which is the whole point of having one. The same reason
`Cargo.lock` is committed, and the same reason the four screenshots are: a generated
artifact plus a check that regenerates it and compares is the pattern this repository
already uses. `--check` is that check. Without it the file would go stale, which is the
documented failure mode of every other number in this project -- the dependency count
in OPENNESS.md has gone stale three times, each time caught by a human reading rather
than by anything checking.

# Why it has no timestamp and no serial number

CycloneDX makes both optional, and both are left out on purpose. A file whose bytes
change on every run cannot be diffed and cannot be checked for staleness: `--check`
would fail on a tree nobody had touched, and a reviewer's diff would be noise. The
cost is that this SBOM does not say when it was made. The commit that changes it does,
which is a better record anyway because it also says who and why.

# What it is a function of

Two committed files, one per half of the artifact.

`Cargo.lock` gives the Rust half: the component list, the versions and the SHA-256 of
each published `.crate` file -- so this file alone is enough for a downstream to verify
the exact bytes Cargo would have fetched. Licenses and descriptions come from
`cargo metadata`, which reads the crates' own manifests; those are immutable on
crates.io for a given name and version, so the output is stable for a given lockfile.

Our own ten crates appear with no hash and no purl, because there is no published
artifact to hash and nothing to fetch them from: they are built from this tree. Saying
so is more useful than leaving them out, since a reader comparing this against
`Cargo.lock` would otherwise find ten entries missing and have to work out why.

`image/packages.lock` gives the Debian half: every package in the installer image's
root filesystem, which is the larger half by count. It is written by

    scripts/sbom.py --record out/oubliette-installer.packages

from the manifest `image/build.sh` leaves beside a built image, and committed for the
same reason the SBOM itself is -- so that regenerating needs no root, no mirror and no
nine-minute build, and so that a change to the image's package set shows up as a diff
rather than as a number someone has to re-derive.

# What the Debian half does not carry, and why

No hashes. The `.deb` files are installed and discarded during the build, so there is
nothing left to hash by the time the manifest is written; recording a digest fetched
from the archive afterwards would describe whatever the archive serves now rather than
what went into the image, which is worse than saying nothing. A build pinned with
`OUBLIETTE_MIRROR` at a `snapshot.debian.org` timestamp is the honest way to make
those bytes recoverable, and `docs/OPENNESS.md` says so.

No licenses. Debian ships them as `/usr/share/doc/*/copyright`, which is machine
readable only when a package happens to use DEP-5, and guessing an SPDX expression
for the rest would put unread claims in a document whose purpose is that its claims
have been checked. What is recorded instead is the archive section, which is where
the one thing worth knowing lives: a section under `non-free` is the only place this
project is not free software, and the build already refuses to produce an image
containing one without saying so out loud.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from urllib.parse import quote

REPO = Path(__file__).resolve().parent.parent
LOCKFILE = REPO / "Cargo.lock"
PACKAGES_LOCK = REPO / "image" / "packages.lock"
SBOM = REPO / "sbom.cdx.json"

SPEC_VERSION = "1.5"
# The Debian release the image is built from. image/build.sh's OUBLIETTE_SUITE default,
# recorded in packages.lock by --record and read back from there, so the purls name the
# distribution the versions actually came from instead of whatever this script assumes.
DEFAULT_SUITE = "trixie"
# The workspace version, which every crate here shares via workspace.package.
PROJECT = "oubliette"


def metadata() -> dict[tuple[str, str], dict]:
    """License and description per (name, version), from the crates' own manifests."""
    args = ["cargo", "metadata", "--format-version", "1", "--locked", "--offline"]
    proc = subprocess.run(args, capture_output=True, text=True, cwd=REPO, check=False)
    if proc.returncode != 0:
        # `cargo metadata` reads every manifest in the lockfile, for every platform, and
        # `--offline` means every one of those crates must already be in the registry
        # cache. A Linux build never fetches the Windows-only ones (`anstyle-wincon`,
        # the `windows-sys` family), so on a machine that has only ever built this tree
        # the call fails for six crates nothing here will ever compile. It passed for a
        # long time on a machine where cargo-deny had happened to fetch them, and failed
        # on a fresh checkout of the same commit. `cargo fetch --locked` downloads
        # exactly the lockfile's crates, refusing to alter it, so one fetch and one
        # retry make the result a function of the committed files again on any machine
        # with a route to crates.io. Offline first, so a machine that has them never
        # touches the network at all.
        fetched = subprocess.run(
            ["cargo", "fetch", "--locked"], capture_output=True, text=True, cwd=REPO, check=False
        )
        if fetched.returncode == 0:
            proc = subprocess.run(args, capture_output=True, text=True, cwd=REPO, check=False)
        else:
            proc.stderr += fetched.stderr
    if proc.returncode != 0:
        # Not survivable: an SBOM with every license field empty would look like a
        # finished document and be worth nothing.
        print(
            "cargo metadata failed, so licenses could not be read:\n" + proc.stderr,
            file=sys.stderr,
        )
        sys.exit(1)
    out = {}
    for pkg in json.loads(proc.stdout).get("packages", []):
        out[(pkg["name"], pkg["version"])] = pkg
    return out


def licenses_of(pkg: dict | None) -> list[dict]:
    """CycloneDX licenses for a package, as an SPDX expression where there is one."""
    if not pkg:
        return []
    if pkg.get("license"):
        return [{"expression": pkg["license"]}]
    if pkg.get("license_file"):
        # A crate that ships its license as a file rather than naming an SPDX
        # identifier. Recorded as a name so it is visible rather than absent --
        # cargo-deny is what decides whether it is allowed, and this only reports.
        return [{"license": {"name": f"see {pkg['license_file']} in the crate"}}]
    return []


def read_packages_lock() -> tuple[str, list[tuple[str, str, str, str]]]:
    """The recorded suite and the (name, version, section, arch) rows of packages.lock.

    Tolerates a three-field row, which is what builds before architecture was recorded
    wrote: such a row gets an empty architecture and its purl simply carries no `arch`
    qualifier. Re-recording from a current build fills it in. Silently inventing
    `amd64` would be a guess, and `all` packages are a seventh of the image.
    """
    if not PACKAGES_LOCK.exists():
        print(
            f"{PACKAGES_LOCK.relative_to(REPO)} does not exist, so the image's Debian\n"
            "packages cannot be described. Build the image and record its manifest:\n"
            "    sudo ./image/build.sh\n"
            "    scripts/sbom.py --record out/oubliette-installer.packages",
            file=sys.stderr,
        )
        sys.exit(1)
    suite = DEFAULT_SUITE
    rows: list[tuple[str, str, str, str]] = []
    for lineno, line in enumerate(
        PACKAGES_LOCK.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if line.startswith("#"):
            key, _, value = line.lstrip("# ").partition(":")
            if key.strip() == "suite" and value.strip():
                suite = value.strip()
            continue
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) not in (3, 4):
            print(
                f"{PACKAGES_LOCK.relative_to(REPO)}:{lineno}: expected 3 or 4 "
                f"tab-separated fields, found {len(fields)}",
                file=sys.stderr,
            )
            sys.exit(1)
        name, version, section = (f.strip() for f in fields[:3])
        arch = fields[3].strip() if len(fields) == 4 else ""
        if not name or not version:
            print(
                f"{PACKAGES_LOCK.relative_to(REPO)}:{lineno}: a row with no name "
                "or no version",
                file=sys.stderr,
            )
            sys.exit(1)
        rows.append((name, version, section, arch))
    if not rows:
        print(
            f"{PACKAGES_LOCK.relative_to(REPO)} holds no package rows",
            file=sys.stderr,
        )
        sys.exit(1)
    return suite, rows


def deb_components() -> list[dict]:
    """A CycloneDX component per Debian package in the installer image.

    No hashes and no licenses; see this file's header for why. The purl is the
    identifier a downstream's tooling matches against advisory data, which is the one
    thing this half is for, so it carries everything needed to be unambiguous: the
    `debian` namespace, the exact version including its epoch and Debian revision, the
    architecture, and the release the version is from.
    """
    suite, rows = read_packages_lock()
    out = []
    for name, version, section, arch in rows:
        qualifiers = []
        if arch:
            qualifiers.append(f"arch={quote(arch, safe='')}")
        qualifiers.append(f"distro={quote(f'debian-{suite}', safe='')}")
        # `safe=":"`, because the colon is the one character the specification says
        # must NOT be percent-encoded -- "whether used as a separator character or
        # otherwise". Fifty-eight of these versions carry a Debian epoch, so encoding
        # it as %3A made every one of them a string no conforming parser accepts, and
        # one that a string match against advisory data could never hit. `+` is the
        # opposite case: not in the permitted set, so it stays %2B. The specification's
        # own test for this package type pins both halves of that, expecting
        # `pkg:deb/debian/attr@1:2.4.47-2%2Bb1?arch=amd64`.
        purl = (
            f"pkg:deb/debian/{quote(name, safe='')}@{quote(version, safe=':')}"
            f"?{'&'.join(qualifiers)}"
        )
        comp: dict = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "properties": [
                {
                    "name": "oubliette:origin",
                    "value": "installed in the installer image's root filesystem",
                }
            ],
        }
        if section:
            comp["properties"].append(
                {"name": "oubliette:debian-section", "value": section}
            )
        out.append(comp)
    # dpkg-query already sorts by name, but a package can be installed for two
    # architectures at once, so the architecture has to break the tie for the order to
    # be total.
    out.sort(key=lambda c: (c["name"], c["version"], c["purl"]))
    return out


def crate_components() -> list[dict]:
    lock = tomllib.loads(LOCKFILE.read_text(encoding="utf-8"))
    meta = metadata()
    out = []
    for entry in lock.get("package", []):
        name, version = entry["name"], entry["version"]
        pkg = meta.get((name, version))
        comp: dict = {
            "type": "library",
            "name": name,
            "version": version,
        }
        if entry.get("source"):
            # Encoded on the same rule as the deb half, which this did not used to be:
            # a crate version carrying build metadata put a literal `+` in the document
            # (wasi 0.11.1+wasi-snapshot-preview1), and `+` is not a character the
            # specification permits unencoded.
            comp["purl"] = f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe=':')}"
        else:
            # Built from this repository. No purl, because there is nowhere to fetch it
            # from, and no hash, because there is no published artifact to hash.
            comp["properties"] = [
                {"name": "oubliette:origin", "value": "built from this repository"}
            ]
        desc = (pkg or {}).get("description")
        if desc:
            comp["description"] = " ".join(desc.split())
        lic = licenses_of(pkg)
        if lic:
            comp["licenses"] = lic
        if entry.get("checksum"):
            comp["hashes"] = [{"alg": "SHA-256", "content": entry["checksum"]}]
        repo = (pkg or {}).get("repository")
        if repo:
            comp["externalReferences"] = [{"type": "vcs", "url": repo}]
        out.append(comp)
    # By name then version, so the file has one order whatever Cargo.lock's is.
    out.sort(key=lambda c: (c["name"], c["version"]))
    return out


def components() -> list[dict]:
    """Both halves: the Rust graph first, then the image's Debian packages.

    Kept in that order rather than interleaved by name, because the two halves answer
    different questions and a reader looking at one does not want the other spliced
    through it. Within each half the order is total, which is what makes the file
    diffable.
    """
    return crate_components() + deb_components()


def check_invariants(comps: list[dict]) -> None:
    """The three ways this generator could produce a document that looks finished.

    Checked here rather than left to a schema, because none of them is a schema
    violation: a document with one half missing, or with a component repeated, or with
    a component carrying no version, validates against CycloneDX perfectly well. The
    published 1.5 schema is what `sbom.cdx.json` is validated against, and it passes;
    these are the things it cannot see. Offline, because a check that needs the network
    is a check that gets skipped.
    """
    problems = []

    crates = [c for c in comps if not c.get("purl", "").startswith("pkg:deb/")]
    debs = [c for c in comps if c.get("purl", "").startswith("pkg:deb/")]
    # A half that silently became empty is the failure worth catching: the document
    # would still be well formed, still validate, and describe half the artifact.
    if not crates:
        problems.append(f"no Rust components, so {LOCKFILE.name} was read as empty")
    if not debs:
        problems.append(
            f"no Debian components, so {PACKAGES_LOCK.name} was read as empty"
        )

    seen: dict[tuple, int] = {}
    for c in comps:
        if not c.get("name") or not c.get("version"):
            problems.append(f"a component with no name or no version: {c!r}")
            continue
        key = (c["name"], c["version"], c.get("purl", ""))
        seen[key] = seen.get(key, 0) + 1
    for key, n in sorted(seen.items()):
        if n > 1:
            problems.append(f"{key[0]} {key[1]} appears {n} times")

    if problems:
        print("the generated bill of materials is not sound:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        sys.exit(1)


def document() -> str:
    comps = components()
    check_invariants(comps)
    ours = [c for c in comps if "purl" not in c]
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": PROJECT,
                "version": ours[0]["version"] if ours else "0.0.0",
                "description": (
                    "Encrypted multi-boot USB provisioning with deniable storage, "
                    "and a bootable installer image for it."
                ),
                "licenses": [{"expression": "Apache-2.0"}],
                "externalReferences": [
                    {"type": "vcs", "url": "https://github.com/triplepdude/multi-boot"}
                ],
            },
            "tools": [{"name": "scripts/sbom.py", "vendor": PROJECT}],
            # No "timestamp" here, deliberately. See this file's header.
        },
        "components": comps,
    }
    return json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def record(manifest: Path, suite: str) -> None:
    """Copy a build's `*.packages` manifest into the committed packages.lock.

    Validated before it is written, so a truncated or wrong-format manifest fails here
    rather than producing an SBOM that describes nothing. The suite is written into the
    file because the manifest does not carry it: dpkg knows the versions, not which
    release they came from.
    """
    if not manifest.exists():
        print(f"{manifest} does not exist", file=sys.stderr)
        sys.exit(1)
    rows = []
    for lineno, line in enumerate(
        manifest.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) not in (3, 4) or not fields[0].strip() or not fields[1].strip():
            print(
                f"{manifest}:{lineno}: not a dpkg-query manifest row: {line!r}",
                file=sys.stderr,
            )
            sys.exit(1)
        rows.append("\t".join(f.strip() for f in fields))
    if not rows:
        print(f"{manifest} holds no packages", file=sys.stderr)
        sys.exit(1)
    rows.sort()
    header = (
        "# The Debian packages in the installer image, recorded from a build.\n"
        "#\n"
        "# Tab-separated: name, version, archive section, architecture. Regenerate with\n"
        "#\n"
        "#     scripts/sbom.py --record out/oubliette-installer.packages\n"
        "#\n"
        "# after `sudo ./image/build.sh`, and commit both this and sbom.cdx.json. This\n"
        "# exists so that the Debian half of the bill of materials can be regenerated and\n"
        "# checked without root, a mirror or a nine-minute build. See scripts/sbom.py.\n"
        f"# suite: {suite}\n"
    )
    PACKAGES_LOCK.write_text(header + "\n".join(rows) + "\n", encoding="utf-8")
    print(f"wrote {PACKAGES_LOCK.relative_to(REPO)}: {len(rows)} packages ({suite})")


def main(argv: list[str]) -> int:
    args = argv[1:]
    check = "--check" in args
    manifest: Path | None = None
    suite = os.environ.get("OUBLIETTE_SUITE") or DEFAULT_SUITE
    suite_given = False
    rest = [a for a in args if a != "--check"]
    while rest:
        flag = rest.pop(0)
        if flag in ("--record", "--suite"):
            if not rest:
                print(f"{flag} needs a value", file=sys.stderr)
                return 2
            value = rest.pop(0)
            if flag == "--record":
                manifest = Path(value)
            else:
                suite = value
                suite_given = True
            continue
        print(
            f"usage: {Path(argv[0]).name} [--check] "
            "[--record <image.packages>] [--suite <codename>]",
            file=sys.stderr,
        )
        return 2
    if check and manifest is not None:
        print("--check and --record do opposite things", file=sys.stderr)
        return 2
    # --suite only reaches the document through the lock's header, which --record
    # writes. On its own it parsed, exited 0 and changed nothing, which reads like a
    # suite that was accepted. Refused instead: the suite of an already-recorded lock
    # is a property of the build that produced it, not something to pass at generation
    # time.
    if suite_given and manifest is None:
        print(
            "--suite only has an effect with --record: the suite is read back from "
            f"{PACKAGES_LOCK.relative_to(REPO)}, which --record writes.",
            file=sys.stderr,
        )
        return 2

    if manifest is not None:
        record(manifest, suite)

    want = document()
    comps = json.loads(want)["components"]
    count = len(comps)
    debs = sum(1 for c in comps if c.get("purl", "").startswith("pkg:deb/"))
    tally = f"{count} components ({count - debs} Rust, {debs} Debian)"

    if not check:
        SBOM.write_text(want, encoding="utf-8")
        print(f"wrote {SBOM.relative_to(REPO)}: {tally}")
        return 0

    if not SBOM.exists():
        print(
            f"{SBOM.relative_to(REPO)} does not exist. Run `python3 scripts/sbom.py`.",
            file=sys.stderr,
        )
        return 1
    have = SBOM.read_text(encoding="utf-8")
    if have != want:
        try:
            had = {
                (c["name"], c["version"]) for c in json.loads(have).get("components", [])
            }
        except json.JSONDecodeError:
            had = set()
        now = {(c["name"], c["version"]) for c in json.loads(want)["components"]}
        print(
            f"{SBOM.relative_to(REPO)} is not what Cargo.lock and "
            f"{PACKAGES_LOCK.relative_to(REPO)} say any more.",
            file=sys.stderr,
        )
        for name, version in sorted(now - had):
            print(f"  + {name} {version}", file=sys.stderr)
        for name, version in sorted(had - now):
            print(f"  - {name} {version}", file=sys.stderr)
        if had == now:
            # Keyed by (name, version), so this fires whenever something else moved:
            # a crate's license or description, a package's architecture or section --
            # which have no name or version of their own to show up above -- or this
            # script. The Debian half has neither licenses nor descriptions, so naming
            # only those would send a reader looking for something that cannot be there.
            print(
                "  the component list is the same, so something else changed: a "
                "crate's license or description, a package's architecture or section, "
                "or this script",
                file=sys.stderr,
            )
        print("\nRun `python3 scripts/sbom.py` and commit the result.", file=sys.stderr)
        return 1
    print(f"sbom.cdx.json matches its two lockfiles: {tally}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
