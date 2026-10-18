#!/usr/bin/env python3
"""Generate the CycloneDX software bill of materials, or check the committed one is current.

    scripts/sbom.py            regenerate sbom.cdx.json
    scripts/sbom.py --check    fail if the committed file is not what this would write

`docs/OPENNESS.md` lists an SBOM as one of the things that would make this project
stronger and did not exist. This is it. What it is for is the thing that document keeps
coming back to: a reviewer being able to get from the published artifact back to source
they have seen. A dependency graph small enough to read is only auditable if you can
*see* it change, and 88 lockfile entries are not something anyone diffs by eye.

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

`Cargo.lock`, for the component list, the versions and the SHA-256 of each published
`.crate` file -- so this file alone is enough for a downstream to verify the exact
bytes Cargo would have fetched. Licenses and descriptions come from `cargo metadata`,
which reads the crates' own manifests; those are immutable on crates.io for a given
name and version, so the output is stable for a given lockfile.

Our own ten crates appear with no hash and no purl, because there is no published
artifact to hash and nothing to fetch them from: they are built from this tree. Saying
so is more useful than leaving them out, since a reader comparing this against
`Cargo.lock` would otherwise find ten entries missing and have to work out why.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOCKFILE = REPO / "Cargo.lock"
SBOM = REPO / "sbom.cdx.json"

SPEC_VERSION = "1.5"
# The workspace version, which every crate here shares via workspace.package.
PROJECT = "oubliette"


def metadata() -> dict[tuple[str, str], dict]:
    """License and description per (name, version), from the crates' own manifests."""
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--offline"],
        capture_output=True,
        text=True,
        cwd=REPO,
        check=False,
    )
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


def components() -> list[dict]:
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
            comp["purl"] = f"pkg:cargo/{name}@{version}"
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


def document() -> str:
    comps = components()
    if not comps:
        print(f"{LOCKFILE} listed no packages, so this would write an empty SBOM", file=sys.stderr)
        sys.exit(1)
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


def main(argv: list[str]) -> int:
    check = "--check" in argv[1:]
    unknown = [a for a in argv[1:] if a != "--check"]
    if unknown:
        print(f"usage: {Path(argv[0]).name} [--check]", file=sys.stderr)
        return 2

    want = document()
    count = len(json.loads(want)["components"])

    if not check:
        SBOM.write_text(want, encoding="utf-8")
        print(f"wrote {SBOM.relative_to(REPO)}: {count} components")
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
            f"{SBOM.relative_to(REPO)} is not what Cargo.lock says any more.",
            file=sys.stderr,
        )
        for name, version in sorted(now - had):
            print(f"  + {name} {version}", file=sys.stderr)
        for name, version in sorted(had - now):
            print(f"  - {name} {version}", file=sys.stderr)
        if had == now:
            print(
                "  the component list is the same, so something else changed "
                "(a license, a description, this script)",
                file=sys.stderr,
            )
        print("\nRun `python3 scripts/sbom.py` and commit the result.", file=sys.stderr)
        return 1
    print(f"sbom.cdx.json matches Cargo.lock: {count} components")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
