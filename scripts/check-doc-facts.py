#!/usr/bin/env python3
"""Fail if a counted fact stated in the documentation disagrees with the repository.

Prose goes stale quietly. A number in a document is a claim, and a claim nobody checks
is worth less than no claim at all -- a reader who finds one number wrong is right to
stop trusting the rest of the page.

The dependency count is the one that has drifted most here, and it has now drifted
three times: stated as 63 when it was 66, corrected to 66, then left at 66 when adding
Ed25519 catalog signing took it to 78. Each time it was found by reading rather than by
checking, which is the wrong way round for something a script can settle in a
millisecond.

The number of operating systems in the catalog is here for the same reason, pre-emptively
rather than after the fact: it is quoted in two documents, it changes every time the
catalog is refreshed, and it is exactly the kind of number nobody thinks to grep for.

Only counts that can be derived from the repository belong here. Anything needing
judgement -- whether a design is sound, whether a comment explains itself -- is a
reviewer's job and is not mechanised.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Our own crates are not dependencies, so they are excluded from the third-party count
# while still counting as entries in the lock file.
OURS = "oubliette-"

CATALOG = "crates/oubliette-installer/catalog.toml"


def lock_counts() -> tuple[int, int]:
    """(third-party crates, total entries) in Cargo.lock."""
    text = (REPO / "Cargo.lock").read_text(encoding="utf-8")
    names = re.findall(r"^name = \"(.+?)\"$", text, re.M)
    third = [n for n in names if not n.startswith(OURS)]
    return len(third), len(names)


def catalog_count() -> int:
    """How many operating systems the shipped catalog offers."""
    text = (REPO / CATALOG).read_text(encoding="utf-8")
    return len(re.findall(r"^\[\[os\]\]$", text, re.M))


def claims(third: int, total: int, systems: int) -> list[tuple[str, re.Pattern[str], str]]:
    """Each claim: the file, a pattern that must match, and what to do if it does not.

    The patterns deliberately anchor on the surrounding words rather than matching any
    number anywhere, so an unrelated figure on the same line cannot satisfy them and a
    reworded sentence fails loudly instead of silently passing.
    """
    return [
        (
            "README.md",
            re.compile(rf"\b{third} third-party crates\b"),
            f"README.md should say '{third} third-party crates'",
        ),
        (
            "docs/OPENNESS.md",
            re.compile(rf"\b{third} third-party crates, {total} entries in `Cargo\.lock`"),
            f"docs/OPENNESS.md should say '{third} third-party crates, {total} entries "
            f"in `Cargo.lock`'",
        ),
        (
            "README.md",
            re.compile(rf"\b{systems} systems\b"),
            f"README.md should say '{systems} systems'",
        ),
        (
            "docs/INSTALLING.md",
            re.compile(rf"\b{systems} systems are on offer\b"),
            f"docs/INSTALLING.md should say '{systems} systems are on offer'",
        ),
    ]


def duress_entries_say_what_they_open() -> list[str]:
    """Every `[[container]]` example with the duress role must carry `opens`.

    A duress entry has no volume of its own: it is a second passphrase for the container
    named by `opens`. One with its own size and extent opens a volume nobody prepared,
    and the duress unlock then destroys the decoy that was prepared -- which is what the
    code used to do, in contradiction of four separate documents.

    The code refuses it now, and the shape is pinned by unit tests. This is here for the
    copies the compiler cannot see: recipe examples in the documentation, and the recipes
    the shell integration tests write with a heredoc. Both drifted when the format
    changed -- the examples went on showing the old shape, and two test scripts went on
    writing it, which CI caught only because it provisions for real. This catches the
    same mistake in a second, cheaper and more precise.
    """
    problems: list[str] = []
    # Markdown, shell and Rust all spell a container entry the same way in these files.
    for path in sorted(REPO.glob("docs/*.md")) + sorted(REPO.glob("tests/*.sh")) + [
        REPO / "README.md"
    ]:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        # Split on the entry marker and look at each entry's own lines.
        for block in text.split("[[container]]")[1:]:
            # An entry ends at the next blank-line-separated section or fence.
            entry: list[str] = []
            for line in block.splitlines():
                stripped = line.strip()
                if stripped.startswith("[[") or stripped.startswith("```") or stripped == "EOF":
                    break
                entry.append(stripped)
            body = "\n".join(entry)
            if 'role = "duress"' not in body:
                continue
            name = next(
                (l.split("=", 1)[1].strip() for l in entry if l.startswith("name =")),
                "<unnamed>",
            )
            rel = path.relative_to(REPO)
            if "opens =" not in body:
                problems.append(
                    f"{rel}: duress container {name} does not say what it opens "
                    "(add `opens = \"<the decoy>\"`)"
                )
            size = next(
                (l.split("=", 1)[1].strip() for l in entry if l.startswith("bytes =")),
                None,
            )
            if size is not None and size != "0":
                problems.append(
                    f"{rel}: duress container {name} asks for {size} bytes; a duress "
                    "entry has no volume of its own and must be `bytes = 0`"
                )
    return problems


def main() -> int:
    third, total = lock_counts()
    systems = catalog_count()
    problems: list[str] = []

    for name, pattern, remedy in claims(third, total, systems):
        path = REPO / name
        if not path.exists():
            problems.append(f"{name}: missing")
            continue
        if not pattern.search(path.read_text(encoding="utf-8")):
            problems.append(f"{name}: {remedy}")

    problems.extend(duress_entries_say_what_they_open())

    print(f"Cargo.lock: {third} third-party crates, {total} entries")
    print(f"{CATALOG}: {systems} operating systems")
    if problems:
        print("documentation disagrees with the repository:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        print(
            "\nUpdate the prose, not this script, unless the sentence itself changed.",
            file=sys.stderr,
        )
        return 1
    print(f"checked {len(claims(third, total, systems))} counted claims")
    print("checked every duress container example")
    print("the documentation agrees with the repository")
    return 0


if __name__ == "__main__":
    sys.exit(main())
