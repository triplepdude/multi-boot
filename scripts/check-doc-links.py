#!/usr/bin/env python3
"""Fail if any relative Markdown link in the repository points at a missing file.

Documentation that links to documents which do not exist is worse than documentation
with gaps, because it implies the gap has been filled. This is cheap to check, so it is
checked rather than remembered.
"""

from __future__ import annotations

import pathlib
import re
import sys

LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
EXTERNAL = ("http://", "https://", "#", "mailto:")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    broken: list[str] = []
    checked = 0

    for path in sorted(root.rglob("*.md")):
        # Build directories hold other projects' documentation: `out/` contains a
        # whole bootstrapped Debian root while an image is being built.
        if {"target", "out"} & set(path.parts):
            continue
        for match in LINK.finditer(path.read_text(encoding="utf-8")):
            target = match.group(2)
            if target.startswith(EXTERNAL):
                continue
            checked += 1
            # Strip any anchor; we check the file exists, not the heading.
            resolved = (path.parent / target.split("#", 1)[0]).resolve()
            if not resolved.exists():
                rel = path.relative_to(root)
                broken.append(f"{rel}: [{match.group(1)}]({target})")

    print(f"checked {checked} relative links")
    if broken:
        print("broken links:", file=sys.stderr)
        for item in broken:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("all relative links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
