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
INLINE_CODE = re.compile(r"`[^`]*`")


def strip_code(text: str) -> str:
    """Blank out fenced code blocks and inline code spans.

    Code is not Markdown, and reading it as Markdown produces false positives that
    are impossible to fix in the document: a PowerShell hash literal such as
    ``@{n='GB';e={[int]($_.Size/1GB)}}`` contains ``[int]($_.Size/1GB)``, which is a
    link by the regex and nonsense by any other reading.

    Lines are replaced rather than removed so that nothing downstream has to care
    about line numbers shifting.
    """
    out = []
    in_fence = False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out.append("")
            continue
        if in_fence:
            out.append("")
            continue
        out.append(INLINE_CODE.sub("", line))
    return "\n".join(out)


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    broken: list[str] = []
    checked = 0

    for path in sorted(root.rglob("*.md")):
        # Build directories hold other projects' documentation: `out/` contains a
        # whole bootstrapped Debian root while an image is being built.
        if {"target", "out"} & set(path.parts):
            continue
        for match in LINK.finditer(strip_code(path.read_text(encoding="utf-8"))):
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
