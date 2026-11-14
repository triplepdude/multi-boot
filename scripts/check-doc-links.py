#!/usr/bin/env python3
"""Fail if a relative Markdown link points at a missing file, or an anchor at no heading.

Documentation that links to documents which do not exist is worse than documentation
with gaps, because it implies the gap has been filled. This is cheap to check, so it is
checked rather than remembered.

Anchors are checked for the same reason, and because they are easier to get wrong: a
heading reads "Put the images on it" and the obvious guess at its anchor,
`#put-images-on-it`, is silently wrong. GitHub renders such a link happily and it
simply does nothing when clicked. One was written and caught this way.
"""

from __future__ import annotations

import os
import pathlib
import re
import sys

LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
EXTERNAL = ("http://", "https://", "mailto:")
INLINE_CODE = re.compile(r"`[^`]*`")
HEADING = re.compile(r"^#{1,6}\s+(.*)")


def slug(heading: str) -> str:
    """GitHub's anchor for a heading: lowercased, punctuation dropped, spaces hyphened."""
    text = heading.strip().lower()
    text = re.sub(r"[`*_\[\]()]", "", text)
    text = re.sub(r"[^\w\s-]", "", text)
    return re.sub(r"\s+", "-", text)


def anchors(text: str) -> set[str]:
    """Every anchor a document defines through its headings."""
    return {slug(m.group(1)) for line in text.split("\n") if (m := HEADING.match(line))}


def strip_code(text: str, filler: str = "") -> str:
    """Blank out fenced code blocks and inline code spans.

    Code is not Markdown, and reading it as Markdown produces false positives that
    are impossible to fix in the document: a PowerShell hash literal such as
    ``@{n='GB';e={[int]($_.Size/1GB)}}`` contains ``[int]($_.Size/1GB)``, which is a
    link by the regex and nonsense by any other reading.

    Lines are replaced rather than removed so that nothing downstream has to care
    about line numbers shifting.

    `filler` is what an inline span collapses to. Deleting it is right for working out
    a heading's anchor, and wrong for finding links: a link whose label is
    code-formatted, `[` + backtick + `packages.list` + backtick + `](packages.list)`,
    collapses to `[](...)` and
    stops looking like a link at all, so it was silently never checked. A one-character
    filler keeps the label non-empty while still taking any brackets out of the span.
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
        out.append(INLINE_CODE.sub(filler, line))
    return "\n".join(out)



SKIP_DIRS = {"target", "out", ".git", "__pycache__", "node_modules"}


def files_under(root: pathlib.Path) -> list[pathlib.Path]:
    """Every file under `root`, without ever entering a directory in SKIP_DIRS.

    Pruned while walking, not filtered afterwards. `rglob` with a filter on the result
    still descends into everything first, and two of the directories it descended into
    are not this repository's: `target/` is cargo's, tens of thousands of files, and
    `out/work/root/` is a bootstrapped Debian root while an image is being built, with
    the host's /proc mounted inside it and a /usr/share/doc full of other projects'
    Markdown. The comment this replaces said the tree was "walked rather than
    rglob'd" while the code still called rglob; the sibling checker for shell scripts,
    written the same way, died on that /proc with a PermissionError mid-run.
    """
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        found.extend(pathlib.Path(dirpath) / name for name in sorted(filenames))
    return found


def markdown_files(root: pathlib.Path) -> list[pathlib.Path]:
    return [p for p in files_under(root) if p.suffix == ".md"]


def self_check() -> list[str]:
    """The walk lists a document beside out/ and nothing under it."""
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d)
        (root / "out" / "work").mkdir(parents=True)
        (root / "out" / "work" / "skipped.md").write_text("[x](nowhere.md)\n", encoding="utf-8")
        (root / "seen.md").write_text("# Seen\n", encoding="utf-8")
        names = [p.name for p in markdown_files(root)]
    if names != ["seen.md"]:
        return [f"self-check: the walk must list seen.md alone, not {names}"]
    return []


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    blind = self_check()
    if blind:
        for item in blind:
            print(item, file=sys.stderr)
        return 1
    broken: list[str] = []
    checked = 0
    paths = markdown_files(root)

    for path in paths:
        raw = path.read_text(encoding="utf-8")
        own = anchors(strip_code(raw))
        for match in LINK.finditer(strip_code(raw, "x")):
            target = match.group(2)
            if target.startswith(EXTERNAL):
                continue
            checked += 1
            rel = path.relative_to(root)
            file_part, _, anchor = target.partition("#")
            if file_part:
                resolved = (path.parent / file_part).resolve()
                if not resolved.exists():
                    broken.append(f"{rel}: [{match.group(1)}]({target}) - no such file")
                    continue
                # An anchor into another document is only checkable if we read it.
                if anchor and resolved.suffix == ".md":
                    other = anchors(strip_code(resolved.read_text(encoding="utf-8")))
                    if anchor not in other:
                        broken.append(
                            f"{rel}: [{match.group(1)}]({target}) - no such heading "
                            f"in {resolved.name}"
                        )
            elif anchor and anchor not in own:
                broken.append(
                    f"{rel}: [{match.group(1)}]({target}) - no heading with that anchor"
                )

    print(f"checked {checked} relative links and anchors")
    if broken:
        print("broken links:", file=sys.stderr)
        for item in broken:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("all relative links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
