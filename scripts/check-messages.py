#!/usr/bin/env python3
"""Fail if a message a user will read has a run of spaces in the middle of a sentence.

Long messages in this project are written across source lines with a trailing backslash,
which Rust joins by dropping the newline *and* the indentation that follows it. That is
the right behavior and it is what the code relies on.

What goes wrong is a tool in between. Splice such a literal into a file through anything
that treats a backslash before a newline as its own line continuation -- a shell
heredoc without quoting, a Python string that is not raw -- and the backslash and the
newline vanish while the indentation stays. The literal then carries fourteen spaces in
the middle of a sentence, the code still compiles, every test still passes, and the only
sign is on a user's screen at the moment something has gone wrong for them.

Two of these were in the tree. One told a user their installer image was broken, with
fourteen spaces in the middle of the sentence. Neither was caught by a test, because a
test asserting `.contains("...")` on a phrase picks a phrase from one line and never
spans the join.

Only literals on a single source line are checked, because a run of spaces is only
suspicious once the join has already happened. Indentation inside a literal that is
deliberately multi-line -- a generated GRUB menu, a format string with its own newlines
-- is not this, so anything containing a newline escape is left alone.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# A quoted literal, honoring backslash escapes so an escaped quote does not end it.
LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"')
# Two or more spaces between two words: the signature of an eaten join. Captured with
# the whole word on each side, because what decides is the words and not the two
# characters touching the gap -- see `a_column_not_a_join`.
#
# A colon before the run is excluded, because `label:   value` is how this project
# aligns the columns of `oubliette status` and there is nothing wrong with it. That
# gives up catching a join that happened to land right after a colon, which is the
# right trade: a checker with a false positive is one people learn to pass over, and
# then it catches nothing at all.
SUSPECT = re.compile(r"(?<![\w:])([A-Za-z][\w-]*[,.;]?)  +([A-Za-z][\w-]*)")


def a_column_not_a_join(before: str, after: str) -> bool:
    """Whether a run of spaces is aligning columns rather than hiding an eaten join.

    A gap between two ALL-CAPS tokens is the second kind. The case that brought this
    up is a line of `/proc/locks` quoted verbatim in a test --

        1: FLOCK  ADVISORY  WRITE 1234 fe:00:1925130 0 EOF

    -- which is what the kernel prints, double spaces and all. Rewriting it to a
    single space would have been the easy way out and the wrong one: the parser reads
    it with `split_whitespace`, so single-spaced test data would still pass if someone
    rewrote that parser to split on one space, and the line would have stopped being
    what it claims to be.

    Both sides have to be upper case, not either side, because a real message can
    perfectly well have one: `the ESP` followed by an eaten join is still a bug worth
    reporting. Both sides upper case means a record of fixed fields, which is a thing
    a program printed and this project is quoting, not a sentence a person will read.
    """
    before, after = before.rstrip(",.;"), after.rstrip(",.;")
    return before.isupper() and after.isupper() and len(before) >= 2 and len(after) >= 2


def offenders() -> list[str]:
    found: list[str] = []
    for path in sorted(REPO.rglob("*.rs")):
        if "/target/" in str(path):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith(("//", "/*", "*")):
                continue
            for literal in LITERAL.findall(line):
                # A literal with its own newlines is laying out text on purpose.
                if "\\n" in literal or "\\t" in literal:
                    continue
                for hit in SUSPECT.finditer(literal):
                    if a_column_not_a_join(hit.group(1), hit.group(2)):
                        continue
                    where = literal[max(0, hit.start() - 30) : hit.end() + 30]
                    found.append(f"{path.relative_to(REPO)}:{number}: ...{where}...")
                    break
    return found


def main() -> int:
    found = offenders()
    if found:
        print("these messages carry a run of spaces mid-sentence:", file=sys.stderr)
        for line in found:
            print(f"  {line}", file=sys.stderr)
        print(
            "\nA backslash-newline was eaten by whatever wrote the file, leaving the\n"
            "indentation behind. Write the literal with concat!() of one-line pieces,\n"
            "each ending in a space, which no tool can collapse wrongly.",
            file=sys.stderr,
        )
        return 1
    print("checked every single-line string literal in the Rust sources")
    print("no message carries a run of spaces mid-sentence")
    return 0


if __name__ == "__main__":
    sys.exit(main())
