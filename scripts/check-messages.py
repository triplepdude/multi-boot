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

import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# A quoted literal, honoring backslash escapes so an escaped quote does not end it.
LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"')
# Two or more spaces between two words: the signature of an eaten join. Captured with
# the whole token on each side, because what decides is the tokens and not the two
# characters touching the gap -- see `a_column_not_a_join`.
#
# What counts as a token on the left is anything a sentence can end a word with: a
# word, a closing backtick, bracket or brace (a code span, a parenthesis, a format
# placeholder), a question or exclamation mark, a digit, and an optional comma, full
# stop or semicolon after it. The first version of this accepted a letter-initial word
# and nothing else, so an eaten join after "`path`", after "(see above)", after "{}",
# after "why?" or after "3" was invisible -- and the join is no less eaten for landing
# there. On the right, only a word or a backtick may follow: a run of spaces before a
# placeholder or a parenthesis is how this project aligns the columns of its reports
# ("  ok       {}" against "  MISMATCH {}", "secret key  {}  (mode 0600)"), and a
# quote is excluded on the left because `echo '  (loop)/...'` in a GRUB fixture opens
# one rather than closing it. Both were measured against the tree before being
# excluded, and both sit in the clean list below so they stay excluded on purpose.
#
# A colon before the run is excluded, because `label:   value` is how this project
# aligns the columns of `oubliette status` and there is nothing wrong with it. That
# gives up catching a join that happened to land right after a colon, which is the
# right trade: a checker with a false positive is one people learn to pass over, and
# then it catches nothing at all.
SUSPECT = re.compile(r"(\S*[\w`)}\]?!][,.;]?)  +([A-Za-z`][\w-]*)")

# Literals this checker must flag, and literals it must leave alone, run before the
# repository is looked at. A checker that stopped seeing its own examples would go on
# printing a green line for every file; this is what makes that impossible to miss.
SELF_CHECK_FLAGGED = [
    "the ESP  was not written",
    "the `path`  was not found",
    "see the note above (and below)  before continuing",
    "why not?  Because nothing was written",
    "wrote {}  bytes to the stick",
    "wrote 3  bytes to the stick",
    "the stick,  which was just plugged in",
]
SELF_CHECK_CLEAN = [
    "label:   value",
    "1: FLOCK  ADVISORY  WRITE 1234",
    "  ok       {}",
    "  {:<40} {:>10}  {:?}  {}",
    "a single space between words",
    "stick:       {}",
    "  secret key  {}  (mode 0600)",
    "  ERROR    {}  ({e})",
    "echo '  (loop)/isolinux/vmlinuz0 + (loop)/isolinux/initrd0.img'",
]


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


SKIP_DIRS = {"target", "out", ".git", "__pycache__", "node_modules"}


def files_under(root):
    """Every file under `root`, without ever entering a directory in SKIP_DIRS.

    Pruned while walking, not filtered afterwards. `rglob` with a filter on the result
    still descends into everything first, and two of the directories it descended into
    are not this repository's: `target/` is cargo's, tens of thousands of files, and
    `out/work/root/` is a bootstrapped Debian root while an image is being built, with
    the host's /proc mounted inside it. Testing `is_file()` on an entry under that
    /proc raised PermissionError -- the stat of another namespace's `/proc/1/cwd` --
    and this checker died mid-run with a traceback instead of an answer, on a tree it
    had no business reading.
    """
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        found.extend(Path(dirpath) / name for name in sorted(filenames))
    return found


def offenders(root: Path = REPO) -> list[str]:
    found: list[str] = []
    for path in files_under(root):
        if path.suffix != ".rs":
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith(("//", "/*", "*")):
                continue
            for literal in LITERAL.findall(line):
                # A literal with its own newlines is laying out text on purpose.
                if "\\n" in literal or "\\t" in literal:
                    continue
                if not flags(literal):
                    continue
                hit = next(
                    h for h in SUSPECT.finditer(literal)
                    if not a_column_not_a_join(h.group(1), h.group(2))
                )
                where = literal[max(0, hit.start() - 30) : hit.end() + 30]
                found.append(f"{path.relative_to(root)}:{number}: ...{where}...")
    return found


def flags(literal: str) -> bool:
    """Whether one literal, already known to be single-line, would be reported."""
    for hit in SUSPECT.finditer(literal):
        if a_column_not_a_join(hit.group(1), hit.group(2)):
            continue
        return True
    return False


def self_check() -> list[str]:
    """The examples above, through the same decision the repository is held to."""
    problems: list[str] = []
    for literal in SELF_CHECK_FLAGGED:
        if not flags(literal):
            problems.append(f"self-check: {literal!r} should be flagged and is not")
    for literal in SELF_CHECK_CLEAN:
        if flags(literal):
            problems.append(f"self-check: {literal!r} is flagged and should not be")
    # The walk stays out of the directories that are not this repository's: the same
    # flagged literal under target/ and out/ is not reported, and beside them it is.
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        line = 'let m = "' + SELF_CHECK_FLAGGED[0] + '";\n'
        for sub in ("target", "out", "src"):
            (root / sub).mkdir()
            (root / sub / "same.rs").write_text(line, encoding="utf-8")
        found = offenders(root)
        if len(found) != 1 or not found[0].startswith("src/same.rs:"):
            problems.append(f"self-check: the walk must report src/same.rs alone, not {found}")
    return problems


def main() -> int:
    broken = self_check()
    if broken:
        print("check-messages.py no longer recognizes its own examples:", file=sys.stderr)
        for line in broken:
            print(f"  {line}", file=sys.stderr)
        return 1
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
    print(
        f"self-check: {len(SELF_CHECK_FLAGGED)} literals flagged, "
        f"{len(SELF_CHECK_CLEAN)} left alone, as they should be"
    )
    print("checked every single-line string literal in the Rust sources")
    print("no message carries a run of spaces mid-sentence")
    return 0


if __name__ == "__main__":
    sys.exit(main())
