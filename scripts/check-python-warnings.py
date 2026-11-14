#!/usr/bin/env python3
"""Fail if any Python source in this repository compiles with a warning.

Python warns rather than refuses when a string literal carries an escape sequence it
does not know, such as a backslash before a backtick. The warning goes to stderr once,
at compile time, and nothing in a pipeline that reads only the script's last line ever
sees it -- which is how one sat in scripts/check-doc-links.py through every run of the
suite that calls it. Each Python release moves such warnings closer to errors, so a
script that warns today is a script that stops running on some future interpreter,
in the middle of a check that would then report nothing at all.

So every script is compiled here with warnings turned into errors. Compiling is not
running: nothing is imported and nothing is executed, so a checker that needs the
network or root is as checkable as one that does not, and no bytecode is written.
"""

from __future__ import annotations

import sys
import tempfile
import warnings
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# Where this repository keeps Python: the checkers and the harness. A directory added
# later must be added here, which is the one way a script can escape this check.
SOURCE_DIRS = ("scripts", "tests")


def sources() -> list[Path]:
    found: list[Path] = []
    for name in SOURCE_DIRS:
        found.extend(sorted((REPO / name).glob("*.py")))
    return found


def problem_with(path: Path) -> str | None:
    """What the compiler says about `path`, warnings included, or None if nothing."""
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return f"{path}: cannot be read as UTF-8: {e}"
    with warnings.catch_warnings():
        # Every category, not only SyntaxWarning: a DeprecationWarning raised at
        # compile time is the same kind of silent clock.
        warnings.simplefilter("error")
        try:
            compile(source, str(path), "exec")
        except SyntaxError as e:
            # A SyntaxWarning turned into an error arrives as a SyntaxError, as does a
            # plain syntax error; both are reasons the script would not run.
            return f"{path}:{e.lineno}: {e.msg}"
        except Warning as w:
            return f"{path}: {type(w).__name__}: {w}"
    return None


def self_check() -> list[str]:
    """The check can tell a warning from a clean file, proven on files it writes."""
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        warns = Path(tmp) / "warns.py"
        # A backslash before a character Python gives no meaning to.
        warns.write_text('x = "\\d"\n', encoding="utf-8")
        clean = Path(tmp) / "clean.py"
        clean.write_text('x = r"\\d"\n', encoding="utf-8")
        broken = Path(tmp) / "broken.py"
        broken.write_text("def (:\n", encoding="utf-8")
        if problem_with(warns) is None:
            problems.append("self-check: a stray escape sequence was not reported")
        if problem_with(clean) is not None:
            problems.append(f"self-check: a clean file was refused: {problem_with(clean)}")
        if problem_with(broken) is None:
            problems.append("self-check: a syntax error was not reported")
    return problems


def main() -> int:
    problems = self_check()
    files = sources()
    if not files:
        problems.append("no Python sources found under " + ", ".join(SOURCE_DIRS))
    for path in files:
        found = problem_with(path)
        if found is not None:
            problems.append(found)
    if problems:
        print("Python sources that compile with a warning or not at all:")
        for p in problems:
            print(f"  {p}")
        return 1
    print(f"checked {len(files)} Python sources; every one compiles with warnings as errors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
