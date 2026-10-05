#!/usr/bin/env python3
"""Fail if a shell script calls one of its own functions before defining it.

Bash resolves function names at call time, so a function defined below its first
call site is simply "command not found" when that line runs. Nothing catches it
ahead of time: `bash -n` only parses, `shellcheck` does not track definition
order across the file, and the bug hides completely if the call sits on a branch
the usual test run does not take.

That is not hypothetical. `image/build.sh` called `unmount_under_work` from the
branch taken when OUBLIETTE_REUSE_ROOT is unset, and the helper was defined 340
lines further down. Every local run had used the reuse path, so the first thing
to execute that line was CI, which died with exit 127 before building anything.

The parsing is deliberately shallow -- it looks for `name()` definitions and for
the same name used as the first word of a command -- because the alternative is
a shell parser. Comments and here-documents are skipped, since both routinely
contain words that would otherwise look like calls.
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

DEF = re.compile(r'^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{?')
# A call is the name at the start of a command: line start, or after one of the
# separators that begin a new command. Assignments and definitions are excluded by
# requiring that what follows is not `=` or `()`.
HEREDOC = re.compile(r'<<-?\s*[\'"]?([A-Za-z_][A-Za-z0-9_]*)[\'"]?')


def strip_heredocs(lines):
    """Blank out here-document bodies, keeping line numbers intact."""
    out = []
    terminator = None
    for raw in lines:
        if terminator is not None:
            out.append('')
            if raw.strip() == terminator:
                terminator = None
            continue
        out.append(raw)
        # Only treat it as a here-document if the line is not a comment.
        code = raw.split('#', 1)[0] if not raw.lstrip().startswith('#') else ''
        found = HEREDOC.search(code)
        if found:
            terminator = found.group(1)
    return out


def definitions(lines):
    found = {}
    for n, raw in enumerate(lines, 1):
        if raw.lstrip().startswith('#'):
            continue
        m = DEF.match(raw)
        if m and m.group(1) not in found:
            found[m.group(1)] = n
    return found


def first_call(lines, name, def_line):
    """Line of the first use of `name` as a command, or None."""
    # Either at the start of a command, or as the body of `trap '...'`.
    pattern = re.compile(
        r'(?:^|[;&|]\s*|\bthen\s+|\belse\s+|\bdo\s+|\{\s*|\(\s*|^\s*)'
        + re.escape(name) + r'(?![A-Za-z0-9_])\s*(?![=(])'
    )
    for n, raw in enumerate(lines, 1):
        if n == def_line or raw.lstrip().startswith('#'):
            continue
        code = raw.split('#', 1)[0]
        if DEF.match(raw) and DEF.match(raw).group(1) == name:
            continue
        if pattern.search(code):
            return n
    return None


def check(path):
    lines = strip_heredocs(path.read_text(encoding='utf-8').splitlines())
    problems = []
    for name, def_line in definitions(lines).items():
        call = first_call(lines, name, def_line)
        if call is not None and call < def_line:
            problems.append((name, call, def_line))
    return problems


def main():
    scripts = sorted(
        p for p in REPO.rglob('*.sh')
        if 'target' not in p.parts and 'out' not in p.parts
    )
    if not scripts:
        print('no shell scripts found', file=sys.stderr)
        return 1

    bad = 0
    for path in scripts:
        for name, call, def_line in check(path):
            rel = path.relative_to(REPO)
            print(
                f'{rel}:{call}: {name}() is called here but not defined until '
                f'line {def_line}; bash will not have it yet',
                file=sys.stderr,
            )
            bad += 1

    if bad:
        print(
            f'\n{bad} function(s) used before definition. Move the definition above '
            f'its first call.',
            file=sys.stderr,
        )
        return 1

    print(f'checked {len(scripts)} shell scripts')
    print('every function is defined before it is called')
    return 0


if __name__ == '__main__':
    sys.exit(main())
