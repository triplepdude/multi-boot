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

import os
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
    # At the start of a command, or as the body of a `trap`.
    #
    # The trap forms were claimed by the comment that used to be here and matched by
    # none of the alternation: the word after `trap ` is preceded by a space, which is
    # not a line start, a `;&|`, a `then`/`else`/`do`, a brace or a paren. So every
    # `trap <func> EXIT` in this repository was invisible, and a cleanup handler defined
    # below its own trap passed. Measured on tests/initramfs_sandbox.sh, whose only call
    # site is `trap close_mapper EXIT`: moving the definition forty lines below the trap
    # still printed "every function is defined before it is called" and exited 0, while
    # the same shape run under `set -eu` exits 127 with "close_mapper: command not
    # found" and the handler never runs -- which is the leak the comment above that trap
    # says it exists to stop. The same blindness covered image/build.sh's
    # `trap 'chroot_fs_down' EXIT`, which unmounts a chroot.
    #
    # Quoted and unquoted both, since both spellings are in the tree.
    #
    # And the condition forms: `if f`, `elif f`, `while f`, `until f`, `! f`. Also
    # claimed by nothing and matched by nothing, so a function used only as a
    # condition -- which is how every capability probe in tests/ is used -- could be
    # defined below its call and pass. In a condition the runtime failure is quieter
    # than 127: "command not found" is the condition being false, and the script takes
    # the other branch.
    pattern = re.compile(
        r'(?:^|[;&|]\s*|\bthen\s+|\belse\s+|\bdo\s+|\{\s*|\(\s*|^\s*'
        + r'|\bif\s+|\belif\s+|\bwhile\s+|\buntil\s+|!\s*'
        + r'|\btrap\s+[\'"]?)'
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


SKIP_DIRS = {'target', 'out', '.git', '__pycache__', 'node_modules'}


def is_shell(path):
    """Whether a file is a shell script, by shebang."""
    try:
        with path.open('rb') as f:
            first = f.readline(256)
    except OSError:
        return False
    if not first.startswith(b'#!'):
        return False
    # `#!/bin/sh`, `#!/usr/bin/env bash`, `#!/bin/dash`. Not python, not node.
    return any(tok in first for tok in (b'sh', b'bash', b'dash')) and not any(
        tok in first for tok in (b'python', b'node', b'perl', b'ruby')
    )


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


def shell_scripts(root=REPO):
    """Every shell script in the tree: by extension, and by shebang.

    By extension alone this missed four of them, and they were the four where a 127
    costs most. The repository's own definition of its shell scripts was the find
    expression in `scripts/ci.sh` and the workflow -- `*.sh`, `oubliette-askpass`, and
    anything under `usr/local/bin/` -- which was 22 files, where `rglob('*.sh')` found 18.
    Unchecked were `boot/initramfs/oubliette-askpass` (a diversion of Debian's cryptsetup
    askpass, since removed from the tree because nothing installed it anywhere),
    `image/overlay/usr/local/bin/oubliette-kiosk` (whose failure is the black screen its
    service's OnFailure= exists for), `oubliette-selftest` and `oubliette-kiosk-fallback`.
    Measured: adding a call above its definition in `oubliette-kiosk` left this script
    printing "checked 18 shell scripts / every function is defined before it is called"
    and exiting 0; the same bytes copied to a `.sh` name were reported.

    Asking the shebang rather than copying that find expression, because a third copy of
    one list is a third thing to drift. A shell script is a file that says it is one.
    """
    out = []
    for path in files_under(root):
        if not path.is_file():
            continue
        if path.suffix == '.sh' or is_shell(path):
            out.append(path)
    return sorted(set(out))


def check(path):
    lines = strip_heredocs(path.read_text(encoding='utf-8').splitlines())
    problems = []
    for name, def_line in definitions(lines).items():
        call = first_call(lines, name, def_line)
        if call is not None and call < def_line:
            problems.append((name, call, def_line))
    return problems


# The shapes a call can take, each with the definition below it. Checked against the
# checker itself before it checks the tree, because this script has twice been found
# blind to a shape -- trap, then the conditions -- while printing that every function
# was defined before its call.
SELF_CHECK = [
    'f\n',
    'x; f\n',
    'if true; then f; fi\n',
    'trap f EXIT\n',
    'if f; then :; fi\n',
    'if ! f; then :; fi\n',
    'elif f; then :\n',
    'while f; do break; done\n',
    'until f; do break; done\n',
    '! f\n',
]


def self_check():
    import tempfile
    blind = []
    with tempfile.TemporaryDirectory() as d:
        for shape in SELF_CHECK:
            p = Path(d) / 'shape.sh'
            p.write_text('#!/bin/sh\n' + shape + 'f() { :; }\n')
            if not list(check(p)):
                blind.append(shape.strip())
        # The walk stays out of the directories that are not this repository's: a
        # script under out/ is not found, and the same bytes beside it are.
        root = Path(d) / 'tree'
        (root / 'out' / 'work').mkdir(parents=True)
        (root / 'out' / 'work' / 'skipped.sh').write_text('#!/bin/sh\nf\nf() { :; }\n')
        (root / 'seen.sh').write_text('#!/bin/sh\nf() { :; }\n')
        if [p.name for p in shell_scripts(root)] != ['seen.sh']:
            blind.append('the walk into out/ (it must be pruned, not filtered)')
    return blind


def main():
    blind = self_check()
    if blind:
        print('this checker cannot see a call written as: ' + ', '.join(repr(b) for b in blind), file=sys.stderr)
        return 1
    scripts = shell_scripts()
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
