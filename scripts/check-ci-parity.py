#!/usr/bin/env python3
"""Every command the CI workflow runs must also be run by `scripts/ci.sh`.

The workflow and the local runner are two implementations of one list of checks, and
two implementations drift. The way they drift is always the same direction: a check is
added to `.github/workflows/ci.yml` because that is where CI lives, and nobody adds it
to the script, so the script keeps printing green for a smaller and smaller set.

So this reads the `run:` steps out of the workflow, reduces each to the commands it
invokes, and requires each of those to appear in `scripts/ci.sh`. It does not check the
reverse: the script is allowed to do more, and does -- it has to decide what this
machine can run, which the workflow never has to.

What it deliberately does not do is compare the commands character for character. The
script wraps root commands in a helper and splits long ones across lines, so an exact
match would fail on formatting and get silenced. It matches on the distinctive part:
the program and its subcommand or script path.
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORKFLOW = REPO / ".github/workflows/ci.yml"
SCRIPT = REPO / "scripts/ci.sh"

# Steps that are setup rather than checking: installing packages, adding a target,
# freeing disk, printing versions. The script does not reproduce them because on a
# developer machine they are the machine's own business -- and `ci.sh` reports what is
# missing by name instead of installing it.
SETUP = re.compile(
    r"apt-get|rustup target add|rm -rf /usr/share|df -h|--version|"
    r"modprobe|/proc/filesystems|mount\.exfat-fuse|echo |ls -l|wc -l|awk |"
    r"OUBLIETTE_KEEP_WORK|set -euo"
)

# The distinctive head of a command: `cargo test -p name --test thing`, `./tests/x.sh`,
# `python3 scripts/x.py`, `shellcheck`.
INTERESTING = re.compile(
    r"(?:^|\s)(?:sudo -E env \"PATH=\$PATH\" )?"
    r"(\./tests/[\w.-]+\.sh"
    r"|\./scripts/[\w.-]+\.sh"
    r"|\./image/build\.sh"
    r"|python3 scripts/[\w.-]+\.py"
    r"|cargo (?:test|clippy|fmt|doc|build|deny)[^\n|&;]*"
    r"|shellcheck[^\n|&;]*)"
)


def commands_in_workflow() -> list[tuple[str, str]]:
    """Each (step name, command) the workflow runs that is a check rather than setup."""
    # Comments out first. The workflow is heavily commented and several of those
    # comments name the very tools the pattern below looks for -- "neither bash -n nor
    # shellcheck catches it" is prose, not a step. Matching it would have produced a
    # demand to add a sentence to the script.
    text = "\n".join(
        line for line in WORKFLOW.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    out: list[tuple[str, str]] = []
    step_name = "(unnamed)"
    for block in text.split("\n      - "):
        m = re.search(r"name:\s*(.+)", block)
        if m:
            step_name = m.group(1).strip()
        for cmd in INTERESTING.findall(block):
            cmd = cmd.strip()
            if SETUP.search(cmd):
                continue
            out.append((step_name, cmd))
    return out


def normalize(cmd: str) -> str:
    """Reduce a command to what identifies it, so formatting differences do not matter.

    Drops the root wrapper, collapses whitespace, and throws away trailing test-runner
    arguments -- `-- --test-threads=1` is how the command is run, not which check it is.
    """
    cmd = re.sub(r'^sudo -E env "PATH=\$PATH" ', "", cmd)
    cmd = re.sub(r"\s+", " ", cmd).strip()
    cmd = re.sub(r"\s+--\s+--test-threads=\d+$", "", cmd)
    cmd = re.sub(r"^\./", "", cmd)
    return cmd


def main() -> int:
    if not WORKFLOW.exists() or not SCRIPT.exists():
        print(f"missing {WORKFLOW} or {SCRIPT}", file=sys.stderr)
        return 1

    script = re.sub(r"\s+", " ", SCRIPT.read_text(encoding="utf-8"))
    wanted = commands_in_workflow()
    if not wanted:
        # A regex that matches nothing would pass this file silently forever.
        print("found no commands in the workflow, so this checked nothing", file=sys.stderr)
        return 1

    missing = []
    for step, cmd in wanted:
        needle = normalize(cmd)
        if needle and needle not in script:
            missing.append((step, needle))

    if missing:
        print("the CI workflow runs checks that scripts/ci.sh does not:")
        for step, needle in missing:
            print(f"  {step}")
            print(f"    {needle}")
        print()
        print("Add them to scripts/ci.sh, or this repository has a local runner that")
        print("reports green for less than CI checks.")
        return 1

    print(f"checked {len(wanted)} workflow commands against scripts/ci.sh")
    print("the local runner covers every check the workflow runs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
