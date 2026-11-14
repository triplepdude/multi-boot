#!/usr/bin/env python3
"""`scripts/ci.sh` must run every check `.github/workflows/ci.yml` runs.

The workflow and the local runner are two implementations of one list, and two
implementations drift. The drift has a direction: a check is added to the workflow,
because that is where CI lives, and the script keeps printing green for a smaller set
than it used to.

# How this one works, and why the first one did not

The first version of this file reduced the workflow's commands to regexes and looked
for each in the *text* of `scripts/ci.sh`. An audit took it apart:

  * the haystack was the whole file with whitespace collapsed, so a `run_check` display
    name satisfied the search. Several display names were the command string verbatim.
    A check could be deleted outright and this still passed -- which is the one thing
    it exists to prevent.
  * environment was never compared at all, so the workflow setting
    OUBLIETTE_REQUIRE_REPRODUCIBLE and OUBLIETTE_KEEP_WORK as *step* env went unnoticed
    and the reproducibility check skipped itself while the script printed `ok`.
  * the command pattern was an allowlist of shapes, so a step of a shape nobody had
    thought of was simply invisible.
  * comments in the workflow matched it, producing demands to add prose to a script.

So this version does not read either file as text. It parses the workflow as YAML and
asks `scripts/ci.sh --manifest` what it will run -- a manifest the script prints from
the same table it executes, so it cannot describe something it does not do. Then it
compares two lists.

Every workflow step must be accounted for: matched in the manifest, or named in
EXEMPT below with a reason. An exemption that matches nothing is itself an error,
because a stale exemption is how a check disappears quietly.
"""

import re
import subprocess
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - depends on the machine, not the code
    print(
        "this needs PyYAML (python3 -m pip install pyyaml, or apt install python3-yaml).\n"
        "It is not optional: without it this check cannot run, and a check that\n"
        "skips itself is the thing it exists to catch.",
        file=sys.stderr,
    )
    sys.exit(1)

REPO = Path(__file__).resolve().parent.parent
WORKFLOW = REPO / ".github/workflows/ci.yml"
SCRIPT = REPO / "scripts/ci.sh"

# Steps the local runner deliberately does not reproduce, each with the reason. These
# are setup on a throwaway runner and somebody's own machine here: this script reports
# a missing tool by name rather than installing it, and nobody wants a check script
# apt-getting things or deleting /usr/share/dotnet.
#
# Matched against the step's name, or against its `uses:` when it has no name.
EXEMPT = {
    "actions/checkout": "the local tree is already checked out",
    "dtolnay/rust-toolchain": "the local toolchain is whatever the machine has",
    "Swatinem/rust-cache": "caching is a runner concern",
    "actions/upload-artifact": "artifacts are for the runner's retention, not a local run",
    "install the tools provisioning shells out to": "reported as missing, never installed",
    "install the build tools": "reported as missing, never installed",
    "free up disk space": "nobody's development machine wants /usr/share/dotnet deleted",
    "add the musl target": "reported as missing, never installed",
    "whether device-mapper is available": "the script probes this itself, to gate on it",
    "how exFAT will be mounted": "the script probes this itself, to gate on it",
    "record tool versions": "diagnostic output, not a check",
    "what went into it": "diagnostic output, not a check",
}

# Commands inside a `run:` block that are shell plumbing rather than a check.
# Whole words, followed by a space or the end of the line: `ls` is plumbing, `lsblk` is
# not, and the first version's prefix match let `find ... -exec shellcheck`, `lsblk`,
# `rmdir`, `setpriv ... cargo test` and anything else starting with one of these words
# fall out of the comparison -- which is a check the workflow runs and the script can
# omit while this prints that it covers everything.
PLUMBING = re.compile(
    r"^\s*$"
    r"|^(set|if|then|else|elif|fi|for|do|done|while|echo|printf|exit|ls|df|cat"
    r"|sudo apt-get|apt-get|rustup|rm|awk|wc|grep|sed|sudo rm|sudo sh"
    r"|sudo modprobe)(?=\s|$)"
    r"|^(hits=|found=|\}|\{|#)"
)


def workflow_steps(doc: dict) -> list[dict]:
    """Every step of every job, as dicts with name/run/uses/env.

    A step's env is the job's env with the step's own on top, which is what the step
    sees: a flag set once on the job -- the natural place for one two steps share --
    used to be invisible here, so the workflow could require something the script
    never exported and this would not say so.
    """
    steps = []
    for job_name, job in (doc.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            env = dict(job.get("env") or {})
            env.update(step.get("env") or {})
            steps.append(
                {
                    "job": job_name,
                    "name": step.get("name") or step.get("uses") or "(unnamed)",
                    "run": step.get("run") or "",
                    "uses": step.get("uses") or "",
                    "env": env,
                }
            )
    return steps


def self_check() -> list[str]:
    """What this checker must be able to see, checked before it looks at the tree."""
    wrong = []
    for line in ["find boot -name '*.sh' -exec shellcheck {} +", "lsblk -o NAME", "rmdir out",
                 "setpriv --reuid 1000 cargo test", "sudo shellcheck tests/x.sh", "cargo test -p x"]:
        if PLUMBING.match(line):
            wrong.append(f"treats {line!r} as plumbing")
    for line in ["ls -l out/", "rm -rf out/work", "sudo sh -c 'true'", "echo done", "# a comment", "}"]:
        if not PLUMBING.match(line):
            wrong.append(f"does not treat {line!r} as plumbing")
    doc = {"jobs": {"image": {"env": {"OUBLIETTE_REQUIRE_X": "1"}, "steps": [{"run": "true"}]}}}
    if "OUBLIETTE_REQUIRE_X" not in workflow_env({}, workflow_steps(doc)):
        wrong.append("does not see a flag set on a job rather than a step")
    return wrong


def workflow_env(doc_env: dict, steps: list[dict]) -> set[str]:
    """Every OUBLIETTE_* the workflow sets, top-level and per step."""
    names = {k for k in doc_env if k.startswith("OUBLIETTE_")}
    for step in steps:
        names |= {k for k in step["env"] if k.startswith("OUBLIETTE_")}
    return names


def commands_in(run_block: str) -> list[str]:
    """The lines of a `run:` block that invoke something worth checking for."""
    out = []
    for raw in run_block.splitlines():
        line = raw.strip()
        if not line or PLUMBING.match(line):
            continue
        out.append(line)
    return out


def normalize(cmd: str) -> str:
    """What identifies a command, so formatting and privilege wrappers do not matter."""
    # The workflow elevates through scripts/as-root.sh, the script through its as_root
    # function, which calls the same file; both are the wrapper, not the command.
    cmd = re.sub(r"^(\./)?scripts/as-root\.sh\s+", "", cmd)
    cmd = re.sub(r"^as_root\s+", "", cmd)
    # Quoting is not part of what a command is, and the two files quote differently:
    # the workflow writes a shell line, while scripts/ci.sh passes an argv that the
    # manifest prints with the quotes already gone.
    cmd = cmd.replace('"', "").replace("'", "")
    cmd = re.sub(r"^env OUBLIETTE_\w+=\S+\s+", "", cmd)
    # `env FOO=bar cmd` and `FOO=bar cmd` are one command written two ways, and the
    # variable is part of what the check *is*: RUSTDOCFLAGS=-D warnings is the whole
    # difference between failing on a broken intra-doc link and printing one. So the
    # prefix is canonicalized to the shell's form rather than dropped, unlike the
    # OUBLIETTE_* flags above, which are compared separately and by name.
    cmd = re.sub(r"^env\s+(?=[A-Za-z_][A-Za-z0-9_]*=)", "", cmd)
    cmd = re.sub(r"\s+--\s+--test-threads=\d+\s*$", "", cmd)
    cmd = re.sub(r"^\./", "", cmd)
    cmd = re.sub(r"\s+", " ", cmd).strip()
    return cmd


def manifest() -> tuple[set[str], set[str], set[str]]:
    """What scripts/ci.sh says it will run, from the table it runs."""
    proc = subprocess.run(
        ["sh", str(SCRIPT), "--manifest"],
        capture_output=True,
        text=True,
        cwd=REPO,
        check=False,
    )
    if proc.returncode != 0:
        print(f"scripts/ci.sh --manifest failed:\n{proc.stderr}", file=sys.stderr)
        sys.exit(1)
    cmds, envs, covers = set(), set(), set()
    for line in proc.stdout.splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "cmd":
            cmds.add(normalize(rest))
        elif kind == "env":
            envs.add(rest.strip())
        elif kind == "for":
            covers.add(rest.strip())
    return cmds, envs, covers


def main() -> int:
    wrong = self_check()
    if wrong:
        for w in wrong:
            print(f"this checker {w}", file=sys.stderr)
        return 1
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = workflow_steps(doc)
    if not steps:
        print("found no steps in the workflow, so this checked nothing", file=sys.stderr)
        return 1

    script_cmds, script_envs, script_covers = manifest()
    if not script_cmds:
        print("scripts/ci.sh --manifest listed no commands", file=sys.stderr)
        return 1

    problems: list[str] = []
    used_exemptions: set[str] = set()

    for step in steps:
        key = next((e for e in EXEMPT if e in step["name"] or e in step["uses"]), None)
        if key:
            used_exemptions.add(key)
            continue
        if step["name"] in script_covers:
            # The script runs a wrapper and says so. Recorded as used, so a workflow
            # step that is renamed or deleted leaves a claim pointing at nothing.
            script_covers.discard(step["name"])
            continue
        if step["uses"]:
            problems.append(
                f'{step["job"]}: step "{step["name"]}" uses an action with no local '
                f"counterpart and no exemption"
            )
            continue
        for cmd in commands_in(step["run"]):
            if normalize(cmd) not in script_cmds:
                problems.append(f'{step["job"]}: "{step["name"]}"\n      {normalize(cmd)}')

    missing_env = workflow_env(doc.get("env") or {}, steps) - script_envs
    for name in sorted(missing_env):
        problems.append(
            f"the workflow sets {name} and scripts/ci.sh does not export it "
            f"(add it to REQUIRE_FLAGS)"
        )

    for claim in sorted(script_covers):
        problems.append(
            f'scripts/ci.sh claims to cover a workflow step named "{claim}", '
            f"and no such step exists"
        )

    stale = set(EXEMPT) - used_exemptions
    for key in sorted(stale):
        problems.append(
            f'the exemption "{key}" matches no step in the workflow any more; '
            f"remove it rather than leaving it to cover something later"
        )

    if problems:
        print("scripts/ci.sh and the CI workflow have drifted:")
        for p in problems:
            print(f"  {p}")
        print()
        print("Either add it to scripts/ci.sh, or add an exemption with the reason.")
        return 1

    checked = sum(len(commands_in(s["run"])) for s in steps if not s["uses"])
    print(f"checked {len(steps)} workflow steps, {checked} commands, "
          f"{len(workflow_env(doc.get('env') or {}, steps))} environment variables")
    print("the local runner covers every check the workflow runs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
