#!/usr/bin/env python3
"""Ctrl-C at a passphrase prompt gives the terminal back the way it found it.

`oubliette` reads a passphrase with the terminal's echo turned off. Ctrl-C is how anyone
backs out of a prompt, and it used to kill the process between `stty -echo` and `stty
echo`: the shell came back with echo off, and everything typed afterwards, into any
program, was invisible until `stty echo` or `reset`. The prompt now keeps the signal keys
as input while it reads (`-isig`), ends the line on Ctrl-C (`eol ^C`), puts back the
settings it saved with `stty -g`, and reports the cancellation as an error.

Only a real terminal can show any of that -- `stty` acts on the terminal on stdin, and a
pipe has none -- so this runs `oubliette provision` on a pseudo-terminal, waits for the
prompt, types half a passphrase and Ctrl-C, and reads the terminal's flags afterwards.
The device named does not exist: the prompt comes before anything looks at it, and the
run ends at the prompt either way. Needs no root.

Usage: tests/prompt_ctrl_c.py <path to the oubliette binary>
"""

import os
import pty
import subprocess
import sys
import tempfile
import termios
import time

PROMPT = b"Passphrase for container"


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    sys.exit(1)


def read_until(fd: int, wanted: bytes, seconds: float) -> bytes:
    """Read from the terminal until `wanted` has been seen, or the time is up."""
    seen = b""
    deadline = time.monotonic() + seconds
    while wanted not in seen and time.monotonic() < deadline:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        seen += chunk
    return seen


def read_to_end(fd: int) -> bytes:
    """Everything the child writes until it closes the terminal."""
    seen = b""
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        seen += chunk
    return seen


def main() -> None:
    if len(sys.argv) != 2:
        fail("usage: tests/prompt_ctrl_c.py <path to the oubliette binary>")
    binary = os.path.abspath(sys.argv[1])
    if not os.access(binary, os.X_OK):
        fail(f"{binary} is not an executable (cargo build -p oubliette-cli)")

    with tempfile.TemporaryDirectory() as work:
        recipe = os.path.join(work, "recipe.toml")
        with open(recipe, "w", encoding="utf-8") as out:
            subprocess.run(
                [binary, "init", "--device-bytes", str(64 * 1024**3), "--name", "ctrl-c"],
                stdout=out,
                check=True,
            )

        pid, fd = pty.fork()
        if pid == 0:
            os.execv(
                binary,
                [binary, "provision", "--recipe", recipe,
                 "--device", "/dev/nonexistent-oubliette-ctrl-c", "--yes"],
            )

        before = termios.tcgetattr(fd)[3]
        if not before & termios.ECHO or not before & termios.ISIG:
            fail("the pseudo-terminal did not start with echo and signals on")

        shown = read_until(fd, PROMPT, 30)
        if PROMPT not in shown:
            os.kill(pid, 9)
            fail(f"no passphrase prompt appeared; the terminal showed: {shown!r}")
        # The prompt is written before the terminal is switched, so give the switch a
        # moment rather than read the flags in between.
        time.sleep(0.5)
        during = termios.tcgetattr(fd)[3]
        if during & termios.ECHO:
            fail("echo was on while the passphrase was being typed")
        print("ok - echo is off while the passphrase is typed")

        os.write(fd, b"half a passphrase\x03")
        said = read_to_end(fd).decode(errors="replace")
        _, status = os.waitpid(pid, 0)

        if os.WIFSIGNALED(status):
            fail(f"Ctrl-C killed the process with signal {os.WTERMSIG(status)}, before it "
                 "could put the terminal back")
        if os.WEXITSTATUS(status) == 0:
            fail("the run went on after Ctrl-C at the passphrase prompt")
        if "cancelled at the passphrase prompt" not in said:
            fail(f"Ctrl-C was not reported as a cancellation: {said!r}")
        print("ok - Ctrl-C ends the run as a cancellation, not a kill")

        after = termios.tcgetattr(fd)[3]
        for flag, name in ((termios.ECHO, "echo"), (termios.ISIG, "the signal keys")):
            if after & flag != before & flag:
                fail(f"{name} did not come back after Ctrl-C at the prompt")
        print("ok - the terminal has echo and the signal keys back afterwards")
        os.close(fd)

    print("3 checks passed: Ctrl-C at a passphrase prompt gives the terminal back")


if __name__ == "__main__":
    main()
