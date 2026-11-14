#!/usr/bin/env python3
"""The installer image's systemd units say what they mean.

A unit file is not compiled and not executed until a machine boots from the image, and
when it is wrong systemd mostly carries on. Two ways it carries on have already cost
this project something:

  * **A key in the wrong section is ignored.** `StartLimitBurst` and
    `StartLimitIntervalSec` sat in `[Service]` in `oubliette-kiosk.service`, where
    systemd accepted them for years and now says "Unknown key ... ignoring" -- so the
    restart limit that exists to stop a black screen cycling forever silently did not
    apply. It was found by reading the boot's own warnings, which requires booting.

  * **`After=` on a unit nothing starts does nothing at all.** It is ordering, not a
    dependency: systemd applies it only if that unit is independently part of the boot.
    Both the kiosk and the self-test ordered themselves after
    `systemd-udev-settle.service`, which nothing in this image pulls in -- so the
    ordering was never applied, and a reader of either file would reasonably believe
    devices were enumerated before it ran.

Both are invisible to `bash -n`, to shellcheck, and to every other check here, and both
are decidable from the files themselves. So:

  1. every key is one this file knows the section of, and is in that section;
  2. every unit named in `After=`/`Before=` is one the boot will actually contain, so
     the ordering can take effect;
  3. every unit named in `Wants=`/`Requires=`/`OnFailure=`/`Conflicts=` that looks like
     one of ours is a file that exists -- a typo in `OnFailure=` is a fallback that
     never fires, on the path that exists for when everything else failed;
  4. every unit `image/build.sh` enables exists and has an `[Install]` section to be
     enabled by;
  5. every unit shipped here is either enabled or named by another unit, because one
     that is neither will never run;
  6. every drop-in (`<unit>.d/*.conf`) modifies a unit the boot contains -- one of ours
     that exists, or a packaged one that `image/build.sh` enables -- because a drop-in
     for a unit nothing starts changes nothing, and a misspelled directory name is
     exactly that;
  7. a drop-in that gives a service a new `ExecStart=` first clears the one the unit
     ships with, by an empty `ExecStart=` line, unless the unit is `Type=oneshot`.
     systemd.service(5): a service that is not oneshot gets exactly one command, and
     an assignment adds to the list rather than replacing it, so without the clearing
     line systemd refuses the whole unit -- "Service has more than one ExecStart=
     setting, which is only allowed for Type=oneshot services. Refusing." -- and the
     drop-in has removed the unit instead of changing it.

The drop-ins were not read at all until the two rules above existed. The one this image
ships, `getty@tty2.service.d/autologin.conf`, is the file that gives Alt+F2 its root
shell -- the recovery path the text fallback, image/README.md and docs/INSTALLING.md all
tell a person whose screen stayed black to rely on -- and this script said "checked 5
unit files" of a tree with six. Measured against a scratch copy: with `ExecStart=` moved
under `[Unit]`, systemd says "Unknown key name 'ExecStart' in section 'Unit', ignoring"
and tty2 gets the stock getty, a login prompt where the shell was promised; with the
clearing line removed, systemd refuses the unit outright, and tty2 gets nothing. Both
passed here. Rule (1) catches the first once the file is parsed; rule (7) is the second.

What the boot contains is read out of `image/build.sh`'s own `systemctl enable` lines
rather than listed here, so there is one source of truth for it and this cannot drift
from the image. Rule (6) is also where the drop-in's unit is placed relative to the
"oubliette-" test the other rules use: `getty@tty2.service` is not ours, so it is
neither required to be a file in this directory (rules 3 and 4 do not apply to it) nor
exempt from being in the boot (it has to be on build.sh's enable list, and it is). A
drop-in directory named after one of ours has to match a file we ship, as a `Wants=`
naming one does.

The examples in `self_check` -- a correct tree, each broken shape above, and the two
shapes that look broken and are allowed -- are judged first on every run, so a change
to this file that stops it seeing one of them fails here rather than in the next boot.
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UNIT_DIR = REPO / "image/overlay/etc/systemd/system"
BUILD = REPO / "image/build.sh"

# The section each key belongs in. A key that is not here is an error rather than
# something passed over: the check in (1) is only as complete as this table, and a key
# nobody has classified is exactly where the next misplacement would hide. Adding one
# line when a unit grows a key is the price of that.
SECTION_OF = {
    # [Unit] -- identity, ordering, dependencies, and the start-rate limit, which is
    # the one most often written into [Service] by mistake.
    "Description": "Unit",
    "Documentation": "Unit",
    "After": "Unit",
    "Before": "Unit",
    "Wants": "Unit",
    "Requires": "Unit",
    "Requisite": "Unit",
    "BindsTo": "Unit",
    "PartOf": "Unit",
    "Conflicts": "Unit",
    "OnFailure": "Unit",
    "StartLimitBurst": "Unit",
    "StartLimitIntervalSec": "Unit",
    "StartLimitAction": "Unit",
    "ConditionKernelCommandLine": "Unit",
    "ConditionPathExists": "Unit",
    "ConditionPathIsReadWrite": "Unit",
    "ConditionVirtualization": "Unit",
    "AssertPathExists": "Unit",
    "DefaultDependencies": "Unit",
    "RefuseManualStart": "Unit",
    "RefuseManualStop": "Unit",
    # [Service] -- what to run and how to confine it.
    "Type": "Service",
    "ExecStart": "Service",
    "ExecStartPre": "Service",
    "ExecStartPost": "Service",
    "ExecStop": "Service",
    "ExecStopPost": "Service",
    "ExecReload": "Service",
    "Restart": "Service",
    "RestartSec": "Service",
    "RemainAfterExit": "Service",
    "TimeoutStartSec": "Service",
    "TimeoutStopSec": "Service",
    "TimeoutSec": "Service",
    "Environment": "Service",
    "EnvironmentFile": "Service",
    "WorkingDirectory": "Service",
    "User": "Service",
    "Group": "Service",
    "StateDirectory": "Service",
    "RuntimeDirectory": "Service",
    "CacheDirectory": "Service",
    "StandardInput": "Service",
    "StandardOutput": "Service",
    "StandardError": "Service",
    "TTYPath": "Service",
    "TTYReset": "Service",
    "TTYVHangup": "Service",
    "TTYVTDisallocate": "Service",
    "KillMode": "Service",
    "KillSignal": "Service",
    "SuccessExitStatus": "Service",
    "PrivateNetwork": "Service",
    "PrivateTmp": "Service",
    "ProtectHome": "Service",
    "ProtectSystem": "Service",
    "ProtectKernelLogs": "Service",
    "ProtectKernelTunables": "Service",
    "ProtectKernelModules": "Service",
    "ProtectControlGroups": "Service",
    "NoNewPrivileges": "Service",
    "RestrictAddressFamilies": "Service",
    "RestrictNamespaces": "Service",
    "RestrictSUIDSGID": "Service",
    "CapabilityBoundingSet": "Service",
    "AmbientCapabilities": "Service",
    "MemoryMax": "Service",
    "SystemCallFilter": "Service",
    # [Install] -- what enabling it does.
    "WantedBy": "Install",
    "RequiredBy": "Install",
    "Alias": "Install",
    "Also": "Install",
    "DefaultInstance": "Install",
}

# Units systemd reaches in every boot whatever is installed, with the reason. Nothing
# else belongs here: a unit that comes from a package belongs in build.sh's enable list,
# where this image's own source of truth for it is, and a unit that has to be pulled in
# belongs in the Wants= of whatever needs it, which check (2) reads.
#
# The three that were here and are not any more are the whole reason this list is worth
# a comment. `network-online.target`, `network.target` and `graphical.target` are not
# reached unless something asks for them -- the first two by a `Wants=` (systemd.special(7)
# is explicit that network-online.target is pulled in, never enabled), the third by being
# the default target, which it is not here: every unit in this image is
# WantedBy=multi-user.target. Listing them as always present exempted the single most
# common spelling of the bug check (2) exists to catch. Measured: with
# `network-online.target` in this list, changing the self-test's ordering to
# `After=network-online.target` -- a unit nothing in this image starts, written exactly
# the way people write this mistake -- left this script printing "every ordering names a
# unit that boots" and exiting 0, while `After=systemd-udev-settle.service`, the same
# mistake and the one the docstring above was written about, was reported correctly.
#
# A unit that genuinely needs one of them still passes, because declaring the `Wants=`
# that makes the ordering work is what check (2) reads to decide.
ALWAYS_PRESENT = {
    "sysinit.target": "a standard systemd target, reached in every boot",
    "basic.target": "a standard systemd target, reached in every boot",
    "local-fs.target": "a standard systemd target, reached in every boot",
    "multi-user.target": "a standard systemd target, reached in every boot",
    "sockets.target": "a standard systemd target, reached in every boot",
    "shutdown.target": "a standard systemd target, reached on every shutdown",
}

ENABLE = re.compile(r"^\s*systemctl\s+enable\s+(\S+)", re.MULTILINE)
# A unit name, so a value like "oubliette-installer.service NetworkManager.service"
# splits into the two it names.
NAME = re.compile(r"[\w@.\\:-]+\.(?:service|target|socket|timer|mount|device|path)")

ORDERING = ("After", "Before")
REFERENCING = ("Wants", "Requires", "Requisite", "BindsTo", "PartOf", "OnFailure", "Conflicts")


def parse(path: Path) -> list[tuple[str, str, str]]:
    """Every (section, key, value) in a unit file, in order."""
    out: list[tuple[str, str, str]] = []
    section = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        key, sep, value = line.partition("=")
        if not sep:
            continue
        out.append((section, key.strip(), value.strip()))
    return out


def unit_files(unit_dir: Path) -> list[Path]:
    """The unit files proper, services first."""
    return sorted(unit_dir.glob("*.service")) + sorted(unit_dir.glob("*.target"))


def drop_ins(unit_dir: Path) -> list[Path]:
    """Every `<unit>.d/*.conf`, which systemd merges into `<unit>` after reading it."""
    return sorted(unit_dir.glob("*.d/*.conf"))


def modified_by(drop_in: Path) -> str:
    """The unit a drop-in applies to: the directory's name without its `.d`."""
    return drop_in.parent.name[: -len(".d")]


def instance_of(unit: str, template: str) -> bool:
    """Whether `unit` is an instance of `template`, as `getty@tty2.service` is of
    `getty@.service`. A drop-in directory may be named after either, and a template's
    applies to every instance."""
    prefix, at, suffix = template.partition("@.")
    if not at:
        return False
    return unit.startswith(f"{prefix}@") and unit.endswith(f".{suffix}") and unit != template


def problems_in(unit_dir: Path, build: str) -> tuple[list[str], dict[str, int]]:
    """Everything wrong under `unit_dir`, given build.sh's text, and what was counted.

    Separate from `main` so that `self_check` can hold a tree of its own examples to
    it; `main` hands it the image's.
    """
    units = unit_files(unit_dir)
    confs = drop_ins(unit_dir)
    shipped = {u.name for u in units}
    enabled = set(ENABLE.findall(build))

    problems: list[str] = []
    parsed = {u.name: parse(u) for u in units}
    # A drop-in is named `<unit>.d/<file>.conf` in every message, and `applies` says
    # which unit each one is read into.
    merged = {f"{c.parent.name}/{c.name}": parse(c) for c in confs}
    applies = {f"{c.parent.name}/{c.name}": modified_by(c) for c in confs}

    # Anything our own units pull in is in the boot too, if the unit pulling it is. A
    # drop-in for an enabled unit pulls in what it names just the same.
    pulled: set[str] = set()
    for name, entries in list(parsed.items()) + list(merged.items()):
        if applies.get(name, name) not in enabled:
            continue
        for _section, key, value in entries:
            if key in ("Wants", "Requires", "Requisite", "BindsTo"):
                pulled |= set(NAME.findall(value))
    # And a unit named by OnFailure is started by systemd when that failure happens,
    # which is a way of being in the boot that an enable list does not show.
    for entries in list(parsed.values()) + list(merged.values()):
        for _section, key, value in entries:
            if key == "OnFailure":
                pulled |= set(NAME.findall(value))

    present = enabled | pulled | set(ALWAYS_PRESENT)
    referenced: set[str] = set()

    for name, entries in list(parsed.items()) + list(merged.items()):
        for section, key, value in entries:
            # (1) the key is known, and in its own section.
            want = SECTION_OF.get(key)
            if want is None:
                problems.append(
                    f"{name}: [{section}] {key}= is a key this check does not know the "
                    f"section of. Add it to SECTION_OF, so that a later copy of it in "
                    f"the wrong section is caught rather than ignored by systemd."
                )
                continue
            if section != want:
                problems.append(
                    f"{name}: {key}= is in [{section}] and belongs in [{want}]. systemd "
                    f"ignores it where it is, with a warning in the journal of a "
                    f"machine booting this image and nowhere else."
                )
            named = NAME.findall(value)
            # (2) ordering against something that will be there.
            if key in ORDERING:
                for other in named:
                    if other not in present:
                        problems.append(
                            f"{name}: {key}={other} orders this unit against one "
                            f"nothing in this image starts, which has no effect at all. "
                            f"Either have build.sh enable it, or drop the ordering and "
                            f"say in the file what waits for what instead."
                        )
            # (3) a reference to one of ours that is not there.
            if key in REFERENCING:
                referenced |= set(named)
                for other in named:
                    if other.startswith("oubliette-") and other not in shipped:
                        problems.append(
                            f"{name}: {key}={other} names a unit of ours that this "
                            f"image does not ship. A misspelled {key}= is silent."
                        )

    # (4) what build.sh enables, for our own units, has to exist and be enablable.
    for name in sorted(enabled):
        if not name.startswith("oubliette-"):
            continue
        if name not in shipped:
            problems.append(
                f"image/build.sh enables {name}, which is not a unit this image ships"
            )
            continue
        if not any(section == "Install" for section, _k, _v in parsed[name]):
            problems.append(
                f"image/build.sh enables {name}, which has no [Install] section to be "
                f"enabled by, so the build fails there"
            )

    # (5) a unit nothing starts.
    for name in sorted(shipped):
        if name not in enabled and name not in referenced:
            problems.append(
                f"{name} is shipped, not enabled by build.sh, and named by no other "
                f"unit, so nothing will ever start it"
            )

    for name, entries in merged.items():
        unit = applies[name]
        # (6) the drop-in modifies a unit the boot contains. One of ours has to be a
        # file here, exactly as a Wants= naming one does; anything else has to be
        # enabled, pulled in or always present, directly or as an instance of a
        # template the directory is named after.
        in_boot = shipped | present
        reaches = unit in in_boot or any(instance_of(u, unit) for u in in_boot)
        if unit.startswith("oubliette-") and unit not in shipped:
            problems.append(
                f"{name} modifies {unit}, a unit of ours that this image does not ship. "
                f"A misspelled directory name is a drop-in that changes nothing."
            )
        elif not reaches:
            problems.append(
                f"{name} modifies {unit}, which nothing in this image starts, so it "
                f"changes nothing. Either have build.sh enable it, or drop the file."
            )
        # (7) a new ExecStart= clears the old one first, unless the unit is oneshot.
        # Only the correctly placed assignments count: one under the wrong section is
        # rule (1)'s report, and systemd ignores it rather than adding it.
        commands = [v for s, k, v in entries if s == "Service" and k == "ExecStart"]
        if not any(commands):
            continue
        oneshot = any(
            s == "Service" and k == "Type" and v == "oneshot"
            for s, k, v in parsed.get(unit, [])
        )
        # A packaged unit cannot be read here, so it is taken to be the common case,
        # not oneshot. The one such drop-in in the tree modifies agetty's Type=idle. A
        # oneshot packaged unit that gains a drop-in would be reported wrongly, and the
        # answer then is to say so here, not to loosen the rule for everything.
        if oneshot:
            continue
        if commands[0] != "":
            problems.append(
                f"{name} adds an ExecStart= to {unit} without first clearing the one it "
                f"ships with (an empty `ExecStart=` line before it). systemd refuses the "
                f"whole unit: \"Service has more than one ExecStart= setting, which is "
                f"only allowed for Type=oneshot services.\" -- so the drop-in removes "
                f"{unit} from the boot instead of changing it."
            )
            continue
        last_clear = max((i for i, v in enumerate(commands) if v == ""), default=-1)
        kept = [v for v in commands[last_clear + 1 :] if v]
        if len(kept) > 1:
            problems.append(
                f"{name} sets {len(kept)} ExecStart= commands for {unit}, which is not "
                f"Type=oneshot, so systemd refuses the whole unit rather than running "
                f"either."
            )

    counted = {
        "units": len(units),
        "drop_ins": len(confs),
        "keys": sum(len(e) for e in parsed.values()) + sum(len(e) for e in merged.values()),
        "enabled": len(enabled),
    }
    return problems, counted


# The examples `self_check` holds this file to. Each is a tree -- unit files and
# drop-ins by their path under the unit directory -- with what build.sh enables, and
# either a phrase that has to appear in a report about it or None for a tree that has
# to pass. The drop-in shapes are the ones measured against systemd in the docstring.
EXAMPLE_UNIT = (
    "[Unit]\nDescription=an example\nAfter=local-fs.target\n\n"
    "[Service]\nType=simple\nExecStart=/usr/bin/example\n\n"
    "[Install]\nWantedBy=multi-user.target\n"
)
EXAMPLE_ONESHOT = (
    "[Unit]\nDescription=a one-shot example\n\n"
    "[Service]\nType=oneshot\nExecStart=/usr/bin/first\n\n"
    "[Install]\nWantedBy=multi-user.target\n"
)
EXAMPLE_DROP_IN = "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %I $TERM\n"
EXAMPLE_BUILD = (
    "systemctl enable example.service >/dev/null\n"
    "systemctl enable getty@tty2.service >/dev/null\n"
    "systemctl enable oneshot.service >/dev/null\n"
)
EXAMPLES: list[tuple[str, dict[str, str], str | None]] = [
    (
        "a correct tree with the autologin drop-in",
        {"example.service": EXAMPLE_UNIT, "getty@tty2.service.d/autologin.conf": EXAMPLE_DROP_IN},
        None,
    ),
    (
        "ExecStart= under [Unit] in a drop-in",
        {
            "example.service": EXAMPLE_UNIT,
            "getty@tty2.service.d/autologin.conf": EXAMPLE_DROP_IN.replace("[Service]", "[Unit]"),
        },
        "getty@tty2.service.d/autologin.conf: ExecStart= is in [Unit] and belongs in [Service]",
    ),
    (
        "a drop-in that adds a second ExecStart= without clearing the first",
        {
            "example.service": EXAMPLE_UNIT,
            "getty@tty2.service.d/autologin.conf": EXAMPLE_DROP_IN.replace("ExecStart=\n", ""),
        },
        "adds an ExecStart= to getty@tty2.service without first clearing",
    ),
    (
        "a drop-in that clears and then sets two commands",
        {
            "example.service": EXAMPLE_UNIT,
            "getty@tty2.service.d/autologin.conf": EXAMPLE_DROP_IN + "ExecStart=/usr/bin/second\n",
        },
        "sets 2 ExecStart= commands for getty@tty2.service",
    ),
    (
        "a drop-in for a packaged unit nothing starts",
        {"example.service": EXAMPLE_UNIT, "getty@tty3.service.d/autologin.conf": EXAMPLE_DROP_IN},
        "getty@tty3.service.d/autologin.conf modifies getty@tty3.service, which nothing in this image starts",
    ),
    (
        "a drop-in for a misspelled unit of ours",
        {"example.service": EXAMPLE_UNIT, "oubliette-exmaple.service.d/more.conf": "[Service]\nRestartSec=3\n"},
        "modifies oubliette-exmaple.service, a unit of ours that this image does not ship",
    ),
    (
        "a second ExecStart= on a Type=oneshot unit, which systemd allows",
        {
            "example.service": EXAMPLE_UNIT,
            "oneshot.service": EXAMPLE_ONESHOT,
            "oneshot.service.d/more.conf": "[Service]\nExecStart=/usr/bin/second\n",
        },
        None,
    ),
    (
        "a drop-in named after the template, applying to the enabled instance",
        {"example.service": EXAMPLE_UNIT, "getty@.service.d/autologin.conf": EXAMPLE_DROP_IN},
        None,
    ),
    (
        "the start-rate limit in [Service]",
        {"example.service": EXAMPLE_UNIT.replace("Type=simple\n", "Type=simple\nStartLimitBurst=3\n")},
        "example.service: StartLimitBurst= is in [Service] and belongs in [Unit]",
    ),
    (
        "an ordering against a unit nothing starts",
        {"example.service": EXAMPLE_UNIT.replace("After=local-fs.target", "After=systemd-udev-settle.service")},
        "After=systemd-udev-settle.service orders this unit against one nothing in this image starts",
    ),
]


def self_check() -> list[str]:
    """The examples above, through the same decision the image is held to."""
    broken: list[str] = []
    with tempfile.TemporaryDirectory() as scratch:
        for number, (what, files, expect) in enumerate(EXAMPLES):
            tree = Path(scratch) / str(number)
            for rel, text in files.items():
                path = tree / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            problems, counted = problems_in(tree, EXAMPLE_BUILD)
            if expect is None:
                if problems:
                    broken.append(f"self-check: {what} was reported: {problems}")
                drop = sum(1 for rel in files if "/" in rel)
                if counted["drop_ins"] != drop:
                    broken.append(
                        f"self-check: {what} has {drop} drop-in(s) and {counted['drop_ins']} were counted"
                    )
            elif not any(expect in p for p in problems):
                broken.append(f"self-check: {what} was not reported (expected {expect!r}, got {problems})")
    return broken


def main() -> int:
    broken = self_check()
    if broken:
        print("check-units.py no longer recognizes its own examples:", file=sys.stderr)
        for line in broken:
            print(f"  {line}", file=sys.stderr)
        return 1

    if not unit_files(UNIT_DIR):
        print(f"found no unit files under {UNIT_DIR}, so this checked nothing", file=sys.stderr)
        return 1
    build = BUILD.read_text(encoding="utf-8")
    if not ENABLE.findall(build):
        print(f"found no `systemctl enable` lines in {BUILD}, so what the boot "
              f"contains cannot be worked out", file=sys.stderr)
        return 1

    problems, counted = problems_in(UNIT_DIR, build)
    if problems:
        print("the installer image's systemd units have problems:", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        return 1

    print(f"self-check: {len(EXAMPLES)} example trees judged as they should be")
    plural = "" if counted["drop_ins"] == 1 else "s"
    print(f"checked {counted['units']} unit files and {counted['drop_ins']} drop-in{plural}, "
          f"{counted['keys']} keys, against the {counted['enabled']} units image/build.sh enables")
    print("every key is in its own section, every ordering names a unit that boots, "
          "and every drop-in changes a unit the boot contains")
    return 0


if __name__ == "__main__":
    sys.exit(main())
