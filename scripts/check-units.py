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
     that is neither will never run.

What the boot contains is read out of `image/build.sh`'s own `systemctl enable` lines
rather than listed here, so there is one source of truth for it and this cannot drift
from the image.
"""

from __future__ import annotations

import re
import sys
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


def main() -> int:
    units = sorted(UNIT_DIR.glob("*.service")) + sorted(UNIT_DIR.glob("*.target"))
    if not units:
        print(f"found no unit files under {UNIT_DIR}, so this checked nothing", file=sys.stderr)
        return 1

    shipped = {u.name for u in units}
    enabled = set(ENABLE.findall(BUILD.read_text(encoding="utf-8")))
    if not enabled:
        print(f"found no `systemctl enable` lines in {BUILD}, so what the boot "
              f"contains cannot be worked out", file=sys.stderr)
        return 1

    problems: list[str] = []
    parsed = {u.name: parse(u) for u in units}

    # Anything our own units pull in is in the boot too, if the unit pulling it is.
    pulled: set[str] = set()
    for name, entries in parsed.items():
        if name not in enabled:
            continue
        for _section, key, value in entries:
            if key in ("Wants", "Requires", "Requisite", "BindsTo"):
                pulled |= set(NAME.findall(value))
    # And a unit named by OnFailure is started by systemd when that failure happens,
    # which is a way of being in the boot that an enable list does not show.
    for entries in parsed.values():
        for _section, key, value in entries:
            if key == "OnFailure":
                pulled |= set(NAME.findall(value))

    present = enabled | pulled | set(ALWAYS_PRESENT)
    referenced: set[str] = set()

    for name, entries in parsed.items():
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

    if problems:
        print("the installer image's systemd units have problems:", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        return 1

    keys = sum(len(e) for e in parsed.values())
    print(f"checked {len(units)} unit files, {keys} keys, against the "
          f"{len(enabled)} units image/build.sh enables")
    print("every key is in its own section and every ordering names a unit that boots")
    return 0


if __name__ == "__main__":
    sys.exit(main())
