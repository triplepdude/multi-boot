#!/usr/bin/env python3
"""Fail if a counted fact stated in the documentation disagrees with the repository.

Prose goes stale quietly. A number in a document is a claim, and a claim nobody checks
is worth less than no claim at all -- a reader who finds one number wrong is right to
stop trusting the rest of the page.

The dependency count is the one that has drifted most here, and it has now drifted
three times: stated as 63 when it was 66, corrected to 66, then left at 66 when adding
Ed25519 catalog signing took it to 78. Each time it was found by reading rather than by
checking, which is the wrong way round for something a script can settle in a
millisecond.

The number of operating systems in the catalog is here for the same reason, pre-emptively
rather than after the fact: it is quoted in two documents, it changes every time the
catalog is refreshed, and it is exactly the kind of number nobody thinks to grep for.

Only counts that can be derived from the repository belong here. Anything needing
judgement -- whether a design is sound, whether a comment explains itself -- is a
reviewer's job and is not mechanised.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Our own crates are not dependencies, so they are excluded from the third-party count
# while still counting as entries in the lock file.
OURS = "oubliette-"

CATALOG = "crates/oubliette-installer/catalog.toml"
PACKAGES_LOCK = "image/packages.lock"
HTTP_SERVER = "crates/oubliette-installer/src/http.rs"
BUILD_SCRIPT = "image/build.sh"
IMAGE_README = "image/README.md"
INITRAMFS_DIR = "boot/initramfs"
ARCHIVE_SOURCE = "crates/oubliette-boot/src/initramfs.rs"
DRACUT_MODULE = "boot/initramfs/dracut-module-setup.sh"


def lock_counts() -> tuple[int, int]:
    """(third-party crates, total entries) in Cargo.lock."""
    text = (REPO / "Cargo.lock").read_text(encoding="utf-8")
    names = re.findall(r"^name = \"(.+?)\"$", text, re.M)
    third = [n for n in names if not n.startswith(OURS)]
    return len(third), len(names)


def package_count() -> int:
    """How many Debian packages the recorded image manifest holds.

    The same rows `scripts/sbom.py` turns into the Debian half of the bill of
    materials, counted here so the figures in the prose cannot drift from it. Comment
    and blank lines are the header that file carries.
    """
    text = (REPO / PACKAGES_LOCK).read_text(encoding="utf-8")
    return sum(
        1 for line in text.splitlines() if line.strip() and not line.startswith("#")
    )


def catalog_count() -> int:
    """How many operating systems the shipped catalog offers."""
    text = (REPO / CATALOG).read_text(encoding="utf-8")
    return len(re.findall(r"^\[\[os\]\]$", text, re.M))


def catalog_size_range() -> tuple[str, str]:
    """The smallest and the largest image in the shipped catalog, as the prose says them:
    whole megabytes and gigabytes to one decimal, in the decimal units a stick's box
    uses."""
    sizes = [
        int(n)
        for n in re.findall(r"^bytes = (\d+)$", (REPO / CATALOG).read_text(encoding="utf-8"), re.M)
    ]
    return f"{round(min(sizes) / 1e6)} MB", f"{max(sizes) / 1e9:.1f} GB"


def size_range_is_current() -> list[str]:
    """README and INSTALLING say what the images range from and to, and the catalog
    moved under them: re-pinning Clonezilla to 3.3.5-3 made the smallest 523 MB, and
    both still said 505. Every "<n> MB to <n> GB" in them is checked against the
    catalog, so a sentence that is reworded around it fails rather than passing."""
    low, high = catalog_size_range()
    want = f"{low} to {high}"
    problems = []
    for name in ("README.md", "docs/INSTALLING.md"):
        text = (REPO / name).read_text(encoding="utf-8")
        found = re.findall(r"\b\d+ MB to \d+(?:\.\d)? GB\b", text)
        if not found:
            problems.append(f"{name}: should say the images range '{want}'")
        problems.extend(
            f"{name}: says the images range '{f}', and the catalog's run '{want}'"
            for f in found
            if f != want
        )
    return problems


def http_server_lines() -> int:
    """Lines of the hand-written HTTP server, with its tests excluded.

    README quotes this as the reason a graphical installer does not multiply the
    dependency graph, and quoted it as "about 500" when the file had reached 747: a
    server that learns to refuse one more malformed request per bug grows with every
    bug, and nothing re-counted it. Everything before the test module counts and the
    module does not -- the claim is about what runs, not about what checks it.
    """
    text = (REPO / HTTP_SERVER).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0].count("\n")


def http_server_size_is_roughly_right() -> list[str]:
    """Every "about N lines" said of the HTTP server must be within 15% of the count.

    A tolerance rather than the exact figure, because an exact count changes with every
    edit to the file and a sentence that had to follow it would churn on every commit.
    "About" is the honest word, and this holds it to meaning something: both sentences
    below said 500 when the file was 747, and nothing had checked either. The remedy
    names the count rounded to fifty.
    """
    actual = http_server_lines()
    nearest = int(round(actual / 50.0) * 50)
    # The sentence in each document, anchored on its own wording so a reworded claim
    # fails loudly rather than slipping past.
    sentences = [
        ("README.md", r"\babout (\d+) lines written here\b"),
        ("docs/OPENNESS.md", r"\babout (\d+)\s+lines in `oubliette-installer`"),
    ]
    problems: list[str] = []
    for name, pattern in sentences:
        text = (REPO / name).read_text(encoding="utf-8")
        found = re.search(pattern, text)
        if found is None:
            problems.append(f"{name}: no longer says 'about N lines' of the HTTP server")
            continue
        stated = int(found.group(1))
        if abs(stated - actual) > actual * 0.15:
            problems.append(
                f"{name} says the HTTP server is 'about {stated} lines'; {HTTP_SERVER} "
                f"is {actual} lines before its tests -- say 'about {nearest} lines'"
            )
    return problems


def build_knobs_are_documented() -> list[str]:
    """image/README.md's build-options table must list exactly what build.sh defaults.

    The script gives a default to every OUBLIETTE_* variable a builder may set, in one
    block at its top, each as `: "${NAME:=default}"`. The table is the only place a
    reader is told those exist, and it listed nine of fourteen: the five it left out --
    where the image is written, where the work tree goes, the image's name and volume
    id, the compression level -- are the ones a person building somewhere other than
    out/ needs first. Checked both ways, so a knob the script drops cannot linger in
    the table either.

    Only the top-of-script form counts. A variable read inline elsewhere with a
    `${NAME:-}` default is the script talking to itself across a chroot boundary, not
    something to document for a builder.
    """
    script = set(
        re.findall(
            r'^: "\$\{(OUBLIETTE_[A-Z0-9_]+):=',
            (REPO / BUILD_SCRIPT).read_text(encoding="utf-8"),
            re.M,
        )
    )
    table = set(
        re.findall(
            r"^\| `(OUBLIETTE_[A-Z0-9_]+)` \|",
            (REPO / IMAGE_README).read_text(encoding="utf-8"),
            re.M,
        )
    )
    problems: list[str] = []
    for name in sorted(script - table):
        problems.append(
            f"{IMAGE_README}: build.sh reads {name} but the build-options table does "
            f"not list it"
        )
    for name in sorted(table - script):
        problems.append(
            f"{IMAGE_README}: the build-options table lists {name}, which build.sh no "
            f"longer gives a default to"
        )
    return problems


ONES = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
        "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen",
        "seventeen", "eighteen", "nineteen"]
TENS = ["", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"]


def number_word(n: int) -> str:
    """`n` spelled out, as prose spells a small count: 'ten', 'twenty-three'."""
    if n < 20:
        return ONES[n]
    if n < 100:
        return TENS[n // 10] + ("" if n % 10 == 0 else "-" + ONES[n % 10])
    return str(n)


def number_from(text: str) -> int | None:
    """The inverse of `number_word`, for digits and for the words it produces."""
    if text.isdigit():
        return int(text)
    words = {number_word(n): n for n in range(100)}
    return words.get(text)


# Every spelling `number_from` understands, as one alternation for a pattern.
NUMBER = r"(\d+|" + "|".join(sorted({number_word(n) for n in range(100)}, key=len, reverse=True)) + ")"


def claims(
    third: int, total: int, systems: int, debs: int
) -> list[tuple[str, re.Pattern[str], str]]:
    """Each claim: the file, a pattern that must match, and what to do if it does not.

    The patterns deliberately anchor on the surrounding words rather than matching any
    number anywhere, so an unrelated figure on the same line cannot satisfy them and a
    reworded sentence fails loudly instead of silently passing.
    """
    return [
        (
            "README.md",
            re.compile(rf"\b{third} third-party crates\b"),
            f"README.md should say '{third} third-party crates'",
        ),
        (
            "docs/OPENNESS.md",
            re.compile(rf"\b{third} third-party crates, {total} entries in `Cargo\.lock`"),
            f"docs/OPENNESS.md should say '{third} third-party crates, {total} entries "
            f"in `Cargo.lock`'",
        ),
        (
            "README.md",
            re.compile(rf"\b{systems} systems\b"),
            f"README.md should say '{systems} systems'",
        ),
        (
            "docs/INSTALLING.md",
            re.compile(rf"\b{systems} systems are on offer\b"),
            f"docs/INSTALLING.md should say '{systems} systems are on offer'",
        ),
        # The same counts said in other words. Each of these restates a number the
        # sentences above anchor, without the phrase those sentences use, so neither
        # the anchored claim nor the sweep over its phrase could see it go stale --
        # and a reviewer showed exactly that: a catalog of 73 flagged the two anchored
        # sentences and left 'All 72, grouped by family' standing after both were
        # fixed. Anchored here in their own words, and swept below in those words.
        (
            "README.md",
            re.compile(rf"\bAll {systems}, grouped by family\b"),
            f"README.md should say 'All {systems}, grouped by family' on the selection step",
        ),
        (
            "docs/OPENNESS.md",
            re.compile(rf"\bfor the {third} that come from crates\.io\b"),
            f"docs/OPENNESS.md should say 'for the {third} that come from crates.io'",
        ),
        (
            "docs/OPENNESS.md",
            re.compile(rf"\bour own {number_word(total - third)}\b"),
            f"docs/OPENNESS.md should say 'our own {number_word(total - third)}' for the "
            f"{total - third} workspace crates in Cargo.lock",
        ),
        # The bill of materials is generated and checked, so its own numbers cannot go
        # stale -- but the sentences *about* it can, and have: the dependency count in
        # OPENNESS.md went stale three times before anything checked it.
        (
            "docs/OPENNESS.md",
            re.compile(
                rf"\b{total + debs} components, {total} from `Cargo\.lock` and\s+"
                rf"{debs} from `image/packages\.lock`"
            ),
            f"docs/OPENNESS.md should say '{total + debs} components, {total} from "
            f"`Cargo.lock` and {debs} from `image/packages.lock`'",
        ),
        (
            "docs/OPENNESS.md",
            re.compile(rf"\b{debs} for a\s+full build with firmware\b"),
            f"docs/OPENNESS.md should say '{debs} for a full build with firmware'",
        ),
        (
            "docs/OPENNESS.md",
            re.compile(rf"\bThe {debs} packages\b"),
            f"docs/OPENNESS.md should say 'The {debs} packages' where it says what the "
            f"Debian half of the bill of materials still lacks",
        ),
    ]


# The counted phrases, wherever they appear. `claims` anchors each count on one sentence
# per document; a second sentence in the same document saying "N third-party crates"
# with yesterday's N is not that sentence and used to pass. Each pattern here captures
# the number, and every occurrence of the phrase in every document must carry the right
# one. The phrases are the ones `claims` uses; nothing else is held to a count.
def repeated_phrases(third: int, total: int, systems: int, debs: int) -> list[tuple[re.Pattern[str], int, str]]:
    """Each: a pattern capturing the number, the number it must be, what the phrase counts."""
    return [
        (re.compile(r"\b(\d+) third-party crates\b"), third, "third-party crates"),
        (re.compile(r"\b(\d+) entries in `Cargo\.lock`"), total, "entries in Cargo.lock"),
        (re.compile(r"\b(\d+) systems\b"), systems, "systems in the catalog"),
        (re.compile(r"\b(\d+) components\b"), total + debs, "components in the bill of materials"),
        (re.compile(r"\b(\d+) from `image/packages\.lock`"), debs, "packages from image/packages.lock"),
        (re.compile(r"\b(\d+) for a\s+full build with firmware\b"), debs, "packages in a full build"),
        (re.compile(r"\bAll (\d+), grouped by family\b"), systems, "systems on the selection step"),
        (re.compile(r"\bfor the (\d+) that come from crates\.io\b"), third, "crates from crates.io"),
        (re.compile(rf"\bour own {NUMBER}\b"), total - third, "workspace crates of our own"),
    ]


def stale_repeats_in(text: str, name: str, phrases: list[tuple[re.Pattern[str], int, str]]) -> list[str]:
    """Every occurrence of a counted phrase in `text` that carries the wrong number."""
    problems: list[str] = []
    for pattern, want, what in phrases:
        for hit in pattern.finditer(text):
            got = number_from(hit.group(1))
            if got is None:
                # 'our own' followed by a word that is not a number: not a count.
                continue
            if got != want:
                line = text.count("\n", 0, hit.start()) + 1
                problems.append(
                    f"{name}:{line}: says {got} {what} where the repository has {want}: "
                    f"'{hit.group(0)}'"
                )
    return problems


def stale_repeats(third: int, total: int, systems: int, debs: int) -> list[str]:
    phrases = repeated_phrases(third, total, systems, debs)
    problems: list[str] = []
    for path in sorted(REPO.glob("docs/*.md")) + [REPO / "README.md"]:
        if path.exists():
            problems.extend(stale_repeats_in(path.read_text("utf-8"), str(path.relative_to(REPO)), phrases))
    return problems


def self_check() -> list[str]:
    """What this file must be able to see, run before the repository is looked at."""
    phrases = repeated_phrases(88, 150, 40, 402)
    good = (
        "There are 88 third-party crates, 150 entries in `Cargo.lock`, and 40 systems. "
        "The bill lists 552 components, 150 from `Cargo.lock` and\n402 from `image/packages.lock`. "
        "All 40, grouped by family; for the 88 that come from crates.io; our own sixty-two; "
        "our own tooling is not a count."
    )
    stale = (
        "Elsewhere it still says 87 third-party crates and 39 systems are on offer, "
        "All 39, grouped by family, and our own sixty-one."
    )
    problems: list[str] = []
    if stale_repeats_in(good, "good", phrases):
        problems.append("self-check: a document with the right counts was reported")
    found = stale_repeats_in(good + "\n" + stale, "stale", phrases)
    if len(found) != 4 or not any("87" in f for f in found) or not any("39 systems" in f for f in found) \
            or not any("All 39" in f for f in found) or not any("sixty-one" in f for f in found):
        problems.append(f"self-check: four stale counts should be reported, got {found}")
    if number_word(10) != "ten" or number_word(62) != "sixty-two" or number_from("sixty-two") != 62:
        problems.append("self-check: number words do not round-trip")
    with_suite = 'warn "scripts/sbom.py --record x.packages \\\n--suite $OUBLIETTE_SUITE"'
    without = 'warn "scripts/sbom.py --record x.packages"'
    if build_record_hint_names_the_suite_in(with_suite):
        problems.append("self-check: a record hint that passes --suite was reported")
    if not build_record_hint_names_the_suite_in(without):
        problems.append("self-check: a record hint without --suite was not reported")
    archive_src = 'const PROMPT: &str = include_str!("../../../boot/initramfs/prompt.sh");\n'
    module_src = (
        'inst_hook initqueue/settled 00 "$moddir/oubliette-initqueue.sh"\n'
        '# inst_simple "$moddir/commented-out.sh" /nowhere\n'
        'inst_simple "$moddir/gone.sh" /usr/lib/oubliette/gone.sh\n'
        'inst_multiple -o stty\n'
    )
    files = {"prompt.sh", "oubliette-initqueue.sh", "dracut-module-setup.sh", "orphan"}
    found = unshipped_boot_scripts(files, *initramfs_installers(archive_src, module_src))
    if (
        len(found) != 2
        or not any("boot/initramfs/orphan is installed into no initramfs" in f for f in found)
        or not any("$moddir/gone.sh, which is not in" in f for f in found)
    ):
        problems.append(f"self-check: an orphan and a missing inst should be reported, got {found}")
    if any("commented-out" in f for f in found):
        problems.append("self-check: a commented-out inst line was read as an install")
    prose = (
        "Both hooks source `boot/initramfs/prompt.sh`. The check lives in\n"
        "`boot/initramfs/oubliette-askpass`, and boot/initramfs/ holds the rest."
    )
    found = missing_boot_scripts_named_in(prose, "prose", {"prompt.sh"})
    if found != ["prose:2: names boot/initramfs/oubliette-askpass, which is not in the tree"]:
        problems.append(f"self-check: one missing boot script should be reported, got {found}")
    return problems


def build_record_hint_names_the_suite_in(text: str) -> list[str]:
    """Problems with the `sbom.py --record` hint in build.sh's text: none when it passes --suite.

    build.sh knows the Debian suite it built from; sbom.py does not, and `--record`
    without `--suite` writes sbom.py's own default into the lock's header. For a default
    build the two agree. For any other, the hint build.sh printed produced a lock that
    named the wrong release, and nothing said so. Backslash-newline continuations inside
    the quoted hint are joined before looking, as the shell joins them.
    """
    joined = text.replace("\\\n", " ")
    hints = [l for l in joined.splitlines() if "sbom.py --record" in l]
    if not hints:
        return ["image/build.sh: no longer prints a `sbom.py --record` hint"]
    return [
        f"image/build.sh: the record hint does not pass --suite $OUBLIETTE_SUITE: {h.strip()}"
        for h in hints
        if "--suite $OUBLIETTE_SUITE" not in h
    ]


def build_record_hint_names_the_suite() -> list[str]:
    path = REPO / "image/build.sh"
    if not path.is_file():
        return ["image/build.sh: missing"]
    return build_record_hint_names_the_suite_in(path.read_text("utf-8"))


def duress_entries_say_what_they_open() -> list[str]:
    """Every `[[container]]` example with the duress or read-only role must carry `opens`.

    Neither has a volume of its own: each is a second passphrase for the container named
    by `opens`. A duress entry with its own size and extent opens a volume nobody
    prepared, and the duress unlock then destroys the decoy that was prepared -- which is
    what the code used to do, in contradiction of four separate documents. A `read-only`
    entry with one opens an empty container read-only instead of the real volume it is
    documented to open -- which is also what the code used to do, in contradiction of
    four more.

    The code refuses it now, and the shape is pinned by unit tests. This is here for the
    copies the compiler cannot see: recipe examples in the documentation, and the recipes
    the shell integration tests write with a heredoc. Both drifted when the format
    changed -- the examples went on showing the old shape, and two test scripts went on
    writing it, which CI caught only because it provisions for real. This catches the
    same mistake in a second, cheaper and more precise.
    """
    problems: list[str] = []
    # Markdown, shell and Rust all spell a container entry the same way in these files.
    for path in sorted(REPO.glob("docs/*.md")) + sorted(REPO.glob("tests/*.sh")) + [
        REPO / "README.md"
    ]:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        # Split on the entry marker and look at each entry's own lines.
        for block in text.split("[[container]]")[1:]:
            # An entry ends at the next blank-line-separated section or fence.
            entry: list[str] = []
            for line in block.splitlines():
                stripped = line.strip()
                if stripped.startswith("[[") or stripped.startswith("```") or stripped == "EOF":
                    break
                entry.append(stripped)
            body = "\n".join(entry)
            role = next(
                (r for r in ("duress", "read-only") if f'role = "{r}"' in body),
                None,
            )
            if role is None:
                continue
            name = next(
                (l.split("=", 1)[1].strip() for l in entry if l.startswith("name =")),
                "<unnamed>",
            )
            rel = path.relative_to(REPO)
            names = "the decoy" if role == "duress" else "the volume it opens"
            if "opens =" not in body:
                problems.append(
                    f"{rel}: {role} container {name} does not say what it opens "
                    f'(add `opens = "<{names}>"`)'
                )
            size = next(
                (l.split("=", 1)[1].strip() for l in entry if l.startswith("bytes =")),
                None,
            )
            if size is not None and size != "0":
                problems.append(
                    f"{rel}: {role} container {name} asks for {size} bytes; a {role} "
                    "entry has no volume of its own and must be `bytes = 0`"
                )
    return problems


def initramfs_hooks_get_the_files_they_source() -> list[str]:
    """Every `/usr/lib/oubliette/` file a boot hook sources must be installed with it.

    The dracut module installed the pre-mount hook, the helper and boot.conf -- and not
    `prompt.sh`, the file the hook sources to ask for a passphrase. Nothing in the
    repository builds that module, so no test could catch it: the hook tests
    `[ -r /usr/lib/oubliette/prompt.sh ]`, finds nothing, prints "prompt.sh is missing;
    persistence not unlocked" and returns 0. dmsquash-live-root then falls back to a RAM
    overlay, and the session saves nothing with no passphrase ever asked for -- silent
    loss of persistence from an initramfs where everything else was present.

    The invariant is mechanical and cheap, which is the only reason this is here rather
    than left to a reader: a hook that sources a path under /usr/lib/oubliette needs
    whatever installs that hook to install that path too.
    """
    module = REPO / "boot/initramfs/dracut-module-setup.sh"
    if not module.is_file():
        return [f"{module}: missing, so nothing checks what the hooks are given"]
    # Only the paths an `inst*` directive actually names, and only on lines that are
    # not comments. Scanning the whole file for the path would let a comment mentioning
    # it satisfy the check -- which the comment explaining this very fix does.
    installed: set[str] = set()
    for line in module.read_text("utf-8").splitlines():
        if not re.match(r"\s*inst(_simple|_multiple|_hook)?\s", line):
            continue
        installed.update(re.findall(r"(/usr/lib/oubliette/[\w.\-/]+)", line))

    problems: list[str] = []
    for name in ("oubliette-initqueue.sh", "casper-premount.sh"):
        hook = REPO / "boot/initramfs" / name
        if not hook.is_file():
            # A problem, not a skip. The dracut hook was renamed once, and a check
            # that quietly moved on from a name it no longer found would have gone
            # on reporting nothing about a hook it was no longer reading.
            problems.append(f"boot/initramfs/{name}: missing, so its sourced paths were not checked")
            continue
        for sourced in sorted(
            set(re.findall(r"^\s*\.\s+(/usr/lib/oubliette/[\w.\-/]+)", hook.read_text("utf-8"), re.M))
        ):
            # The casper hook is delivered by the ESP cpio archive, which ships
            # prompt.sh; the dracut module is the one that has to be told. Both are
            # checked against the module because it is the only installer in the tree
            # that can be read, and the two hooks source the same file.
            if sourced not in installed:
                problems.append(
                    f"boot/initramfs/{name} sources {sourced}, which "
                    f"dracut-module-setup.sh does not install"
                )
    return problems


def initramfs_installers(archive_src: str, module_src: str) -> tuple[set[str], set[str]]:
    """(embedded by the archive, inst'd by the dracut module): the boot/initramfs names.

    Two things in the tree put a file into an initramfs, and only two. The archive
    `boot-install` appends to a distribution's initrd embeds its files with
    `include_str!`, so a name there is in every stick's archive. The dracut module
    installs from its own directory with `inst`, `inst_simple` and `inst_hook`, naming
    each file as `$moddir/<name>`; only those lines count, not comments, which the
    module's own header has reason to write the word in. The installer image is not an
    installer in this sense: it copies files into a live root, and a file there that no
    initramfs loads is a file nothing calls.
    """
    embedded = set(
        re.findall(r'include_str!\("\.\./\.\./\.\./boot/initramfs/([\w.\-]+)"\)', archive_src)
    )
    instd: set[str] = set()
    for line in module_src.splitlines():
        if re.match(r"\s*inst(_simple|_multiple|_hook)?\s", line):
            instd.update(re.findall(r"\$moddir/([\w.\-]+)", line))
    return embedded, instd


def unshipped_boot_scripts(files: set[str], embedded: set[str], instd: set[str]) -> list[str]:
    """Every file under boot/initramfs that reaches no initramfs, and every inst of a file not there.

    `boot/initramfs/oubliette-askpass` sat in that directory for the life of the
    project as "the duress check, at the point where a passphrase is actually typed",
    and docs/DURESS.md's Status section credited it with duress at boot on the
    initramfs-tools family. Nothing installed it. The archive cannot move the
    distribution's askpass aside, which is how the diversion worked; the dracut module
    had stopped installing it, since dracut never calls that path; and image/build.sh
    copied it into the installer image at a path nothing called. The one check that
    runs at boot, on both families, is the helper's `--open`, which both hooks reach
    through prompt.sh. A script in this directory that no installer names is that
    mistake waiting to be described again, so the directory may hold only what the
    archive embeds, what the module installs, and the module itself.

    The other direction is cheaper still and in the same spirit: an `inst` of a name
    that is not in the directory is a module that fails on the machine that builds the
    initramfs, which nothing in this tree ever does.
    """
    problems: list[str] = []
    module = Path(DRACUT_MODULE).name
    for name in sorted(files - embedded - instd - {module}):
        problems.append(
            f"{INITRAMFS_DIR}/{name} is installed into no initramfs: {ARCHIVE_SOURCE} does "
            f"not embed it and {DRACUT_MODULE} does not inst it, so nothing at boot can "
            f"run it; install it or remove it"
        )
    for name in sorted(instd - files):
        problems.append(
            f"{DRACUT_MODULE} installs $moddir/{name}, which is not in {INITRAMFS_DIR}"
        )
    return problems


# A boot/initramfs path as prose names one: the directory, a slash, a file name, with
# any trailing full stop left to the sentence. The bare directory matches nothing.
BOOT_SCRIPT = re.compile(r"boot/initramfs/([\w\-]+(?:\.[\w\-]+)*)")


def missing_boot_scripts_named_in(text: str, name: str, files: set[str]) -> list[str]:
    """Every `boot/initramfs/<file>` a document names that is not in the directory.

    The other half of the guard above: a file that is gone can still be credited with
    a check by a sentence nobody re-read. Together the two mean a document can only
    name a file that exists, and a file can only exist if something installs it.
    """
    problems: list[str] = []
    for hit in BOOT_SCRIPT.finditer(text):
        if hit.group(1) not in files:
            line = text.count("\n", 0, hit.start()) + 1
            problems.append(
                f"{name}:{line}: names {hit.group(0)}, which is not in the tree"
            )
    return problems


def boot_scripts_are_shipped() -> list[str]:
    directory = REPO / INITRAMFS_DIR
    archive = REPO / ARCHIVE_SOURCE
    module = REPO / DRACUT_MODULE
    for path in (directory, archive, module):
        if not path.exists():
            return [f"{path.relative_to(REPO)}: missing, so nothing checks what reaches an initramfs"]
    files = {p.name for p in directory.iterdir() if p.is_file()}
    embedded, instd = initramfs_installers(archive.read_text("utf-8"), module.read_text("utf-8"))
    problems = unshipped_boot_scripts(files, embedded, instd)
    for path in sorted(REPO.glob("docs/*.md")) + [REPO / "README.md", REPO / IMAGE_README]:
        if path.exists():
            problems.extend(
                missing_boot_scripts_named_in(path.read_text("utf-8"), str(path.relative_to(REPO)), files)
            )
    return problems


def main() -> int:
    broken = self_check()
    if broken:
        print("check-doc-facts.py no longer sees its own examples:", file=sys.stderr)
        for item in broken:
            print(f"  {item}", file=sys.stderr)
        return 1
    third, total = lock_counts()
    systems = catalog_count()
    debs = package_count()
    problems: list[str] = []

    for name, pattern, remedy in claims(third, total, systems, debs):
        path = REPO / name
        if not path.exists():
            problems.append(f"{name}: missing")
            continue
        if not pattern.search(path.read_text(encoding="utf-8")):
            problems.append(f"{name}: {remedy}")

    problems.extend(stale_repeats(third, total, systems, debs))
    problems.extend(build_record_hint_names_the_suite())
    problems.extend(duress_entries_say_what_they_open())
    problems.extend(initramfs_hooks_get_the_files_they_source())
    problems.extend(boot_scripts_are_shipped())
    problems.extend(http_server_size_is_roughly_right())
    problems.extend(build_knobs_are_documented())
    problems.extend(size_range_is_current())

    print(f"Cargo.lock: {third} third-party crates, {total} entries")
    print(f"{CATALOG}: {systems} operating systems")
    print(f"{PACKAGES_LOCK}: {debs} Debian packages in the image")
    print(f"{HTTP_SERVER}: {http_server_lines()} lines before its tests")
    if problems:
        print("documentation disagrees with the repository:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        print(
            "\nUpdate the prose, not this script, unless the sentence itself changed.",
            file=sys.stderr,
        )
        return 1
    print(f"checked {len(claims(third, total, systems, debs))} counted claims")
    print("checked every other occurrence of those counted phrases for a stale number")
    print("checked that build.sh's record hint names the suite it built from")
    print("checked every duress and read-only container example")
    print("checked that every boot hook is installed with the files it sources")
    print("checked that every file under boot/initramfs reaches an initramfs, and every one the documents name exists")
    print("checked the HTTP server's quoted size against the file, in both documents")
    print("checked the image's build-options table against what build.sh defaults")
    print("checked the images' size range, %s to %s, against the catalog" % catalog_size_range())
    print("the documentation agrees with the repository")
    return 0


if __name__ == "__main__":
    sys.exit(main())
