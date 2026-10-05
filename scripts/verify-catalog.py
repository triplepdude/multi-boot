#!/usr/bin/env python3
"""Re-check every catalog entry against its publisher. Needs the network; not in CI.

The shipped catalog makes one claim that nothing in the repository can check: that
every `sha256` was copied from a checksum file its publisher publishes, and every
`bytes` from the server's own `Content-Length`. Transcribing 38 digests by hand is
exactly the task where a swapped pair of characters survives review, and the symptom
would be a download that is rejected for no visible reason on someone else's machine.

So this fetches each publisher's checksum file, finds the entry's filename in it, and
compares. It does not change the catalog: a disagreement is either a transcription
mistake here or a new point release upstream, and which one it is decides what to do
about it, so a human has to look.

Run it when the catalog changes, and before a release:

    python3 scripts/verify-catalog.py

It is deliberately out of CI. Every run downloads a dozen checksum files from a dozen
distributions, and a build that fails because a mirror was briefly down teaches people
to ignore red builds.

Entries carrying a `digest_note` are the documented exception: their publisher ships
no SHA-256 at all, so there is nothing to compare against and only the size is
checked. The note is reprinted so a run shows what was and was not verified.

`--recheck-noted` does check them, by redoing the work the note describes: it streams
the image, verifies the publisher's weaker digest, and confirms the SHA-256 in the
catalog is what that file hashes to. It downloads gigabytes and writes none of them to
disk, so it is opt-in rather than part of a normal run — but it means the exception is
something anyone can audit rather than something they have to take on trust.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parent.parent
CATALOG = REPO / "crates" / "oubliette-installer" / "catalog.toml"

# Candidate names for a checksum file beside the image, in the order they are tried.
# Between them these cover Ubuntu, Debian, Kali, Linux Mint, Arch and Devuan; Fedora
# names its file after the release, so it is found in the directory listing instead.
SIBLINGS = ("SHA256SUMS", "sha256sum.txt", "sha256sums.txt")

# Where a publisher that ships no SHA-256 keeps whatever it does ship. Only reached by
# --recheck-noted, and only for entries whose `digest_note` says as much.
WEAK_SIBLINGS = ("signed-hashes.txt", "MD5SUMS", "md5sum.txt", "md5sums.txt")

# A 32-character digest in a file of mixed content, with the filename after it. Narrow
# on purpose: `signed-hashes.txt` has prose and section headings in it too.
WEAK_LINE = re.compile(r"^(?P<hash>[0-9a-fA-F]{32})\s+\*?(?P<name>\S+)\s*$")

TIMEOUT = "90"

# `SHA256 (name) = hash`, which is how Fedora writes it.
BSD_LINE = re.compile(r"^SHA256 \((?P<name>.+?)\) = (?P<hash>[0-9a-fA-F]{64})\s*$")
# `hash  name` or `hash *name`, which is how coreutils writes it.
GNU_LINE = re.compile(r"^(?P<hash>[0-9a-fA-F]{64})\s+\*?(?P<name>.+?)\s*$")


class Fetcher:
    """curl, with the results kept so a directory is fetched once per run."""

    def __init__(self) -> None:
        self.cache: dict[str, str | None] = {}

    def text(self, url: str) -> str | None:
        """The body at `url`, or None if it is not there."""
        if url in self.cache:
            return self.cache[url]
        done = subprocess.run(
            [
                "curl",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--location",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                TIMEOUT,
                url,
            ],
            capture_output=True,
        )
        body = done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None
        self.cache[url] = body
        return body

    def size(self, url: str) -> int | None:
        """`Content-Length` after redirects, or None if the server did not say."""
        done = subprocess.run(
            [
                "curl",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--location",
                "--head",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                TIMEOUT,
                "--write-out",
                "%{size_download}\n%{header_json}",
                "--output",
                "/dev/null",
                url,
            ],
            capture_output=True,
        )
        if done.returncode != 0:
            return None
        import json

        try:
            headers = json.loads(done.stdout.decode().split("\n", 1)[1])
        except (ValueError, IndexError):
            return None
        for key, value in headers.items():
            if key.lower() == "content-length":
                try:
                    return int(value[-1] if isinstance(value, list) else value)
                except (ValueError, TypeError):
                    return None
        return None


def weak_digests(body: str) -> dict[str, str]:
    """Filename to lowercase 32-character digest."""
    found: dict[str, str] = {}
    for line in body.splitlines():
        hit = WEAK_LINE.match(line)
        if hit:
            found[hit.group("name")] = hit.group("hash").lower()
    return found


def stream_hashes(url: str) -> tuple[int, str, str] | None:
    """(bytes, sha256, md5) of what `url` serves, without storing it.

    Nothing that runs this has room for a 9 GB image, and the file is wanted for its
    digests rather than its contents, so it is hashed as it arrives and dropped. curl
    writes to a pipe this process reads: no shell, no temporary file, and a transfer
    that fails part way through is a non-zero exit rather than a short answer that
    looks like a digest.
    """
    import hashlib

    proc = subprocess.Popen(
        [
            "curl",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--location",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "3600",
            url,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    sha, md5, total = hashlib.sha256(), hashlib.md5(), 0
    assert proc.stdout is not None
    while True:
        chunk = proc.stdout.read(1 << 22)
        if not chunk:
            break
        total += len(chunk)
        sha.update(chunk)
        md5.update(chunk)
    proc.stdout.close()
    if proc.wait() != 0:
        sys.stderr.write(proc.stderr.read().decode("utf-8", "replace"))
        return None
    return total, sha.hexdigest(), md5.hexdigest()


def recheck_noted(entry: dict, fetch: Fetcher) -> list[str]:
    """Redo the work an entry's `digest_note` describes, and say if it does not hold."""
    url = entry["url"]
    parts = urlsplit(url)
    base = f"{parts.scheme}://{parts.netloc}{parts.path.rsplit('/', 1)[0]}/"
    name = parts.path.rsplit("/", 1)[1]

    published = None
    source = None
    for sibling in WEAK_SIBLINGS:
        body = fetch.text(f"{base}{sibling}")
        if body is None:
            continue
        found = weak_digests(body)
        if name in found:
            published, source = found[name], f"{base}{sibling}"
            break
    if published is None:
        return [f"no weaker checksum file beside {url} lists {name} either"]

    got = stream_hashes(url)
    if got is None:
        return [f"could not stream {name} to hash it"]
    size, sha256, weak = got

    problems = []
    if size != entry["bytes"]:
        problems.append(f"streamed {size} bytes, the catalog records {entry['bytes']}")
    if weak != published:
        problems.append(f"{source} publishes {published}, the download hashes to {weak}")
    if sha256 != entry["sha256"].lower():
        problems.append(
            f"records {entry['sha256']}, the download hashes to {sha256}"
        )
    return problems


def digests(body: str) -> dict[str, str]:
    """Filename to lowercase digest, from either checksum-file dialect."""
    found: dict[str, str] = {}
    for line in body.splitlines():
        hit = BSD_LINE.match(line) or GNU_LINE.match(line)
        if hit:
            found[hit.group("name").strip()] = hit.group("hash").lower()
    return found


def checksum_urls(url: str, fetch: Fetcher) -> list[str]:
    """Where the publisher's checksum file for `url` might be.

    The sibling names first, because they are a single request each. Fedora names its
    file after the release rather than a fixed name, so if none of those has the image
    in it, the directory listing is read and anything ending in CHECKSUM is tried.
    """
    parts = urlsplit(url)
    directory = parts.path.rsplit("/", 1)[0]
    base = f"{parts.scheme}://{parts.netloc}{directory}/"
    name = parts.path.rsplit("/", 1)[1]

    out = [f"{base}{sibling}" for sibling in SIBLINGS]
    out.append(f"{base}{name}.sha256")

    listing = fetch.text(base)
    if listing:
        for found in sorted(set(re.findall(r'href="([^"]*CHECKSUM)"', listing))):
            out.append(found if found.startswith("https://") else f"{base}{found}")
    return out


def check(entry: dict, fetch: Fetcher) -> list[str]:
    """Everything wrong with one entry, as sentences. Empty means it checks out."""
    problems: list[str] = []
    url = entry["url"]
    name = urlsplit(url).path.rsplit("/", 1)[1]

    actual = fetch.size(url)
    if actual is None:
        problems.append(f"the server would not say how big {name} is")
    elif actual != entry["bytes"]:
        problems.append(
            f"records {entry['bytes']} bytes, the server serves {actual}"
        )

    if entry.get("digest_note"):
        return problems

    for candidate in checksum_urls(url, fetch):
        body = fetch.text(candidate)
        if body is None:
            continue
        published = digests(body)
        if name not in published:
            continue
        if published[name] != entry["sha256"].lower():
            problems.append(
                f"records {entry['sha256']}, {candidate} publishes {published[name]}"
            )
        return problems

    problems.append(f"no publisher checksum file beside {url} lists {name}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--only",
        metavar="SUBSTRING",
        help="check only entries whose id contains this, for a quick pass",
    )
    ap.add_argument(
        "--recheck-noted",
        action="store_true",
        help="also stream the images whose publisher ships no SHA-256, and redo the "
        "check their digest_note describes. Downloads gigabytes; stores none of them.",
    )
    args = ap.parse_args()

    catalog = tomllib.loads(CATALOG.read_text(encoding="utf-8"))
    entries = catalog.get("os", [])
    if args.only:
        entries = [e for e in entries if args.only in e["id"]]
    if not entries:
        print("no entries to check", file=sys.stderr)
        return 1

    fetch = Fetcher()
    bad = 0
    noted = 0
    for entry in entries:
        problems = check(entry, fetch)
        deep = args.recheck_noted and entry.get("digest_note") and not problems
        if deep:
            print(f"     {entry['id']}: streaming to redo its digest_note check\u2026")
            problems = recheck_noted(entry, fetch)
        if problems:
            bad += 1
            print(f"FAIL {entry['id']}")
            for problem in problems:
                print(f"       {problem}")
        elif deep:
            print(f"ok   {entry['id']}  (streamed; its digest_note holds)")
        elif entry.get("digest_note"):
            noted += 1
            print(
                f"size {entry['id']}  (digest not re-checked: {entry['digest_note']})"
            )
        else:
            print(f"ok   {entry['id']}")

    checked = len(entries) - bad
    print(
        f"\n{checked} of {len(entries)} entries agree with their publisher"
        f" ({noted} verified by size only)"
    )
    if bad:
        print(
            "\nA disagreement is either a transcription mistake in catalog.toml or a "
            "new\npoint release upstream. Look before changing either.",
            file=sys.stderr,
        )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
