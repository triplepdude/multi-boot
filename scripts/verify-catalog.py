#!/usr/bin/env python3
"""Re-check every catalog entry against its publisher. Needs the network; not in CI.

The shipped catalog makes one claim that nothing in the repository can check: that
every `sha256` was copied from a checksum file its publisher publishes, and every
`bytes` from the server's own `Content-Length`. Transcribing dozens of digests by hand
is exactly the task where a swapped pair of characters survives review, and the symptom
would be a download that is rejected for no visible reason on someone else's machine.

Phrased without a number deliberately: it said 38, the catalog has grown past 72, and a
count stated in prose beside data that changes is a claim that goes stale between
refreshes. The run below prints the real figure every time.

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
the image and confirms the SHA-256 in the catalog is what the bytes hash to, having
first checked whatever the publisher does offer. For a publisher that ships a weaker
digest, that is the weaker digest. For one that signs its images instead — Tails — it
is the OpenPGP signature, verified against the key and the fingerprint the entry
records. It downloads gigabytes and writes none of them to disk, so it is opt-in
rather than part of a normal run — but it means the exception is something anyone can
audit rather than something they have to take on trust.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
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


# curl exit codes that mean the request never got an answer, as opposed to getting
# one that said no. 22 is --fail on a 4xx or 5xx, which is an answer.
TRANSPORT_FAILURES = {
    6,   # could not resolve host
    7,   # could not connect
    18,  # transfer closed with outstanding data
    28,  # timed out
    35,  # TLS connect error, which is what a reset during the handshake looks like
    52,  # empty reply
    55,  # failure sending data
    56,  # failure receiving data
}

ATTEMPTS = 3


class Fetcher:
    """curl, with the results kept so a directory is fetched once per run.

    Retries a request that never got an answer. This matters more than it looks:
    `www.caine-live.net` resets roughly one connection in six, measured here, and
    without a retry a single reset makes this script report "no publisher checksum
    file lists caine14.0.iso" --- which blames the catalog for a network blip and is
    exactly the kind of false accusation that teaches people to ignore the tool. A
    request that *is* answered, with a 404, is not retried: that is an answer.
    """

    def __init__(self) -> None:
        self.cache: dict[str, str | None] = {}
        # URLs that could not be reached at all, as opposed to answering 404.
        self.unreachable: set[str] = set()

    def _curl(self, args: list[str]) -> subprocess.CompletedProcess:
        last = None
        for attempt in range(ATTEMPTS):
            last = subprocess.run(args, capture_output=True)
            if last.returncode == 0 or last.returncode not in TRANSPORT_FAILURES:
                return last
            if attempt + 1 < ATTEMPTS:
                time.sleep(1 + attempt)
        assert last is not None
        return last

    def text(self, url: str) -> str | None:
        """The body at `url`, or None if it is not there."""
        if url in self.cache:
            return self.cache[url]
        done = self._curl(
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
            ]
        )
        body = done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None
        if body is None and done.returncode in TRANSPORT_FAILURES:
            self.unreachable.add(url)
        self.cache[url] = body
        return body

    def size(self, url: str) -> int | None:
        """`Content-Length` after redirects, or None if the server did not say."""
        done = self._curl(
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
            ]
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


def recheck_openpgp(entry: dict, fetch: Fetcher) -> list[str]:
    """Verify an image's OpenPGP signature and confirm the recorded SHA-256.

    The key goes into a keyring of its own in a temporary directory, so this neither
    reads nor writes whatever GnuPG configuration the machine already has. What is
    checked is GnuPG's `--status-fd` output rather than its prose: `VALIDSIG` ends with
    the primary key's fingerprint, which is what the entry pins. The signature itself
    is usually made by a signing subkey, and those rotate, so pinning one would make a
    routine rotation look like an attack.
    """
    import hashlib
    import os
    import shutil
    import tempfile

    pgp = entry["openpgp"]
    url = entry["url"]

    if not shutil.which("gpg"):
        return ["gpg is not installed, so the signature cannot be checked"]

    key = fetch.text(pgp["key"])
    if key is None:
        return [f"could not fetch the signing key from {pgp['key']}"]

    home = tempfile.mkdtemp(prefix="oubliette-verify-")
    try:
        os.chmod(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        imported = subprocess.run(
            ["gpg", "--batch", "--quiet", "--import"],
            input=key.encode(),
            capture_output=True,
            env=env,
        )
        if imported.returncode != 0:
            return [f"could not import the key: {imported.stderr.decode()[:200]}"]

        sig = os.path.join(home, "image.sig")
        got = subprocess.run(
            [
                "curl", "--proto", "=https", "--proto-redir", "=https", "--location",
                "--fail", "--silent", "--show-error", "--max-time", TIMEOUT,
                "--output", sig, pgp["signature"],
            ],
            capture_output=True,
        )
        if got.returncode != 0:
            return [f"could not fetch the signature from {pgp['signature']}"]

        download = subprocess.Popen(
            [
                "curl", "--proto", "=https", "--proto-redir", "=https", "--location",
                "--fail", "--silent", "--show-error", "--max-time", "3600", url,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        verify = subprocess.Popen(
            ["gpg", "--batch", "--status-fd", "1", "--verify", sig, "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        sha, total = hashlib.sha256(), 0
        assert download.stdout is not None and verify.stdin is not None
        try:
            while True:
                chunk = download.stdout.read(1 << 22)
                if not chunk:
                    break
                total += len(chunk)
                sha.update(chunk)
                verify.stdin.write(chunk)
            verify.stdin.close()
        except BrokenPipeError:
            pass
        download.stdout.close()
        status = verify.stdout.read().decode("utf-8", "replace") if verify.stdout else ""
        verified = verify.wait() == 0
        if download.wait() != 0:
            return [f"the download of {url} failed part way through"]

        problems = []
        if total != entry["bytes"]:
            problems.append(
                f"streamed {total} bytes, the catalog records {entry['bytes']}"
            )
        if not verified or "[GNUPG:] GOODSIG" not in status:
            problems.append(f"the signature at {pgp['signature']} did not verify")
        else:
            valid = [l for l in status.splitlines() if "[GNUPG:] VALIDSIG" in l]
            primary = valid[0].split()[-1] if valid else ""
            if primary.upper() != pgp["fingerprint"].upper():
                problems.append(
                    f"signed under primary key {primary}, the entry pins "
                    f"{pgp['fingerprint']}"
                )
        if sha.hexdigest() != entry["sha256"].lower():
            problems.append(
                f"records {entry['sha256']}, the download hashes to {sha.hexdigest()}"
            )
        return problems
    finally:
        shutil.rmtree(home, ignore_errors=True)


def recheck_noted(entry: dict, fetch: Fetcher) -> list[str]:
    """Re-establish an entry's digest from the bytes, by whatever the publisher offers.

    A signature if there is one, otherwise the weaker digest the `digest_note` names.
    """
    if entry.get("openpgp"):
        return recheck_openpgp(entry, fetch)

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


def json_digests(body: str) -> dict[str, str]:
    """Filename to digest, from a publisher that serves its digests as JSON.

    Tails is the case this exists for. It publishes no `SHA256SUMS`, but its update
    channel serves
    `https://tails.net/install/v2/Tails/amd64/stable/latest.json`, which carries
    `{"sha256": ..., "size": ..., "url": ...}` per file. That is a digest its
    publisher publishes, so an entry pointing at it is an ordinary entry rather than
    an exception --- but only if this can read it.

    Walks the whole document rather than a fixed path, because the shape is the
    publisher's to change and the pairing of a digest with a name is what matters.
    """
    import json

    try:
        doc = json.loads(body)
    except ValueError:
        return {}

    found: dict[str, str] = {}

    def visit(node: object) -> None:
        if isinstance(node, dict):
            digest = node.get("sha256") or node.get("sha256sum")
            where = node.get("url") or node.get("path") or node.get("name")
            if isinstance(digest, str) and isinstance(where, str):
                name = where.rstrip("/").rsplit("/", 1)[-1]
                if len(digest) == 64 and name:
                    found[name] = digest.lower()
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(doc)
    return found


def digests(body: str) -> dict[str, str]:
    """Filename to lowercase digest, from any checksum-file dialect we read.

    A leading `./` is stripped, because `sha256sum ./*` writes one and PureOS ships
    exactly that. Only that prefix: dropping a real directory component would let a
    digest for `old/x.iso` answer for `x.iso`.
    """
    found: dict[str, str] = {}
    for line in body.splitlines():
        hit = BSD_LINE.match(line) or GNU_LINE.match(line)
        if hit:
            name = hit.group("name").strip()
            if name.startswith("./"):
                name = name[2:]
            found[name] = hit.group("hash").lower()
    if not found:
        found = json_digests(body)
    return found


def checksum_urls(url: str, fetch: Fetcher, recorded: str | None = None) -> list[str]:
    """Where the publisher's checksum file for `url` might be.

    `recorded` is the entry's own `checksum_url` and comes first when it is set,
    because a publisher that says where its digests live beats any guess. The rest is
    the guess: the sibling names, each a single request, and then --- because Fedora
    names its file after the release rather than using a fixed name --- the directory
    listing, trying anything that ends in CHECKSUM.
    """
    out = [recorded] if recorded else []
    parts = urlsplit(url)
    directory = parts.path.rsplit("/", 1)[0]
    base = f"{parts.scheme}://{parts.netloc}{directory}/"
    name = parts.path.rsplit("/", 1)[1]

    out += [f"{base}{sibling}" for sibling in SIBLINGS]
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

    for candidate in checksum_urls(url, fetch, entry.get("checksum_url")):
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

    recorded = entry.get("checksum_url")
    if recorded and recorded in fetch.unreachable:
        # Distinguished from the cases below on purpose: one is a claim about the
        # catalog, one about the network and one about the publisher, and reporting the
        # wrong one sends the reader to the wrong file.
        problems.append(f"could not reach {recorded} after {ATTEMPTS} attempts")
    elif recorded:
        # Read, parsed, and it simply does not mention this image. Which is what
        # happens to every publisher who keeps one "latest" file and moves it on. The
        # Tails entry records `.../stable/latest.json`; when that file moved to 7.15
        # and the entry still pinned 7.14, the URL returned 200 and parsed fine and
        # simply did not mention the pinned image. (The entry pins 7.15 now, so this
        # is how that was found rather than what is happening.) The old message
        # told the reader to record a `checksum_url` that was already recorded two lines
        # above it in the same file -- a remedy for a problem they did not have.
        problems.append(
            f"{recorded} was read but lists no {name}; the publisher has most likely "
            f"moved on to a newer release, so either re-pin this entry or record a "
            f"checksum_url for the version it names"
        )
    else:
        problems.append(
            f"no publisher checksum file lists {name}; if the publisher keeps it "
            f"somewhere other than beside {url}, record it as this entry's checksum_url"
        )
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--only",
        metavar="SUBSTRING",
        help="check only entries whose id contains this, for a quick pass",
    )
    ap.add_argument(
        "--deep",
        "--recheck-noted",
        dest="deep",
        action="store_true",
        help="also stream every image that records an OpenPGP signature or carries a "
        "digest_note, and re-establish its digest from the bytes: the signature for "
        "one, the publisher's weaker digest for the other. Downloads gigabytes; "
        "stores none of them.",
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
        # Not gated on `check` having found nothing, which is how the one check that
        # could settle the question became unreachable in exactly the state where it was
        # needed. A digest lookup that comes up empty -- the publisher moved their
        # "latest" file on, which is the ordinary case -- left `problems` non-empty, so
        # `deep` was false and `recheck_noted` never ran. For an entry whose only
        # evidence is an OpenPGP signature, that is the whole of the verification
        # skipped at the moment it had something to say. Streaming the image and
        # checking its signature is independent of whether a checksum file mentions it,
        # and if it succeeds it answers the question the lookup could not.
        deep = args.deep and bool(entry.get("digest_note") or entry.get("openpgp"))
        if deep:
            print(f"     {entry['id']}: streaming to re-establish its digest\u2026")
            # Replaces whatever the lookup said, because this is the stronger evidence:
            # it reads the image the entry pins rather than a file that describes it.
            # Anything the lookup reported and this does not is reported by this run as
            # a note rather than a failure, so nothing is silently dropped.
            for earlier in problems:
                print(f"     {entry['id']}: the digest lookup said: {earlier}")
            problems = recheck_noted(entry, fetch)
        if problems:
            bad += 1
            print(f"FAIL {entry['id']}")
            for problem in problems:
                print(f"       {problem}")
        elif deep:
            print(f"ok   {entry['id']}  (streamed; the digest comes back the same)")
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
