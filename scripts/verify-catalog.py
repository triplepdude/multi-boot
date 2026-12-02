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
to ignore red builds. What does run in CI is `--self-check`: this script's own examples,
held to it through a fake curl with no network at all, so that the distinctions below
cannot quietly go missing from the one tool that ever re-checks the shipped digests.

Entries carrying a `digest_note` are the documented exception: their publisher shipped
no SHA-256 when the entry was written, so the digest was computed here and the note says
from what. The checksum files are still looked for -- the usual names, and the names a
publisher that ships only a weaker digest uses -- and a SHA-256 found there is compared
like any other. When it agrees, the note is what is wrong: the publisher now publishes
the digest, the interface is showing a caution the entry no longer deserves, and the run
says so and fails the entry until the note is dropped. When nothing is found, the note
is reprinted so a run shows what was and was not verified. It used to return before
looking, which is how Parrot's `signed-hashes.txt` grew sha256 and sha512 sections for
7.4 while both Parrot entries went on saying "Parrot publishes only MD5" -- the only tool
that ever re-checks the shipped digests had been told not to look at those two.

`--recheck-noted` does check them, by redoing the work the note describes: it streams
the image and confirms the SHA-256 in the catalog is what the bytes hash to, having
first checked whatever the publisher does offer. For a publisher that ships a weaker
digest, that is the weaker digest. For one that signs its images instead — Tails — it
is the OpenPGP signature, verified against the key and the fingerprint the entry
records. It downloads gigabytes and writes none of them to disk, so it is opt-in
rather than part of a normal run — but it means the exception is something anyone can
audit rather than something they have to take on trust.

What a run says, and what it does not. Three things can stop an entry being confirmed,
and they are kept apart because each sends the reader somewhere different. A
disagreement -- a digest or a size the publisher's own answer contradicts, an image URL
that answers 404, a recorded checksum_url that is dead or that no longer lists the
image -- is a FAIL against the entry, with what to do about it. A server that never
answered, or that answered with its own failure (a 5xx, a 429), is nobody's fault here:
the entry is printed as `net` with the reason, counted as unverified rather than as
agreeing, and the run exits 2 when that was the only thing wrong -- so a reset on one
publisher's host is neither read as a fault in the catalog nor counted as a pass. It
used to be both at once: every failure to learn a size, from a reset to a 404 to a
genuine missing Content-Length, printed as "the server would not say how big X is",
which blamed the publisher for a network blip and described a removed image as coyness.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from subprocess import CompletedProcess
from typing import Callable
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

# A line that opens a section of a file holding several algorithms' digests, and names
# the algorithm: Clonezilla's `### SHA256SUMS:` and `### B3SUMS:`, Parrot's bare
# `sha256` and `md5`. Matched after `section_algorithm` has taken off the decoration
# and the `sums` suffix, so a line of prose -- Parrot's file opens with "Parrot OS 7.4",
# and a signed one with "Hash: SHA512" -- is never taken for a heading.
SECTION_HEADING = re.compile(r"^(md5|sha1|sha224|sha256|sha384|sha512|sha3-?\d+|b2|b3|blake2[bs]?|blake3)$")


# The options every request shares. HTTPS only, following redirects only to HTTPS, and
# --fail, which turns a 4xx or 5xx into exit 22 instead of an error page that looks like
# a checksum file.
CURL = [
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
]

ATTEMPTS = 3


@dataclass(frozen=True)
class Answer:
    """What a HEAD request came back with, told apart the way `check` needs.

    `reached` says whether the server answered at all: an HTTP error is an answer and a
    reset is not. `code` is the HTTP status when it did. `length` is Content-Length on
    a success, or None when the server sent none -- the one case the sentence "the
    server would not say how big it is" was ever right about. It used to be said for a
    reset, a timeout and a 404 as well, because `size` returned None for all of them.
    """

    reached: bool
    code: int | None = None
    length: int | None = None


def answered_no(code: int) -> bool:
    """Whether an HTTP status is the server saying no, as opposed to no answer.

    A status of 0 is no answer at all. A 2xx with curl failing is no answer either: the
    server said yes and the transfer died afterwards -- a reset, a torn-down HTTP/2
    stream, `--max-time` running out part way through the body -- and curl's
    `--write-out` still prints the 200 it had read. Measured with curl 8.5 against a
    server that sends a 200 with Content-Length 1000 and then 10 bytes: exit 18, and 200
    as the last line of stderr. Taken for a refusal, that was not retried, was cached
    for the run, and was reported as "answers HTTP 200 for the checksum_url".
    """
    return code != 0 and not 200 <= code < 300


class Fetcher:
    """curl, with the results kept so a directory is fetched once per run.

    Retries a request that never got an answer. This matters more than it looks:
    `www.caine-live.net` resets roughly one connection in six, measured here, and
    without a retry a single reset makes this script report "no publisher checksum
    file lists caine14.0.iso" --- which blames the catalog for a network blip and is
    exactly the kind of false accusation that teaches people to ignore the tool. A
    request that *is* answered, with a 404, is not retried: that is an answer.

    Three outcomes are kept apart, for `check` to word differently. A body or a
    Content-Length is the answer wanted. An HTTP error is recorded in `refused` with
    its status, because a 404 on an image means the file is gone and a 404 on a
    checksum_url means the recorded URL is dead, and those are different remedies. No
    answer at all is recorded in `unreachable`, and is the only outcome that is nobody's
    fault here. "No answer" is a non-zero exit from curl with no HTTP status to show
    for it: a failed lookup (exit 6), a refused connection (7), a timeout (28), a reset
    during the handshake (35), an empty reply (52), a failure mid-body (56) -- and also
    a proxy that could not connect onward, which curl reports as exit 22 with a status
    of 000, measured here through one. The status is read from `--write-out`, not from
    the wording of curl's messages, so a translation or a new curl does not change what
    this decides. Before this, `size` recorded nothing and told its caller nothing but
    None, and `text` recorded only a fixed table of exit codes.

    `run` and `sleep` are parameters so that the self-check can stand a fake curl in for
    the real one and not wait between retries.
    """

    def __init__(
        self,
        run: Callable[..., CompletedProcess] = subprocess.run,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.run = run
        self.sleep = sleep
        self.cache: dict[str, str | None] = {}
        # URLs that could not be reached at all, as opposed to answering.
        self.unreachable: set[str] = set()
        # URLs that answered with an HTTP error, and which.
        self.refused: dict[str, int] = {}

    def _request(
        self, args: list[str], url: str, status_in: Callable[[CompletedProcess], int]
    ) -> tuple[CompletedProcess, int]:
        """Run curl, retrying while it gets no answer. The result and the HTTP status,
        which is 0 when there was none."""
        done: CompletedProcess | None = None
        code = 0
        for attempt in range(ATTEMPTS):
            done = self.run([*CURL, *args, url], capture_output=True)
            code = status_in(done)
            if done.returncode == 0 or answered_no(code):
                break
            if attempt + 1 < ATTEMPTS:
                self.sleep(1 + attempt)
        assert done is not None
        return done, code

    def text(self, url: str) -> str | None:
        """The body at `url`, or None if it is not there -- `refused` and `unreachable`
        say which."""
        if url in self.cache:
            return self.cache[url]
        # The status goes to stderr after whatever --show-error wrote, so stdout is the
        # body and nothing else.
        done, code = self._request(
            ["--write-out", "%{stderr}%{http_code}\n"], url, lambda d: last_status(d.stderr)
        )
        body: str | None
        if done.returncode == 0:
            body = done.stdout.decode("utf-8", "replace")
        else:
            body = None
            if answered_no(code):
                self.refused[url] = code
            else:
                self.unreachable.add(url)
        self.cache[url] = body
        return body

    def size(self, url: str) -> Answer:
        """What a HEAD request says about `url`, after redirects."""
        done, code = self._request(
            ["--head", "--write-out", "%{http_code}\n%{header_json}", "--output", "/dev/null"],
            url,
            lambda d: first_status(d.stdout),
        )
        if done.returncode != 0 and not answered_no(code):
            self.unreachable.add(url)
            return Answer(reached=False)
        if done.returncode != 0:
            self.refused[url] = code
            return Answer(reached=True, code=code)
        try:
            headers = json.loads(done.stdout.decode("utf-8", "replace").split("\n", 1)[1])
        except (ValueError, IndexError):
            return Answer(reached=True, code=code)
        for key, value in headers.items():
            if key.lower() == "content-length":
                try:
                    return Answer(
                        reached=True,
                        code=code,
                        length=int(value[-1] if isinstance(value, list) else value),
                    )
                except (ValueError, TypeError, IndexError):
                    return Answer(reached=True, code=code)
        return Answer(reached=True, code=code)


def last_status(stderr: bytes) -> int:
    """The HTTP status `--write-out '%{stderr}%{http_code}'` left as the last line of
    stderr, or 0 when there was none -- curl writes 000 then, and so does a request
    that never got that far."""
    lines = [line.strip() for line in stderr.decode("utf-8", "replace").splitlines()]
    lines = [line for line in lines if line]
    return int(lines[-1]) if lines and lines[-1].isdigit() else 0


def first_status(stdout: bytes) -> int:
    """The HTTP status `--write-out '%{http_code}'` put on the first line of stdout,
    ahead of the headers, or 0 when there was none."""
    first = stdout.decode("utf-8", "replace").split("\n", 1)[0].strip()
    return int(first) if first.isdigit() else 0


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


def recheck_openpgp(entry: dict, fetch: Fetcher) -> "Verdict":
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

    # What could not be fetched is the network's afternoon, and is reported as not
    # checked, like every other check this script could not make: these used to come
    # back as problems, and `--deep` printed a reset on the signature's host as FAIL
    # and exited 1. A key URL that answers 404 is the entry's, and stays a problem.
    if not shutil.which("gpg"):
        return Verdict(unverified=["gpg is not installed, so the signature cannot be checked"])

    key = fetch.text(pgp["key"])
    if key is None:
        code = fetch.refused.get(pgp["key"], 0)
        if answered_no(code) and not server_trouble(fetch, pgp["key"]):
            return Verdict(problems=[f"the signing key at {pgp['key']} answers HTTP {code}"])
        return Verdict(unverified=[f"could not fetch the signing key from {pgp['key']}"])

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
            return Verdict(problems=[f"could not import the key: {imported.stderr.decode()[:200]}"])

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
            return Verdict(unverified=[f"could not fetch the signature from {pgp['signature']}"])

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
            return Verdict(unverified=[f"the download of {url} failed part way through"])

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
        return Verdict(problems=problems)
    finally:
        shutil.rmtree(home, ignore_errors=True)


def recheck_noted(entry: dict, fetch: Fetcher) -> "Verdict":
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
        trouble = next(
            (f"{base}{s}" for s in WEAK_SIBLINGS if server_trouble(fetch, f"{base}{s}")), None
        )
        if trouble:
            return Verdict(
                unverified=[f"could not read {trouble} to look for a weaker checksum of {name}"]
            )
        return Verdict(problems=[f"no weaker checksum file beside {url} lists {name} either"])

    got = stream_hashes(url)
    if got is None:
        return Verdict(unverified=[f"could not stream {name} to hash it"])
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
    return Verdict(problems=problems)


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


def section_algorithm(line: str) -> str | None:
    """The algorithm a section heading names, or None for any other line."""
    word = line.strip().lower().strip("#").strip().rstrip(":").strip()
    for suffix in ("sums", "sum"):
        if word.endswith(suffix):
            word = word[: -len(suffix)]
            break
    return word if SECTION_HEADING.match(word) else None


def digests(body: str) -> dict[str, str]:
    """Filename to lowercase digest, from any checksum-file dialect we read.

    A leading `./` is stripped, because `sha256sum ./*` writes one and PureOS ships
    exactly that. Only that prefix: dropping a real directory component would let a
    digest for `old/x.iso` answer for `x.iso`.

    A coreutils line says nothing about its algorithm, and a SHA-256 is not the only
    digest written as 64 hex characters: BLAKE3, BLAKE2s-256 and SHA3-256 are too. So in
    a file that is split into sections by algorithm, a coreutils line counts only inside
    a SHA-256 section; before any heading it counts as it always has, which is every
    single-algorithm SHA256SUMS. This read every 64-character line wherever it sat, a
    later one replacing an earlier one, and Clonezilla's CHECKSUMS.TXT ends with a
    `### B3SUMS:` section: the BLAKE3 digest was reported as the SHA-256 the publisher
    publishes, the correct entry was failed, and the run's advice -- the publisher
    disagrees, look before changing anything -- pointed at writing a BLAKE3 digest into
    the catalog, after which every download of that image would be rejected. A BSD
    line names its algorithm itself, so a `SHA256 (name) = hash` line counts anywhere.
    """
    found: dict[str, str] = {}
    section: str | None = None
    for line in body.splitlines():
        heading = section_algorithm(line)
        if heading is not None:
            section = heading
            continue
        hit = BSD_LINE.match(line)
        if not hit and section in (None, "sha256"):
            hit = GNU_LINE.match(line)
        if hit:
            name = hit.group("name").strip()
            if name.startswith("./"):
                name = name[2:]
            found[name] = hit.group("hash").lower()
    if not found:
        found = json_digests(body)
    return found


def checksum_urls(
    url: str, fetch: Fetcher, recorded: str | None = None, weak_too: bool = False
) -> list[str]:
    """Where the publisher's checksum file for `url` might be.

    `recorded` is the entry's own `checksum_url` and comes first when it is set,
    because a publisher that says where its digests live beats any guess. The rest is
    the guess: the sibling names, each a single request, and then --- because Fedora
    names its file after the release rather than using a fixed name --- the directory
    listing, trying anything that ends in CHECKSUM. With `weak_too`, the names a
    publisher that ships only a weaker digest uses are tried as well, because that is
    where such a publisher puts a SHA-256 when it starts shipping one: Parrot's
    `signed-hashes.txt` is one file with an md5 section, and now a sha256 and a sha512
    section, and `digests` reads the sha256 lines out of it.
    """
    out = [recorded] if recorded else []
    parts = urlsplit(url)
    directory = parts.path.rsplit("/", 1)[0]
    base = f"{parts.scheme}://{parts.netloc}{directory}/"
    name = parts.path.rsplit("/", 1)[1]

    out += [f"{base}{sibling}" for sibling in SIBLINGS]
    out.append(f"{base}{name}.sha256")
    if weak_too:
        out += [f"{base}{sibling}" for sibling in WEAK_SIBLINGS]

    listing = fetch.text(base)
    if listing:
        for found in sorted(set(re.findall(r'href="([^"]*CHECKSUM)"', listing))):
            out.append(found if found.startswith("https://") else f"{base}{found}")
    return out


def listing_of(url: str) -> str:
    """The directory an image is in, as `checksum_urls` reads it for a listing."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path.rsplit('/', 1)[0]}/"


def server_trouble(fetch: "Fetcher", url: str) -> bool:
    """Whether `url` got no answer, or one that is the server's own trouble."""
    code = fetch.refused.get(url, 0)
    return url in fetch.unreachable or code >= 500 or code == 429


@dataclass
class Verdict:
    """What one entry's check came to.

    `problems` are claims against the entry or its publisher, each with what to do about
    it. `unverified` are checks the network did not let this run make, reported as such
    and never as a failure of the entry. Two lists rather than one because a single list
    printed a reset on www.caine-live.net as FAIL beside a transcription mistake, in the
    same words, and a reader has to be able to tell a bad digest from a bad afternoon.
    """

    problems: list[str] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)

    def add(self, sentence: str, blame: bool) -> None:
        """File `sentence` under the entry when `blame`, under the network when not."""
        (self.problems if blame else self.unverified).append(sentence)


def refusal(url: str, code: int, role: str) -> tuple[str, bool]:
    """A sentence about an HTTP error from `url`, and whether it is the entry's problem.

    `role` is "the image" or "the checksum_url", and the status decides the remedy. A
    404 or 410 on the image means the publisher moved on and the entry has to be
    re-pinned. On a checksum_url it means the recorded URL is dead, and the URL, not the
    entry, is what to fix -- the image may be exactly where it was, and is reported on
    its own. A 401 or 403 is a server refusing this client, which a person has to look
    at before changing anything. A 5xx or a 429 is the server's own trouble, so it is
    unverified rather than a failure.
    """
    if code in (404, 410) and role == "the image":
        return (
            f"{url} answers HTTP {code}: the image is gone from where this entry says it "
            f"is, so the publisher has most likely moved on to a newer release; re-pin "
            f"this entry"
        ), True
    if code in (404, 410):
        return (
            f"{url} answers HTTP {code}: the recorded checksum_url is dead, so find where "
            f"the publisher keeps its checksums now and fix the checksum_url; the image "
            f"itself is a separate question and is reported on its own"
        ), True
    if code in (401, 403):
        return (
            f"{url} answers HTTP {code}: the server refuses to serve {role} to this "
            f"client; look at it in a browser before changing the entry, since a mirror "
            f"that wants a referrer is the publisher's business and a moved file is this "
            f"entry's"
        ), True
    if code == 429 or code >= 500:
        return (
            f"{url} answers HTTP {code}, which is the server's own trouble rather than "
            f"the entry's; try again later"
        ), False
    return f"{url} answers HTTP {code} for {role}; look at it before changing the entry", True


def check(entry: dict, fetch: Fetcher) -> Verdict:
    """Everything wrong with one entry, and everything this run could not check."""
    verdict = Verdict()
    url = entry["url"]
    name = urlsplit(url).path.rsplit("/", 1)[1]

    answer = fetch.size(url)
    if not answer.reached:
        verdict.unverified.append(
            f"could not reach {url} after {ATTEMPTS} attempts, so its size is not checked"
        )
    elif answer.code is not None and answer.code >= 400:
        verdict.add(*refusal(url, answer.code, "the image"))
    elif answer.length is None:
        verdict.problems.append(
            f"the server would not say how big {name} is: it answered without a "
            f"Content-Length"
        )
    elif answer.length != entry["bytes"]:
        verdict.problems.append(
            f"records {entry['bytes']} bytes, the server serves {answer.length}"
        )

    # A digest_note is not a reason to stop looking. It says the publisher shipped no
    # SHA-256 when the entry was written; whether that is still so is exactly what a
    # re-check is for, and returning here is how the Parrot entries kept a caution for
    # a release whose signed-hashes.txt had a sha256 section all along.
    noted = bool(entry.get("digest_note"))
    recorded = entry.get("checksum_url")
    candidates = checksum_urls(url, fetch, recorded, weak_too=noted)
    read_any = False
    for candidate in candidates:
        body = fetch.text(candidate)
        if body is None:
            continue
        read_any = True
        published = digests(body)
        if name not in published:
            continue
        if published[name] != entry["sha256"].lower():
            verdict.problems.append(
                f"records {entry['sha256']}, {candidate} publishes {published[name]}"
            )
        elif noted:
            verdict.problems.append(
                f"the publisher now publishes SHA-256 for {name} at {candidate}, and it is "
                f"the digest this entry records, so the digest_note is stale: drop the "
                f"note and digest_strength, and record {candidate} as checksum_url"
            )
        if recorded and candidate != recorded and recorded in fetch.refused:
            # A sibling answered for the image, so the digest is confirmed -- but the
            # URL the entry records is dead, and that is a claim in the catalog that is
            # wrong today whatever the sibling says.
            verdict.add(*refusal(recorded, fetch.refused[recorded], "the checksum_url"))
        return verdict

    # Distinguished on purpose: one is a claim about the network, one about the
    # recorded URL, one about the publisher and one about the catalog, and reporting
    # the wrong one sends the reader to the wrong file. The 404 case used to fall into
    # the "was read but lists no" sentence below, because `unreachable` held only
    # transport failures and curl's exit 22 counted as having read something.
    if noted and not recorded and (read_any or not any(c in fetch.unreachable for c in candidates)):
        # The documented case: the publisher still ships no SHA-256, and the guesses
        # above were only to see whether that had changed. A recorded checksum_url on
        # a noted entry is still a claim, and is judged below like any other.
        return verdict
    if recorded and recorded in fetch.unreachable:
        verdict.unverified.append(
            f"could not reach {recorded} after {ATTEMPTS} attempts, so the digest is not "
            f"checked"
        )
    elif recorded and recorded in fetch.refused:
        verdict.add(*refusal(recorded, fetch.refused[recorded], "the checksum_url"))
    elif recorded:
        # Read, parsed, and it simply does not mention this image. Which is what
        # happens to every publisher who keeps one "latest" file and moves it on. The
        # Tails entry records `.../stable/latest.json`; when that file moved to 7.15
        # and the entry still pinned 7.14, the URL returned 200 and parsed fine and
        # simply did not mention the pinned image. (The entry pins 7.15 now, so this
        # is how that was found rather than what is happening.) The old message
        # told the reader to record a `checksum_url` that was already recorded two lines
        # above it in the same file -- a remedy for a problem they did not have.
        verdict.problems.append(
            f"{recorded} was read but lists no {name}; the publisher has most likely "
            f"moved on to a newer release, so either re-pin this entry or record a "
            f"checksum_url for the version it names"
        )
    elif not read_any and any(c in fetch.unreachable for c in candidates):
        verdict.unverified.append(
            f"could not reach the publisher to look for a checksum file beside {url} "
            f"({ATTEMPTS} attempts each), so the digest is not checked"
        )
    elif trouble := next(
        (c for c in [*candidates, listing_of(url)] if server_trouble(fetch, c)), None
    ):
        # A file that had to be guessed at, or the directory listing the guesses read --
        # which every Fedora entry reaches its CHECKSUM through -- that got no answer, a
        # 5xx or a 429 may be the file that lists this image. That is the server's
        # afternoon, not the entry's mistake, and saying "record it as this entry's
        # checksum_url" sent the reader to fix an entry that was fine.
        why = (
            f"no answer after {ATTEMPTS} attempts"
            if trouble in fetch.unreachable
            else f"HTTP {fetch.refused[trouble]}"
        )
        verdict.unverified.append(
            f"could not read {trouble} ({why}) while looking for a checksum file beside "
            f"{url}, so the digest is not checked"
        )
    else:
        verdict.problems.append(
            f"no publisher checksum file lists {name}; if the publisher keeps it "
            f"somewhere other than beside {url}, record it as this entry's checksum_url"
        )
    return verdict


class FakeCurl:
    """A stand-in for curl, for the self-check: answers from a table, in curl's shape.

    Keyed by URL. An entry is `("body", bytes, {header: value})` for a 200, `("http",
    code)` for a server that answered no, or `("down", exit)` for one that never
    answered; a URL not in the table is a 404. What it puts on stdout and stderr is what
    curl 8.5 puts there for the exact `--write-out` strings the Fetcher passes, measured
    against download.parrot.sh for a 200, a 404 and a connection the proxy could not
    make -- so the parsing of those strings is what the self-check exercises, not a
    convenient abstraction of it. `calls` counts the requests per URL, so the self-check
    can see that no answer is retried and an answer is not.
    """

    def __init__(self, table: dict[str, tuple]) -> None:
        self.table = table
        self.calls: dict[str, int] = {}

    def __call__(self, args: list[str], capture_output: bool = True) -> CompletedProcess:
        url = args[-1]
        head = "--head" in args
        self.calls[url] = self.calls.get(url, 0) + 1
        kind, *rest = self.table.get(url, ("http", 404))
        if kind == "body":
            body, headers = rest
            if head:
                listed = json.dumps({k: [v] for k, v in headers.items()}).encode()
                return CompletedProcess(args, 0, b"200\n" + listed, b"")
            return CompletedProcess(args, 0, body, b"200\n")
        if kind == "cut":
            exit_code = rest[0]
            err = f"curl: ({exit_code}) transfer closed with 990 bytes remaining to read\n".encode()
            if head:
                return CompletedProcess(args, exit_code, b"200\n{}", err)
            return CompletedProcess(args, exit_code, b"partial", err + b"200\n")
        if kind == "http":
            code = rest[0]
            err = f"curl: (22) The requested URL returned error: {code}\n".encode()
            if head:
                return CompletedProcess(args, 22, f"{code}\n{{}}".encode(), err)
            return CompletedProcess(args, 22, b"", err + f"{code}\n".encode())
        exit_code = rest[0]
        err = f"curl: ({exit_code}) Recv failure: Connection reset by peer\n".encode()
        if head:
            return CompletedProcess(args, exit_code, b"000\n{}", err)
        return CompletedProcess(args, exit_code, b"", err + b"000\n")


# The examples `self_check` holds this file to: each a situation, the table a fake curl
# answers from, the entry, and the phrase a run has to say about it -- under `problems`
# when it is the entry's fault and under `unverified` when it is the network's. A list
# with no phrase expected has to come back empty.
EXAMPLE_BASE = "https://pub.example/iso/"
EXAMPLE_IMAGE = f"{EXAMPLE_BASE}x-1.0.iso"
EXAMPLE_SUM = "a" * 64
EXAMPLE_SUMS = f"{EXAMPLE_SUM}  x-1.0.iso\n".encode()
EXAMPLE_SIBLINGS = [f"{EXAMPLE_BASE}{s}" for s in SIBLINGS] + [f"{EXAMPLE_BASE}x-1.0.iso.sha256", EXAMPLE_BASE]


def example_entry(**over: object) -> dict:
    entry: dict = {"id": "x", "url": EXAMPLE_IMAGE, "bytes": 5, "sha256": EXAMPLE_SUM}
    entry.update(over)
    return entry


def image_of(length: str | None = "5") -> tuple:
    return ("body", b"", {} if length is None else {"content-length": length})


EXAMPLES: list[tuple[str, dict[str, tuple], dict, str | None, str | None]] = [
    (
        "an entry that agrees with its publisher",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(),
        None,
        None,
    ),
    (
        "a size the server contradicts",
        {EXAMPLE_IMAGE: image_of("6"), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(),
        "records 5 bytes, the server serves 6",
        None,
    ),
    (
        "a digest the publisher contradicts",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS.replace(b"a", b"b"), {})},
        example_entry(),
        f"records {EXAMPLE_SUM}, {EXAMPLE_BASE}SHA256SUMS publishes {'b' * 64}",
        None,
    ),
    (
        "a server that never answers for the image",
        {EXAMPLE_IMAGE: ("down", 35), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(),
        None,
        f"could not reach {EXAMPLE_IMAGE} after {ATTEMPTS} attempts, so its size is not checked",
    ),
    (
        "an image that is gone",
        {EXAMPLE_IMAGE: ("http", 404), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(),
        f"{EXAMPLE_IMAGE} answers HTTP 404: the image is gone from where this entry says it is",
        None,
    ),
    (
        "a server that refuses to serve the image",
        {EXAMPLE_IMAGE: ("http", 403), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(),
        f"{EXAMPLE_IMAGE} answers HTTP 403: the server refuses to serve the image to this client",
        None,
    ),
    (
        "a server failing on its own side",
        {EXAMPLE_IMAGE: ("http", 503), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(),
        None,
        f"{EXAMPLE_IMAGE} answers HTTP 503, which is the server's own trouble",
    ),
    (
        "a 200 without a Content-Length",
        {EXAMPLE_IMAGE: image_of(None), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(),
        "the server would not say how big x-1.0.iso is: it answered without a Content-Length",
        None,
    ),
    (
        "a recorded checksum_url that is dead",
        {EXAMPLE_IMAGE: image_of()},
        example_entry(checksum_url=f"{EXAMPLE_BASE}sums.txt"),
        f"{EXAMPLE_BASE}sums.txt answers HTTP 404: the recorded checksum_url is dead, so find where",
        None,
    ),
    (
        "a recorded checksum_url that could not be reached",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}sums.txt": ("down", 56)},
        example_entry(checksum_url=f"{EXAMPLE_BASE}sums.txt"),
        None,
        f"could not reach {EXAMPLE_BASE}sums.txt after {ATTEMPTS} attempts, so the digest is not checked",
    ),
    (
        "a recorded checksum_url that was read and lists another image",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}sums.txt": ("body", f"{'b' * 64}  x-2.0.iso\n".encode(), {})},
        example_entry(checksum_url=f"{EXAMPLE_BASE}sums.txt"),
        f"{EXAMPLE_BASE}sums.txt was read but lists no x-1.0.iso; the publisher has most likely moved on",
        None,
    ),
    (
        "a dead checksum_url beside a sibling that agrees",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(checksum_url=f"{EXAMPLE_BASE}sums.txt"),
        f"{EXAMPLE_BASE}sums.txt answers HTTP 404: the recorded checksum_url is dead",
        None,
    ),
    (
        "no checksum file anywhere beside the image",
        {EXAMPLE_IMAGE: image_of()},
        example_entry(),
        "no publisher checksum file lists x-1.0.iso; if the publisher keeps it somewhere other than beside",
        None,
    ),
    (
        "a publisher whose host answers for the image and for nothing else",
        {EXAMPLE_IMAGE: image_of(), **{u: ("down", 7) for u in EXAMPLE_SIBLINGS}},
        example_entry(),
        None,
        f"could not reach the publisher to look for a checksum file beside {EXAMPLE_IMAGE}",
    ),
    (
        "a checksum file cut off after its 200 is no answer, not an answer of 200",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}SHA256SUMS": ("cut", 18)},
        example_entry(),
        None,
        f"could not reach the publisher to look for a checksum file beside {EXAMPLE_IMAGE}",
    ),
    (
        "a guessed checksum file whose server is in trouble is the network's, not the entry's",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}SHA256SUMS": ("http", 503)},
        example_entry(),
        None,
        f"could not read {EXAMPLE_BASE}SHA256SUMS (HTTP 503)",
    ),
    (
        "a directory listing that does not answer is the network's, not the entry's",
        {EXAMPLE_IMAGE: image_of(), EXAMPLE_BASE: ("down", 35)},
        example_entry(),
        None,
        f"could not read {EXAMPLE_BASE} (no answer after {ATTEMPTS} attempts)",
    ),
    (
        "an entry whose note says its publisher ships no SHA-256, and it still does not",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}MD5SUMS": ("body", f"{'c' * 32}  x-1.0.iso\n".encode(), {})},
        example_entry(digest_note="only MD5", digest_strength="weaker"),
        None,
        None,
    ),
    (
        "a note that has gone stale: the publisher now ships the SHA-256 the entry records",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS, {})},
        example_entry(digest_note="only MD5", digest_strength="weaker"),
        f"the publisher now publishes SHA-256 for x-1.0.iso at {EXAMPLE_BASE}SHA256SUMS, and it is the digest this entry records, so the digest_note is stale: drop the note",
        None,
    ),
    (
        "a stale note whose publisher keeps the SHA-256 in the file that used to hold only MD5",
        {
            EXAMPLE_IMAGE: image_of(),
            f"{EXAMPLE_BASE}signed-hashes.txt": (
                "body",
                f"md5\n{'c' * 32}  x-1.0.iso\n\nsha256\n{EXAMPLE_SUM}  x-1.0.iso\n\nsha512\n{'d' * 128}  x-1.0.iso\n".encode(),
                {},
            ),
        },
        example_entry(digest_note="only MD5", digest_strength="weaker"),
        f"the publisher now publishes SHA-256 for x-1.0.iso at {EXAMPLE_BASE}signed-hashes.txt",
        None,
    ),
    (
        "a noted entry whose publisher now ships a SHA-256 that disagrees",
        {EXAMPLE_IMAGE: image_of(), f"{EXAMPLE_BASE}SHA256SUMS": ("body", EXAMPLE_SUMS.replace(b"a", b"b"), {})},
        example_entry(digest_note="only MD5", digest_strength="weaker"),
        f"records {EXAMPLE_SUM}, {EXAMPLE_BASE}SHA256SUMS publishes {'b' * 64}",
        None,
    ),
    (
        "a file of sections by algorithm whose last section is BLAKE3, 64 characters like SHA-256",
        {
            EXAMPLE_IMAGE: image_of(),
            f"{EXAMPLE_BASE}CHECKSUMS.TXT": (
                "body",
                (
                    f"### MD5SUMS:\n{'c' * 32}  x-1.0.iso\n\n### SHA256SUMS:\n{EXAMPLE_SUM}  x-1.0.iso\n\n"
                    f"### SHA512SUMS:\n{'d' * 128}  x-1.0.iso\n\n### B3SUMS:\n{'e' * 64}  x-1.0.iso\n"
                ).encode(),
                {},
            ),
        },
        example_entry(checksum_url=f"{EXAMPLE_BASE}CHECKSUMS.TXT"),
        None,
        None,
    ),
    (
        "a file of sections whose SHA-256 section disagrees: that section is the one reported",
        {
            EXAMPLE_IMAGE: image_of(),
            f"{EXAMPLE_BASE}CHECKSUMS.TXT": (
                "body",
                (
                    f"### SHA256SUMS:\n{'b' * 64}  x-1.0.iso\n\n### B3SUMS:\n{EXAMPLE_SUM}  x-1.0.iso\n"
                ).encode(),
                {},
            ),
        },
        example_entry(checksum_url=f"{EXAMPLE_BASE}CHECKSUMS.TXT"),
        f"records {EXAMPLE_SUM}, {EXAMPLE_BASE}CHECKSUMS.TXT publishes {'b' * 64}",
        None,
    ),
    (
        "a noted entry whose publisher's host answers for the image and for nothing else",
        {EXAMPLE_IMAGE: image_of(), **{u: ("down", 7) for u in EXAMPLE_SIBLINGS}, **{f"{EXAMPLE_BASE}{w}": ("down", 7) for w in WEAK_SIBLINGS}},
        example_entry(digest_note="only MD5", digest_strength="weaker"),
        None,
        f"could not reach the publisher to look for a checksum file beside {EXAMPLE_IMAGE}",
    ),
]


def self_check() -> list[str]:
    """The examples above, through the same decision the catalog is held to, and the
    Fetcher's own classification of what curl came back with."""
    broken: list[str] = []

    def says(items: list[str], phrase: str | None, what: str, which: str) -> None:
        if phrase is None and items:
            broken.append(f"self-check: {what} was reported under {which}: {items}")
        elif phrase is not None and not any(phrase in item for item in items):
            broken.append(f"self-check: {what} was not reported under {which} (expected {phrase!r}, got {items})")

    for what, table, entry, problem, unverified in EXAMPLES:
        fetch = Fetcher(run=FakeCurl(table), sleep=lambda _s: None)
        verdict = check(entry, fetch)
        says(verdict.problems, problem, what, "problems")
        says(verdict.unverified, unverified, what, "unverified")

    # What the Fetcher makes of curl's exits, and how often it asks.
    curl = FakeCurl({
        "https://pub.example/down.iso": ("down", 35),
        "https://pub.example/gone.iso": ("http", 404),
        "https://pub.example/mute.iso": image_of(None),
        "https://pub.example/sized.iso": image_of("5"),
        "https://pub.example/body.txt": ("body", b"text", {}),
        "https://pub.example/down.txt": ("down", 35),
        "https://pub.example/cut.txt": ("cut", 18),
    })
    fetch = Fetcher(run=curl, sleep=lambda _s: None)
    down = fetch.size("https://pub.example/down.iso")
    if down.reached or "https://pub.example/down.iso" not in fetch.unreachable:
        broken.append(f"self-check: a reset was not recorded as unreachable: {down}")
    if curl.calls["https://pub.example/down.iso"] != ATTEMPTS:
        broken.append(f"self-check: a reset was asked {curl.calls['https://pub.example/down.iso']} times, not {ATTEMPTS}")
    if fetch.text("https://pub.example/cut.txt") is not None or "https://pub.example/cut.txt" not in fetch.unreachable:
        broken.append("self-check: a transfer cut off after its 200 was not recorded as unreachable")
    if curl.calls["https://pub.example/cut.txt"] != ATTEMPTS:
        broken.append(f"self-check: a transfer cut off after its 200 was asked {curl.calls['https://pub.example/cut.txt']} times, not {ATTEMPTS}")
    gone = fetch.size("https://pub.example/gone.iso")
    if gone != Answer(reached=True, code=404) or fetch.refused.get("https://pub.example/gone.iso") != 404:
        broken.append(f"self-check: a 404 was not recorded as an answer of 404: {gone}")
    if curl.calls["https://pub.example/gone.iso"] != 1:
        broken.append("self-check: an answered request was retried")
    if fetch.size("https://pub.example/mute.iso") != Answer(reached=True, code=200):
        broken.append("self-check: a 200 without Content-Length was not reported as reached with no length")
    if fetch.size("https://pub.example/sized.iso") != Answer(reached=True, code=200, length=5):
        broken.append("self-check: a Content-Length of 5 was not read as 5")
    if fetch.text("https://pub.example/body.txt") != "text":
        broken.append("self-check: a body was not read")
    if fetch.text("https://pub.example/gone.txt") is not None or fetch.refused.get("https://pub.example/gone.txt") != 404:
        broken.append("self-check: a 404 on a text fetch was not recorded as refused with 404")
    if fetch.text("https://pub.example/down.txt") is not None or "https://pub.example/down.txt" not in fetch.unreachable:
        broken.append("self-check: a reset on a text fetch was not recorded as unreachable")
    return broken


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
    ap.add_argument(
        "--self-check",
        action="store_true",
        help="judge this script's own examples through a fake curl and stop; touches "
        "neither the network nor the catalog. This is what CI runs.",
    )
    args = ap.parse_args()

    broken = self_check()
    if broken:
        print("verify-catalog.py no longer recognizes its own examples:", file=sys.stderr)
        for line in broken:
            print(f"  {line}", file=sys.stderr)
        return 1
    if args.self_check:
        print(f"self-check: {len(EXAMPLES)} situations judged as they should be, through a fake curl")
        print("a bad digest, a dead URL and a server that never answered are told apart")
        return 0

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
    unreached = 0
    for entry in entries:
        verdict = check(entry, fetch)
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
            for earlier in verdict.problems:
                print(f"     {entry['id']}: the digest lookup said: {earlier}")
            for earlier in verdict.unverified:
                print(f"     {entry['id']}: the digest lookup could not: {earlier}")
            verdict = recheck_noted(entry, fetch)
        if verdict.problems:
            bad += 1
            print(f"FAIL {entry['id']}")
            for problem in verdict.problems:
                print(f"       {problem}")
            for item in verdict.unverified:
                print(f"       (not checked this run: {item})")
        elif verdict.unverified:
            unreached += 1
            print(f"net  {entry['id']}")
            for item in verdict.unverified:
                print(f"       {item}")
        elif deep:
            print(f"ok   {entry['id']}  (streamed; the digest comes back the same)")
        elif entry.get("digest_note"):
            noted += 1
            print(
                f"size {entry['id']}  (digest not re-checked: {entry['digest_note']})"
            )
        else:
            print(f"ok   {entry['id']}")

    agreed = len(entries) - bad - unreached
    summary = (
        f"\n{agreed} of {len(entries)} entries agree with their publisher"
        f" ({noted} verified by size only"
    )
    if unreached:
        summary += f", {unreached} not reachable this run"
    print(summary + ")")
    if bad:
        print(
            "\nA disagreement is either a transcription mistake in catalog.toml or a "
            "new\npoint release upstream. Look before changing either.",
            file=sys.stderr,
        )
    if unreached:
        print(
            "\nAn entry its publisher did not answer for is unverified, not wrong. Run "
            "this again\nbefore concluding anything about it.",
            file=sys.stderr,
        )
    return 1 if bad else (2 if unreached else 0)


if __name__ == "__main__":
    sys.exit(main())
