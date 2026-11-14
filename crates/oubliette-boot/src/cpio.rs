//! A deterministic `newc` cpio writer, for the archive appended to a distro's initrd.
//!
//! # Why write one rather than call `cpio`
//!
//! Three reasons, in order of how much they matter.
//!
//! The archive has to be **byte-identical** between runs of `boot-install` on the same
//! stick, because the rest of this project is reproducible and measured to be. GNU
//! cpio stamps each entry with the source file's mtime and the inode numbers the
//! filesystem handed out, so two runs over the same tree differ. Here mtime is zero
//! and inodes are assigned in order.
//!
//! It also means `boot-install` needs no `cpio` binary. Provisioning already shells out
//! to six tools; adding a seventh for ninety lines of ASCII headers buys nothing, and
//! the command-line tool is meant to run on whatever host is to hand.
//!
//! And the contents are not a directory on disk — they are an embedded helper binary, a
//! generated configuration, and four scripts compiled into this binary. Writing them to
//! a temporary tree first, with the right modes, just to have `cpio` read it back, is a
//! round trip with nothing in the middle.
//!
//! # The format
//!
//! `newc` is what the kernel's initramfs unpacker reads, and it is deliberately simple:
//! a 110-byte ASCII header, the NUL-terminated path, the file data, each padded to a
//! four-byte boundary, and a final entry named `TRAILER!!!`. Every header field is
//! eight hexadecimal digits, which is why the sizes below are all `{:08x}`.
//!
//! Two details are load-bearing for a *concatenated* initrd, which is what this is:
//!
//! - The archive must end on a four-byte boundary, or the kernel reads the start of the
//!   next archive as padding and loses it. This pads to 512, as GNU cpio does, which is
//!   also four-byte aligned.
//! - A later archive's entry replaces an earlier one at the same path. That is the
//!   mechanism this whole feature rests on: the distro's initrd is unpacked first, ours
//!   second, and ours wins. It is also why [`super::initramfs`] can rewrite a file the
//!   distro shipped.

/// Everything an entry needs. Modes are the full `st_mode`, type bits included.
struct Header {
    ino: u32,
    mode: u32,
    nlink: u32,
    size: u32,
}

/// `newc`, as opposed to the old binary or portable ASCII formats.
const MAGIC: &str = "070701";

/// What the kernel and GNU cpio both expect the last entry to be called.
const TRAILER: &str = "TRAILER!!!";

/// `S_IFREG`.
const REGULAR: u32 = 0o100_000;

/// `S_IFDIR`.
const DIRECTORY: u32 = 0o040_000;

/// Archives are padded out to this, which is what GNU cpio does. Any multiple of four
/// would satisfy the kernel; matching cpio means `cpio -t` on the output looks normal.
const BLOCK: usize = 512;

/// One file or directory to put in the archive.
pub enum Entry<'a> {
    /// A directory. Parents must be listed before their children.
    Dir {
        /// Path with no leading slash, as the format requires.
        path: &'a str,
        /// Permission bits only; the type bits are added here.
        mode: u32,
    },
    /// A regular file.
    File {
        /// Path with no leading slash.
        path: &'a str,
        /// Permission bits only.
        mode: u32,
        /// Contents.
        data: &'a [u8],
    },
}

/// Write `entries` as a `newc` archive.
///
/// Deterministic: the same entries in the same order always produce the same bytes.
/// Inode numbers are assigned from 1 in order, and every mtime is zero.
pub fn write(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        // From 1 rather than 0: inode 0 is not a thing, and some readers print it as
        // an error even though the kernel does not care.
        let ino = u32::try_from(i + 1).unwrap_or(u32::MAX);
        match entry {
            Entry::Dir { path, mode } => {
                // nlink 2 for a directory with no subdirectories of its own. The kernel
                // ignores the count; `cpio -t` and `ls` do not, and a 1 there looks
                // like corruption to a person checking the archive by hand.
                push(
                    &mut out,
                    &Header {
                        ino,
                        mode: DIRECTORY | mode,
                        nlink: 2,
                        size: 0,
                    },
                    path,
                    &[],
                );
            }
            Entry::File { path, mode, data } => {
                push(
                    &mut out,
                    &Header {
                        ino,
                        mode: REGULAR | mode,
                        nlink: 1,
                        // A file larger than 4 GiB cannot be described by this format
                        // at all, and nothing here is close: the largest member is a
                        // statically linked helper well under a megabyte.
                        size: u32::try_from(data.len()).unwrap_or(u32::MAX),
                    },
                    path,
                    data,
                );
            }
        }
    }

    push(
        &mut out,
        &Header {
            ino: 0,
            mode: 0,
            nlink: 1,
            size: 0,
        },
        TRAILER,
        &[],
    );

    // Pad the whole archive. See the module comment: a concatenated archive that does
    // not end four-byte aligned costs the next one.
    while out.len() % BLOCK != 0 {
        out.push(0);
    }
    out
}

/// Append one entry: header, padded name, padded data.
fn push(out: &mut Vec<u8>, h: &Header, path: &str, data: &[u8]) {
    // The name length in the header counts the NUL.
    let namesize = path.len() + 1;
    out.extend_from_slice(MAGIC.as_bytes());
    for field in [
        h.ino,
        h.mode,
        0, // uid: everything in here belongs to root
        0, // gid
        h.nlink,
        0, // mtime: zero, so two runs produce the same bytes
        h.size,
        0, // devmajor
        0, // devminor
        0, // rdevmajor
        0, // rdevminor
        u32::try_from(namesize).unwrap_or(u32::MAX),
        0, // check: unused in newc, and required to be zero
    ] {
        out.extend_from_slice(format!("{field:08x}").as_bytes());
    }

    out.extend_from_slice(path.as_bytes());
    out.push(0);
    pad4(out);

    out.extend_from_slice(data);
    pad4(out);
}

/// Pad to the next four-byte boundary.
fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    /// One parsed entry, for reading an archive back.
    #[derive(Debug, PartialEq, Eq)]
    struct Parsed {
        path: String,
        mode: u32,
        data: Vec<u8>,
    }

    /// Parse a newc archive. A second implementation on purpose: a writer checked only
    /// against its own notion of the format proves nothing about the format.
    fn parse(bytes: &[u8]) -> Vec<Parsed> {
        let mut out = Vec::new();
        let mut at = 0usize;
        loop {
            assert!(at + 110 <= bytes.len(), "truncated header at {at}");
            let text = std::str::from_utf8(&bytes[at..at + 110]).expect("ascii header");
            assert_eq!(&text[0..6], MAGIC, "bad magic at {at}");
            let field = |n: usize| {
                u32::from_str_radix(&text[6 + n * 8..6 + n * 8 + 8], 16).expect("hex field")
            };
            let mode = field(1);
            let size = field(6) as usize;
            let namesize = field(11) as usize;
            at += 110;

            let name = &bytes[at..at + namesize - 1];
            let path = String::from_utf8(name.to_vec()).expect("utf-8 path");
            at += namesize;
            at += (4 - at % 4) % 4;

            if path == TRAILER {
                break;
            }

            let data = bytes[at..at + size].to_vec();
            at += size;
            at += (4 - at % 4) % 4;

            out.push(Parsed { path, mode, data });
        }
        out
    }

    #[test]
    fn a_written_archive_reads_back_entry_for_entry() {
        let bytes = write(&[
            Entry::Dir {
                path: "etc",
                mode: 0o755,
            },
            Entry::File {
                path: "etc/boot.conf",
                mode: 0o644,
                data: b"KEY=value\n",
            },
            Entry::File {
                path: "hook.sh",
                mode: 0o755,
                data: b"#!/bin/sh\n",
            },
        ]);
        let got = parse(&bytes);
        assert_eq!(
            got,
            vec![
                Parsed {
                    path: "etc".into(),
                    mode: DIRECTORY | 0o755,
                    data: Vec::new(),
                },
                Parsed {
                    path: "etc/boot.conf".into(),
                    mode: REGULAR | 0o644,
                    data: b"KEY=value\n".to_vec(),
                },
                Parsed {
                    path: "hook.sh".into(),
                    mode: REGULAR | 0o755,
                    data: b"#!/bin/sh\n".to_vec(),
                },
            ]
        );
    }

    #[test]
    fn the_archive_ends_aligned_and_padded() {
        // A concatenated archive that does not end four-byte aligned costs the kernel
        // the start of the next one, which is the whole initrd of the distribution in
        // the case this is used for.
        for data in [&b""[..], b"x", b"xx", b"xxx", b"xxxx", &[0u8; 1000][..]] {
            let bytes = write(&[Entry::File {
                path: "f",
                mode: 0o644,
                data,
            }]);
            assert_eq!(bytes.len() % BLOCK, 0, "{} bytes", bytes.len());
            assert_eq!(bytes.len() % 4, 0);
        }
    }

    /// FNV-1a over the archive: a fingerprint for the test below to pin, with no
    /// dependency. Not a security digest and not meant as one.
    fn fingerprint(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
        })
    }

    #[test]
    fn two_runs_produce_the_same_bytes_and_they_are_the_bytes_they_were() {
        // The reason for writing this rather than calling GNU cpio, which stamps
        // mtimes and inode numbers from the filesystem.
        let make = || {
            write(&[
                Entry::Dir {
                    path: "usr",
                    mode: 0o755,
                },
                Entry::File {
                    path: "usr/x",
                    mode: 0o755,
                    data: b"data",
                },
            ])
        };
        assert_eq!(make(), make());
        // Two runs agreeing says the writer consults nothing that varies within a
        // process. It says nothing about drift between commits: a changed mtime, a
        // different first inode, another padding rule would all still agree with
        // themselves. The image's reproducibility rests on these bytes, so they are
        // pinned. A deliberate format change updates this constant, and says why.
        assert_eq!(
            fingerprint(&make()),
            0x9f77_a3b5_d590_7678,
            "the archive's bytes changed"
        );
    }

    /// Every entry's inode number, in order. Walked rather than computed: working out
    /// a header offset by hand is how the first version of this test was wrong.
    fn inodes(bytes: &[u8]) -> Vec<u32> {
        let mut out = Vec::new();
        let mut at = 0usize;
        loop {
            let text = std::str::from_utf8(&bytes[at..at + 110]).expect("ascii header");
            let field = |n: usize| {
                u32::from_str_radix(&text[6 + n * 8..6 + n * 8 + 8], 16).expect("hex field")
            };
            let ino = field(0);
            let size = field(6) as usize;
            let namesize = field(11) as usize;
            at += 110;
            let path = String::from_utf8(bytes[at..at + namesize - 1].to_vec()).unwrap();
            at += namesize;
            at += (4 - at % 4) % 4;
            if path == TRAILER {
                return out;
            }
            at += size;
            at += (4 - at % 4) % 4;
            out.push(ino);
        }
    }

    #[test]
    fn every_entry_gets_its_own_inode() {
        // Distinct, and from 1: a repeated inode makes a reader treat the second entry
        // as a hard link to the first, which for two different files means one of them
        // is lost.
        let bytes = write(&[
            Entry::File {
                path: "a",
                mode: 0o644,
                data: b"a",
            },
            Entry::File {
                path: "b",
                mode: 0o644,
                data: b"bb",
            },
            Entry::Dir {
                path: "c",
                mode: 0o755,
            },
        ]);
        assert_eq!(inodes(&bytes), vec![1, 2, 3]);
    }

    #[test]
    fn the_trailer_is_last_and_empty() {
        let bytes = write(&[Entry::File {
            path: "f",
            mode: 0o644,
            data: b"x",
        }]);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains(TRAILER), "no trailer");
        // Nothing but padding after it.
        let at = text.find(TRAILER).unwrap() + TRAILER.len();
        assert!(
            bytes[at..].iter().all(|b| *b == 0),
            "content after the trailer"
        );
    }
}
