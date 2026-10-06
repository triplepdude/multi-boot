//! The archive appended to a distribution's initrd, so encrypted persistence unlocks.
//!
//! # The problem this solves
//!
//! A oubliette container has no LUKS2 header on the medium — that is the whole point of
//! the vault — so `rd.luks.uuid=` has nothing to find and the distribution's own
//! initramfs cannot unlock one. Something has to recover the header from the vault
//! first, and that something is `oubliette-unlock`. Which leaves the question this
//! module answers: how does a binary get *into* someone else's initramfs?
//!
//! Not by rebuilding it. Rebuilding a distribution's initramfs means running its
//! tooling, which means running its distribution, and the images here are unmodified
//! files on an exFAT partition. Not by injecting into the ISO either: rewriting an
//! ISO9660 directory record to point at an appended region is exactly the machinery
//! this project set out to avoid.
//!
//! The answer is that the kernel already supports it. `initrd` in GRUB takes more than
//! one file and the kernel unpacks each concatenated cpio archive in turn, which is how
//! every distribution ships CPU microcode. So the boot menu loads the distribution's
//! initrd and then ours, and a file at the same path in the second replaces the first.
//! Nothing about the image on the stick is touched.
//!
//! # What goes in, and why each file is where it is
//!
//! | path | why |
//! |---|---|
//! | `/usr/lib/oubliette/oubliette-unlock` | the helper. Statically linked, so it needs none of the distribution's libraries |
//! | `/usr/lib/oubliette/prompt.sh` | the passphrase prompt, shared by both hooks |
//! | `/etc/oubliette/boot.conf` | salt, KDF parameters, payload UUID. Public information; see `docs/ARCHITECTURE.md` |
//! | `/usr/lib/dracut/hooks/pre-mount/05-oubliette.sh` | dracut runs every `.sh` in its hook directories. `/usr/lib` rather than `/lib`, because `/lib` is a symlink in a Fedora initramfs and an archive entry for a *directory* at a symlink's path is a conflict |
//! | `/scripts/casper-premount/05oubliette` | casper's hook stage, before `find_cow_device` |
//! | `/scripts/live-premount/05oubliette` | live-boot's equivalent, same file |
//! | `/conf/conf.d/oubliette` | rewrites initramfs-tools' `ORDER` at runtime, which is the only way the two hooks above ever run. See that file |
//!
//! Harmless where it does not apply: a dracut initramfs has no `/scripts`, a casper one
//! has no dracut hook directory, and each ignores the other's files.
//!
//! # What is deliberately not in it
//!
//! The askpass diversion. `boot/initramfs/oubliette-askpass` works by moving
//! `/lib/cryptsetup/askpass` aside and taking its place, and an archive cannot move a
//! file it has not read. It is installed by the dracut module at build time, where that
//! is possible, and it is not needed here: the hooks prompt for themselves and the
//! helper applies the duress policy on `--open`.

use crate::cpio::{self, Entry};

/// Where the archive is written on the ESP, and what the boot menu loads.
///
/// On the ESP rather than the payload partition because `boot-install` writes the ESP
/// with mtools and never mounts anything — the same reason `boot.conf` is already
/// there. The payload is exFAT, which would mean a mount, a kernel driver, and root.
pub const ARCHIVE_ESP_PATH: &str = "/EFI/oubliette/oubliette.img";

/// Where the helper is installed inside the archive.
pub const HELPER_PATH: &str = "usr/lib/oubliette/oubliette-unlock";

/// The shared prompt, sourced by both hooks.
const PROMPT: &str = include_str!("../../../boot/initramfs/prompt.sh");

/// The dracut pre-mount hook.
const DRACUT_HOOK: &str = include_str!("../../../boot/initramfs/oubliette-pre-mount.sh");

/// The initramfs-tools premount hook, used for both casper and live-boot.
const PREMOUNT_HOOK: &str = include_str!("../../../boot/initramfs/casper-premount.sh");

/// The `ORDER` rewriter, sourced by initramfs-tools' init.
const CONF_D: &str = include_str!("../../../boot/initramfs/conf.d-oubliette.sh");

/// Why an archive could not be built.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArchiveError {
    /// The helper binary was empty or absent.
    #[error(
        "the oubliette-unlock helper is empty, so the archive would carry nothing that \
         can unlock a container; build it with: cargo build -p oubliette-unlock \
         --profile initramfs --target x86_64-unknown-linux-musl"
    )]
    NoHelper,
    /// The helper was not a Linux executable.
    #[error(
        "the oubliette-unlock helper does not start with the ELF magic, so it is not a \
         Linux executable and would not run inside an initramfs"
    )]
    NotElf,
    /// The configuration was empty.
    #[error("boot.conf is empty, so the helper would have no salt to derive a key from")]
    NoConfig,
}

/// Build the archive.
///
/// `helper` is the statically linked `oubliette-unlock`, and `boot_conf` is the same
/// `KEY=value` document that goes on the ESP. Both are checked rather than taken on
/// trust: an archive that is well-formed but carries a dynamically linked helper, or no
/// helper at all, fails at boot in a way that looks like a wrong passphrase.
///
/// Deterministic, so two runs over the same inputs produce the same bytes.
pub fn archive(helper: &[u8], boot_conf: &str) -> Result<Vec<u8>, ArchiveError> {
    if helper.is_empty() {
        return Err(ArchiveError::NoHelper);
    }
    // Checked here rather than left to boot. A helper built for the host rather than
    // with --target x86_64-unknown-linux-musl is the easy mistake, and this catches the
    // coarser version of it; the dynamic-linking case is caught by the statically
    // linked build being the documented one.
    if !helper.starts_with(b"\x7fELF") {
        return Err(ArchiveError::NotElf);
    }
    if boot_conf.trim().is_empty() {
        return Err(ArchiveError::NoConfig);
    }

    // Parents before children, which the format requires.
    let entries = vec![
        Entry::Dir {
            path: "usr",
            mode: 0o755,
        },
        Entry::Dir {
            path: "usr/lib",
            mode: 0o755,
        },
        Entry::Dir {
            path: "usr/lib/oubliette",
            mode: 0o755,
        },
        Entry::File {
            path: HELPER_PATH,
            mode: 0o755,
            data: helper,
        },
        Entry::File {
            path: "usr/lib/oubliette/prompt.sh",
            mode: 0o644,
            data: PROMPT.as_bytes(),
        },
        Entry::Dir {
            path: "usr/lib/dracut",
            mode: 0o755,
        },
        Entry::Dir {
            path: "usr/lib/dracut/hooks",
            mode: 0o755,
        },
        Entry::Dir {
            path: "usr/lib/dracut/hooks/pre-mount",
            mode: 0o755,
        },
        Entry::File {
            path: "usr/lib/dracut/hooks/pre-mount/05-oubliette.sh",
            mode: 0o755,
            data: DRACUT_HOOK.as_bytes(),
        },
        Entry::Dir {
            path: "etc",
            mode: 0o755,
        },
        Entry::Dir {
            path: "etc/oubliette",
            mode: 0o755,
        },
        Entry::File {
            path: "etc/oubliette/boot.conf",
            mode: 0o644,
            data: boot_conf.as_bytes(),
        },
        Entry::Dir {
            path: "scripts",
            mode: 0o755,
        },
        Entry::Dir {
            path: "scripts/casper-premount",
            mode: 0o755,
        },
        Entry::File {
            path: "scripts/casper-premount/05oubliette",
            mode: 0o755,
            data: PREMOUNT_HOOK.as_bytes(),
        },
        Entry::Dir {
            path: "scripts/live-premount",
            mode: 0o755,
        },
        Entry::File {
            path: "scripts/live-premount/05oubliette",
            mode: 0o755,
            data: PREMOUNT_HOOK.as_bytes(),
        },
        Entry::Dir {
            path: "conf",
            mode: 0o755,
        },
        Entry::Dir {
            path: "conf/conf.d",
            mode: 0o755,
        },
        Entry::File {
            path: "conf/conf.d/oubliette",
            mode: 0o644,
            data: CONF_D.as_bytes(),
        },
    ];

    Ok(cpio::write(&entries))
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

    const ELF: &[u8] = b"\x7fELFnot really, but enough of one";
    const CONF: &str = "OUBLIETTE_PAYLOAD_UUID=1A2B-3C4D\n";

    /// The paths in an archive, in order.
    fn paths(bytes: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = 0usize;
        loop {
            let text = std::str::from_utf8(&bytes[at..at + 110]).expect("ascii header");
            let field =
                |n: usize| u32::from_str_radix(&text[6 + n * 8..6 + n * 8 + 8], 16).unwrap();
            let size = field(6) as usize;
            let namesize = field(11) as usize;
            at += 110;
            let path = String::from_utf8(bytes[at..at + namesize - 1].to_vec()).unwrap();
            at += namesize;
            at += (4 - at % 4) % 4;
            if path == "TRAILER!!!" {
                return out;
            }
            at += size;
            at += (4 - at % 4) % 4;
            out.push(path);
        }
    }

    #[test]
    fn the_archive_carries_every_file_each_family_needs() {
        let bytes = archive(ELF, CONF).expect("archive");
        let got = paths(&bytes);
        for wanted in [
            "usr/lib/oubliette/oubliette-unlock",
            "usr/lib/oubliette/prompt.sh",
            "etc/oubliette/boot.conf",
            // dracut reads every .sh in its hook directories.
            "usr/lib/dracut/hooks/pre-mount/05-oubliette.sh",
            // casper and live-boot, which share one script.
            "scripts/casper-premount/05oubliette",
            "scripts/live-premount/05oubliette",
            // Without this the two above are present and never run.
            "conf/conf.d/oubliette",
        ] {
            assert!(
                got.contains(&wanted.to_string()),
                "missing {wanted} in {got:?}"
            );
        }
    }

    #[test]
    fn every_parent_directory_comes_before_its_children() {
        // The format requires it, and the kernel's unpacker will not create a missing
        // parent: the file is simply dropped, which would leave an archive that looks
        // complete and unlocks nothing.
        let bytes = archive(ELF, CONF).expect("archive");
        let got = paths(&bytes);
        for (i, path) in got.iter().enumerate() {
            if let Some((parent, _)) = path.rsplit_once('/') {
                let at = got.iter().position(|p| p == parent);
                let at = at.unwrap_or_else(|| panic!("{path} has no entry for {parent}"));
                assert!(at < i, "{parent} comes after {path}");
            }
        }
    }

    #[test]
    fn no_path_has_a_leading_slash() {
        // newc paths are relative. A leading slash makes the kernel unpack into a
        // directory literally named "/", which is to say nowhere useful.
        let bytes = archive(ELF, CONF).expect("archive");
        for path in paths(&bytes) {
            assert!(!path.starts_with('/'), "{path}");
        }
    }

    #[test]
    fn the_helper_and_the_hooks_are_executable_and_the_data_is_not() {
        let bytes = archive(ELF, CONF).expect("archive");
        // Re-parse with modes this time.
        let mut modes = std::collections::BTreeMap::new();
        let mut at = 0usize;
        loop {
            let text = std::str::from_utf8(&bytes[at..at + 110]).unwrap();
            let field =
                |n: usize| u32::from_str_radix(&text[6 + n * 8..6 + n * 8 + 8], 16).unwrap();
            let mode = field(1);
            let size = field(6) as usize;
            let namesize = field(11) as usize;
            at += 110;
            let path = String::from_utf8(bytes[at..at + namesize - 1].to_vec()).unwrap();
            at += namesize;
            at += (4 - at % 4) % 4;
            if path == "TRAILER!!!" {
                break;
            }
            at += size;
            at += (4 - at % 4) % 4;
            modes.insert(path, mode & 0o777);
        }
        for exec in [
            "usr/lib/oubliette/oubliette-unlock",
            "usr/lib/dracut/hooks/pre-mount/05-oubliette.sh",
            "scripts/casper-premount/05oubliette",
            "scripts/live-premount/05oubliette",
        ] {
            assert_eq!(modes[exec], 0o755, "{exec} must be executable");
        }
        // prompt.sh is sourced, never executed, and boot.conf is data. Not executable,
        // so neither looks like something to run.
        assert_eq!(modes["usr/lib/oubliette/prompt.sh"], 0o644);
        assert_eq!(modes["etc/oubliette/boot.conf"], 0o644);
    }

    #[test]
    fn the_configuration_in_the_archive_is_the_one_it_was_given() {
        // The helper derives its key from the salt in here. An archive built with the
        // wrong stick's boot.conf would prompt and then fail to match any slot, which
        // is indistinguishable from a wrong passphrase.
        let bytes = archive(ELF, "OUBLIETTE_VAULT_SALT=abc\n").expect("archive");
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("OUBLIETTE_VAULT_SALT=abc"),
            "config not embedded"
        );
    }

    #[test]
    fn a_helper_that_is_not_a_linux_executable_is_refused() {
        // The easy mistake is building without --target x86_64-unknown-linux-musl and
        // ending up with something that will not run in an initramfs. Refusing here
        // costs a rebuild; not refusing costs a boot that looks like a bad passphrase.
        assert_eq!(archive(b"", CONF), Err(ArchiveError::NoHelper));
        assert_eq!(archive(b"#!/bin/sh\n", CONF), Err(ArchiveError::NotElf));
        assert_eq!(archive(ELF, "   \n"), Err(ArchiveError::NoConfig));
    }

    #[test]
    fn two_builds_of_the_same_archive_are_identical() {
        // The rest of this project is reproducible and measured to be; an archive that
        // changed between runs of boot-install would make the stick's contents differ
        // for no reason anyone could point at.
        assert_eq!(archive(ELF, CONF).unwrap(), archive(ELF, CONF).unwrap());
    }

    #[test]
    fn the_hooks_in_the_archive_source_the_prompt_rather_than_reading_stdin() {
        // The bug this feature started from: both hooks called `--open` with no input,
        // so the helper read end-of-file under systemd, took it for an empty
        // passphrase, and said persistence could not be unlocked.
        let bytes = archive(ELF, CONF).expect("archive");
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("oubliette_unlock_loop"),
            "hooks do not prompt"
        );
        assert!(
            text.contains("/usr/lib/oubliette/prompt.sh"),
            "hooks do not source the prompt"
        );
    }

    #[test]
    fn nothing_in_the_archive_mentions_duress() {
        // The archive is readable on the stick with no passphrase at all. The vault's
        // purpose is that nothing on the medium says a duress passphrase was ever
        // configured, so a hook with a branch for one would undo that -- which is why
        // the policy lives in the helper, where it is a byte sealed inside an
        // encrypted slot rather than a word in a shell script.
        //
        // The helper binary is excluded: this is about the scripts, and a real helper
        // contains the string in its own error messages.
        for script in [PROMPT, DRACUT_HOOK, PREMOUNT_HOOK, CONF_D] {
            // The comments explain the design and necessarily name it; the code must
            // not branch on it.
            let code: String = script
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !code.to_lowercase().contains("duress"),
                "a hook branches on duress:\n{code}"
            );
        }
    }
}
