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
//! | `/var/lib/dracut/hooks/initqueue/settled/00-oubliette.sh` | dracut's initqueue loop sources every `.sh` in its settled queue, in name order, and `dmsquash-live-root` is a job in that same queue — so this is the one stage that runs before the overlay is chosen, and `00-` sorts it ahead. `/var/lib` because that is the real directory in dracut-ng ≥ 102 and `/usr/lib/dracut/hooks` is the compatibility *symlink* to it — and an archive entry for a *directory* at a symlink's path is a conflict the kernel resolves by deleting the link, taking every hook the distribution shipped with it |
//! | `/usr/lib/dracut/hooks/initqueue/settled/00-oubliette.sh` | the same hook where dracut ≤ 057 (RHEL 9) looks for it. A file with no directory entry, so on ≥ 102 it follows the symlink to the path above and on a non-dracut initramfs it is skipped |
//! | `/scripts/casper-premount/05oubliette` | casper's hook stage, before `find_cow_device` |
//! | `/scripts/live-premount/05oubliette` | live-boot's equivalent, same file |
//! | `/conf/conf.d/oubliette` | rewrites initramfs-tools' `ORDER` at runtime, which is the only way the two hooks above ever run. See that file |
//!
//! Harmless where it does not apply: a dracut initramfs has no `/scripts`, a casper one
//! has no dracut hook directory, and each ignores the other's files.
//!
//! # What is deliberately not in it
//!
//! An askpass diversion. The tree once carried one, modeled on Kali's
//! cryptsetup-nuke-password: a script that took the place of `/lib/cryptsetup/askpass`
//! with the distribution's binary moved aside, and handed every passphrase typed there
//! to the helper. An archive cannot move a file it has not read, so this one never
//! carried it. The dracut module stopped installing it because dracut never calls that
//! path -- it is the helper cryptsetup-initramfs's cryptroot scripts call, inside an
//! initramfs-tools initramfs -- and nothing else installed it either, so it was removed.
//! Nor was it needed: no distribution prompt ever asks for a oubliette passphrase, since
//! the container has no LUKS header on the medium for a `crypttab` to name. The hooks
//! prompt for themselves and the helper applies the duress policy on `--open`, which is
//! the whole of the check on both families. The test
//! `the_dracut_module_installs_no_askpass_diversion` below keeps the module from
//! growing a diversion back, and `scripts/check-doc-facts.py` refuses a file under
//! `boot/initramfs/` that neither this archive nor the module installs.

use crate::cpio::{self, Entry};

/// Where the archive is written on the ESP, and what the boot menu loads.
///
/// On the ESP rather than the payload partition because `boot-install` writes the ESP
/// with mtools and never mounts anything — the same reason `boot.conf` is already
/// there. The payload is exFAT, which would mean a mount, a kernel driver, and root.
pub const ARCHIVE_ESP_PATH: &str = "/EFI/oubliette/oubliette.img";

/// Where the helper is installed inside the archive.
pub const HELPER_PATH: &str = "usr/lib/oubliette/oubliette-unlock";

/// Where the dracut hook goes, for dracut-ng >= 102: the settled initqueue.
///
/// Under `var/lib`, which every dracut version makes as a real directory. See the
/// entry list in [`archive`] for why the `usr/lib` spelling cannot be used for the
/// directory.
///
/// The stage and the name are both load-bearing, and the test
/// `the_dracut_hook_is_a_settled_job_sorted_ahead_of_dmsquash_live_root` holds them.
/// dracut's `dmsquash-live-root` is not a hook but a job queued into
/// `initqueue/settled/` by a udev rule, and `dracut-initqueue.sh` sources that
/// directory's `*.sh` in glob order. Anything that has to run before it must be in the
/// same directory with a name that sorts earlier. The `pre-mount` stage this used to
/// use is a different service ordered `After=dracut-initqueue.service`: by then the
/// job had run, found no `/dev/mapper/<name>`, and fallen back to a RAM overlay.
pub const DRACUT_HOOK_PATH: &str = "var/lib/dracut/hooks/initqueue/settled/00-oubliette.sh";

/// The same hook at the location dracut <= 057 reads, written as a file with no
/// directory entry of its own. See [`archive`].
pub const DRACUT_HOOK_PATH_LEGACY: &str = "usr/lib/dracut/hooks/initqueue/settled/00-oubliette.sh";

/// The shared prompt, sourced by both hooks.
const PROMPT: &str = include_str!("../../../boot/initramfs/prompt.sh");

/// The dracut initqueue hook.
const DRACUT_HOOK: &str = include_str!("../../../boot/initramfs/oubliette-initqueue.sh");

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
        // The dracut hook, under `var/lib` because that is a real directory in every
        // dracut and `usr/lib/dracut/hooks` is not.
        //
        // dracut-ng >= 102 does `mkdir -p $initdir/var/lib/dracut/hooks` and then
        // `ln_r /var/lib/dracut/hooks /lib/dracut/hooks` -- "symlink to old hooks
        // location for compatibility" -- and since `/lib` is itself a symlink to
        // `usr/lib` on a merged-/usr host, the link lands at `usr/lib/dracut/hooks`.
        // A `Dir` entry at that path is a type conflict, and the kernel resolves it by
        // deleting what is there: `do_name` calls `clean_path`, which `init_unlink`s
        // the symlink before `init_mkdir` runs. The module header above had the right
        // rule -- "an archive entry for a *directory* at a symlink's path is a
        // conflict" -- and applied it one level too shallow.
        //
        // What that cost: dracut's `hookdir=/lib/dracut/hooks` then resolved to a fresh
        // empty directory holding only our own hook, so every hook the distribution
        // shipped became unreachable. `source_hook cmdline` found nothing,
        // `parse-dmsquash-live.sh` and `31-parse-iso-scan.sh` never ran, no root was
        // found, and the boot ended in the dracut emergency shell -- worse than the
        // silent RAM-overlay fallback this design set out to avoid, because the image
        // did not boot at all. Measured on Linux 6.12.107 under qemu against a fixture
        // laid out as dracut >= 103 does it: without this archive
        // `/usr/lib/dracut/hooks` is a SYMLINK and `/lib/dracut/hooks` lists both
        // `cmdline` and `pre-mount`; with it, the path is a DIR and `cmdline` is gone.
        //
        // docs/BOOT-CHAIN.md:175 already named this as "a genuine trap... A hook
        // dropped in the wrong one is silently ignored" and gave both locations; the
        // code shipped only one, and it was the one that also destroys the link.
        Entry::Dir {
            path: "var",
            mode: 0o755,
        },
        Entry::Dir {
            path: "var/lib",
            mode: 0o755,
        },
        Entry::Dir {
            path: "var/lib/dracut",
            mode: 0o755,
        },
        Entry::Dir {
            path: "var/lib/dracut/hooks",
            mode: 0o755,
        },
        Entry::Dir {
            path: "var/lib/dracut/hooks/initqueue",
            mode: 0o755,
        },
        Entry::Dir {
            path: "var/lib/dracut/hooks/initqueue/settled",
            mode: 0o755,
        },
        Entry::File {
            path: DRACUT_HOOK_PATH,
            mode: 0o755,
            data: DRACUT_HOOK.as_bytes(),
        },
        // And the same hook at the pre-102 location, for dracut <= 057 (RHEL 9, which
        // docs/BOOT-CHAIN.md:142 names as a target), where `hookdir=/lib/dracut/hooks`
        // is a real directory rather than a link and a hook under `var/lib` alone would
        // never be sourced.
        //
        // As a `File` with no `Dir` entry above it, which is what makes it safe in all
        // three shapes. On dracut <= 057 the directory already exists and the hook
        // lands in it. On >= 102 the path is the distribution's symlink, so the write
        // follows it to `var/lib/dracut/hooks/initqueue/settled/00-oubliette.sh` -- the same
        // file written twice, and the link survives because no entry declares a
        // different type at its path. On an initramfs with no dracut at all the parent
        // does not exist, and the kernel's unpacker skips the entry: `do_name` returns
        // 0 when `filp_open` fails, so unpacking continues. All three measured.
        Entry::File {
            path: DRACUT_HOOK_PATH_LEGACY,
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

    /// Just the directory entries, by mode bits.
    fn dir_paths(bytes: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = 0usize;
        while at + 110 <= bytes.len() {
            let field = |n: usize| -> u64 {
                let s = std::str::from_utf8(&bytes[at + 6 + n * 8..at + 6 + n * 8 + 8]).unwrap();
                u64::from_str_radix(s, 16).unwrap()
            };
            let mode = field(1);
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
            // S_IFDIR
            if mode & 0o170000 == 0o040000 {
                out.push(path);
            }
        }
        out
    }

    #[test]
    fn the_archive_carries_every_file_each_family_needs() {
        let bytes = archive(ELF, CONF).expect("archive");
        let got = paths(&bytes);
        for wanted in [
            "usr/lib/oubliette/oubliette-unlock",
            "usr/lib/oubliette/prompt.sh",
            "etc/oubliette/boot.conf",
            // dracut reads every .sh in its hook directories. Both spellings: the
            // `var/lib` one for dracut-ng >= 102 and the `usr/lib` one for <= 057.
            DRACUT_HOOK_PATH,
            DRACUT_HOOK_PATH_LEGACY,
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
        //
        // With exactly one deliberate exception, listed rather than skipped so that a
        // second unparented entry still fails this test. The pre-102 dracut hook is
        // written with no directory entry above it *because* a `Dir` at
        // `usr/lib/dracut/hooks` destroys the compatibility symlink that dracut-ng
        // >= 102 puts there, taking every hook the distribution shipped with it. Being
        // dropped is the correct outcome for this one file on an initramfs that has no
        // dracut: measured on Linux 6.12.107, the entry is skipped and unpacking
        // continues, with the helper, boot.conf and the casper hook all still landing.
        let unparented_on_purpose = [DRACUT_HOOK_PATH_LEGACY];

        let bytes = archive(ELF, CONF).expect("archive");
        let got = paths(&bytes);
        for (i, path) in got.iter().enumerate() {
            if unparented_on_purpose.contains(&path.as_str()) {
                continue;
            }
            if let Some((parent, _)) = path.rsplit_once('/') {
                let at = got.iter().position(|p| p == parent);
                let at = at.unwrap_or_else(|| panic!("{path} has no entry for {parent}"));
                assert!(at < i, "{parent} comes after {path}");
            }
        }

        // And the exception has to still be in the archive, or the carve-out above
        // would quietly cover a hook that stopped being shipped at all.
        for path in unparented_on_purpose {
            assert!(
                got.contains(&path.to_string()),
                "{path} is not in the archive"
            );
        }
    }

    #[test]
    fn no_directory_entry_sits_where_a_distribution_keeps_a_symlink() {
        // The bug this exists for. dracut-ng >= 102 creates
        // `/var/lib/dracut/hooks` and then symlinks `/lib/dracut/hooks` to it for
        // compatibility; `/lib` is itself a link to `usr/lib` on a merged-/usr host, so
        // the compatibility link lands at `usr/lib/dracut/hooks`. A `Dir` entry at that
        // path is a type conflict, and the kernel resolves it by unlinking the symlink
        // and making a real directory -- after which dracut's own
        // `hookdir=/lib/dracut/hooks` resolves to our empty directory and every hook
        // the distribution shipped is unreachable. No root is found and the boot ends
        // in the emergency shell.
        //
        // Measured on Linux 6.12.107 under qemu, against a fixture laid out as dracut
        // >= 103 does it. Before: `/usr/lib/dracut/hooks` became a DIR and
        // `/lib/dracut/hooks/cmdline` -- holding `31-parse-iso-scan.sh` -- was
        // unreadable. After: the symlink survives and both hook directories are intact.
        let bytes = archive(ELF, CONF).expect("archive");
        for path in dir_paths(&bytes) {
            assert_ne!(
                path, "usr/lib/dracut/hooks",
                "a Dir entry here deletes the distribution's hook symlink"
            );
            // `usr/lib` and `lib` are symlinked around on merged-/usr hosts too. We do
            // need `usr/lib` itself, which every distribution has as a real directory
            // (or as the target of the `lib` link), but nothing below `usr/lib/dracut`.
            assert!(
                !path.starts_with("usr/lib/dracut/"),
                "{path}: nothing under usr/lib/dracut may be a Dir entry"
            );
            assert_ne!(path, "lib", "lib is a symlink in every modern initramfs");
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
            DRACUT_HOOK_PATH,
            DRACUT_HOOK_PATH_LEGACY,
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
        /* The bug this feature started from: both hooks called `--open` with no input,
         * so the helper read end-of-file under systemd, took it for an empty passphrase,
         * and said persistence could not be unlocked.
         *
         * This searched the whole archive blob, which always embeds prompt.sh -- whose
         * own line 4 reads "Installed as /usr/lib/oubliette/prompt.sh." and whose line
         * 67 is "oubliette_unlock_loop() {". So both needles were satisfied by
         * prompt.sh alone, whatever the hooks said. Measured: delete the source and the
         * call from the dracut hook, put `return 0` in their place, and this test still
         * passed. Nothing else covered that hook at the time -- the sandbox test only
         * ran the casper one, and the archive test only `sh -n`-checked the dracut
         * file and stat'd its mode -- so the regression shipped on Fedora and RHEL
         * with a green suite. tests/initramfs_sandbox.sh sources the dracut hook now
         * too, the way dracut's queue does.
         *
         * Asserted on each hook's own source now, and on a call with an argument rather
         * than the definition, which is the thing that was never being checked.
         */
        for (which, hook) in [("dracut", DRACUT_HOOK), ("casper", PREMOUNT_HOOK)] {
            assert!(
                hook.contains(". /usr/lib/oubliette/prompt.sh"),
                "the {which} hook does not source the prompt, so it has no function to \
                 call and the helper reads end-of-file"
            );
            assert!(
                hook.contains("oubliette_unlock_loop /etc/oubliette/boot.conf"),
                "the {which} hook does not call oubliette_unlock_loop with the config \
                 it needs -- a call, which is the thing that was never checked, rather \
                 than the definition in prompt.sh"
            );
        }
        // And the file they source is in the archive, under the path they name.
        let bytes = archive(ELF, CONF).expect("archive");
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("usr/lib/oubliette/prompt.sh"),
            "the archive does not carry the prompt the hooks source"
        );
    }

    #[test]
    fn the_dracut_hook_is_a_settled_job_sorted_ahead_of_dmsquash_live_root() {
        /* The stage bug. dracut's live module does not unlock the overlay device in a
         * hook stage at all: `dmsquash-live-genrules.sh` writes a udev rule that, when
         * the root device appears, runs `initqueue --settled --onetime --unique
         * /sbin/dmsquash-live-root`, which drops `dmsquash-live-root.sh` into
         * `initqueue/settled/`. `dracut-initqueue.sh` then loops over every `*.sh`
         * in that directory with `job=$job . "$job"`, in glob order, every time udev
         * is quiet. (Spelled out rather than quoted: the literal glob would open a
         * nested block comment here.) `iso-scan.sh` is queued the same way from the
         * cmdline stage and is what finds the image on the payload partition.
         *
         * The hook lived under `pre-mount`, justified by that stage's unit being
         * `After=cryptsetup.target`. The unit is also `After=dracut-initqueue.service`,
         * so every job above had run by then -- and `do_live_overlay` had tried
         * `mount -n -t auto /dev/mapper/oubliette`, found no such device, swallowed
         * the failure with `|| :` and taken a RAM overlay. The unlock that followed was
         * correct and useless, on every dracut boot, and
         * `rd.live.overlay.nouserconfirmprompt=1` kept dracut from saying so.
         *
         * So two things have to hold, both spellings of the path included. The hook
         * must sit in the settled queue, because that is where the job it has to
         * precede runs. And its name must sort before `dmsquash-live-root.sh` and
         * before `iso-scan.sh` in the order a shell glob yields -- byte order, under
         * the C locale an initramfs runs in -- so that on the pass where the stick has
         * appeared the unlock happens before iso-scan loop-mounts the image and before
         * dmsquash-live-root looks for the mapping on the pass after.
         */
        for path in [DRACUT_HOOK_PATH, DRACUT_HOOK_PATH_LEGACY] {
            let (dir, name) = path.rsplit_once('/').expect("a path with a directory");
            assert!(
                dir.ends_with("/dracut/hooks/initqueue/settled"),
                "{path} is not in dracut's settled initqueue, which is the only stage \
                 that runs before dmsquash-live-root chooses the overlay"
            );
            assert!(
                name.ends_with(".sh"),
                "{path}: the queue loop globs *.sh and would never source this"
            );
            for job in ["dmsquash-live-root.sh", "iso-scan.sh"] {
                assert!(
                    name.as_bytes() < job.as_bytes(),
                    "{name} sorts after {job}, so dracut would run that job first"
                );
            }
        }
        // The hook is sourced on every pass of the queue, so it has to wait for the
        // stick rather than spend its three attempts before udev has produced the
        // device, and it has to remember that it asked rather than ask again on every
        // pass after a refusal. Both are in the script; the sandbox test drives them.
        assert!(
            DRACUT_HOOK.contains("/dev/disk/by-uuid/$OUBLIETTE_PAYLOAD_UUID"),
            "the hook does not wait for the payload partition the helper finds the \
             stick by"
        );
        assert!(
            DRACUT_HOOK.contains("/run/oubliette/asked"),
            "the hook has no memory of having asked, so a refused passphrase would be \
             asked for again on every pass of the queue"
        );
    }

    #[test]
    fn both_hooks_notice_a_read_only_mapping() {
        /* A read-only passphrase makes the helper map the volume read-only, by the role
         * byte in its vault slot, and neither family's live scripts can take that as
         * it comes. casper's setup_overlay mounts /cow with `rw` spelled out and panics
         * when the mount fails; dracut's do_live_overlay hands the device to overlayfs
         * as a writable upper unless rd.live.overlay.readonly is set, and the kernel
         * refuses. So the casper hook closes a read-only mapping and says so, and the
         * dracut hook writes the parameter into /etc/cmdline.d. tests/initramfs_sandbox.sh
         * drives both decisions, against a planted sysfs entry in the stub tier and a
         * real read-only mapping where device-mapper exists; this pins the text those
         * decisions are made of, outside the comments that explain them. */
        let strip = |text: &str| -> String {
            text.lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert!(
            strip(PROMPT).contains("oubliette_mapping_is_read_only()"),
            "prompt.sh no longer defines the read-only check the hooks share"
        );
        assert!(
            strip(PREMOUNT_HOOK).contains("oubliette_mapping_is_read_only \"$OUBLIETTE_MAPPER\""),
            "the casper hook no longer asks whether the mapping it made is read-only, so \
             casper's setup_overlay will panic mounting one rw"
        );
        assert!(
            strip(PREMOUNT_HOOK).contains("oubliette_close_mapping \"$OUBLIETTE_MAPPER\""),
            "the casper hook no longer closes a read-only mapping"
        );
        assert!(
            strip(DRACUT_HOOK).contains("rd.live.overlay.readonly=1"),
            "the dracut hook no longer asks dmsquash-live-root for a read-only overlay, so \
             overlayfs will be handed a read-only upper"
        );
    }

    #[test]
    fn the_prompt_asks_plymouth_when_it_owns_the_display() {
        /* The persistence entries boot with `splash` after the `---` separator, on
         * purpose, so plymouth draws a splash screen -- and then plymouth owns the
         * display: console in graphics mode, keyboard in raw mode. A prompt written to
         * /dev/console was drawn nowhere and a read from it got nothing anyone typed,
         * on every such boot. prompt.sh now asks `plymouth --ping` and, when it
         * answers, has plymouth ask: `ask-for-password --prompt=` draws the prompt and
         * prints the passphrase, which is what Debian's cryptsetup askpass does too.
         * The behaviour is driven in tests/initramfs_sandbox.sh against a stub
         * plymouth; this pins the two invocations outside the comments, which explain
         * all of this and name both. */
        let code: String = PROMPT
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            code.contains("plymouth --ping"),
            "prompt.sh no longer asks whether plymouth is running, so under a splash \
             screen it writes the prompt where nobody can see it"
        );
        assert!(
            code.contains("plymouth ask-for-password --prompt="),
            "prompt.sh no longer asks through plymouth, so under a splash screen it \
             reads a console that gets no keystrokes"
        );
    }

    #[test]
    fn the_casper_hook_waits_for_the_stick_within_rootdelay() {
        /* ORDER puts the casper hook first in the premount stage, and casper's mountroot
         * runs that stage before its own sixty-pass wait for the live medium. So on a
         * slow USB bus the hook ran before udev had produced
         * /dev/disk/by-uuid/<payload uuid>, which is where the helper looks for the
         * stick before it reads a passphrase; the helper failed with "stick not found"
         * three times and the person was told persistence could not be unlocked while
         * nothing was wrong with it. The hook now waits for the link before it asks,
         * bounded by rootdelay= from the command line, initramfs-tools' own convention
         * for how long to wait for a device. The behaviour is driven in
         * tests/initramfs_sandbox.sh, which needs root; this pins the two pieces of
         * text the sandbox exercises, so a tree without root still notices them gone.
         * Comments stripped first, since the header of the hook explains all of this
         * and names both. */
        let code: String = PREMOUNT_HOOK
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            code.contains("/dev/disk/by-uuid/$OUBLIETTE_PAYLOAD_UUID"),
            "the casper hook does not wait for the payload partition the helper finds \
             the stick by, so on a slow bus it spends its attempts before the stick \
             has arrived"
        );
        assert!(
            code.contains("rootdelay=*"),
            "the casper hook's wait is not bounded by rootdelay= from the command line, \
             which is the convention initramfs-tools' own device wait follows"
        );
        // And the dracut hook already waited, in its own way: it returns to the queue
        // and is sourced again on the next pass. Held by the test above this one.
    }

    #[test]
    fn the_dracut_module_installs_no_askpass_diversion() {
        /* The module's header said three things were installed, the first of them "the
         * askpass diversion that performs the duress check", and its install() moved
         * /lib/cryptsetup/askpass to askpass.real and put oubliette-askpass in its
         * place. /lib/cryptsetup/askpass is Debian's: the cryptsetup-initramfs package
         * ships it and its cryptroot scripts call it, inside an initramfs built by
         * initramfs-tools. dracut has no such file and calls no such path -- its crypt
         * module prompts through systemd-ask-password and cryptsetup's own tty prompt,
         * and a grep over every module shipped with dracut 060 finds "askpass" in none
         * of them. So the diversion was dead weight in a dracut initramfs, and the
         * sentence that said it performed the duress check there was false: on that
         * family the policy is applied by the helper's `--open`, which the initqueue
         * hook calls.
         *
         * Read from the file rather than embedded, because the module is not part of
         * the archive this crate builds; comments are stripped first, since the header
         * now explains exactly this and names the path. */
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let module = std::fs::read_to_string(root.join("boot/initramfs/dracut-module-setup.sh"))
            .expect("boot/initramfs/dracut-module-setup.sh is readable");
        let code: String = module
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code.contains("askpass"),
            "the dracut module installs a /lib/cryptsetup/askpass diversion, which dracut \
             never calls: it is Debian's cryptsetup-initramfs helper, and a dracut \
             initramfs has no such path to divert"
        );
        // What it does install, so the removal above cannot be a removal of everything.
        for needed in [
            "inst_hook initqueue/settled 00",
            "/usr/lib/oubliette/prompt.sh",
            "/usr/lib/oubliette/oubliette-unlock",
            "/etc/oubliette/boot.conf",
        ] {
            assert!(
                code.contains(needed),
                "the dracut module no longer installs {needed}, which the unlock needs"
            );
        }
        // And the document that describes the duress policy says where it is applied
        // on this family, rather than crediting a wrapper that never runs there.
        // Whitespace collapsed first, because Markdown wraps the sentence wherever the
        // line happens to end.
        let doc = std::fs::read_to_string(root.join("docs/DURESS.md"))
            .expect("docs/DURESS.md is readable")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            doc.contains("dracut never calls `/lib/cryptsetup/askpass`"),
            "docs/DURESS.md no longer says that dracut never calls the askpass path, so a \
             reader would credit the diversion with a check it does not perform there"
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
