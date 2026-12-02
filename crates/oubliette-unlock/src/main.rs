//! `oubliette-unlock` — the helper that runs inside a distro's initramfs.
//!
//! Small and dependency-light on purpose: it is copied into someone else's initramfs,
//! where size is noticed, and it runs before the operating system does.
//!
//! # Why this exists at all
//!
//! The distro's own initramfs cannot unlock a oubliette container, and that is by
//! design rather than an oversight. `rd.luks.uuid=` finds a LUKS2 header by scanning
//! for its magic — and the whole point of the vault is that there is no header on the
//! medium to find. So something has to recover the header from the vault first, and
//! this is it.
//!
//! The division of labor with `cryptsetup` is the interesting part:
//!
//! - **Probing the vault and acting on duress needs no `cryptsetup` whatsoever.** It is
//!   Argon2id, XChaCha20 and some reads and writes, all of which are in this binary.
//!   That matters because Fedora's live initrd ships **no `cryptsetup` binary** — only
//!   `libcryptsetup.so.12` and `systemd-cryptsetup` — so a duress feature that needed
//!   one would simply not work there.
//! - **Mapping the container does need it**, because that means talking to dm-crypt.
//!   When `cryptsetup` is absent `--open` says so plainly rather than failing
//!   obscurely, and `--print-role` and `--execute-duress` still work.
//!
//! # Usage
//!
//! The passphrase always arrives on **stdin**, never in `argv`, which is world-readable
//! through `/proc`.
//!
//! ```text
//!   oubliette-unlock --config <path> --print-role        # print normal|duress|read-only
//!                                                        # (or decoy, on an older stick)
//!   oubliette-unlock --config <path> --execute-duress    # scrub the other slots, if duress
//!   oubliette-unlock --config <path> --open [--mapper N] # map the container
//!   oubliette-unlock --config <path> --locate-iso <path> # where an image sits on the
//!                                                        # payload: "<device> <offset>"
//! ```
//!
//! `--locate-iso` reads no passphrase. casper cannot mount the exFAT payload, so its
//! hook asks this where an image's bytes are and hands casper the partition and the
//! offset instead; see `oubliette_unlock::exfat`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::Read;
use std::process::ExitCode;

use oubliette_unlock::config::Config;
use oubliette_unlock::device;
use oubliette_vault::{Keying, Role, Unlocker};
use zeroize::Zeroizing;

/// The exit status for "the passphrase was right, and this initramfs cannot map the
/// container": no cryptsetup in it, as on Fedora's live initrd and Debian's. The
/// hooks' prompt loop stops asking when it sees this; see prompt.sh. Wrong passphrases
/// exit 1, as every other failure does.
///
/// Reached only after the vault was probed and, for a duress passphrase, scrubbed, so
/// it says nothing about which passphrase was typed: a duress passphrase and the real
/// one end here the same way on such a system.
const CANNOT_MAP: u8 = 3;

/// What the caller asked for.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    PrintRole,
    ExecuteDuress,
    Open,
    LocateIso(String),
}

/// Parsed command line.
#[derive(Debug)]
struct Args {
    config: String,
    action: Action,
    mapper: Option<String>,
    read_only: bool,
}

/// Hand-rolled argument parsing. Six flags do not justify a dependency in a binary
/// whose size is the reason it can live in an initramfs at all.
fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut config = None;
    let mut action = None;
    let mut mapper = None;
    let mut read_only = false;
    let mut i = 0;

    while i < argv.len() {
        match argv[i].as_str() {
            "--config" => {
                i += 1;
                config = Some(argv.get(i).ok_or("--config needs a path")?.clone());
            }
            "--mapper" => {
                i += 1;
                mapper = Some(argv.get(i).ok_or("--mapper needs a name")?.clone());
            }
            "--print-role" => action = Some(Action::PrintRole),
            "--execute-duress" => action = Some(Action::ExecuteDuress),
            "--open" => action = Some(Action::Open),
            "--locate-iso" => {
                i += 1;
                let path = argv.get(i).ok_or("--locate-iso needs a path")?;
                action = Some(Action::LocateIso(path.clone()));
            }
            "--read-only" => read_only = true,
            "-h" | "--help" => return Err(usage()),
            other => return Err(format!("unknown argument {other:?}\n\n{}", usage())),
        }
        i += 1;
    }

    Ok(Args {
        config: config.ok_or_else(|| format!("--config is required\n\n{}", usage()))?,
        action: action.ok_or_else(|| {
            format!(
                "one of --print-role, --execute-duress, --open or --locate-iso is \
                 required\n\n{}",
                usage()
            )
        })?,
        mapper,
        read_only,
    })
}

fn usage() -> String {
    "oubliette-unlock: recover a container header from the vault, inside an initramfs\n\n\
     usage:\n  \
     oubliette-unlock --config <path> --print-role\n  \
     oubliette-unlock --config <path> --execute-duress\n  \
     oubliette-unlock --config <path> --open [--mapper <name>] [--read-only]\n  \
     oubliette-unlock --config <path> --locate-iso <path on the payload>\n\n\
     The passphrase is read from stdin, never from argv. --locate-iso reads none."
        .to_string()
}

/// Read the passphrase from stdin, stripping at most one trailing newline.
///
/// The hooks never send one: `prompt.sh` prints the line `read -r` took, or plymouth's
/// answer, with `printf '%s'`, so what arrives here at boot is exactly the bytes typed.
/// The strip is for driving the helper by hand -- `echo pass | oubliette-unlock` -- and
/// treats `\n` and `\r\n` as the command-line tool's readers do. A bare trailing `\r`
/// is left alone, which they strip: no passphrase chosen by `provision` or the
/// installer can hold a carriage return at all (`oubliette_cli::passphrase::check`
/// refuses one anywhere), and nothing the hooks deliver ends in one, so stripping it
/// here would be code for a line ending that cannot arrive. Nor is the rest of that
/// rule applied: this is the opener, and a container sealed before the rule existed has
/// to stay openable with the bytes it was sealed with.
fn read_passphrase() -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Vec::new();
    std::io::stdin().read_to_end(&mut buf)?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(Zeroizing::new(buf))
}

/// The lowercase name a role is reported as, which is the hooks' interface.
fn role_name(role: Role) -> &'static str {
    match role {
        Role::Normal => "normal",
        Role::Decoy => "decoy",
        Role::Duress => "duress",
        Role::ReadOnly => "read-only",
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("oubliette-unlock: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<ExitCode, String> {
    let text = std::fs::read_to_string(&args.config)
        .map_err(|e| format!("reading {}: {e}", args.config))?;
    let cfg = Config::parse(&text).map_err(|e| e.to_string())?;

    // Before anything about the vault: this needs no passphrase, no persistence
    // partition and no vault, only the payload.
    if let Action::LocateIso(path) = &args.action {
        return locate_iso(&cfg.payload_uuid, path);
    }

    let persistence = device::find_persistence(&cfg.payload_uuid, cfg.persistence_partition)
        .map_err(|e| e.to_string())?;

    // Checked. `vault_slots` comes from boot.conf, which is plain text on the FAT ESP:
    // unauthenticated, and editable by anyone who can mount the stick. This multiply
    // panicked in a debug build and wrapped in a release one, and the release build is
    // what runs in an initramfs -- a wrapped size reads a buffer smaller than the slot
    // count it was derived from, so `slot_count` then disagrees with the config.
    let vault_bytes = cfg
        .vault_slots
        .checked_mul(oubliette_vault::SLOT_SIZE)
        .ok_or_else(|| {
            format!(
                "boot.conf asks for {} vault slots, which is not a readable size",
                cfg.vault_slots
            )
        })?;
    let mut vault = device::read_at(&persistence, 0, vault_bytes).map_err(|e| e.to_string())?;

    let passphrase = read_passphrase().map_err(|e| format!("reading the passphrase: {e}"))?;
    if passphrase.is_empty() {
        // No passphrase is not an error worth a message: the caller will have said
        // whatever it says about an empty entry.
        return Ok(ExitCode::FAILURE);
    }

    let keying = Keying::new(&cfg.vault_salt, cfg.kdf).map_err(|e| e.to_string())?;
    let unlocker = Unlocker::derive(&passphrase, keying).map_err(|e| e.to_string())?;

    // probe_all rather than probe: the same work regardless of which slot matches, so
    // timing the unlock reveals nothing about where the match was.
    let found = match oubliette_vault::probe_all(&vault, &unlocker).map_err(|e| e.to_string())? {
        Some(f) => f,
        // Deliberately silent. "Wrong passphrase" and "that slot was scrubbed" must be
        // indistinguishable, or a duress wipe can be detected by trying the real
        // passphrase afterwards.
        None => return Ok(ExitCode::FAILURE),
    };

    match &args.action {
        // Answered before the vault was read, and never reached here; handled the same
        // way rather than with a panic, should that ever change.
        Action::LocateIso(path) => locate_iso(&cfg.payload_uuid, path),
        Action::PrintRole => {
            print!("{}", role_name(found.role));
            Ok(ExitCode::SUCCESS)
        }
        Action::ExecuteDuress => {
            execute_duress(&mut vault, &persistence, &found, &unlocker)?;
            Ok(ExitCode::SUCCESS)
        }
        Action::Open => {
            // Duress first, and unconditionally, because `--open` is the whole of what
            // the initramfs hooks call.
            //
            // This used to be absent, and the hooks' own comments said it was here --
            // "it is responsible for the duress policy too, so this hook stays a thin
            // caller". It was not. A duress passphrase typed at the boot prompt opened
            // the container it was sealed to and scrubbed nothing, so on the one path
            // that an actual user reaches, the duress passphrase was an ordinary
            // passphrase. The askpass diversion the tree carried then did it correctly,
            // but that only ran where the *distribution* prompts for a LUKS passphrase
            // -- which is not this, and is nowhere a oubliette passphrase is ever asked
            // for, so it has since been removed.
            //
            // Scrub before opening rather than after. An interruption between the two
            // -- a yanked stick, a reset -- must leave the revocation done rather than
            // leave it undone with the container open.
            execute_duress(&mut vault, &persistence, &found, &unlocker)?;

            let mapper = args.mapper.clone().unwrap_or_else(|| cfg.mapper.clone());
            let read_only = args.read_only || found.role == Role::ReadOnly;
            match device::open_container(
                &persistence,
                &found.extent,
                &found.header,
                &mapper,
                &passphrase,
                read_only,
            ) {
                Ok(()) => {}
                // Said with its own status, because asking again cannot help: the
                // passphrase opened its slot, and this initramfs has no cryptsetup.
                // prompt.sh stops on CANNOT_MAP instead of spending two more prompts,
                // each an Argon2id derivation, on the same answer.
                Err(e @ device::DeviceError::NoCryptsetup) => {
                    eprintln!("oubliette-unlock: {e}");
                    return Ok(ExitCode::from(CANNOT_MAP));
                }
                Err(e) => return Err(e.to_string()),
            }
            println!("/dev/mapper/{mapper}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Print where an image's bytes are on the payload: the partition's device node and
/// the byte offset of the image's first byte, separated by one space, which is what
/// casper's `LIVEMEDIA` and `LIVEMEDIA_OFFSET` want. See `oubliette_unlock::exfat`.
fn locate_iso(payload_uuid: &str, path: &str) -> Result<ExitCode, String> {
    let payload = device::find_payload(payload_uuid).map_err(|e| e.to_string())?;
    let file =
        std::fs::File::open(&payload).map_err(|e| format!("opening {}: {e}", payload.display()))?;
    let extent = oubliette_unlock::exfat::locate(&file, path).map_err(|e| e.to_string())?;
    println!("{} {}", payload.display(), extent.offset);
    Ok(ExitCode::SUCCESS)
}

/// Scrub every vault slot but the one that opened, if this was a duress passphrase,
/// and re-seal that one as an ordinary volume.
///
/// A no-op for any other role, silently: "nothing happened" and "something happened"
/// must be indistinguishable to anyone watching the screen.
fn execute_duress(
    vault: &mut [u8],
    persistence: &std::path::Path,
    found: &oubliette_vault::Unsealed,
    unlocker: &Unlocker,
) -> Result<(), String> {
    if found.role != Role::Duress {
        return Ok(());
    }
    let slot_count = oubliette_vault::slot_count(vault).map_err(|e| e.to_string())?;
    for i in 0..slot_count {
        if i == found.slot {
            // The slot that opened must survive, or the coercion visibly fails, which
            // tells the person applying it that they found something.
            continue;
        }
        oubliette_vault::scrub_slot(vault, i).map_err(|e| e.to_string())?;
    }
    // And the slot that survives stops saying what it was. It kept its `Duress` byte,
    // so anyone later given this passphrase -- the person it was typed in front of,
    // say -- could read it back with `--print-role` or the vault crate and hold proof
    // that a wipe was triggered, which is the exposure DURESS.md describes. Re-sealed
    // with the same passphrase, header and extent, it is an ordinary passphrase for
    // the decoy's volume, and typing it again opens that and scrubs nothing. In the
    // same write as the scrub, so there is no moment at which one has landed and the
    // other has not. Not propagated: the slot was unsealed a moment ago, so sealing it
    // again cannot fail for any reason but a bug, and a duress unlock that failed
    // where a normal one succeeds would announce itself; the slot would keep its old
    // byte, which is how every stick behaved before this.
    let _ = oubliette_vault::seal_slot(
        vault,
        found.slot,
        unlocker,
        Role::Normal,
        &found.header,
        found.extent,
    );
    // Written and fsync'd. Whether that succeeded is the most a host can know about an
    // erase; on flash the old blocks may survive regardless. It is deliberately not
    // reported, because a duress unlock must look exactly like a normal one.
    let _ = device::write_at(persistence, 0, vault);
    Ok(())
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

    #[test]
    fn the_docs_agree_that_duress_at_boot_is_implemented() {
        /* docs/DURESS.md's Status section said duress at boot was NOT implemented and
         * that "the scrub currently happens from the CLI on a running system". That was
         * true of an earlier tree. The `--open` path below gained `execute_duress` --
         * its own comment records the bug being fixed -- and the document was not
         * updated.
         *
         * Which makes it the most dangerous kind of stale doc. A reader who believed it
         * would conclude that trying the duress passphrase at the boot prompt was
         * inert, and would irreversibly revoke the real volume's passphrase finding out
         * otherwise. The scrub needs no cryptsetup, so it happens even on an initrd
         * that cannot then open anything.
         *
         * So the three are pinned to each other here: the code does it, the boot script
         * reaches the code that does it, and the document does not say otherwise.
         */
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

        /* 1. The `--open` path scrubs, and scrubs BEFORE opening.
         *
         * Searched in the code only, with the test module cut off first. Written
         * without that cut, the check for "the scrub comes before the open" passed
         * when the scrub was moved after it -- because the text it searched included
         * this test's own assertion, which names `device::open_container`. A check
         * matching its own source is the proxy problem in its purest form. */
        let me = include_str!("main.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        /* Scoped to the `Action::Open` arm. `execute_duress` is called from two arms,
         * and searching the whole file found the `ExecuteDuress` one first -- which
         * sits above `device::open_container`, so the ordering assertion held no
         * matter what the Open arm did. Written that way first, and deleting the Open
         * arm's scrub outright left this test green: it was asserting the wrong call
         * site, which is the bug it exists to prevent. */
        let open_arm = code
            .split_once("Action::Open => {")
            .map(|(_, rest)| rest)
            .expect("there is an Action::Open arm");
        let scrub_at = open_arm
            .find("execute_duress(")
            .expect("the --open arm must call execute_duress, or a duress passphrase typed at the boot prompt is an ordinary passphrase");
        let open_at = open_arm
            .find("device::open_container(")
            .expect("the --open arm must open the container");
        assert!(
            scrub_at < open_at,
            "the scrub must come before the container is opened: an interruption \
             between the two -- a yanked stick, a reset -- must leave the revocation \
             done rather than leave it undone with the container open"
        );

        /* 2. The boot script reaches it, by invoking the helper with --open.
         *
         * Comments stripped first. `--open` appears in two of this script's comments,
         * so checking the whole file passed with the real invocation changed to
         * something else entirely. */
        let prompt = std::fs::read_to_string(root.join("boot/initramfs/prompt.sh"))
            .expect("boot/initramfs/prompt.sh is readable");
        let runnable: String = prompt
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            runnable.contains("--open"),
            "prompt.sh no longer invokes the helper with --open outside its comments, \
             so nothing at boot reaches the duress policy"
        );
        assert!(
            runnable.contains("$_oubliette_helper"),
            "prompt.sh no longer invokes the helper at all"
        );
        /* And it does not throw the helper's stderr away, which it used to. On a
         * Fedora-family initrd -- a supported target, shipping no `cryptsetup` -- the
         * correct passphrase produced `NoCryptsetup`, whose message says in so many
         * words that probing works and mapping does not. `2>&1` sent it to /dev/null,
         * the loop re-prompted twice more at full Argon2id cost, and all anybody saw
         * was "persistence not unlocked". The same erasure covered a stick that is not
         * plugged in, a missing persistence partition, an unreadable boot.conf, a bad
         * vault salt, and cryptsetup's own stderr -- which `device.rs` captures
         * specifically so that "the error below reports it ... in an initramfs, where
         * that message is all anybody gets". */
        assert!(
            !runnable.contains("--mapper \"$_oubliette_mapper\" > /dev/null 2>&1"),
            "prompt.sh discards the helper's stderr again, so every boot failure looks \
             like a wrong passphrase"
        );
        /* stderr is taken in a command substitution now, so that the loop can put it on
         * plymouth's splash as well as the console: `2>&1` first, pointing stderr at
         * the substitution, then `> /dev/null` for stdout. The other order would send
         * both to /dev/null, which is the line refused above. */
        assert!(
            runnable.contains("--mapper \"$_oubliette_mapper\" 2>&1 > /dev/null"),
            "prompt.sh no longer keeps the helper's stderr while discarding its stdout, \
             the /dev/mapper line nothing there needs"
        );

        // 3. The document does not claim otherwise. Matched on the shape of the claim
        //    rather than its exact wording, so a rephrase that still says it does not
        //    work still fails.
        let doc = std::fs::read_to_string(root.join("docs/DURESS.md"))
            .expect("docs/DURESS.md is readable");
        let lowered = doc.to_lowercase();
        for claim in [
            "not implemented is duress at boot",
            "duress at boot time is not implemented",
            "scrub currently happens from the cli",
        ] {
            assert!(
                !lowered.contains(claim),
                "docs/DURESS.md still says {claim:?}, but the --open path above runs \
                 the scrub and prompt.sh calls it. A reader who believes that tries \
                 the duress passphrase at the boot prompt and loses the real volume's \
                 passphrase."
            );
        }
        // And it warns the reader not to try it on a stick they care about, which is
        // the practical consequence of all of the above.
        assert!(
            lowered.contains("never test the duress passphrase"),
            "docs/DURESS.md no longer warns against testing the duress passphrase on a \
             stick that matters"
        );
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_each_action() {
        let a = parse_args(&argv(&["--config", "/c", "--print-role"])).expect("parse");
        assert_eq!(a.action, Action::PrintRole);
        assert_eq!(a.config, "/c");

        let a = parse_args(&argv(&["--config", "/c", "--execute-duress"])).expect("parse");
        assert_eq!(a.action, Action::ExecuteDuress);

        let a = parse_args(&argv(&["--config", "/c", "--open", "--mapper", "m"])).expect("parse");
        assert_eq!(a.action, Action::Open);
        assert_eq!(a.mapper.as_deref(), Some("m"));
        assert!(!a.read_only);

        let a = parse_args(&argv(&["--config", "/c", "--open", "--read-only"])).expect("parse");
        assert!(a.read_only);

        let a =
            parse_args(&argv(&["--config", "/c", "--locate-iso", "/isos/u.iso"])).expect("parse");
        assert_eq!(a.action, Action::LocateIso("/isos/u.iso".into()));
    }

    #[test]
    fn a_missing_config_or_action_explains_itself() {
        let e = parse_args(&argv(&["--print-role"])).expect_err("should fail");
        assert!(e.contains("--config is required"), "{e}");
        let e = parse_args(&argv(&["--config", "/c"])).expect_err("should fail");
        assert!(e.contains("--print-role"), "{e}");
    }

    #[test]
    fn an_unknown_argument_is_refused_rather_than_ignored() {
        // Silently ignoring a typo'd flag in an initramfs would mean a duress
        // passphrase quietly doing nothing.
        let e = parse_args(&argv(&["--config", "/c", "--execute-duress", "--opne"]))
            .expect_err("should fail");
        assert!(e.contains("--opne"), "{e}");
    }

    #[test]
    fn a_flag_missing_its_value_is_refused() {
        let e = parse_args(&argv(&["--config"])).expect_err("should fail");
        assert!(e.contains("needs a path"), "{e}");
        let e = parse_args(&argv(&["--config", "/c", "--open", "--mapper"])).expect_err("fail");
        assert!(e.contains("needs a name"), "{e}");
        let e = parse_args(&argv(&["--config", "/c", "--locate-iso"])).expect_err("fail");
        assert!(e.contains("--locate-iso needs a path"), "{e}");
    }

    #[test]
    fn role_names_are_the_hooks_interface() {
        // tests/initramfs_sandbox.sh and tests/duress_e2e.sh match on these exact
        // strings through `--print-role`. The boot scripts themselves do not: the
        // hooks call `--open` and nothing else, so nothing on the stick branches on
        // them.
        assert_eq!(role_name(Role::Duress), "duress");
        assert_eq!(role_name(Role::Normal), "normal");
        assert_eq!(role_name(Role::Decoy), "decoy");
        assert_eq!(role_name(Role::ReadOnly), "read-only");
    }

    #[test]
    fn a_duress_unlock_leaves_its_slot_sealed_as_an_ordinary_volume() {
        /* The scrub kept the slot that opened, and that slot kept its `Duress` byte: so
         * anyone later given the duress passphrase could read it back and hold proof
         * that a wipe had been triggered. After `execute_duress` the vault on disk must
         * hold that passphrase as a normal one for the same volume, and nothing else.
         *
         * Against the function the boot path calls, writing to a file standing in for
         * the persistence partition, which is all `device::write_at` needs.
         *
         * Mutation: without the re-seal, the passphrase still unseals as `Duress`. */
        let kdf = oubliette_vault::KdfParams {
            m_cost_kib: 32,
            t_cost: 1,
            p_cost: 1,
        };
        let salt = oubliette_vault::generate_vault_salt();
        let keying = Keying::new(&salt, kdf).unwrap();
        let unlocker = |p: &[u8]| Unlocker::derive(p, keying).unwrap();
        let header = vec![0x5au8; 4096];
        let real = oubliette_vault::DataExtent::new(16 << 20, 1 << 20).unwrap();
        let decoy = oubliette_vault::DataExtent::new(32 << 20, 1 << 20).unwrap();
        let mut vault = oubliette_vault::create_vault(8).unwrap();
        oubliette_vault::seal_slot(
            &mut vault,
            2,
            &unlocker(b"real"),
            Role::Normal,
            &header,
            real,
        )
        .unwrap();
        oubliette_vault::seal_slot(
            &mut vault,
            6,
            &unlocker(b"panic"),
            Role::Duress,
            &header,
            decoy,
        )
        .unwrap();

        let dir =
            std::env::temp_dir().join(format!("oubliette-unlock-duress-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let persistence = dir.join("persistence");
        std::fs::write(&persistence, &vault).unwrap();

        let duress = unlocker(b"panic");
        let found = oubliette_vault::probe_all(&vault, &duress)
            .unwrap()
            .unwrap();
        assert_eq!(found.role, Role::Duress);
        execute_duress(&mut vault, &persistence, &found, &duress).unwrap();

        let on_disk = std::fs::read(&persistence).unwrap();
        let after = oubliette_vault::probe_all(&on_disk, &duress)
            .unwrap()
            .expect("the duress passphrase must still open after the scrub");
        assert_eq!(
            after.role,
            Role::Normal,
            "the surviving slot still says it was a duress passphrase"
        );
        assert_eq!(after.slot, 6, "it must stay in the slot it was in");
        assert_eq!(after.extent, decoy, "it must still open the decoy's volume");
        assert_eq!(
            &after.header[..],
            &header[..],
            "it must still carry the same header"
        );
        assert!(
            oubliette_vault::probe_all(&on_disk, &unlocker(b"real"))
                .unwrap()
                .is_none(),
            "the real passphrase survived the scrub"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_prompt_loop_stops_on_the_status_this_exits_with_when_it_cannot_map() {
        // prompt.sh stops asking when the helper exits CANNOT_MAP. The number is written
        // out in the shell, so it is held to the constant here: a change to one alone
        // would have the loop re-prompting at full Argon2id cost again, or giving up on
        // a wrong passphrase. Mutation: changing either side fails this.
        let prompt = include_str!("../../../boot/initramfs/prompt.sh");
        assert!(
            prompt.contains(&format!(
                "if [ \"$_oubliette_status\" = {CANNOT_MAP} ]; then"
            )),
            "prompt.sh does not stop on {CANNOT_MAP}"
        );
        assert_ne!(
            CANNOT_MAP, 1,
            "1 is every other failure, a wrong passphrase among them"
        );
        assert_ne!(CANNOT_MAP, 2, "2 is a usage error");
    }

    #[test]
    fn usage_mentions_that_the_passphrase_is_read_from_stdin() {
        assert!(usage().contains("stdin"));
        assert!(
            !usage().contains("--passphrase"),
            "there must be no argv passphrase flag"
        );
    }
}
