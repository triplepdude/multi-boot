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
//!   oubliette-unlock --config <path> --print-role        # print normal|decoy|duress|read-only
//!   oubliette-unlock --config <path> --execute-duress    # scrub the other slots, if duress
//!   oubliette-unlock --config <path> --open [--mapper N] # map the container
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::Read;
use std::process::ExitCode;

use oubliette_unlock::config::Config;
use oubliette_unlock::device;
use oubliette_vault::{Keying, Role, Unlocker};
use zeroize::Zeroizing;

/// What the caller asked for.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    PrintRole,
    ExecuteDuress,
    Open,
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
                "one of --print-role, --execute-duress or --open is required\n\n{}",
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
     oubliette-unlock --config <path> --open [--mapper <name>] [--read-only]\n\n\
     The passphrase is read from stdin, never from argv."
        .to_string()
}

/// Read the passphrase from stdin, stripping at most one trailing newline.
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

    match args.action {
        Action::PrintRole => {
            print!("{}", role_name(found.role));
            Ok(ExitCode::SUCCESS)
        }
        Action::ExecuteDuress => {
            execute_duress(&mut vault, &persistence, &found)?;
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
            // passphrase. The askpass diversion did it correctly, but that only runs
            // where the *distribution* prompts for a LUKS passphrase, which is not
            // this.
            //
            // Scrub before opening rather than after. An interruption between the two
            // -- a yanked stick, a reset -- must leave the revocation done rather than
            // leave it undone with the container open.
            execute_duress(&mut vault, &persistence, &found)?;

            let mapper = args.mapper.clone().unwrap_or_else(|| cfg.mapper.clone());
            let read_only = args.read_only || found.role == Role::ReadOnly;
            device::open_container(
                &persistence,
                &found.extent,
                &found.header,
                &mapper,
                &passphrase,
                read_only,
            )
            .map_err(|e| e.to_string())?;
            println!("/dev/mapper/{mapper}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Scrub every vault slot but the one that opened, if this was a duress passphrase.
///
/// A no-op for any other role, silently: "nothing happened" and "something happened"
/// must be indistinguishable to anyone watching the screen.
fn execute_duress(
    vault: &mut [u8],
    persistence: &std::path::Path,
    found: &oubliette_vault::Unsealed,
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
    }

    #[test]
    fn role_names_are_the_hooks_interface() {
        // boot/initramfs/oubliette-askpass matches on the exact string "duress".
        assert_eq!(role_name(Role::Duress), "duress");
        assert_eq!(role_name(Role::Normal), "normal");
        assert_eq!(role_name(Role::Decoy), "decoy");
        assert_eq!(role_name(Role::ReadOnly), "read-only");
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
