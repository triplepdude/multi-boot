//! The `oubliette-installer` binary.
//!
//! Binds a loopback socket, prints the URL, and serves the UI. In the live image a
//! systemd unit starts it and a kiosk browser opens the URL; on a desktop the URL is
//! printed for the user to open themselves.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use oubliette_installer::{api, assets, http};

/// Default port. Nothing registered uses it, and it is above 1024 so the installer
/// can be tried without root (though an actual install needs root).
const DEFAULT_PORT: u16 = 7865;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("oubliette-installer: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut port = DEFAULT_PORT;
    let mut scratch = PathBuf::from("/var/lib/oubliette");
    let mut catalog_path: Option<PathBuf> = None;
    let mut trust_keys: Vec<String> = Vec::new();
    let mut unsigned_catalog = false;
    let mut print_token = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                let given = value(&mut args, "--port")?;
                // The parser's own wording -- "number too large to fit in target type",
                // "invalid digit found in string" -- names a Rust type, not a port.
                port = given
                    .parse()
                    .map_err(|_| format!("--port: {given:?} is not a port number (0 to 65535)"))?;
            }
            "--scratch" => scratch = PathBuf::from(value(&mut args, "--scratch")?),
            "--catalog" => catalog_path = Some(PathBuf::from(value(&mut args, "--catalog")?)),
            "--print-token" => print_token = true,
            "--trust-catalog-key" => trust_keys.push(value(&mut args, "--trust-catalog-key")?),
            "--unsigned-catalog" => unsigned_catalog = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            // The same shape clap gives `oubliette --version`, so the two binaries answer
            // the same question the same way; this one refused it as an unknown argument.
            "--version" | "-V" => {
                println!("oubliette-installer {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            other => return Err(format!("unknown argument {other:?}. Try --help.")),
        }
    }

    let catalog = load_catalog(catalog_path.as_deref(), &trust_keys, unsigned_catalog)?;

    let token = oubliette_installer::mint_token().map_err(|e| format!("no randomness: {e}"))?;
    assets::set_token(token.clone());

    // Loopback only. See the header comment in src/http.rs: this process formats
    // disks, and the socket is the one part of it reachable without a login.
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = TcpListener::bind(addr).map_err(|e| {
        format!("could not listen on {addr}: {e}. Another installer may be running.")
    })?;

    let app = Arc::new(api::App::new(catalog, scratch));
    // The address the listener actually has, not the one asked for: `--port 0` means
    // "any free port", and the URL printed with a literal :0 in it reached nothing.
    let bound = listener.local_addr().unwrap_or(addr);
    println!("oubliette installer: http://{bound}/");
    if print_token {
        // For driving it from a script or a test. Not printed by default, because the
        // page gets the token directly and anything else reading it is a second
        // client with full authority over the disks.
        println!("token: {token}");
    }
    if !is_root() {
        println!(
            "note: not running as root, so planning works but installing will fail. \
             Start it with sudo to install."
        );
    }

    let routed = Arc::clone(&app);
    // Who may connect at all: see "Why the user at the other end is checked" in
    // src/http.rs. Said at startup, so a person whose browser is refused can see why
    // from the terminal they started this in.
    let peers = http::Peers::from_environment();
    println!(
        "answering only these users: {}",
        peers
            .users()
            .iter()
            .map(|uid| match uid {
                0 => "root".to_string(),
                uid => format!("uid {uid}"),
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    http::serve(
        &listener,
        &token,
        Arc::new(move |req| api::route(&routed, req)),
        &peers,
    );
    Ok(())
}

/// Load the catalog, verifying a supplied one before it is parsed.
///
/// The built-in catalog is trusted because it is inside this binary: anyone who can
/// alter it can alter this function, so checking it would be checking the attacker's
/// work against the attacker's key.
///
/// A catalog from `--catalog` is different, and a per-entry SHA-256 is not enough for
/// it. The digest stops a tampered *image*; it does nothing about a tampered
/// *catalog* that points at the attacker's image and records the attacker's digest
/// for it, because then both halves agree. So a supplied catalog must carry a valid
/// detached signature from a key this build trusts, and the signature is checked
/// before the TOML parser sees the bytes.
fn load_catalog(
    path: Option<&Path>,
    extra_keys: &[String],
    unsigned: bool,
) -> Result<oubliette_catalog::Catalog, String> {
    use oubliette_installer::signing;

    let Some(path) = path else {
        return oubliette_catalog::Catalog::from_toml(oubliette_installer::BUILTIN_CATALOG)
            .map_err(|e| format!("the built-in catalog is not usable: {e}"));
    };

    let bytes =
        std::fs::read(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;

    // Parsed before `--unsigned-catalog` is looked at, so a key that is not a key is
    // reported whatever else was on the command line. This came after, and the
    // unsigned path returned first, so `--unsigned-catalog --trust-catalog-key oops`
    // loaded the catalog and said nothing about `oops`. That is also the likely order
    // of events: the key is tried, the signature does not verify because the key was
    // mistyped, and `--unsigned-catalog` is added to get past it -- at which point the
    // one message that would have explained the first failure is the one skipped.
    let mut trusted = oubliette_installer::trusted_catalog_keys()?;
    for hex in extra_keys {
        trusted.push(
            signing::TrustedKey::from_hex(hex)
                .map_err(|e| format!("--trust-catalog-key {hex:?}: {e}"))?,
        );
    }

    if unsigned {
        // Said every time, not once in a manual. Someone who passes this is giving up
        // the only protection against a catalog that lies about its own contents, and
        // the message has to name what they are now relying on instead.
        eprintln!(
            "warning: --unsigned-catalog: {} is being used without checking a signature.",
            path.display()
        );
        eprintln!(
            "         Each image is still checked against the SHA-256 the catalog records \
             for it,"
        );
        eprintln!(
            "         but nothing establishes that the catalog itself is the one you think \
             it is."
        );
        eprintln!(
            "         A catalog that points at an attacker's image and records that image's \
             digest"
        );
        eprintln!("         will pass every check that remains.");
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("{} is not valid UTF-8: {e}", path.display()))?;
        return oubliette_catalog::Catalog::from_toml(&text)
            .map_err(|e| format!("the catalog is not usable: {e}"));
    }

    let sig_path = {
        let mut name = path.as_os_str().to_os_string();
        name.push(".sig");
        PathBuf::from(name)
    };
    let sig = std::fs::read_to_string(&sig_path).map_err(|e| {
        format!(
            "could not read {}: {e}\n\
             A catalog supplied with --catalog needs a detached signature beside it. \
             Sign it with `oubliette catalog-sign`, pass the signer's public key with \
             --trust-catalog-key, or accept the risk explicitly with \
             --unsigned-catalog.",
            sig_path.display()
        )
    })?;

    let (catalog, key) = oubliette_catalog::Catalog::from_signed_toml(&bytes, &sig, &trusted)
        .map_err(|e| {
            // The default state of this build is an empty trust list, so this is the
            // message most people will see. It has to say what to do next, or it
            // reads as the feature being broken rather than as working correctly.
            let mut msg = format!("{}: {e}", path.display());
            if trusted.is_empty() {
                msg.push_str(
                    "\n  Pin the signer's public key with --trust-catalog-key <hex>, \
                     or pass --unsigned-catalog to skip the check and be told what \
                     that costs.",
                );
            }
            msg
        })?;
    println!(
        "catalog {} verified: signed by key id {}",
        path.display(),
        key.id_hex()
    );
    Ok(catalog)
}

/// The value after a flag that takes one, or an error naming the flag.
///
/// Refuses a value that begins with `-`, because the next argument is then almost
/// certainly another flag, not a value. Without that, `--scratch --print-token` took
/// `--print-token` as the scratch directory and started a server that would have
/// created a directory of that name on its first download, printing no token; and
/// `--port --print-token` reported "invalid digit found in string" rather than the
/// missing number.
fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    match args.next() {
        None => Err(format!("{flag} needs a value")),
        Some(next) if next.starts_with('-') && next != "-" => Err(format!(
            "{flag} needs a value, and {next:?} looks like another flag"
        )),
        Some(next) => Ok(next),
    }
}

/// Whether this process can do the privileged half of its job.
///
/// Read from `/proc/self/status` rather than through a `libc` call, because the
/// workspace forbids `unsafe` and this is the only thing it would have been needed
/// for.
fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
        })
        .map(|uid| uid == "0")
        .unwrap_or(false)
}

/// `--help` text.
const USAGE: &str = "\
oubliette-installer — the oubliette graphical installer

    oubliette-installer [--port N] [--scratch DIR] [--catalog FILE]
                        [--trust-catalog-key HEX] [--unsigned-catalog]
                        [--print-token] [--version]

Serves the installer UI on http://127.0.0.1:7865/ by default. Downloads are staged in
the scratch directory, which must have room for every image selected; it is measured
against the planned total before the first download rather than filling up part way
through. On a live image that directory is held in memory, so the machine's RAM is the
limit unless --scratch points somewhere with a writable disk.

A catalog supplied with --catalog must carry a detached signature beside it, as
<FILE>.sig, from a key this build trusts. Per-entry digests stop a tampered image;
only a signature stops a catalog that points at an attacker's image and records that
image's digest. Use --trust-catalog-key to pin your own signing key, or
--unsigned-catalog to proceed without the check and be told what you are giving up.
The built-in catalog needs no signature: it is already inside this binary.

Installing needs root. Without it, everything up to the confirmation still works, which
is the useful way to look around first.
";

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    use oubliette_installer::signing::CatalogSigner;

    /// Two entries, enough to parse and to tell one catalog from another.
    const CATALOG: &str = r#"format_version = 1
updated = "2026-10-19"

[[os]]
id = "one"
name = "One"
description = "the first"
recipe = "casper"
url = "https://example.invalid/one.iso"
bytes = 1048576
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
released = "2026-01"
tags = ["desktop"]
"#;

    /// A directory of this test's own, named for the case, cleaned on entry.
    ///
    /// `std::env::temp_dir()` with a per-case name, the way passphrase.rs does it: this
    /// workspace carries no temp-file dependency, and these cases need a path with a
    /// `.sig` beside it rather than an anonymous handle.
    fn scratch(case: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oubliette-load-catalog-{case}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a writable temp directory");
        dir
    }

    /// Write `text` as a catalog, and a detached signature beside it from `signer`.
    fn signed(dir: &Path, text: &str, signer: &CatalogSigner) -> PathBuf {
        let path = dir.join("cat.toml");
        std::fs::write(&path, text).unwrap();
        let sig = signer.sign(text.as_bytes()).render();
        std::fs::write(dir.join("cat.toml.sig"), sig).unwrap();
        path
    }

    #[test]
    fn a_flag_that_takes_a_value_refuses_a_following_flag_as_that_value() {
        let mut args = ["--print-token".to_string()].into_iter();
        let err = value(&mut args, "--scratch").expect_err("a flag is not a path");
        assert!(err.contains("--scratch"), "{err}");
        assert!(
            err.contains("--print-token"),
            "the refusal should name what it saw: {err}"
        );
        assert_eq!(
            args.next(),
            None,
            "the flag must be consumed, or the loop would see it twice"
        );

        let mut none = std::iter::empty::<String>();
        let err = value(&mut none, "--port").expect_err("nothing after the flag");
        assert_eq!(err, "--port needs a value");
    }

    #[test]
    fn a_flag_that_takes_a_value_takes_an_ordinary_one() {
        let mut args = ["/var/tmp/stage".to_string(), "--print-token".to_string()].into_iter();
        assert_eq!(value(&mut args, "--scratch").unwrap(), "/var/tmp/stage");
        assert_eq!(
            args.next().as_deref(),
            Some("--print-token"),
            "only one value is taken"
        );
        // A lone "-" is a value by convention (stdin), not a flag.
        let mut dash = ["-".to_string()].into_iter();
        assert_eq!(value(&mut dash, "--catalog").unwrap(), "-");
    }

    #[test]
    fn no_catalog_argument_loads_the_built_in_one() {
        let catalog = load_catalog(None, &[], false).expect("the built-in catalog must load");
        assert!(
            !catalog.entries.is_empty(),
            "the built-in catalog should have entries"
        );
    }

    #[test]
    fn a_signed_catalog_loads_when_its_signer_is_trusted() {
        let dir = scratch("good");
        let signer = CatalogSigner::generate();
        let path = signed(&dir, CATALOG, &signer);

        let catalog = load_catalog(Some(&path), &[signer.public().to_hex()], false)
            .expect("a good signature from a trusted key must load");
        assert_eq!(catalog.entries.len(), 1);
    }

    #[test]
    fn a_signed_catalog_is_refused_when_a_different_key_is_trusted() {
        let dir = scratch("otherkey");
        let signer = CatalogSigner::generate();
        let other = CatalogSigner::generate();
        let path = signed(&dir, CATALOG, &signer);

        let err = load_catalog(Some(&path), &[other.public().to_hex()], false)
            .expect_err("a signature from an untrusted key must be refused");
        assert!(!err.is_empty(), "the refusal must say something");
    }

    /// The case that matters most: no key passed, and this build trusts none.
    ///
    /// `TRUSTED_CATALOG_KEYS` is empty, so `--catalog` without `--trust-catalog-key`
    /// has nothing that could verify the file. It must refuse rather than fall through
    /// to loading it -- an empty trust list is the one input where "verify against
    /// every trusted key" and "do not verify" are easiest to confuse.
    #[test]
    fn a_signed_catalog_is_refused_when_no_key_is_trusted_at_all() {
        let dir = scratch("nokey");
        let signer = CatalogSigner::generate();
        let path = signed(&dir, CATALOG, &signer);

        load_catalog(Some(&path), &[], false)
            .expect_err("with no trusted key, a catalog must not load");
    }

    #[test]
    fn a_catalog_altered_after_signing_is_refused() {
        let dir = scratch("tampered");
        let signer = CatalogSigner::generate();
        let path = signed(&dir, CATALOG, &signer);
        // The attack the signature exists for: the digest now names a different image.
        let altered = CATALOG.replace(
            "sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"",
            "sha256 = \"deadbeef00000000000000000000000000000000000000000000000000000000\"",
        );
        assert_ne!(
            altered, CATALOG,
            "the alteration must actually change the text"
        );
        std::fs::write(&path, &altered).unwrap();

        load_catalog(Some(&path), &[signer.public().to_hex()], false)
            .expect_err("an altered catalog must be refused");
    }

    /// The signature is looked for at `<catalog>.sig`, not at the stem plus `.sig`.
    #[test]
    fn the_signature_is_read_from_the_catalog_path_plus_sig() {
        let dir = scratch("sigpath");
        let signer = CatalogSigner::generate();
        let path = signed(&dir, CATALOG, &signer);

        // Move it to the name a stem-based derivation would look for.
        std::fs::rename(dir.join("cat.toml.sig"), dir.join("cat.sig")).unwrap();
        let err = load_catalog(Some(&path), &[signer.public().to_hex()], false)
            .expect_err("with no cat.toml.sig there is nothing to verify against");
        // The message has to name the ways out, since this is where someone lands who
        // signed a catalog and moved it.
        assert!(err.contains("catalog-sign"), "{err}");
        assert!(err.contains("--trust-catalog-key"), "{err}");
        assert!(err.contains("--unsigned-catalog"), "{err}");
    }

    #[test]
    fn a_missing_signature_is_refused_rather_than_ignored() {
        let dir = scratch("nosig");
        let path = dir.join("cat.toml");
        std::fs::write(&path, CATALOG).unwrap();

        load_catalog(Some(&path), &[], false)
            .expect_err("a catalog with no signature beside it must not load");
    }

    #[test]
    fn unsigned_catalog_loads_a_catalog_with_no_signature() {
        let dir = scratch("unsigned");
        let path = dir.join("cat.toml");
        std::fs::write(&path, CATALOG).unwrap();

        let catalog = load_catalog(Some(&path), &[], true)
            .expect("--unsigned-catalog is the documented way to proceed without one");
        assert_eq!(catalog.entries.len(), 1);
    }

    /// `--unsigned-catalog` skips the check rather than failing it.
    ///
    /// Deliberate, and worth pinning: a catalog with a *wrong* signature beside it still
    /// loads under the flag, because the flag means "do not check" and not "check
    /// leniently". Someone reading the code could reasonably implement either.
    #[test]
    fn unsigned_catalog_skips_verification_even_when_a_bad_signature_is_present() {
        let dir = scratch("unsigned-badsig");
        let signer = CatalogSigner::generate();
        let path = signed(&dir, CATALOG, &signer);
        let altered = CATALOG.replace("name = \"One\"", "name = \"Two\"");
        std::fs::write(&path, &altered).unwrap();

        // Refused without the flag...
        load_catalog(Some(&path), &[signer.public().to_hex()], false)
            .expect_err("the signature no longer matches, so this must be refused");
        // ...and loaded with it.
        load_catalog(Some(&path), &[signer.public().to_hex()], true)
            .expect("--unsigned-catalog does not check the signature at all");
    }

    #[test]
    fn a_malformed_trust_key_names_the_argument_rather_than_failing_later() {
        let dir = scratch("badkey");
        let signer = CatalogSigner::generate();
        let path = signed(&dir, CATALOG, &signer);

        let err = load_catalog(Some(&path), &["not-a-key".to_string()], false)
            .expect_err("a key that is not 64 hex characters is a usage error");
        assert!(err.contains("--trust-catalog-key"), "{err}");
    }

    #[test]
    fn unsigned_catalog_still_rejects_a_malformed_trust_key() {
        let dir = scratch("unsigned-badkey");
        let path = dir.join("cat.toml");
        std::fs::write(&path, CATALOG).unwrap();

        // The flag skips the signature check, not the parsing of the other arguments.
        // A mistyped key with `--unsigned-catalog` beside it used to load the catalog
        // and say nothing, which is the one order of events in which the typo is never
        // reported: the key fails to verify, the flag is added to get past that, and
        // the message that would have explained the first failure is gone with it.
        let err = load_catalog(Some(&path), &["not-a-key".to_string()], true)
            .expect_err("a key that is not a key is a usage error under any flag");
        assert!(err.contains("--trust-catalog-key"), "{err}");
    }

    #[test]
    fn a_catalog_that_is_not_utf8_says_so() {
        let dir = scratch("notutf8");
        let path = dir.join("cat.toml");
        std::fs::write(&path, [0xff, 0xfe, 0x00, 0x01]).unwrap();

        let err = load_catalog(Some(&path), &[], true).expect_err("invalid UTF-8 is not a catalog");
        assert!(err.contains("UTF-8"), "{err}");
    }

    #[test]
    fn a_catalog_that_does_not_exist_names_the_path() {
        let missing = std::env::temp_dir().join("oubliette-load-catalog-absent/nope.toml");
        let err = load_catalog(Some(&missing), &[], true).expect_err("there is no such file");
        assert!(err.contains("nope.toml"), "{err}");
    }
}
