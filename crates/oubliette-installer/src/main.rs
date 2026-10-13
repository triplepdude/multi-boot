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
                port = args
                    .next()
                    .ok_or("--port needs a number")?
                    .parse()
                    .map_err(|e| format!("--port: {e}"))?;
            }
            "--scratch" => {
                scratch = PathBuf::from(args.next().ok_or("--scratch needs a path")?);
            }
            "--catalog" => {
                catalog_path = Some(PathBuf::from(args.next().ok_or("--catalog needs a path")?));
            }
            "--print-token" => print_token = true,
            "--trust-catalog-key" => {
                trust_keys.push(args.next().ok_or("--trust-catalog-key needs a key")?);
            }
            "--unsigned-catalog" => unsigned_catalog = true,
            "--help" | "-h" => {
                println!("{USAGE}");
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
    println!("oubliette installer: http://{addr}/");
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
    http::serve(
        &listener,
        &token,
        Arc::new(move |req| api::route(&routed, req)),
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

    let mut trusted = oubliette_installer::trusted_catalog_keys()?;
    for hex in extra_keys {
        trusted.push(
            signing::TrustedKey::from_hex(hex)
                .map_err(|e| format!("--trust-catalog-key {hex:?}: {e}"))?,
        );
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
                        [--print-token]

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
