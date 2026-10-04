//! The `lode-installer` binary.
//!
//! Binds a loopback socket, prints the URL, and serves the UI. In the live image a
//! systemd unit starts it and a kiosk browser opens the URL; on a desktop the URL is
//! printed for the user to open themselves.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use lode_installer::{api, assets, http};

/// Default port. Nothing registered uses it, and it is above 1024 so the installer
/// can be tried without root (though an actual install needs root).
const DEFAULT_PORT: u16 = 7865;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("lode-installer: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut port = DEFAULT_PORT;
    let mut scratch = PathBuf::from("/var/tmp/lodestone");
    let mut catalogue_path: Option<PathBuf> = None;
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
            "--catalogue" => {
                catalogue_path = Some(PathBuf::from(
                    args.next().ok_or("--catalogue needs a path")?,
                ));
            }
            "--print-token" => print_token = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other:?}. Try --help.")),
        }
    }

    let catalogue_text = match &catalogue_path {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?,
        None => lode_installer::BUILTIN_CATALOGUE.to_string(),
    };
    let catalogue = lode_catalog::Catalogue::from_toml(&catalogue_text)
        .map_err(|e| format!("the catalogue is not usable: {e}"))?;

    let token = lode_installer::mint_token().map_err(|e| format!("no randomness: {e}"))?;
    assets::set_token(token.clone());

    // Loopback only. See the header comment in src/http.rs: this process formats
    // disks, and the socket is the one part of it reachable without a login.
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = TcpListener::bind(addr).map_err(|e| {
        format!("could not listen on {addr}: {e}. Another installer may be running.")
    })?;

    let app = Arc::new(api::App::new(catalogue, scratch));
    println!("lodestone installer: http://{addr}/");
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
lode-installer — the lodestone graphical installer

    lode-installer [--port N] [--scratch DIR] [--catalogue FILE] [--print-token]

Serves the installer UI on http://127.0.0.1:7865/ by default. Downloads are staged in
the scratch directory, which must have room for every image selected.

Installing needs root. Without it, everything up to the confirmation still works, which
is the useful way to look around first.
";
