//! Write the initramfs archive to stdout, for checking it against the real `cpio`.
//!
//! Not a unit test, because the thing worth checking is that a *different*
//! implementation of the format agrees: the unit tests in `cpio.rs` parse the archive
//! with a second parser written here, which catches a self-inconsistent writer but
//! would not catch a shared misreading of the specification. `tests/initramfs_archive.sh`
//! hands these bytes to GNU cpio and to the kernel's own expectations instead.
#![allow(
    clippy::expect_used,
    reason = "a test helper that cannot build the archive has nothing to say but why"
)]

fn main() {
    let mut args = std::env::args().skip(1);
    let helper = args
        .next()
        .expect("usage: dump_archive <helper> <boot.conf>");
    let conf = args
        .next()
        .expect("usage: dump_archive <helper> <boot.conf>");
    let helper = std::fs::read(&helper).expect("reading the helper");
    let conf = std::fs::read_to_string(&conf).expect("reading boot.conf");
    let bytes = oubliette_boot::initramfs::archive(&helper, &conf).expect("building the archive");
    std::io::Write::write_all(&mut std::io::stdout(), &bytes).expect("writing stdout");
}
