//! Feed `probe` bytes it was never meant to see and insist it returns rather than
//! panics.
//!
//! An ISO reaching this parser is a file downloaded over the network, and the digest
//! that would catch a tampered one is checked *after* probing -- the recipe decides
//! which digest to expect. So every field this reads is attacker-controlled, and the
//! only acceptable outcomes are a `Probe` or an `IsoError`. A panic in a tool that runs
//! as root is worth more than a crash: the unwind happens with partitions possibly
//! already written.
//!
//! Deterministic on purpose. Each generator is driven by a fixed-seed xorshift, so a
//! failure here reproduces exactly from the seed and iteration printed with it, and the
//! suite costs the same handful of seconds on every run. `OUBLIETTE_FUZZ_ROUNDS` turns
//! it up for a longer soak -- a few million rounds is minutes, not hours.
//!
//! What this does NOT do is find slow inputs: it asserts outcomes, not time. The bounds
//! that keep a malformed directory tree finite -- MAX_DEPTH, MAX_DIR_EXTENT,
//! MAX_WALK_BYTES -- have their own tests in the crate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use oubliette_iso::{probe, PVD_SECTOR, SECTOR_SIZE};

/// xorshift64*, so the sequence is fixed and needs no dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // Any non-zero state works; xorshift is dead at zero.
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }
}

/// How many inputs each generator gets. Small by default: this runs on every commit.
fn rounds() -> usize {
    std::env::var("OUBLIETTE_FUZZ_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000)
}

/// Lengths worth trying: the boundaries `probe` compares against, and a little past them.
const LENGTHS: &[usize] = &[
    0, 1, 2047, 2048, 32767,
    32768, // the PVD offset exactly, so the descriptor is one byte short
    34815, // one byte short of a complete PVD
    34816, // exactly enough for a complete PVD and nothing else
    40960, 70000,
];

/// Run one input and turn a panic into a failure that names the input.
fn must_not_panic(what: &str, seed: u64, round: usize, bytes: &[u8]) {
    let owned = bytes.to_vec();
    let outcome = std::panic::catch_unwind(move || {
        let mut slice: &[u8] = &owned;
        // The result is deliberately discarded: either answer is correct, a panic is not.
        let _ = probe(&mut slice);
    });
    if outcome.is_err() {
        // The payload is printed by the panic hook already; this says how to get it back.
        panic!(
            "probe panicked on {what} (seed {seed}, round {round}, {} bytes). \
             Reproduce with OUBLIETTE_FUZZ_ROUNDS={} and this seed; the first 64 bytes \
             of the PVD sector are {:02x?}",
            bytes.len(),
            round + 1,
            bytes.get(pvd_offset()..pvd_offset() + 64).unwrap_or(&[])
        );
    }
}

fn pvd_offset() -> usize {
    (PVD_SECTOR * SECTOR_SIZE) as usize
}

/// Uniform noise. Finds nothing clever, and would catch the stupidest mistakes.
#[test]
fn random_bytes_never_panic() {
    let seed = 0x1234_5678_9abc_def0;
    let mut rng = Rng::new(seed);
    for round in 0..rounds() {
        let len = LENGTHS[round % LENGTHS.len()];
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = rng.byte();
        }
        must_not_panic("uniform noise", seed, round, &buf);
    }
}

/// An image that gets past the magic check, with every field behind it hostile.
///
/// This is where the interesting code is: a parser that rejects noise at byte two has
/// not been tested at all. The volume size, block size and root directory record are
/// the values `probe` does arithmetic on, so they get the extremes as well as noise.
#[test]
fn a_well_formed_header_with_hostile_fields_never_panics() {
    let seed = 0x0fed_cba9_8765_4321;
    let mut rng = Rng::new(seed);
    let extremes: [u32; 8] = [
        0,
        1,
        2,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_fffe,
        0xffff_ffff,
        16,
    ];

    for round in 0..rounds() {
        let len = 32768 + 2048 + (rng.below(64) as usize) * 2048;
        let mut buf = vec![0u8; len];
        let pvd = pvd_offset();

        // The one thing held fixed, because everything past it is what we want to reach.
        buf[pvd] = 1;
        buf[pvd + 1..pvd + 6].copy_from_slice(b"CD001");

        // Volume identifier: arbitrary bytes, including interior NULs and invalid UTF-8.
        for i in 40..72 {
            buf[pvd + i] = rng.byte();
        }

        // Volume space size (offset 80) and logical block size (offset 128).
        let blocks = if rng.below(2) == 0 {
            extremes[(rng.below(extremes.len() as u64)) as usize]
        } else {
            rng.next_u64() as u32
        };
        buf[pvd + 80..pvd + 84].copy_from_slice(&blocks.to_le_bytes());
        // Mostly the only size that is accepted, so the walk below is reachable.
        let bs: u16 = if rng.below(4) == 0 {
            rng.next_u64() as u16
        } else {
            2048
        };
        buf[pvd + 128..pvd + 130].copy_from_slice(&bs.to_le_bytes());

        // The root directory record, embedded at offset 156: extent at +2, size at +10.
        let root_lba = if rng.below(2) == 0 {
            extremes[(rng.below(extremes.len() as u64)) as usize]
        } else {
            rng.next_u64() as u32
        };
        let root_size = if rng.below(2) == 0 {
            extremes[(rng.below(extremes.len() as u64)) as usize]
        } else {
            rng.next_u64() as u32
        };
        buf[pvd + 156] = 34;
        buf[pvd + 158..pvd + 162].copy_from_slice(&root_lba.to_le_bytes());
        buf[pvd + 166..pvd + 170].copy_from_slice(&root_size.to_le_bytes());

        // A boot record descriptor in the next sector, pointing wherever.
        let br = pvd + 2048;
        if br + 2048 <= buf.len() {
            buf[br] = 0;
            buf[br + 1..br + 6].copy_from_slice(b"CD001");
            buf[br + 7..br + 7 + 23].copy_from_slice(b"EL TORITO SPECIFICATION");
            let cat = rng.next_u64() as u32;
            buf[br + 71..br + 75].copy_from_slice(&cat.to_le_bytes());
        }

        must_not_panic("hostile PVD fields", seed, round, &buf);
    }
}

/// Bit flips on an otherwise coherent image.
///
/// The generator above picks fields independently, which misses the inputs that are
/// *nearly* valid -- one flipped bit away from a real image is where an off-by-one in a
/// bounds check shows up.
#[test]
fn single_byte_mutations_of_a_coherent_image_never_panic() {
    let seed = 0x5555_aaaa_3333_cccc;
    let mut rng = Rng::new(seed);

    // A small image that probes cleanly: 64 sectors, a PVD, a one-sector root extent.
    let mut base = vec![0u8; 64 * 2048];
    let pvd = pvd_offset();
    base[pvd] = 1;
    base[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
    base[pvd + 80..pvd + 84].copy_from_slice(&64u32.to_le_bytes());
    base[pvd + 128..pvd + 130].copy_from_slice(&2048u16.to_le_bytes());
    base[pvd + 156] = 34;
    base[pvd + 158..pvd + 162].copy_from_slice(&20u32.to_le_bytes());
    base[pvd + 166..pvd + 170].copy_from_slice(&2048u32.to_le_bytes());
    // One directory record in the root extent, so the walk has something to read.
    let root = 20 * 2048;
    base[root] = 34;
    base[root + 2..root + 6].copy_from_slice(&21u32.to_le_bytes());
    base[root + 10..root + 14].copy_from_slice(&2048u32.to_le_bytes());
    base[root + 25] = 0x02; // a directory
    base[root + 32] = 1;
    base[root + 33] = b'a';

    // The baseline must itself be accepted, or every mutation below is testing the
    // rejection path and this whole test proves nothing.
    let mut slice: &[u8] = &base;
    assert!(
        probe(&mut slice).is_ok(),
        "the unmutated image should probe cleanly, or the mutations are not exercising \
         the parser"
    );

    for round in 0..rounds() {
        let mut buf = base.clone();
        // One to four flips, biased to the header where the arithmetic is.
        for _ in 0..=rng.below(4) {
            let at = if rng.below(4) == 0 {
                rng.below(buf.len() as u64) as usize
            } else {
                pvd + rng.below(2048) as usize
            };
            buf[at] ^= 1u8 << rng.below(8);
        }
        must_not_panic("bit flips", seed, round, &buf);
    }
}
