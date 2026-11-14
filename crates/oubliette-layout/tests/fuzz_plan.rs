//! Throw hostile geometry at `plan` and check what comes back is a layout, not just a
//! value.
//!
//! The arithmetic in `plan` is already careful -- `checked_mul` on the vault size,
//! `align_up_checked` on every container, and comments recording the wrapping bugs that
//! taught it to be. Panic-freedom is therefore the weaker property, and the one the
//! existing unit tests mostly cover. This file asserts the *geometry* instead: that the
//! partitions it hands back do not overlap, stay inside the device and its two GPT
//! reserves, stay aligned, and account for every byte of the persistence partition.
//!
//! The reason that is worth its own suite: a layout is not checked again downstream. It
//! is handed to sgdisk and to `cryptsetup --header`, and two extents that overlap by a
//! megabyte produce a stick that partitions cleanly, formats cleanly, mounts cleanly,
//! and corrupts one container when the other is written. No error anywhere.
//!
//! One place the current code depends on this holding rather than checking it: the
//! container loop at the end uses plain `align_up` and `+=`, which cannot wrap only
//! because the validation loop above it ran `align_up_checked` and `checked_add` over
//! the same sequence. That is true today and nothing enforces it; the container
//! accounting below is what would catch the two loops drifting apart.
//!
//! Deterministic, like tests/fuzz_probe.rs in oubliette-iso, and tunable with
//! `OUBLIETTE_FUZZ_ROUNDS`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use oubliette_layout::{
    plan, ContainerRequest, LayoutRequest, GPT_BACKUP_RESERVE, GPT_PRIMARY_RESERVE,
    MIN_CONTAINER_BYTES, MIN_ESP_BYTES, MIN_PAYLOAD_BYTES, SECTOR_BYTES, SLOT_SIZE,
};

/// xorshift64*, so the sequence is fixed and needs no dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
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

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

fn rounds() -> usize {
    std::env::var("OUBLIETTE_FUZZ_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4000)
}

/// Sizes that sit on the boundaries this planner compares against.
const DEVICES: &[u64] = &[
    0,
    1,
    MIN_ESP_BYTES,
    MIN_ESP_BYTES + MIN_PAYLOAD_BYTES,
    1 << 30,
    (1 << 30) * 8,
    (1 << 30) * 64,
    1 << 40,
    u64::MAX / 2,
    u64::MAX - 1,
    u64::MAX,
];

const SIZES: &[u64] = &[
    0,
    1,
    MIN_CONTAINER_BYTES - 1,
    MIN_CONTAINER_BYTES,
    1 << 30,
    u64::MAX / 2,
    u64::MAX - (4 << 20),
    u64::MAX - 1,
    u64::MAX,
];

// 1, 2 and 256 are powers of two below a sector. They are kept here because they used
// to plan, and `check` now asserts the sector property that shows why they must not.
const ALIGNMENTS: &[u64] = &[0, 1, 2, 256, 512, 4096, 4 << 20, 1 << 30, 1 << 62, 3, 7];

/// Sizes and shapes a real stick has, for the half of the generator that is meant to
/// succeed.
const PLAUSIBLE_DEVICES: &[u64] = &[
    (1 << 30) * 8,
    (1 << 30) * 16,
    (1 << 30) * 32,
    (1 << 30) * 64,
    (1 << 30) * 128,
    (1 << 30) * 256,
    1 << 40,
];
const PLAUSIBLE_ALIGNMENTS: &[u64] = &[512, 4096, 1 << 20, 4 << 20, 1 << 24];
const PLAUSIBLE_CONTAINERS: &[u64] = &[
    MIN_CONTAINER_BYTES,
    1 << 28,
    1 << 30,
    (1 << 30) * 4,
    (1 << 30) * 16,
];

/// A request that should plan cleanly, give or take the odd device that is too small.
///
/// Half the generator, and not a convenience: the hostile half below reaches a planned
/// layout about one time in forty, because almost any single bad field is rejected
/// before any geometry is computed. A suite that only fed it hostile requests would
/// assert its invariants on a sliver of its rounds while reporting that it ran
/// thousands -- which is the shape of a test that passes because it checks nothing.
/// `coverage` below holds this honest.
fn plausible_request(rng: &mut Rng) -> LayoutRequest {
    let mut req = LayoutRequest::new(rng.pick(PLAUSIBLE_DEVICES));
    req.alignment = rng.pick(PLAUSIBLE_ALIGNMENTS);
    req.esp_bytes = rng.pick(&[MIN_ESP_BYTES, 1 << 28, 1 << 29, 1 << 30]);
    req.legacy_bios = rng.below(2) == 0;
    req.vault_slots = rng.pick(&[1usize, 2, 4, 8, 16, 64]);
    let wanted = rng.below(5);
    for i in 0..wanted.min(req.vault_slots as u64) {
        req.containers.push(ContainerRequest::new(
            format!("c{i}"),
            rng.pick(PLAUSIBLE_CONTAINERS),
        ));
    }
    req
}

/// A request with any field hostile, for the rejection paths and the boundaries.
fn hostile_request(rng: &mut Rng) -> LayoutRequest {
    let mut req = LayoutRequest::new(if rng.below(2) == 0 {
        rng.pick(DEVICES)
    } else {
        rng.next_u64()
    });
    req.esp_bytes = if rng.below(2) == 0 {
        rng.pick(SIZES)
    } else {
        rng.next_u64()
    };
    req.alignment = rng.pick(ALIGNMENTS);
    req.legacy_bios = rng.below(2) == 0;
    req.vault_slots = rng.pick(&[
        0usize,
        1,
        2,
        8,
        64,
        1024,
        usize::MAX / SLOT_SIZE,
        usize::MAX,
    ]);

    for i in 0..rng.below(6) {
        let bytes = if rng.below(2) == 0 {
            rng.pick(SIZES)
        } else {
            rng.next_u64()
        };
        // Names that are sometimes empty and sometimes collide, since both are rejected
        // and the rejection is part of what is being exercised.
        let name = match rng.below(8) {
            0 => String::new(),
            1 | 2 => "same".to_string(),
            _ => format!("c{i}"),
        };
        req.containers.push(ContainerRequest::new(name, bytes));
    }
    req
}

/// One perturbed field on an otherwise plausible request: the inputs that sit on a
/// boundary rather than far outside it.
fn perturbed_request(rng: &mut Rng) -> LayoutRequest {
    let mut req = plausible_request(rng);
    match rng.below(5) {
        0 => req.device_bytes = req.device_bytes.wrapping_add(rng.below(8)).wrapping_sub(4),
        1 => req.esp_bytes = req.esp_bytes.wrapping_add(rng.below(8)).wrapping_sub(4),
        2 => req.alignment = rng.pick(ALIGNMENTS),
        3 => {
            if let Some(c) = req.containers.first_mut() {
                c.bytes = c.bytes.wrapping_add(rng.below(8)).wrapping_sub(4);
            }
        }
        _ => req.vault_slots = req.vault_slots.wrapping_mul(rng.below(4) as usize + 1),
    }
    req
}

fn request(rng: &mut Rng) -> LayoutRequest {
    match rng.below(4) {
        0 | 1 => plausible_request(rng),
        2 => perturbed_request(rng),
        _ => hostile_request(rng),
    }
}

/// Every property a returned layout must have. Panics with the request on a violation.
fn check(req: &LayoutRequest, round: usize) {
    let Ok(layout) = plan(req) else {
        // Any error is an acceptable answer; this suite is about the Ok path.
        return;
    };
    let why = |msg: String| -> String {
        format!(
            "round {round}: {msg}\n  device={} esp={} align={} bios={} slots={} containers={:?}",
            req.device_bytes,
            req.esp_bytes,
            req.alignment,
            req.legacy_bios,
            req.vault_slots,
            req.containers
                .iter()
                .map(|c| (c.name.as_str(), c.bytes))
                .collect::<Vec<_>>()
        )
    };

    // There is a layout at all, numbered from one in device order.
    assert!(
        !layout.partitions.is_empty(),
        "{}",
        why("no partitions".into())
    );
    for (i, p) in layout.partitions.iter().enumerate() {
        assert_eq!(
            p.number as usize,
            i + 1,
            "{}",
            why(format!("partition {} is numbered {}", i, p.number))
        );
        // No empty partition, and no partition whose end overflows -- `end()` adds
        // without checking, so a layout that violates this panics in the caller.
        assert!(p.bytes > 0, "{}", why(format!("{} is empty", p.name)));
        assert!(
            p.start.checked_add(p.bytes).is_some(),
            "{}",
            why(format!("{} ends past u64::MAX", p.name))
        );
        // Aligned, since sgdisk is given these offsets verbatim.
        assert_eq!(
            p.start % layout.alignment,
            0,
            "{}",
            why(format!("{} starts unaligned at {}", p.name, p.start))
        );
        // And on a sector, which the line above does not imply: with an alignment of
        // 1 it holds for every byte. sgdisk takes sector numbers, so a start or a size
        // that is not a whole number of sectors is a table nothing can write. This is
        // the assertion that was missing when alignments of 1, 2 and 256 were accepted:
        // the suite's ALIGNMENTS list had them in it, and it saw nothing wrong with the
        // layouts they produced because every check was relative to the alignment.
        assert_eq!(
            p.start % SECTOR_BYTES,
            0,
            "{}",
            why(format!(
                "{} starts at byte {}, not on a sector",
                p.name, p.start
            ))
        );
        assert_eq!(
            p.bytes % SECTOR_BYTES,
            0,
            "{}",
            why(format!(
                "{} is {} bytes, not a whole number of sectors",
                p.name, p.bytes
            ))
        );
    }

    // Ascending and non-overlapping. The one that silently corrupts a stick.
    for w in layout.partitions.windows(2) {
        assert!(
            w[0].end() <= w[1].start,
            "{}",
            why(format!(
                "{} [{}..{}) overlaps {} starting {}",
                w[0].name,
                w[0].start,
                w[0].end(),
                w[1].name,
                w[1].start
            ))
        );
    }

    // Inside the device, clear of both GPT reserves.
    let first = &layout.partitions[0];
    let last = layout.partitions.last().unwrap();
    assert!(
        first.start >= GPT_PRIMARY_RESERVE,
        "{}",
        why(format!("first partition starts at {}", first.start))
    );
    assert!(
        last.end() <= req.device_bytes.saturating_sub(GPT_BACKUP_RESERVE),
        "{}",
        why(format!(
            "last partition ends at {} on a {}-byte device",
            last.end(),
            req.device_bytes
        ))
    );

    // The named roles exist and meet their minimums.
    let esp = layout.esp();
    let payload = layout.payload();
    let persistence = layout.persistence();
    assert!(
        esp.bytes >= MIN_ESP_BYTES,
        "{}",
        why(format!("esp is {} bytes", esp.bytes))
    );
    assert!(
        payload.bytes >= MIN_PAYLOAD_BYTES,
        "{}",
        why(format!("payload is {} bytes", payload.bytes))
    );

    // The vault sits at the front of persistence and holds every slot it claims.
    assert_eq!(
        layout.vault_offset,
        0,
        "{}",
        why("vault is not at offset 0".into())
    );
    let slots_need = (layout.vault_slots as u64)
        .checked_mul(SLOT_SIZE as u64)
        .expect("a planned slot count must not overflow its own size");
    assert!(
        layout.vault_bytes >= slots_need,
        "{}",
        why(format!(
            "vault of {} bytes cannot hold {} slots of {}",
            layout.vault_bytes, layout.vault_slots, SLOT_SIZE
        ))
    );

    // Containers: one per request, in order, each at least what was asked for.
    assert_eq!(
        layout.containers.len(),
        req.containers.len(),
        "{}",
        why("container count changed".into())
    );
    for (planned, asked) in layout.containers.iter().zip(&req.containers) {
        assert_eq!(
            planned.name,
            asked.name,
            "{}",
            why("container names reordered".into())
        );
        assert!(
            planned.extent.length >= asked.bytes,
            "{}",
            why(format!(
                "container {} asked {} and got {}",
                asked.name, asked.bytes, planned.extent.length
            ))
        );
        assert_eq!(
            planned.extent.offset % layout.alignment,
            0,
            "{}",
            why(format!("container {} is unaligned", asked.name))
        );
        // `cryptsetup --header` takes the container's offset in sectors too.
        assert_eq!(
            planned.extent.offset % SECTOR_BYTES,
            0,
            "{}",
            why(format!("container {} starts off a sector", asked.name))
        );
        assert_eq!(
            planned.extent.length % SECTOR_BYTES,
            0,
            "{}",
            why(format!(
                "container {} is not a whole number of sectors",
                asked.name
            ))
        );
        assert!(
            layout.container(&asked.name).is_some(),
            "{}",
            why(format!("container {} is not findable by name", asked.name))
        );
    }

    // Containers follow the vault, do not overlap each other, and fit inside
    // persistence -- with the slack accounting for exactly the rest.
    let mut cursor = layout.vault_bytes;
    for c in &layout.containers {
        assert_eq!(
            c.extent.offset,
            cursor,
            "{}",
            why(format!(
                "container {} starts at {} not {}",
                c.name, c.extent.offset, cursor
            ))
        );
        cursor = cursor.checked_add(c.extent.length).unwrap_or_else(|| {
            panic!(
                "{}",
                why(format!("container {} ends past u64::MAX", c.name))
            )
        });
    }
    assert!(
        cursor <= persistence.bytes,
        "{}",
        why(format!(
            "vault and containers need {cursor} bytes of a {}-byte persistence partition",
            persistence.bytes
        ))
    );
    assert_eq!(
        cursor + layout.persistence_slack,
        persistence.bytes,
        "{}",
        why(format!(
            "{} used + {} slack != {} persistence",
            cursor, layout.persistence_slack, persistence.bytes
        ))
    );
}

#[test]
fn a_planned_layout_is_always_a_valid_layout() {
    let seed = 0x7a1e_c0de_d15c_0001;
    let mut rng = Rng::new(seed);
    let mut planned = 0usize;
    for round in 0..rounds() {
        let req = request(&mut rng);
        if plan(&req).is_ok() {
            planned += 1;
        }
        check(&req, round);
    }

    // The suite asserts its own coverage, because every invariant above is inside the
    // `Ok` arm and a generator that stopped reaching it would leave this test green
    // while checking nothing. The first version of this file did exactly that: 93
    // layouts out of 4000 rounds, which is what sent the plausible half of the
    // generator in. A third is comfortably below what the mix produces and far above
    // what a regression would.
    let floor = rounds() / 3;
    assert!(
        planned >= floor,
        concat!(
            "only {} of {} requests produced a layout, below the {} this suite needs ",
            "to be checking geometry at all -- the generator has drifted away from the ",
            "inputs that plan successfully"
        ),
        planned,
        rounds(),
        floor
    );
}

/// Sweep device sizes one alignment step apart, up past the smallest workable stick.
///
/// The boundary is where `align_down(device - GPT_BACKUP_RESERVE, align)` and the
/// minimum-size calculation have to agree; the comment in `plan` records a
/// three-mebibyte disagreement that got past the size check and then failed further
/// down with an error naming the payload. This walks it, and also asserts the workable
/// sizes have no hole in them: once a device is big enough, every larger one is too.
#[test]
fn the_set_of_workable_device_sizes_has_no_holes() {
    let align = 4 << 20;
    let base = LayoutRequest {
        device_bytes: 0,
        esp_bytes: MIN_ESP_BYTES,
        legacy_bios: true,
        vault_slots: 8,
        containers: vec![ContainerRequest::new("c0", 1 << 30)],
        alignment: align,
    };

    let mut first_ok = None;
    for step in 0..4096u64 {
        let mut req = base.clone();
        req.device_bytes = step * align;
        match plan(&req) {
            Ok(_) => {
                if first_ok.is_none() {
                    first_ok = Some(req.device_bytes);
                }
                check(&req, step as usize);
            }
            Err(_) => assert!(
                first_ok.is_none(),
                "a {}-byte device failed after {} bytes succeeded; the workable sizes \
                 must not have a hole in them",
                req.device_bytes,
                first_ok.unwrap()
            ),
        }
    }
    assert!(
        first_ok.is_some(),
        "no device size in the swept range worked at all"
    );
}
