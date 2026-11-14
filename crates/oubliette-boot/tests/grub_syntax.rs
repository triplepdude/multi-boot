//! Validate every generated config with GRUB's own parser.
//!
//! The unit tests check that the right strings are present. That is not the same as
//! the file being valid GRUB script — and the cost of getting it wrong is a stick that
//! drops to a rescue prompt on someone else's machine, which is a miserable way to
//! discover a typo.
//!
//! `grub-script-check` is the real parser from the GRUB source tree, so this is the
//! strongest check available without booting. Every recipe is validated individually
//! and then together, including the awkward cases: an empty catalog, an unrecognized
//! image, persistence variants, and a hostile label.
//!
//! Skipped when `grub-script-check` is absent. `OUBLIETTE_REQUIRE_GRUB=1` makes that an
//! error, which CI sets.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]

use std::io::Write;
use std::process::Command;

use oubliette_boot::{generate, MenuOptions, PayloadLocation};
use oubliette_manifest::{BootRecipe, IsoEntry, KdfSpec, LayoutSpec, PublicManifest};

const SALT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const UUID: &str = "1A2B-3C4D";

fn have(program: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(program).is_file()))
        .unwrap_or(false)
}

fn skip() -> bool {
    if have("grub-script-check") {
        return false;
    }
    if std::env::var("OUBLIETTE_REQUIRE_GRUB").as_deref() == Ok("1") {
        panic!("OUBLIETTE_REQUIRE_GRUB=1 but grub-script-check is not installed");
    }
    eprintln!("skipping: grub-script-check not installed");
    true
}

/// Run the generated script through GRUB's parser, panicking with context on failure.
fn assert_parses(label: &str, script: &str) {
    let dir = std::env::temp_dir().join("oubliette-boot-grub-syntax");
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join(format!("{label}.cfg"));
    {
        let mut f = std::fs::File::create(&path).expect("write script");
        f.write_all(script.as_bytes()).expect("write script");
    }

    let out = Command::new("grub-script-check")
        .arg(&path)
        .output()
        .expect("run grub-script-check");

    if !out.status.success() {
        // Number the lines so the parser's complaint can be located.
        let numbered: String = script
            .lines()
            .enumerate()
            .map(|(i, l)| format!("{:>4}  {l}\n", i + 1))
            .collect();
        panic!(
            "grub-script-check rejected the {label} config:\n  stdout: {}\n  stderr: {}\n\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
            numbered
        );
    }
    let _ = std::fs::remove_file(&path);
}

fn iso(path: &str, recipe: BootRecipe, loopback: bool) -> IsoEntry {
    IsoEntry {
        path: path.into(),
        bytes: 2 * 1024 * 1024 * 1024,
        sha256: "b".repeat(64),
        recipe,
        volume_id: Some("VOL_LABEL-1".into()),
        has_loopback_cfg: loopback,
        label: Some(format!("Image {path}")),
        extra_cmdline: None,
    }
}

fn manifest(isos: Vec<IsoEntry>) -> PublicManifest {
    PublicManifest {
        format_version: 1,
        name: "syntax".into(),
        layout: LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
        vault_slots: 8,
        kdf: KdfSpec::default(),
        vault_salt: SALT.into(),
        isos,
    }
}

fn opts(persistence: bool) -> MenuOptions {
    MenuOptions {
        payload: PayloadLocation::new(UUID, "/isos"),
        offer_persistence: persistence,
        ..Default::default()
    }
}

/// A menu with the countdown disabled, which is written as `set timeout=-1`: a
/// negative literal, which is the one value of this variable that is not a plain
/// unsigned number, so it gets GRUB's parser over it rather than a string assertion.
#[test]
fn a_disabled_countdown_is_valid_grub_script() {
    if skip() {
        return;
    }
    let mut o = opts(false);
    o.timeout = 0;
    let cfg =
        generate(&manifest(vec![iso("a.iso", BootRecipe::Casper, false)]), &o).expect("generate");
    assert!(cfg.contains("set timeout=-1\n"), "{cfg}");
    assert_parses("no-countdown", &cfg);
}

/// Each recipe on its own, so a failure names the family.
#[test]
fn every_recipe_produces_valid_grub_script() {
    if skip() {
        return;
    }
    let recipes = [
        ("casper", BootRecipe::Casper),
        ("dracut", BootRecipe::Dracut),
        ("live-boot", BootRecipe::LiveBoot),
        ("archiso", BootRecipe::Archiso),
        ("efi-chainload", BootRecipe::EfiChainload),
        ("unknown", BootRecipe::Unknown),
    ];
    for (name, recipe) in recipes {
        for persistence in [false, true] {
            let cfg = generate(
                &manifest(vec![iso("image.iso", recipe, false)]),
                &opts(persistence),
            )
            .unwrap_or_else(|e| panic!("generating {name} failed: {e}"));
            assert_parses(&format!("{name}-persist-{persistence}"), &cfg);
        }
        // And the hand-off-to-theirs path.
        let cfg = generate(
            &manifest(vec![iso("image.iso", recipe, true)]),
            &opts(false),
        )
        .unwrap_or_else(|e| panic!("generating {name} with loopback.cfg failed: {e}"));
        assert_parses(&format!("{name}-loopback"), &cfg);
    }
}

/// A realistic stick: one of everything, persistence on.
#[test]
fn a_full_catalog_produces_valid_grub_script() {
    if skip() {
        return;
    }
    let cfg = generate(
        &manifest(vec![
            iso("ubuntu-24.04.iso", BootRecipe::Casper, true),
            iso("fedora-43.iso", BootRecipe::Dracut, false),
            iso("debian-13.iso", BootRecipe::LiveBoot, false),
            iso("archlinux.iso", BootRecipe::Archiso, false),
            iso("win11.iso", BootRecipe::EfiChainload, false),
            iso("mystery.iso", BootRecipe::Unknown, false),
        ]),
        &opts(true),
    )
    .expect("generate");
    assert_parses("full-catalog", &cfg);

    // Sanity: it really did emit an entry per image plus the trailing three.
    let starts = cfg.lines().filter(|l| l.starts_with("menuentry ")).count();
    assert!(
        starts >= 6 + 3,
        "expected at least 9 entries, got {starts}:\n{cfg}"
    );
}

#[test]
fn an_empty_catalog_produces_valid_grub_script() {
    if skip() {
        return;
    }
    let cfg = generate(&manifest(vec![]), &opts(false)).expect("generate");
    assert_parses("empty", &cfg);
}

/// A label full of GRUB metacharacters must not produce something unparseable.
#[test]
fn a_hostile_label_produces_valid_grub_script() {
    if skip() {
        return;
    }
    let mut e = iso("x.iso", BootRecipe::Casper, false);
    e.label = Some("'; }\nmenuentry 'pwned' { reboot }\n# $(x) ${y} \\ \"".into());
    let cfg = generate(&manifest(vec![e]), &opts(false)).expect("generate");
    assert_parses("hostile-label", &cfg);
    // The injected entry must not exist as an entry.
    assert!(
        !cfg.lines().any(|l| l.starts_with("menuentry 'pwned'")),
        "label injection created an entry:\n{cfg}"
    );
}

/// An image's own kernel parameters, through GRUB's real parser.
#[test]
fn an_images_own_kernel_parameters_produce_valid_grub_script() {
    if skip() {
        return;
    }
    // Verbatim from Tails 7.15's /EFI/debian/grub/grub.cfg, which is what the catalog
    // entry for it carries. Twenty parameters on one `linux` line, several with dots
    // and commas in them: the unit test asserts they are present, and this asserts
    // GRUB would actually parse the file they are in.
    let tails = "config nopersistence noprompt timezone=Etc/UTC splash noautologin \
                 module=Tails slab_nomerge slub_debug=FZ mce=0 vsyscall=none \
                 init_on_free=1 mds=full,nosmt page_alloc.shuffle=1 \
                 randomize_kstack_offset=on efi_pstore.pstore_disable=1 erst_disable \
                 spec_store_bypass_disable=on systemd.condition_needs_update=no \
                 proc_mem.force_override=ptrace";
    let mut e = iso("tails.iso", BootRecipe::LiveBoot, false);
    e.extra_cmdline = Some(tails.into());
    let cfg = generate(&manifest(vec![e]), &opts(true)).expect("generate");
    assert_parses("extra-cmdline", &cfg);
    assert!(cfg.contains("module=Tails"), "{cfg}");
    // Tails passes nopersistence; the recipe passes persistence on the persistent
    // entry. This asserts the image's own parameters are appended rather than
    // prepended, which is what lets an image override an assignment the generator
    // made -- live-boot assigns `key=value` parameters in the order it reads them.
    //
    // It is deliberately not a claim about persistence itself. live-boot reads these
    // two into separate variables (`PERSISTENCE` and `NOPERSISTENCE`, in
    // usr/lib/live/boot/9990-cmdline-old) and turns persistence on only where
    // `[ -n "${PERSISTENCE}" ] && [ -z "${NOPERSISTENCE}" ]` holds, so nopersistence
    // wins whatever the order. Prepending would not give Tails persistence; it would
    // break the images whose overrides are assignments.
    let persistent = cfg
        .lines()
        .find(|l| l.contains("linux (loop)") && l.contains(" persistence "))
        .expect("a kernel line for the persistent entry");
    assert!(
        persistent.find(" persistence ").unwrap() < persistent.find("nopersistence").unwrap(),
        "{persistent}"
    );
}

/// Paths with spaces are legal on exFAT and must survive quoting.
#[test]
fn a_path_with_spaces_is_refused_rather_than_quoted() {
    // This test used to assert the opposite: that a spaced path produced valid GRUB
    // script with `set iso_path='/isos/Fedora Workstation 43.iso'`. Both of those
    // things were true, and the entry still could not boot.
    //
    // `set iso_path=` was quoted correctly. The same path also goes onto the kernel
    // command line -- findiso=, iso-scan/filename=, img_loop= depending on family --
    // and that line is one flat string the kernel splits on whitespace, so dracut was
    // asked to find `/isos/Fedora`. grub-script-check was happy, because the file was
    // syntactically perfect. The test checked the parser and the quoted assignment,
    // which is a narrower thing than its name claimed.
    //
    // Making spaces genuinely work means getting quoting right through GRUB's parser,
    // the kernel's own command-line parser, and then the shell in each of five
    // families' initramfs scripts. None of that is verifiable without booting all five,
    // so the path is refused at generation instead, with a message naming --name. A
    // refusal here is a sentence on a terminal; the alternative is a stick that drops
    // to a rescue prompt on someone else's machine.
    let err = generate(
        &manifest(vec![iso(
            "Fedora Workstation 43.iso",
            BootRecipe::Dracut,
            false,
        )]),
        &opts(false),
    )
    .expect_err("a spaced path must be refused");
    assert!(err.to_string().contains("--name"), "{err}");

    // The same image under a name the kernel line can carry still works, and still
    // parses.
    let cfg = generate(
        &manifest(vec![iso(
            "Fedora-Workstation-43.iso",
            BootRecipe::Dracut,
            false,
        )]),
        &opts(false),
    )
    .expect("generate");
    assert!(
        cfg.contains("set iso_path='/isos/Fedora-Workstation-43.iso'"),
        "{cfg}"
    );

    // Every other test in this file opens with `if skip() { return; }`, because every
    // other test is about what GRUB's parser makes of the output and has nothing left
    // to check without it. This one is not: the refusal above and the quoting here are
    // pure Rust, and the parser check is the tail. Opening with the same guard would
    // have thrown away the half that catches the bug on any machine without
    // grub-script-check installed -- and leaving it out altogether, which is what was
    // here, panicked on `Command::new` there instead of skipping. So the guard sits
    // around the parser call alone.
    if !skip() {
        assert_parses("safe-path", &cfg);
    }
}
