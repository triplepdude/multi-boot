#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use oubliette_boot::{generate, sha256sums, MenuOptions, PayloadLocation};
use oubliette_manifest::{BootRecipe, IsoEntry, KdfSpec, LayoutSpec, PublicManifest};

fn man(n: usize, dir: &str) -> PublicManifest {
    let _ = dir;
    PublicManifest {
        format_version: 1,
        name: "p".into(),
        layout: LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
        vault_slots: 8,
        kdf: KdfSpec::default(),
        vault_salt: "00".repeat(32),
        isos: (0..n).map(|i| IsoEntry {
            path: format!("image{i}.iso"),
            bytes: 1024,
            sha256: "b".repeat(64),
            recipe: BootRecipe::Dracut,
            volume_id: Some("VOL".into()),
            has_loopback_cfg: false,
            label: None,
        }).collect(),
    }
}

#[test]
fn probe() {
    for dir in ["/isos", "/"] {
        let o = MenuOptions { payload: PayloadLocation::new("1A2B-3C4D", dir), offer_verification: true, ..Default::default() };
        let cfg = generate(&man(2, dir), &o).unwrap();
        let p = format!("/tmp/claude-0/-home-user-multi-boot/60d6b57a-c678-53a5-abc0-558abf16593d/scratchpad/verify-{}.cfg", dir.replace('/', "_"));
        std::fs::write(&p, &cfg).unwrap();
        println!("--- dir={dir} wrote {p}");
        let start = cfg.find("# Checks every").unwrap();
        println!("{}", &cfg[start..]);
        println!("--- sha256sums:\n{}", sha256sums(&man(2, dir)));
    }
}
