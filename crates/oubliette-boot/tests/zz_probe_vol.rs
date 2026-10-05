#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use oubliette_boot::{generate, MenuOptions, PayloadLocation};
use oubliette_manifest::{BootRecipe, IsoEntry, KdfSpec, LayoutSpec, PublicManifest};

fn man(vol: &str) -> PublicManifest {
    PublicManifest {
        format_version: 1,
        name: "p".into(),
        layout: LayoutSpec::for_device(64 * 1024 * 1024 * 1024),
        vault_slots: 8,
        kdf: KdfSpec::default(),
        vault_salt: "00".repeat(32),
        isos: vec![IsoEntry {
            path: "fedora-43.iso".into(),
            bytes: 1024,
            sha256: "b".repeat(64),
            recipe: BootRecipe::Dracut,
            volume_id: Some(vol.into()),
            has_loopback_cfg: false,
            label: Some("Fedora 43".into()),
        }],
    }
}

#[test]
fn probe() {
    for vol in ["Fedora-WS-Live-43-1-1", "FEDORA 43", "Fedora's Live", "X\nmenuentry 'pwned' {\n reboot\n}\n"] {
        let o = MenuOptions { payload: PayloadLocation::new("1A2B-3C4D", "/isos"), ..Default::default() };
        match generate(&man(vol), &o) {
            Ok(cfg) => {
                let p = format!("/tmp/claude-0/-home-user-multi-boot/60d6b57a-c678-53a5-abc0-558abf16593d/scratchpad/vol-{}.cfg", vol.replace(['/', '\n', ' ', '\''], "_"));
                std::fs::write(&p, &cfg).unwrap();
                let line = cfg.lines().find(|l| l.contains("CDLABEL")).unwrap_or("<none>");
                println!("VOL {vol:?} => OK\n   wrote {p}\n   line: {line}");
            }
            Err(e) => println!("VOL {vol:?} => REFUSED: {e}"),
        }
    }
}
