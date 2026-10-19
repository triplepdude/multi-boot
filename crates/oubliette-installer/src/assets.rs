//! The UI, compiled into the binary.
//!
//! Embedded with `include_str!` rather than read from a directory at run time, so the
//! binary is the whole installer: nothing to install alongside it, nothing to get out
//! of step with it, and no path traversal to think about because there is no path
//! lookup. The token the page needs is substituted into the HTML on the way out.

use crate::http::Response;
use std::sync::OnceLock;

/// The page.
const INDEX: &str = include_str!("../ui/index.html");

/// Styles.
const STYLE: &str = include_str!("../ui/app.css");

/// Behavior.
const SCRIPT: &str = include_str!("../ui/app.js");

/// Where the per-run token is injected into the page.
const TOKEN_PLACEHOLDER: &str = "__OUBLIETTE_TOKEN__";

/// The token for this run, set once at startup.
static TOKEN: OnceLock<String> = OnceLock::new();

/// Record the token the page should carry. Called once, before serving starts.
pub fn set_token(token: String) {
    let _ = TOKEN.set(token);
}

/// Whether a path is one of the embedded assets.
pub fn is_asset(path: &str) -> bool {
    matches!(path, "/app.css" | "/app.js")
}

/// Serve an embedded asset.
pub fn serve(path: &str) -> Response {
    match path {
        "/app.css" => Response::asset("text/css; charset=utf-8", STYLE),
        "/app.js" => Response::asset("text/javascript; charset=utf-8", SCRIPT),
        _ => Response::error(404, "no such asset"),
    }
}

/// Serve the page, with the token substituted in.
pub fn index() -> Response {
    let token = TOKEN.get().map(String::as_str).unwrap_or("");
    Response::asset(
        "text/html; charset=utf-8",
        INDEX.replace(TOKEN_PLACEHOLDER, token),
    )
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

    #[test]
    fn the_page_carries_the_placeholder_for_the_token() {
        // If the placeholder were renamed in the HTML and not here, every API call
        // from the page would be refused with a 403 and the UI would look broken for
        // a reason nothing points at.
        assert!(
            INDEX.contains(TOKEN_PLACEHOLDER),
            "ui/index.html must contain {TOKEN_PLACEHOLDER}"
        );
    }

    #[test]
    fn the_page_references_the_assets_that_are_actually_served() {
        for asset in ["/app.css", "/app.js"] {
            assert!(is_asset(asset));
            assert_eq!(serve(asset).status, 200);
            assert!(
                INDEX.contains(asset.trim_start_matches('/')),
                "index.html should reference {asset}"
            );
        }
    }

    #[test]
    fn anything_the_page_hides_is_actually_hidden() {
        // The bug this exists for: a browser's own `[hidden] { display: none }` loses
        // to any author rule that sets `display` on the same element. `.panel`,
        // `.net`, `.bar-wrap` and the done card all set one, and app.js toggles all
        // four with `hidden` -- so none of them ever hid. The whole six-step flow
        // rendered at once, in six squashed columns, with the first step off screen
        // and the "Erase and install" confirmation visible from the first paint.
        //
        // It survived because nothing rendered the page: these tests check that
        // app.js and index.html agree about ids, and the image boot test checks that
        // the server answers. It took a screenshot to see it.
        // Comments stripped first: the rule below is explained in a comment that
        // names `[hidden]`, and matching that comment would make this test pass
        // whatever the stylesheet actually does.
        let mut css = String::with_capacity(STYLE.len());
        let mut rest = STYLE;
        while let Some(start) = rest.find("/*") {
            css.push_str(&rest[..start]);
            match rest[start..].find("*/") {
                Some(end) => rest = &rest[start + end + 2..],
                None => {
                    rest = "";
                    break;
                }
            }
        }
        css.push_str(rest);

        let rule = css
            .split('}')
            .find(|block| block.contains("[hidden]"))
            .expect("app.css must carry a [hidden] rule, or nothing the UI hides hides")
            .to_string();
        assert!(
            rule.contains("display") && rule.contains("none"),
            "the [hidden] rule must set display:none, found: {rule}"
        );
        assert!(
            rule.contains("!important"),
            "the [hidden] rule must be !important, or any component rule that sets \
             display outranks it -- which is the whole bug: {rule}"
        );

        // And the classes that made it matter are still the ones at risk, so a new
        // one gets the same protection rather than silently reintroducing this.
        //
        // Read out of the page's `class` attributes, which is what the stylesheet
        // selectors match. The check used to be
        // `INDEX.contains("class=\"{class}\"") || INDEX.contains(class)`, and the
        // second half is satisfied by the bare substring anywhere in the file -- which
        // all three are, outside any class attribute: `data-panel=` appears six times,
        // and `id="net"` and `id="bar-wrap"` once each. So the assertion held whatever
        // the markup did, and renaming all three -- the exact drift its message says
        // must force a deliberate update -- changed nothing. The first half was no
        // better on its own: it only matches an element whose class attribute is
        // *exactly* that one class, so `class="panel wide"` would have failed it.
        let used = classes_used(INDEX);
        for class in ["panel", "net", "bar-wrap"] {
            assert!(
                used.contains(class),
                "index.html no longer uses .{class} as a class; update this test \
                 deliberately, and check the replacement is covered by the [hidden] \
                 rule above. Classes found: {used:?}"
            );
        }
    }

    /// Every class name that appears in a `class="..."` attribute in `html`.
    ///
    /// Deliberately not a substring search: see the caller.
    fn classes_used(html: &str) -> std::collections::BTreeSet<&str> {
        let mut out = std::collections::BTreeSet::new();
        let mut rest = html;
        while let Some(at) = rest.find("class=\"") {
            rest = &rest[at + 7..];
            let Some(end) = rest.find('"') else { break };
            for name in rest[..end].split_whitespace() {
                out.insert(name);
            }
            rest = &rest[end..];
        }
        out
    }

    #[test]
    fn every_panel_after_the_first_starts_hidden() {
        // The flow is one step at a time. If a panel loses its `hidden` attribute it
        // renders on top of the active one, which is how this looked before the CSS
        // above was fixed.
        let panels: Vec<&str> = INDEX
            .match_indices("data-panel=")
            .map(|(i, _)| &INDEX[i..])
            .collect();
        assert!(
            panels.len() >= 6,
            "expected the six steps, found {}",
            panels.len()
        );
        for (n, p) in panels.iter().enumerate().skip(1) {
            let tag_end = p.find('>').expect("a closing angle bracket");
            assert!(
                p[..tag_end].contains("hidden"),
                "panel {n} ({}) does not start hidden",
                &p[..tag_end.min(40)]
            );
        }
    }

    #[test]
    fn the_ui_loads_nothing_from_the_network() {
        // The installer may be the first thing that runs on a machine with no working
        // network. A stylesheet or font from a CDN would leave it unstyled, and would
        // also tell a third party that someone is provisioning a stick.
        for (what, text) in [
            ("index.html", INDEX),
            ("app.css", STYLE),
            ("app.js", SCRIPT),
        ] {
            for needle in ["http://", "https://", "//cdn", "googleapis"] {
                assert!(
                    !text.contains(needle),
                    "{what} refers to {needle}; the UI must be entirely local"
                );
            }
        }
    }

    #[test]
    fn every_element_the_script_looks_up_exists_in_the_page() {
        // `$("#catalog-filter").addEventListener(...)` runs at load. A renamed or
        // dropped id makes that throw, and because it is top-level the rest of the
        // script never runs: the whole interface goes dead with nothing on screen to
        // say why. Checking it here costs a millisecond.
        let mut missing: Vec<String> = Vec::new();
        let mut rest = SCRIPT;
        while let Some(at) = rest.find("$(\"#") {
            rest = &rest[at + 4..];
            let Some(end) = rest.find('"') else { break };
            let id = &rest[..end];
            // Only bare ids. `$$("#steps li")` is a descendant selector, and the
            // element it hangs off is checked by whatever renders into it.
            if !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                continue;
            }
            if !INDEX.contains(&format!("id=\"{id}\"")) {
                missing.push(id.to_string());
            }
        }
        assert!(
            missing.is_empty(),
            "app.js looks up ids that index.html does not define: {missing:?}"
        );
    }

    #[test]
    fn the_page_knows_every_tag_the_catalog_can_use() {
        // The tag vocabulary lives in oubliette-catalog and the labels for it live in
        // app.js. A tag added to one and not the other produces an entry that no
        // button can reach, with nothing anywhere to say why -- so the two lists are
        // compared here rather than left to agree by habit.
        let mut missing: Vec<&str> = Vec::new();
        for tag in oubliette_catalog::KNOWN_TAGS {
            if !SCRIPT.contains(&format!("[\"{tag}\", \"")) {
                missing.push(tag);
            }
        }
        assert!(
            missing.is_empty(),
            "app.js has no label for these tags from KNOWN_TAGS: {missing:?}"
        );
    }

    #[test]
    fn the_page_knows_every_family_the_catalog_can_use() {
        // The tag vocabulary was already checked against app.js. The family vocabulary
        // was not, and it matters more: an unknown tag costs a filter button, while an
        // unknown recipe used to cost the whole entry. app.js grouped the catalog by a
        // fixed list of recipes, so one added to BootRecipe and not to FAMILIES matched
        // no group -- counted in "N available" and rendered under no heading at all, so
        // offered and unreachable at once.
        //
        // The page now puts anything it does not recognize under its last family, so
        // the entry is reachable either way. This is what says the heading is wrong.
        //
        // The serialized name is what the page sees, because BootRecipe goes into the
        // response through serde. Taken from serde rather than from `as_str` for that
        // reason: `as_str` agreeing with `rename_all` is a separate thing, asserted in
        // oubliette-manifest.
        let mut missing: Vec<String> = Vec::new();
        for recipe in oubliette_manifest::BootRecipe::ALL {
            let json = serde_json::to_string(recipe).expect("a unit variant serializes");
            let name = json.trim_matches('"').to_string();
            if !SCRIPT.contains(&format!("[\"{name}\", \"")) {
                missing.push(name);
            }
        }
        assert!(
            missing.is_empty(),
            "app.js FAMILIES has no heading for these recipes from BootRecipe::ALL: \
             {missing:?}. Until one is added they are grouped under the last family."
        );
    }

    #[test]
    fn the_page_does_what_it_is_supposed_to_when_it_is_actually_run() {
        // Every other test here reads app.js as text: that its ids match the markup,
        // that it names every catalog tag, that it loads nothing from the network.
        // None of them runs it, so none of them could see that a single dropped
        // request emptied the disk list, unpicked the chosen disk, and left "No disks
        // found. Plug one in" on screen -- a server fault reported as missing
        // hardware, on the one screen where being wrong costs a disk.
        //
        // ui/test/ loads the real index.html and the real app.js into a small DOM
        // with a stubbed server and then asks what is on screen. It needs a
        // JavaScript engine, which is the only reason this shells out.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/test");
        // Named rather than globbed, so a suite that is added and not listed here is a
        // suite that never runs -- which is the failure mode of every skip in this
        // repository.
        for name in ["disks.mjs", "catalog.mjs", "install.mjs", "markup.mjs"] {
            let suite = dir.join(name);
            assert!(suite.is_file(), "{} is missing", suite.display());

            let out = match std::process::Command::new("node").arg(&suite).output() {
                Ok(out) => out,
                Err(e) => {
                    // Skipped rather than failed, so the suite still runs on a machine
                    // with no node. CI sets the flag, because a silent skip reports
                    // green while testing nothing.
                    if std::env::var("OUBLIETTE_REQUIRE_NODE").as_deref() == Ok("1") {
                        panic!("OUBLIETTE_REQUIRE_NODE=1 but node could not be run: {e}");
                    }
                    eprintln!("skipping: node is not installed ({e})");
                    return;
                }
            };
            let log = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "{name} failed:\n{log}");
            // A suite that ran nothing at all exits 0 too, which is the failure mode
            // this whole test exists to avoid.
            assert!(
                log.contains("passed") && !log.contains("0/0"),
                "{name} reported nothing:\n{log}"
            );
        }
    }

    #[test]
    fn an_unknown_asset_is_a_404() {
        assert!(!is_asset("/../etc/passwd"));
        assert_eq!(serve("/nope.css").status, 404);
    }
}
