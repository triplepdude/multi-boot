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
    fn an_unknown_asset_is_a_404() {
        assert!(!is_asset("/../etc/passwd"));
        assert_eq!(serve("/nope.css").status, 404);
    }
}
