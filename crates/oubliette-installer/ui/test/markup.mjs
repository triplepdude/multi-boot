/* Whether anything the page did not author can become markup on it.
 *
 * Run by `cargo test` through src/assets.rs, and directly with
 * `node crates/oubliette-installer/ui/test/markup.mjs`.
 *
 * Two of the strings this page renders come from outside the machine. The catalog is
 * downloaded, which is the whole reason it is signed -- and `--unsigned-catalog` exists,
 * so a hostile one is reachable by a user who was talked into that flag. Disk models and
 * labels come from the USB descriptors and filesystem headers of whatever is plugged in,
 * which anyone handing over a stick controls. The page they land on holds the session
 * token and can start an install as root, so script running in it is not a cosmetic
 * problem.
 *
 * app.js is built so this cannot happen: `el()` takes `text:` for every piece of data and
 * sets textContent, and the one `html:` it accepts is fed an icon chosen from a fixed
 * table by a boolean. These tests pin that. They were written after the property was
 * confirmed in a real browser -- Chromium, loading the server with a catalog whose names
 * carried `<img src=x onerror=...>`, `<script>`, `<svg onload=>` and a `javascript:`
 * website: nothing executed, no element was created, and the payloads appeared as
 * visible text. What a browser cannot do is run on every commit, which is this file.
 */

import assert from "node:assert/strict";

import { disk, entry, open, server, settle } from "./page.mjs";

/* Markers chosen so a match means the string was parsed rather than shown: a payload
 * that stayed text keeps its angle brackets in textContent, while one that became
 * markup leaves them in an html assignment or an attribute. */
const PAYLOADS = [
    '<img src=x onerror="window.__PWNED=1">',
    "<script>window.__PWNED=1</script>",
    "<svg onload=window.__PWNED=1>",
    '"><div onmouseover=window.__PWNED=1>',
    "</div></section><h1>out",
];
const MARKERS = ["__PWNED", "<img", "<script", "<svg onload", "onmouseover"];

const STICK = disk();

const cases = [];
const test = (name, body) => cases.push([name, body]);

/* Anything the page threw where nobody was waiting for it. See disks.mjs. */
const loose = [];
process.on("unhandledRejection", (e) => loose.push(e));
process.on("uncaughtException", (e) => loose.push(e));

/** Every raw-HTML assignment in the rendered tree. */
const rawHtml = (page) =>
    page
        .everyNode()
        .map((n) => n.innerHTML)
        .filter((h) => h && h.length > 0);

test("a hostile name and description from the catalog stay text", async () => {
    const hostile = PAYLOADS.map((p, i) =>
        entry({ id: `payload-${i}`, name: `${p}Name`, description: `${p}Description` }),
    );
    const page = await open(server([STICK], { "/api/catalog": { entries: hostile } }));

    // Rendered at all: a page that silently dropped these would pass every assertion
    // below while telling us nothing.
    const shown = page.systems();
    assert.equal(shown.length, hostile.length, "every entry should be on screen");
    for (const p of PAYLOADS) {
        assert.ok(
            shown.some((s) => s.includes(p)),
            `the payload should appear verbatim as text, not parsed: ${p}`,
        );
    }

    // And nowhere as markup.
    for (const html of rawHtml(page)) {
        for (const marker of MARKERS) {
            assert.ok(
                !html.includes(marker),
                `catalog text reached an innerHTML assignment: ${html.slice(0, 120)}`,
            );
        }
    }
});

test("a hostile disk model and blocked reason stay text", async () => {
    // What a crafted USB descriptor and a crafted filesystem label can put here.
    const hostile = PAYLOADS.map((p, i) =>
        disk({ path: `/dev/sd${"bcdef"[i]}`, name: `sd${"bcdef"[i]}`, model: `${p}Model`, blocked: `${p}Blocked` }),
    );
    const page = await open(server(hostile));

    const rows = page.rows();
    assert.equal(rows.length, hostile.length, "every disk should be on screen");
    const text = rows.map((r) => `${r.title} ${r.whys.join(" ")}`).join("\n");
    for (const p of PAYLOADS) {
        assert.ok(text.includes(p), `the payload should appear verbatim as text: ${p}`);
    }

    for (const html of rawHtml(page)) {
        for (const marker of MARKERS) {
            assert.ok(
                !html.includes(marker),
                `a disk string reached an innerHTML assignment: ${html.slice(0, 120)}`,
            );
        }
    }
});

test("the only raw HTML on the page is a disk icon", async () => {
    /* The structural half: not "no payload got through this time" but "the one sink is
     * still fed the one thing". If a future change starts building a row from a
     * template string, this fails whether or not the test data happens to be hostile. */
    const page = await open(server([disk({ blocked: null }), disk({ path: "/dev/sdc", name: "sdc", removable: false })]));
    const html = rawHtml(page);
    assert.ok(html.length > 0, "the icons should be there, or this test is checking nothing");
    for (const h of html) {
        assert.match(
            h,
            /^<svg viewBox="0 0 24 24">/,
            "the only innerHTML app.js sets is an icon from its own fixed table",
        );
    }
});

test("no link or image on the page takes its address from the catalog", async () => {
    /* `/api/catalog` carries a `website` for each entry and app.js does not render it
     * today. If someone wires it up, a catalog is the wrong thing to trust with an
     * href: `javascript:` in one is script running in the page that holds the token.
     * This fails the moment such an attribute appears, which is the point at which
     * somebody should think about it. */
    const hostile = [
        entry({ id: "js-url", name: "JS URL", website: "javascript:window.__PWNED=1" }),
        entry({ id: "data-url", name: "Data URL", website: "data:text/html,<script>window.__PWNED=1</script>" }),
    ];
    const page = await open(server([STICK], { "/api/catalog": { entries: hostile } }));

    for (const node of page.everyNode()) {
        for (const attr of ["href", "src", "action", "formaction", "poster", "srcdoc"]) {
            const v = node.getAttribute ? node.getAttribute(attr) : null;
            if (v === null || v === undefined || v === "") continue;
            // A relative value carries no scheme and so no privilege -- the page's own
            // `href="app.css"` is one. What matters is that anything which does name a
            // scheme names a harmless one; `javascript:` and `data:` are the two that
            // turn an attribute into code.
            const scheme = /^([a-zA-Z][a-zA-Z0-9+.\-]*):/.exec(v);
            if (scheme === null) continue;
            assert.match(
                scheme[1].toLowerCase(),
                /^https?$/,
                `${attr}="${v}" names a scheme this page should never emit`,
            );
        }
    }
});

let failed = 0;
for (const [name, body] of cases) {
    try {
        await body();
        await settle();
        if (loose.length > 0) {
            const first = loose[0];
            loose.length = 0;
            throw new Error(`the page threw where nothing was waiting for it: ${first.stack || first}`);
        }
        console.log(`ok   ${name}`);
    } catch (e) {
        loose.length = 0;
        failed += 1;
        console.log(`FAIL ${name}`);
        console.log(
            String(e.stack || e.message)
                .split("\n")
                .map((l) => `       ${l}`)
                .join("\n"),
        );
    }
}
console.log(`\n${cases.length - failed}/${cases.length} passed`);
process.exit(failed === 0 ? 0 : 1);
