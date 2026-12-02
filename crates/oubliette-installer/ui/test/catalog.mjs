/* What the second step of the installer does when it looks at the catalog.
 *
 * Run by `cargo test` through src/assets.rs, and directly with
 * `node crates/oubliette-installer/ui/test/catalog.mjs`.
 *
 * The catalog is compiled into the binary and a Rust test asserts it has entries, so
 * an empty list on this screen is always a failure to read it and never a fact about
 * the machine -- which is the thing the page used to get wrong.
 */

import assert from "node:assert/strict";

import { disk, entry, open, plan, server, settle } from "./page.mjs";

const UBUNTU = entry({ id: "ubuntu-24.04", name: "Ubuntu 24.04 LTS", recipe: "casper" });
const DEBIAN = entry({ id: "debian-13", name: "Debian 13", recipe: "live-boot" });
const STICK = disk();

const cases = [];
const test = (name, body) => cases.push([name, body]);

/* Anything the page threw where nobody was waiting for it. See disks.mjs. */
const loose = [];
process.on("unhandledRejection", (e) => loose.push(e));
process.on("uncaughtException", (e) => loose.push(e));

test("the systems the server reports are the systems on screen", async () => {
    const page = await open(server([STICK], { "/api/catalog": { entries: [UBUNTU, DEBIAN] } }));
    assert.deepEqual(page.systems(), ["Ubuntu 24.04 LTS", "Debian 13"]);
    assert.deepEqual(page.families(), ["Ubuntu family", "Debian family"]);
    assert.equal(page.catalogCount(), "2 available");
    assert.equal(page.catalogStatus(), null, "a successful read should say nothing");
});

test("a failed read says so instead of showing an empty list", async () => {
    /* The bug. One failed request at load left "0 available" on screen with no
     * explanation, and -- unlike the disk list -- nothing polled or retried it, so the
     * only way out was reloading the page and nothing said to do that. */
    const page = await open(
        server([STICK], { "/api/catalog": new Error("NetworkError when attempting to fetch resource.") }),
    );
    assert.deepEqual(page.systems(), []);
    const said = page.catalogStatus();
    assert.ok(said, "a failed read said nothing at all");
    assert.equal(said.state, "bad");
    assert.match(said.text, /could not read the list of operating systems/);
    assert.notEqual(
        page.catalogCount(),
        "0 available",
        "a transport failure was reported as this build having no systems",
    );
});

test("a failed read is retried, and succeeds when the server comes back", async () => {
    // There is no button for this step, so the timer is the only way back.
    let answering = false;
    const page = await open(
        server([STICK], {
            "/api/catalog": () =>
                answering ? { entries: [UBUNTU] } : new Error("connection reset"),
        }),
    );
    assert.deepEqual(page.systems(), []);
    assert.ok(page.catalogStatus(), "the first read should have reported a failure");

    answering = true;
    await page.poll();
    assert.deepEqual(page.systems(), ["Ubuntu 24.04 LTS"], "the retry never happened");
    assert.equal(page.catalogStatus(), null, "the error stayed on screen after a good read");
    assert.equal(page.catalogCount(), "1 available");
});

test("a read that worked is not retried", async () => {
    // The catalog is in the binary and cannot change, so re-reading it every three
    // seconds would be a request an hour to learn nothing.
    let reads = 0;
    const page = await open(
        server([STICK], {
            "/api/catalog": () => {
                reads += 1;
                return { entries: [UBUNTU] };
            },
        }),
    );
    assert.equal(reads, 1);
    await page.poll();
    await page.poll();
    assert.equal(reads, 1, `the catalog was re-read ${reads} times after succeeding once`);
});

test("a 200 that is not a list of systems is a failure rather than an empty list", async () => {
    // `cat.entries || []` turned `{}`, `null` and `{"error": ...}` into "0 available".
    for (const body of [{}, null, { error: "catalog signature check failed" }]) {
        const page = await open(server([STICK], { "/api/catalog": { status: 200, body } }));
        const said = page.catalogStatus();
        assert.ok(said, `a 200 carrying ${JSON.stringify(body)} was accepted as a catalog`);
        assert.equal(said.state, "bad");
        assert.notEqual(page.catalogCount(), "0 available");
    }
});

test("a 403 from a stale token is reported, not shown as an empty build", async () => {
    const page = await open(
        server([STICK], { "/api/catalog": { status: 403, body: { error: "bad or missing token" } } }),
    );
    assert.match(page.catalogStatus().text, /bad or missing token/);
});

test("the filter counts only what it matched, and keeps what is picked", async () => {
    const page = await open(server([STICK], { "/api/catalog": { entries: [UBUNTU, DEBIAN] } }));
    page.q("#catalog .os").fire("click");
    assert.equal(page.q('[data-panel="systems"] [data-next]').disabled, false);

    page.q("#catalog-filter").value = "debian";
    page.q("#catalog-filter").fire("input");
    assert.equal(page.catalogCount(), "1 of 2 match");
    // The picked one stays visible even though the filter excludes it: losing sight of
    // something already chosen is worse than a longer list.
    assert.deepEqual(page.systems().sort(), ["Debian 13", "Ubuntu 24.04 LTS"]);
});

test("an entry whose recipe this page has never heard of is still shown", async () => {
    /* FAMILIES is a fixed list in app.js and BootRecipe is an enum in Rust. Before the
     * last family became a catch-all, a recipe added to the enum and not to the list
     * matched no group: the entry was counted in "1 available" and rendered under no
     * heading at all -- offered and unreachable at the same time. */
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [entry({ recipe: "something-new", name: "Future OS" })] },
        }),
    );
    assert.equal(page.catalogCount(), "1 available");
    assert.deepEqual(
        page.systems(),
        ["Future OS"],
        "an entry counted as available was rendered nowhere",
    );
    assert.deepEqual(page.families(), ["Not recognized"]);
});

test("a known recipe does not fall into the catch-all", async () => {
    // The catch-all must not swallow entries that have a heading of their own.
    const page = await open(server([STICK], { "/api/catalog": { entries: [UBUNTU, DEBIAN] } }));
    assert.deepEqual(page.families(), ["Ubuntu family", "Debian family"]);
});

test("a family the menu writes no persistence entry for is picked without encryption", async () => {
    /* The planner refuses a container for an archiso or chainloaded image, because the
     * menu never writes an entry that could open it. The page used to default every
     * pick to shared encryption, so picking Arch showed that refusal at once; the
     * server now says per entry whether persistence is possible, and the default
     * follows it. An entry without the field -- an older server -- keeps the old
     * default, which is what the second half checks. */
    for (const [over, expected] of [
        [{ id: "arch", name: "Arch Linux", recipe: "archiso", supportsPersistence: false }, "none"],
        [{ id: "fedora-43", name: "Fedora 43", recipe: "dracut", supportsPersistence: true }, "shared"],
        [{ id: "ubuntu-24.04", name: "Ubuntu 24.04 LTS", recipe: "casper" }, "shared"],
    ]) {
        let posted = null;
        const page = await open(
            server([STICK], {
                "/api/catalog": { entries: [entry(over)] },
                "/api/plan": (_p, opts) => {
                    posted = JSON.parse(opts.body);
                    return plan();
                },
            }),
        );
        page.q("#disks .opt").fire("click");
        await page.click('[data-panel="disk"] [data-next]');
        page.q("#catalog .os").fire("click");
        await page.click('[data-panel="systems"] [data-next]');
        await settle();
        assert.ok(posted, `${over.name}: nothing was planned`);
        assert.equal(posted.selections.length, 1, `${over.name}: one selection expected`);
        assert.deepEqual(posted.selections[0].source, { catalog: over.id });
        assert.equal(posted.selections[0].encryption, expected, `${over.name} should default to ${expected}`);
    }
});

test("an image that cannot keep persistence is offered no encryption to choose", async () => {
    /* Tails' own kernel parameters switch persistence off, and archiso and chainloaded
     * images have no persistence entry: the server refuses a container for any of them.
     * The encryption step still offered "Its own" and "Shared" for them, and choosing
     * one got that refusal in the plan. They are disabled now, with the reason in the
     * row; an image that can keep persistence keeps all three. */
    for (const [over, offered] of [
        [{ id: "tails", name: "Tails", recipe: "live-boot", supportsPersistence: false }, ["None"]],
        [{ id: "fedora-43", name: "Fedora 43", recipe: "dracut", supportsPersistence: true }, ["Its own", "Shared", "None"]],
    ]) {
        const page = await open(
            server([STICK], { "/api/catalog": { entries: [entry(over)] }, "/api/plan": () => plan() }),
        );
        page.q("#disks .opt").fire("click");
        await page.click('[data-panel="disk"] [data-next]');
        page.q("#catalog .os").fire("click");
        await page.click('[data-panel="systems"] [data-next]');
        await settle();
        const buttons = page.qa("#encryption-rows .seg button");
        assert.equal(buttons.length, 3, `${over.name}: three encryption buttons expected`);
        const enabled = buttons.filter((b) => !b.disabled).map((b) => b.textContent);
        assert.deepEqual(enabled, offered, `${over.name} offered ${enabled}`);
        if (over.supportsPersistence === false) {
            const sub = page.q("#encryption-rows .sub").textContent;
            assert.ok(sub.includes("cannot keep any"), `${over.name}: no reason given: ${sub}`);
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
