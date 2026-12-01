/* What the first step of the installer does when it looks at the disks.
 *
 * Run by `cargo test` through src/assets.rs, and directly with
 * `node crates/oubliette-installer/ui/test/disks.mjs`.
 *
 * The list is the one screen where being wrong is expensive in both directions: a
 * disk that should not be offered, and a disk that is there but not shown. Until
 * these existed the page had no behavioral test at all -- only cross-checks that its
 * ids and class names matched the markup, which say nothing about what it does.
 */

import assert from "node:assert/strict";

import { disk, open, server, settle } from "./page.mjs";

const STICK = disk({ path: "/dev/sdb", name: "sdb", model: "SanDisk Ultra" });
const INTERNAL = disk({
    path: "/dev/nvme0n1",
    name: "nvme0n1",
    model: "Samsung 990",
    bytes: 1024 ** 4,
    removable: false,
});
const LIVE = disk({
    path: "/dev/sda",
    name: "sda",
    model: "Kingston DT",
    blocked: "this is the disk the installer itself booted from",
});

const cases = [];
const test = (name, body) => cases.push([name, body]);

/* Anything the page threw where nobody was waiting for it.
 *
 * `main()` is started by app.js itself and awaited by nothing, so an exception out of
 * it is a detached rejection: it cannot reach a case's own try/catch. Collected here
 * and charged to whichever case was running, because the alternative is what this
 * suite did before -- node printing a stack trace and exiting, with the remaining
 * cases never run and nothing saying which one broke. */
const loose = [];
process.on("unhandledRejection", (e) => loose.push(e));
process.on("uncaughtException", (e) => loose.push(e));

test("the disks the server reports are the disks on screen", async () => {
    const page = await open(server([STICK, INTERNAL, LIVE]));
    assert.deepEqual(
        page.rows().map((r) => r.title),
        ["/dev/sdb — SanDisk Ultra", "/dev/nvme0n1 — Samsung 990", "/dev/sda — Kingston DT"],
    );
    assert.equal(page.sayingNoDisks(), false);
});

test("a disk the server blocked cannot be picked, and says why", async () => {
    const page = await open(server([STICK, LIVE]));
    const live = page.rows().find((r) => r.title.includes("Kingston"));
    assert.equal(live.blocked, true);
    assert.equal(live.why, "this is the disk the installer itself booted from");
    // Both ways in: a click, and the keyboard path for a row with tabindex -1.
    live.node.fire("click");
    live.node.fire("keydown", { key: "Enter" });
    assert.equal(page.canContinue(), false, "a blocked disk must not arm Continue");
});

test("refreshing picks up a stick that was plugged in after the page loaded", async () => {
    // The array the stub reads on every request, so this is a real hot-plug as far
    // as the page can tell.
    const attached = [INTERNAL];
    const page = await open(server(attached));
    assert.deepEqual(page.rows().map((r) => r.title), ["/dev/nvme0n1 — Samsung 990"]);

    attached.unshift(STICK);
    await page.click("#refresh-disks");
    assert.deepEqual(
        page.rows().map((r) => r.title),
        ["/dev/sdb — SanDisk Ultra", "/dev/nvme0n1 — Samsung 990"],
        "the Refresh button did not re-read the disk list",
    );
});

test("refreshing drops a stick that was pulled out", async () => {
    const attached = [STICK, INTERNAL];
    const page = await open(server(attached));
    page.rows()[0].node.fire("click");
    assert.equal(page.canContinue(), true);

    attached.shift();
    await page.click("#refresh-disks");
    assert.deepEqual(page.rows().map((r) => r.title), ["/dev/nvme0n1 — Samsung 990"]);
    assert.equal(page.canContinue(), false, "the disk that went away stayed selected");
});

test("refreshing drops a stick whose name now belongs to another disk", async () => {
    /* Pull a stick and plug in another, and the newcomer can be handed the kernel name
     * the first one gave up. The selection is held by path, so it used to survive the
     * swap: the row showed the newcomer, marked chosen, while the review and the size
     * sent with the install still described the stick that left. Each way a disk at
     * the same path can stop being the one that was picked is tried on its own. */
    const swaps = [
        ["another size", { bytes: 2 * 1024 ** 4 }],
        ["another model", { model: "Kingston DT" }],
        ["blocked since", { blocked: "in use: something is mounted from it at /media/x" }],
    ];
    for (const [what, change] of swaps) {
        const attached = [STICK, INTERNAL];
        const page = await open(server(attached));
        page.rows()[0].node.fire("click");
        assert.equal(page.canContinue(), true, `${what}: the stick could not be picked`);

        attached[0] = disk({ ...STICK, ...change });
        await page.click("#refresh-disks");
        assert.equal(page.canContinue(), false, `${what}: the selection outlived the swap`);
        assert.equal(
            page.rows().some((r) => r.chosen),
            false,
            `${what}: the newcomer's row is shown as chosen`,
        );
    }

    // And a refresh that finds the same disk keeps it.
    const page = await open(server([STICK, INTERNAL]));
    page.rows()[0].node.fire("click");
    await page.click("#refresh-disks");
    assert.equal(page.canContinue(), true, "an unchanged disk was dropped by a refresh");
});

test("a refresh that worked says so, so the button is visibly doing something", async () => {
    // With nothing to show, a refresh that succeeded and found no change looked
    // exactly like a button that was never wired up -- which is how this was
    // reported.
    const page = await open(server([STICK, INTERNAL]));
    await page.click("#refresh-disks");
    const said = page.diskStatus();
    assert.ok(said, "a successful refresh left nothing on screen to show it had run");
    assert.equal(said.state, "good");
    assert.match(said.text, /2 disks/);
});

test("a refresh that failed keeps the list it already had", async () => {
    /* The bug this exists for. A single dropped request set the list to [], which
     * unpicked the chosen disk, disabled Continue, and put "No disks found. Plug one
     * in" on screen -- a server fault reported as missing hardware. The three-second
     * poll meant it needed no click at all, and after a server restart the page's
     * token is stale, every request is a 403, and that state is permanent. */
    let answering = true;
    const page = await open(
        server([STICK, INTERNAL], {
            "/api/disks": () =>
                answering ? [STICK, INTERNAL] : new Error("NetworkError when attempting to fetch resource."),
        }),
    );
    page.rows()[0].node.fire("click");
    assert.equal(page.canContinue(), true);

    answering = false;
    await page.click("#refresh-disks");

    assert.deepEqual(
        page.rows().map((r) => r.title),
        ["/dev/sdb — SanDisk Ultra", "/dev/nvme0n1 — Samsung 990"],
        "a failed read emptied a list that had been read successfully",
    );
    assert.equal(page.canContinue(), true, "a failed read unpicked the chosen disk");
    assert.equal(page.sayingNoDisks(), false, "a failed read claimed the machine has no disks");
    const said = page.diskStatus();
    assert.ok(said, "a failed read said nothing at all");
    assert.equal(said.state, "bad");
    assert.match(said.text, /could not read the disk list/);
});

test("a 403 from a stale token is reported as a failure, not as an empty machine", async () => {
    // What a restarted installer looks like to a page that is still open: the server
    // minted a new token and the page is still sending the old one.
    const page = await open(
        server([], { "/api/disks": { status: 403, body: { error: "bad or missing token" } } }),
    );
    assert.equal(page.sayingNoDisks(), false);
    const said = page.diskStatus();
    assert.equal(said.state, "bad");
    assert.match(said.text, /bad or missing token/);
});

test("'No disks found' is only said once a list has actually been read", async () => {
    const page = await open(server([]));
    assert.equal(page.sayingNoDisks(), true, "an empty machine should say so");
    assert.equal(page.diskStatus().state, "good");
    assert.match(page.diskStatus().text, /0 disks/);
});

test("a 200 that is not a list is a failure rather than a crash", async () => {
    // `for (const d of null)` throws out of loadDisks, which left the Refresh button
    // disabled with no way to get it back.
    const page = await open(server([], { "/api/disks": { status: 200, body: null } }));
    assert.equal(page.diskStatus().state, "bad");
    assert.equal(page.q("#refresh-disks").disabled, false, "Refresh was left disabled for good");
});

test("a slow reply cannot land on top of a newer one", async () => {
    /* The poll runs every three seconds and the button pokes the same function, so
     * two reads overlap as soon as one takes longer than the gap -- which a dying USB
     * stick makes routine, because sysfs reads for it block. The older reply then
     * arrived last and won, putting a disk back in the list after it was gone.
     *
     * Both reads come from the poll rather than the button, because the button is
     * disabled for as long as a read is in flight and so cannot start the second
     * one -- which is the point of disabling it. */
    let answer = null;
    const page = await open(
        server([STICK, INTERNAL], {
            "/api/disks": () => (answer === null ? [STICK, INTERNAL] : answer()),
        }),
    );
    assert.deepEqual(page.rows().length, 2);

    // A read that will not answer yet.
    let release;
    answer = () => new Promise((resolve) => { release = () => resolve([STICK, INTERNAL]); });
    const stale = page.startPoll();
    await settle();
    assert.ok(release, "the slow read never started");

    // A second read that answers at once, with the stick gone.
    answer = () => [INTERNAL];
    await page.poll();
    assert.deepEqual(page.rows().map((r) => r.title), ["/dev/nvme0n1 — Samsung 990"]);

    // Now the first one answers, still believing the stick is there.
    release();
    await stale;
    await settle();
    assert.deepEqual(
        page.rows().map((r) => r.title),
        ["/dev/nvme0n1 — Samsung 990"],
        "a stale reply put a disk back after a newer read had dropped it",
    );
});

test("the list refreshes on its own, as the page tells the user it does", async () => {
    // index.html says "the list refreshes on its own". The timer that makes that true
    // is installed after two awaited requests, so an exception in either used to take
    // it with them.
    const attached = [INTERNAL];
    const page = await open(server(attached));
    assert.equal(page.polling(), true, "nothing installed the periodic refresh");
    attached.unshift(STICK);
    await page.poll();
    assert.equal(page.rows().length, 2, "the periodic refresh did not re-read the list");
});

test("the periodic refresh still runs when the install state cannot be read", async () => {
    const attached = [INTERNAL];
    const page = await open(
        server(attached, { "/api/state": new Error("connection reset") }),
    );
    assert.equal(page.polling(), true);
    attached.unshift(STICK);
    await page.poll();
    assert.equal(page.rows().length, 2);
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
