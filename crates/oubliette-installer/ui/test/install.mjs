/* The walk from a chosen disk to the install, and what happens when it is refused.
 *
 * Run by `cargo test` through src/assets.rs, and directly with
 * `node crates/oubliette-installer/ui/test/install.mjs`.
 *
 * This is the one screen where being wrong is irreversible, so what is checked here is
 * the point of no return: what the page posts, that it posts it only once the device
 * has been retyped, and that a refusal before anything is written leaves a way back.
 *
 * Two things here are deliberately NOT asserted, because they cannot be seen from
 * outside the page, and a test that pretended otherwise would be the kind this
 * repository keeps finding:
 *
 *   - That `confirmDevice` is the text the user typed rather than a copy of the device
 *     the page is already sending. Both produce the same bytes -- the button is only
 *     enabled when they match -- so no assertion here can tell them apart. What makes
 *     the retype mean anything is the server checking it independently, and that is
 *     asserted where it is checkable:
 *     `an_install_whose_confirmation_does_not_match_is_refused_before_anything_else`
 *     in src/job.rs, which had no test at all until this suite went looking.
 *   - That the passphrases are dropped after a successful install. `state` is a
 *     top-level const in a classic script, so it is not reachable from here, and there
 *     is no second path that posts -- the install panel has no way forward and its way
 *     back is only offered when the install never started. It is defense in depth
 *     against a future path, not behavior.
 */

import assert from "node:assert/strict";

import { disk, entry, open, plan, server, settle } from "./page.mjs";

const STICK = disk({ path: "/dev/sdb", model: "SanDisk Ultra" });
const UBUNTU = entry();

const DURESS_PLAN = plan({
    containers: [
        { name: "work", bytes: 8 * 1024 ** 3, role: "normal", slot: 0, explanation: "the one you use" },
        { name: "decoy", bytes: 4 * 1024 ** 3, role: "decoy", slot: 3, explanation: "what a search finds" },
        { name: "duress", bytes: 1 * 1024 ** 3, role: "duress", slot: 5, explanation: "opens under coercion" },
    ],
    slotsUsed: 3,
});

const cases = []
const test = (name, body) => cases.push([name, body])

const loose = []
process.on("unhandledRejection", (e) => loose.push(e))
process.on("uncaughtException", (e) => loose.push(e))

/** Walk from the disk step to the review step, filling in whatever is required. */
async function walkToReview(page, { plan: thePlan } = {}) {
    page.q("#disks .opt").fire("click");
    await page.click('[data-panel="disk"] [data-next]');
    page.q("#catalog .os").fire("click");
    await page.click('[data-panel="systems"] [data-next]');
    await page.click('[data-panel="encryption"] [data-next]');
    await settle();
    const names = (thePlan || plan()).containers.map((c) => c.name);
    const inputs = page.passphraseInputs();
    assert.equal(
        inputs.length,
        names.length,
        `expected a passphrase box per container, got ${inputs.length} for ${names}`,
    );
    inputs.forEach((input, i) => {
        input.value = `passphrase for ${names[i]} ok`;
        input.fire("input", { target: input });
    });
    await page.click('[data-panel="passphrases"] [data-next]');
    await settle();
    assert.equal(page.step(), "review", "the walk did not reach the review step");
}

test("the install is not offered until the device has been retyped", async () => {
    const page = await open(server([STICK], { "/api/catalog": { entries: [UBUNTU] } }));
    await walkToReview(page);

    assert.equal(page.q("#go").disabled, true, "the install was armed before confirmation");
    page.type("#confirm-device", "/dev/sda");
    assert.equal(page.q("#go").disabled, true, "the wrong device armed the install");
    page.type("#confirm-device", " /dev/sdb ");
    assert.equal(page.q("#go").disabled, false, "the right device did not arm the install");

    // A disabled button dispatches nothing, which is the only thing standing between
    // a mistyped device and a formatted disk.
    page.type("#confirm-device", "");
    assert.equal(page.q("#go").disabled, true);
});

test("what the page posts is what the server is told to erase", async () => {
    let posted = null;
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/install": (_p, opts) => {
                posted = JSON.parse(opts.body);
                return {};
            },
        }),
    );
    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");

    assert.ok(posted, "nothing was posted");
    assert.equal(posted.device, "/dev/sdb");
    assert.equal(posted.confirmDevice, "/dev/sdb", "the confirmation must travel with the request");
    // And the size the page showed for it, which src/job.rs compares with the disk
    // now at that path: a stick unplugged during the passphrase step frees its kernel
    // name for whatever is plugged in next, and this figure is how the server tells
    // the newcomer apart. Zero is the server's "no size sent", which skips the check.
    assert.equal(
        posted.deviceBytes,
        STICK.bytes,
        "the page must send the size it showed for the disk, or the server cannot tell a swapped disk",
    );
    // src/job.rs looks each passphrase up by container name, so the keys are the
    // contract: get them wrong and every install is refused for a missing passphrase.
    assert.deepEqual(Object.keys(posted.passphrases), ["work"]);
    assert.equal(page.step(), "install");
});

test("a passphrase goes to the container it was typed under", async () => {
    /* Three boxes, three containers, one of them the duress one. A row-to-container
     * mismatch here is the worst bug this page can have: the passphrase you believe
     * opens the real volume opens the decoy, and you find out when you need it. */
    let posted = null;
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/plan": DURESS_PLAN,
            "/api/install": (_p, opts) => {
                posted = JSON.parse(opts.body);
                return {};
            },
        }),
    );
    await walkToReview(page, { plan: DURESS_PLAN });
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");

    assert.deepEqual(posted.passphrases, {
        work: "passphrase for work ok",
        decoy: "passphrase for decoy ok",
        duress: "passphrase for duress ok",
    });
});

test("two containers cannot be given the same passphrase", async () => {
    /* The server refuses this, and the reason is the whole point of the vault: probing
     * returns the lowest matching slot, so a duress passphrase equal to the real one
     * silently opens the real volume instead -- under coercion, which is the one
     * moment it must not. Caught here while the fields are still on screen rather
     * than after the confirmation, and until now nothing asserted that it was. */
    const page = await open(
        server([STICK], { "/api/catalog": { entries: [UBUNTU] }, "/api/plan": DURESS_PLAN }),
    );
    page.q("#disks .opt").fire("click");
    await page.click('[data-panel="disk"] [data-next]');
    page.q("#catalog .os").fire("click");
    await page.click('[data-panel="systems"] [data-next]');
    await page.click('[data-panel="encryption"] [data-next]');
    await settle();

    const inputs = page.passphraseInputs();
    assert.equal(inputs.length, 3);
    const type = (i, value) => {
        inputs[i].value = value;
        inputs[i].fire("input", { target: inputs[i] });
    };

    // One still empty: blocked, and it says which.
    type(0, "a passphrase for work");
    type(1, "a passphrase for decoy");
    assert.equal(page.q('[data-panel="passphrases"] [data-next]').disabled, true);
    assert.match(page.shown("#passphrase-error"), /still needed: duress/);

    // All three filled, two the same: blocked, and it says which two and why.
    type(2, "a passphrase for work");
    assert.equal(
        page.q('[data-panel="passphrases"] [data-next]').disabled,
        true,
        "a duress passphrase equal to the real one was allowed through",
    );
    const said = page.shown("#passphrase-error");
    assert.match(said, /work and duress have the same passphrase/);
    assert.match(said, /silently open the other's volume/);

    // Made distinct: allowed.
    type(2, "a different passphrase for duress");
    assert.equal(page.q('[data-panel="passphrases"] [data-next]').disabled, false);
    assert.equal(page.shown("#passphrase-error"), null);
});

test("a passphrase the boot prompt could not type is refused on the page, with the reason", async () => {
    /* The server refuses it too (oubliette_cli::passphrase::check, through src/job.rs),
     * but the page is where the field is still on screen. The boot prompt reads the
     * console under whatever keymap the initramfs loaded -- often the kernel's US map,
     * since nothing on the stick loads another -- so a passphrase with a character
     * outside ASCII seals a container the prompt may never be able to open, and the
     * helper is deliberately silent about why. The rule is stated above the fields,
     * which is asserted too: a refusal with no rule in sight is a puzzle, not help. */
    const page = await open(server([STICK], { "/api/catalog": { entries: [UBUNTU] } }));
    page.q("#disks .opt").fire("click");
    await page.click('[data-panel="disk"] [data-next]');
    page.q("#catalog .os").fire("click");
    await page.click('[data-panel="systems"] [data-next]');
    await page.click('[data-panel="encryption"] [data-next]');
    await settle();

    const stated = page.shown('[data-panel="passphrases"] header');
    assert.match(stated, /Letters, digits, space and ASCII punctuation only/);
    assert.match(stated, /US layout/);

    const inputs = page.passphraseInputs();
    assert.equal(inputs.length, 1);
    const type = (value) => {
        inputs[0].value = value;
        inputs[0].fire("input", { target: inputs[0] });
    };
    for (const odd of ["caf\u00e9 au lait", "pa\tss", "na\u00efve", "\u{1F600} face"]) {
        type(odd);
        assert.equal(
            page.q('[data-panel="passphrases"] [data-next]').disabled,
            true,
            `${JSON.stringify(odd)} was allowed through`,
        );
        const said = page.shown("#passphrase-error");
        assert.match(said, /^work: /, `${JSON.stringify(odd)}: the refusal should name the container`);
        assert.match(said, /only letters, digits, space and ASCII punctuation/);
        assert.match(said, /US keymap/);
    }

    // Every printable ASCII character at once: allowed.
    type("correct horse battery staple! #$%^&*()_+-=[]{};':\",./<>?~`|\\");
    assert.equal(page.q('[data-panel="passphrases"] [data-next]').disabled, false);
    assert.equal(page.shown("#passphrase-error"), null);
});

test("the stick the installer booted from is offered once it is free, with the cost", async () => {
    /* The one-stick install. Normally that disk is blocked outright -- the installer is
     * reading its own filesystem off it. After the menu's "copy to RAM first" entry the
     * medium is in RAM and the stick is mounted nowhere, so writing it is safe, and it
     * is the only way to provision a stick when you have exactly one.
     *
     * The server decides whether it is free; the page's job is to show what it costs
     * and to say, in the request, that it was shown. */
    const FREED = disk({
        path: "/dev/sda",
        model: "Kingston DT",
        caution:
            "this is the disk the installer booted from. It is running from memory, so " +
            "writing this disk is safe -- but it overwrites the installer itself, and an " +
            "install that fails part way leaves you with neither an installer nor a " +
            "finished stick. With a second stick you could try again.",
    });
    let posted = null;
    const page = await open(
        server([FREED], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/plan": plan({ device: "/dev/sda" }),
            "/api/install": (_p, opts) => {
                posted = JSON.parse(opts.body);
                return {};
            },
        }),
    );

    const row = page.rows()[0];
    assert.equal(row.blocked, false, "a freed medium must be selectable");
    assert.ok(
        row.whys.some((w) => w.includes("overwrites the installer itself")),
        `the cost must be on the row: ${JSON.stringify(row.whys)}`,
    );

    row.node.fire("click");
    await page.click('[data-panel="disk"] [data-next]');
    page.q("#catalog .os").fire("click");
    await page.click('[data-panel="systems"] [data-next]');
    await page.click('[data-panel="encryption"] [data-next]');
    await settle();
    page.passphraseInputs().forEach((input) => {
        input.value = "a passphrase for work ok";
        input.fire("input", { target: input });
    });
    await page.click('[data-panel="passphrases"] [data-next]');
    await settle();
    page.type("#confirm-device", "/dev/sda");
    await page.click("#go");

    assert.ok(posted, "nothing was posted");
    assert.equal(
        posted.overwriteInstaller,
        true,
        "the request must say the cost was shown; the server refuses without it",
    );
});

test("an ordinary target does not claim the installer is being overwritten", async () => {
    // The acknowledgement is an answer to something the user was shown, so it must not
    // ride along on every install.
    let posted = null;
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/install": (_p, opts) => {
                posted = JSON.parse(opts.body);
                return {};
            },
        }),
    );
    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");
    assert.equal(posted.overwriteInstaller, false);
});

test("a refusal before anything is written leaves a way back", async () => {
    /* The bug. src/job.rs ends several of its refusals with "Nothing was written.
     * Start again." -- the stick replugged, something mounted from it, an install
     * already running -- and this panel had no navigation at all, so there was no way
     * to start again. Reloading the page was the only exit, and it discards every
     * selection and every passphrase typed. */
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/install": {
                status: 400,
                body: {
                    error:
                        "/dev/sdb is not the disk that was confirmed any more: it was 64 GiB of " +
                        "SanDisk Ultra, and is now 32 GiB of Kingston DT. Nothing was written. " +
                        "Start again.",
                },
            },
        }),
    );
    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");

    assert.equal(page.step(), "install");
    assert.match(page.shown("#install-error"), /Nothing was written\. Start again\./);
    assert.equal(page.shown("#install-title"), "Could not start");
    assert.ok(page.shown("#install-back"), "a refused install left no way back");

    await page.click("#install-back");
    assert.equal(page.step(), "review", "the way back did not go back");
    assert.equal(page.shown("#install-error"), null, "the stale error followed the user back");
    assert.equal(page.shown("#install-back"), null);
    assert.equal(page.shown("#install-title"), "Installing");
});

test("going back keeps the passphrases, so a second attempt is one retype away", async () => {
    let attempts = 0;
    let posted = null;
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/install": (_p, opts) => {
                attempts += 1;
                if (attempts === 1) return { status: 400, body: { error: "an install is already running" } };
                posted = JSON.parse(opts.body);
                return {};
            },
        }),
    );
    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");
    await page.click("#install-back");

    // Retyping is required again: renderReview clears the box, deliberately.
    assert.equal(page.q("#go").disabled, true, "the second attempt was armed without retyping");
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");
    assert.equal(attempts, 2);
    assert.deepEqual(
        Object.keys(posted.passphrases),
        ["work"],
        "the passphrases were lost on the way back, so the walk had to be redone",
    );
});

test("a second install starts under the subtitle the page ships, not the last outcome's", async () => {
    /* The bug. The error arm rewrites the subtitle -- "Nothing was written to the
     * disk." -- and the back button unhid it and reset the title but left that text in
     * place, so the next install, started from the same page, ran under a sentence
     * saying the disk was untouched for the whole of a fill that was writing it. The
     * expected text is read off the page before anything happens rather than typed
     * here, so this stays tied to what index.html actually ships. */
    const page = await open(
        server([STICK], { "/api/catalog": { entries: [UBUNTU] }, "/api/install": {} }),
    );
    const shipped = page.shown("#install-sub");
    assert.match(shipped, /Leave the stick plugged in/, "index.html no longer ships the expected subtitle");

    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");
    assert.ok(
        await page.send({ t: "error", wrote: false, text: "/dev/sdb is not attached any more" }),
    );
    assert.equal(page.shown("#install-sub"), "Nothing was written to the disk.");

    await page.click("#install-back");
    assert.equal(page.step(), "passphrases");
    for (const input of page.passphraseInputs()) {
        input.value = "a passphrase for work, again";
        input.fire("input", { target: input });
    }
    await page.click('[data-panel="passphrases"] [data-next]');
    await settle();
    assert.equal(page.step(), "review");
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");

    assert.equal(page.step(), "install");
    assert.equal(page.shown("#install-title"), "Installing");
    assert.equal(
        page.shown("#install-sub"),
        shipped,
        "the next install ran under the previous outcome's subtitle",
    );
    assert.equal(page.shown("#install-error"), null, "the previous outcome's error followed into the next install");
});

/* A fill reporting once every ten seconds at a steady 100 MiB/s, as the server's
 * progress events carry it: bytes done and the job's own clock in `at_ms`. */
const FILL_TOTAL = 16 * 1024 ** 3;
const FILL = [0, 1, 2, 3, 4].map((i) => ({
    t: "progress",
    what: "random-fill",
    done: (i + 1) * 1024 ** 3,
    total: FILL_TOTAL,
    at_ms: i * 10_000,
}));
const PROVISIONING = { t: "phase", phase: "provisioning" };

/** Start an install and hand back the page with its stream open. */
async function startInstall(over = {}) {
    const page = await open(
        server([STICK], { "/api/catalog": { entries: [UBUNTU] }, "/api/install": {}, ...over }),
    );
    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");
    return page;
}

/** Deliver events as the server would, with the browser's clock following `at_ms`. */
async function stream(page, events) {
    for (const e of events) {
        if (e.at_ms !== undefined) page.clock.now = e.at_ms;
        assert.ok(await page.send(e), "the page has no stream open, so nothing was delivered");
    }
}

test("the time left is measured in the server's clock, so a reconnect replay does not inflate it", async () => {
    /* The bug. The rate was bytes moved over performance.now() since the first sample
     * -- the moment this page saw it. EventSource reconnects by itself, the server
     * replays the whole log to every new reader, and the phase event at the front of
     * that replay clears the bar's state; so the first replayed sample became the
     * baseline at the time of the replay, and the next real sample divided an hour of
     * bytes by a few seconds. Here the browser's clock and the server's stamps are
     * driven apart on purpose: the replay lands in a burst five seconds after the
     * drop, as it does in a browser. */
    const uninterrupted = await startInstall();
    await stream(uninterrupted, [PROVISIONING, ...FILL]);
    const expected = uninterrupted.q("#bar-note").textContent;
    assert.match(
        expected,
        /about .* left/,
        `no estimate on the uninterrupted stream, so there is nothing to compare: ${expected}`,
    );

    const reconnected = await startInstall();
    await stream(reconnected, [PROVISIONING, ...FILL.slice(0, 4)]);
    // The connection drops at 35 s and comes back at 35.5 s; the server replays the
    // whole log in a burst, one event a millisecond.
    reconnected.clock.now = 35_500;
    assert.ok(await reconnected.reopenStream(), "the page had no stream to reopen");
    for (const e of [PROVISIONING, ...FILL.slice(0, 4)]) {
        reconnected.clock.now += 1;
        assert.ok(await reconnected.send(e));
    }
    // Then the next real sample, on time.
    await stream(reconnected, [FILL[4]]);
    assert.equal(
        reconnected.q("#bar-note").textContent,
        expected,
        "the estimate after a reconnect replay differs from the uninterrupted one",
    );
});

test("the time left after a reload matches what an uninterrupted page shows", async () => {
    /* The same defect on the other path. A reloaded page redraws the last progress
     * sample from /api/state -- in a fresh page, at the browser's own time -- and then
     * opens the stream, which replays everything. With the browser's clock as the
     * baseline the estimate was then computed over the seconds since the reload. */
    const uninterrupted = await startInstall();
    await stream(uninterrupted, [PROVISIONING, ...FILL]);
    const expected = uninterrupted.q("#bar-note").textContent;
    assert.match(expected, /about .* left/);

    const reloaded = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": {
                phase: "provisioning",
                events: [PROVISIONING, ...FILL.slice(0, 4)],
            },
        }),
    );
    assert.equal(reloaded.step(), "install");
    assert.equal(reloaded.streams.length, 1, "the resumed page did not open the stream");
    // The reload happened 36 s into the run; the replay is a burst, then the real sample.
    reloaded.clock.now = 36_000;
    for (const e of [PROVISIONING, ...FILL.slice(0, 4)]) {
        reloaded.clock.now += 1;
        assert.ok(await reloaded.send(e));
    }
    await stream(reloaded, [FILL[4]]);
    assert.equal(
        reloaded.q("#bar-note").textContent,
        expected,
        "the estimate after a reload differs from the uninterrupted one",
    );
});

test("a progress event with no stamp shows the bytes and promises no time", async () => {
    // The two clocks cannot be mixed: a sample without the server's stamp gets no
    // estimate rather than one computed against a different clock.
    const page = await startInstall();
    await stream(page, [PROVISIONING, ...FILL.slice(0, 2)]);
    const unstamped = { t: "progress", what: "random-fill", done: 8 * 1024 ** 3, total: FILL_TOTAL };
    page.clock.now = 60_000;
    assert.ok(await page.send(unstamped));
    const note = page.q("#bar-note").textContent;
    assert.match(note, /8\.0 GiB of 16\.0 GiB/);
    assert.ok(!/left/.test(note), `an estimate was made from a sample with no stamp: ${note}`);
});

test("a lost connection to the installer is said in the subtitle, and unsaid when it is back", async () => {
    /* The bug. EventSource retries on its own after an error, forever and silently, and
     * the stream had no error handler: a server that died or was restarted left the
     * page saying "Installing" over a bar that never moved. On the kiosk image that is
     * the only screen, so there was nothing to tell the operator that nobody was
     * listening any more. */
    const page = await startInstall();
    await stream(page, [PROVISIONING, FILL[0]]);
    const before = page.shown("#install-sub");
    assert.match(before, /Leave the stick plugged in/);

    assert.ok(
        await page.failStream(),
        "the page set no error handler on the stream, so a dead installer is never noticed",
    );
    const lost = page.shown("#install-sub");
    assert.match(lost, /connection to the installer was lost/i, `the subtitle did not say so: ${lost}`);
    assert.match(lost, /reconnect/i, `the subtitle did not say what happens next: ${lost}`);
    // The page knows it cannot see the install, not what became of it.
    assert.equal(page.shown("#install-title"), "Installing", "the title claimed to know the install's fate");
    assert.deepEqual(
        page.phases().filter((p) => p.state === "current").map((p) => p.label),
        ["Encrypting"],
        "the phase display was touched by a connection failure",
    );
    assert.equal(page.shown("#install-error"), null, "a connection failure was shown as an install error");

    assert.ok(await page.reopenStream());
    assert.equal(
        page.shown("#install-sub"),
        before,
        "the subtitle kept saying the connection was lost after it came back",
    );
});

test("a connection the browser has given up on asks for a reload", async () => {
    // EventSource stops retrying for good on some answers -- a non-200, a wrong content
    // type -- and nothing in the page would ever reconnect on its own after that.
    const page = await startInstall();
    assert.ok(await page.failStream({ closed: true }));
    const sub = page.shown("#install-sub");
    assert.match(sub, /lost/i);
    assert.match(sub, /reload/i, `a connection nothing will retry must ask for a reload: ${sub}`);
});

test("delivering an event to a page with no stream open reports that it did not", async () => {
    /* `page.send` is how every test of the install panel's running state drives the
     * handler, and a stub that reported success with nothing listening would let such a
     * test assert on a handler that never ran -- passing green while checking nothing,
     * which is the failure mode this repository keeps finding. So the guard is the
     * thing under test here. */
    const page = await open(server([STICK], { "/api/catalog": { entries: [UBUNTU] } }));
    assert.equal(page.step(), "disk", "no install has been started");
    assert.equal(
        await page.send({ t: "log", text: "nobody is listening" }),
        false,
        "send() claimed to have delivered an event with no stream open",
    );
});

test("a refusal that arrives on the stream says the disk was not touched", async () => {
    /* The bug. Five of the refusals in src/job.rs happen before anything is written and
     * every one of them ends by saying so -- but they are raised inside the install
     * thread, so they arrive as an `error` event on the progress stream rather than as
     * a failed POST. This handler then printed that text and, directly underneath it,
     * "The disk is likely to be partly provisioned." for every failure without
     * exception. Two adjacent sentences contradicting each other about the one fact
     * these messages exist to convey, on the screen where being wrong costs a disk. */
    const page = await open(
        server([STICK], { "/api/catalog": { entries: [UBUNTU] }, "/api/install": {} }),
    );
    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");

    const delivered = await page.send({
        t: "error",
        wrote: false,
        text:
            "the images need 6.0 GiB of staging space but /var/lib/oubliette has 2.1 GiB " +
            "free. Nothing was written to the disk.",
    });
    assert.ok(delivered, "the page never opened a stream, so nothing was tested");

    assert.match(page.shown("#install-error"), /Nothing was written to the disk\./);
    assert.equal(page.shown("#install-title"), "Stopped");
    assert.equal(
        page.shown("#install-sub"),
        "Nothing was written to the disk.",
        "the panel still claims the disk may be part provisioned",
    );
    assert.ok(
        page.shown("#install-back"),
        "a refusal that wrote nothing left no way to start again",
    );

    /* And it goes back to the passphrases, not the summary: the POST succeeded, so
     * app.js cleared them, and the review panel would be offering a plan whose secrets
     * are gone. */
    await page.click("#install-back");
    assert.equal(page.step(), "passphrases");
});

test("a failure after the disk is written says so, and offers no way back", async () => {
    // The other side of the same flag. Offering to go back here would be offering to
    // walk away from a half-formatted stick as though nothing had happened.
    const page = await open(
        server([STICK], { "/api/catalog": { entries: [UBUNTU] }, "/api/install": {} }),
    );
    await walkToReview(page);
    page.type("#confirm-device", "/dev/sdb");
    await page.click("#go");

    assert.ok(
        await page.send({
            t: "error",
            wrote: true,
            text: "writing random bytes to the persistence partition failed: input/output error",
        }),
    );
    assert.match(page.shown("#install-sub"), /likely to be partly provisioned/);
    assert.equal(
        page.shown("#install-back"),
        null,
        "a part-written disk was offered a way back",
    );
});

test("a failure during the install offers no way back", async () => {
    /* The distinction the button rests on. A refusal means nothing was written; a
     * failure part way through means the disk is part written, and offering to go back
     * and start again there would be offering to walk away from a half-formatted stick
     * as though it were fine. */
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": {
                phase: "failed",
                error: "writing random bytes to the persistence partition failed: input/output error",
                events: [{ t: "log", text: "creating partitions" }],
            },
        }),
    );
    assert.equal(page.step(), "install", "a failed install should resume on the install step");
    assert.match(page.shown("#install-error"), /input\/output error/);
    assert.equal(
        page.shown("#install-back"),
        null,
        "a part-written disk was offered a way back as though nothing had happened",
    );
});

test("a page resumed onto a refusal that wrote nothing can start again", async () => {
    /* The bug. The live error path offers the way back for `wrote: false`, because the
     * server gives its latch back for exactly that case. The resume path showed
     * "Stopped" and the log and offered nothing, so a reload after such a refusal --
     * the kiosk's compositor restarting, a tab closed by mistake -- left the operator
     * on a dead panel with a stick the server was ready to write.
     *
     * The target is the first step and not the passphrases: after a reload nothing of
     * the walk survives, so the passphrase step would be an empty list and the review
     * a plan with no disk to confirm. */
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": {
                phase: "failed",
                wrote: false,
                error: "/dev/sdb is not attached any more",
                events: [
                    { t: "log", text: "examining the images" },
                    { t: "error", wrote: false, text: "/dev/sdb is not attached any more" },
                ],
            },
        }),
    );
    assert.equal(page.step(), "install");
    assert.equal(page.shown("#install-title"), "Stopped");
    assert.match(page.shown("#install-sub"), /Nothing was written to the disk/);
    assert.ok(
        page.shown("#install-back"),
        "a resumed refusal that wrote nothing offered no way to start again",
    );

    await page.click("#install-back");
    assert.equal(
        page.step(),
        "disk",
        "the way back from a reloaded page must be the first step: nothing of the walk survives a reload",
    );
    assert.equal(page.shown("#install-error"), null);
    assert.equal(page.polling(), true, "the disk step reached from a resume must still refresh its list");
    // And the walk works from there: the disk list was read at load.
    assert.ok(page.rows().length > 0, "no disks to choose from after the way back");
});

test("a page resumed onto a failure after the disk was written offers no way back", async () => {
    // The other value of the same flag. Offering to start again here would be offering
    // to walk away from a half-formatted stick as though nothing had happened.
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": {
                phase: "failed",
                wrote: true,
                error: "writing random bytes to the persistence partition failed: input/output error",
                events: [{ t: "log", text: "creating partitions" }],
            },
        }),
    );
    assert.equal(page.shown("#install-title"), "Stopped");
    assert.match(page.shown("#install-sub"), /likely to be partly provisioned/);
    assert.equal(
        page.shown("#install-back"),
        null,
        "a part-written disk was offered a way back after a reload",
    );
});

test("a page resumed onto a finished install stops telling the reader to wait", async () => {
    /* index.html's subtitle is "Leave the stick plugged in. This takes a while -- most
     * of it is filling the encrypted region with random bytes." That is right while an
     * install runs and wrong the moment one ends. The live path replaces it on both
     * outcomes; the resume path set only the title, so a page reloaded onto a finished
     * install read "Finished" directly above an instruction to keep waiting -- to
     * someone who had just reconnected to find out whether they still had to. */
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": {
                phase: "done",
                events: [{ t: "log", text: "copying images" }],
            },
        }),
    );
    assert.equal(page.step(), "install");
    assert.equal(page.shown("#install-title"), "Finished");
    assert.equal(page.shown("#install-sub"), "The stick is ready.");
});

test("a page resumed onto a failed install says so in the subtitle too", async () => {
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": {
                phase: "failed",
                error: "the disk went away",
                events: [{ t: "log", text: "creating partitions" }],
            },
        }),
    );
    assert.equal(page.shown("#install-title"), "Stopped");
    const sub = page.shown("#install-sub");
    assert.ok(sub, "the subtitle must not be left hidden on a resumed failure");
    assert.ok(
        !/takes a while/.test(sub),
        `a stopped install must not still promise a wait: ${sub}`,
    );
    assert.match(page.shown("#install-error"), /the disk went away/);
});

test("an install already in flight is resumed rather than offered again", async () => {
    /* This test used to pass for the wrong reason, which is worth recording because it
     * is the hazard of every substitute: `renderProgress` assigns to
     * `$("#bar-fill").style.width`, the DOM shim had no `style`, and the TypeError was
     * swallowed by the page's own empty catch -- legitimate there, since a fresh server
     * with no state is the normal case. So `renderPhases` and `follow` never ran, and
     * the two assertions below them happened to be satisfied before the throw.
     *
     * The shim has `style` now, and the assertions reach past where it threw: the
     * phase pills and the opened progress stream are the observable end of the resume
     * path, so a throw anywhere in it shows up here rather than being swallowed. */
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": {
                phase: "provisioning",
                events: [
                    { t: "log", text: "creating partitions" },
                    { t: "progress", what: "filling", done: 1, total: 10 },
                ],
            },
        }),
    );
    assert.equal(page.step(), "install");
    assert.equal(page.shown("#install-back"), null);
    assert.match(page.q("#log").textContent, /creating partitions/);

    // renderPhases ran, and marks the phase the server reported as the current one.
    const phases = page.phases();
    assert.ok(phases.length > 0, "renderPhases never ran, so nothing reached past the bar");
    const current = phases.filter((p) => p.state === "current").map((p) => p.label);
    assert.deepEqual(current, ["Encrypting"], `phase pills: ${JSON.stringify(phases)}`);
    assert.deepEqual(
        phases.filter((p) => p.state === "done").map((p) => p.label),
        ["Downloading"],
        "the phases before the current one should be done",
    );

    // follow() ran, so the page is watching the install rather than sitting on a
    // snapshot. The token goes in the query string because EventSource allows no
    // headers -- that is the one call that cannot carry X-Oubliette-Token.
    assert.equal(page.streams.length, 1, "the progress stream was never opened");
    assert.match(page.streams[0], /^\/api\/progress\?token=test-token$/);
});

test("a finished install does not reopen the progress stream", async () => {
    // EventSource reconnects on its own whenever a connection ends, including the clean
    // end after an install finishes, and the server replays the whole log to each new
    // reader. Resuming onto a done install must not start that.
    const page = await open(
        server([STICK], {
            "/api/catalog": { entries: [UBUNTU] },
            "/api/state": { phase: "done", events: [{ t: "log", text: "finished" }] },
        }),
    );
    assert.equal(page.step(), "install");
    assert.equal(page.shown("#install-title"), "Finished");
    assert.ok(page.shown("#done-card"), "a finished install should show the done card");
    assert.equal(page.streams.length, 0, "a finished install reopened the progress stream");
});

let failed = 0
for (const [name, body] of cases) {
    try {
        await body()
        await settle()
        if (loose.length > 0) {
            const first = loose[0]
            loose.length = 0
            throw new Error(`the page threw where nothing was waiting for it: ${first.stack || first}`)
        }
        console.log(`ok   ${name}`)
    } catch (e) {
        loose.length = 0
        failed += 1
        console.log(`FAIL ${name}`)
        console.log(String(e.stack || e.message).split("\n").map((l) => `       ${l}`).join("\n"))
    }
}
console.log(`\n${cases.length - failed}/${cases.length} passed`)
process.exit(failed === 0 ? 0 : 1)
