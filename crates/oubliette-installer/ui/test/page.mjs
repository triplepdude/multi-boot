/* Load the real page against a stubbed server, and hand back a handle to it.
 *
 * Each call gets its own global scope, because app.js is a classic script that calls
 * `main()` on its last line: there is no way to load it without starting it, so a
 * shared scope would leave every case running against whatever the previous one left
 * behind.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { globals } from "./dom.mjs";

const UI = dirname(fileURLToPath(import.meta.url)).replace(/\/test$/, "");

const HTML = readFileSync(join(UI, "index.html"), "utf8");
const SCRIPT = readFileSync(join(UI, "app.js"), "utf8");

/* Timers the page has set, honoring clearTimeout.
 *
 * The page debounces its re-plan behind a setTimeout, so a harness that dropped
 * delayed callbacks never reached the passphrase step at all -- renderPassphrases
 * returns early without a plan, and every walk through the flow found no inputs.
 * Written that way first, and the walk is what caught it.
 *
 * Drained by `settle` rather than on a clock, so a test is deterministic: the delay
 * only ever means "after the current burst of work", which is what a debounce is for.
 */
let nextTimer = 0;
const timers = new Map();

export function setTimer(fn, ms) {
    if (!ms) {
        fn();
        return 0;
    }
    nextTimer += 1;
    timers.set(nextTimer, fn);
    return nextTimer;
}

export function clearTimer(id) {
    timers.delete(id);
}

/** Let every promise the page has chained settle, and run the timers it set. */
export async function settle() {
    for (let round = 0; round < 40; round += 1) {
        for (let i = 0; i < 10; i += 1) await new Promise((r) => setImmediate(r));
        if (timers.size === 0) continue;
        const due = [...timers.values()];
        timers.clear();
        for (const fn of due) fn();
    }
}

/**
 * Open the page.
 *
 * `reply` is called for each request the page makes and returns what the server says:
 * a plain value is sent as a 200 with that value as JSON, `{ status, body }` sets the
 * code, and an `Error` is thrown at `fetch` the way a dropped connection is.
 */
export async function open(reply) {
    const { document, window, root } = globals(HTML.replace("__OUBLIETTE_TOKEN__", "test-token"));

    const asked = [];
    const streams = [];
    const opened = [];
    // The browser's clock as the page sees it through performance.now(). Starts at
    // zero and moves only when a test moves it, so an assertion on the bar's text does
    // not depend on how long the test took -- and so a test can put the browser's clock
    // and the server's stamps in deliberate disagreement, which is the case the
    // estimate has to survive.
    const clock = { now: 0 };
    // The three-second poll is captured rather than started: a test that wants it
    // calls `poll()`, so nothing happens behind an assertion's back.
    const polls = [];

    const scope = {
        document,
        window,
        navigator: { onLine: true },
        console,
        Date,
        Math,
        JSON,
        Set,
        Map,
        Array,
        Object,
        Number,
        String,
        Boolean,
        Error,
        Promise,
        encodeURIComponent,
        setTimeout: setTimer,
        clearTimeout: clearTimer,
        performance: { now: () => clock.now },
        setInterval: (fn) => polls.push(fn),
        clearInterval: () => {},
        // The progress stream. Recorded rather than ignored: opening it is the last
        // thing the resume path does, so "did follow() run" is the only observable
        // difference between a resume that completed and one that threw part way and
        // was swallowed by the page's own empty catch.
        // The instance is kept, not just its URL: the page assigns `onmessage` and
        // everything the install panel shows while running arrives through it, so a
        // stub that only recorded the URL left the whole progress-and-error handler
        // untested. `page.send()` below is what drives it.
        // `readyState` and the three constants are what the page's error handler
        // reads to tell a dropped connection the browser will retry from one it has
        // given up on; `failStream` below sets them the way a browser would.
        EventSource: class {
            static CONNECTING = 0;
            static OPEN = 1;
            static CLOSED = 2;
            constructor(url) {
                streams.push(url);
                this.onmessage = null;
                this.onopen = null;
                this.onerror = null;
                this.readyState = 0;
                opened.push(this);
            }
            addEventListener() {}
            close() {
                this.closed = true;
                this.readyState = 2;
            }
        },
        async fetch(path, opts) {
            asked.push({ path, method: opts.method, body: opts.body, headers: opts.headers });
            const said = await reply(path, opts);
            if (said instanceof Error) throw said;
            const shaped = said && said.status !== undefined ? said : { status: 200, body: said };
            return {
                ok: shaped.status >= 200 && shaped.status < 300,
                status: shaped.status,
                text: async () =>
                    typeof shaped.body === "string" ? shaped.body : JSON.stringify(shaped.body ?? null),
            };
        },
    };
    scope.globalThis = scope;
    vm.createContext(scope);
    vm.runInContext(SCRIPT, scope, { filename: "app.js" });
    await settle();

    const q = (sel) => document.querySelector(sel);
    return {
        document,
        window,
        root,
        scope,
        asked,
        /** URLs the page opened a progress stream on, in order. */
        streams,
        /** Deliver one progress event, as the server's stream would.
         *
         * Returns false when the page has no stream open, so a test cannot quietly
         * assert on a handler that never ran.
         */
        async send(event) {
            const stream = opened[opened.length - 1];
            if (!stream || typeof stream.onmessage !== "function") return false;
            stream.onmessage({ data: JSON.stringify(event) });
            await settle();
            return true;
        },
        /** The browser reconnected the progress stream, which is what `onopen` sees;
         * the server then replays the whole log, which a test does with `send`.
         *
         * Returns false when the page has no stream open, for the same reason `send`
         * does.
         */
        async reopenStream() {
            const stream = opened[opened.length - 1];
            if (!stream || typeof stream.onopen !== "function") return false;
            stream.readyState = 1;
            stream.onopen({});
            await settle();
            return true;
        },
        /** The progress stream failed, as `onerror` sees it.
         *
         * With `closed` false the browser is still retrying (`readyState` CONNECTING);
         * with it true the browser has given up (`readyState` CLOSED), which it does for
         * a fatal answer rather than a dropped connection. Returns false when the page
         * has no stream open or set no error handler, so a test cannot pass on a
         * handler that was never written.
         */
        async failStream({ closed = false } = {}) {
            const stream = opened[opened.length - 1];
            if (!stream || typeof stream.onerror !== "function") return false;
            stream.readyState = closed ? 2 : 0;
            stream.onerror({});
            await settle();
            return true;
        },
        /** The browser's clock, in milliseconds, as performance.now() reports it. */
        clock,
        /** The phase pills and their state, as `renderPhases` left them. */
        phases: () =>
            document.querySelectorAll("#phases .phase").map((p) => ({
                label: p.textContent,
                state: p.dataset.state,
            })),
        q,
        /** Every node matching `sel`, in document order. */
        qa: (sel) => document.querySelectorAll(sel),
        /** Run the periodic refresh once, as the browser's timer would. */
        async poll() {
            for (const fn of polls) await fn();
            await settle();
        },
        /** Start the periodic refresh without waiting for it, for overlap tests. */
        startPoll() {
            return Promise.all(polls.map((fn) => fn()));
        },
        /** Whether the periodic refresh was ever installed. */
        polling: () => polls.length > 0,
        /** Click something and let whatever it started finish. */
        async click(sel) {
            const node = q(sel);
            if (!node) throw new Error(`no element matches ${sel}`);
            await node.click();
            await settle();
        },
        /** The disk rows as shown, in order. */
        rows: () =>
            document.querySelectorAll("#disks .opt").map((row) => ({
                title: row.querySelector(".title").textContent,
                why: row.querySelector(".why")?.textContent ?? null,
                whys: row.querySelectorAll(".why").map((w) => w.textContent),
                chosen: row.getAttribute("aria-checked") === "true",
                blocked: row.getAttribute("aria-disabled") === "true",
                node: row,
            })),
        /** The one-line status under the catalog, or null when it is hidden. */
        catalogStatus: () => {
            const node = q("#catalog-status");
            return node.hidden ? null : { state: node.dataset.state, text: node.textContent };
        },
        /** The "N available" / "N of M match" line beside the catalog filter. */
        catalogCount: () => q("#catalog-count").textContent,
        /** The operating systems on screen, by heading. */
        families: () =>
            document.querySelectorAll("#catalog .family").map((h) => h.textContent),
        /** The operating systems on screen, by name. */
        systems: () =>
            document.querySelectorAll("#catalog .os .name").map((n) => n.textContent),
        /** The one-line status under the disk list, or null when it is hidden. */
        diskStatus: () => {
            const node = q("#disks-status");
            return node.hidden ? null : { state: node.dataset.state, text: node.textContent };
        },
        /** Whether "No disks found. Plug one in" is on screen. */
        sayingNoDisks: () => !q("#disks-empty").hidden,
        canContinue: () => !q('[data-panel="disk"] [data-next]').disabled,
        /** Which panel is on screen. */
        step: () =>
            (document.querySelectorAll(".panel").find((p) => !p.hidden) || {}).dataset?.panel ??
            null,
        /** Type into an input and fire its handler, as a person would. */
        type(sel, value) {
            const node = q(sel);
            if (!node) throw new Error(`no element matches ${sel}`);
            node.value = value;
            node.fire("input", { target: node });
            return node;
        },
        /** The passphrase inputs, in the order the plan lists the containers. */
        passphraseInputs: () => document.querySelectorAll("#passphrase-rows input"),
        /**
         * Every element on the page, for assertions about the whole tree rather than
         * about one selector -- "nothing anywhere was built as raw HTML" needs to look
         * at all of it, including nodes a passing test would never name.
         */
        everyNode: () => {
            const out = [];
            const walk = (e) => {
                for (const c of e.children) {
                    if (typeof c === "string") continue;
                    out.push(c);
                    walk(c);
                }
            };
            walk(root);
            return out;
        },
        /** Text of an element, whitespace collapsed; null when it is hidden. */
        shown(sel) {
            const node = q(sel);
            if (!node || node.hidden) return null;
            return node.textContent.replace(/\s+/g, " ").trim();
        },
    };
}

/**
 * A plan as `/api/plan` returns one.
 *
 * The server owns every number here -- app.js deliberately does no arithmetic about
 * sizes or slots -- so a test supplies them rather than computing them.
 */
export function plan(over = {}) {
    return {
        device: "/dev/sdb",
        deviceBytes: 64 * 1024 ** 3,
        requiredBytes: 20 * 1024 ** 3,
        downloads: [],
        containerFor: [{ image: "ubuntu-24.04.iso", container: "work" }],
        containers: [
            {
                name: "work",
                bytes: 8 * 1024 ** 3,
                role: "normal",
                slot: 0,
                explanation: "the one you use",
            },
        ],
        slotsUsed: 1,
        slotsAvailable: 8,
        ...over,
    };
}

/** A catalog entry as `/api/catalog` reports one. */
export function entry(over = {}) {
    return {
        id: "ubuntu-24.04",
        name: "Ubuntu 24.04 LTS",
        description: "The one most guides assume",
        recipe: "casper",
        bytes: 6 * 1024 ** 3,
        released: "2024-04",
        tags: ["general"],
        digestNote: "from the vendor's SHA256SUMS",
        digestStrength: "strong",
        ...over,
    };
}

/** A disk as `/api/disks` reports one. */
export function disk(over = {}) {
    return {
        path: "/dev/sdb",
        name: "sdb",
        bytes: 64 * 1024 ** 3,
        model: "SanDisk Ultra",
        removable: true,
        rotational: false,
        blocked: null,
        caution: null,
        ...over,
    };
}

/**
 * The usual server: a fixed disk list, an empty catalog, an idle install.
 *
 * `disks` is read on every request rather than captured, so a test can change what
 * is attached between refreshes by mutating the array it passed.
 */
export function server(disks, over = {}) {
    return (path, opts) => {
        if (over[path] !== undefined) {
            return typeof over[path] === "function" ? over[path](path, opts) : over[path];
        }
        if (path === "/api/disks") return disks;
        if (path === "/api/catalog") return { entries: [] };
        if (path === "/api/state") return { phase: "idle", events: [] };
        if (path === "/api/plan") return plan();
        return { status: 404, body: { error: `nothing stubbed for ${path}` } };
    };
}
