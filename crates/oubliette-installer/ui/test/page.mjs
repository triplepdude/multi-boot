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

/** Let every promise the page has chained settle. */
export async function settle() {
    for (let i = 0; i < 200; i += 1) await new Promise((r) => setImmediate(r));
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
        setTimeout: (fn, ms) => (ms ? 0 : fn()),
        clearTimeout: () => {},
        setInterval: (fn) => polls.push(fn),
        clearInterval: () => {},
        // The progress stream. Nothing here drives an install, so it only has to exist
        // without throwing: `new EventSource(...)` runs at the top of `follow()`.
        EventSource: class {
            addEventListener() {}
            close() {}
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
        q,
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
        return { status: 404, body: { error: `nothing stubbed for ${path}` } };
    };
}
