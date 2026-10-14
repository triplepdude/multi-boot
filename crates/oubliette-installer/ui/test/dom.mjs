/* A DOM small enough to read, large enough to run the installer's page.
 *
 * The page has no build step and no framework, so the only thing standing between a
 * change to app.js and a user staring at a dead interface is a browser. This is the
 * cheapest substitute for one: enough of `document` to load the real index.html, run
 * the real app.js against a stubbed server, and then ask what is on screen.
 *
 * Deliberately not a browser. There is no layout, no CSS, no history and no network;
 * selectors go as far as descendant combinators and attribute matching, which is as
 * far as app.js goes. Anything it does not understand throws by name rather than
 * quietly matching nothing -- a selector engine that silently returns [] would make
 * every assertion below pass for the wrong reason.
 */

class ClassList {
    constructor(el) {
        this.el = el;
    }
    get set() {
        return new Set((this.el.getAttribute("class") || "").split(/\s+/).filter(Boolean));
    }
    add(...c) {
        const s = this.set;
        c.forEach((x) => s.add(x));
        this.el.setAttribute("class", [...s].join(" "));
    }
    remove(...c) {
        const s = this.set;
        c.forEach((x) => s.delete(x));
        this.el.setAttribute("class", [...s].join(" "));
    }
    toggle(c, on) {
        if (on) this.add(c);
        else this.remove(c);
    }
    contains(c) {
        return this.set.has(c);
    }
}

const kebab = (k) => k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);

export class Element {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.attrs = new Map();
        this.children = [];
        this.parent = null;
        this.listeners = new Map();
        this.ownText = "";
        this.classList = new ClassList(this);
        /* Enough of `style` to be assigned to.
         *
         * Without it, `renderProgress`'s `$("#bar-fill").style.width = ...` threw a
         * TypeError, and because the page's resume path runs inside a try whose catch
         * is empty -- a fresh server with no state being the normal case -- the throw
         * was swallowed and `renderPhases` and `follow` never ran. The test for that
         * path passed anyway, on the two assertions that happened to be satisfied
         * before the throw. A shim that is missing something the page uses makes every
         * assertion after that point vacuous, which is the whole hazard of testing
         * against a substitute. */
        this.style = {};
        const self = this;
        // `node.dataset.state = "bad"` has to reach the attribute, because the
        // stylesheet selects on `[data-state="bad"]` and a test may read it back.
        this.dataset = new Proxy(
            {},
            {
                get: (_, k) => self.attrs.get(`data-${kebab(k)}`),
                set: (_, k, v) => {
                    self.attrs.set(`data-${kebab(k)}`, String(v));
                    return true;
                },
                has: (_, k) => self.attrs.has(`data-${kebab(k)}`),
            },
        );
    }

    get className() {
        return this.getAttribute("class") || "";
    }
    set className(v) {
        this.setAttribute("class", v);
    }
    getAttribute(n) {
        const v = this.attrs.get(n);
        return v === undefined ? null : v;
    }
    setAttribute(n, v) {
        this.attrs.set(n, String(v));
    }
    removeAttribute(n) {
        this.attrs.delete(n);
    }

    // `hidden` and `disabled` are the two properties this page does everything with,
    // and both are reflected to the attribute so a selector can see them.
    get hidden() {
        return this.attrs.has("hidden");
    }
    set hidden(v) {
        if (v) this.attrs.set("hidden", "");
        else this.attrs.delete("hidden");
    }
    get disabled() {
        return this.attrs.has("disabled");
    }
    set disabled(v) {
        if (v) this.attrs.set("disabled", "");
        else this.attrs.delete("disabled");
    }

    get textContent() {
        if (this.children.length === 0) return this.ownText;
        return this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join("");
    }
    set textContent(v) {
        this.children = [];
        this.ownText = String(v);
    }
    get innerHTML() {
        return this.html || "";
    }
    set innerHTML(v) {
        // Not parsed. The only thing app.js assigns here is an inline SVG icon, and
        // nothing asks about its contents afterwards.
        this.html = String(v);
        this.children = [];
    }

    append(...nodes) {
        for (const n of nodes) {
            if (n === null || n === undefined) continue;
            if (typeof n !== "string") n.parent = this;
            this.children.push(n);
        }
    }
    appendChild(n) {
        this.append(n);
    }
    replaceChildren(...nodes) {
        this.children = [];
        this.ownText = "";
        this.append(...nodes);
    }

    addEventListener(kind, fn) {
        if (!this.listeners.has(kind)) this.listeners.set(kind, []);
        this.listeners.get(kind).push(fn);
    }
    /* What a click does in a browser, including the part this page relies on: a
     * disabled control dispatches nothing at all. "Continue" is guarded by `disabled`
     * and by nothing else, so a shim that fired anyway would be testing a page that
     * does not exist. */
    click() {
        if (this.disabled) return undefined;
        return this.fire("click");
    }
    fire(kind, ev = {}) {
        let last;
        for (const fn of this.listeners.get(kind) || []) {
            last = fn({ preventDefault() {}, stopPropagation() {}, ...ev });
        }
        return last;
    }

    querySelector(sel) {
        return descendants(this).find((e) => matches(e, sel)) || null;
    }
    querySelectorAll(sel) {
        return descendants(this).filter((e) => matches(e, sel));
    }
}

function descendants(root) {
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
}

/** One compound selector: a tag name and any mix of `#id`, `.class` and `[attr=v]`. */
function matchesOne(el, part) {
    const shape = /^([a-zA-Z][\w-]*)?((?:[#.][\w-]+|\[[^\]]+\])*)$/.exec(part);
    if (!shape) throw new Error(`this DOM does not understand the selector ${part}`);
    if (shape[1] && el.tagName !== shape[1].toUpperCase()) return false;
    for (const [, token] of (shape[2] || "").matchAll(/([#.][\w-]+|\[[^\]]+\])/g)) {
        if (token[0] === "#") {
            if (el.getAttribute("id") !== token.slice(1)) return false;
        } else if (token[0] === ".") {
            if (!el.classList.contains(token.slice(1))) return false;
        } else {
            const inner = token.slice(1, -1);
            const eq = inner.indexOf("=");
            if (eq < 0) {
                if (!el.attrs.has(inner)) return false;
            } else {
                const want = inner.slice(eq + 1).replace(/^["']|["']$/g, "");
                if (el.getAttribute(inner.slice(0, eq)) !== want) return false;
            }
        }
    }
    return true;
}

/** A comma-separated list of descendant selectors. No other combinator. */
function matches(el, sel) {
    for (const group of sel.split(",").map((s) => s.trim()).filter(Boolean)) {
        const parts = group.split(/\s+/);
        if (!matchesOne(el, parts[parts.length - 1])) continue;
        let node = el.parent;
        let i = parts.length - 2;
        let ok = true;
        while (i >= 0) {
            while (node && !matchesOne(node, parts[i])) node = node.parent;
            if (!node) {
                ok = false;
                break;
            }
            node = node.parent;
            i -= 1;
        }
        if (ok) return true;
    }
    return false;
}

/* Enough of an HTML parser for the one file it is ever pointed at: tags, quoted
 * attributes, comments and text. Not general, and it does not need to be -- the
 * caller hands it index.html from this same directory. */
export function parse(html) {
    const root = new Element("#document");
    const voids = new Set(["input", "br", "img", "meta", "link", "hr", "path", "source"]);
    let node = root;
    let i = 0;
    while (i < html.length) {
        const lt = html.indexOf("<", i);
        if (lt < 0) break;
        if (lt > i) {
            const text = html.slice(i, lt);
            if (text.trim()) node.append(text);
        }
        if (html.startsWith("<!--", lt)) {
            const end = html.indexOf("-->", lt);
            if (end < 0) break;
            i = end + 3;
            continue;
        }
        if (html.startsWith("<!", lt)) {
            i = html.indexOf(">", lt) + 1;
            continue;
        }
        const gt = html.indexOf(">", lt);
        if (gt < 0) break;
        let tag = html.slice(lt + 1, gt);
        i = gt + 1;
        if (tag.startsWith("/")) {
            if (node.parent) node = node.parent;
            continue;
        }
        const selfClosing = tag.endsWith("/");
        if (selfClosing) tag = tag.slice(0, -1);
        const space = tag.search(/\s/);
        const name = (space < 0 ? tag : tag.slice(0, space)).toLowerCase();
        const el = new Element(name);
        if (space >= 0) {
            for (const [, key, , value] of tag.slice(space).matchAll(/([\w-]+)(=("[^"]*"|'[^']*'))?/g)) {
                el.setAttribute(key, value === undefined ? "" : value.replace(/^["']|["']$/g, ""));
            }
        }
        node.append(el);
        if (!selfClosing && !voids.has(name)) node = el;
    }
    return root;
}

/** A `document` and a `window` over `html`, to be put in a script's global scope. */
export function globals(html) {
    const root = parse(html);
    const document = {
        createElement: (t) => new Element(t),
        querySelector: (s) => root.querySelector(s),
        querySelectorAll: (s) => root.querySelectorAll(s),
        getElementById: (id) => root.querySelector(`#${id}`),
        get documentElement() {
            return root.querySelector("html") || root;
        },
        get body() {
            return root.querySelector("body") || root;
        },
    };
    const window = {
        scrollTo() {},
        events: new Map(),
        addEventListener(kind, fn) {
            if (!this.events.has(kind)) this.events.set(kind, []);
            this.events.get(kind).push(fn);
        },
    };
    return { document, window, root };
}
