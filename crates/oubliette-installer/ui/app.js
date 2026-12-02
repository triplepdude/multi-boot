/* oubliette installer, front end.
 *
 * Plain ES modules-free script, no build step, no framework. The whole UI is one
 * state object and a render pass per step; the server holds the authority on every
 * decision that matters, so this file is deliberately free of its own arithmetic
 * about sizes or slots — it posts the selection and shows what the planner says.
 *
 * Every /api/ call carries the per-run token from <html data-token>: in a header,
 * except for the progress stream, where EventSource allows no headers and it goes in
 * the query string. See the header comment in src/http.rs for why.
 */
"use strict";

const TOKEN = document.documentElement.dataset.token || "";
const GIB = 1024 * 1024 * 1024;

const STEPS = ["disk", "systems", "encryption", "passphrases", "review", "install"];

const state = {
  step: "disk",
  disks: [],
  /* Whether a disk list has ever been read successfully. Distinguishes "this machine
   * has no disks attached" from "nothing has answered yet", which the page used to
   * show with the same sentence. */
  disksRead: false,
  disk: null,
  catalog: [],
  /* Whether the operating system list has ever been read. Distinguishes "this build
   * ships no systems", which cannot happen, from "nothing has answered yet". */
  catalogRead: false,
  /* Tags whose buttons are pressed. Empty means no tag filter at all. */
  tags: new Set(),
  /* Selections keyed by a stable id: "cat:<id>" or "local:<path>". */
  picked: new Map(),
  local: new Map(),
  includeDuress: false,
  decoyGib: 4,
  sharedGib: 8,
  vaultSlots: 8,
  plan: null,
  passphrases: new Map(),
};

/* ------------------------------------------------------------------ transport */

async function api(path, body) {
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined
      ? { "X-Oubliette-Token": TOKEN }
      : { "X-Oubliette-Token": TOKEN, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { /* not JSON */ }
  if (!res.ok) {
    throw new Error((data && data.error) || text || `request failed (${res.status})`);
  }
  return data;
}

/* ------------------------------------------------------------------- helpers */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function bytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n, i = 0;
  while (v >= 1024 && i + 1 < units.length) { v /= 1024; i += 1; }
  return i === 0 ? `${n} B` : `${v.toFixed(1)} ${units[i]}`;
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "html") node.innerHTML = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c);
  }
  return node;
}

const ICONS = {
  removable: '<svg viewBox="0 0 24 24"><path d="M6 2h8l4 4v16H6zm8 1.5V7h3.5z"/></svg>',
  fixed: '<svg viewBox="0 0 24 24"><path d="M3 5h18v6H3zm0 8h18v6H3zm3 2v2h2v-2z"/></svg>',
  blocked: '<svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 100 20 10 10 0 000-20zm0 3a7 7 0 015.3 11.6L7.4 6.7A7 7 0 0112 5zM6.7 7.4l9.9 9.9A7 7 0 016.7 7.4z"/></svg>',
};

/* ------------------------------------------------------------------ navigation */

function go(step) {
  state.step = step;
  $$(".panel").forEach((p) => { p.hidden = p.dataset.panel !== step; });
  const at = STEPS.indexOf(step);
  $$("#steps li").forEach((li) => {
    const i = STEPS.indexOf(li.dataset.step);
    li.dataset.state = i < at ? "done" : i === at ? "current" : "todo";
  });
  if (step === "encryption") renderEncryption();
  if (step === "passphrases") renderPassphrases();
  if (step === "review") renderReview();
  window.scrollTo(0, 0);
  const main = document.querySelector("main");
  if (main) main.scrollTop = 0;
}

$$("[data-next]").forEach((b) => b.addEventListener("click", () => go(b.dataset.next)));
$$("[data-back]").forEach((b) => b.addEventListener("click", () => go(b.dataset.back)));

function nextButton(panel) {
  return document.querySelector(`[data-panel="${panel}"] [data-next], [data-panel="${panel}"] #go`);
}

/* ----------------------------------------------------------------------- disks */

/* Refreshes in flight, so a slow reply cannot land on top of a newer one.
 *
 * The list is polled every three seconds and the button pokes the same function, so
 * two reads overlap whenever one takes longer than the gap -- which a dying USB stick
 * makes routine, because sysfs reads for it block. The older reply then arrived last
 * and won, putting a disk back in the list after it was gone. */
let diskSeq = 0;

async function loadDisks() {
  const seq = ++diskSeq;
  const button = $("#refresh-disks");
  button.disabled = true;
  let disks = null;
  let failure = null;
  try {
    const got = await api("/api/disks");
    // A 200 carrying something other than a list is not a disk list. Treated as a
    // failure rather than iterated, because `for (const d of null)` throws out of
    // this function and leaves the button disabled forever.
    if (Array.isArray(got)) disks = got;
    else failure = "the installer answered with something that is not a disk list";
  } catch (e) {
    failure = e.message;
  }
  if (seq !== diskSeq) return;
  button.disabled = false;

  const status = $("#disks-status");
  if (failure !== null) {
    /* The previous list is kept. Emptying it on a failed read was worse than
     * useless: a single dropped request wiped every disk, silently unpicked the one
     * the user had chosen, disabled Continue, and left "No disks found. Plug one in"
     * on screen -- a server fault reported as missing hardware. Once the server has
     * restarted and minted a new token the page's own token is stale, every request
     * is a 403, and that read never succeeds again, so the wrong message was also
     * the permanent one. */
    status.hidden = false;
    status.dataset.state = "bad";
    status.textContent = `could not read the disk list: ${failure}`;
    renderDisks();
    return;
  }

  state.disks = disks;
  state.disksRead = true;
  /* A disk that went away cannot stay selected, and nor can one whose name now belongs
   * to another disk: pull a stick and plug in another, and the newcomer can be given
   * the name the first one gave up. The row showed the newcomer, marked as chosen,
   * while the selection -- and the review, and the size sent with the install --
   * still described the stick that left. Nor a disk that has since been blocked,
   * which could not have been picked had it been blocked when it was clicked. Only
   * ever decided from a list that was actually read. */
  if (state.disk) {
    const now = state.disks.find((d) => d.path === state.disk.path);
    if (!now || now.bytes !== state.disk.bytes || now.model !== state.disk.model || now.blocked) {
      state.disk = null;
    }
  }
  /* Said out loud on success too, so the button is visibly doing something. With
   * nothing to show, a refresh that worked and found no change was indistinguishable
   * from a button that was never wired up. */
  status.hidden = false;
  status.dataset.state = "good";
  status.textContent = `checked at ${clock()} — ${
    state.disks.length === 1 ? "1 disk" : `${state.disks.length} disks`
  } attached`;
  renderDisks();
}

/* Local wall-clock time, to the second. A live image usually has no working clock, so
 * this is only ever read as "did that number change when I pressed the button". */
function clock() {
  return new Date().toTimeString().slice(0, 8);
}

function renderDisks() {
  const list = $("#disks");
  list.replaceChildren();
  /* "No disks found" is a claim about the machine, so it is only made once a list
   * has actually been read. Before that -- and after a read that failed -- it would
   * be describing a request that never arrived. */
  $("#disks-empty").hidden = !state.disksRead || state.disks.length > 0;

  for (const d of state.disks) {
    const chosen = state.disk && state.disk.path === d.path;
    const icon = d.blocked ? ICONS.blocked : d.removable ? ICONS.removable : ICONS.fixed;
    const row = el("div", {
      class: "opt",
      role: "radio",
      tabindex: d.blocked ? -1 : 0,
      "aria-checked": chosen ? "true" : "false",
      "aria-disabled": d.blocked ? "true" : "false",
      onclick: () => { if (!d.blocked) { state.disk = d; renderDisks(); } },
      onkeydown: (ev) => {
        if ((ev.key === "Enter" || ev.key === " ") && !d.blocked) {
          ev.preventDefault();
          state.disk = d;
          renderDisks();
        }
      },
    },
      el("div", { class: "icon", html: icon }),
      el("div", { class: "body" },
        el("div", { class: "title", text: `${d.path} — ${d.model}` }),
        d.blocked
          ? el("div", { class: "why", text: d.blocked })
          : el("div", { class: "sub", text: d.removable ? "removable" : "fixed disk" }),
        /* A disk that may be written and costs something to write. There is exactly
         * one: the stick this installer booted from, after the menu's "copy to RAM
         * first" entry released it. It is selectable -- that is what makes one stick
         * enough -- and what it costs goes on the row rather than behind a dialog,
         * because the choice is made here. */
        d.caution ? el("div", { class: "why", text: d.caution }) : null),
      !d.blocked && d.removable ? el("span", { class: "tag", text: "USB" }) : null,
      el("div", { class: "size", text: bytes(d.bytes) }));
    list.append(row);
  }
  nextButton("disk").disabled = !state.disk;
}

$("#refresh-disks").addEventListener("click", loadDisks);

/* ------------------------------------------------------------------- catalog */

/* The operating system list.
 *
 * Read once at startup, with no poll and no button behind it, so a single failed
 * request used to mean a permanently empty list -- with `0 available` as the only
 * thing on screen and no way to retry but reloading the page, which nothing said to
 * do. The catalog is compiled into the binary and `the_builtin_catalog_parses_and_is_
 * not_empty` asserts it has entries, so an empty list here is always a failure to read
 * it and never a fact about the machine: saying "0 available" was never true.
 *
 * Now a failure says what went wrong and leaves the flag clear, and the same timer
 * that polls the disks retries this until it succeeds once. */
async function loadCatalog() {
  const status = $("#catalog-status");
  let entries = null;
  let failure = null;
  try {
    const cat = await api("/api/catalog");
    // `{}` or a null body would leave `entries` undefined and render an empty list as
    // though the server had said there were none.
    if (cat && Array.isArray(cat.entries)) entries = cat.entries;
    else failure = "the installer answered with something that is not a list of systems";
  } catch (e) {
    failure = e.message;
  }

  if (failure !== null) {
    status.hidden = false;
    status.dataset.state = "bad";
    status.textContent = `could not read the list of operating systems: ${failure}. \
Retrying. You can still use an image you already have, below.`;
    renderCatalog();
    return;
  }

  status.hidden = true;
  state.catalog = entries;
  state.catalogRead = true;
  renderCatalog();
}

/* The families, in the order they are shown, with the name a person would use for
 * the group rather than the initramfs generator's. The grouping is not decoration:
 * which family an image belongs to is the thing that decides whether it can be booted
 * from a file at all, so it is the honest way to divide a list this long. */
const FAMILIES = [
  ["casper", "Ubuntu family"],
  ["live-boot", "Debian family"],
  ["dracut", "Fedora family"],
  ["archiso", "Arch family"],
  ["efi-chainload", "Chainloaded"],
  ["unknown", "Not recognized"],
];

/* Which heading an entry belongs under.
 *
 * The last family is a catch-all, so an entry whose recipe this file has never heard of
 * lands under "Not recognized" rather than nowhere. It used to land nowhere: the loop
 * matched `os.recipe === recipe` against a fixed list, so a recipe added to
 * oubliette-manifest and not here was counted in "N available" and rendered under no
 * heading -- offered and unreachable at once. `the_page_knows_every_family_the_catalog_
 * can_use` now fails when that happens, and this is what the page does meanwhile.
 */
const CATCH_ALL = FAMILIES[FAMILIES.length - 1][0];
const KNOWN_FAMILIES = new Set(FAMILIES.map(([r]) => r));

function inFamily(os, recipe) {
  if (os.recipe === recipe) return true;
  return recipe === CATCH_ALL && !KNOWN_FAMILIES.has(os.recipe);
}

function familyLabel(recipe) {
  const hit = FAMILIES.find(([r]) => r === recipe);
  return hit ? hit[1] : recipe;
}

/* Tag buttons, in the order they are shown. Only the tags actually present in the
 * catalog get a button, so this is an ordering and a spelling rather than a list of
 * what exists -- oubliette-catalog's KNOWN_TAGS is that, and a test keeps the two
 * from drifting. */
const TAGS = [
  ["desktop", "Desktop"],
  ["server", "Server"],
  ["security", "Security"],
  ["forensics", "Forensics"],
  ["rescue", "Rescue"],
  ["privacy", "Privacy"],
  ["lightweight", "Lightweight"],
  ["creative", "Creative"],
  ["science", "Science"],
  ["education", "Education"],
  ["gaming", "Gaming"],
  ["no-systemd", "No systemd"],
  ["libre", "Libre"],
];

function tagLabel(tag) {
  const hit = TAGS.find(([t]) => t === tag);
  return hit ? hit[1] : tag;
}

/* Matching is on the words a person would type, which includes the family name they
 * can see on the heading above the card and the tags on its buttons. The tag buttons
 * are an OR and the typed words are an AND: pressing Security and Rescue asks for
 * either, while typing two words asks for both. */
function matchesFilter(os, needle) {
  const tags = os.tags || [];
  if (state.tags.size > 0 && !tags.some((t) => state.tags.has(t))) return false;
  if (!needle) return true;
  const haystack = [os.name, os.description, familyLabel(os.recipe), os.recipe]
    .concat(tags.map(tagLabel), tags)
    .join(" ")
    .toLowerCase();
  return needle.split(/\s+/).every((word) => haystack.includes(word));
}

function renderTags() {
  const host = $("#catalog-tags");
  host.replaceChildren();
  const counts = new Map();
  for (const os of state.catalog) {
    for (const tag of os.tags || []) counts.set(tag, (counts.get(tag) || 0) + 1);
  }
  for (const [tag] of TAGS) {
    const n = counts.get(tag);
    if (!n) continue;
    const on = state.tags.has(tag);
    host.append(el("button", {
      type: "button",
      class: "chip",
      "aria-pressed": on ? "true" : "false",
      onclick: () => {
        if (on) state.tags.delete(tag); else state.tags.add(tag);
        renderCatalog();
      },
    }, `${tagLabel(tag)} ${n}`));
  }
}

function osCard(key, name, desc, meta, note, strength, onclick) {
  const on = state.picked.has(key);
  return el("button", {
    type: "button",
    class: "os",
    "aria-pressed": on ? "true" : "false",
    onclick,
  },
    el("div", { class: "name", text: name }),
    el("div", { class: "desc", text: desc }),
    el("div", { class: "meta", text: meta }),
    /* Shown rather than kept in a comment in the catalog file: how hard the check on
     * an image is cannot be worked out by the person choosing it. A weaker check is a
     * caution; one that is merely different -- a signature instead of a checksum
     * file -- is a remark, and coloring it like a warning would mislead. */
    note
      ? el("div", { class: strength === "weaker" ? "caution" : "remark", text: note })
      : null);
}

function renderCatalog() {
  renderTags();
  const host = $("#catalog");
  host.replaceChildren();

  const needle = ($("#catalog-filter")?.value || "").trim().toLowerCase();
  let shown = 0;
  let kept = 0;

  for (const [recipe, label] of FAMILIES) {
    /* A selection stays on screen even when the filter would hide it. Losing sight
     * of something already chosen, with no way to tell it is still chosen, is worse
     * than a slightly longer list. */
    const group = state.catalog.filter(
      (os) => inFamily(os, recipe)
        && (matchesFilter(os, needle) || state.picked.has(`cat:${os.id}`)),
    );
    if (group.length === 0) continue;

    const grid = el("div", { class: "grid" });
    for (const os of group) {
      const key = `cat:${os.id}`;
      grid.append(osCard(
        key,
        os.name,
        os.description,
        `${bytes(os.bytes)}${os.released ? " · " + os.released : ""}`,
        os.digestNote,
        os.digestStrength,
        () => toggle(key, {
          source: { catalog: os.id },
          label: os.name,
          supportsPersistence: os.supportsPersistence,
        }),
      ));
    }
    host.append(el("h2", { class: "family", text: label }), grid);
    const matched = group.filter((os) => matchesFilter(os, needle)).length;
    shown += matched;
    kept += group.length - matched;
  }

  if (state.local.size > 0) {
    const grid = el("div", { class: "grid" });
    for (const [path, probed] of state.local) {
      const key = `local:${path}`;
      grid.append(osCard(
        key,
        probed.name,
        `your own image · ${probed.recipe}`,
        bytes(probed.bytes),
        null,
        null,
        () => toggle(key, {
          source: { local: path },
          label: probed.name,
          supportsPersistence: probed.supportsPersistence,
        }),
      ));
    }
    host.append(el("h2", { class: "family", text: "Your own images" }), grid);
  }

  const count = $("#catalog-count");
  const total = state.catalog.length;
  const filtering = needle !== "" || state.tags.size > 0;
  if (count) {
    count.textContent = !state.catalogRead
      ? ""
      : filtering
        ? `${shown} of ${total} match`
        : `${total} available`;
  }
  if (filtering && shown === 0) {
    host.append(el("p", {
      class: "note",
      text: kept > 0
        ? "Nothing matches that. What is left above is what you have already picked."
        : "Nothing matches that.",
    }));
  }

  nextButton("systems").disabled = state.picked.size === 0;
}

$("#catalog-filter").addEventListener("input", renderCatalog);

function toggle(key, entry) {
  if (state.picked.has(key)) {
    state.picked.delete(key);
  } else {
    /* Encryption only where the stick could open it. The server says which families
     * the menu writes a persistence entry for; for the others the planner refuses a
     * container outright, so defaulting to one would show the refusal on every pick. */
    const encryption = entry.supportsPersistence === false ? "none" : "shared";
    state.picked.set(key, { ...entry, encryption, persistenceGib: 8 });
  }
  renderCatalog();
}

$("#own-add").addEventListener("click", async () => {
  const path = $("#own-path").value.trim();
  const status = $("#own-status");
  if (!path) return;
  status.hidden = false;
  status.dataset.state = "";
  status.textContent = "examining — this hashes the whole file, so it takes a moment…";
  try {
    const probed = await api("/api/probe", { path });
    state.local.set(probed.path, probed);
    state.picked.set(`local:${probed.path}`, {
      source: { local: probed.path },
      label: probed.name,
      encryption: probed.supportsPersistence === false ? "none" : "shared",
      persistenceGib: 8,
    });
    status.dataset.state = "good";
    status.textContent = `${probed.name}: ${probed.recipe} family, ${bytes(probed.bytes)}`;
    $("#own-path").value = "";
    renderCatalog();
  } catch (e) {
    status.dataset.state = "bad";
    status.textContent = e.message;
  }
});

/* ------------------------------------------------------------------ encryption */

const ENCRYPTION_MODES = [
  ["per-os", "Its own"],
  ["shared", "Shared"],
  ["none", "None"],
];

function renderEncryption() {
  const list = $("#encryption-rows");
  list.replaceChildren();

  for (const [key, sel] of state.picked) {
    // An image that cannot keep persistence -- its family has no persistence entry, or
    // its own kernel parameters switch persistence off, as Tails' do -- is offered None
    // alone. The other two were offered anyway, and choosing one got the server's
    // refusal a moment later in the plan; disabled with the reason beside them, the
    // choice is not there to make.
    const keepsNothing = sel.supportsPersistence === false;
    const seg = el("div", { class: "seg", role: "group", "aria-label": `Encryption for ${sel.label}` },
      ENCRYPTION_MODES.map(([mode, label]) => el("button", {
        type: "button",
        "aria-pressed": sel.encryption === mode ? "true" : "false",
        disabled: keepsNothing && mode !== "none",
        text: label,
        onclick: () => { sel.encryption = mode; renderEncryption(); replan(); },
      })));

    const row = el("div", { class: "opt", "aria-checked": "false" },
      el("div", { class: "body" },
        el("div", { class: "title", text: sel.label }),
        el("div", {
          class: "sub",
          text: keepsNothing
            ? "no persistence — this image cannot keep any, so it boots fresh every time"
            : describeMode(sel.encryption),
        })),
      seg);
    list.append(row);

    if (sel.encryption === "per-os") {
      const out = el("output", { text: `${sel.persistenceGib} GiB` });
      list.append(el("div", { class: "card setting" },
        el("label", { text: `Container size for ${sel.label}` }),
        el("div", { class: "row" },
          el("input", {
            type: "range", min: 1, max: 256, step: 1, value: sel.persistenceGib,
            "aria-label": `Container size for ${sel.label}`,
            oninput: (ev) => {
              sel.persistenceGib = Number(ev.target.value);
              out.textContent = `${sel.persistenceGib} GiB`;
              replan();
            },
          }),
          out)));
    }
  }
  replan();
}

function describeMode(mode) {
  if (mode === "per-os") return "its own encrypted container and its own passphrase";
  if (mode === "shared") return "shares one encrypted container with the others set to Shared";
  return "no persistence — boots fresh every time";
}

function bindSlider(id, outId, field, suffix) {
  const input = $(id), out = $(outId);
  const show = () => { out.textContent = `${input.value}${suffix}`; };
  input.addEventListener("input", () => {
    state[field] = Number(input.value);
    show();
    replan();
  });
  show();
}

bindSlider("#shared-bytes", "#shared-bytes-out", "sharedGib", " GiB");
bindSlider("#decoy-bytes", "#decoy-bytes-out", "decoyGib", " GiB");
bindSlider("#vault-slots", "#vault-slots-out", "vaultSlots", " slots");

$("#include-duress").addEventListener("change", (ev) => {
  state.includeDuress = ev.target.checked;
  $("#duress-size").hidden = !state.includeDuress;
  replan();
});

/* ---------------------------------------------------------------- the planner */

function planRequest() {
  return {
    device: state.disk ? state.disk.path : "",
    deviceBytes: state.disk ? state.disk.bytes : 0,
    name: "oubliette",
    selections: Array.from(state.picked.values()).map((s) => ({
      source: s.source,
      encryption: s.encryption,
      persistenceBytes: s.encryption === "per-os" ? s.persistenceGib * GIB : 0,
    })),
    sharedPersistenceBytes: state.sharedGib * GIB,
    includeDuress: state.includeDuress,
    decoyBytes: state.decoyGib * GIB,
    vaultSlots: state.vaultSlots,
  };
}

/* Re-plan on every change, debounced: the server owns the arithmetic, so the only
   way the UI can show a true summary is to ask. */
let replanTimer = null;
function replan() {
  clearTimeout(replanTimer);
  replanTimer = setTimeout(async () => {
    const err = $("#plan-error");
    try {
      state.plan = await api("/api/plan", planRequest());
      err.hidden = true;
      nextButton("encryption").disabled = false;
    } catch (e) {
      state.plan = null;
      err.hidden = false;
      err.textContent = e.message;
      nextButton("encryption").disabled = true;
    }
  }, 120);
}

/* -------------------------------------------------------------- passphrases */

function renderPassphrases() {
  const list = $("#passphrase-rows");
  list.replaceChildren();
  if (!state.plan) return;

  // Drop passphrases for containers that no longer exist, so going back and
  // changing the selection cannot leave a stale one behind.
  const live = new Set(state.plan.containers.map((c) => c.name));
  for (const name of Array.from(state.passphrases.keys())) {
    if (!live.has(name)) state.passphrases.delete(name);
  }

  for (const c of state.plan.containers) {
    const isDuress = c.role === "duress";
    list.append(el("div", { class: `pass${isDuress ? " is-duress" : ""}` },
      el("div", { class: "head" },
        el("span", { class: "what", text: c.name }),
        el("span", { class: "role", text: c.role }),
        el("span", { class: "bytes", text: `${bytes(c.bytes)} · slot ${c.slot}` })),
      el("p", { class: "why", text: c.explanation }),
      el("input", {
        type: "password",
        autocomplete: "new-password",
        "aria-label": `Passphrase for the ${c.name} container`,
        placeholder: "passphrase",
        value: state.passphrases.get(c.name) || "",
        oninput: (ev) => { state.passphrases.set(c.name, ev.target.value); checkPassphrases(); },
      })));
  }
  checkPassphrases();
}

function checkPassphrases() {
  const err = $("#passphrase-error");
  const names = state.plan ? state.plan.containers.map((c) => c.name) : [];
  const values = names.map((n) => state.passphrases.get(n) || "");

  const missing = names.filter((n, i) => values[i].length === 0);
  // The rule the server applies (oubliette_cli::passphrase::check, through src/job.rs):
  // nothing outside printable ASCII. The boot prompt reads the console under whatever
  // keymap the initramfs loaded, often the kernel's built-in US map, so a character
  // another layout produces may have no key there -- and the helper is silent about
  // why a passphrase did not match. A password field cannot hold a line break, but it
  // holds a pasted tab and anything the keyboard offers. Stated in the header above
  // the fields and checked here, so it is caught while the field is on screen.
  const untypable = names.filter((n, i) => /[^\x20-\x7E]/.test(values[i]));
  let problem = null;
  if (missing.length) {
    problem = `still needed: ${missing.join(", ")}`;
  } else if (untypable.length) {
    problem = `${untypable.join(", ")}: only letters, digits, space and ASCII punctuation ` +
              `can be typed at the boot prompt, which may run under the US keymap`;
  } else {
    // The same check the server makes. Shown here so it is caught while the fields
    // are still on screen rather than after the confirmation.
    for (let i = 0; i < values.length && !problem; i += 1) {
      for (let j = i + 1; j < values.length; j += 1) {
        if (values[i] === values[j]) {
          problem = `${names[i]} and ${names[j]} have the same passphrase. They must ` +
                    `differ, or one will silently open the other's volume.`;
          break;
        }
      }
    }
  }

  err.hidden = problem === null;
  if (problem) err.textContent = problem;
  nextButton("passphrases").disabled = problem !== null;
}

/* ------------------------------------------------------------------- review */

function renderReview() {
  const box = $("#summary");
  box.replaceChildren();
  if (!state.plan) return;
  const p = state.plan;

  const dl = el("dl", {});
  const add = (k, v) => { dl.append(el("dt", { text: k }), el("dd", { text: v })); };
  const heading = (t) => dl.append(el("div", { class: "heading", text: t }));

  heading("Disk");
  add("device", `${state.disk.path} — ${state.disk.model}`);
  add("capacity", bytes(p.deviceBytes));
  add("needed", bytes(p.requiredBytes));

  if (p.downloads.length) {
    heading("Downloads");
    for (const d of p.downloads) add(d.name, `${bytes(d.bytes)} · sha256 ${d.sha256.slice(0, 16)}…`);
  }

  heading("Images");
  for (const c of p.containerFor) add(c.image, c.container ? `persistence in “${c.container}”` : "no persistence");

  heading("Containers");
  for (const c of p.containers) add(c.name, `${bytes(c.bytes)} · ${c.role} · slot ${c.slot}`);
  add("vault", `${p.slotsUsed} of ${p.slotsAvailable} slots used`);

  box.append(dl);

  $("#confirm-device-name").textContent = state.disk.path;
  const confirm = $("#confirm-device");
  confirm.placeholder = state.disk.path;
  confirm.value = "";
  $("#go").disabled = true;
}

$("#confirm-device").addEventListener("input", (ev) => {
  $("#go").disabled = !state.disk || ev.target.value.trim() !== state.disk.path;
});

/* ------------------------------------------------------------------- install */

const PHASES = [
  ["downloading", "Downloading"],
  ["provisioning", "Encrypting"],
  ["copying", "Copying"],
  ["done", "Done"],
];

function renderPhases(current) {
  const box = $("#phases");
  box.replaceChildren();
  const at = PHASES.findIndex(([id]) => id === current);
  PHASES.forEach(([id, label], i) => {
    box.append(el("div", {
      class: "phase",
      "data-state": at < 0 ? "todo" : i < at ? "done" : i === at ? "current" : "todo",
    }, el("span", { class: "dot" }), el("span", { text: label })));
  });
}

/* The one operation slow enough to need a bar is the random fill: it writes the whole
   persistence region, which is tens of minutes on a large stick. Showing bytes and a
   rate matters more than usual here, because without them a bar that has not moved in
   a minute is indistinguishable from one that has stopped. */
const PROGRESS_LABELS = {
  "random-fill": "Filling the encrypted region with random bytes",
};

/* The baseline for the estimate: the first sample of the current operation, and the
   server's clock when it was taken. */
const progressState = { first: null, firstAt: null };

function renderProgress(event) {
  const wrap = $("#bar-wrap");
  const total = Number(event.total) || 0;
  const done = Number(event.done) || 0;
  if (!total) return;

  wrap.hidden = false;
  const pct = Math.min(100, Math.round((done / total) * 100));
  $("#bar-what").textContent = PROGRESS_LABELS[event.what] || event.what;
  $("#bar-pct").textContent = `${pct}%`;
  $("#bar-fill").style.width = `${pct}%`;
  const role = $("#bar-role");
  role.setAttribute("aria-valuenow", String(pct));
  role.setAttribute("aria-valuetext", `${pct}% — ${bytes(done)} of ${bytes(total)}`);

  /* An estimate from the observed rate since the first sample of this operation,
     rather than an instantaneous one: USB write rates fluctuate enough that a
     per-sample estimate jumps around by minutes and reads as unreliable.

     Measured in the server's clock, not this page's. Every progress event carries
     `at_ms`, the job's own elapsed time when the provisioner reported the figure
     (src/job.rs), and the rate is bytes moved over the difference between two of
     those. It used to be bytes moved over performance.now() since the first sample --
     the moment this page saw it -- and the server replays the whole log to every new
     reader. After a reconnect or a reload the replay arrived in a burst; the phase
     event in it cleared this state, the first replayed sample became the baseline at
     the time of the replay, and the next real sample divided most of an hour's bytes
     by a few seconds. The bar then promised "under a minute" for the rest of a fill
     with most of an hour to go. Replayed events carry their original stamps, so the
     replay now reproduces exactly the rate the uninterrupted stream had.

     An event with no stamp gets the bytes and no estimate, rather than an estimate
     from a clock that cannot be compared with the others'. */
  let note = `${bytes(done)} of ${bytes(total)}`;
  const at = Number(event.at_ms);
  if (Number.isFinite(at) && event.at_ms !== null) {
    /* A sample earlier than the baseline is the start of a replay, which is the one
       time the first sample this page saw was not the first of the operation. */
    if (progressState.first === null || done < progressState.first || at < progressState.firstAt) {
      progressState.first = done;
      progressState.firstAt = at;
    }
    const elapsed = (at - progressState.firstAt) / 1000;
    const moved = done - progressState.first;
    if (elapsed > 20 && moved > 0) {
      const rate = moved / elapsed;
      note += ` · ${bytes(Math.round(rate))}/s · about ${humanDuration((total - done) / rate)} left`;
    }
  }
  $("#bar-note").textContent = note;
}

function humanDuration(seconds) {
  if (!isFinite(seconds) || seconds < 0) return "a while";
  const m = Math.round(seconds / 60);
  if (m < 1) return "under a minute";
  if (m < 60) return `${m} minute${m === 1 ? "" : "s"}`;
  const h = Math.floor(m / 60);
  const rem = m % 60;
  return rem ? `${h}h ${rem}m` : `${h} hour${h === 1 ? "" : "s"}`;
}

function clearProgress() {
  $("#bar-wrap").hidden = true;
  progressState.first = null;
  progressState.firstAt = null;
}

function appendLog(text) {
  const log = $("#log");
  log.append(`${text}\n`);
  log.scrollTop = log.scrollHeight;
}

/* The subtitle index.html ships under "Installing", read once at load so there is one
 * copy of it. Every outcome rewrites that line -- "The stick is ready.", "Nothing was
 * written to the disk.", "The disk is likely to be partly provisioned." -- and the
 * panel is reused for the next install, so what it says has to be put back. */
const INSTALL_SUB_DEFAULT = $("#install-sub").textContent;

/* Put the install panel back the way index.html ships it.
 *
 * Called when an install starts and when the way back is taken, from one place, so the
 * two cannot disagree about what "reset" means. They did: the back button restored the
 * title and unhid the subtitle but left the subtitle's text as the last outcome had set
 * it, so after a refusal that arrived on the stream -- "Nothing was written to the
 * disk." -- the next install ran under that sentence for the whole of an hour-long
 * fill, telling the operator the disk was untouched while it was being written. */
function resetInstallPanel() {
  $("#install-title").textContent = "Installing";
  $("#install-sub").textContent = INSTALL_SUB_DEFAULT;
  $("#install-sub").hidden = false;
  $("#install-error").hidden = true;
  $("#install-back").hidden = true;
  $("#done-card").hidden = true;
}

$("#go").addEventListener("click", async () => {
  const body = {
    ...planRequest(),
    passphrases: Object.fromEntries(state.passphrases),
    confirmDevice: $("#confirm-device").value.trim(),
    /* Sent only when the chosen disk is one that carries a cost, so it is an answer to
     * something the user was shown rather than a flag that travels with every install.
     * The server re-reads the disk list and refuses if this is missing for a disk that
     * needs it -- it can see that the disk is free, but not that anyone was told what
     * writing it costs. */
    overwriteInstaller: Boolean(state.disk && state.disk.caution),
  };
  resetInstallPanel();
  go("install");
  renderPhases("downloading");
  try {
    await api("/api/install", body);
    // Passphrases are not needed again. Dropping them here does not scrub the
    // strings a JavaScript engine has already copied -- the browser's own memory is
    // not ours to manage -- but it does stop them being posted a second time if the
    // page is reused.
    state.passphrases.clear();
    follow();
  } catch (e) {
    /* Refused before it began, so nothing has been written. Several of those refusals
     * are correctable -- the stick was replugged, something got mounted from it, two
     * containers were given the same passphrase -- and src/job.rs says so, ending with
     * "Nothing was written. Start again." Going back is the only way to act on that,
     * and until this button existed there was none: the panel has no navigation, so
     * the only way out was reloading the page, which discards every selection and
     * every passphrase. */
    $("#install-error").hidden = false;
    $("#install-error").textContent = e.message;
    $("#install-title").textContent = "Could not start";
    $("#install-sub").hidden = true;
    // Nothing was posted, so the passphrases are still here and the summary is intact.
    $("#install-back").dataset.target = "review";
    $("#install-back").textContent = "Back to the summary";
    $("#install-back").hidden = false;
  }
});

/* Shown only where nothing has been written -- the refusal above, or an error event
 * carrying wrote:false -- so it cannot be used to walk away from an install that is
 * part way through a disk. The step it returns to differs between the two: before the
 * POST the passphrases are still in hand, after it they have been cleared. */
$("#install-back").addEventListener("click", () => {
  const target = $("#install-back").dataset.target || "review";
  resetInstallPanel();
  go(target);
});

function follow() {
  /* EventSource takes a URL and nothing else -- there is no way to set a request
     header on it -- so the token goes in the query string here rather than in
     X-Oubliette-Token as it does for every other call. src/http.rs accepts it either
     way on a GET, and only on a GET. */
  const stream = new EventSource(`/api/progress?token=${encodeURIComponent(TOKEN)}`);

  /* EventSource reconnects by itself whenever the connection ends, including the
     clean end after the install finishes -- and the server replays the whole log to
     each new reader. Without closing it here that becomes a reconnect every few
     seconds forever, each one redrawing the entire log. */
  const finish = () => {
    stream.close();
    clearProgress();
  };

  stream.onmessage = (ev) => {
    let event;
    try { event = JSON.parse(ev.data); } catch (_) { return; }
    if (event.t === "log") appendLog(event.text);
    if (event.t === "progress") renderProgress(event);
    if (event.t === "phase") {
      renderPhases(event.phase);
      /* Each phase has at most one long operation, so a phase change means the
         previous bar is finished and a stale one would sit at 97% forever. */
      clearProgress();
      if (event.phase === "done") {
        $("#install-title").textContent = "Finished";
        $("#install-sub").textContent = "The stick is ready.";
        $("#done-card").hidden = false;
        finish();
      }
    }
    if (event.t === "error") {
      appendLog(`error: ${event.text}`);
      $("#install-error").hidden = false;
      $("#install-error").textContent = event.text;
      $("#install-title").textContent = "Stopped";
      /* The server says whether the disk was touched; this used to assert that it was,
         for every failure. Five of the refusals in src/job.rs happen before anything is
         written and all of them say so in the text printed directly above this line, so
         the operator was shown two adjacent sentences contradicting each other about
         the one thing they needed to know. */
      $("#install-sub").hidden = false;
      $("#install-sub").textContent = event.wrote
        ? "Nothing further was written. The disk is likely to be partly provisioned."
        : "Nothing was written to the disk.";
      if (!event.wrote) {
        /* Back to the passphrases rather than the summary: the POST succeeded, so the
           passphrases were cleared above, and the review panel would show a plan whose
           secrets are gone. The server has released its one-install latch for this
           case, so starting again actually works. */
        $("#install-back").dataset.target = "passphrases";
        $("#install-back").textContent = "Back — the passphrases need retyping";
        $("#install-back").hidden = false;
      }
      renderPhases(null);
      finish();
    }
  };

  /* Whether the connection to the installer is down, as far as this page can tell.
     EventSource retries by itself after an error, forever and silently, and this
     stream had no error handler at all: a server that died or was restarted left the
     page saying "Installing" over a bar that never moved, with nothing to say that
     nobody was listening. On the kiosk image that is the only screen there is. The
     phase display is deliberately left alone -- the page knows that it cannot see the
     install, not what became of it -- and the subtitle says so, then says the normal
     thing again once the stream is back. */
  let lost = false;
  stream.onerror = () => {
    lost = true;
    const sub = $("#install-sub");
    sub.hidden = false;
    if (stream.readyState === EventSource.CLOSED) {
      /* The browser retries after a dropped connection but gives up for good on some
         answers -- a non-200, a wrong content type -- and then nothing here will ever
         reconnect on its own. */
      sub.textContent = "The connection to the installer was lost and the browser has \
stopped retrying. Reload the page to reconnect, and leave the stick plugged in meanwhile.";
    } else {
      sub.textContent = "The connection to the installer was lost. This page keeps \
trying to reconnect; leave the stick plugged in, since if the installer is still running \
so is the install.";
    }
  };

  /* On a reconnect the server replays from the beginning, so the log is cleared first
     to avoid showing everything twice. The subtitle is put back only if it was this
     stream that changed it: the first open of a fresh install finds the shipped text
     and leaves it. */
  stream.onopen = () => {
    $("#log").textContent = "";
    if (lost) {
      lost = false;
      $("#install-sub").textContent = INSTALL_SUB_DEFAULT;
    }
  };
}

/* ----------------------------------------------------------------- networking */

/* The catalog is local, but downloads are not. Showing whether the machine has a
   route lets someone fix their WiFi before picking a 5 GiB image, rather than after
   the first download fails. */
function watchNetwork() {
  const box = $("#net"), text = $("#net-text");
  box.hidden = false;
  const show = () => {
    const up = navigator.onLine;
    box.dataset.state = up ? "up" : "down";
    text.textContent = up ? "network available" : "no network — use your own images";
  };
  window.addEventListener("online", show);
  window.addEventListener("offline", show);
  show();
}

/* -------------------------------------------------------------------- startup */

async function main() {
  go("disk");
  watchNetwork();
  await Promise.all([loadDisks(), loadCatalog()]);

  // Disks come and go while someone is reading the page, and a catalog read that
  // failed has nothing else behind it: this is the only thing that will try again.
  // Installed before the resume below rather than after it, because a page resumed
  // onto a refusal that wrote nothing is sent back to the disk step, and a disk step
  // without the refresh would show the list as it was when the page loaded.
  setInterval(() => {
    if (state.step === "disk") loadDisks();
    if (!state.catalogRead) loadCatalog();
  }, 3000);

  // If the installer is already running — a reloaded page, a restarted browser —
  // resume on the progress step rather than offering to start a second install.
  try {
    const st = await api("/api/state");
    if (st.phase !== "idle") {
      go("install");
      let lastProgress = null;
      for (const event of st.events) {
        if (event.t === "log") appendLog(event.text);
        if (event.t === "error") appendLog(`error: ${event.text}`);
        if (event.t === "progress") lastProgress = event;
      }
      /* Only the last one, for the bar's position. The stream opened below replays
         every event with the server's own `at_ms` stamp, which is what the rate is
         computed from, so the estimate is right as soon as that replay has run;
         drawing hundreds of bars here first would be work with nothing to show. */
      if (lastProgress && st.phase !== "done" && st.phase !== "failed") {
        renderProgress(lastProgress);
      }
      renderPhases(st.phase);
      /* The subtitle is set on both outcomes here, not just the title. It defaults, in
         index.html, to "Leave the stick plugged in. This takes a while" -- which is
         right while an install runs and wrong the moment one ends. The live path
         replaces it (see the `done` and `error` arms above); the resume path did not,
         so a page reloaded onto a finished install read "Finished" above "Leave the
         stick plugged in. This takes a while", and someone who had just reconnected to
         check on it was told to keep waiting for something that was already over. On a
         failed one it kept promising a wait for an install that had stopped. */
      if (st.phase === "failed") {
        $("#install-error").hidden = false;
        $("#install-error").textContent = st.error || "the install stopped";
        $("#install-title").textContent = "Stopped";
        $("#install-sub").hidden = false;
        if (st.wrote === false) {
          /* The state says the disk was never touched, and for that case the server has
             given its one-install latch back (release_if_untouched in src/job.rs), so
             starting again works -- the live path offers it, and this one did not: a
             page reloaded onto such a refusal showed "Stopped" and the log and nothing
             to do about it, with a stick the server was ready to write.

             The way back is the first step, not the passphrases the live path returns
             to. The live page still holds the disk, the selection and the plan, and
             only the passphrases were cleared; this page has just loaded, so `state` is
             fresh and holds none of them. Sent to the passphrase step it would draw an
             empty list (renderPassphrases returns before drawing without a plan) and a
             review with no disk to confirm -- a dead end one step later. */
          $("#install-sub").textContent = "Nothing was written to the disk. The page was \
reloaded, so to start again choose the disk and the systems once more.";
          $("#install-back").dataset.target = "disk";
          $("#install-back").textContent = "Start again from the first step";
          $("#install-back").hidden = false;
        } else if (st.wrote === true) {
          $("#install-sub").textContent = "Nothing further was written. The disk is \
likely to be partly provisioned.";
        } else {
          /* A server that does not say: the log the resume has just replayed is all
             there is to go on. */
          $("#install-sub").textContent = "The install stopped. The log below is what it \
got through.";
        }
      } else if (st.phase === "done") {
        $("#install-title").textContent = "Finished";
        $("#install-sub").textContent = "The stick is ready.";
        $("#done-card").hidden = false;
      } else {
        follow();
      }
      return;
    }
  } catch (_) { /* a fresh server with no state is the normal case */ }
}

main();
