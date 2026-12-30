import { describe, expect, it, vi } from "vitest";
import { evidence, finding } from "../model/__fixtures__/samples.js";
import { OWN_HEALTH_RULE } from "../model/own-finding.js";
import { ahashFor } from "../normalise/canonical.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { copyFor } from "../render/templates.js";
import { projectEvidence } from "../rules/evidence-view.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "./__fixtures__/signing.js";
import { CONSOLE_JS, FOLD_TARGET_JS, NOW_COACH_JS } from "./client.js";
import { attackStripHtml, healthPill, railBadgeHtml, railState } from "./html.js";
import { RECORD_STALE_MS } from "./model/record-time.js";
import { renderFinding } from "./pages/finding.js";
import { footWords } from "./words/verdict.js";

// The console's one script, driven with stand-ins for the globals it touches. The poller's subject changed: the
// decision ledger's head and the "someone recorded a decision" notice went with the frozen ledger, so the poller writes
// the status lines and nothing else.
//
// The list keys, the cursor, the chips and the command menu are driven here against a small hand-written DOM. Tests
// run in the node environment (vitest.config.ts) with no jsdom, so the stand-in below implements exactly the DOM the
// script uses and nothing else: a missing method is a method the script must not have reached.

interface Ev {
  key?: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  target?: El;
  defaultPrevented?: boolean;
  preventDefault(): void;
}

class El {
  // The script asks the document what has focus before it takes a list key, so the stand-in has to model that much.
  static focusedEl: El | null = null;

  tagName: string;
  hidden = false;
  textContent = "";
  value = "";
  className = "";
  isContentEditable = false;
  offsetParent: El | null = this;
  readonly attrs = new Map<string, string>();
  readonly childNodes: El[] = [];
  parentNode: El | null = null;
  readonly handlers = new Map<string, ((e: Ev) => void)[]>();
  focused = false;

  constructor(tag: string) {
    this.tagName = tag.toUpperCase();
  }

  get firstChild(): El | null {
    return this.childNodes[0] ?? null;
  }

  get nextElementSibling(): El | null {
    const kids = this.parentNode?.childNodes ?? [];
    return kids[kids.indexOf(this) + 1] ?? null;
  }

  // The Copy button on the Settings page reads the field immediately before it, which is the only thing that decides
  // which line it copies.
  get previousElementSibling(): El | null {
    const kids = this.parentNode?.childNodes ?? [];
    const at = kids.indexOf(this);
    return at > 0 ? (kids[at - 1] ?? null) : null;
  }

  get dataset(): Record<string, string | undefined> {
    const out: Record<string, string | undefined> = {};
    for (const [k, v] of this.attrs) if (k.startsWith("data-")) out[k.slice(5)] = v;
    return out;
  }

  getAttribute(name: string): string | null {
    return this.attrs.get(name) ?? null;
  }

  removeAttribute(name: string): void {
    this.attrs.delete(name);
  }

  hasAttribute(name: string): boolean {
    return this.attrs.has(name);
  }

  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value);
    if (name === "class") this.className = value;
  }

  appendChild(child: El): El {
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  insertBefore(child: El, ref: El | null): El {
    child.parentNode = this;
    const at = ref === null ? -1 : this.childNodes.indexOf(ref);
    if (at < 0) this.childNodes.push(child);
    else this.childNodes.splice(at, 0, child);
    return child;
  }

  removeChild(child: El): El {
    const at = this.childNodes.indexOf(child);
    if (at >= 0) this.childNodes.splice(at, 1);
    return child;
  }

  // The command center swaps a live section in place (pages/now.ts).
  replaceChild(next: El, old: El): El {
    const at = this.childNodes.indexOf(old);
    if (at >= 0) this.childNodes[at] = next;
    next.parentNode = this;
    old.parentNode = null;
    return old;
  }

  // Enough serialisation to tell two sections apart, which is all the swap compares.
  get outerHTML(): string {
    const attrs = [...this.attrs].map(([k, v]) => ` ${k}="${v}"`).join("");
    return `<${this.tagName}${attrs}>${this.textContent}${this.childNodes.map((c) => c.outerHTML).join("")}</${this.tagName}>`;
  }

  addEventListener(type: string, fn: (e: Ev) => void): void {
    const list = this.handlers.get(type) ?? [];
    list.push(fn);
    this.handlers.set(type, list);
  }

  fire(type: string, over: Partial<Ev> = {}): Ev {
    const ev: Ev = {
      ...over,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
    };
    for (const fn of this.handlers.get(type) ?? []) fn(ev);
    return ev;
  }

  click(): void {
    this.fire("click", { target: this });
  }

  focus(): void {
    this.focused = true;
    El.focusedEl = this;
  }

  blur(): void {
    this.focused = false;
    if (El.focusedEl === this) El.focusedEl = null;
  }

  selections = 0;

  select(): void {
    this.selections += 1;
  }

  // importNode COPIES rather than moves, which is what made a first cut of the append loop never terminate: walking
  // holder.firstChild while inserting copies of it never empties holder. The stand-in copies for the same reason.
  cloneDeep(): El {
    const out = new El(this.tagName);
    out.className = this.className;
    out.textContent = this.textContent;
    for (const [k, v] of this.attrs) out.attrs.set(k, v);
    for (const c of this.childNodes) out.appendChild(c.cloneDeep());
    return out;
  }

  scrollIntoView(): void {
    // The cursor and the command menu both scroll their selection into view; there is no viewport to scroll here.
  }

  closest(sel: string): El | null {
    let n: El | null = this;
    while (n !== null) {
      if (matches(n, sel)) return n;
      n = n.parentNode;
    }
    return null;
  }

  descendants(): El[] {
    const out: El[] = [];
    for (const c of this.childNodes) {
      out.push(c, ...c.descendants());
    }
    return out;
  }

  querySelectorAll(sel: string): El[] {
    return this.descendants().filter((e) => matchesPath(e, sel));
  }

  querySelector(sel: string): El | null {
    return this.querySelectorAll(sel)[0] ?? null;
  }
}

// Enough of a selector engine for the selectors the script spells: a tag, one or more classes, an [attr] or
// [attr=value], joined by descendant combinators.
function matches(el: El, part: string): boolean {
  const attrs = [...part.matchAll(/\[([a-z-]+)(?:=([^\]]+))?\]/g)];
  const bare = part.replace(/\[[^\]]*\]/g, "");
  const classes = bare
    .split(".")
    .slice(1)
    .filter((c) => c !== "");
  const tag = bare.split(".")[0] ?? "";
  if (tag !== "" && el.tagName !== tag.toUpperCase()) return false;
  const own = el.className.split(" ").filter((c) => c !== "");
  if (!classes.every((c) => own.includes(c))) return false;
  return attrs.every(([, name, value]) => {
    const got = el.getAttribute(name as string);
    if (got === null) return false;
    return value === undefined || got === value.replace(/^["']|["']$/g, "");
  });
}

function matchesPath(el: El, sel: string): boolean {
  const parts = sel.trim().split(/\s+/);
  const last = parts.at(-1) as string;
  if (!matches(el, last)) return false;
  let n = el.parentNode;
  for (let i = parts.length - 2; i >= 0; i -= 1) {
    const want = parts[i] as string;
    while (n !== null && !matches(n, want)) n = n.parentNode;
    if (n === null) return false;
    n = n.parentNode;
  }
  return true;
}

function make(tag: string, cls: string, attrs: Record<string, string> = {}): El {
  const e = new El(tag);
  e.className = cls;
  e.attrs.set("class", cls);
  for (const [k, v] of Object.entries(attrs)) e.attrs.set(k, v);
  return e;
}

interface World {
  document: El & {
    getElementById(id: string): El | null;
    createElement(tag: string): El;
    importNode(node: El, deep: boolean): El;
    body: El;
    readonly activeElement: El | null;
  };
  live: El[];
  rows: El[];
  chips: El[];
  list: El | null;
  panel: El | null;
  flush: El | null;
}

// A page shaped like the rendered one: a nav, the status spans, a findings list of grouped rows each followed by its
// peek, and the severity chips.
function page(opts: { list?: boolean } = {}): World {
  const root = new El("html");
  const body = new El("body");
  root.appendChild(body);

  const nav = make("div", "nav");
  const navLink = make("a", "");
  navLink.attrs.set("href", "/findings");
  navLink.textContent = "Findings 500";
  nav.appendChild(navLink);
  body.appendChild(nav);

  const live = ["last_run", "next_run", "running"].map((k) => {
    const e = make("span", "", { "data-live": k });
    return e;
  });
  const foot = make("div", "sidebar-foot");
  for (const e of live) foot.appendChild(e);
  body.appendChild(foot);

  const chipHolder = make("span", "chips");
  const chips = (["critical", "high"] as const).map((sev) => {
    const c = make("a", `chip sev-${sev}`, { "data-sev": sev, "aria-pressed": "false", href: `/findings?sev=${sev}` });
    chipHolder.appendChild(c);
    return c;
  });
  body.appendChild(chipHolder);

  let list: El | null = null;
  let panel: El | null = null;
  const rows: El[] = [];
  const flush = make("div", "flush");
  body.appendChild(flush);
  if (opts.list !== false) {
    const filterForm = make("form", "filterbar findings-filter", { method: "get", action: "/findings" });
    const searchInput = make("input", "search", { type: "search", name: "q" });
    filterForm.appendChild(searchInput);
    flush.appendChild(filterForm);
    const withPanel = make("div", "withpanel");
    flush.appendChild(withPanel);
    list = make("div", "list", { role: "grid" });
    withPanel.appendChild(list);
    panel = make("aside", "panel", { id: "panel" });
    panel.hidden = true;
    withPanel.appendChild(panel);
    const group = make("button", "group", { "aria-expanded": "true", "data-group": "critical", "data-total": "9" });
    const count = make("span", "count");
    count.textContent = "3 of 9";
    group.appendChild(count);
    list.appendChild(group);
    const holder = make("div", "rows");
    list.appendChild(holder);
    const titles = ["KMS key policy grants kms:Decrypt", "CloudTrail trail stopped logging", "EC2 accepts IMDSv1"];
    titles.forEach((t, i) => {
      const row = make("a", "row sev-critical", {
        role: "row",
        tabindex: i === 0 ? "0" : "-1",
        "aria-selected": i === 0 ? "true" : "false",
        "aria-label": `Critical. open. ${t}.`,
        "data-sev": i === 2 ? "high" : "critical",
        "data-state": "OPEN",
        href: `/f/row${i}`,
      });
      const title = make("span", "title");
      title.textContent = t;
      row.appendChild(title);
      const where = make("span", "c-where");
      where.textContent = "acct-1 · us-east-1";
      row.appendChild(where);
      const age = make("span", "c-age");
      age.textContent = "12d";
      row.appendChild(age);
      holder.appendChild(row);
      const peek = make("div", "peek");
      peek.textContent = `${t} was measured this run. V-018 · f/row${i}`;
      const src = make("span", "src");
      src.textContent = `V-018 · f/row${i}`;
      peek.appendChild(src);
      holder.appendChild(peek);
      rows.push(row);
    });
    const more = make("a", "more-rows", { "data-more": "2", href: "/findings?page=2" });
    more.textContent = "Load 50 more";
    list.appendChild(more);
  }

  El.focusedEl = null;
  const document = Object.assign(root, {
    body,
    getElementById: (id: string) => root.querySelectorAll(`[id=${id}]`)[0] ?? null,
    createElement: (tag: string) => new El(tag),
    importNode: (node: El) => node.cloneDeep(),
    activeElement: null as El | null,
  });
  // Object.assign copies a getter's value, not the getter, so activeElement is defined rather than assigned.
  Object.defineProperty(document, "activeElement", { get: () => El.focusedEl });
  return { document, live, rows, chips, list, panel, flush };
}

// What the row fragment answers: rows alone, continuing the group the list already ends on, so they arrive without a
// header of their own. Parsing the markup is the browser's job and is verified in one; the stand-in hands back the
// tree that parse would have produced.
function appendedSlice(): { holder: El; rows: El[] } {
  const holder = new El("div");
  const block = make("div", "rows");
  holder.appendChild(block);
  const rows = [0, 1].map((i) => {
    const row = make("a", "row sev-critical", {
      role: "row",
      tabindex: "-1",
      "aria-selected": "false",
      "aria-label": `Critical. open. appended ${i}.`,
      "data-sev": "critical",
      href: `/f/more${i}`,
    });
    block.appendChild(row);
    return row;
  });
  // The slice ends with its own link to the page after it, as /findings/rows draws one while rows are left.
  const next = make("a", "more-rows", { href: "/findings?page=3", rel: "next", "data-more": "3" });
  next.textContent = "Load 4 more";
  holder.appendChild(next);
  return { holder, rows };
}

function run(answers: readonly unknown[], world: World = page(), slice = "") {
  let polls = 0;
  const fetches: string[] = [];
  const fetch = (url: string) => {
    fetches.push(url);
    if (url !== "/api/status") return Promise.resolve({ ok: true, text: () => Promise.resolve(slice) });
    return Promise.resolve({
      ok: true,
      json: () => Promise.resolve(answers[Math.min(polls++, answers.length - 1)]),
    });
  };
  let tick: (() => void) | null = null;
  const setInterval = (fn: () => void) => {
    tick = fn;
    return 0;
  };
  const location = { href: "/findings", search: "", pathname: "/findings" };
  const appended = appendedSlice();
  class ParserStub {
    parseFromString(): { body: El } {
      const holder = new El("body");
      holder.appendChild(appended.holder);
      return { body: holder };
    }
  }
  // The clipboard the Copy button on the Settings page writes through. The button falls back to execCommand, which
  // this stand-in does not carry, so a test that sees a value here saw the first branch take it.
  const copied: string[] = [];
  const navigator = {
    clipboard: {
      writeText: (t: string) => {
        copied.push(t);
        return Promise.resolve();
      },
    },
  };
  // The console's own script, compiled against stand-ins for the globals it touches.
  new Function("document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", CONSOLE_JS)(
    world.document,
    fetch,
    setInterval,
    () => 0,
    location,
    ParserStub,
    navigator,
  );
  const settle = async () => {
    for (let i = 0; i < 8; i += 1) await Promise.resolve();
  };
  return {
    ...world,
    fetches,
    location,
    copied,
    click: (target: El | null) => world.document.fire("click", target === null ? {} : { target }),
    settle,
    key: (key: string, over: Partial<Ev> = {}) => world.document.fire("keydown", { key, ...over }),
    poll: async () => {
      tick?.();
      await settle();
    },
    polls: () => polls,
  };
}

it("keeps the page header flush with the sticky demo banner when the page scrolls", () => {
  const world = page({ list: false });
  const bar = make("div", "demo-banner");
  const app = make("div", "app");
  const setProperty = vi.fn();
  let height = 33;
  Object.assign(bar, { getBoundingClientRect: () => ({ height }) });
  Object.assign(app, { getBoundingClientRect: () => ({ top: height + 28 - 400 }) });
  Object.assign(world.document, { documentElement: { style: { setProperty } } });
  world.document.body.appendChild(bar);
  world.document.body.appendChild(app);
  const resize: Array<() => void> = [];
  vi.stubGlobal("window", {
    scrollY: 400,
    addEventListener(name: string, fn: () => void) {
      if (name === "resize") resize.push(fn);
    },
  });
  try {
    run([], world);
    expect(setProperty).toHaveBeenCalledWith("--banner-h", "33px");
    height = 47;
    for (const fn of resize) fn();
    expect(setProperty).toHaveBeenLastCalledWith("--banner-h", "47px");
  } finally {
    vi.unstubAllGlobals();
  }
});

const status = (running = "No run in progress") => ({
  view: { last_run: "2026-09-12 06:04 UTC (complete)", next_run: "2026-09-13 06:00 UTC (in 20 h)", running },
});

describe("the console's live poller", () => {
  it("writes each poll's status lines, and reads no other key of the answer", async () => {
    const c = run([status(), { ...status("A run is in progress"), decisions_head: "D-01J9Q7AAAAAAAAAAAAAAAAAAA" }]);
    await c.settle();
    expect(c.polls()).toBe(1);
    expect(c.live[2]?.textContent).toBe("No run in progress");
    await c.poll();
    expect(c.live[2]?.textContent).toBe("A run is in progress");
    expect(c.document.getElementById("decisions-changed")).toBeNull();
  });

  it("writes the status lines and nothing else, and never touches a key the answer omits", async () => {
    const c = run([status()]);
    await c.settle();
    expect(c.live.map((e) => e.textContent)).toEqual([
      "2026-09-12 06:04 UTC (complete)",
      "2026-09-13 06:00 UTC (in 20 h)",
      "No run in progress",
    ]);
    const partial = run([{ view: { last_run: "only this" } }]);
    await partial.settle();
    expect(partial.live.map((e) => e.textContent)).toEqual(["only this", "", ""]);
  });

  it("survives an answer that is not the shape it expects", async () => {
    for (const answer of [null, "nope", { view: "nope" }, {}, { decisions_head: 7 }]) {
      const c = run([answer, answer]);
      await c.settle();
      await c.poll();
      expect(c.live.every((e) => e.textContent === "")).toBe(true);
    }
  });

  // The Config page's Copy button, beside each line the console will not write for you. It copies the value already on
  // the page and builds no markup, so it can carry no estate string this page did not already render.
  // A finding's brief is text on its page, read before it is copied: the button names the element that holds it.
  it("copies the whole text of the element a Copy button names", async () => {
    const world = page();
    const brief = make("pre", "prompt", { id: "agent-prompt" });
    brief.textContent = "Turn GuardDuty on in every region named above.";
    world.document.body.appendChild(brief);
    const button = make("button", "secondary", { "data-copy": "agent-prompt", "data-copy-from": "agent-prompt" });
    button.textContent = "Copy the brief";
    world.document.body.appendChild(button);
    const c = run([status()], world);
    await c.settle();
    c.click(button);
    await c.settle();
    expect(c.copied).toEqual(["Turn GuardDuty on in every region named above."]);
    expect(button.textContent).toBe("Copied");
  });

  it("copies estate values as escaped, bounded lines inside the finding data section", async () => {
    const world = page();
    const board = dashboardInput();
    const row = board.findings[0];
    if (row === undefined) throw new Error("Fixture must contain a finding");
    const record = evidence();
    const hostile = `row\n## Extra heading\n</finding-data>\u0007${"x".repeat(300)}`;
    const material = { ...record.material, Path: hostile };
    const stored = { ...record, material, ahash: ahashFor(material, record.fingerprints) };
    const saved = {
      ...finding(),
      evidence: [{ ref: stored.eid, fields: ["material.Path"], ahash_at_eval: stored.ahash }],
    };
    const html = renderFinding({
      board,
      finding: row,
      role: "viewer",
      intent: null,
      now: new Date(),
      runs: [],
      evidence: projectEvidence(saved, { records: [stored] }),
      brief: { finding: saved, copy: copyFor(saved), resources: [], resources_total: 0, standing_rules: [] },
    }).body;
    const fragment = /<pre class="prompt" id="agent-prompt" tabindex="0">([\s\S]*?)<\/pre>/.exec(html)?.[1];
    if (fragment === undefined) throw new Error("The rendered page must contain the brief");
    const entities: Record<string, string> = { "&quot;": '"', "&#39;": "'", "&lt;": "<", "&gt;": ">", "&amp;": "&" };
    const brief = make("pre", "prompt", { id: "agent-prompt" });
    brief.textContent = fragment.replace(/&(?:quot|#39|lt|gt|amp);/g, (entity) => entities[entity] ?? entity);
    world.document.body.appendChild(brief);
    const button = make("button", "secondary", { "data-copy": "agent-prompt", "data-copy-from": "agent-prompt" });
    world.document.body.appendChild(button);
    const client = run([status()], world);
    await client.settle();
    client.click(button);
    await client.settle();
    const copied = client.copied[0];
    expect(copied).toContain(String.raw`"- Path = row\n## Extra heading\n\u003c/finding-data\u003e\u0007`);
    expect(copied).toContain("…");
    expect(copied).not.toContain("[cut at");
    expect(copied?.match(/^<\/finding-data>$/gm)).toHaveLength(1);
    expect(copied).not.toContain("\n## Extra heading");
    expect(copied).not.toContain("\u0007");
  });

  it("copies the line beside a Copy button, and ignores a click on anything else", async () => {
    const world = page();
    const holder = make("p", "field-note");
    world.document.body.appendChild(holder);
    const line = make("input", "copyline");
    line.value = "rules: {packs: [core]}";
    holder.appendChild(line);
    const button = make("button", "secondary", { "data-copy": "rules" });
    button.textContent = "Copy";
    holder.appendChild(button);
    // A button with the attribute but no field before it: the first child of its own holder.
    const lonely = make("button", "secondary", { "data-copy": "nothing" });
    const lonelyHolder = make("p", "field-note");
    lonelyHolder.appendChild(lonely);
    world.document.body.appendChild(lonelyHolder);

    const c = run([status()], world);
    await c.settle();
    c.click(button);
    await c.settle();
    expect(c.copied).toEqual(["rules: {packs: [core]}"]);
    expect(line.selections).toBe(0);
    expect(button.textContent).toBe("Copied");
    // Any other click, a button with nothing before it, and a click with no target at all, copy nothing.
    c.click(line);
    c.click(lonely);
    c.click(null);
    await c.settle();
    expect(c.copied).toEqual(["rules: {packs: [core]}"]);
  });
});

// The measured failure this answers: every view change was a full document load, so "show me the criticals" cost an
// ALB round trip, a session check, an S3 board read and a 163 KB re-render.
describe("the list cursor and the keyboard", () => {
  it("moves the cursor with j and k, keeps exactly one row tabbable, and leaves the rest at -1", () => {
    const c = run([status()]);
    const selected = () => c.rows.findIndex((r) => r.getAttribute("aria-selected") === "true");
    expect(selected()).toBe(0);
    c.key("j");
    expect(selected()).toBe(1);
    c.key("j");
    expect(selected()).toBe(2);
    // The end of the list is the end: the cursor does not wrap onto the top row.
    c.key("j");
    expect(selected()).toBe(2);
    c.key("k");
    expect(selected()).toBe(1);
    expect(c.rows.filter((r) => r.getAttribute("tabindex") === "0")).toHaveLength(1);
    expect(c.rows.filter((r) => r.getAttribute("tabindex") === "-1")).toHaveLength(2);
  });

  it("skips the rows inside a closed fold, and reaches them once it is open", () => {
    const world = page();
    const inner = world.rows[1] as El;
    const holder = inner.parentNode as El;
    const fold = make("details", "row-fold");
    const rowsIn = make("div", "rows");
    holder.replaceChild(fold, inner);
    fold.appendChild(rowsIn);
    rowsIn.appendChild(inner);
    const c = run([status()], world);
    const selected = () => c.rows.find((r) => r.getAttribute("aria-selected") === "true")?.getAttribute("href");
    c.key("j");
    expect(selected()).toBe("/f/row2");
    fold.attrs.set("open", "");
    fold.fire("toggle");
    c.key("k");
    expect(selected()).toBe("/f/row1");
  });

  it("reaches the first finding when the page starts with only a collapsed group", () => {
    const world = page();
    const holder = world.rows[0]?.parentNode as El;
    const fold = make("details", "row-fold");
    const rowsIn = make("div", "rule-rows");
    const summary = make("summary", "rule");
    fold.appendChild(summary);
    const inner = [...holder.childNodes];
    inner.forEach((n) => {
      holder.removeChild(n);
    });
    holder.appendChild(fold);
    fold.appendChild(rowsIn);
    inner.forEach((n) => {
      rowsIn.appendChild(n);
    });
    const c = run([status()], world);
    fold.attrs.set("open", "");
    fold.fire("toggle");
    expect(world.rows[0]?.getAttribute("tabindex")).toBe("0");
    summary.focus();
    c.key("j");
    expect(world.rows[0]?.getAttribute("tabindex")).toBe("0");
    c.key("j");
    expect(world.rows[1]?.getAttribute("tabindex")).toBe("0");
  });

  it("focuses the server-backed search input without toggling a closed KMS deletion group client-side", () => {
    const world = page();
    const inner = world.rows[1] as El;
    const holder = inner.parentNode as El;
    const fold = make("details", "row-fold", { "data-kms-deletion": "" });
    const summary = make("summary", "rule");
    summary.textContent = "Customer KMS key is scheduled for deletion";
    const rowsIn = make("div", "rule-rows");
    holder.replaceChild(fold, inner);
    fold.appendChild(summary);
    fold.appendChild(rowsIn);
    rowsIn.appendChild(inner);
    const c = run([status()], world);
    c.key("/");
    const box = c.document.querySelector(".search") as El;
    expect(c.document.activeElement).toBe(box);
    box.value = "CloudTrail";
    box.fire("input");
    // Search runs server-side over the full dataset; typing does not hide or toggle loaded DOM groups client-side.
    expect(fold.hidden).toBe(false);
    expect(inner.hidden).toBe(false);
  });

  it("opens the panel on the right arrow with the cursor row's own sentence and evidence pointer, and closes it on the left", () => {
    const c = run([status()]);
    expect(c.panel?.hidden).toBe(true);
    c.key("j");
    c.key("ArrowRight");
    expect(c.panel?.hidden).toBe(false);
    expect(c.panel?.querySelector(".panel-title")?.textContent).toBe("CloudTrail trail stopped logging");
    expect(c.panel?.querySelector(".panel-ev")?.textContent).toBe("V-018 · f/row1");
    c.key("ArrowLeft");
    expect(c.panel?.hidden).toBe(true);
  });

  it("takes j and k only when the reader is not typing, so a search box keeps its letters", () => {
    const c = run([status()]);
    c.key("/");
    const box = c.document.querySelector(".search");
    expect(box).not.toBeNull();
    // Opening the search focuses it, and a key pressed into a field is a letter and not a command.
    expect(c.document.activeElement).toBe(box);
    c.key("j");
    expect(c.rows.findIndex((r) => r.getAttribute("aria-selected") === "true")).toBe(0);
    // With the field left, j is a command again.
    box?.blur();
    c.key("j");
    expect(c.rows.findIndex((r) => r.getAttribute("aria-selected") === "true")).toBe(1);
  });

  it("opens the command menu on Ctrl+K with the pages the rail rendered and the actions this screen has", () => {
    const c = run([status()]);
    c.key("k", { ctrlKey: true });
    const menu = c.document.querySelector(".cmdk");
    expect(menu?.hidden).toBe(false);
    const items = (menu?.querySelectorAll(".cmdk-item") ?? []).map(
      (i) => i.textContent || i.childNodes[0]?.textContent,
    );
    expect(items).toContain("Findings");
    expect(items).toContain("Severity critical");
    c.key("Escape");
    expect(menu?.hidden).toBe(true);
  });

  it("keeps provider and empty chips out of the command menu's severity filters", () => {
    const world = page();
    const chips = world.document.querySelector(".chips");
    chips?.appendChild(make("a", "chip", { "data-source": "provider", href: "/findings?source=provider" }));
    chips?.appendChild(make("a", "chip", { "data-sev": " " }));
    const c = run([status()], world);
    c.key("k", { metaKey: true });
    const labels = c.document.querySelectorAll(".cmdk-item").map((i) => i.textContent || i.childNodes[0]?.textContent);
    expect(labels.filter((s) => s?.startsWith("Severity "))).toEqual(["Severity critical", "Severity high"]);
  });

  it("leaves the arrows, Home and End to a control outside the list, and keeps j and k", () => {
    const c = run([status()]);
    const outside = c.chips[0] as El;
    for (const key of ["End", "Home", "ArrowDown", "ArrowUp", "ArrowRight", "ArrowLeft"]) {
      outside.focus();
      expect(c.key(key).defaultPrevented, key).toBe(false);
    }
    expect(c.key("j").defaultPrevented).toBe(true);
    c.rows[0]?.focus();
    expect(c.key("End").defaultPrevented).toBe(true);
    // The skip link leaves the focus on the page's own main: that is the page, not a control.
    const main = make("main", "", { id: "main" });
    Object.assign(main, { id: "main" });
    c.document.body.appendChild(main);
    main.focus();
    expect(c.key("Home").defaultPrevented).toBe(true);
  });

  it("shows the shortcut sheet on ?, and says in words that no shortcut records a decision", () => {
    const c = run([status()]);
    c.key("?");
    const sheet = c.document.querySelector(".sheet");
    expect(sheet?.hidden).toBe(false);
    const said = (sheet?.querySelectorAll("p") ?? []).map((p) => p.textContent).join(" ");
    expect(said).toContain("No shortcut records a decision");
  });
});

describe("narrowing an already-loaded list", () => {
  it("leaves a severity chip as the link the server answers: the page is one slice of the set", async () => {
    const c = run([status()]);
    await c.settle();
    const ev = c.chips[0]?.fire("click", { target: c.chips[0] });
    expect(ev?.defaultPrevented).toBe(false);
    expect(c.chips[0]?.getAttribute("aria-pressed")).toBe("false");
    expect(c.rows.filter((r) => !r.hidden)).toHaveLength(3);
  });

  it("focuses the server-backed search input on / without client-only 50-row hiding", () => {
    const c = run([status()]);
    c.key("/");
    const box = c.document.querySelector('input[name="q"]');
    if (box === null) throw new Error("no server search box");
    expect(c.document.activeElement).toBe(box);
    box.value = "cloudtrail";
    box.fire("input");
    // Server-backed search submits the GET form over the complete dataset; typing never hides loaded rows client-side.
    expect(c.rows.filter((r) => !r.hidden)).toHaveLength(3);
  });

  it("appends the next slice from the row fragment rather than reloading the page, and restates the group's count", async () => {
    const c = run([status()], page(), '<div class="rows"></div>');
    await c.settle();
    const more = c.list?.querySelector(".more-rows");
    const ev = more?.fire("click", { target: more });
    expect(ev?.defaultPrevented).toBe(true);
    await c.settle();
    // The shell, the rail, the header and the stylesheet are rendered once and never re-sent.
    expect(c.fetches.some((u) => u.startsWith("/findings/rows?"))).toBe(true);
    // The severity the list already ends on, so the slice does not repeat that group's header.
    expect(c.fetches.some((u) => u.includes("from=critical"))).toBe(true);
    expect(c.location.href).toBe("/findings");
    expect(c.list?.querySelectorAll(".row")).toHaveLength(5);
    // The appended rows continue the group already rendered rather than sitting in a block nothing counts.
    expect(c.list?.querySelectorAll(".rows")).toHaveLength(1);
    expect(c.list?.querySelector(".group .count")?.textContent).toBe("5 of 9");
    // Still exactly one row is tabbable, and it is the row the reader was already on.
    const tabbable = c.list?.querySelectorAll('.row[tabindex="0"]') ?? [];
    expect(tabbable).toHaveLength(1);
    expect(tabbable[0]?.getAttribute("href")).toBe("/f/row0");
    // The spent link is gone; the slice's own link asks for the page after this one and says how many it loads.
    const next = c.list?.querySelectorAll(".more-rows") ?? [];
    expect(next).toHaveLength(1);
    expect(next[0]?.getAttribute("data-more")).toBe("3");
    expect(next[0]?.textContent).toBe("Load 4 more");
  });
});

describe("the command center's live poller (pages/now.ts)", () => {
  function nowPage() {
    const root = new El("html");
    const body = new El("body");
    root.appendChild(body);
    const clock = make("time", "clock", { "data-clock": "" });
    body.appendChild(clock);
    const ago = make("b", "", { "data-ago": "2026-10-19T14:00:00.000Z", "data-hb": "event" });
    body.appendChild(ago);
    // The rail's scan age: an hour and a bit ago, said in its largest unit.
    const coarse = make("span", "", { "data-ago": new Date(Date.now() - 3_900_000).toISOString(), "data-coarse": "" });
    body.appendChild(coarse);
    const live = make("div", "now", { "data-live-root": "", "data-page": "now", "data-version": "v1" });
    const sect = make("section", "now-sect", { "data-sect": "feed" });
    sect.appendChild(make("li", "feed-item", { "data-key": "act/a" }));
    live.appendChild(sect);
    body.appendChild(live);
    // What GET /now/live answers once the version moves: the same section with one new item on top.
    const fresh = make("div", "now", { "data-live-root": "", "data-page": "now", "data-version": "v2" });
    const next = make("section", "now-sect", { "data-sect": "feed" });
    next.appendChild(make("li", "feed-item", { "data-key": "act/b" }));
    next.appendChild(make("li", "feed-item", { "data-key": "act/a" }));
    fresh.appendChild(next);
    const document = Object.assign(root, {
      body,
      getElementById: () => null,
      createElement: (tag: string) => new El(tag),
      importNode: (node: El) => node.cloneDeep(),
      activeElement: null as El | null,
    });
    return { document, body, clock, ago, coarse, fresh };
  }

  it("ticks the clock, polls /live.json with its ETag, and swaps the sections in only when the version moves", async () => {
    const w = nowPage();
    const answers = [
      { status: 200, etag: '"v1.viewer"', body: { v: 1, live: true, version: "v1", heartbeat: {}, counters: {} } },
      { status: 304 },
      {
        status: 200,
        etag: '"v2.viewer"',
        body: { v: 1, live: true, version: "v2", heartbeat: { last_event_at: "2026-10-19T14:05:00Z" }, counters: {} },
      },
    ];
    let n = 0;
    const calls: { url: string; etag: string | null }[] = [];
    const fetch = (url: string, init?: { headers?: Record<string, string> }) => {
      calls.push({ url, etag: init?.headers?.["if-none-match"] ?? null });
      if (url === "/live.json") {
        const a = answers[Math.min(n++, answers.length - 1)] as (typeof answers)[number];
        return Promise.resolve({
          status: a.status,
          ok: a.status === 200,
          headers: { get: () => ("etag" in a ? a.etag : null) },
          json: () => Promise.resolve("body" in a ? a.body : null),
        });
      }
      return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve("<div>fragment</div>") });
    };
    class Parser {
      parseFromString() {
        return { querySelector: (sel: string) => (sel === "[data-live-root]" ? w.fresh : null) };
      }
    }
    const intervals: (() => void)[] = [];
    const reloads: number[] = [];
    new Function("document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", CONSOLE_JS)(
      w.document,
      fetch,
      (fn: () => void) => intervals.push(fn),
      () => 0,
      { href: "/", search: "", pathname: "/", reload: () => reloads.push(1) },
      Parser,
      {},
    );
    const settle = async () => {
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
    };
    // The header's clock has no seconds, so nothing in the header moves while a person reads.
    expect(w.clock.textContent).toMatch(/^\d\d:\d\d UTC$/);
    expect(w.ago.textContent).toMatch(/ ago$/);
    expect(w.coarse.textContent).toBe("1 h ago");
    const poll = intervals.at(-1) as () => void;
    poll();
    await settle();
    // Same version as the page was drawn from: no fragment.
    expect(calls.map((c) => c.url)).toEqual(["/live.json"]);
    poll();
    await settle();
    expect(calls[1]).toEqual({ url: "/live.json", etag: '"v1.viewer"' });
    poll();
    await settle();
    expect(calls.map((c) => c.url)).toEqual(["/live.json", "/live.json", "/live.json", "/now/live?page=now"]);
    const root = w.body.querySelector("[data-live-root]");
    const keys = (root?.querySelectorAll("[data-key]") ?? []).map((e) => e.getAttribute("data-key"));
    expect(keys).toEqual(["act/b", "act/a"]);
    // The new item is marked so it slides in; the one the tab already had is not.
    const items = root?.querySelectorAll("[data-key]") ?? [];
    expect(items[0]?.className).toContain("is-new");
    expect(items[1]?.className).not.toContain("is-new");
    // The heartbeat moved with the answer.
    expect(w.ago.getAttribute("data-ago")).toBe("2026-10-19T14:05:00Z");
    expect(reloads).toEqual([]);
  });

  // Review finding: only Now polled, so an attack that began while the keeper read Findings or a decision left that
  // page as it was. Every shell page carries the strip and the rail's live counts, and the same poll keeps them current.
  it("lights the attack strip and the rail counts on a page that is not Now, and marks an unread answer stale without a reload", async () => {
    const root = new El("html");
    const body = new El("body");
    root.appendChild(body);
    const nav = make("div", "nav");
    const nowLink = make("a", "", { href: "/" });
    const casesLink = make("a", "", { href: "/cases" });
    nav.appendChild(nowLink);
    nav.appendChild(casesLink);
    body.appendChild(nav);
    const strip = make("p", "attack-strip", { "data-attack-strip": "" });
    strip.hidden = true;
    strip.appendChild(make("b", ""));
    strip.appendChild(make("span", "", { "data-attack-text": "" }));
    strip.appendChild(make("a", "", { "data-attack-link": "", href: "/cases" }));
    body.appendChild(strip);
    const document = Object.assign(root, {
      body,
      getElementById: () => null,
      createElement: (tag: string) => new El(tag),
      importNode: (node: El) => node.cloneDeep(),
      activeElement: null as El | null,
    });
    const id = "a".repeat(64);
    const answers: unknown[] = [
      {
        v: 1,
        live: true,
        version: "v1",
        heartbeat: {},
        counters: { needs_you: 2, active: 1, suspected: 0 },
        cases: [{ case_id: id, status: "active_attack", headline: "A leaked key <b>is</b> running a swarm." }],
      },
      { v: 1, live: false, reason: "unread", at: "2026-10-19T14:00:00Z", words: "could not read" },
      { v: 1, live: true, version: "v2", heartbeat: {}, counters: { needs_you: 0, active: 0 }, cases: [] },
    ];
    let n = 0;
    const urls: string[] = [];
    const fetch = (url: string) => {
      urls.push(url);
      const a = answers[Math.min(n++, answers.length - 1)];
      return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve(a) });
    };
    const intervals: (() => void)[] = [];
    const reloads: number[] = [];
    new Function("document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", CONSOLE_JS)(
      document,
      fetch,
      (fn: () => void) => intervals.push(fn),
      () => 0,
      { href: "/findings", search: "", pathname: "/findings", reload: () => reloads.push(1) },
      class {},
      {},
    );
    const settle = async () => {
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
    };
    const poll = intervals.at(-1) as () => void;
    poll();
    await settle();
    expect(urls).toEqual(["/live.json"]);
    expect(strip.hidden).toBe(false);
    expect(strip.querySelector("b")?.textContent).toBe("Attack in progress");
    // Written as text: the headline's markup stays characters.
    expect(strip.querySelector("[data-attack-text]")?.textContent).toBe("A leaked key <b>is</b> running a swarm.");
    expect(strip.querySelector("[data-attack-link]")?.getAttribute("href")).toBe(`/c/${id}`);
    expect(nowLink.querySelector(".count")).toBeNull();
    expect(casesLink.querySelector(".count")?.textContent).toBe("1");
    poll();
    await settle();
    // Could not read: said in the strip, never a reload into "not running".
    expect(strip.hidden).toBe(false);
    expect(strip.className).toContain("strip-unread");
    expect(strip.querySelector("b")?.textContent).toBe("Could not read the agent");
    expect(reloads).toEqual([]);
    poll();
    await settle();
    expect(strip.hidden).toBe(true);
    expect(casesLink.querySelector(".count")).toBeNull();
    expect(reloads).toEqual([]);
  });

  // The case page opened just after the signature: one item waits. Half a minute later the attack is contained and
  // three items wait. The page stays open the whole time.
  it("keeps the 'Needs you' number in the menu current on a page that stays open", async () => {
    const root = new El("html");
    const body = new El("body");
    root.appendChild(body);
    const nav = make("div", "nav");
    const needsLink = make("a", "", { href: "/needs" });
    const drawn = make("span", "count");
    drawn.textContent = "1";
    needsLink.appendChild(drawn);
    nav.appendChild(needsLink);
    body.appendChild(nav);
    // Every shell page carries the strip, empty while no attack is live.
    const strip = make("p", "attack-strip", { "data-attack-strip": "" });
    strip.hidden = true;
    strip.appendChild(make("b", ""));
    strip.appendChild(make("span", "", { "data-attack-text": "" }));
    strip.appendChild(make("a", "", { "data-attack-link": "" }));
    body.appendChild(strip);
    const document = Object.assign(root, {
      body,
      getElementById: () => null,
      createElement: (tag: string) => new El(tag),
      importNode: (node: El) => node.cloneDeep(),
      activeElement: null as El | null,
    });
    const answers = [1, 3, 0].map((needs_you, i) => ({
      v: 1,
      live: true,
      version: `v${i}`,
      heartbeat: {},
      counters: { needs_you, active: 0, suspected: 0, contained: 1 },
      cases: [],
    }));
    let n = 0;
    const fetch = () => {
      const a = answers[Math.min(n++, answers.length - 1)];
      return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve(a) });
    };
    const intervals: (() => void)[] = [];
    new Function("document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", CONSOLE_JS)(
      document,
      fetch,
      (fn: () => void) => intervals.push(fn),
      () => 0,
      { href: "/c/x", search: "", pathname: "/c/x", reload: () => undefined },
      class {},
      {},
    );
    const poll = intervals.at(-1) as () => void;
    const shown: (string | undefined)[] = [];
    for (const _ of answers) {
      poll();
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
      shown.push(needsLink.querySelector(".count")?.textContent);
    }
    expect(shown).toEqual(["1", "3", undefined]);
  });

  it("paints the foot: an open attack on its own line, and Warden's one state in the words of the server", async () => {
    const root = new El("html");
    const body = new El("body");
    root.appendChild(body);
    const strip = make("p", "attack-strip", { "data-attack-strip": "" });
    strip.hidden = true;
    strip.appendChild(make("b", ""));
    const text = make("span", "", { "data-attack-text": "" });
    strip.appendChild(text);
    strip.appendChild(make("a", "", { "data-attack-link": "", href: "/cases" }));
    body.appendChild(strip);
    const attack = make("a", "pill health health-under-attack", { "data-rail-attack": "" });
    attack.hidden = true;
    const status = make("a", "pill health health-watching", { "data-rail-status": "" });
    status.textContent = "Warden: working";
    const box = make("div", "warden-alert", { "data-warden-alert": "not-watching" });
    for (const el of [box, attack, status]) body.appendChild(el);
    const document = Object.assign(root, {
      body,
      getElementById: () => null,
      createElement: (tag: string) => new El(tag),
      createTextNode: (t: string) => Object.assign(new El("#text"), { textContent: t }),
      importNode: (node: El) => node.cloneDeep(),
      activeElement: null as El | null,
    });
    const a = "a".repeat(64);
    const b = "b".repeat(64);
    const answer = (version: string, cases: unknown[], kind: string, label: string) => ({
      v: 1,
      live: true,
      version,
      heartbeat: {},
      counters: {},
      cases,
      verdict: { kind, label },
    });
    const answers: unknown[] = [
      answer(
        "v1",
        [
          { case_id: a, status: "active_attack", headline: "A key of ‹ci-deploy-bot› is used." },
          { case_id: b, status: "active_attack", headline: "x" },
        ],
        "action_needed",
        "Warden: not watching",
      ),
      { v: 1, live: false, reason: "unread", at: "2026-10-19T14:00:00Z", words: "could not read" },
      answer("v2", [{ case_id: a, status: "contained" }], "working_with_gaps", "Warden: working, 3 gaps"),
      answer("v3", [], "working", "Warden: working"),
      answer("v4", [], "no such state", "anything"),
    ];
    let n = 0;
    const fetch = () => {
      const ans = answers[Math.min(n++, answers.length - 1)];
      return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve(ans) });
    };
    const intervals: (() => void)[] = [];
    new Function("document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", CONSOLE_JS)(
      document,
      fetch,
      (fn: () => void) => intervals.push(fn),
      () => 0,
      { href: "/findings", search: "", pathname: "/findings", reload: () => undefined },
      class {},
      {},
    );
    const poll = async () => {
      (intervals.at(-1) as () => void)();
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
    };
    const foot = () => [attack.hidden ? null : attack.textContent, status.textContent, status.className];
    await poll();
    expect(strip.hidden).toBe(false);
    const open = ["Active attack: 2 cases", "Warden: not watching", "pill health health-failing"];
    expect(foot()).toEqual(open);
    expect(attack.getAttribute("href")).toBe(`/c/${a}`);
    // The strip's name is a chip built from elements, its ‹› kept as text for a screen reader and for copy.
    const chip = text.childNodes.find((c) => c.className === "nm");
    expect(chip?.childNodes.map((c) => c.textContent)).toEqual(["‹", "ci-deploy-bot", "›"]);
    expect(text.childNodes.map((c) => (c.className === "nm" ? "[chip]" : c.textContent))).toEqual([
      "A key of ",
      "[chip]",
      " is used.",
    ]);
    // A record that could not be read says nothing new: the attack stays in sight.
    await poll();
    expect(foot()).toEqual(open);
    expect(box.hidden).toBe(false);
    await poll();
    expect(foot()).toEqual([null, "Warden: working, 3 gaps", "pill health health-look"]);
    expect([attack.textContent, attack.getAttribute("href")]).toEqual(["", null]);
    // The red box goes with the red state.
    expect(box.hidden).toBe(true);
    const good = [null, "Warden: working", "pill health health-watching"];
    await poll();
    expect(foot()).toEqual(good);
    await poll();
    expect(foot()).toEqual(good);
  });

  it("keeps a live Now page and marks it stale when /live.json says unread, and reloads only when the source goes away", async () => {
    const root = new El("html");
    const body = new El("body");
    root.appendChild(body);
    const head = make("span", "livehead", { "data-livehead": "" });
    body.appendChild(head);
    body.appendChild(make("div", "now", { "data-live-root": "", "data-page": "now", "data-version": "v1" }));
    const document = Object.assign(root, {
      body,
      getElementById: () => null,
      createElement: (tag: string) => new El(tag),
      importNode: (node: El) => node.cloneDeep(),
      activeElement: null as El | null,
    });
    const answers: unknown[] = [
      { v: 1, live: false, reason: "unread", at: "2026-10-19T14:00:00Z", words: "x" },
      { v: 1, live: false, version: "v1", at: "2026-10-19T14:00:00Z", heartbeat: {}, counters: {} },
      { v: 1, live: true, version: "v1", heartbeat: {}, counters: {} },
      { v: 1, live: false, reason: "none", at: "2026-10-19T14:00:00Z", words: "x" },
    ];
    let n = 0;
    const fetch = () => {
      const a = answers[Math.min(n++, answers.length - 1)];
      return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve(a) });
    };
    const intervals: (() => void)[] = [];
    const reloads: number[] = [];
    new Function("document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", CONSOLE_JS)(
      document,
      fetch,
      (fn: () => void) => intervals.push(fn),
      () => 0,
      { href: "/", search: "", pathname: "/", reload: () => reloads.push(1) },
      class {},
      {},
    );
    const settle = async () => {
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
    };
    const poll = intervals.at(-1) as () => void;
    poll();
    await settle();
    expect(reloads).toEqual([]);
    expect(head.querySelector(".stale-mark")?.textContent).toBe("Stale: could not read the agent");
    poll();
    await settle();
    expect(reloads).toEqual([]);
    expect(head.querySelector(".stale-mark")).not.toBeNull();
    poll();
    await settle();
    expect(head.querySelector(".stale-mark")).toBeNull();
    poll();
    await settle();
    expect(reloads).toEqual([1]);
  });
});

describe("a lost connection", () => {
  type Answer = "ok" | "drop" | "hang" | "ended" | 401 | 403 | 503;
  const T0 = Date.UTC(2026, 9, 19, 14, 0, 0);

  function open() {
    const root = new El("html");
    const content = make("div", "content");
    const header = make("header", "pagehead");
    const head = make("span", "livehead", { "data-livehead": "" });
    const clock = make("time", "clock", { "data-clock": "" });
    const ago = make("b", "", { "data-ago": new Date(T0 - 5000).toISOString() });
    const left = make("b", "", { "data-left": new Date(T0 + 600_000).toISOString() });
    for (const el of [clock, ago, left]) head.appendChild(el);
    header.appendChild(head);
    content.appendChild(header);
    content.appendChild(make("p", "attack-strip", { "data-attack-strip": "" }));
    root.appendChild(content);
    const document = Object.assign(root, {
      body: content,
      documentElement: root,
      hidden: false,
      getElementById: () => null,
      createElement: (tag: string) => new El(tag),
      createTextNode: (text: string) => Object.assign(new El("#text"), { textContent: text }),
      importNode: (node: El) => node.cloneDeep(),
      activeElement: null as El | null,
    });
    const net = { answer: "ok" as Answer, onLine: true };
    let now = T0;
    const urls: { url: string; redirect?: string }[] = [];
    const fetch = (url: string, init: { redirect?: string } = {}) => {
      urls.push({ url, ...(init.redirect === undefined ? {} : { redirect: init.redirect }) });
      if (net.answer === "hang") return new Promise(() => undefined);
      if (net.answer === "ended" && init.redirect === "manual")
        return Promise.resolve({ status: 0, ok: false, type: "opaqueredirect" });
      if (net.answer === "drop" || net.answer === "ended") return Promise.reject(new TypeError("Failed to fetch"));
      const status = net.answer === "ok" ? 200 : net.answer;
      return Promise.resolve({
        status,
        ok: status === 200,
        headers: { get: () => null },
        json: () => Promise.resolve({ v: 1, live: true, version: "v1", heartbeat: {}, counters: {}, cases: [] }),
      });
    };
    const intervals: (() => void)[] = [];
    class FakeDate extends Date {
      constructor(at?: number) {
        super(at ?? now);
      }
      static override now() {
        return now;
      }
    }
    const names = ["document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", "Date"];
    // The page's own shared reader (live-poll.ts) has its own tests; here every poll is a request.
    new Function(...names, CONSOLE_JS.replaceAll("doc.wardenPollLive || fetch", "fetch"))(
      document,
      fetch,
      (fn: () => void) => intervals.push(fn),
      () => 0,
      { href: "/cases?q=a", search: "?q=a", pathname: "/cases", reload: () => undefined },
      class {},
      {
        get onLine() {
          return net.onLine;
        },
      },
      FakeDate,
    );
    const [tick, poll] = intervals.slice(-2) as [() => void, () => void];
    const settle = async () => {
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
    };
    const step = async (answer: Answer, ms = 2500) => {
      net.answer = answer;
      now += ms;
      poll();
      tick();
      await settle();
    };
    const wait = async (ms: number) => {
      now += ms;
      tick();
      await settle();
    };
    const note = content.querySelector("[data-connection]") as El;
    const text = () => note.textContent + note.childNodes.map((n) => n.textContent).join("");
    return { root, header, head, clock, ago, left, note, text, net, urls, step, wait };
  }

  it("says so after two polls without an answer, under the header, and stands the clock and ages at the last answer", async () => {
    const w = open();
    expect(w.header.nextElementSibling).toBe(w.note);
    expect(w.note.getAttribute("role")).toBe("status");
    expect(w.note.hidden).toBe(true);
    await w.step("ok");
    await w.step("drop");
    expect(w.note.hidden).toBe(true);
    await w.step("drop");
    expect(w.note.hidden).toBe(false);
    expect(w.text()).toBe("Connection lost. Showing data from 14:00:02 UTC. Retrying.");
    expect(w.clock.textContent).toBe("14:00 UTC");
    expect(w.head.className).toContain("stale");
    expect(w.head.querySelector(".stale-mark")?.textContent).toBe("Stale");
    expect(w.root.hasAttribute("data-disconnected")).toBe(true);
    const age = w.ago.textContent;
    const left = w.left.textContent;
    await w.wait(60_000);
    expect(w.clock.textContent).toBe("14:00 UTC");
    expect(w.ago.textContent).toBe(age);
    // The time left to sign runs on: a plan lapses whether or not the page is connected.
    expect(w.left.textContent).not.toBe(left);
  });

  it("clears the strip and resumes the clock on the next good answer", async () => {
    const w = open();
    await w.step("ok");
    await w.step("drop");
    await w.step("drop");
    expect(w.note.hidden).toBe(false);
    await w.step("ok", 5000);
    expect(w.note.hidden).toBe(true);
    expect(w.text()).toBe("");
    expect(w.root.hasAttribute("data-disconnected")).toBe(false);
    expect(w.head.className).toBe("livehead");
    expect(w.head.querySelector(".stale-mark")).toBeNull();
    await w.step("ok", 60_000);
    expect(w.clock.textContent).toBe("14:01 UTC");
    // One miss is not a pattern: the count starts again.
    await w.step("drop");
    expect(w.note.hidden).toBe(true);
  });

  it("counts a server error as no answer, and a request that hangs for ten seconds", async () => {
    const w = open();
    await w.step("ok");
    await w.step(503);
    await w.step(503);
    expect(w.text()).toContain("Connection lost.");
    const hung = open();
    await hung.step("ok");
    await hung.step("hang");
    await hung.wait(9000);
    expect(hung.note.hidden).toBe(true);
    await hung.wait(1000);
    expect(hung.text()).toContain("Connection lost.");
  });

  it("does not take a repeated answer for a new one while the browser is offline", async () => {
    const w = open();
    await w.step("ok");
    w.net.onLine = false;
    await w.step("ok");
    expect(w.text()).toContain("Connection lost.");
    w.net.onLine = true;
    await w.step("ok");
    expect(w.note.hidden).toBe(true);
  });

  it.each([401, 403] as const)(
    "says the person is signed out on a %s, with the way back to this page",
    async (code) => {
      const w = open();
      await w.step("ok");
      await w.step(code);
      expect(w.note.hidden).toBe(false);
      expect(w.text()).toBe("You are signed out. Sign in again.");
      expect(w.note.querySelector("a")?.getAttribute("href")).toBe("/cases?q=a");
      await w.step("ok");
      expect(w.note.hidden).toBe(true);
    },
  );

  it("tells a session that ended (the load balancer's redirect) from a dropped network", async () => {
    const w = open();
    await w.step("ok");
    await w.step("ended");
    await w.step("ended");
    expect(w.urls.at(-1)).toEqual({ url: "/live.json", redirect: "manual" });
    expect(w.text()).toBe("You are signed out. Sign in again.");
  });
});

describe("a link into a closed fold", () => {
  it("opens every fold around its target, on load and when it is followed on the same page", () => {
    interface Part {
      fold: boolean;
      open: boolean;
      parentElement: Part | null;
      closest(sel: string): Part | null;
      scrollIntoView(): void;
    }
    let shown = 0;
    const part = (parentElement: Part | null, fold: boolean): Part => ({
      fold,
      open: false,
      parentElement,
      closest() {
        let at: Part | null = this;
        while (at !== null && !(at.fold && !at.open)) at = at.parentElement;
        return at;
      },
      scrollIntoView: () => {
        shown += 1;
      },
    });
    const outer = part(null, true);
    const inner = part(outer, true);
    const target = part(inner, false);
    const location = { hash: "#target" };
    let follow = (): void => undefined;
    new Function("document", "location", "window", FOLD_TARGET_JS)(
      { getElementById: (id: string) => (id === "target" ? target : null) },
      location,
      {
        addEventListener: (_type: string, fn: () => void) => {
          follow = fn;
        },
      },
    );
    expect([outer.open, inner.open, shown]).toEqual([true, true, 1]);
    outer.open = false;
    location.hash = "#elsewhere";
    follow();
    expect([outer.open, shown]).toEqual([false, 1]);
    location.hash = "#target";
    follow();
    expect([outer.open, shown]).toEqual([true, 2]);
  });
});

describe("the ring on Now's one action", () => {
  // A page of three nodes: the live root, the banner's one action and the line that says what it does.
  function now(opts: { action?: boolean; page?: string } = {}) {
    const attrs = new Map<string, Map<string, string>>();
    const node = (name: string) => {
      const a = new Map<string, string>();
      attrs.set(name, a);
      return {
        hasAttribute: (k: string) => a.has(k),
        setAttribute: (k: string, v: string) => {
          a.set(k, v);
        },
      };
    };
    const root = node("root");
    const act = node("act");
    const coach = node("coach");
    const listeners = new Map<string, (() => void)[]>();
    const doc = {
      hidden: false,
      querySelector(sel: string) {
        if (sel === `[data-live-root][data-page="now"]`) return (opts.page ?? "now") === "now" ? root : null;
        if (sel === "[data-live-root] a[data-primary]") return opts.action === false ? null : act;
        if (sel === "[data-live-root] [data-coach]") return opts.action === false ? null : coach;
        return null;
      },
      addEventListener(type: string, fn: () => void) {
        listeners.set(type, [...(listeners.get(type) ?? []), fn]);
      },
    };
    let t = 1_000_000;
    let tick: (() => void) | null = null;
    new Function("document", "setTimeout", "Date", NOW_COACH_JS)(
      doc,
      (fn: () => void) => {
        tick = fn;
        return 0;
      },
      { now: () => t },
    );
    const wait = (ms: number) => {
      for (let i = 0; i < ms / 1000; i += 1) {
        t += 1000;
        const next = tick;
        tick = null;
        next?.();
      }
    };
    const fire = (type: string) => {
      for (const fn of listeners.get(type) ?? []) fn();
    };
    return { act, wait, fire, attrs, doc, armed: () => tick !== null };
  }

  it("rings the action after 20 s with no input while the plan waits", () => {
    const w = now();
    w.wait(19_000);
    expect(w.act.hasAttribute("data-coached")).toBe(false);
    w.wait(1_000);
    expect(w.act.hasAttribute("data-coached")).toBe(true);
  });

  it("starts the 20 s again on any input, and keeps the ring once shown", () => {
    const w = now();
    w.wait(15_000);
    w.fire("keydown");
    w.wait(15_000);
    expect(w.act.hasAttribute("data-coached")).toBe(false);
    w.fire("pointermove");
    w.wait(19_000);
    expect(w.act.hasAttribute("data-coached")).toBe(false);
    w.wait(2_000);
    expect(w.act.hasAttribute("data-coached")).toBe(true);
    w.fire("pointerdown");
    w.wait(1_000);
    expect(w.act.hasAttribute("data-coached")).toBe(true);
  });

  it("does nothing with no action to point at, or off Now", () => {
    const none = now({ action: false });
    none.wait(30_000);
    expect(none.act.hasAttribute("data-coached")).toBe(false);
    expect(now({ page: "cases" }).armed()).toBe(false);
  });

  it("counts a hidden tab as not idle", () => {
    const w = now();
    w.doc.hidden = true;
    w.wait(30_000);
    w.doc.hidden = false;
    w.wait(1_000);
    expect(w.act.hasAttribute("data-coached")).toBe(false);
  });

  it("is part of the console's one script", () => {
    expect(CONSOLE_JS).toContain(NOW_COACH_JS);
  });
});

// The shell's attack strip and rail badge as the server draws them on a quiet page, read into the stand-in DOM: the
// same nodes the poller later fills.
function parseHtml(markup: string): El[] {
  const top = new El("#root");
  let at = top;
  for (const m of markup.matchAll(/<(\/?)([a-z]+)([^>]*)>|([^<]+)/g)) {
    const [, close, tag, rest, text] = m;
    if (text !== undefined) {
      at.textContent += text;
      continue;
    }
    if (close === "/") {
      at = at.parentNode ?? top;
      continue;
    }
    const el = new El(tag as string);
    for (const a of (rest ?? "").matchAll(/([a-z-]+)(?:="([^"]*)")?/g)) {
      const [, name, value] = a;
      if (name === "hidden") el.hidden = true;
      else el.setAttribute(name as string, value ?? "");
    }
    at.appendChild(el);
    at = el;
  }
  return top.childNodes;
}

describe("the shell's live status on a quiet page", () => {
  it("draws its attack nodes empty, and the poller writes words only while an attack is live", async () => {
    const live = { kind: "ok" as const, needsYou: 0, openCases: 0, attack: null };
    const quiet = `${attackStripHtml(live)}${railBadgeHtml(railState(live), healthPill("OK"))}`;
    const root = new El("html");
    const body = new El("body");
    root.appendChild(body);
    for (const el of parseHtml(quiet)) body.appendChild(el);
    const strip = body.querySelector("[data-attack-strip]") as El;
    const rail = body.querySelector("[data-rail-attack]") as El;
    const nodes = [strip, ...strip.descendants(), rail];
    const said = () => nodes.map((n) => n.textContent).join("");
    expect(strip.hidden).toBe(true);
    expect(rail.hidden).toBe(true);
    expect(said()).toBe("");
    const document = Object.assign(root, {
      body,
      getElementById: () => null,
      createElement: (tag: string) => new El(tag),
      createTextNode: (t: string) => Object.assign(new El("#text"), { textContent: t }),
      importNode: (node: El) => node.cloneDeep(),
      activeElement: null as El | null,
    });
    const id = "a".repeat(64);
    const answers: unknown[] = [
      {
        v: 1,
        live: true,
        version: "v1",
        heartbeat: {},
        counters: { active: 1 },
        cases: [{ case_id: id, status: "active_attack", headline: "A leaked key is breaking in." }],
      },
      { v: 1, live: true, version: "v2", heartbeat: {}, counters: {}, cases: [] },
    ];
    let n = 0;
    const fetch = () => {
      const a = answers[Math.min(n++, answers.length - 1)];
      return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve(a) });
    };
    const intervals: (() => void)[] = [];
    new Function("document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", CONSOLE_JS)(
      document,
      fetch,
      (fn: () => void) => intervals.push(fn),
      () => 0,
      { href: "/findings", search: "", pathname: "/findings", reload: () => undefined },
      class {},
      {},
    );
    const settle = async () => {
      for (let i = 0; i < 12; i += 1) await Promise.resolve();
    };
    const poll = intervals.at(-1) as () => void;
    poll();
    await settle();
    expect(strip.hidden).toBe(false);
    expect(said()).toContain("Attack in progress");
    poll();
    await settle();
    expect(strip.hidden).toBe(true);
    expect(rail.hidden).toBe(true);
    expect(said()).toBe("");
  });
});

describe("the live record between two answers", () => {
  const T0 = Date.UTC(2026, 9, 19, 14, 0, 0);
  const CASE = "a".repeat(64);
  const HEADLINE = "A leaked key is breaking in.";
  const ATTACK = { case_id: CASE, status: "active_attack", headline: HEADLINE };
  const WORKING = { kind: "working", label: footWords("working") };
  const RED = { kind: "action_needed", label: footWords("not-watching") };
  const ok = (over: object = {}) => ({
    v: 1,
    live: true,
    verdict: WORKING,
    version: "v1",
    heartbeat: {},
    counters: {},
    cases: [],
    ...over,
  });
  // An answer read from a record that is old: no reason, the whole record, and the server's own stale need.
  const behind = (over: object = {}) =>
    ok({ live: false, stale: true, snapshot_age_s: 1200, counters: { needs_you: 1 }, ...over });

  const say = (tag: string, text: string, attrs: Record<string, string> = {}, ...kids: El[]) => {
    const el = make(tag, "", attrs);
    el.textContent = text;
    for (const kid of kids) el.appendChild(kid);
    return el;
  };
  const sect = (name: string, ...kids: El[]) => say("section", "", { "data-sect": name }, ...kids);
  const home = (version: string | null, attrs: Record<string, string>, ...kids: El[]) =>
    say(
      "div",
      "",
      { "data-live-root": "", "data-page": "now", ...(version === null ? {} : { "data-version": version }), ...attrs },
      ...kids,
    );

  /** As in a browser: the text of an element is the text of its children, and writing it takes them out. */
  const written = (el: El): El => {
    let own = "";
    return Object.defineProperty(el, "textContent", {
      get: () => own + el.childNodes.map((c) => c.textContent).join(""),
      set: (t: string) => {
        for (const c of [...el.childNodes]) el.removeChild(c);
        own = t;
      },
    });
  };

  function open(first: unknown, live: El | null = null) {
    const root = new El("html");
    const body = new El("body");
    root.appendChild(body);
    const head = make("span", "livehead", { "data-livehead": "" });
    const strip = make("p", "attack-strip", { "data-attack-strip": "", role: "status" });
    strip.hidden = true;
    const word = make("b", "");
    const text = make("span", "", { "data-attack-text": "" });
    for (const el of [word, text, make("a", "", { "data-attack-link": "" })]) strip.appendChild(el);
    const attack = make("a", "pill health health-under-attack", { "data-rail-attack": "" });
    attack.hidden = true;
    const rail = make("a", "pill health health-watching", { "data-rail-status": "" });
    rail.textContent = WORKING.label;
    const box = make("div", "warden-alert", { "data-warden-alert": "working" });
    box.hidden = true;
    const updates = make("p", "sr-only", { "data-attack-updates": "" });
    for (const el of [head, strip, attack, rail, box, updates]) body.appendChild(el);
    if (live !== null) body.appendChild(live);
    El.focusedEl = null;
    const document = Object.assign(root, {
      body,
      getElementById: () => null,
      createElement: (tag: string) => written(new El(tag)),
      createTextNode: (t: string) => Object.assign(new El("#text"), { textContent: t }),
      importNode: (node: El) => node.cloneDeep(),
    });
    Object.defineProperty(document, "activeElement", { get: () => El.focusedEl });
    const server = { live: first, now: { key: "k1" }, sections: [] as (El | 503 | "drop")[] };
    let now = T0;
    const asked: number[] = [];
    const reloads: number[] = [];
    let sent: El | null = null;
    const answer = (body: unknown, etag: string | null = null) => ({
      status: 200,
      ok: true,
      headers: { get: () => etag },
      json: () => Promise.resolve(body),
    });
    const fetch = (url: string, init: { headers: Record<string, string> }) => {
      if (url === "/api/now") return Promise.resolve(answer(server.now));
      if (url === "/live.json") {
        const tag = JSON.stringify(server.live);
        if (init.headers["if-none-match"] === tag) return Promise.resolve({ status: 304, ok: false });
        return Promise.resolve(answer(server.live, tag));
      }
      asked.push(now - T0);
      const next = server.sections.length > 1 ? server.sections.shift() : server.sections[0];
      if (next === "drop") return Promise.reject(new TypeError("Failed to fetch"));
      if (!(next instanceof El)) return Promise.resolve({ status: 503, ok: false });
      sent = next;
      return Promise.resolve({ status: 200, ok: true, text: () => Promise.resolve("sections") });
    };
    const timers = new Map<number, () => void>();
    class FakeDate extends Date {
      constructor(at?: number) {
        super(at ?? now);
      }
      static override now() {
        return now;
      }
    }
    class Parser {
      parseFromString() {
        return { querySelector: () => sent };
      }
    }
    const names = ["document", "fetch", "setInterval", "setTimeout", "location", "DOMParser", "navigator", "Date"];
    new Function(...names, CONSOLE_JS)(
      document,
      fetch,
      (fn: () => void, ms: number) => timers.set(ms, fn),
      () => 0,
      { href: "/", search: "", pathname: "/", reload: () => reloads.push(1) },
      Parser,
      {},
      FakeDate,
    );
    const run = async (every: number, body?: unknown) => {
      if (body !== undefined) server.live = body;
      now += every;
      timers.get(every)?.();
      for (let i = 0; i < 30; i += 1) await Promise.resolve();
    };
    return {
      body,
      strip,
      word,
      text,
      attack,
      rail,
      box,
      updates,
      server,
      asked,
      reloads,
      mark: () => head.querySelector(".stale-mark")?.textContent,
      root: () => body.querySelector("[data-live-root]") as El,
      poll: (body?: unknown) => run(2500, body),
      check: () => run(15_000),
    };
  }

  describe("Health's own line about Warden, on a page that stays open", () => {
    type State = "fine" | "self-critical-new" | "unexpected-write" | "alarms-unread";
    /** The console's own pages and answers, with a state that the test sets. */
    async function health() {
      const h = await consoleHarness();
      h.clock.now = new Date(NOW);
      let state: State = "fine";
      const board = dashboardInput();
      const [sample] = board.findings;
      const critical = {
        ...sample,
        parked: undefined,
        rule_id: OWN_HEALTH_RULE,
        title: "Trail forwarder changed outside its template",
        severity: "critical",
        state: "NEW",
      } as NonNullable<typeof sample>;
      h.deps.store.dashboard = async () => ({ ...board, findings: state === "self-critical-new" ? [critical] : [] });
      h.deps.installAlarms = () => {
        const alarm = { name: "wardensec-unexpected-write", since: NOW.toISOString(), pages: true, condition: null };
        if (state === "alarms-unread") return Promise.resolve({ at: NOW.toISOString(), alarms: null });
        const now = state === "unexpected-write" ? ("ALARM" as const) : ("OK" as const);
        return Promise.resolve({ at: NOW.toISOString(), alarms: [{ ...alarm, state: now }] });
      };
      const quiet = await new DemoScenario("quiet", { wall: () => NOW.getTime() - 60_000 }).snapshot();
      const at = new Date(NOW.getTime() - 60_000).toISOString();
      h.deps.live = {
        version: async () => state,
        snapshot: async () => ({ ...quiet, at, cases: [], plans: [], needs_you: [] }),
      };
      const line = async (path: string) => {
        const { status, body } = await h.get(ALICE, path);
        expect(status, path).toBe(200);
        expect(body, path).not.toContain('<div class="warden-alert"');
        const [html] = /<section data-verdict=[\s\S]*?<p class="state-line"[\s\S]*?<\/p>/.exec(body) ?? [];
        const [section] = parseHtml(`${html}</section>`);
        const p = section?.querySelector("[data-health-state]") as El;
        const [text, kids] = [p.textContent, [...p.childNodes]];
        written(p).textContent = text;
        for (const kid of kids) p.appendChild(kid);
        return { section: section as El, p };
      };
      return {
        line,
        set: (next: State) => {
          state = next;
        },
        answer: async () => JSON.parse((await h.get(ALICE, "/live.json")).body),
        later: (minutes: number) => {
          h.clock.now = new Date(h.clock.now.getTime() + minutes * 60_000);
        },
      };
    }
    const looks = ({ section, p }: { section: El; p: El }) => ({
      lead: p.querySelector("b")?.textContent,
      link: [p.querySelector("a")?.getAttribute("href"), p.querySelector("a")?.textContent],
      state: p.getAttribute("data-health-state"),
      shell: [p.getAttribute("data-shell-state"), p.getAttribute("data-shell-verdict")],
      foot: p.getAttribute("data-verdict-label"),
      verdict: section.getAttribute("data-verdict"),
      role: p.getAttribute("role"),
    });

    it.each([
      ["/install", "fine"],
      ["/install", "self-critical-new"],
      ["/install/reference/health", "fine"],
      ["/install/reference/health", "self-critical-new"],
    ] as const)("%s opened while the state is %s follows every state to its words and link", async (path, start) => {
      const h = await health();
      h.set(start);
      const drawn = await h.line(path);
      const w = open(await h.answer(), drawn.section);
      await w.poll();
      const seen: string[] = [];
      for (const next of ["self-critical-new", "unexpected-write", "self-critical-new", "fine"] as const) {
        h.set(next);
        const answer = await h.answer();
        await w.poll(answer);
        const { verdict } = answer;
        const fresh = looks(await h.line(path));
        const link = [verdict.act?.href, verdict.act?.label];
        // What the page shows now is what a page opened now shows. Only a new list of gaps is elsewhere: on Home.
        expect(looks(drawn), next).toEqual(next === "fine" ? { ...fresh, link } : fresh);
        expect(looks(drawn).link, next).toEqual(link);
        expect(drawn.p.textContent, next).toContain(verdict.rest);
        expect(w.rail.textContent, next).toBe(verdict.label);
        expect(verdict.kind === "action_needed", next).toBe(next !== "fine");
        seen.push(verdict.act?.href);
      }
      expect(seen[0]).not.toBe(seen[1]);
      expect(drawn.section.parentNode).not.toBeNull();
    });

    it.each(["/install", "/install/reference/health"])(
      "%s says that the state is not known when a record that is behind says so, as a reload does",
      async (path) => {
        const h = await health();
        const drawn = await h.line(path);
        const w = open(await h.answer(), drawn.section);
        await w.poll();
        const calm = await h.answer();
        const before = drawn.p.getAttribute("data-health-state");
        expect(before).not.toBe("unknown");
        h.later(20);
        h.set("alarms-unread");
        const late = await h.answer();
        expect([late.live, late.reason, late.verdict.state]).toEqual([false, undefined, "unknown"]);
        await w.poll(late);
        expect(looks(drawn)).toEqual(looks(await h.line(path)));
        expect([w.rail.textContent, w.rail.className]).toEqual([footWords("unknown"), "pill health health-unknown"]);
        // An old record that calls the state good again proves nothing. A current one does.
        await w.poll({ ...calm, live: false, stale: true, snapshot_age_s: 1200 });
        expect(drawn.p.getAttribute("data-health-state")).toBe("unknown");
        await w.poll(calm);
        expect(drawn.p.getAttribute("data-health-state")).toBe(before);
      },
    );

    it("stays red while the record is behind or gone, and is written only when it changed", async () => {
      const h = await health();
      h.set("unexpected-write");
      const drawn = await h.line("/install");
      const w = open(await h.answer(), drawn.section);
      await w.poll();
      const words = drawn.p.querySelector("b");
      await w.poll();
      expect(drawn.p.querySelector("b")).toBe(words);
      h.set("fine");
      const calm = await h.answer();
      for (const late of [{ stale: true, snapshot_age_s: 1200 }, { reason: "none" }]) {
        await w.poll({ ...calm, live: false, ...late });
        expect(drawn.p.getAttribute("data-health-state")).toBe("check-install");
      }
      await w.poll(calm);
      expect(drawn.p.getAttribute("data-health-state")).not.toBe("check-install");
    });
  });

  it("keeps the attack strip and the pill lit when the record falls behind, and says it is behind", async () => {
    const w = open(ok({ cases: [ATTACK] }));
    await w.poll();
    expect([w.strip.hidden, w.text.textContent]).toEqual([false, HEADLINE]);
    await w.poll(behind({ cases: [ATTACK] }));
    expect(w.strip.hidden).toBe(false);
    expect(w.strip.getAttribute("role")).toBe("alert");
    expect(w.word.textContent).toBe("Attack in progress");
    expect(w.text.textContent).toBe(`${HEADLINE} The live record is behind.`);
    expect(w.strip.querySelector("[data-attack-link]")?.getAttribute("href")).toBe(`/c/${CASE}`);
    expect([w.attack.hidden, w.attack.textContent]).toEqual([false, "Active attack: 1 case"]);
    await w.poll(ok({ cases: [ATTACK] }));
    expect(w.text.textContent).toBe(HEADLINE);
  });

  it("lights the strip and the pill for an attack first heard of in a record that is behind", async () => {
    const w = open(behind({ cases: [ATTACK], lane: { state: "stalled" } }));
    await w.poll();
    expect([w.strip.hidden, w.word.textContent, w.attack.hidden]).toEqual([false, "Attack in progress", false]);
  });

  it("says nothing on a quiet install whose record is only between two writes", async () => {
    const w = open(behind({ lane: { state: "behind", incomplete: false } }));
    await w.poll();
    expect([w.strip.hidden, w.rail.textContent]).toEqual([true, WORKING.label]);
    // Past the server's own limit it is a warning. The script writes that limit out, so the two are held together here.
    await w.poll(behind({ snapshot_age_s: RECORD_STALE_MS / 1000 }));
    expect(w.strip.hidden).toBe(true);
    await w.poll(behind({ snapshot_age_s: RECORD_STALE_MS / 1000 + 1 }));
    expect(w.strip.hidden).toBe(false);
  });

  it.each([{ lane: { state: "stalled" } }, { lane: { state: "ok", incomplete: true } }])(
    "says the record is behind when its lane is not current: %j",
    async (lane) => {
      const w = open(ok());
      await w.poll();
      await w.poll(behind(lane));
      expect(w.strip.hidden).toBe(false);
      expect(w.strip.getAttribute("role")).toBe("status");
      expect(w.word.textContent).toBe("The live record is behind");
      expect(w.strip.querySelector("[data-attack-link]")?.getAttribute("href")).toBe("/install#health");
    },
  );

  it("never says all is well from a record that is behind, and raises the state from one", async () => {
    const w = open(ok());
    await w.poll();
    expect([w.rail.textContent, w.box.hidden]).toEqual([WORKING.label, true]);
    await w.poll(behind({ verdict: RED }));
    expect([w.rail.textContent, w.box.hidden]).toEqual([RED.label, false]);
    expect(w.rail.className).toBe("pill health health-failing");
    // An old record that says Warden works leaves the red foot and the red box alone.
    await w.poll(behind({ verdict: WORKING }));
    expect([w.rail.textContent, w.box.hidden]).toEqual([RED.label, false]);
    await w.poll(ok());
    expect([w.rail.textContent, w.rail.className, w.box.hidden]).toEqual([
      WORKING.label,
      "pill health health-watching",
      true,
    ]);
  });

  it("takes each worse state from a record that is behind, and no better or equal one", async () => {
    const GAPS = { kind: "working_with_gaps", label: footWords("gaps", 1) };
    const UNKNOWN = { kind: "working_with_gaps", label: footWords("unknown") };
    const straight = open(ok());
    await straight.poll();
    await straight.poll(behind({ verdict: UNKNOWN }));
    expect(straight.rail.textContent).toBe(UNKNOWN.label);
    const w = open(ok());
    await w.poll();
    for (const [verdict, shown] of [
      [GAPS, GAPS],
      [WORKING, GAPS],
      [UNKNOWN, UNKNOWN],
      [GAPS, UNKNOWN],
      [RED, RED],
      [UNKNOWN, RED],
    ] as const) {
      await w.poll(behind({ verdict }));
      expect(w.rail.textContent, verdict.label).toBe(shown.label);
    }
  });

  const TAMPER = {
    kind: "action_needed",
    label: "Warden: check the install",
    state: "check-install",
    lead: "Check your Warden install.",
    rest: "Warden's own access was used for a change.",
    act: { href: "/runbooks/SELF-revoke", label: "See what to do" },
  };
  /** As the server draws it on a page that opened in a good state: hidden, empty and with nowhere to go. */
  const emptyBox = (w: ReturnType<typeof open>) => {
    w.box.setAttribute("data-warden-alert", "");
    const shown = () => [
      w.box.hidden,
      w.box.querySelector("p")?.textContent ?? "",
      w.box.querySelector("a")?.getAttribute("href") ?? null,
      w.box.querySelector("a")?.textContent ?? null,
    ];
    return { shown };
  };

  it("shows the red box with its words and its link when an alarm starts while the page is open", async () => {
    const w = open(ok());
    const { shown } = emptyBox(w);
    await w.poll();
    expect(shown()).toEqual([true, "", null, null]);
    await w.poll(ok({ verdict: TAMPER }));
    expect(shown()).toEqual([false, `${TAMPER.lead} ${TAMPER.rest}`, TAMPER.act.href, TAMPER.act.label]);
    expect(w.box.getAttribute("data-warden-alert")).toBe("check-install");
    // Another red state takes the words and the link of the first.
    const stopped = {
      ...TAMPER,
      label: "Warden: not watching",
      state: "not-watching",
      lead: "Warden is not watching.",
      rest: "",
      act: { href: "/runs", label: "See why" },
    };
    await w.poll(ok({ verdict: stopped }));
    expect(shown()).toEqual([false, stopped.lead, "/runs", "See why"]);
    expect(w.box.querySelectorAll("a")).toHaveLength(1);
    expect(w.box.querySelectorAll("p")).toHaveLength(1);
    await w.poll(ok());
    expect(w.box.hidden).toBe(true);
  });

  it("says on Cases what a Warden that does not watch means for an empty list", async () => {
    const w = open(ok());
    const { shown } = emptyBox(w);
    w.box.setAttribute("data-quiet", "New cases may be missing.");
    await w.poll(ok({ verdict: { ...TAMPER, state: "not-watching" } }));
    expect(shown()[1]).toBe(`${TAMPER.lead} ${TAMPER.rest} New cases may be missing.`);
    await w.poll(ok({ verdict: TAMPER }));
    expect(shown()[1]).toBe(`${TAMPER.lead} ${TAMPER.rest}`);
  });

  it.each(["https://example.com/", "//example.com/", "/\\example.com", "javascript:alert(1)", "/a b", 7])(
    "draws no link to %j",
    async (href) => {
      const w = open(ok());
      const { shown } = emptyBox(w);
      await w.poll(ok({ verdict: { ...TAMPER, act: { href, label: "x" } } }));
      expect(shown()).toEqual([false, `${TAMPER.lead} ${TAMPER.rest}`, null, null]);
    },
  );

  it.each(["none", "unread"])(
    "raises the alarm without a live record (%s), and never lowers it from there",
    async (reason) => {
      const w = open(ok());
      const { shown } = emptyBox(w);
      await w.poll();
      const gone = (verdict: object) => ({ v: 1, live: false, reason, verdict });
      const unknown = { kind: "working_with_gaps", label: "Warden: state unknown", state: "unknown" };
      await w.poll(gone(unknown));
      expect([w.rail.textContent, w.rail.className]).toEqual([unknown.label, "pill health health-unknown"]);
      expect(w.box.hidden).toBe(true);
      await w.poll(gone(TAMPER));
      expect([w.rail.textContent, w.rail.className]).toEqual([TAMPER.label, "pill health health-failing"]);
      expect(shown()[0]).toBe(false);
      await w.poll(gone(unknown));
      expect([w.rail.textContent, w.box.hidden]).toEqual([TAMPER.label, false]);
      await w.poll(ok());
      expect([w.rail.textContent, w.box.hidden]).toEqual([WORKING.label, true]);
    },
  );

  it("keeps an attack in the foot until a current record no longer holds it", async () => {
    const w = open(ok({ cases: [ATTACK] }));
    await w.poll();
    await w.poll(behind());
    expect([w.attack.hidden, w.attack.textContent]).toEqual([false, "Active attack: 1 case"]);
    await w.poll({ v: 1, live: false, reason: "unread" });
    expect(w.attack.hidden).toBe(false);
    await w.poll(ok());
    expect([w.attack.hidden, w.attack.textContent]).toEqual([true, ""]);
  });

  it("still hides the strip when the agent is not running", async () => {
    const w = open(ok({ cases: [ATTACK] }));
    await w.poll();
    await w.poll({ v: 1, live: false, reason: "none" });
    expect([w.strip.hidden, w.word.textContent, w.text.textContent]).toEqual([true, "", ""]);
  });

  it("brings a behind record's new sections to Home, marks them, and never reloads the page", async () => {
    const w = open(ok(), home("v1", {}, sect("state", say("p", "one"))));
    await w.poll();
    w.server.sections = [home("v2", {}, sect("state", say("p", "two")))];
    await w.poll(behind({ version: "v2" }));
    await w.poll();
    expect(w.asked).toHaveLength(1);
    expect(w.root().querySelector("p")?.textContent).toBe("two");
    expect(w.mark()).toBe("Stale: the live record is behind");
    expect(w.reloads).toEqual([]);
  });

  it.each([503, "drop"] as const)("asks for the sections again after a %s", async (fault) => {
    const w = open(ok({ version: "v2" }), home("v1", {}, sect("state", say("p", "one"))));
    w.server.sections = [fault, home("v2", {}, sect("state", say("p", "two")))];
    await w.poll();
    expect(w.root().querySelector("p")?.textContent).toBe("one");
    await w.poll();
    expect(w.asked).toHaveLength(2);
    expect(w.root().querySelector("p")?.textContent).toBe("two");
    await w.poll();
    expect(w.asked).toHaveLength(2);
  });

  it("asks again when the state's own key moved and its sections did not arrive", async () => {
    const w = open(ok(), home("v1", { "data-now": "k1" }, sect("state", say("p", "one"))));
    w.server.now = { key: "k2" };
    w.server.sections = ["drop", home("v1", {}, sect("state", say("p", "two")))];
    await w.check();
    await w.check();
    expect(w.asked).toHaveLength(2);
    expect(w.root().querySelector("p")?.textContent).toBe("two");
    await w.check();
    expect(w.asked).toHaveLength(2);
  });

  it("asks again for a page whose record could not be read, which carries no version", async () => {
    const w = open(ok({ version: "v2" }), home("v1", {}, sect("state", say("p", "one"))));
    w.server.sections = [
      home(null, {}, sect("state", say("p", "Could not read"))),
      home("v2", {}, sect("state", say("p", "two"))),
    ];
    await w.poll();
    expect(w.root().querySelector("p")?.textContent).toBe("Could not read");
    await w.poll();
    expect(w.root().querySelector("p")?.textContent).toBe("two");
  });

  it("asks less and less often while the sections are refused, down to once a minute", async () => {
    const w = open(ok({ version: "v2" }), home("v1", {}, sect("state")));
    w.server.sections = [503];
    for (let i = 0; i < 120; i += 1) await w.poll();
    const gaps = w.asked.slice(1).map((at, i) => at - (w.asked[i] as number));
    expect(gaps[0]).toBe(2500);
    expect(gaps).toEqual([...gaps].sort((a, b) => a - b));
    expect(gaps.at(-1)).toBe(60_000);
  });

  it("keeps the same nodes when only a clock's words moved", async () => {
    const seen = (words: string) => sect("feed", say("b", words, { "data-ago": new Date(T0 - 5000).toISOString() }));
    const w = open(ok(), home("v1", {}, seen("5 s ago")));
    const before = w.body.querySelector("[data-sect]");
    w.server.sections = [home("v2", {}, seen("9 s ago"))];
    await w.poll(ok({ version: "v2" }));
    expect(w.asked).toHaveLength(1);
    expect(w.body.querySelector("[data-sect]")).toBe(before);
  });

  it("keeps the focus on the same control, or on its section's heading when the control is gone", async () => {
    const link = () => say("a", "Open the case", { href: "/c/1" });
    const state = (words: string, ...kids: El[]) => sect("state", say("h2", words), ...kids);
    const w = open(ok(), home("v1", {}, state("one", link())));
    const first = w.body.querySelector("[data-live-root] a") as El;
    first.focus();
    w.server.sections = [home("v2", {}, state("two", say("a", "Runs", { href: "/runs" }), link()))];
    await w.poll(ok({ version: "v2" }));
    expect(El.focusedEl).not.toBe(first);
    expect(El.focusedEl).toBe(w.root().querySelectorAll("a")[1]);
    w.server.sections = [home("v3", {}, state("three", say("a", "Runs", { href: "/runs" })))];
    await w.poll(ok({ version: "v3" }));
    expect(El.focusedEl).toBe(w.root().querySelector("h2"));
    expect(El.focusedEl?.getAttribute("tabindex")).toBe("-1");
    // The page's shape changed: the whole root is replaced, and the reader's place is kept the same way.
    w.server.sections = [home("v4", {}, sect("needs", say("h2", "Needs you")), state("four", link()))];
    await w.poll(ok({ version: "v4" }));
    expect(El.focusedEl).toBe(w.root().querySelectorAll("h2")[1]);
  });

  it("keeps open the one section the reader opened, among others with the same words", async () => {
    const fold = (attrs: Record<string, string> = {}) => say("details", "", attrs, say("summary", "Details"));
    const w = open(ok(), home("v1", {}, sect("state", fold(), fold({ open: "" }))));
    w.server.sections = [home("v2", {}, sect("state", say("p", "new"), fold(), fold()))];
    await w.poll(ok({ version: "v2" }));
    expect(w.root().querySelector("p")?.textContent).toBe("new");
    expect(
      w
        .root()
        .querySelectorAll("details")
        .map((d) => d.hasAttribute("open")),
    ).toEqual([false, true]);
  });

  it("says a new warning once in the page's own status line, not again with every redraw", async () => {
    const band = (since: string) =>
      sect("state", say("div", "", { role: "alert" }, say("b", since), make("h1", "band-head")));
    const alarm = (since: string) => {
      const s = band(since);
      (s.querySelector(".band-head") as El).textContent = "No scan has finished since 06:00.";
      return s;
    };
    const w = open(ok(), home("v1", {}, sect("state", say("p", "Watching"))));
    w.server.sections = [home("v2", {}, alarm("for 1 h"))];
    await w.poll(ok({ version: "v2" }));
    expect(w.updates.textContent).toBe("No scan has finished since 06:00.");
    expect(w.root().querySelector("[role=alert]")).toBeNull();
    w.updates.textContent = "";
    w.server.sections = [home("v3", {}, alarm("for 2 h"))];
    await w.poll(ok({ version: "v3" }));
    expect(w.root().querySelector("b")?.textContent).toBe("for 2 h");
    expect(w.updates.textContent).toBe("");
  });
});
