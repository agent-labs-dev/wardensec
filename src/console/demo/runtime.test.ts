// biome-ignore lint/style/noRestrictedImports: test only. The demo's client runtime runs in a realm of its own, as a browser runs it
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { CASE_OPEN_S, FIRST_CALL_S } from "../__fixtures__/scenarios.js";
import { DEMO_REPLAY_LEAD_S, DEMO_RUNTIME_WORDS, demoRuntimeJs } from "./runtime.js";

// The runtime's clock, deep links, replay countdown, plan pages and nearest chat answers, run over a small recording
// in a bare realm with a stand-in page: each element answers the selectors it is listed under.

const EPOCH = Date.UTC(2026, 8, 12, 10, 0, 0);
const PLAN_A = "01M2AGYYWRYNK4HB1551MR1JR4";
const PLAN_B = "01M2AH0KM896F570E4AANS0R9A";
const CASE = "c".repeat(64);
const FROM = FIRST_CALL_S - 20;

class El {
  attrs = new Map<string, string>();
  textContent = "";
  children: El[] = [];
  parentNode: El | null = null;
  classes = new Set<string>();
  classList = {
    add: (c: string) => this.classes.add(c),
    remove: (c: string) => this.classes.delete(c),
    contains: (c: string) => this.classes.has(c),
  };
  className = "";
  nonce = "";
  style = { setProperty: () => undefined };
  constructor(
    readonly tag: string,
    readonly inner: Record<string, El> = {},
  ) {}
  getAttribute(n: string) {
    return this.attrs.get(n) ?? null;
  }
  setAttribute(n: string, v: string) {
    this.attrs.set(n, v);
  }
  hasAttribute(n: string) {
    return this.attrs.has(n);
  }
  removeAttribute(n: string) {
    this.attrs.delete(n);
  }
  appendChild(c: El) {
    c.parentNode = this;
    this.children.push(c);
    return c;
  }
  removeChild(c: El) {
    this.children = this.children.filter((x) => x !== c);
    c.parentNode = null;
  }
  addEventListener() {
    // the runtime listens on its banner and menu; nothing here clicks them
  }
  querySelector(sel: string) {
    return this.inner[sel] ?? null;
  }
  getBoundingClientRect() {
    return { height: 33 };
  }
  get firstChild(): El | null {
    return this.children[0] ?? null;
  }
}

interface Page {
  window: Record<string, unknown> & { fetch: (u: string, init?: Record<string, unknown>) => Promise<Response> };
  clock: { now: number };
  location: { href: string; replaced: string[] };
  store: Map<string, string>;
  timers: (() => void)[];
  intervals: (() => void)[];
  body: El;
  root: El;
  urls: string[];
}

/** The runtime over a manifest on one page: `els` lists the page's elements under the selectors they answer. */
function page(
  manifest: Record<string, unknown>,
  url: string,
  opts: { store?: Map<string, string>; search?: string; els?: Record<string, El[]>; now?: number } = {},
): Page {
  const clock = { now: opts.now ?? 1_000_000 };
  const store = opts.store ?? new Map<string, string>();
  const timers: (() => void)[] = [];
  const intervals: (() => void)[] = [];
  const urls: string[] = [];
  const replaced: string[] = [];
  const search = opts.search ?? "";
  const location = {
    href: `https://demo.example${url}${search}`,
    origin: "https://demo.example",
    pathname: url,
    search,
    hash: "",
    replaced,
    replace: (u: string) => replaced.push(u),
  };
  const bodies = manifest.__bodies as Record<string, string>;
  const realFetch = (u: string) => {
    const id = /^\/_demo\/b\/([a-z0-9]+)\.gz$/.exec(u)?.[1];
    const b = id === undefined ? undefined : bodies[id];
    return Promise.resolve(new Response(b ?? "", { status: b === undefined ? 404 : 200 }));
  };
  const window: Record<string, unknown> = { WD_DEMO: manifest, fetch: realFetch, addEventListener: () => undefined };
  const root = new El("html");
  root.setAttribute("data-demo-url", url);
  const body = new El("body");
  const els = opts.els ?? {};
  const all = (sel: string) => sel.split(/\s*,\s*/).flatMap((s) => els[s] ?? []);
  const document = {
    documentElement: root,
    body,
    readyState: "complete",
    addEventListener: () => undefined,
    querySelector: (sel: string) => all(sel)[0] ?? null,
    querySelectorAll: (sel: string) => all(sel),
    createElement: (tag: string) => new El(tag),
    dispatchEvent: () => true,
  };
  const history = {
    state: null,
    replaceState: (_s: unknown, _t: string, u: string) => {
      urls.push(u);
    },
  };
  runInNewContext(demoRuntimeJs("llm.enabled"), {
    window,
    document,
    location,
    history,
    sessionStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
    },
    Date: class extends Date {
      static override now() {
        return clock.now;
      }
    },
    Response,
    URL,
    URLSearchParams,
    JSON,
    Math,
    Object,
    String,
    Number,
    RegExp,
    Array,
    Promise,
    Error,
    Event: class {},
    Blob,
    DecompressionStream,
    TextDecoder,
    Uint8Array,
    setTimeout: (f: () => void) => {
      timers.push(f);
      return 0;
    },
    clearTimeout: () => undefined,
    setInterval: (f: () => void) => {
      intervals.push(f);
      return 0;
    },
  });
  return { window: window as Page["window"], clock, location, store, timers, intervals, body, root, urls };
}

interface Rt {
  where: () => { track: string; t: number };
  replay: () => void;
  sign: (track: string) => boolean;
}
const rt = (p: Page) => p.window.WD_DEMO_RUNTIME as Rt;

/** The live record at a frame: when it was recorded, its plans, and its case's current plan. */
const live = (at: number, plans: string[], current: string | null) =>
  JSON.stringify({
    v: 1,
    live: true,
    at: new Date(EPOCH + at * 1000).toISOString(),
    plans: plans.map((plan_id) => ({ plan_id, state: "drafted", steps: [] })),
    cases: [{ case_id: CASE, response: { plan_id: current, secure_plan_id: null } }],
  });

const chatAnswer = (q: string) =>
  JSON.stringify({
    ok: true,
    html: `<article class="chat-turn chat-explain fresh" id="chat-x"><p class="chat-q"><span class="label">You</span><span class="chat-q-text">${q}</span><time datetime="x">10:00:03 UTC</time></p><div class="chat-a"><div class="chat-words"><p>recorded ${q}</p></div></div><p class="chat-demo-note">Demo answer.</p></article>`,
  });

/**
 * A recording: the main track from 20 s before the first call; plan A drafted at 15 s and replaced by plan B at 69 s
 * (the frame at 69 s holds only B); plan A's signed track contained at 101 s.
 */
function manifest(chat: Record<string, string> = { explain: "e" }): Record<string, unknown> {
  return {
    v: "m1",
    epoch: EPOCH,
    entry_s: 10,
    plans: { [PLAN_A]: 15, [PLAN_B]: 69 },
    warrants: {},
    tour: { case: `/c/${CASE}`, case_from_s: CASE_OPEN_S },
    tracks: {
      main: {
        from: FROM,
        end: 300,
        keys: [FROM, 15, 69],
        frames: [[[200, "l0", "e0"]], [[200, "l1", "e1"]], [[200, "l2", "e2"]]],
      },
      [`p:${PLAN_A}`]: { from: 67, end: 300, keys: [67], frames: [[[200, "l1", "e1"]]], result_s: 101 },
    },
    live: { "/live.json": 0 },
    fixed: {},
    pages: [],
    chat: { main: { keys: [FROM], frames: [{ "": chat }] } },
    __bodies: {
      l0: live(FROM, [], null),
      l1: live(15, [PLAN_A], PLAN_A),
      l2: live(69, [PLAN_B], PLAN_B),
      e: chatAnswer("What is happening?"),
      d: chatAnswer("Is my customer data safe?"),
    },
  };
}

const planSection = (id: string) => {
  const s = new El("section");
  s.setAttribute("data-plan-id", id);
  s.setAttribute("data-plan-state", "drafted");
  s.setAttribute("data-case-id", CASE);
  s.setAttribute("data-stage", "contain");
  return { [`[data-plan-id="${id}"]`]: [s] };
};

const liveAt = async (p: Page) => (await (await p.window.fetch("/live.json")).json()) as { at: string };

describe("one clock: the banner's and the page's", () => {
  it("writes the banner clock and every page clock from the demo clock in one pass", () => {
    const clockEl = new El("span");
    const bar = new El("div", { "[data-demo-clock]": clockEl });
    const planClock = new El("span");
    const caseClock = new El("span");
    const nowClock = new El("time");
    // The pages draw these two without seconds, so they stay without them.
    caseClock.textContent = "09:59 UTC";
    nowClock.textContent = "09:59 UTC";
    const p = page(manifest(), "/cases", {
      els: {
        ".demo-banner": [bar],
        "[data-demo-clock]": [clockEl],
        "[data-live-clock]": [planClock, caseClock],
        "[data-clock]": [nowClock],
      },
    });
    p.clock.now += 3_400;
    for (const f of p.intervals) f();
    const words = "10:00:13 UTC";
    for (const el of [clockEl, planClock]) expect(el.textContent).toBe(words);
    for (const el of [caseClock, nowClock]) expect(el.textContent).toBe("10:00 UTC");
  });

  it("stamps the live record with the demo clock, not the frame's own moment", async () => {
    const p = page(manifest(), "/defend");
    p.clock.now += 4_000;
    // the frame stands at 0:15 by its keys; the visitor's clock reads 0:14
    expect((await liveAt(p)).at).toBe(new Date(EPOCH + 14_000).toISOString());
    p.clock.now += 2_000;
    expect((await liveAt(p)).at).toBe(new Date(EPOCH + 16_000).toISOString());
  });

  it("restarts a live part's own clock at the demo clock", () => {
    const parts = new El("div");
    parts.setAttribute("data-now", new Date(EPOCH).toISOString());
    const p = page(manifest(), `/c/${CASE}`, { els: { "[data-live-parts][data-now]": [parts] } });
    expect(parts.getAttribute("data-now")).toBe(new Date(EPOCH + 10_000).toISOString());
    expect(p.root.classes.has("demo-swap")).toBe(false);
  });
});

describe("a plan's page opened cold", () => {
  it("moves to the case's current plan before the page can say the old one is gone", async () => {
    const store = new Map<string, string>();
    page(manifest(), "/", { store });
    // the visitor is past 69 s, where plan B replaced plan A
    const s = JSON.parse(store.get("wd-demo-v1") ?? "{}");
    store.set("wd-demo-v1", JSON.stringify({ ...s, start: s.start - 80_000 }));
    const p = page(manifest(), `/defend/plans/${PLAN_A}`, { store, els: planSection(PLAN_A) });
    expect(rt(p).where().t).toBe(90);
    let answered = false;
    void p.window.fetch("/live.json").then(() => {
      answered = true;
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(answered).toBe(false);
    expect(p.location.replaced).toEqual([`/defend/plans/${PLAN_B}/`]);
    expect(p.root.classes.has("demo-swap")).toBe(true);
  });

  it("answers as usual when the page's plan stands", async () => {
    const p = page(manifest(), `/defend/plans/${PLAN_B}`, { els: planSection(PLAN_B) });
    expect(rt(p).where().t).toBe(69);
    expect((await liveAt(p)).at).toBe(new Date(EPOCH + 69_000).toISOString());
    expect(p.location.replaced).toEqual([]);
  });

  it("opens no earlier than its plan is drafted, for a visitor whose clock is earlier", () => {
    const store = new Map<string, string>();
    expect(rt(page(manifest(), "/", { store })).where().t).toBe(10);
    expect(rt(page(manifest(), `/plans/${PLAN_B}/`, { store, els: planSection(PLAN_B) })).where().t).toBe(69);
    // and the move is kept: the next page reads on from there
    expect(rt(page(manifest(), "/cases", { store })).where().t).toBe(69);
  });
});

describe("deep links seek the recording", () => {
  it("?t=plan-ready opens at the first plan, and a plan page's link at its own plan", () => {
    const p = page(manifest(), "/", { search: "?t=plan-ready" });
    expect(rt(p).where()).toEqual({ track: "main", t: 15 });
    expect(p.urls).toEqual(["/"]);
    const plan = page(manifest(), `/defend/plans/${PLAN_B}`, { search: "?t=plan-ready", els: planSection(PLAN_B) });
    expect(rt(plan).where()).toEqual({ track: "main", t: 69 });
  });

  it("?t=contained opens on the first plan's signed track at its result", () => {
    const p = page(manifest(), "/", { search: "?t=contained" });
    expect(rt(p).where()).toEqual({ track: `p:${PLAN_A}`, t: 101 });
  });

  it("?t=<seconds> counts from the first call, and overrides a clock already running", () => {
    const store = new Map<string, string>();
    page(manifest(), "/", { store });
    const p = page(manifest(), "/", { store, search: "?t=120&x=1" });
    expect(rt(p).where()).toEqual({ track: "main", t: FIRST_CALL_S + 120 });
    expect(p.urls).toEqual(["/?x=1"]);
    // the link is spent: the next page keeps the visitor's clock
    p.clock.now += 5_000;
    expect(rt(page(manifest(), "/cases", { store, now: p.clock.now })).where().t).toBe(FIRST_CALL_S + 125);
  });

  it("ignores a value it does not know", () => {
    expect(rt(page(manifest(), "/", { search: "?t=later" })).where().t).toBe(10);
  });
});

describe("signing follows the run signed at the visitor's moment", () => {
  // The first plan signed as it was ready (15 s), as the attack changed (40 s), and between (55 s).
  const runs = () => {
    const m = manifest();
    const tracks = m.tracks as Record<string, unknown>;
    const run = (from: number) => ({
      from,
      end: 300,
      keys: [from],
      frames: [[[200, "l1", "e1"]]],
      result_s: from + 34,
    });
    tracks[`p:${PLAN_A}`] = run(15);
    tracks[`p:${PLAN_A}@40`] = run(40);
    tracks[`p:${PLAN_A}@55`] = run(55);
    return m;
  };
  const signedAt = (t: number) => {
    const p = page(runs(), "/", { search: `?t=${t - FIRST_CALL_S}` });
    const before = (p.window.Date as { now: () => number }).now();
    expect(rt(p).where()).toEqual({ track: "main", t });
    expect(rt(p).sign(`p:${PLAN_A}`)).toBe(true);
    const after = (p.window.Date as { now: () => number }).now();
    return { where: rt(p).where(), back: (before - after) / 1000 };
  };

  it("takes the latest run signed at or before that moment, never an earlier one", () => {
    expect(signedAt(52)).toEqual({ where: { track: `p:${PLAN_A}@40`, t: 40 }, back: 12 });
    expect(signedAt(55)).toEqual({ where: { track: `p:${PLAN_A}@55`, t: 55 }, back: 0 });
    expect(signedAt(68)).toEqual({ where: { track: `p:${PLAN_A}@55`, t: 55 }, back: 13 });
    expect(signedAt(20)).toEqual({ where: { track: `p:${PLAN_A}`, t: 15 }, back: 5 });
  });

  it("takes the first run for a moment before any was signed", () => {
    expect(signedAt(12)).toEqual({ where: { track: `p:${PLAN_A}`, t: 15 }, back: -3 });
  });

  it("refuses a plan with no signed run", () => {
    const p = page(runs(), "/");
    expect(rt(p).sign(`p:${PLAN_B}`)).toBe(false);
    expect(rt(p).where().track).toBe("main");
  });
});

describe("Replay", () => {
  it("starts a few seconds before the first call and counts down to it, then waits for the case with the visitor", async () => {
    const store = new Map<string, string>();
    const first = page(manifest(), "/cases", { store });
    rt(first).replay();
    expect(first.location.href).toBe("/");
    expect(rt(first).where()).toEqual({ track: "main", t: FIRST_CALL_S - DEMO_REPLAY_LEAD_S });

    const p = page(manifest(), "/", { store, now: first.clock.now });
    await new Promise((r) => setTimeout(r, 0));
    const toast = p.body.children.find((c) => c.hasAttribute("data-demo-countdown"));
    expect(toast?.getAttribute("role")).toBe("status");
    expect(toast?.textContent).toBe(DEMO_RUNTIME_WORDS.starts_in.replace("{n}", "3"));
    const step = () => {
      for (const f of p.timers.splice(0)) f();
    };
    p.clock.now += 1_200;
    step();
    expect(toast?.textContent).toBe("Attack starts in 2 s");
    p.clock.now += 2_000;
    step();
    expect(toast?.textContent).toBe(DEMO_RUNTIME_WORDS.started);
    // the case opens within 25 s of the click
    expect(CASE_OPEN_S - (FIRST_CALL_S - DEMO_REPLAY_LEAD_S)).toBeLessThan(25);
    p.clock.now += (CASE_OPEN_S - FIRST_CALL_S) * 1000;
    step();
    expect(toast?.parentNode).toBeNull();
    expect(JSON.parse(store.get("wd-demo-v1") ?? "{}").toast).toBeUndefined();
  });
});

describe("free-form chat, mapped to the nearest recorded question", () => {
  const ask = async (p: Page, q: string) =>
    (await (
      await p.window.fetch("/chat", { method: "POST", body: new URLSearchParams({ q, intent: "t" }).toString() })
    ).json()) as { ok: boolean; html: string };

  it("answers 'is my customer data safe?' with the recording's answer, and says which question it answers", async () => {
    const p = page(manifest(), "/chat");
    const a = await ask(p, "is my customer data safe?");
    expect(a.ok).toBe(true);
    expect(a.html).toContain("recorded What is happening?");
    expect(a.html).not.toContain(DEMO_RUNTIME_WORDS.fallback);
    expect(a.html).toContain(`${DEMO_RUNTIME_WORDS.nearest} “What is happening?”`);
    expect(a.html).toContain('<span class="chat-q-text">is my customer data safe?</span>');
  });

  it("prefers a recorded data answer where the recording has one", async () => {
    const p = page(manifest({ explain: "e", data: "d" }), "/chat");
    for (const q of ["what can they reach?", "was anything stolen?", "has anything been taken"]) {
      expect((await ask(p, q)).html, q).toContain("recorded Is my customer data safe?");
    }
  });

  it("marks what is happening as the nearest answer to an attack question it has no answer for", async () => {
    const p = page(manifest(), "/chat");
    const a = await ask(p, "Which keys did the attacker use?");
    expect(a.html).toContain("recorded What is happening?");
    expect(a.html).toContain(`${DEMO_RUNTIME_WORDS.nearest} “What is happening?”`);
    // Asked as itself, what is happening is the recorded answer with no note.
    expect((await ask(p, "What is happening?")).html).not.toContain(DEMO_RUNTIME_WORDS.nearest);
  });

  it("keeps the list of recorded questions for anything else", async () => {
    const p = page(manifest(), "/chat");
    for (const q of ["tell me a joke", "what is the weather"]) {
      expect((await ask(p, q)).html, q).toContain(DEMO_RUNTIME_WORDS.fallback);
    }
  });
});

describe("body swap preserves Skip link before the demo banner (M4)", () => {
  interface DomNode {
    tag: string;
    className: string;
    href?: string;
    children: DomNode[];
    parentNode: DomNode | null;
    nextSibling: DomNode | null;
    getAttribute: (n: string) => string | null;
    querySelector: (sel: string) => DomNode | null;
    appendChild: (c: DomNode) => DomNode;
    insertBefore: (c: DomNode, ref: DomNode | null) => DomNode;
    removeChild: (c: DomNode) => void;
    getBoundingClientRect: () => { height: number };
    childNodes: DomNode[];
  }

  function makeNode(tag: string, className = "", href?: string): DomNode {
    const node: DomNode = {
      tag,
      className,
      href,
      children: [],
      parentNode: null,
      get nextSibling() {
        if (!this.parentNode) return null;
        const idx = this.parentNode.children.indexOf(this);
        return idx >= 0 ? (this.parentNode.children[idx + 1] ?? null) : null;
      },
      get childNodes() {
        return this.children;
      },
      getAttribute(n: string) {
        if (n === "href") return this.href ?? null;
        if (n === "class") return this.className || null;
        return null;
      },
      querySelector(sel: string) {
        const match = (el: DomNode): boolean => {
          if (sel === "a.skip") return el.tag === "a" && el.className.split(/\s+/).includes("skip");
          if (sel === ".demo-banner") return el.className.split(/\s+/).includes("demo-banner");
          return false;
        };
        const walk = (el: DomNode): DomNode | null => {
          for (const ch of el.children) {
            if (match(ch)) return ch;
            const nested = walk(ch);
            if (nested) return nested;
          }
          return null;
        };
        return walk(this);
      },
      appendChild(c: DomNode) {
        if (c.tag === "#fragment") {
          for (const ch of [...c.children]) this.appendChild(ch);
          c.children = [];
          return c;
        }
        if (c.parentNode) c.parentNode.removeChild(c);
        c.parentNode = this;
        this.children.push(c);
        return c;
      },
      insertBefore(c: DomNode, ref: DomNode | null) {
        if (c.parentNode) c.parentNode.removeChild(c);
        c.parentNode = this;
        const idx = ref === null ? -1 : this.children.indexOf(ref);
        if (idx < 0) this.children.push(c);
        else this.children.splice(idx, 0, c);
        return c;
      },
      removeChild(c: DomNode) {
        this.children = this.children.filter((x) => x !== c);
        c.parentNode = null;
      },
      getBoundingClientRect() {
        return { height: 33 };
      },
    };
    return node;
  }

  function runSwap(frameHtml: string): Promise<{ body: DomNode; root: El }> {
    const m = manifest();
    (m.live as Record<string, number>)["@page:/"] = 1;
    const tracks = m.tracks as Record<string, { frames: unknown[][] }>;
    tracks[`p:${PLAN_A}`]?.frames[0]?.push([200, "b_new", null]);
    for (const f of tracks.main?.frames ?? []) f.push([200, "b_old", null]);
    (m.__bodies as Record<string, string>).b_new = frameHtml;

    const root = new El("html");
    root.setAttribute("data-demo-url", "/");
    root.setAttribute("data-demo-page", "@page:/");
    root.setAttribute("data-demo-body", "b_old");

    const body = makeNode("body");
    const initialSkip = makeNode("a", "skip", "#main");
    const banner = makeNode("div", "demo-banner");
    banner.appendChild(makeNode("a", "banner-ext", "https://example.com/docs"));
    const oldMain = makeNode("div", "app");
    body.appendChild(initialSkip);
    body.appendChild(banner);
    body.appendChild(oldMain);

    const parseFragment = (html: string): DomNode => {
      const frag = makeNode("#fragment");
      if (/<a class="skip" href="#main">/.test(html)) frag.appendChild(makeNode("a", "skip", "#main"));
      frag.appendChild(makeNode("p", "demo-preview"));
      const app = makeNode("div", "app");
      app.appendChild(makeNode("a", "case-link", `/c/${CASE}`));
      frag.appendChild(app);
      return frag;
    };

    const realFetch = (u: string) => {
      const id = /^\/_demo\/b\/([a-z0-9_]+)\.gz$/.exec(u)?.[1];
      const b = id === undefined ? undefined : (m.__bodies as Record<string, string>)[id];
      return Promise.resolve(new Response(b ?? "", { status: b === undefined ? 404 : 200 }));
    };
    const store = new Map<string, string>();
    const document = {
      documentElement: root,
      body,
      readyState: "complete",
      addEventListener: () => undefined,
      querySelector: (sel: string) => {
        if (sel === ".demo-banner") return body.querySelector(".demo-banner");
        if (sel === "body > a.skip" || sel === "a.skip") return body.querySelector("a.skip");
        return null;
      },
      querySelectorAll: () => [],
      createElement: (tag: string) => {
        if (tag === "template") {
          let content = makeNode("#fragment");
          return {
            set innerHTML(v: string) {
              content = parseFragment(v);
            },
            get content() {
              return content;
            },
          };
        }
        return makeNode(tag);
      },
      importNode: (node: DomNode) => node,
      dispatchEvent: () => true,
    };

    runInNewContext(demoRuntimeJs("llm.enabled"), {
      window: { WD_DEMO: m, fetch: realFetch, addEventListener: () => undefined },
      document,
      location: {
        href: "https://demo.example/?t=contained",
        origin: "https://demo.example",
        pathname: "/",
        search: "?t=contained",
        hash: "",
      },
      history: { state: null, replaceState: () => undefined },
      sessionStorage: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => store.set(k, v),
      },
      Date,
      Response,
      URL,
      URLSearchParams,
      JSON,
      Math,
      Object,
      String,
      Number,
      RegExp,
      Array,
      Promise,
      Error,
      Event: class {},
      Blob,
      DecompressionStream,
      TextDecoder,
      Uint8Array,
      setTimeout: () => 0,
      clearTimeout: () => undefined,
      setInterval: () => 0,
    });

    return new Promise((resolve) => setTimeout(() => resolve({ body, root }), 30));
  }

  const firstLink = (node: DomNode): DomNode | null => {
    for (const ch of node.children) {
      if (ch.tag === "a" && ch.href) return ch;
      const nested = firstLink(ch);
      if (nested) return nested;
    }
    return null;
  };

  it("places the replacement body's a.skip[href='#main'] before .demo-banner on /?t=contained", async () => {
    const { body, root } = await runSwap(
      '<a class="skip" href="#main">Skip to the content</a><p class="demo-preview"></p><div class="app"></div>',
    );
    expect(root.getAttribute("data-demo-body")).toBe("b_new");
    const skipIdx = body.children.findIndex((c) => c.tag === "a" && c.className === "skip");
    const bannerIdx = body.children.findIndex((c) => c.className === "demo-banner");
    expect(skipIdx).toBe(0);
    expect(bannerIdx).toBeGreaterThan(skipIdx);
    const first = firstLink(body);
    expect(first?.className).toBe("skip");
    expect(first?.href).toBe("#main");
  });

  it("retains the existing a.skip before .demo-banner if a replacement body omits it", async () => {
    const { body } = await runSwap('<p class="demo-preview"></p><div class="app"></div>');
    const skipIdx = body.children.findIndex((c) => c.tag === "a" && c.className === "skip");
    const bannerIdx = body.children.findIndex((c) => c.className === "demo-banner");
    expect(skipIdx).toBe(0);
    expect(bannerIdx).toBeGreaterThan(skipIdx);
  });
});
