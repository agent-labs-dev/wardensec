import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
// biome-ignore lint/style/noRestrictedImports: the test runs the demo signer's page script in a realm of its own, as a browser runs it; nothing under src/ evaluates code at run time
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { SIGNER_V2_JS } from "../../signer/page.js";
import { DEMO_STATE_KEY } from "./runtime.js";
import { DEMO_SIGN_WORDS, demoSignJs, demoSignPage, demoWarrantJs, demoWarrantPage } from "./signer.js";

it("places preview notices inside the signer content after the header", () => {
  for (const page of [demoSignPage(), demoWarrantPage()]) {
    expect(page).toMatch(/<\/header><main[^>]*><details class="demo-preview" data-demo-preview>/);
    expect(page).toContain(".demo-preview{max-width:none");
  }
});

// the demo signer's passkey step, run in a small stand-in document: a plan's Sign plays the demo passkey sheet, then
// carries the recording on and opens the case at its top; a plan not drafted yet, a replaced draft and a plan already
// signed each say so beside a Sign that cannot be pressed.

class Node {
  readonly children: Node[] = [];
  readonly attrs = new Map<string, string>();
  readonly listeners = new Map<string, (() => void)[]>();
  parent: Node | null = null;
  className = "";
  hidden = false;
  disabled = false;
  type = "";
  id = "";
  private own = "";
  constructor(readonly tagName: string) {}
  get textContent(): string {
    return this.own + this.children.map((c) => c.textContent).join("");
  }
  set textContent(v: string) {
    this.own = v;
    for (const c of this.children) c.parent = null;
    this.children.length = 0;
  }
  appendChild(n: Node): Node {
    n.parent = this;
    this.children.push(n);
    return n;
  }
  insertBefore(n: Node, ref: Node | null): Node {
    const i = ref === null ? -1 : this.children.indexOf(ref);
    n.parent = this;
    if (i < 0) this.children.push(n);
    else this.children.splice(i, 0, n);
    return n;
  }
  removeChild(n: Node): Node {
    const i = this.children.indexOf(n);
    if (i >= 0) this.children.splice(i, 1);
    n.parent = null;
    return n;
  }
  setAttribute(k: string, v: string): void {
    this.attrs.set(k, v);
  }
  getAttribute(k: string): string | null {
    return this.attrs.get(k) ?? null;
  }
  hasAttribute(k: string): boolean {
    return this.attrs.has(k);
  }
  addEventListener(k: string, f: () => void): void {
    this.listeners.set(k, [...(this.listeners.get(k) ?? []), f]);
  }
  click(): void {
    if (this.disabled) return;
    for (const f of this.listeners.get("click") ?? []) f();
  }
  focus(): void {
    // nothing to move: the stand-in draws no focus ring
  }
  scrollIntoView(): void {
    // nothing to scroll: the stand-in has no viewport
  }
  all(): Node[] {
    return [this, ...this.children.flatMap((c) => c.all())];
  }
  querySelector(sel: string): Node | null {
    return this.all().find((n) => n !== this && n.tagName === sel) ?? null;
  }
  /** Shown: neither it nor anything above it is hidden. */
  get shown(): boolean {
    return !this.hidden && (this.parent === null || this.parent.shown);
  }
}

class Text extends Node {
  constructor(text: string) {
    super("#text");
    this.textContent = text;
  }
}

interface PlanVector {
  readonly record: string;
  readonly text: string;
  readonly expect: { readonly ok: boolean; readonly seal?: string[] };
}

// A plan body the product signer accepts, and the six words it computes for it.
const VECTORS_DIR = join(import.meta.dirname, "..", "..", "verifier", "plan", "__vectors__", "plans");
const VECTOR = readdirSync(VECTORS_DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(join(VECTORS_DIR, f), "utf8")) as PlanVector)
  .find((v) => v.record === "plan" && v.expect.ok && (v.expect.seal ?? []).length === 6);
if (VECTOR === undefined) throw new Error("no valid plan vector to run the demo signer over");
const SEAL = VECTOR.expect.seal ?? [];

const EPOCH = Date.parse("2026-09-12T10:00:00Z");
const KEY = "0123456789abcdef0123";
const NEXT = "fedcba9876543210fedc";

interface Run {
  readonly doc: Node;
  readonly at: { track: string; t: number };
  readonly signed: string[];
  readonly store: Map<string, string>;
  readonly location: { href: string; hash: string; reload: () => void };
  readonly tick: (ms: number) => Promise<void>;
  readonly sign: () => Node;
  readonly text: () => string;
}

async function run(
  script: string,
  desc: Record<string, unknown>,
  at: { track: string; t: number },
  page: "warrant" | "signer" = "warrant",
): Promise<Run> {
  const doc = new Node("main");
  doc.id = page;
  const add = (tag: string, id: string) => {
    const n = doc.appendChild(new Node(tag));
    n.id = id;
    return n;
  };
  if (page === "warrant") {
    add("h1", "warrant-title");
    add("p", "warrant-lede");
    add("section", "warrant-said");
    add("details", "warrant-exact").appendChild(new Node("pre")).id = "warrant-body";
    add("div", "warrant-act");
  } else {
    add("h1", "");
    add("p", "signer-lede");
  }
  const byId = (id: string) => doc.all().find((n) => n.id === id) ?? null;
  let now = 0;
  const timers: { at: number; f: () => void; every: number | null }[] = [];
  const signed: string[] = [];
  const store = new Map<string, string>([[DEMO_STATE_KEY, JSON.stringify({ v: "x", start: 0, track: at.track })]]);
  const location = { href: `https://demo.example/${page}/#${KEY}`, hash: `#${KEY}`, reload: () => undefined };
  const window = {
    WD_DEMO: { epoch: EPOCH, plans: { A: 15, B: 40 }, warrants: { A: KEY, B: NEXT } },
    WD_DEMO_RUNTIME: {
      where: () => ({ ...at }),
      sign: (track: string) => {
        signed.push(track);
        at.track = track;
        store.set(DEMO_STATE_KEY, JSON.stringify({ v: "x", start: 0, track, at: now }));
        return true;
      },
    },
    addEventListener: () => undefined,
  };
  runInNewContext(script, {
    window,
    location,
    document: {
      // One tree stands in for the page: what the script puts on the body (the passkey sheet) is found in it too.
      body: doc,
      getElementById: byId,
      createElement: (t: string) => new Node(t),
      createTextNode: (t: string) => new Text(t),
      title: "",
    },
    fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve(desc) }),
    sessionStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
    },
    setTimeout: (f: () => void, ms: number) => timers.push({ at: now + ms, f, every: null }),
    setInterval: (f: () => void, ms: number) => timers.push({ at: now + ms, f, every: ms }),
    clearInterval: () => undefined,
    JSON,
    Object,
    Array,
    String,
    Date,
    Math,
    Promise,
    isNaN,
  });
  const settle = async () => {
    for (let i = 0; i < 5; i++) await Promise.resolve();
  };
  await settle();
  await settle();
  const tick = async (ms: number) => {
    const end = now + ms;
    for (;;) {
      timers.sort((a, b) => a.at - b.at);
      const next = timers[0];
      if (next === undefined || next.at > end) break;
      now = next.at;
      if (next.every === null) timers.shift();
      else next.at += next.every;
      next.f();
      await settle();
    }
    now = end;
  };
  const sign = () => {
    const b = doc.all().find((n) => n.tagName === "button" && n.hasAttribute("data-demo-sign"));
    if (b === undefined) throw new Error("no Sign button marked data-demo-sign");
    return b;
  };
  const text = () =>
    doc
      .all()
      .filter((n) => n.shown && n.children.length === 0)
      .map((n) => n.textContent)
      .join(" ");
  return { doc, at, signed, store, location, tick, sign, text };
}

const plan = (window: [number, number | null]) => ({
  sentence: "Contain the stolen session",
  lines: ["Stop the session"],
  rows: [["Plan", "A"]],
  exact: "{}",
  check: "amber birch cedar delta ember fable",
  who: "alice@example.com",
  back: "/c/abc#response",
  track: "p:A",
  window,
});

describe("the demo signer's Sign on a plan the recording can carry on", () => {
  it("plays the passkey sheet at once, then carries the recording on and opens the case at its top", async () => {
    const r = await run(demoWarrantJs(), plan([15, 40]), { track: "main", t: 20 });
    const b = r.sign();
    expect(b.disabled).toBe(false);
    expect(r.text()).toContain(DEMO_SIGN_WORDS.demo_line);
    b.click();
    const sheet = r.doc.all().find((n) => n.hasAttribute("data-demo-sheet"));
    expect(sheet?.shown).toBe(true);
    expect(sheet?.textContent).toContain(DEMO_SIGN_WORDS.sheet);
    // On the page itself, not inside the sticky bar, so nothing docked in the bar prints over it.
    expect(sheet?.parent?.className).not.toBe("sign-bar");
    expect(b.disabled).toBe(true);
    expect(r.signed).toEqual([]);
    await r.tick(1000);
    expect(r.signed).toEqual(["p:A"]);
    expect(r.location.href).toBe("/c/abc");
    expect(JSON.parse(r.store.get(DEMO_STATE_KEY) ?? "{}")).toMatchObject({ track: "p:A", signed: true });
  });

  it("never says nothing was signed, and offers no second Continue", async () => {
    for (const js of [demoWarrantJs(), demoSignJs()]) {
      expect(js).not.toContain("nothing was signed");
      expect(js).not.toContain("Continue the recording");
    }
    const r = await run(demoWarrantJs(), plan([15, 40]), { track: "main", t: 20 });
    r.sign().click();
    await r.tick(3000);
    expect(r.text()).not.toMatch(/nothing was signed|Continue/);
  });
});

describe("a plan Sign that cannot carry the recording on", () => {
  it("before the plan exists: Sign is disabled with the time it is ready, and turns on when it is", async () => {
    const r = await run(demoWarrantJs(), plan([15, 40]), { track: "main", t: 12 });
    expect(r.sign().disabled).toBe(true);
    expect(r.text()).toContain("The plan is still being drafted (ready at 10:00:15).");
    r.sign().click();
    await r.tick(500);
    expect(r.signed).toEqual([]);
    r.at.t = 15.2;
    await r.tick(1000);
    expect(r.sign().disabled).toBe(false);
    expect(r.text()).not.toContain("still being drafted");
  });

  it("a replaced draft: Sign is disabled and a primary link opens the current plan's hand-off, with its words", async () => {
    const r = await run(demoWarrantJs(), plan([15, 40]), { track: "main", t: 45 });
    expect(r.sign().disabled).toBe(true);
    expect(r.text()).toContain(DEMO_SIGN_WORDS.replaced);
    const open = r.doc.all().find((n) => n.tagName === "a" && n.textContent === DEMO_SIGN_WORDS.current);
    expect(open?.getAttribute("href")).toBe("/defend/plans/B/sign/");
    expect(open?.className).toContain("primary");
  });

  it("already signed in this recording: Sign is disabled and says so", async () => {
    const r = await run(demoWarrantJs(), plan([15, 40]), { track: "p:A", t: 20 });
    expect(r.sign().disabled).toBe(true);
    expect(r.text()).toContain(DEMO_SIGN_WORDS.already);
  });
});

describe("a Sign the recording does not carry on (a Settings record)", () => {
  it("plays the passkey sheet, then shows what the passkey does in an install", async () => {
    const r = await run(
      demoWarrantJs(),
      {
        sentence: "Turn the agents on",
        lines: ["llm.enabled"],
        rows: [],
        exact: "llm.enabled",
        check: "a b",
        who: "a",
      },
      { track: "main", t: 20 },
    );
    expect(r.text()).toContain(DEMO_SIGN_WORDS.demo_line_record);
    r.sign().click();
    expect(r.doc.all().find((n) => n.hasAttribute("data-demo-sheet"))?.shown).toBe(true);
    await r.tick(1000);
    expect(r.signed).toEqual([]);
    expect(r.text()).toContain(DEMO_SIGN_WORDS.final_warrant);
    expect(r.doc.all().find((n) => n.hasAttribute("data-demo-sheet"))?.shown).toBe(false);
  });
});

const gatedPlan = (window: [number, number | null]) => ({
  ...plan(window),
  exact: VECTOR.text,
  check: SEAL.join(" "),
  rows: [["Plan", "0123456789ab"]],
});

const field = (r: Run) => {
  const input = r.doc.all().find((n) => n.id === "sign-gate-input");
  if (input === undefined) throw new Error("no gate field");
  return input;
};

function typeInto(r: Run, text: string): void {
  const input = field(r);
  (input as unknown as { value: string }).value = text;
  for (const f of input.listeners.get("input") ?? []) f();
}

const idLine = (r: Run) => r.doc.all().find((n) => n.className === "plan-id");

const demoType = (r: Run) => {
  const b = r.doc.all().find((n) => n.tagName === "button" && n.hasAttribute("data-demo-type"));
  if (b === undefined) throw new Error("no demo type button");
  return b;
};

describe("the demo signer's typed gate on a plan, as the product signer draws it", () => {
  it("draws no check word and no plan id, and Sign waits, until the first two words are typed", async () => {
    const r = await run(demoWarrantJs(), gatedPlan([15, 40]), { track: "main", t: 20 });
    expect(r.text()).toContain(DEMO_SIGN_WORDS.gate_label);
    expect(r.sign().disabled).toBe(true);
    for (const w of SEAL) expect(r.text()).not.toContain(w);
    expect(idLine(r)).toBeUndefined();
    r.sign().click();
    await r.tick(1500);
    expect(r.signed).toEqual([]);
  });

  it("refuses words that are not the plan's, drawing nothing and signing nothing", async () => {
    const r = await run(demoWarrantJs(), gatedPlan([15, 40]), { track: "main", t: 20 });
    typeInto(r, "not these");
    const error = r.doc.all().find((n) => n.id === "sign-gate-error");
    expect(error?.shown).toBe(true);
    expect(field(r).getAttribute("aria-invalid")).toBe("true");
    expect(r.sign().disabled).toBe(true);
    for (const w of SEAL.slice(2)) expect(r.text()).not.toContain(w);
    typeInto(r, SEAL[0] ?? "");
    expect(error?.shown).toBe(false);
    expect(r.sign().disabled).toBe(true);
  });

  it("shows the plan id and all six words once the two typed match, then Sign carries the recording on", async () => {
    const r = await run(demoWarrantJs(), gatedPlan([15, 40]), { track: "main", t: 20 });
    typeInto(r, `  ${SEAL[0]?.toUpperCase()}   ${SEAL[1]} `);
    expect(r.sign().disabled).toBe(false);
    expect(r.text()).toContain(DEMO_SIGN_WORDS.compare);
    expect(idLine(r)?.textContent).toBe(`${DEMO_SIGN_WORDS.plan_label}0123456789ab`);
    for (const w of SEAL) expect(r.text()).toContain(w);
    typeInto(r, "nope");
    for (const w of SEAL.slice(2)) expect(r.text()).not.toContain(w);
    expect(idLine(r)).toBeUndefined();
    expect(r.sign().disabled).toBe(true);
    typeInto(r, SEAL.slice(0, 2).join(" "));
    r.sign().click();
    await r.tick(1000);
    expect(r.signed).toEqual(["p:A"]);
  });

  it("says what the waiting steps need in the product signer's words, whether some steps wait or all do", async () => {
    const waiting =
      "The waiting steps need another approver’s signature, or your confirmation by mail and a waiting period. You can cancel them until they run.";
    const whole = "One signature covers the whole plan.";
    for (const words of [waiting, whole]) expect(SIGNER_V2_JS).toContain(words);
    const needs = async (tranche: (i: number) => "now" | "held") => {
      const body = JSON.parse(VECTOR.text) as { steps: { tranche: string }[] };
      body.steps = body.steps.map((s, i) => ({ ...s, tranche: tranche(i) }));
      expect(body.steps.length).toBeGreaterThan(1);
      const desc = { ...gatedPlan([15, 40]), exact: JSON.stringify(body) };
      const r = await run(demoWarrantJs(), desc, { track: "main", t: 20 });
      expect(r.text()).not.toContain("first steps");
      return r.doc
        .all()
        .filter((n) => n.className === "line needs")
        .map((n) => n.textContent);
    };
    expect(await needs(() => "held")).toEqual([waiting]);
    expect(await needs((i) => (i === 0 ? "now" : "held"))).toEqual([waiting]);
    expect(await needs(() => "now")).toEqual([whole]);
  });

  it("types the two words for a visitor only through the demo's own marked button", async () => {
    const r = await run(demoWarrantJs(), gatedPlan([15, 40]), { track: "main", t: 20 });
    expect(demoType(r).textContent).toBe(DEMO_SIGN_WORDS.gate_fill);
    expect(demoWarrantJs()).not.toContain("signing for you");
    expect(r.sign().disabled).toBe(true);
    demoType(r).click();
    expect((field(r) as unknown as { value: string }).value).toBe(SEAL.slice(0, 2).join(" "));
    expect(r.sign().disabled).toBe(false);
    for (const w of SEAL) expect(r.text()).toContain(w);
    expect(r.signed).toEqual([]);
  });

  it("keeps Sign off while the plan is not drafted, even with the words typed", async () => {
    const r = await run(demoWarrantJs(), gatedPlan([15, 40]), { track: "main", t: 12 });
    demoType(r).click();
    expect(r.sign().disabled).toBe(true);
    r.at.t = 15.2;
    await r.tick(1000);
    expect(r.sign().disabled).toBe(false);
  });

  it("draws the six words at once on a decision that is not a plan", async () => {
    const r = await run(
      demoSignJs(),
      {
        ...plan([15, 40]),
        heading: "Sign",
        title: "t",
        lede: "l",
        seal: SEAL.join(" "),
        sigil: [],
        class_words: "",
        steps: [],
        tail: [],
      },
      { track: "main", t: 20 },
      "signer",
    );
    expect(r.doc.all().some((n) => n.id === "sign-gate-input")).toBe(false);
    expect(r.text()).toContain(DEMO_SIGN_WORDS.chips_label);
    expect(r.sign().disabled).toBe(false);
  });
});
