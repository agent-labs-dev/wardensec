import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { escHtml } from "../../render/dashboard.js";
import { Ledger, newKey } from "../../testing/authority-ledger.js";
import { foldNow, K1 } from "../../testing/defend-authority.js";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, type Harness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { PLAN_JS, WAITING_JS } from "../client-plan.js";
import { evidenceReview } from "../model/case-review.js";
import { type Case, type HardenView, type LiveSnapshot, sentenceText } from "../model/cases.js";
import { CHAT_STATE_WORDS } from "../model/live-state.js";
import { needsShown } from "../model/needs.js";
import { CHAT_PLAN_WORDS } from "../words/chat-plan.js";
import { NOW_ATTACK_WORDS } from "../words/contain.js";
import { DEFEND_ACCESS_WORDS as AW } from "../words/defend-access.js";
import { DEFEND_PAGE_WORDS } from "../words/defend-page.js";
import { HARDEN_LEDE } from "../words/harden.js";
import { SIGN_PATH_WORDS as SW, TIME_LEFT_JS, timeLeftWords } from "../words/sign-path.js";
import { SOLO_DEFEND_APPROVAL } from "./__fixtures__/console.js";
import { caseCrumb } from "./case.js";
import { caseDecideForms, caseDecideUnavailable } from "./case-decide.js";
import { reviewActionHtml } from "./case-response.js";
import { CASE_PLACEHOLDER, CHAT_PLACEHOLDER } from "./chat.js";
import { type DefendStatus, renderDefendStatus } from "./defend.js";
import { HOME_WORDS, JOB_WORDS, liveSections } from "./now.js";
import { planSignPath, signBoxHtml } from "./plan.js";
import { hardenLink } from "./posture.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// What the console offers and tells a person to do, read as a buyer reads it once: a countdown in words beside the
// sign-by clock, one word for Defend without a licence and no link to a page that refuses, starter questions that fit
// the state, proposals counted by what they ask, the thing at risk named on the first screen, a case named by its
// headline, Decide forms that make a person choose, and every manual step in the list of what you do yourself.

const START = Date.parse("2026-10-19T14:00:00Z");

async function snap(name: ScenarioName, seconds: number): Promise<{ sc: DemoScenario; s: LiveSnapshot }> {
  let wall = START;
  const sc = new DemoScenario(name, { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  return { sc, s: structuredClone(await sc.snapshot()) };
}

const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, " ");

function lockedAuthority(h: Harness): void {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const state: FoldState = foldNow(L);
  h.deps.authority = {
    fold: () => Promise.resolve(state),
    invoke: () => Promise.reject(new Error("no notary here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  } as Harness["deps"]["authority"];
  h.deps.license = () => Promise.resolve({ status: state.license, now: { early: 0, late: 0 } });
}

// A fold that says Defend is on, for the pages that only ask that question of it.
function defendOnAuthority(h: Harness): void {
  lockedAuthority(h);
  const locked = h.deps.authority as NonNullable<Harness["deps"]["authority"]>;
  h.deps.authority = {
    ...locked,
    fold: async () => {
      const state = await locked.fold();
      return { ...state, defend: { ...state.defend, on: { since: state.defend.on } } } as unknown as FoldState;
    },
  };
}

describe("the time left to sign, in words", () => {
  it("never prints a second clock time", () => {
    expect(timeLeftWords(14 * 60 + 23)).toBe("14 min 23 s left");
    expect(timeLeftWords(14 * 60)).toBe("14 min left");
    expect(timeLeftWords(45)).toBe("45 s left");
    expect(timeLeftWords(3900)).toBe("1 h 5 min left");
    expect(timeLeftWords(0)).toBe("no time left");
    expect(timeLeftWords(-3)).toBe("no time left");
  });

  it("is the same words in the live scripts' redraw", () => {
    const fn = new Function(`return (${TIME_LEFT_JS});`)() as (s: number) => string;
    for (const s of [-1, 0, 1, 45, 59, 60, 61, 863, 3599, 3600, 3660, 3900, 7322]) expect(fn(s)).toBe(timeLeftWords(s));
    for (const js of [PLAN_JS, WAITING_JS]) {
      expect(js).toContain(TIME_LEFT_JS);
      expect(js).not.toContain("Math.floor(left / 60) + ':'");
      expect(js).not.toContain("' left.'");
    }
  });

  // The two live scripts run here against the few DOM calls they make (the tests run without a browser DOM), with the
  // clock fixed, so what a person watches tick is read back as text.
  const inert = () => 0;
  class Node {
    textContent = "";
    className = "";
    readonly attrs = new Map<string, string>();
    readonly children: Node[] = [];
    readonly classList = { add: inert, remove: inert, toggle: inert };
    getAttribute(k: string) {
      return this.attrs.get(k) ?? null;
    }
    setAttribute(k: string, v: string) {
      this.attrs.set(k, v);
    }
    removeAttribute(k: string) {
      this.attrs.delete(k);
    }
    hasAttribute(k: string) {
      return this.attrs.has(k);
    }
    appendChild(n: Node) {
      this.children.push(n);
      return n;
    }
    get firstChild(): Node | null {
      return this.children[0] ?? null;
    }
    removeChild(n: Node) {
      this.children.splice(this.children.indexOf(n), 1);
    }
    walk(): Node[] {
      return [this, ...this.children.flatMap((c) => c.walk())];
    }
  }
  const FIXED = Date.parse("2026-10-19T14:00:00Z");
  class FixedDate extends Date {
    static override now() {
      return FIXED;
    }
  }

  it("the plan script's once-a-second redraw writes the time left in words", () => {
    const count = new Node();
    count.setAttribute("data-countdown", new Date(FIXED + 863_000).toISOString());
    const waiting = new Node();
    const doc = {
      querySelector: (sel: string) => (sel === "[data-waiting-plans]" ? waiting : null),
      querySelectorAll: (sel: string) => (sel === "[data-countdown]" ? [count] : []),
      addEventListener: inert,
      dispatchEvent: inert,
      hidden: false,
    };
    // A poll that never answers: only the once-a-second redraw runs.
    let reads = 0;
    const fetch = () => {
      reads++;
      return new Promise(inert);
    };
    doc.hidden = true;
    new Function("document", "fetch", "setInterval", "setTimeout", "Date", PLAN_JS)(
      doc,
      fetch,
      inert,
      inert,
      FixedDate,
    );
    expect(reads).toBe(0);
    expect(count.textContent).toBe("14 min 23 s left");
  });

  it("Defend's Waiting list, redrawn from the live record, writes the time left in words", () => {
    const waiting = new Node();
    const listeners: ((e: { detail: unknown }) => void)[] = [];
    const doc = {
      querySelector: (sel: string) => (sel === "[data-waiting-plans]" ? waiting : null),
      getElementById: () => null,
      createElement: () => new Node(),
      createTextNode: (t: string) => Object.assign(new Node(), { textContent: t }),
      addEventListener: (_: string, f: (e: { detail: unknown }) => void) => listeners.push(f),
    };
    new Function("document", "setTimeout", "Date", WAITING_JS)(doc, inert, FixedDate);
    const detail = {
      v: 1,
      live: true,
      at: new Date(FIXED).toISOString(),
      cases: [{ case_id: "c".repeat(64), headline: "A case" }],
      plans: [
        {
          state: "drafted",
          plan_id: "01J00000000000000000000000",
          case_id: "c".repeat(64),
          expires_at: new Date(FIXED + 863_000).toISOString(),
          steps: [{}, {}],
        },
      ],
    };
    for (const f of listeners) f({ detail });
    const time = waiting.walk().find((n) => n.attrs.has("data-countdown"));
    expect(time?.textContent).toBe("14 min 23 s left");
  });

  it("Defend's Waiting row says the sign-by clock, then the time left in words", () => {
    const now = Date.parse("2026-09-12T10:01:00Z");
    const html = renderDefendStatus(
      {
        on: true,
        approval: SOLO_DEFEND_APPROVAL,
        paused: null,
        tick_ms: now,
        probed: true,
        live: [],
        pending: [],
        pending_complete: true,
        budget: null,
        plans: [
          {
            plan_id: "01J00000000000000000000000",
            case_id: "c".repeat(64),
            headline_html: "A case",
            steps: 8,
            sign_by_ms: now + (14 * 60 + 23) * 1000,
          },
        ],
      } as DefendStatus,
      now,
      (a) => a,
    );
    expect(html).toMatch(/Sign by 10:15 UTC, <time data-countdown="[^"]+">14 min 23 s left<\/time>\./);
    expect(html).not.toMatch(/>\d+:\d\d<\/time>/);
  });

  it("the case's sign line and the plan page's sign box say it in words too", async () => {
    const { s } = await snap("attack", 200);
    const plan = s.plans[0];
    if (plan === undefined) throw new Error("no plan");
    const nowMs = Date.parse(plan.plan.expires_at) - (14 * 60 + 11) * 1000;
    const review = reviewActionHtml(plan, nowMs);
    expect(text(review)).toContain("14 min 11 s left to sign.");
    expect(review).not.toMatch(/>\d+:\d\d<\/time>/);
    const box = signBoxHtml({
      href: "/x",
      label: SW.sign,
      seal: ["a", "b", "c", "d", "e", "f"],
      plan: "abc",
      steps: 8,
      expires_at: plan.plan.expires_at,
      now: new Date(nowMs),
    });
    expect(text(box)).toContain("14 min 11 s left (until");
    expect(box).not.toMatch(/>\d+:\d\d<\/time>/);
  });
});

describe("Defend without a Defend licence: one word, said once, and no page that refuses a read", () => {
  it("serves Standing orders as the locked card, not a refusal that says nothing was written", async () => {
    const h = await consoleHarness([]);
    lockedAuthority(h);
    for (const path of ["/defend/orders", "/defend/held/1"]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      expect(res.body, path).toContain("data-defend-locked");
      expect(res.body, path).toContain(escHtml(AW.title));
      expect(res.body, path).not.toContain("Nothing was written");
      expect(res.body, path).not.toContain("Defend is off");
    }
  });

  it("says locked once on the Defend page", () => {
    const html = renderDefendStatus(
      {
        on: false,
        approval: SOLO_DEFEND_APPROVAL,
        paused: null,
        tick_ms: null,
        probed: false,
        live: [],
        pending: [],
        pending_complete: true,
        budget: null,
      },
      0,
      (a) => a,
      false,
      null,
      { previews: [] },
    );
    expect(text(html).match(/Defend is locked/g)?.length).toBe(1);
  });

  it("Home leaves the Standing orders link on Defend", async () => {
    const { s } = await snap("quiet", 60);
    const base = { page: "now" as const, snapshot: s, board: null, boardNotice: "", now: new Date(s.at) };
    expect(liveSections(base)).not.toContain('href="/defend/orders"');
  });

  it("the Now route asks the fold: a locked install gets no Standing orders link", async () => {
    const h = await consoleHarness([]);
    const { sc } = await snap("quiet", 60);
    h.deps.live = sc;
    lockedAuthority(h);
    const res = await h.get(ALICE, "/");
    expect(res.status).toBe(200);
    expect(res.body).not.toContain('href="/defend/orders"');
  });
});

describe("Ask Warden offers what fits the state", () => {
  it("on a calm install: no Block them, no Patch the hole, no promise of a plan ready to sign", async () => {
    const h = await consoleHarness([]);
    const { sc } = await snap("quiet", 60);
    h.deps.live = sc;
    const { demoChatResponder } = await import("../__fixtures__/demo-chat.js");
    h.deps.chat = demoChatResponder;
    const res = await h.get(ALICE, "/");
    expect(res.status).toBe(200);
    // Home docks no chat; with no case open nothing on it asks or offers to stop anything.
    expect(res.body).not.toContain("data-chat=");
    expect(res.body).not.toContain("What should I fix first?");
    expect(res.body).not.toContain(">Block them<");
    expect(res.body).not.toContain(">Patch the hole<");
    expect(res.body).not.toContain("ready to sign");
  });

  it("the chat page on a calm install says what can be asked, never what to stop", async () => {
    const h = await consoleHarness([]);
    const { sc } = await snap("quiet", 60);
    h.deps.live = sc;
    const { demoChatResponder } = await import("../__fixtures__/demo-chat.js");
    h.deps.chat = demoChatResponder;
    const res = await h.get(ALICE, "/chat");
    // With no case open there is nothing to ask about: the page says what the chat answers and what to read meanwhile.
    expect(res.body).toContain(escHtml(CHAT_STATE_WORDS.no_case_head));
    expect(res.body).toContain(escHtml(CHAT_STATE_WORDS.what));
    expect(res.body).not.toContain("what to stop");
    expect(res.body).not.toContain("What should I fix first?");
  });

  it("while a case is open with a plan and Defend is on: Block them, and the plan ready to sign", async () => {
    const h = await consoleHarness([]);
    const { sc } = await snap("attack", 200);
    h.deps.live = sc;
    defendOnAuthority(h);
    const { demoChatResponder } = await import("../__fixtures__/demo-chat.js");
    h.deps.chat = demoChatResponder;
    for (const path of ["/chat"]) {
      const res = await h.get(ALICE, path);
      expect(res.body, path).toContain(">Block them<");
      expect(res.body, path).toContain("ready to sign");
      expect(res.body, path).toContain(`placeholder="${escHtml(CHAT_PLACEHOLDER)}"`);
    }
    expect((await h.get(ALICE, "/chat")).body).toContain(`<p class="lede">${escHtml(CHAT_PLAN_WORDS.lede_stop)}</p>`);
  });

  it("while a case is open and Defend is locked: what is happening, and nothing offers to stop it", async () => {
    const h = await consoleHarness([]);
    const { sc } = await snap("attack", 200);
    h.deps.live = sc;
    lockedAuthority(h);
    const { demoChatResponder } = await import("../__fixtures__/demo-chat.js");
    h.deps.chat = demoChatResponder;
    for (const path of ["/chat"]) {
      const res = await h.get(ALICE, path);
      expect(res.body, path).toContain(">What is happening?<");
      expect(res.body, path).not.toContain(">Block them<");
      expect(res.body, path).not.toContain(">Patch the hole<");
      expect(res.body, path).not.toContain("ready to sign");
      expect(res.body, path).not.toContain("what to stop");
      expect(res.body, path).toContain(`placeholder="${escHtml(CASE_PLACEHOLDER)}"`);
    }
    expect((await h.get(ALICE, "/chat")).body).toContain(`<p class="lede">${escHtml(CHAT_PLAN_WORDS.lede_case)}</p>`);
  });
});

describe("Harden counts by what each proposal asks", () => {
  const row = (kind: HardenView["kind"]) => ({ kind }) as HardenView;

  it("never says every proposal waits for a signature", () => {
    expect(HARDEN_LEDE).not.toContain("waits for a signature");
  });

  it("Risks' link says how many are to sign and how many you apply yourself", () => {
    const fixes = hardenLink([row("posture.fix"), row("posture.fix")]);
    expect(text(fixes)).toContain("Proposals: 2 to apply yourself");
    expect(fixes).not.toContain("waiting for a signature");
    expect(text(hardenLink([row("suppression"), row("posture.fix")]))).toContain(
      "Proposals: 1 to sign, 1 to apply yourself",
    );
    expect(text(hardenLink([]))).toContain("Proposals");
    expect(text(hardenLink([]))).not.toContain("(");
  });
});

describe("under attack, the first screen names what is at risk", () => {
  it("names the bucket once in the visible reach summary", async () => {
    const { s } = await snap("attack", 200);
    const html = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const band = html.slice(html.indexOf('class="band"'), html.indexOf("</article>"));
    const reach = band.slice(
      band.indexOf("What they can reach"),
      band.indexOf("</dd>", band.indexOf("What they can reach")),
    );
    const summary = /<summary>(.*?)<\/summary>/.exec(reach)?.[1] ?? "";
    expect(summary).toContain("prod-customer-exports");
    const visible = band.replace(/<details[^>]*>([\s\S]*?<\/summary>)[\s\S]*?<\/details>/g, "$1");
    const manual = visible.indexOf('<ol class="items todo">');
    expect(manual).toBeGreaterThan(0);
    const firstScreen = text(visible.slice(0, manual));
    expect(firstScreen.match(/prod-customer-exports/g)).toHaveLength(1);
    expect(firstScreen).not.toMatch(/\d+ in reach/);
    expect(text(visible.slice(manual))).toContain("38 objects read from");
    expect(text(reach)).not.toMatch(/\b1 thing\b/);
  });
});

describe("the incident path names the case", () => {
  it("the breadcrumb carries the case's headline, the short id after it", async () => {
    const { s } = await snap("attack", 200);
    const c = s.cases[0] as Case;
    const crumb = caseCrumb(c, c.case_id);
    expect(text(crumb)).toContain("A leaked key ending V2KD is breaking in.");
    expect(crumb).toContain(`<span class="muted mono">${c.case_id.slice(0, 8)}</span>`);
    // No case to name (a missing one): the id alone.
    expect(text(caseCrumb(null, c.case_id))).toContain(c.case_id.slice(0, 8));
  });
});

describe("Decide makes a person choose", () => {
  const c = {
    case_id: "c".repeat(64),
    updated_at: "2026-10-19T14:00:00Z",
    evidence: [],
    findings: [],
    evidence_review: evidenceReview([]),
  };

  const source = { sha: "a".repeat(64), publication: "run", previous: "" };

  it("no reason comes preselected", () => {
    const html = caseDecideForms({ ...c, status: "suspected" }, "i", source);
    expect(html).toContain('<option value="" selected disabled>');
    const first = html.indexOf("<option");
    expect(html.slice(first, html.indexOf("</option>", first))).toContain('value=""');
    expect(html).not.toContain("<details");
  });

  it("links signed decision history and gives a finding route when evidence is unread", () => {
    const id = "f/123456789A";
    const available = caseDecideForms({ ...c, status: "suspected" }, "i", source);
    expect(available).toContain('appears in the <a href="/ledger">Ledger</a>');
    const unavailable = caseDecideUnavailable("case_evidence_unread", [id, "invalid"]);
    expect(unavailable).toContain(`href="/${id}"`);
    expect(unavailable).not.toContain("invalid");
    expect(unavailable).not.toContain("<form");
  });

  it("during a live attack, Decide waits behind a closed fold", () => {
    const html = caseDecideForms({ ...c, status: "active_attack" }, "i", source);
    expect(html).toMatch(/<details class="fold"><summary>/);
    expect(html).not.toMatch(/<details[^>]* open/);
    expect(html.indexOf("<details")).toBeLessThan(html.indexOf("<form"));
  });
});

describe("what you do yourself lists every manual step", () => {
  it("the case plan and its attack card on Home both name the rotation outside AWS", async () => {
    const h = await consoleHarness([]);
    const { sc, s } = await snap("attack", 200);
    h.deps.live = sc;
    const c = s.cases[0] as Case;
    const rotate = c.still_exposed.map((e) => sentenceText(e.do)).find((d) => d.startsWith("Rotate"));
    if (rotate === undefined) throw new Error("the fixture's case has no rotation");
    const page = await h.get(ALICE, `/c/${c.case_id}`);
    const tasks = page.body.slice(page.body.indexOf('class="plan-tasks"'));
    expect(text(tasks.slice(0, tasks.indexOf("</div>")))).toContain(rotate);
    const now = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const card = now.slice(now.indexOf(`data-key="${c.case_id}"`), now.indexOf("</article>"));
    expect(text(card)).toContain(rotate);
    const queue = now.slice(now.indexOf('data-sect="needs"'));
    expect(text(queue)).not.toContain(rotate);
  });

  it("a step you do yourself never says it waits for the plan being drafted", async () => {
    let seen = false;
    for (let t = 0; t <= 600 && !seen; t += 5) {
      const { s } = await snap("attack", t);
      const c = s.cases.find((x) => x.response.state === "preparing" && x.still_exposed.length > 0);
      if (c === undefined) continue;
      seen = true;
      const html = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
      const rows = html.match(/<li class="item need[\s\S]*?<\/li>/g) ?? [];
      const own = rows.filter(
        (r) => /<a class="act(?: button)?" href="[^"]*">Open manual steps<\/a>/.test(r) && r.includes(c.case_id),
      );
      expect(own.length).toBeGreaterThan(0);
      for (const r of own) {
        expect(r).not.toContain(NOW_ATTACK_WORDS.need_drafting);
        // The wait began with the attack, whose clock stands at the top of this card, so the row counts none again.
        expect(r).not.toMatch(/Waiting |Just added|class="since"/);
      }
    }
    expect(seen).toBe(true);
  });

  // The attack scenario after its containment plan is signed and has run: the case contained, the fix drafted.
  async function contained() {
    let wall = START;
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 60_000;
    const before = await sc.snapshot();
    const plan = before.plans[0];
    if (plan === undefined) throw new Error("no plan");
    const ok = await sc.executePlan(plan.plan_id, {
      plan_id: plan.plan_id,
      plan_sha256: plan.plan_sha256,
      signed_at: before.at,
      keeper: "Alice",
      assertion: {
        credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
        authenticator_data: "A".repeat(64),
        client_data_json: "A".repeat(64),
        signature: "A".repeat(64),
      },
    });
    expect(ok).toMatchObject({ ok: true });
    wall = sc.clock.start + 400_000;
    const s = structuredClone(await sc.snapshot());
    const c = s.cases[0] as Case;
    expect(c.status).toBe("contained");
    return { sc, s, c };
  }

  it("a contained case's steps outside AWS are asked once, not again from its exposures", async () => {
    const { s, c } = await contained();
    expect(c.still_exposed.length).toBeGreaterThan(0);
    expect(s.needs_you.some((n) => n.case_id === c.case_id && n.href.endsWith("#exposed"))).toBe(true);
    expect(needsShown(s).filter((n) => n.id.startsWith("n/exposed-"))).toEqual([]);
    const now = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const needs = now.slice(
      now.indexOf('data-sect="needs"'),
      now.indexOf("</section>", now.indexOf('data-sect="needs"')),
    );
    expect(text(needs).match(/Rotate /g)?.length).toBe(1);
  });

  it("a closed case asks for nothing", async () => {
    const { s } = await snap("attack", 200);
    const c = s.cases[0] as Case;
    expect(needsShown(s).some((n) => n.id.startsWith("n/exposed-"))).toBe(true);
    c.status = "closed";
    expect(needsShown(s).some((n) => n.id.startsWith("n/exposed-"))).toBe(false);
  });

  it("only the containment plan lists the exposures; the fix's own list does not repeat them", async () => {
    const h = await consoleHarness([]);
    const { sc, c } = await contained();
    h.deps.live = sc;
    const page = (await h.get(ALICE, `/c/${c.case_id}`)).body;
    const section = (stage: string) => {
      const at = page.indexOf(`data-stage="${stage}"`);
      if (at < 0) throw new Error(`no ${stage} plan on the case page`);
      return page.slice(at, page.indexOf("</section>", at));
    };
    const exposed = sentenceText((c.still_exposed[0] as Case["still_exposed"][number]).do);
    expect(text(section("contain"))).toContain(exposed);
    expect(text(section("secure"))).not.toContain(exposed);
  });

  it("the plan says what happens when a step's time runs out", async () => {
    const h = await consoleHarness([]);
    const { sc, s } = await snap("attack", 200);
    h.deps.live = sc;
    const page = await h.get(ALICE, `/c/${(s.cases[0] as Case).case_id}`);
    expect(page.body).toContain(escHtml(SW.steps_end));
  });
});

describe("one count of what needs you, on every page", () => {
  // The rail counts open cases beside Cases on every page; Home's Needs you counts what needs the person.
  const badge = /href="\/cases"[^>]*>Cases<span class="count"[^>]*>(\d+)</;

  for (const name of ["attack", "suspected"] as const) {
    it(`the rail's Cases count is the same on Home, Risks, Cases, Defend and the case, and the live record's actions remain on Home and Needs you (${name})`, async () => {
      const h = await consoleHarness([]);
      const { sc, s } = await snap(name, 200);
      h.deps.live = sc;
      const c = s.cases[0] as Case;
      const counts: Record<string, number> = {};
      for (const path of ["/", "/posture", "/cases", "/defend", `/c/${c.case_id}`]) {
        const m = badge.exec((await h.get(ALICE, path)).body);
        if (m === null) throw new Error(`no Cases count on ${path}`);
        counts[path] = Number(m[1]);
      }
      const live = JSON.parse((await h.get(ALICE, "/live.json")).body) as {
        counters: { needs_you: number };
        needs_you: unknown[];
        cases: { status: string }[];
      };
      const open = live.cases.filter((x) => x.status === "active_attack" || x.status === "suspected").length;
      for (const [path, n] of Object.entries(counts)) expect(n, path).toBe(open);
      const now = (await h.get(ALICE, "/")).body;
      const queue = /<section[^>]*data-sect="needs"[\s\S]*?<\/section>/.exec(now)?.[0] ?? "";
      const records = needsShown(s);
      expect(live.needs_you).toHaveLength(live.counters.needs_you);
      expect(records).toHaveLength(live.counters.needs_you);
      const fullQueue = (await h.get(ALICE, "/needs")).body;
      // One number: beside Needs you in the menu, as rows on that page, and in Home's link when its list is shorter.
      const menu = /href="\/needs"[^>]*>Needs you<span class="count"[^>]*>(\d+)</;
      for (const [path, body] of Object.entries({ "/": now, "/needs": fullQueue }))
        expect(Number(menu.exec(body)?.[1]), path).toBe(records.length);
      expect(fullQueue.match(/<li class="item need /g)).toHaveLength(records.length);
      const listed = (queue.match(/<li class="item need /g) ?? []).length;
      expect(listed).toBe(records.filter((row) => row.case_id !== c.case_id).length);
      expect(queue.includes(HOME_WORDS.all_needs(records.length))).toBe(listed > 0 && listed < records.length);
      // Home leaves a row about the case to the card of that case, which holds the way in.
      const card =
        new RegExp(`<article class="[^"]*" data-key="${c.case_id}"[\\s\\S]*?</article>`).exec(now)?.[0] ?? "";
      for (const row of records) {
        const key = `data-key="${escHtml(row.id)}"`;
        expect(fullQueue.split(key), row.id).toHaveLength(2);
        expect(queue.split(key), row.id).toHaveLength(row.case_id === c.case_id ? 1 : 2);
        if (row.case_id !== c.case_id) continue;
        if (name === "suspected") {
          expect(card, row.id).toContain(`href="/c/${c.case_id}">Look at it</a>`);
        } else if (row.kind === "keeper_task") {
          expect(card.split(`data-manual="${escHtml(row.id)}"`), row.id).toHaveLength(2);
        } else {
          expect(row.kind).toBe("sign_plan");
          expect(c.response.contain_plan_id).not.toBeNull();
          expect(card).toContain(`data-primary data-approver href="${planSignPath(c.response.contain_plan_id ?? "")}"`);
        }
      }
    });
  }
});

describe("plain words on Now and the case", () => {
  it("work done by fixed code is called fixed rules, never code", () => {
    expect(JOB_WORDS.code).toBe("Fixed rules");
  });

  it("joins what Warden cannot see in one sentence, without a capital after the colon", async () => {
    const { sc, s } = await snap("quiet", 60);
    expect(s.now.scope.not_visible.length).toBeGreaterThan(0);
    // Home says it under an attack alone. On a quiet day it stands on Health.
    const h = await consoleHarness([]);
    h.deps.live = sc;
    h.deps.health = async () => ({
      full: healthVerdict("full"),
      integrity: healthVerdict("integrity"),
      reads: { ok: 1, wanted: 1, unwatched: 0 },
      defend_on: false,
    });
    const t = text((await h.get(ALICE, "/install")).body);
    const at = t.indexOf("Warden cannot see:");
    expect(at).toBeGreaterThan(-1);
    expect(t.slice(at, at + 200)).not.toMatch(/: [A-Z][a-z]|; [A-Z][a-z]/);
  });

  it("the email's words and the plan's words are told apart", () => {
    expect(DEFEND_PAGE_WORDS.practice_path.mail).toBe("the four words from the Warden email");
    expect(DEFEND_PAGE_WORDS.practice_path.mail).not.toContain("check words");
    expect(SW.handoff_lede).toContain("the plan's six check words");
  });
});
