import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import type { Case, LiveSnapshot } from "../model/cases.js";
import { type SingleHeld, type SinglePast, singlesHeld } from "../model/singles-held.js";
import { CASE_PAGE_WORDS } from "../words/case-response.js";
import { caseBody } from "./case.js";
import { caseContained, containedOfWords } from "./case-words.js";
import { casesBody } from "./cases.js";
import type { LiveRow, PendingRow } from "./defend.js";
import { agentsSection, casesSection, handledSection, liveSections, needsSection } from "./now.js";

// What Now's attack band says of a case's containment is what the case page says: one count from one function, over
// the same single actions Defend reads in force, in each state a case's containment can be in.

const START = Date.parse("2026-10-19T14:00:00Z");

async function attack(): Promise<{ s: LiveSnapshot; c: Case }> {
  let wall = START;
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + 60_000;
  const s = structuredClone(await sc.snapshot());
  const c = s.cases.find((x) => x.status === "active_attack");
  if (c === undefined) throw new Error("no active case");
  // The case holds the finding the single action is planned from, as a live case holds its own findings.
  c.findings = [...c.findings, FINDING as never];
  return { s, c };
}

const FINDING = "f/RoLeMade42";

const ROLE = "role/temp-builder-7";

function origin(signedMs: number): SingleHeld["origin"] {
  return {
    target: ROLE,
    target_key: `aws ${ROLE}`,
    apply: true,
    account: "123456789012",
    finding: { id: FINDING, title: "IAM role created by a non-deployer principal" },
    case: null,
    signers: ["You"],
    signed_ms: signedMs,
  };
}

function inForce(nowMs: number): SingleHeld {
  return {
    act12: "a1b2c3d4e5f6",
    action: "aws.iam.role.quarantine",
    origin: origin(nowMs - 1_800_000),
    applied_ms: nowMs - 1_200_000,
    ends_ms: nowMs + 2_400_000,
    undo: null,
  };
}

function ended(nowMs: number, how: "undone" | "expired"): SinglePast {
  return {
    act12: "a1b2c3d4e5f6",
    action: "aws.iam.role.quarantine",
    origin: origin(nowMs - 7_200_000),
    applied_ms: nowMs - 6_000_000,
    end: how === "undone" ? { how, at_ms: nowMs - 600_000, by: ["You"] } : { how, at_ms: nowMs - 600_000 },
  };
}

/** The five states: nothing held, a response plan's steps holding three things, and a single action in force or ended. */
async function states() {
  const base = await attack();
  const nowMs = Date.parse(base.s.at);
  const planned = structuredClone(base);
  let n = 0;
  for (const a of planned.c.actors) {
    if (a.entry === "lineage" && a.role_in_case !== "infrastructure" && n < 3) {
      a.state = "held";
      n += 1;
    }
  }
  planned.s.cases = planned.s.cases.map((x) => (x.case_id === planned.c.case_id ? planned.c : x));
  return [
    { name: "nothing contained", ...base, held: [] as SingleHeld[], past: [] as SinglePast[] },
    { name: "a response plan in force", ...planned, held: [], past: [] },
    { name: "a single action in force", ...base, held: [inForce(nowMs)], past: [] },
    { name: "a single action undone", ...base, held: [], past: [ended(nowMs, "undone")] },
    { name: "a single action that ended by itself", ...base, held: [], past: [ended(nowMs, "expired")] },
  ];
}

const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim();

/** The case page's own count: its Contained tile and its Everything involved line, which must agree. */
function caseCount(s: LiveSnapshot, c: Case, held: SingleHeld[], past: SinglePast[]): string {
  const html = caseBody(s, c, undefined, "", { kind: "none" }, held, past);
  const tile = /<span class="l">Contained<\/span><span class="n">(\d+)<span class="muted"> of (\d+)<\/span>/.exec(html);
  const line = /<b>(\d+) of (\d+)<\/b> contained/.exec(html);
  expect(tile?.slice(1)).toEqual(line?.slice(1));
  return `${tile?.[1]} of ${tile?.[2]}`;
}

describe("Now's attack band counts a case as the case page does", () => {
  it.each(["nothing contained", "a response plan in force", "a single action in force", "a single action undone"])(
    "with %s",
    async (name) => {
      const st = (await states()).find((x) => x.name === name);
      if (st === undefined) throw new Error(name);
      const want = caseCount(st.s, st.c, st.held, st.past);
      const html = liveSections({
        page: "now",
        snapshot: st.s,
        board: null,
        boardNotice: "",
        now: new Date(st.s.at),
        held: st.held,
      });
      expect(text(html)).toContain(`Contained ${want}`);
      // The meter under Contained says the same count to a screen reader.
      expect(html).toContain(`aria-label="${want} contained: `);
    },
  );

  it("with a single action that ended by itself", async () => {
    const st = (await states())[4];
    if (st === undefined) throw new Error("no state");
    const want = caseCount(st.s, st.c, st.held, st.past);
    const now = text(
      liveSections({
        page: "now",
        snapshot: st.s,
        board: null,
        boardNotice: "",
        now: new Date(st.s.at),
        held: st.held,
      }),
    );
    expect(now).toContain(`Contained ${want}`);
  });

  it("names the target a single action holds under Contained, as the case's tile does", async () => {
    const st = (await states())[2];
    if (st === undefined) throw new Error("no state");
    const html = liveSections({
      page: "now",
      snapshot: st.s,
      board: null,
      boardNotice: "",
      now: new Date(st.s.at),
      held: st.held,
    });
    const at = new Date((st.held[0] as SingleHeld).ends_ms).toISOString().slice(11, 16);
    expect(text(html)).toContain(`${ROLE} by a single action until ${at} UTC`);
  });
});

describe("the live cases list and Cases count a case as the case page does", () => {
  it.each([0, 1, 2, 3, 4])("in state %i", async (i) => {
    const st = (await states())[i];
    if (st === undefined) throw new Error("no state");
    const want = caseCount(st.s, st.c, st.held, st.past);
    const row = (html: string) => {
      const at = html.indexOf(`data-key="${st.c.case_id}"`);
      return text(html.slice(at, html.indexOf("</li>", at)));
    };
    expect(row(casesSection(st.s, Date.parse(st.s.at), st.held))).toContain(`Contained ${want}`);
    expect(text(casesBody(st.s, null, st.held))).toContain(`Contained ${want}`);
  });
});

describe("a case's contained sentence adds up to its total", () => {
  it("names a target held by a single action that is neither a starting point nor a thing they created", async () => {
    const st = (await states())[2];
    if (st === undefined) throw new Error("no state");
    const page = text(caseBody(st.s, st.c, undefined, "", { kind: "none" }, st.held, []));
    const line = /(\d+) of (\d+) contained \(([^)]*)\)/.exec(page);
    expect(line).not.toBeNull();
    const nums = [...(line?.[3] ?? "").matchAll(/\b(\d+)\b/g)].map((m) => Number(m[1]));
    const one = /^the (key|starting point)\b/.test(line?.[3] ?? "") ? 1 : 0;
    expect(nums.reduce((a, b) => a + b, 0) + one).toBe(Number(line?.[2]));
    expect(line?.[3]).toMatch(/1 more a single action holds$/);
    // Now's band says the same parts after its count.
    const now = liveSections({
      page: "now",
      snapshot: st.s,
      board: null,
      boardNotice: "",
      now: new Date(st.s.at),
      held: st.held,
    });
    expect(now).toContain(`${line?.[1]} of ${line?.[2]} contained: ${line?.[3]}`);
  });

  it("names the held target beside a starting point that created nothing", async () => {
    const st = (await states())[2];
    if (st === undefined) throw new Error("no state");
    st.c.actors = st.c.actors.filter((a) => a.entry !== "lineage" || a.role_in_case === "origin");
    const page = text(caseBody(st.s, st.c, undefined, "", { kind: "none" }, st.held, []));
    expect(page).toContain("1 of 2 contained (the key and 1 more a single action holds)");
  });

  it("keeps the two parts alone while nothing else is held", async () => {
    const st = (await states())[0];
    if (st === undefined) throw new Error("no state");
    const page = text(caseBody(st.s, st.c, undefined, "", { kind: "none" }, [], []));
    const k = caseContained(st.c, []);
    expect(page).toContain(`${k.held} of ${k.total} contained (${containedOfWords(k)})`);
    expect(containedOfWords(k)).toMatch(/^the key and \d+ it made$/);
  });
});

describe("a case's contained sentence in its other shapes", () => {
  it("says two held targets in the plural", async () => {
    const st = (await states())[2];
    if (st === undefined) throw new Error("no state");
    const other: SingleHeld = {
      ...(st.held[0] as SingleHeld),
      act12: "f6e5d4c3b2a1",
      origin: {
        ...(st.held[0] as SingleHeld).origin,
        target: "role/temp-builder-8",
        target_key: "aws role/temp-builder-8",
      },
    };
    const page = text(caseBody(st.s, st.c, undefined, "", { kind: "none" }, [...st.held, other], []));
    expect(page).toMatch(/\d+ of \d+ contained \(the key, \d+ it made and 2 more that single actions hold\)/);
  });

  it("names the key alone on Now when it created nothing and nothing else is held", async () => {
    const st = (await states())[0];
    if (st === undefined) throw new Error("no state");
    st.c.actors = st.c.actors.filter((a) => a.entry !== "lineage" || a.role_in_case === "origin");
    const html = liveSections({ page: "now", snapshot: st.s, board: null, boardNotice: "", now: new Date(st.s.at) });
    expect(html).toContain("0 of 1 contained: the key");
    expect(html).not.toContain("contained: 1 thing the attacker controls");
  });
});

describe("what counts as in force, through Defend's own read", () => {
  const row = (act12: string, extra: Partial<LiveRow>, origin: SingleHeld["origin"], expiresMs: number): LiveRow => ({
    act12,
    action: "aws.iam.role.quarantine",
    cls: "standard",
    expires_ms: expiresMs,
    origin,
    ...extra,
  });

  it("counts only an action applied and inside its time, and a role whose sessions are held once", async () => {
    const base = await attack();
    const nowMs = Date.parse(base.s.at);
    const o = (target: string) => ({ ...origin(nowMs - 1_800_000), target, target_key: `aws ${target}` });
    const pending: PendingRow = {
      act12: "000000000005",
      action: "aws.iam.role.quarantine",
      not_after_ms: nowMs + 600_000,
      state: "held",
      path: "mail",
      held_until_ms: nowMs + 600_000,
      hold_s: 1800,
      origin: o("role/waiting-in-hold"),
    };
    const none = singlesHeld(
      {
        live: [
          row("000000000001", { state: "in_force" }, o("role/past-its-end"), nowMs - 1),
          row("000000000002", { state: "applying" }, o("role/being-applied"), nowMs + 3_600_000),
          row("000000000003", { state: "failed_nothing" }, o("role/failed"), nowMs + 3_600_000),
          row("000000000004", { state: "failed_undone" }, o("role/failed-undone"), nowMs + 3_600_000),
        ],
        pending: [pending],
      },
      nowMs,
    );
    expect(none).toEqual([]);
    const plain = caseCount(base.s, base.c, [], [ended(nowMs, "undone")]);
    const nowOf = (held: SingleHeld[]) =>
      text(
        liveSections({ page: "now", snapshot: base.s, board: null, boardNotice: "", now: new Date(base.s.at), held }),
      );
    expect(nowOf(none)).toContain(`Contained ${plain}`);

    const one = singlesHeld(
      { live: [row("000000000006", { state: "in_force" }, o(ROLE), nowMs + 3_600_000)], pending: [] },
      nowMs,
    );
    expect(one.length).toBe(1);
    const held = caseCount(base.s, base.c, one, []);
    expect(nowOf(one)).toContain(`Contained ${held}`);
    const [h0, t0] = plain.split(" of ").map(Number);
    expect(held).toBe(`${(h0 ?? 0) + 1} of ${(t0 ?? 0) + 1}`);

    // A role whose sessions are already held: the role is one more thing held, its sessions are not counted again.
    const like = base.c.actors.find((a) => a.entry === "lineage" && a.role_in_case !== "origin");
    if (like === undefined) throw new Error("no created actor");
    const role = {
      ...like,
      actor_id: "a/role-made",
      kind: "principal" as const,
      what: "IAM role",
      state: "active" as const,
    };
    role.value = { ...like.value, estate: "made-role" };
    const session = { ...role, actor_id: "a/role-session", kind: "session" as const, state: "held" as const };
    session.value = { ...like.value, estate: "made-role/run-1" };
    base.c.actors = [...base.c.actors, role, session];
    const before = caseCount(base.s, base.c, [], []);
    const onRole = singlesHeld(
      {
        live: [
          row(
            "000000000007",
            { state: "in_force" },
            { ...o(`role/${role.value.estate}`), account: role.account },
            nowMs + 3_600_000,
          ),
        ],
        pending: [],
      },
      nowMs,
    );
    const after = caseCount(base.s, base.c, onRole, []);
    const [b0, bt] = before.split(" of ").map(Number);
    expect(after).toBe(`${(b0 ?? 0) + 1} of ${bt}`);
    expect(nowOf(onRole)).toContain(`Contained ${after}`);
  });
});

describe("what a case's band says it tracks and how long the attack has run", () => {
  it("says what its total counts in the case page's words, never that it is what was created", async () => {
    const { s, c } = await attack();
    const now = text(liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) }));
    const page = text(caseBody(s, c, undefined, "", { kind: "none" }, [], []));
    const cases = text(casesBody(s));
    const k = caseContained(c, []);
    const words = containedOfWords(k);
    expect(now).toContain(`Contained ${k.held} of ${k.total}`);
    expect(page).toContain(`${k.held} of ${k.total} contained (${words})`);
    expect(cases).toContain(`${k.held} of ${k.total}: ${words}`);
    expect(now).not.toMatch(/\d+ created/);
    // What is not counted is said beside each count.
    // What is not counted is said beside each count on the case and Cases; Home's band carries the count alone.
    for (const t of [page, cases]) expect(t).toContain(CASE_PAGE_WORDS.not_counted);
    expect(page).not.toContain("Created, tracked as actors");
  });

  it("on the recorded attack day's shape: what the starting points made apart from their own other sessions", () => {
    const actor = (i: number, kind: Case["actors"][number]["kind"], role: Case["actors"][number]["role_in_case"]) =>
      ({ actor_id: `a/${i}`, kind, role_in_case: role, entry: "lineage", state: "active" }) as Case["actors"][number];
    const c = {
      actors: [
        actor(0, "principal", "origin"),
        actor(1, "session", "origin"),
        actor(2, "session", "origin"),
        actor(3, "workload", "child"),
        actor(4, "workload", "child"),
        ...Array.from({ length: 10 }, (_, i) => actor(5 + i, "session", "member")),
      ],
    } as unknown as Case;
    const k = caseContained(c, []);
    expect([k.total, k.made, k.tied]).toEqual([15, 2, 10]);
    expect(containedOfWords(k)).toBe("the 3 starting points, 2 they made and 10 more AWS's records tie to them");
    // Nothing but the starting points: they alone.
    expect(containedOfWords(caseContained({ actors: c.actors.slice(0, 3) } as unknown as Case, []))).toBe(
      "the 3 starting points",
    );
  });

  it("dates the attack from when the case became one, as its mail does, and names an earlier opening as suspected", async () => {
    const { s, c } = await attack();
    const nowMs = Date.parse(s.at);
    const since = new Date(nowMs - 49 * 60_000).toISOString();
    const opened = new Date(nowMs - (2 * 60 + 42) * 60_000).toISOString();
    const hhmm = (iso: string) => `${iso.slice(11, 16)} UTC`;
    // The live record's own row for the case, as the record's builder writes it: its wait from the case's opening.
    const look = (from: string): LiveSnapshot["needs_you"][number] => ({
      id: `n/${c.case_id.slice(0, 32)}`,
      kind: "look_at_case",
      sentence: c.headline,
      why: ["An attack is in progress in this case; only a person can decide the response."],
      href: `/c/${c.case_id}`,
      urgency: "now",
      case_id: c.case_id,
      since: from,
    });
    const lay = (over: Partial<Case>): LiveSnapshot => ({
      ...s,
      needs_you: [look(over.opened_at ?? c.opened_at)],
      cases: s.cases.map((x) => {
        if (x.case_id !== c.case_id) return x;
        const { active_since: _drop, ...rest } = x;
        return { ...rest, ...over };
      }),
    });
    const pages = (snap: LiveSnapshot) => {
      const k = snap.cases.find((x) => x.case_id === c.case_id) as Case;
      return {
        now: text(liveSections({ page: "now", snapshot: snap, board: null, boardNotice: "", now: new Date(snap.at) })),
        cases: text(casesBody(snap)),
        page: text(caseBody(snap, k, undefined, "", { kind: "none" }, [], [])),
        needs: text(needsSection(snap, nowMs)),
      };
    };
    const later = pages(lay({ opened_at: opened, active_since: since }));
    // The age opens Home's card, so there it begins with a capital.
    const dated = new RegExp(`since ${hhmm(since)}, for`, "i");
    for (const [where, t] of Object.entries(later)) {
      expect(t, where).toContain(
        `${where === "now" ? "S" : "s"}ince ${hhmm(since)}, for 49 min (the case was opened ${hhmm(opened)} as suspected)`,
      );
      expect(t, where).not.toMatch(/case open for/i);
    }
    expect(later.needs).toContain(`Attack in progress since ${hhmm(since)}`);
    expect(later.needs).not.toMatch(/Waiting 2 h/);
    // What the case leaves exposed keeps its own wait, from the case's opening.
    expect(later.now).toContain("Waiting 2 h 42 min");
    // A start past the page's clock is not read: the case's own age stands.
    const ahead = new Date(nowMs + 60_000).toISOString();
    const clock = pages(lay({ opened_at: opened, active_since: ahead }));
    expect(clock.now).toMatch(/Case open for 2 h 42 min Under attack: /);
    expect(clock.cases).not.toContain(`since ${hhmm(ahead)}`);
    // Opened as an attack: no earlier opening named.
    const same = pages(lay({ opened_at: since, active_since: since }));
    expect(same.now).toContain(`Since ${hhmm(since)}, for 49 min`);
    expect(same.now).not.toContain("as suspected");
    // A record without the moment: the case's own age, as it says, and never a start it does not hold.
    const old = pages(lay({ opened_at: opened }));
    expect(old.now).toMatch(/Case open for 2 h 42 min Under attack: /);
    expect(old.needs).toContain("Waiting 2 h 42 min");
    expect(old.now).toContain("Waiting 2 h 42 min");
    for (const t of Object.values(old)) expect(t).not.toMatch(dated);
    // A start on a case that is not under attack is not read.
    const held = pages(lay({ opened_at: opened, active_since: since, status: "contained" }));
    for (const t of Object.values(held)) expect(t).not.toMatch(dated);
  });
});

describe("Handled by Warden beside the single actions an approver signed", () => {
  it("counts each one carried out once, figure and sentence alike, on Now and Agents: one since undone, one in force", async () => {
    const { s } = await attack();
    const nowMs = Date.parse(s.at);
    // Both took effect in the last 24 hours: the first was undone an hour later, the second is in force.
    const singles = {
      taken: [
        { at_ms: nowMs - 3 * 3_600_000, span_s: 60 },
        { at_ms: nowMs - 30 * 60_000, span_s: 45 },
      ],
      complete: true,
    };
    for (const html of [handledSection(s, nowMs, singles), agentsSection(s, nowMs, singles)]) {
      const card = html.slice(html.indexOf('data-sect="handled"'));
      expect(card).toContain(`data-count="handled">${s.handled.length + 2}</span>`);
      expect(card).toContain("Carried out 2 single actions an approver signed, in the last 24 hours.");
    }
    // A read that may have missed some says so on the figure as on its row.
    const short = handledSection(s, nowMs, { ...singles, complete: false });
    expect(short).toContain(`data-count="handled">at least ${s.handled.length + 2}</span>`);
    expect(short).toContain("Carried out at least 2 single actions");
    const one = { ...singles, taken: singles.taken.slice(1) };
    expect(handledSection(s, nowMs, one)).toContain(`data-count="handled">${s.handled.length + 1}</span>`);
    expect(handledSection(s, nowMs, null)).toContain(`data-count="handled">${s.handled.length}</span>`);
  });
});
