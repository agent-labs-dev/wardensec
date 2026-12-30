import { describe, expect, it } from "vitest";
import { needsOf } from "../../run/live-snapshot.js";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { type Actor, type Case, estate, type LiveSnapshot, type Sev, say, sentenceText } from "../model/cases.js";
import { computeNow, nowJson, rankCases } from "../now.js";
import { attackViolations } from "../words/plain.js";
import { groupCases } from "./cases.js";
import { casesSection, liveSections, needsSection } from "./now.js";

// How Home tells an open suspected case: a High or Critical one is the title, a lower one stands as a card below the
// title of the account; the cards worst first, a case that names who acted before one that names no one; Needs you's
// wait counted from when the case opened; a capped read named by the case's headline, with no Fix that offers nothing
// and no response that does not exist; and the vulnerability match in the Vulnerabilities page's own sentence.

const START = Date.parse("2026-10-19T14:00:00Z");

const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, "")
    .replace(/&#39;|&#x27;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();

const h1 = (html: string) => text(/<h1[^>]*>([\s\S]*?)<\/h1>/.exec(html)?.[1] ?? "");

async function snap(name: ScenarioName, seconds = 30): Promise<LiveSnapshot> {
  const sc = new DemoScenario(name, { wall: () => START + seconds * 1000 });
  return structuredClone(await sc.snapshot());
}

const iso = (t: number) => new Date(t).toISOString();

/** The suspected demo's one case as a template, with its severity, its actors and its times set. */
function variant(
  base: Case,
  n: number,
  sev: Sev,
  opts: { actor?: boolean; opened?: number; updated?: number; seen?: number } = {},
): Case {
  const id = n.toString(16).padStart(2, "0").repeat(32);
  const template = base.actors[0] as Actor;
  const actors: Actor[] =
    opts.actor === true
      ? [{ ...template, last_seen: iso(opts.seen ?? START), first_seen: iso((opts.seen ?? START) - 60_000) }]
      : [];
  return {
    ...base,
    case_id: id,
    status: "suspected",
    phase: "live",
    severity: { ...base.severity, word: sev },
    headline:
      actors.length > 0
        ? say`A session of ${estate(`role-${n}`)} made admin roles.`
        : say`Open case: ${estate(`res-${n}`)}`,
    actors,
    swarm: null,
    timeline: [],
    blast_radius: { ...base.blast_radius, jewels: [] },
    opened_at: iso(opts.opened ?? START - 600_000),
    updated_at: iso(opts.updated ?? START - 100_000),
    unread: undefined,
    dark: undefined,
  };
}

async function withCases(cases: Case[]): Promise<LiveSnapshot> {
  const s = await snap("suspected");
  return { ...s, cases, needs_you: needsOf(cases), now: { ...s.now, state: "suspected" } };
}

const page = (s: LiveSnapshot) =>
  liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(Date.parse(s.at)) });

/** What Home says beside the case's own card. */
const beside = (s: LiveSnapshot) => {
  const html = page(s);
  const state = html.slice(0, html.indexOf("</section>"));
  return text(state.replace(/<article class="case-card[\s\S]*?<\/article>/g, ""));
};

const cardsOf = (html: string) =>
  [...html.matchAll(/class="case-card suspected" data-key="([0-9a-f]{64})"/g)].map((m) => m[1]);

/** Eight suspected cases as the live attack left them: two Critical, the attacker's session the only one with an actor. */
async function eight(): Promise<{ s: LiveSnapshot; attacker: Case }> {
  const base = (await snap("suspected")).cases[0] as Case;
  const touched = START - 101_000;
  const attacker = variant(base, 5, "critical", {
    actor: true,
    opened: START - 2 * 3_600_000 - 47 * 60_000,
    updated: touched,
    seen: START - 120_000,
  });
  const cases = [
    variant(base, 1, "high", { opened: START - 120_000, updated: touched }),
    variant(base, 2, "high", { opened: START - 720_000, updated: touched }),
    variant(base, 3, "critical", { opened: START - 720_000, updated: touched }),
    variant(base, 4, "high", { opened: START - 720_000, updated: touched }),
    attacker,
    variant(base, 6, "high", { opened: START - 720_000, updated: touched }),
    variant(base, 7, "medium", { opened: START - 420_000, updated: touched }),
    variant(base, 8, "high", {
      actor: true,
      opened: START - 1_080_000,
      updated: START - 1_080_000,
      seen: START - 1_200_000,
    }),
  ];
  return { s: await withCases(cases), attacker };
}

describe("Home's title while a suspected case is open", () => {
  it("counts the cases when several wait and one is severe, and shows each of them", async () => {
    const { s } = await eight();
    const html = page(s);
    expect(h1(html)).toBe("8 suspicious cases are open.");
    expect(cardsOf(html)).toHaveLength(8);
    // A suspected case is not an attack: the attack words stay off the page.
    expect(attackViolations(html)).toEqual([]);
  });

  it("says what happened when one High or Critical case is open", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    for (const sev of ["high", "critical"] as const) {
      const html = page(await withCases([variant(base, 1, sev, { actor: true })]));
      expect(h1(html), sev).toBe("Suspicious: a session of ‹role-1› made admin roles.");
      expect(cardsOf(html), sev).toHaveLength(1);
    }
  });

  it("stays with the account for Low and Medium cases, whose cards stand below it", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const account = h1(page(await snap("quiet")));
    for (const cases of [
      [variant(base, 1, "low", { actor: true })],
      [variant(base, 1, "medium"), variant(base, 2, "low")],
    ]) {
      const html = page(await withCases(cases));
      expect(h1(html)).toBe(account);
      expect(cardsOf(html)).toHaveLength(cases.length);
      expect(html.indexOf("<h1")).toBeLessThan(html.indexOf('class="case-card suspected"'));
    }
  });

  it("an active attack keeps its words", async () => {
    const s = await snap("attack", 600);
    const n = computeNow(s, {
      at: Date.parse(s.at),
      tickMs: Number.POSITIVE_INFINITY,
      lastCompleteAt: s.now.last_full_read_at,
    });
    expect(n.state).toBe("under_attack");
    const html = page(s);
    expect(h1(html)).toBe("Under attack: a leaked key ending V2KD is breaking in.");
  });

  it("the live key changes when a suspected case's severity does, and keeps its old form with none open", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const s = await withCases([variant(base, 1, "medium")]);
    const facts = { at: Date.parse(s.at), tickMs: Number.POSITIVE_INFINITY, lastCompleteAt: s.now.last_full_read_at };
    const medium = nowJson(computeNow(s, facts)).key;
    const critical = nowJson(computeNow(await withCases([variant(base, 1, "critical")]), facts)).key;
    expect(medium).not.toBe(critical);
    expect(nowJson(null).key).toBe("off.0.0.0.0.0");
  });
});

describe("the suspected cards are in the order a person should look at them", () => {
  it("worst first, a case naming who acted before one naming no one, then newest activity, then longest open", async () => {
    const { s, attacker } = await eight();
    const html = page(s);
    const order = cardsOf(html);
    expect(order[0]).toBe(attacker.case_id);
    expect(order).toEqual(rankCases(s.cases).map((c) => c.case_id));
    const sev = order.map((id) => s.cases.find((c) => c.case_id === id)?.severity.word);
    expect(sev).toEqual(["critical", "critical", "high", "high", "high", "high", "high", "medium"]);
    // Among the Highs, the one naming an actor leads; the others, all touched by one check, longest open first.
    expect(order.slice(2).map((id) => id?.slice(0, 2))).toEqual(["08", "02", "04", "06", "01", "07"]);
    // Cases lists them in the same order.
    expect(groupCases(s).suspected.map((c) => c.case_id)).toEqual(order);
  });

  it("a case whose only actor is infrastructure names no one: a same-severity case naming who acted leads", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const infra = variant(base, 1, "high", { actor: true, updated: START - 1_000, seen: START - 1_000 });
    infra.actors = infra.actors.map((a) => ({ ...a, role_in_case: "infrastructure" as const }));
    const named = variant(base, 2, "high", { actor: true, updated: START - 3_600_000, seen: START - 3_600_000 });
    named.actors = named.actors.map((a) => ({ ...a, role_in_case: "origin" as const }));
    expect(rankCases([infra, named]).map((c) => c.case_id)).toEqual([named.case_id, infra.case_id]);
  });

  it("an infrastructure actor's last sighting is not the case's activity", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const seen = START - 3_600_000;
    const touched = START - 100_000;
    const origin = (c: Case): Case => ({ ...c, actors: c.actors.map((a) => ({ ...a, role_in_case: "origin" })) });
    // Opened later, so on equal activity it comes second; an infrastructure actor seen a minute ago must not move it.
    const later = origin(variant(base, 1, "high", { actor: true, opened: START - 600_000, updated: touched, seen }));
    const host = {
      ...(later.actors[0] as Actor),
      role_in_case: "infrastructure" as const,
      last_seen: iso(START - 60_000),
    };
    later.actors = [...later.actors, host];
    const earlier = origin(
      variant(base, 2, "high", { actor: true, opened: START - 1_200_000, updated: touched, seen }),
    );
    expect(rankCases([later, earlier]).map((c) => c.case_id)).toEqual([earlier.case_id, later.case_id]);
  });

  it("the Cases section of the live view lists the cases in the same order as Now", async () => {
    const { s } = await eight();
    const html = casesSection(s, START);
    const order = [...html.matchAll(/class="case-row status-suspected" data-key="([0-9a-f]{64})"/g)].map((m) => m[1]);
    expect(order).toHaveLength(8);
    expect(order).toEqual(rankCases(s.cases).map((c) => c.case_id));
  });

  it("newest activity of the actors decides between two cases a check touched at once", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const touched = START - 100_000;
    const older = variant(base, 1, "high", { actor: true, updated: touched, seen: START - 3_600_000 });
    const newer = variant(base, 2, "high", { actor: true, updated: touched, seen: START - 60_000 });
    expect(rankCases([older, newer]).map((c) => c.case_id)).toEqual([newer.case_id, older.case_id]);
    // Warden's own act on a case is not the actors' activity: a signed step on the older case does not move it up.
    const step = {
      id: "t/defend-1",
      at: iso(START - 1_000),
      sentence: say`Blocked the session.`,
      cites: ["ev/defend-1"],
      actor_ids: [],
      proposed_by: "defend" as const,
    };
    expect(rankCases([{ ...older, timeline: [step] }, newer]).map((c) => c.case_id)).toEqual([
      newer.case_id,
      older.case_id,
    ]);
  });
});

describe("Needs you counts the wait from when the case opened", () => {
  it("a case open almost three hours, touched by the last check, waits almost three hours; a touch is no update", async () => {
    const { s, attacker } = await eight();
    const row = s.needs_you.find((n) => n.case_id === attacker.case_id);
    expect(row?.since).toBe(attacker.opened_at);
    const html = needsSection(s, START);
    const li = html.slice(html.indexOf(`data-key="${row?.id}"`));
    const words = text(li.slice(0, li.indexOf("</li>")));
    expect(words).toContain("Waiting 2 h 47 min");
    // The check that touched it a minute ago changed nothing on the case: its last update is its last record.
    expect(words).not.toContain("last update 1 min 41 s ago");
    // Eight rows, not eight that each say the same wait.
    const waits = [...text(html).matchAll(/Waiting ((?:\d+ (?:d|h|min|s) ?)+)/g)].map((m) => m[1]?.trim());
    expect(new Set(waits).size).toBeGreaterThan(1);
  });

  it("a High or Critical suspected case waits as Now, as the first words say; a Medium one as Today", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const cases = [variant(base, 1, "medium"), variant(base, 2, "critical"), variant(base, 3, "high")];
    const s = await withCases(cases);
    const html = needsSection(s, START);
    const urgency = (c: Case) => {
      const row = s.needs_you.find((n) => n.case_id === c.case_id);
      return new RegExp(`<li class="item need urgency-(\\w+)" data-key="${row?.id}"`).exec(html)?.[1];
    };
    expect(cases.map(urgency)).toEqual(["today", "now", "now"]);
    // The rows a person should take first come first.
    const keys = [...html.matchAll(/class="item need urgency-\w+" data-key="(n\/[0-9a-f]+)"/g)].map((m) => m[1]);
    expect(keys.at(-1)).toBe(`n/${(cases[0] as Case).case_id.slice(0, 32)}`);
  });

  it("lists the case rows in the order of the case cards: the attacker's Critical case first", async () => {
    const { s, attacker } = await eight();
    const keys = [...needsSection(s, START).matchAll(/class="item need urgency-\w+" data-key="(n\/[0-9a-f]+)"/g)].map(
      (m) => m[1],
    );
    expect(keys).toEqual(rankCases(s.cases).map((c) => `n/${c.case_id.slice(0, 32)}`));
    expect(keys[0]).toBe(`n/${attacker.case_id.slice(0, 32)}`);
  });

  it("says no last update when the case has not changed since it opened", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const c = variant(base, 1, "high", { opened: START - 600_000, updated: START - 600_000 });
    const s = await withCases([c]);
    expect(text(needsSection(s, START))).not.toContain("last update");
  });
});

describe("a read capped under an open case names the case and offers nothing it cannot give", () => {
  const unread = [{ kind: "trail" as const, name: estate("trail:us-east-1") }];

  it("names the case by its headline, carries no Fix label, and refers to no response when there is none to sign", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const c: Case = {
      ...variant(base, 5, "critical", { actor: true }),
      unread,
      response: { ...base.response, state: "nothing_to_suggest" },
    };
    const s = await withCases([c]);
    const n = computeNow(s, {
      at: Date.parse(s.at),
      tickMs: Number.POSITIVE_INFINITY,
      lastCompleteAt: s.now.last_full_read_at,
    });
    expect(n.attention.map((b) => sentenceText(b.sentence))).toEqual([
      "Your CloudTrail trail ‹trail:us-east-1› was not read in full by this check. Coverage is incomplete. Review Runs. Warden cannot vouch for what the actors in the case “A session of ‹role-5› made admin roles” did in the part it did not read.",
    ]);
    const words = beside(s);
    expect(words).not.toMatch(/k\/[0-9a-f]{8}/);
    expect(words).not.toContain("Fix ");
    expect(words).not.toContain("response");
    expect(words).toContain("Nothing was turned off: the read stopped at its page budget");
  });

  it("asks for the signature only when the case holds a response to sign", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const c: Case = {
      ...variant(base, 5, "critical", { actor: true }),
      unread,
      response: { ...base.response, state: "ready" },
    };
    const s = await withCases([c]);
    expect(beside(s)).toContain("sign the case's response from what Warden could see");
    // Securing the entry point also produces a response ready for signature.
    const secure = await withCases([{ ...c, response: { ...c.response, state: "secure_ready" } }]);
    expect(beside(secure)).toContain("sign the case's response from what Warden could see");
  });

  it("Blinded by a source not read in full says it as the cause, with no Fix unless a response waits to be signed", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const c: Case = {
      ...variant(base, 5, "critical", { actor: true }),
      phase: "blind",
      unread,
      response: { ...base.response, state: "nothing_to_suggest" },
    };
    const s = await withCases([c]);
    const facts = { at: Date.parse(s.at), tickMs: Number.POSITIVE_INFINITY, lastCompleteAt: s.now.last_full_read_at };
    const n = computeNow(s, facts);
    expect(n.state).toBe("blinded");
    expect(n.fix).toBeNull();
    expect(sentenceText(n.cause ?? [""])).toContain("Nothing was turned off");
    expect(beside(s)).not.toContain("Fix ");
    const ready = computeNow(await withCases([{ ...c, response: { ...c.response, state: "ready" } }]), facts);
    expect(sentenceText(ready.fix ?? [""])).toContain("sign the case's response");
  });
});

describe("a dark or uncovered source names the case by its headline and offers no response that does not exist", () => {
  const facts = (s: LiveSnapshot) => ({
    at: Date.parse(s.at),
    tickMs: Number.POSITIVE_INFINITY,
    lastCompleteAt: s.now.last_full_read_at,
  });

  async function blindCase(by_case_actor: boolean, state: Case["response"]["state"]): Promise<LiveSnapshot> {
    const base = (await snap("suspected")).cases[0] as Case;
    const c: Case = {
      ...variant(base, 5, "critical", { actor: true }),
      phase: "blind",
      dark: [
        { kind: "trail", name: estate("trail:us-east-1"), from: iso(START - 300_000), by_case_actor, fallback: null },
      ],
      response: { ...base.response, state },
    };
    return withCases([c]);
  }

  it("a source an actor of the case stopped: the case by its headline, and only 'Turn the source back on.'", async () => {
    const s = await blindCase(true, "nothing_to_suggest");
    const n = computeNow(s, facts(s));
    expect(n.state).toBe("blinded");
    const head = sentenceText(n.headline);
    expect(head).toContain("by an actor in the case “A session of ‹role-5› made admin roles”");
    expect(head).not.toMatch(/k\/[0-9a-f]{8}/);
    expect(sentenceText(n.fix ?? [""])).toBe("Turn the source back on.");
    const words = beside(s);
    expect(words).not.toMatch(/k\/[0-9a-f]{8}/);
    expect(words).not.toContain("response");
    // With a response ready, the signature is asked for again.
    const ready = await blindCase(true, "ready");
    expect(sentenceText(computeNow(ready, facts(ready)).fix ?? [""])).toBe(
      "Turn the source back on; until it is, sign the case's response from what Warden could see.",
    );
  });

  it("a source that went dark on its own names the case by its headline too", async () => {
    const s = await blindCase(false, "nothing_to_suggest");
    const head = sentenceText(computeNow(s, facts(s)).headline);
    expect(head).toContain(
      "Warden cannot see what the actors in the case “A session of ‹role-5› made admin roles” did",
    );
    expect(head).not.toMatch(/k\/[0-9a-f]{8}/);
  });

  it("a blind case no read covers names the case by its headline", async () => {
    const base = (await snap("suspected")).cases[0] as Case;
    const c: Case = { ...variant(base, 5, "critical", { actor: true }), phase: "blind" };
    const s = await withCases([c]);
    const n = computeNow(s, facts(s));
    expect(sentenceText(n.headline)).toBe(
      "Warden read no log source that covers every actor of the case “A session of ‹role-5› made admin roles”, so it cannot vouch for what they did.",
    );
  });
});
