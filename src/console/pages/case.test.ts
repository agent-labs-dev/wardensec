import { describe, expect, it } from "vitest";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { type Case, estate, type LiveSnapshot, say } from "../model/cases.js";
// The record state's words for a finished scan whose record of cases has not arrived (model/live-state.ts).
import { NO_CASE_WORDS } from "../model/live-state.js";
import { restoreSnapshot, storedSnapshot } from "../model/reach-storage.js";
import { atRequest } from "../model/record-time.js";
import { handleConsoleRequest } from "../server.js";
import { dumpViolations } from "../words/plain.js";
import { caseBody, caseCrumb, caseTitle } from "./case.js";
import { casesParts } from "./cases.js";
import { swarmSvg } from "./swarm-svg.js";

const NOT_PUBLISHED = "did not publish its record of cases, so Warden cannot yet say whether it opened a case";

// the Cases list and the case page, rendered by the real routes on the demo scenarios. What they draw, the honest page
// with no live source, attacker text that never becomes markup, and the gate in front of them.

function scenario(name: ScenarioName = "attack", seconds = 200) {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario(name, { wall: () => wall });
  const at = (s: number) => {
    wall = sc.clock.start + s * 1000;
  };
  at(seconds);
  return { sc, at };
}

async function harness(source?: { version(): Promise<string>; snapshot(): Promise<LiveSnapshot> }) {
  const h = await consoleHarness();
  if (source !== undefined) h.deps.live = source;
  return h;
}

const caseId = async (sc: DemoScenario) => (await sc.snapshot()).cases[0]?.case_id as string;

describe("the Cases list", () => {
  it("says the agent is not running when no live source is wired, never an empty quiet list", async () => {
    const h = await harness();
    const res = await h.get(VIEWER, "/cases");
    expect(res.status).toBe(200);
    expect(res.body).toContain(NOT_PUBLISHED);
    expect(res.body).not.toContain("No case is an attack in progress");
    expect(res.body).toContain('<a href="/cases" aria-current="page">');
    expect((await h.get(VIEWER, "/cases/parts")).status).toBe(503);
  });

  it("lists an attack first with its status, severity and reason, confidence, how much is contained, reach and response", async () => {
    const { sc } = scenario();
    const h = await harness(sc);
    const res = await h.get(VIEWER, "/cases");
    expect(res.status).toBe(200);
    const id = await caseId(sc);
    expect(res.body).toContain(`href="/c/${id}"`);
    expect(res.body).toContain('class="case-row case-attack"');
    expect(res.body).toContain("Attack in progress");
    expect(res.body).toMatch(/class="sev sev-critical">Critical<\/span><span class="because">Leaked key spreading/);
    expect(res.body).toContain(">High confidence</span>");
    expect(res.body).toMatch(/<dt>Contained<\/dt><dd>0 of \d+/);
    expect(res.body).toContain("1 attack in progress");
    expect(res.body).toContain(' · <span class="growing">still growing</span>. <span class="muted">A role or user');
    const reach = res.body.split("<dt>Can reach</dt><dd>")[1]?.split("</dd>")[0];
    expect(reach).toContain('class="nm"');
    expect(reach).not.toContain("</span></span>.");
    expect(res.body).toContain("Demo accounts");
    expect(res.body).toContain('data-live-parts="/cases/parts"');
  });

  it("says suspected without the word attack, and an empty estate without claiming safety", async () => {
    const s = scenario("suspected");
    const sus = await (await harness(s.sc)).get(VIEWER, "/cases");
    expect(sus.body).toContain('class="case-row case-suspected"');
    // with no case under attack, the counts line says so without the attack word.
    expect(sus.body).toContain("nothing in progress");
    expect(sus.body).not.toContain("0 attacks in progress");
    const q = scenario("quiet");
    const quiet = await (await harness(q.sc)).get(VIEWER, "/cases");
    // An estate with no case says none has opened, what opens one and what to do: never "safe".
    expect(quiet.body).toContain(NO_CASE_WORDS.head);
    expect(quiet.body).not.toMatch(/\bsafe\b|all clear/i);
  });
});

describe("the case page", () => {
  it("lead with the case and its next action", async () => {
    const { sc } = scenario("attack", 0);
    const id = await caseId(sc);
    let reads = 0;
    const h = await harness({
      version: () => sc.version(),
      async snapshot() {
        reads += 1;
        const record = await sc.snapshot();
        return {
          ...record,
          cases: record.cases.map((c) =>
            c.response.state !== "preparing"
              ? c
              : {
                  ...c,
                  response: { ...c.response, scan: { mode: "defend" as const, at: c.opened_at } },
                },
          ),
        };
      },
    });
    const before = (await h.get(ALICE, `/c/${id}`)).body;
    expect(reads).toBe(1);
    expect(before).toMatch(/<p class="cc-status">Attack in progress · 0 of \d+ contained<\/p>/);
    const main = before.slice(before.indexOf('data-part="headline"'), before.indexOf('data-part="lineage"'));
    expect(main.match(/class="button primary"/g)).toHaveLength(1);
    expect(main).toContain('href="#actors">Contain manually</a>');
    expect(main).toMatch(/Preparing as of \d{2}:\d{2}:\d{2} UTC\./);
    expect(main).toContain('href="/defend#waiting">Check for the plan</a>');
    expect(main.match(/Defend is preparing a response plan\./g)).toHaveLength(1);
  });

  it("draws the state bar, headline, response, narrative, lineage, timeline, actors, reach and evidence", async () => {
    const { sc } = scenario();
    const h = await harness(sc);
    const id = await caseId(sc);
    const elapsedCpuMs = startCpuTimer();
    const res = await h.get(ALICE, `/c/${id}`);
    expect(elapsedCpuMs()).toBeLessThan(100);
    expect(res.status).toBe(200);
    const b = res.body;
    expect(b).toContain('<div class="case-bar case-attack" role="status">');
    expect(b).toContain("Attack in progress");
    expect(b).toContain(">High confidence</span>");
    expect(b).toContain("data-live-clock");
    expect(b).toContain("data-live-ago");
    expect(unchip(b)).toMatch(/<h1>A leaked key ending V2KD is breaking in\.<\/h1>/);
    const lead = b.slice(b.indexOf('data-part="headline"'), b.indexOf('data-part="bar"'));
    // The title says what the bar right under it does not; each other fact stands there, once.
    expect(lead).toMatch(/<p class="cc-status">Attack in progress · 0 of \d+ contained<\/p>/);
    const bar = b.slice(b.indexOf('data-part="bar"'), b.indexOf('data-part="clock"'));
    for (const fact of [/case-bar-age">[^<]*\d+ (?:s|min|h)\b/, />Critical</, /Rotation: \d+ items? to rotate/])
      expect(bar).toMatch(fact);
    expect(lead).not.toMatch(/k\/[0-9a-f]{12}|lineage|generation|proven:|records|Verified events/);
    // The background keeps the counts, case reference and confidence basis.
    const figures = b.slice(b.indexOf('data-part="details"'), b.indexOf('id="more-head"'));
    for (const label of ["Contained", "Sensitive things in reach", "Still active", "See the steps"])
      expect(figures).toContain(label);
    const head = b.slice(b.indexOf('id="more-head"'), b.indexOf('data-part="actors"'));
    expect(head).toMatch(/k\/[0-9a-f]{12}/);
    expect(head).toMatch(/High confidence: \d+ facts, each confirmed in AWS records \(\d+ records, \d+ sources\)/);
    for (const anchor of ['id="response"', 'id="narrative"', 'id="lineage"', 'id="timeline"', 'id="actors"']) {
      expect(b).toContain(anchor);
    }
    expect(b).toContain('id="reach"');
    expect(b).toContain('id="exposed"');
    expect(b).toContain('<svg class="lineage"');
    // Cite markers point at evidence rows that exist.
    const cites = [...b.matchAll(/class="cite" href="#(ev-[A-Za-z0-9_-]+)"/g)].map((m) => m[1]);
    expect(cites.length).toBeGreaterThan(5);
    for (const c of cites) expect(b).toContain(`<tr id="${c}"`);
    // Actors grouped by kind, each with its mark.
    expect(b).toContain("<h3>Users and roles");
    expect(b).toContain("<h3>Access keys");
    expect(b).toContain('<span class="mark mark-active">Active</span>');
    // Evidence is a drill-down, closed until asked for.
    expect(b).toContain('<details class="fold ev-fold" id="evidence">');
    expect(b).not.toContain('<details class="fold ev-fold" id="evidence" open');
    expect(b).toContain(`data-live-parts="/c/${id}/parts"`);
  });

  it("says in the state bar when reach is a tier estimate, not the simulator's answer", async () => {
    const { sc } = scenario("attack");
    const s = await sc.snapshot();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    const bar = (html: string) => html.slice(html.indexOf('class="case-bar'), html.indexOf("case-bar-live"));
    expect(bar(caseBody(s, { ...c, blast_radius: { ...c.blast_radius, basis: "simulator" } }))).not.toContain(
      "privilege tiers",
    );
    const tierPage = caseBody(s, { ...c, blast_radius: { ...c.blast_radius, basis: "tier_only" } });
    const tier = bar(tierPage);
    expect(tier).toMatch(/href="#reach" data-basis="tier_only">Reach estimated from privilege tiers[^<]*<\/a>/);
  });

  it("totals every access test run, with the denied and the unshown counted beside the reach", async () => {
    const { sc } = scenario("attack");
    const s = await sc.snapshot();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    const tested = caseBody(s, {
      ...c,
      blast_radius: { ...c.blast_radius, tested_count: 14, denied_count: 9, hidden_count: 3 },
    });
    expect(tested).toContain(
      "Principal-resource pairs tested: 14; 5 allowed or possibly allowed, 9 denied. 3 more in reach not shown here.",
    );
    expect(tested).toContain("14 pairs tested, 9 denied; 3 not shown");
    const { tested_count: _t, denied_count: _d, hidden_count: _h, ...older } = c.blast_radius;
    const unknown = caseBody(s, { ...c, blast_radius: older });
    expect(unknown).toContain("No access test was recorded for this case.");
    expect(unknown).toContain("tests not recorded");
  });

  it("distinguishes a lost simulator result from a check without evaluations", async () => {
    const { sc } = scenario("attack");
    const snap = await sc.snapshot();
    const c = snap.cases[0];
    if (!c) throw new Error("Expected case");
    c.blast_radius.tested_count = 1;
    c.blast_radius.denied_count = 0;
    const saved = storedSnapshot(snap, {
      liveSnapshotKey: () => "live/snapshot.json",
      putBytesOnce: async () => "written",
    });
    expect(saved.reference).toBeDefined();
    const restored = await restoreSnapshot(saved.snapshot, "live/snapshot.json", saved.reference, async (key) =>
      key.endsWith(".outcome.json") ? Buffer.from(JSON.stringify({ state: "saved", reference: "a".repeat(64) })) : null,
    );
    const unread = restored.cases[0];
    if (!unread) throw new Error("Expected case");
    const html = caseBody(restored, unread);
    expect(html).toContain("Reach details could not be read (object missing)");
    expect(html).not.toMatch(/not tested|tests not recorded|No access test was recorded/i);
    const untested = caseBody(snap, {
      ...c,
      blast_radius: {
        ...c.blast_radius,
        tested_count: undefined,
        missing: [["Access was not tested because no simulator evaluation was available."]],
      },
    });
    expect(untested).toContain("Access was not tested because no simulator evaluation was available.");
  });

  it("heads a contained case with its status and update time but no severity word, and a closed one with both", async () => {
    const { sc } = scenario("attack");
    const s = await sc.snapshot();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    const status = (html: string) => {
      const at = html.indexOf('<p class="cc-status">');
      return html.slice(at, html.indexOf("</p>", at));
    };
    const contained = status(caseBody(s, { ...c, status: "contained", severity: { ...c.severity, word: "critical" } }));
    expect(contained).toMatch(/^<p class="cc-status">Contained · Updated <[^>]*>[^<]*ago<\/time>$/);
    expect(contained).not.toMatch(/critical/i);
    const closed = status(caseBody(s, { ...c, status: "closed", severity: { ...c.severity, word: "high" } }));
    expect(closed).toMatch(/^<p class="cc-status">[^<·]+ · Updated <[^>]*>[^<]*ago<\/time> · .*High/);
  });

  it("keeps a fresh case record distinct from a stalled reader and puts the record time before counts", async () => {
    const record = await scenario("suspected").sc.snapshot();
    const now = Date.parse(record.at);
    const stalled = atRequest(record, now, { kind: "stalled", at: new Date(now - 900_000).toISOString() });
    const body = casesParts(stalled);
    expect(body).toContain("Live events stalled since");
    expect(body).toContain("Case record from");
    expect(body).not.toContain("live-dot");
    expect(body.indexOf("Case record from")).toBeLessThan(body.indexOf('data-part-text="counts"'));

    const old = casesParts(atRequest(record, now + 3_600_000));
    expect(old).toContain("record read");
    expect(old.indexOf("record read")).toBeLessThan(old.indexOf('data-part-text="counts"'));
  });

  it("names the evidence counts and keeps suspected impact and confidence together", async () => {
    const record = await scenario("suspected").sc.snapshot();
    const original = record.cases[0];
    if (original === undefined) throw new Error("no case");
    const c = {
      ...original,
      evidence: original.evidence.slice(0, 1),
      timeline: original.timeline.slice(0, 2),
      blast_radius: {
        ...original.blast_radius,
        complete: false,
        observed_count: 27,
        jewels: [],
      },
      exposed_count: 31,
    };
    const html = caseBody(record, c);
    const head = html.slice(0, html.indexOf('data-part="response"'));
    expect(head).toContain("Suspected");
    expect(head).toContain("confidence");
    expect(head).toContain("confirmed in AWS records");
    expect(head).toContain('class="sev');
    expect(html).toContain("0 shown as allowed by policy or access paths · 27 secrets with recorded reads");
    expect(html).toContain("Rotation: 31 items to rotate outside AWS");
    expect(html).toMatch(/Timeline entries: 2. Distinct records they cite here: [01] of 1 records shown./);
    expect(html).toContain(`Related scan findings: ${c.findings.length}.`);
    expect(html).toContain("observed starting points");
  });

  it("links the recorded finding first when a suspected case has no response plan", async () => {
    const record = await scenario("suspected").sc.snapshot();
    const original = record.cases[0];
    if (original === undefined) throw new Error("no case");
    const id = "f/123456789A";
    const c: Case = { ...original, findings: [id], response: { ...original.response, state: "nothing_to_suggest" } };
    const html = caseBody(record, c);
    const response = html.indexOf('data-part="response"');
    expect(html.slice(0, response)).toContain(`<a href="/${id}">Open the related finding</a>`);
    const withoutFinding = caseBody(record, { ...c, findings: [] });
    expect(withoutFinding).toContain('href="#timeline">case timeline</a> and compare the cited calls with CloudTrail');
  });

  it("answers the same parts from /c/<id>/parts, for the client to swap", async () => {
    const { sc } = scenario();
    const h = await harness(sc);
    const id = await caseId(sc);
    const parts = await h.get(ALICE, `/c/${id}/parts`);
    expect(parts.status).toBe(200);
    // an active case's parts carry the attack-word licence.
    expect(parts.body.startsWith('<div data-part="headline" data-attack="active_attack">')).toBe(true);
    expect(parts.body).not.toContain("<html");
    const page = await h.get(ALICE, `/c/${id}`);
    expect(page.body).toContain(parts.body);
  });

  it("shows the contained state as Defend runs the signed plan: held nodes dimmed, steps done", async () => {
    const { sc, at } = scenario();
    const snap = await sc.snapshot();
    const plan = snap.plans[0];
    if (plan === undefined) throw new Error("no plan");
    const r = await sc.executePlan(plan.plan_id, {
      plan_id: plan.plan_id,
      plan_sha256: plan.plan_sha256,
      signed_at: snap.at,
      keeper: "Alice",
      // A scenario built without `trust` records what it is handed; the routes' tests verify real assertions.
      assertion: {
        credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
        authenticator_data: "A".repeat(64),
        client_data_json: "A".repeat(64),
        signature: "A".repeat(64),
      },
    });
    expect(r.ok).toBe(true);
    at(320);
    const h = await harness(sc);
    const b = (await h.get(ALICE, `/c/${plan.case_id}`)).body;
    expect(b).toContain("ln-held");
    // The case page carries the signable panel: each step's live status on its row.
    expect(b).toMatch(/<li class="step" data-step="1" data-status="done"/);
    expect(b).toContain('<span class="mark mark-held">');
    expect(b).not.toContain('class="case-bar case-attack"');
  });

  it("carries the signable response panel and its script, in the page and in the live parts", async () => {
    const { sc } = scenario();
    const snap = await sc.snapshot();
    const plan = snap.plans[0];
    if (plan === undefined) throw new Error("no plan");
    const h = await harness(sc);
    const b = (await h.get(ALICE, `/c/${plan.case_id}`)).body;
    expect(b).toContain(`data-plan-id="${plan.plan_id}"`);
    expect(b).toContain(`data-response-case="${plan.case_id}"`);
    expect(b).toContain("<summary>Plan as signed (text)</summary>");
    expect(b.match(/data-plan-id=/g)?.length).toBeGreaterThan(0);
    const parts = (await h.get(ALICE, `/c/${plan.case_id}/parts`)).body;
    expect(parts).toContain(`data-plan-id="${plan.plan_id}"`);
    expect(parts).not.toContain("<script");
  });

  it("is 404 for a case it does not have, and says not running with no source", async () => {
    const { sc } = scenario();
    const h = await harness(sc);
    expect((await h.get(ALICE, `/c/${"0".repeat(64)}`)).status).toBe(404);
    expect((await h.get(ALICE, `/c/${"0".repeat(64)}/parts`)).status).toBe(404);
    const none = await harness();
    const res = await none.get(ALICE, `/c/${"0".repeat(64)}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain(NOT_PUBLISHED);
  });

  it("never draws a snapshot the seam refuses", async () => {
    const { sc } = scenario();
    const h = await harness({
      version: () => sc.version(),
      snapshot: async () => ({ ...(await sc.snapshot()), extra: "<b>fine</b>" }) as unknown as LiveSnapshot,
    });
    const res = await h.get(ALICE, "/cases");
    expect(res.body).toContain("could not read the agent");
    expect(res.body).not.toContain("<b>fine</b>");
  });
});

describe("attacker text", () => {
  const HOSTILE = `"><script>alert(1)</script><img src=x onerror=alert(2)>`;

  it("renders only escaped and quarantined: names, user agents, evidence fields, the tree, the headline", async () => {
    const { sc } = scenario();
    const snap = structuredClone(await sc.snapshot());
    const c = snap.cases[0];
    if (c === undefined) throw new Error("no case");
    c.headline = say`A key of ${estate(HOSTILE)} is running a swarm.`;
    for (const a of c.actors) a.value = estate(`${HOSTILE}${a.actor_id}`);
    const t = c.timeline[0];
    if (t !== undefined) t.sentence = say`Created ${estate(HOSTILE)}.`;
    for (const e of c.evidence) e.fields = e.fields.map((f) => ({ ...f, value: estate(HOSTILE) }));
    const h = await harness({ version: () => sc.version(), snapshot: () => Promise.resolve(snap) });
    for (const path of ["/cases", `/c/${c.case_id}`, `/c/${c.case_id}/parts`]) {
      const b = (await h.get(ALICE, path)).body;
      expect(b, path).not.toContain("<script>alert");
      expect(b, path).not.toContain("<img");
      expect(b, path).not.toMatch(/onerror=alert/);
    }
    const page = (await h.get(ALICE, `/c/${c.case_id}`)).body;
    expect(page).toContain("&lt;script&gt;");
    // The tree's labels are escaped text, and no estate name becomes an attribute.
    const start = page.indexOf('<svg class="lineage"');
    const svg = page.slice(start, page.indexOf("</svg>", start));
    expect(svg).not.toMatch(/="[^"]*(?:script|onerror)/);
    expect(svg).toContain("&lt;");
  });
});

describe("the lineage tree", () => {
  it("puts the origin on top, one row per generation, with counts, and the still-growing marker", async () => {
    const { sc } = scenario();
    const c = (await sc.snapshot()).cases[0];
    if (c === undefined || c.swarm === null) throw new Error("no swarm");
    const svg = swarmSvg(c);
    // Rows read as one legend in plain words (W31): "Leaked key · created by it · created by those".
    expect(svg).toContain(">Leaked key</text>");
    expect(svg).toContain(">Created by it</text>");

    expect(svg).toContain("Still growing");
    expect(svg).not.toMatch(/>(Origin|Start|Wave \d+|Generation \d+)<\/text>/);
    const ys = [
      ...svg.matchAll(/class="ln-gen" x="0" y="([0-9.]+)">(Leaked key|Created by it|Created by those)</g),
    ].map((m) => Number(m[1]));
    expect(ys.length).toBeGreaterThanOrEqual(4);
    expect(svg.match(/>Created by those<\/text>/g)).toHaveLength(ys.length - 2);
    expect([...ys].sort((a, b) => a - b)).toEqual(ys);
    expect(svg.match(/class="ln-node /g)).toHaveLength(c.swarm.nodes.length);
    expect(svg).not.toMatch(/style=/);
  });

  it("is absent for a case that is not a swarm", async () => {
    const { sc } = scenario("suspected");
    const s = await sc.snapshot();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    expect(swarmSvg(c)).toBe("");
    expect(caseBody(s, c)).not.toContain('id="lineage"');
  });
});

it("a suspected case names linked actors neutrally", async () => {
  const { sc } = scenario("suspected");
  const snapshot = await sc.snapshot();
  const c = snapshot.cases[0];
  if (c === undefined) throw new Error("no case");
  const page = caseBody(snapshot, c);
  expect(page).not.toMatch(/\battacker\b/i);
  expect(page).toContain(`${c.evidence.length} records shown`);
});

describe("the gate", () => {
  it("refuses every case route without a verified sign-in", async () => {
    const { sc } = scenario();
    const h = await harness(sc);
    const id = await caseId(sc);
    for (const url of ["/cases", "/cases/parts", `/c/${id}`, `/c/${id}/parts`]) {
      const res = await handleConsoleRequest(
        { method: "GET", url, headers: { host: "console.wardensec.example.com" }, body: "" },
        h.deps,
      );
      expect(res.status, url).toBe(401);
      expect(res.body, url).not.toContain("ci-deploy");
    }
  });

  it("records nothing: every case route is GET only, and a POST is refused before any CSRF check could pass", async () => {
    const { sc } = scenario();
    const h = await harness(sc);
    const id = await caseId(sc);
    for (const url of ["/cases", "/cases/parts", `/c/${id}`, `/c/${id}/parts`]) {
      expect((await h.post(ALICE, url, {})).status, url).toBe(405);
    }
  });
});

// what the state bar always carries, the actors split by how they were joined, and the addresses
// that lead to a case.
describe("the state bar's companions", () => {
  const bar = (html: string) => html.slice(html.indexOf('class="case-bar'), html.indexOf("case-bar-live"));
  const text = (html: string) =>
    unchip(html)
      .replace(/<[^>]*>/g, " ")
      .replace(/&#39;/g, "'")
      .replace(/\s+/g, " ");

  async function attackCase() {
    const { sc } = scenario("attack");
    const s = structuredClone(await sc.snapshot());
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    return { s, c };
  }

  it("always says the reach's basis, whichever it is", async () => {
    const { s, c } = await attackCase();
    for (const [basis, words] of [
      ["graph", "Reach worked out from the access graph"],
      ["simulator", "Reach checked with AWS's policy simulator"],
      ["tier_only", "Reach estimated from privilege tiers"],
    ] as const) {
      const b = bar(caseBody(s, { ...c, blast_radius: { ...c.blast_radius, basis } }));
      expect(b, basis).toContain(`data-basis="${basis}"`);
      expect(text(b), basis).toContain(words);
    }
  });

  it("always carries Still exposed, each to rotate outside AWS, and says when object reads could not be checked", async () => {
    const { s, c } = await attackCase();
    expect(c.still_exposed.length).toBeGreaterThan(0);
    const b = text(bar(caseBody(s, { ...c, object_reads_checked: false })));
    expect(b).toContain(`Rotation: ${c.still_exposed.length} items to rotate outside AWS`);
    expect(b).toContain("could not tell whether files were read");
    const checked = text(bar(caseBody(s, { ...c, object_reads_checked: true })));
    expect(checked).not.toContain("could not tell whether files were read");
    const none = caseBody(s, { ...c, still_exposed: [], object_reads_checked: true });
    expect(text(bar(none))).toContain("Rotation: nothing found");
    // The section is always there for the bar's link to land on.
    expect(none).toContain('id="exposed"');
    const page = caseBody(s, c);
    const exposed = page.slice(page.indexOf('id="exposed"'), page.indexOf("</section>", page.indexOf('id="exposed"')));
    expect(exposed.match(/class="rotate">Rotate outside AWS</g)).toHaveLength(c.still_exposed.length);
  });

  it("counts what is left to rotate in the singular for one item and the plural for more", async () => {
    const { s, c } = await attackCase();
    const words = (n: number) => text(bar(caseBody(s, { ...c, exposed_count: n })));
    expect(words(1)).toContain("Rotation: 1 item to rotate outside AWS");
    expect(words(1)).not.toContain("1 items");
    expect(words(2)).toContain("Rotation: 2 items to rotate outside AWS");
    const one = text(bar(caseBody(s, { ...c, exposed_count: undefined, still_exposed: c.still_exposed.slice(0, 1) })));
    expect(one).toContain("Rotation: 1 item to rotate outside AWS");
  });

  it("names a source the check did not read in full among what it could not check, without Blinded", async () => {
    const { s, c } = await attackCase();
    const unread = [{ kind: "trail" as const, name: estate("trail:us-east-1") }];
    const page = text(caseBody(s, { ...c, status: "suspected", phase: "quiet", unread }));
    expect(page).toContain("was not read in full by this check");
    expect(page).not.toContain("Blinded");
    expect(text(caseBody(s, { ...c, status: "suspected", phase: "quiet" }))).not.toContain("not read in full");
  });

  it("always carries when the holds expire, or that none is in place", async () => {
    const { s, c } = await attackCase();
    expect(text(bar(caseBody(s, { ...c, holds_expire_at: null })))).toContain("No blocks in place");
    const until = "2026-10-19T15:02:00.000Z";
    expect(text(bar(caseBody(s, { ...c, holds_expire_at: until })))).toContain("Blocks lift by themselves at 15:02");
  });

  it("names each lineage workload still running when the case is contained", async () => {
    const { s, c } = await attackCase();
    const wl = c.actors.find((a) => a.kind === "workload");
    if (wl === undefined) throw new Error("no workload in the scenario");
    const actors = c.actors.map((a) =>
      a.actor_id === wl.actor_id ? { ...a, state: "active" as const, value: estate("build-runner-7") } : a,
    );
    const b = text(bar(caseBody(s, { ...c, status: "contained", actors })));
    expect(b).toContain("‹build-runner-7› running, not isolated");
    const isolated = actors.map((a) => (a.actor_id === wl.actor_id ? { ...a, state: "isolated" as const } : a));
    expect(text(bar(caseBody(s, { ...c, status: "contained", actors: isolated })))).not.toContain(
      "‹build-runner-7› running",
    );
    // Only a contained case lists them: an attack in progress is not claiming anything is contained.
    expect(text(bar(caseBody(s, { ...c, actors })))).not.toContain("not isolated");
  });
});

describe("actors split into the lineage and those linked by behavior", () => {
  it("draws linked actors apart, under their own heading, never among the lineage", async () => {
    const { sc } = scenario("attack");
    const s = structuredClone(await sc.snapshot());
    const c = s.cases[0];
    const first = c?.actors[0];
    if (c === undefined || first === undefined) throw new Error("no case");
    c.actors.push({
      ...first,
      actor_id: "a/linked-1",
      kind: "principal",
      value: estate("ops-reporting"),
      what: "IAM role",
      entry: "linked",
      role_in_case: "member",
      generation: null,
      parent: null,
      state: "active",
    });
    const b = caseBody(s, c);
    const start = b.indexOf('id="actors"');
    const actors = b.slice(start, b.indexOf("</section>", start));
    const at = actors.indexOf("Linked by behavior, not included in the response");
    expect(at).toBeGreaterThan(0);
    const row = actors.indexOf('id="actor-linked-1"');
    expect(row).toBeGreaterThan(at);
    // The lineage's tables come first and do not hold it.
    const lineage = actors.slice(0, at);
    expect(lineage).not.toContain("actor-linked-1");
    expect(lineage).toContain("<h3>Users and roles");
    // Visible without opening anything, and no disclosure nests inside another.
    expect(actors.slice(at)).not.toContain("<details");
    expect(dumpViolations(`<main><h1>t</h1>${b}</main>`)).toEqual([]);
  });

  it("has no linked heading when nothing is linked", async () => {
    const { sc } = scenario("attack");
    const s = await sc.snapshot();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    expect(c.actors.some((a) => a.entry === "linked")).toBe(false);
    expect(caseBody(s, c)).not.toContain("Linked by behavior, not included in the response");
  });
});

describe("addresses that lead to a case", () => {
  it("redirects a merged id to the case that absorbed it", async () => {
    const { sc } = scenario("attack");
    const snap = structuredClone(await sc.snapshot());
    const c = snap.cases[0];
    if (c === undefined) throw new Error("no case");
    const merged = "a".repeat(64);
    c.merged_from = [merged];
    const h = await harness({ version: () => sc.version(), snapshot: () => Promise.resolve(snap) });
    const res = await h.get(ALICE, `/c/${merged}`);
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe(`/c/${c.case_id}`);
    expect((await h.get(ALICE, `/c/${"b".repeat(64)}`)).status).toBe(404);
  });

  it("redirects the old /i/<id> to /c/<id>, and an id that is not a case id to the list", async () => {
    const { sc } = scenario("attack");
    const h = await harness(sc);
    const id = await caseId(sc);
    const res = await h.get(ALICE, `/i/${id}`);
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe(`/c/${id}`);
    const legacy = await h.get(ALICE, "/i/7Hq3kLm9");
    expect(legacy.status).toBe(303);
    expect(legacy.headers.location).toBe("/cases");
    const anon = await handleConsoleRequest(
      { method: "GET", url: `/i/${id}`, headers: { host: "console.wardensec.example.com" }, body: "" },
      h.deps,
    );
    expect(anon.status).toBe(401);
  });

  it("draws the case page with no raw dump and no nested disclosure", async () => {
    const { sc } = scenario("attack");
    const h = await harness(sc);
    const id = await caseId(sc);
    expect(dumpViolations((await h.get(ALICE, `/c/${id}`)).body)).toEqual([]);
  });
});

// a case's tab and breadcrumb say what happened.
describe("the case title", () => {
  const withHeadline = (headline: ReturnType<typeof say>) => ({ headline }) as Parameters<typeof caseTitle>[0];

  it("is the headline as text, estate names quarantined", () => {
    expect(caseTitle(withHeadline(say`Keys used from a new place by ${estate("ci-deployer")}`))).toBe(
      "Keys used from a new place by ‹ci-deployer›",
    );
  });

  it("uses the same long title in the tab and breadcrumb", () => {
    const lead = "Someone ".repeat(20);
    const c = withHeadline(say`${lead}used ${estate("x")}`);
    const full = `${lead}used ‹x›`;
    expect(caseTitle(c)).toBe(full);
    expect(unchip(caseCrumb({ ...c, case_id: "f".repeat(64) } as Case, "f".repeat(64)))).toContain(full);
  });
});

it("dates an inventory-only attack from its first observation", async () => {
  const snap = await scenario().sc.snapshot();
  const c = snap.cases[0];
  if (!c) throw new Error("Missing case");
  const { active_since: _since, ...inventory } = c;
  const first = "2026-10-19T13:00:01Z";
  const body = caseBody(snap, { ...inventory, status: "active_attack", opened_at: first, updated_at: snap.at });
  expect(body).toContain(`First observed ${first}`);
  expect(body).not.toContain("Under attack since");
});

it("names a refused trail change and shows the matching active count", async () => {
  const snapshot = await scenario("suspected").sc.snapshot();
  const c = snapshot.cases[0];
  if (c === undefined) throw new Error("Expected a suspected case");
  const event = c.evidence[0];
  if (event === undefined) throw new Error("Expected a CloudTrail record");
  const display = {
    ...c,
    headline: ["CloudTrail logging stopped or trail deleted"],
    evidence: [
      {
        ...event,
        source: "cloudtrail" as const,
        name: "StopLogging",
        fields: [{ field: "outcome", value: estate("refused") }],
      },
    ],
  };
  const body = unchip(caseBody(snapshot, display));
  expect(body).toContain("<h1>CloudTrail logging change attempted and refused</h1>");
  const active = /; (\d+) still active/.exec(body)?.[1];
  expect(active).toBeDefined();
  expect(body).toContain(`Still active</span><span class="n">${active}</span>`);
});

it("removes a key with a successful deletion receipt from the active count", async () => {
  const snapshot = await scenario().sc.snapshot();
  const c = snapshot.cases[0];
  const actor = c?.actors.find((candidate) => candidate.kind === "access_key" && candidate.entry === "lineage");
  const event = c?.evidence[0];
  if (c === undefined || actor === undefined || event === undefined) throw new Error("Expected a key and a receipt");
  const deletion = {
    ...event,
    id: "ev/key-deletion",
    source: "cloudtrail" as const,
    name: "DeleteAccessKey",
    account: actor.account,
    fields: [{ field: "outcome", value: estate("succeeded") }],
  };
  const body = caseBody(snapshot, {
    ...c,
    actors: [{ ...actor, state: "active", evidence: [deletion.id] }],
    evidence: [deletion],
  });
  expect(body).toContain(`Deleted <time datetime="${deletion.at}"`);
  expect(body).toContain('Still active</span><span class="n">0</span>');
  expect(body).not.toMatch(/; \d+ still active/);
});

it("fold repeated reads and keep decisive calls with their evidence", async () => {
  const { sc } = scenario();
  const snapshot = await sc.snapshot();
  const c = snapshot.cases[0];
  const actor = c?.actors[0];
  if (c === undefined || actor === undefined) throw new Error("missing case fixture");
  const calls = [
    ...Array.from({ length: 25 }, () => "GetSecretValue"),
    "CreateAccessKey",
    "AttachUserPolicy",
    "StopLogging",
  ];
  const evidence = calls.map((name, i) => ({
    id: `ev/call-${i}`,
    at: new Date(Date.parse(snapshot.at) + i * 1000).toISOString(),
    source: "cloudtrail" as const,
    account: null,
    region: null,
    name,
    event_id: String(i),
    says: say`CloudTrail recorded ${name}.`,
    fields: [],
    actor_ids: [actor.actor_id],
  }));
  const timeline = evidence.map((record, i) => ({
    id: `t/call-${i}`,
    at: record.at,
    sentence: say`${estate("ops/alice")} called ${record.name}.`,
    cites: [record.id],
    actor_ids: record.actor_ids,
    proposed_by: "code" as const,
  }));
  const body = caseBody(
    snapshot,
    { ...c, timeline: timeline.reverse(), evidence },
    undefined,
    "",
    { kind: "none" },
    [],
    [],
    true,
  );
  expect(body.match(/class="tl tl-repeat"/g)).toHaveLength(1);
  expect(body).toContain("25 GetSecretValue calls");
  expect(body).toContain("Show all</summary>");
  expect(body.indexOf("<h3>Write calls</h3>")).toBeLessThan(body.indexOf("<h3>Other events</h3>"));
  for (const i of [25, 26, 27]) expect(body).toContain(`class="tl tl-code" data-k="t/call-${i}"`);
  const narrative = body.split('id="narrative"')[1]?.split("</section>")[0] ?? "";
  expect(narrative).toContain("StopLogging");
  expect(narrative).toContain("ops/alice");
  expect(narrative).toContain('href="#ev-call-27"');
});

it("counts drawn waves in the case narrative when the stored generation total includes undrawn rows", async () => {
  const s = await scenario().sc.snapshot();
  const c = s.cases[0];
  if (!c?.swarm) throw new Error("missing lineage");
  const changed = { ...c, swarm: { ...c.swarm, generations: c.swarm.generations + 2 } };
  const html = caseBody(s, changed);
  const drawn = /id="lineage-title">[^<]* over (\d+) waves/.exec(html)?.[1];
  expect(Number(drawn)).toBeGreaterThan(1);
  const things = /id="lineage-title">How it spread: (\d+) things/.exec(html)?.[1];
  expect(Number(things)).toBeGreaterThan(1);
  expect(html).toContain(`${things} things over ${drawn} waves: each wave was created by the one before.`);
  expect(Number(drawn)).not.toBe(changed.swarm.generations);
  expect(html).toContain(`over ${drawn} waves: each wave was created by the one before.`);
});

it("leaves preview qualifiers off installed activity and reasoning", async () => {
  const s = await scenario().sc.snapshot();
  const c = s.cases[0];
  if (!c) throw new Error("missing case");
  const actual = caseBody({ ...s, label: null, activity: [] }, c);
  expect(actual).toContain("Written by the agent");
  expect(actual).toContain("worked-lead");
  expect(actual).not.toContain("not in this release");
});
