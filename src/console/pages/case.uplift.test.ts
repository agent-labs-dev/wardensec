import { describe, expect, it } from "vitest";
import { escHtml } from "../../render/dashboard.js";
import { hex, text as recordText, timeline } from "../__fixtures__/contain.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { CASE_CSS } from "../css-case.js";
import { type Case, estate, type LiveSnapshot, sentenceText } from "../model/cases.js";
import { CASE_DECIDE_WORDS } from "../words/case-decide.js";
import { CASE_PAGE_WORDS } from "../words/case-response.js";
import { type ContainState, durationWords, parseTimelines } from "../words/contain.js";
import { caseBody, caseClock, caseParts, caseTitle, containCounts, createdParts, createdWords } from "./case.js";
import { clockWords, lineageActors } from "./case-words.js";
import { lineageList, swarmSvg } from "./swarm-svg.js";

// The case page uplift (WS3): the crumb and one headline, the case clock read from the case's own records, counts from
// one snapshot, the plain words, the lineage on a phone, and the anchors the guided path stops at.

const SIGN_AT = 200;

function scenario() {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  const at = (s: number) => {
    wall = sc.clock.start + s * 1000;
  };
  return { sc, at };
}

/** The attack scenario at `seconds`, signed at SIGN_AT when `signed`. */
async function snapAt(seconds: number, signed: boolean): Promise<{ s: LiveSnapshot; c: Case; sc: DemoScenario }> {
  const { sc, at } = scenario();
  at(signed ? SIGN_AT : seconds);
  if (signed) {
    const snap = await sc.snapshot();
    const plan = snap.plans[0];
    if (plan === undefined) throw new Error("no plan");
    const r = await sc.executePlan(plan.plan_id, {
      plan_id: plan.plan_id,
      plan_sha256: plan.plan_sha256,
      signed_at: snap.at,
      keeper: "Alice",
      assertion: {
        credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
        authenticator_data: "A".repeat(64),
        client_data_json: "A".repeat(64),
        signature: "A".repeat(64),
      },
    });
    expect(r.ok).toBe(true);
    at(seconds);
  }
  const s = structuredClone(await sc.snapshot());
  const c = s.cases[0];
  if (c === undefined) throw new Error("no case");
  return { s, c, sc };
}

const plain = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

describe("the case header", () => {
  it("says Cases › and the short id in the crumb, the headline once as the H1, and draws no demo label of its own", async () => {
    const { sc } = await snapAt(SIGN_AT, false);
    const h = await consoleHarness();
    h.deps.live = sc;
    const c = (await sc.snapshot()).cases[0] as Case;
    const page = (await h.get(ALICE, `/c/${c.case_id}`)).body;
    expect(page).toContain(
      `<a href="/cases">Cases</a><span class="sep">›</span><span data-case-crumb-name>${escHtml(caseTitle(c))}</span> <span class="muted mono">${c.case_id.slice(0, 8)}</span>`,
    );
    // The page's own content: the global attack strip above <main> is the shell's, hidden on this case's page.
    const body = page.slice(page.indexOf("<main"), page.indexOf("</main>"));
    const headline = sentenceText(c.headline).replace(/&/g, "&amp;");
    // The H1 is the Now page's headline for the attack; the case's own long sentence is not said again.
    expect(unchip(body).split(headline.slice(0, 40)).length - 1).toBe(0);
    expect(body).toMatch(/<h1>A leaked key ending V2KD is breaking in\.<\/h1>/);
    expect(caseBody(await sc.snapshot(), c)).not.toContain("demo-label");
  });
});

describe("the case clock (H6)", () => {
  it("is an empty part while the attack runs, so the live swap can fill it", async () => {
    const { s, c } = await snapAt(SIGN_AT, false);
    const parts = caseParts(s, c);
    expect(parts).toMatch(/<div data-part="clock"[^>]*><\/div>/);
    expect(parts).not.toContain(CASE_PAGE_WORDS.clock_label);
  });

  it("adds up a contained case from its own records: first call, case opened, signed, contained, and calls blocked", async () => {
    const { s, c } = await snapAt(420, true);
    expect(c.status).toBe("contained");
    const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
    if (plan === undefined || plan.execution.signed_at === null) throw new Error("no signed plan");
    const lin = new Set(lineageActors(c).map((a) => a.actor_id));
    const contained = (c.swarm?.nodes ?? [])
      .filter((n) => lin.has(n.actor_id))
      .map((n) => Date.parse(n.contained_at as string))
      .reduce((a, b) => Math.max(a, b));
    const first = c.evidence
      .filter((e) => e.source === "cloudtrail" && e.actor_ids.some((id) => lin.has(id)))
      .map((e) => Date.parse(e.at))
      .reduce((a, b) => Math.min(a, b));
    const signed = Date.parse(plan.execution.signed_at);
    const blocked = c.evidence.filter(
      (e) =>
        e.source === "cloudtrail" &&
        Date.parse(e.at) >= signed &&
        e.fields.some((f) => f.field === "errorCode" && f.value.estate === "AccessDenied"),
    ).length;
    expect(blocked).toBeGreaterThan(0);
    const hm = (ms: number) => clockWords(new Date(ms).toISOString()).replace(" UTC", "");
    const html = caseClock(s, c);
    expect(html).toContain('data-tour="result"');
    expect(html).toContain('data-clock-from="case"');
    const line = plain(html);
    expect(line).toContain(`First call ${hm(first)}`);
    expect(line).toContain(`Case opened ${hm(Date.parse(c.opened_at))}`);
    expect(line).toContain(`You signed ${hm(signed)}`);
    expect(line).toContain(`Contained ${hm(contained)}`);
    expect(line).toContain(`UTC; ${durationWords((contained - signed) / 1000)} after the signature.`);
    expect(line).toContain(CASE_PAGE_WORDS.clock_blocked(blocked));
    // The order of the stops is the order of the times.
    const at = (w: string) => line.indexOf(w);
    expect(at("First call")).toBeLessThan(at("Case opened"));
    expect(at("You signed")).toBeLessThan(at("Contained "));
    // The page carries it, after the state bar.
    const page = caseParts(s, c);
    expect(page.indexOf('data-part="clock"')).toBeGreaterThan(page.indexOf('data-part="bar"'));
    expect(page).toContain(`aria-label="${CASE_PAGE_WORDS.clock_label}"`);
  });

  it("takes its times from the contain record Defend wrote, when there is one", async () => {
    const { s, c } = await snapAt(420, true);
    const r = timeline({ case_id: c.case_id });
    const parsed = parseTimelines({ now_ms: Date.parse(s.at), records: [recordText(r)] });
    if (parsed === null) throw new Error("unparsed");
    const records: ContainState = { kind: "ok", now_ms: Date.parse(s.at), ...parsed };
    const line = plain(caseClock(s, c, records));
    const hm = (ms: number | null) => clockWords(new Date(ms as number).toISOString()).replace(" UTC", "");
    expect(line).toContain(`First call ${hm(r.marks.t0)}`);
    expect(line).toContain(`You signed ${hm(r.marks.t6)}`);
    expect(line).toContain(`Contained ${hm(r.marks.t8)}`);
    expect(caseClock(s, c, records)).toContain('data-clock-from="records"');
    // A drill or another case's record is never read as this case's clock.
    const other = parseTimelines({
      now_ms: Date.parse(s.at),
      records: [recordText(timeline({ case_id: hex("d") })), recordText(timeline({ case_id: c.case_id, drill: true }))],
    });
    if (other === null) throw new Error("unparsed");
    expect(caseClock(s, c, { kind: "ok", now_ms: Date.parse(s.at), ...other })).toContain('data-clock-from="case"');
  });

  it("is absent on a case that is not contained", async () => {
    const { s, c } = await snapAt(420, true);
    expect(caseClock(s, { ...c, status: "active_attack" })).toBe("");
    expect(caseClock(s, { ...c, status: "suspected" })).toBe("");
  });
});

describe("counts from one snapshot (L7, W03)", () => {
  it("says what the attack created, by kind, with the same count as the figures", async () => {
    const { s, c } = await snapAt(SIGN_AT, false);
    const { n, what } = createdWords(c);
    const lin = lineageActors(c);
    expect(n).toBe(lin.filter((a) => a.role_in_case !== "origin").length);
    expect(what).toMatch(/users?|keys?|function|machine/);
    expect(what).not.toMatch(/account/);
    const html = caseParts(s, c);
    const top = plain(html);
    expect(top).toContain(CASE_PAGE_WORDS.created_row(createdParts(c)));
    expect(top).toContain("A role or user they created that has made no call is on the timeline, not in this count.");
    expect(createdParts(c).length).toBeGreaterThan(1);
    expect(top).not.toContain("So far it has created");
    // The tile carries the count alone; what the things are is the Created row above it.
    expect(html).toContain(
      `<span class="l">Contained</span><span class="n">0<span class="muted"> of ${lin.length}</span>`,
    );
  });

  it("names the follow clause when it caught what the signed plan's steps did not name", async () => {
    const { s, c } = await snapAt(420, true);
    const k = containCounts(s, c);
    expect(k.held).toBe(k.total);
    expect(k.follow).toBeGreaterThan(0);
    const html = caseParts(s, c);
    expect(html).toContain(
      `<span class="sub">${CASE_PAGE_WORDS.caught_by_follow(k.follow)}</span><span class="l">Contained</span><span class="n">${k.held}<span class="muted"> of ${k.total}</span>`,
    );
    const page = plain(html);
    expect(page).toContain(`${k.held} of ${k.total} contained (${CASE_PAGE_WORDS.caught_by_follow(k.follow)})`);
    expect(page).toContain(CASE_PAGE_WORDS.created_row(createdParts(c)));
    expect(page).not.toContain("It created");
  });
});

describe("words (W06, W07, W28, W31, L4)", () => {
  it("keeps the signing instructions short and preserves the cutoff in review", () => {
    expect(CASE_DECIDE_WORDS.intro.split(/\s+/).length).toBeLessThan(20);
    expect(CASE_DECIDE_WORDS.intro).toContain("review the evidence and sign with a passkey");
    expect(CASE_DECIDE_WORDS.help).toContain("only if its event time is after the signed cutoff");
    expect(CASE_DECIDE_WORDS.help).toContain("rechecks before submission");
  });

  it("says what reach could not be checked, and never 'can, not seen yet'", async () => {
    const { s, c } = await snapAt(SIGN_AT, false);
    const page = caseParts(s, {
      ...c,
      blast_radius: { ...c.blast_radius, complete: false },
      object_reads_checked: false,
    });
    expect(page).toContain(CASE_PAGE_WORDS.reach_details_partial);
    expect(page).toContain(CASE_PAGE_WORDS.reads_unchecked);
    const reach = page.slice(page.indexOf('data-part="reach"'), page.indexOf('data-part="activity"'));
    expect(reach).not.toMatch(/can, not seen yet|not the full picture|minted/);
    expect(page.slice(page.indexOf('data-part="lineage"'), page.indexOf('class="cc-grid"'))).not.toContain(">minted<");
    if (c.blast_radius.jewels.some((j) => j.certainty === "allowed")) {
      expect(plain(page)).toMatch(/Can (read; no read|use; no use) seen yet \(checked /);
    }
  });

  it("labels fixed code 'Fixed rules', never 'automatic'", async () => {
    const { s, c } = await snapAt(SIGN_AT, false);
    const page = caseParts(s, c);
    expect(page).toContain(`<span class="job job-code" title="${CASE_PAGE_WORDS.by_code_title}">Fixed rules</span>`);
    expect(page).not.toMatch(/>automatic</i);
  });

  it("names the checking model 'Second opinion' beside the claims dropped, inside the proof", async () => {
    const { s, c } = await snapAt(SIGN_AT, false);
    const page = caseParts(s, c);
    const proof = page.slice(page.indexOf('data-tour="proof"'));
    expect(proof).toContain(`<dt>${CASE_PAGE_WORDS.second_opinion}</dt>`);
    expect(proof).toContain(`<dt>${CASE_PAGE_WORDS.claims_dropped}</dt>`);
    expect(proof).toContain('id="evidence"');
    expect(page).not.toMatch(/refuter/);
  });

  it("explains spelled-out attacker text once, where the records show it", async () => {
    const { s, c } = await snapAt(SIGN_AT, false);
    // A space in a tool's fingerprint reads as a space: nothing is spelled out, so nothing needs the note.
    expect(caseParts(s, c)).not.toContain("⟦U+0020⟧");
    // A record that carries a hidden character spells it out, and the note says why, once.
    const first = c.evidence[0];
    if (first === undefined) throw new Error("the case has records");
    const marked = { ...first, fields: [{ field: "userAgent", value: estate("curl\u200b/8.4") }] };
    const page = caseParts(s, { ...c, evidence: [marked, ...c.evidence.slice(1)] });
    expect(page).toContain("curl⟦U+200B⟧/8.4");
    expect(page.split(CASE_PAGE_WORDS.spelled_out.replace(/'/g, "&#39;")).length - 1).toBe(1);
    const none = caseParts(s, { ...c, evidence: c.evidence.map((e) => ({ ...e, fields: [] })) });
    expect(none).not.toContain("ev-spelled");
  });
});

describe("the lineage", () => {
  it("lists every node on a phone, origin first, one group per wave, nothing cut", async () => {
    const { c } = await snapAt(SIGN_AT, false);
    const list = lineageList(c);
    const nodes = (c.swarm?.nodes ?? []).filter(
      (n) => c.actors.find((a) => a.actor_id === n.actor_id)?.entry !== "linked",
    );
    expect(list.match(/class="ll-item /g)).toHaveLength(nodes.length);
    const origin = c.actors.find((a) => a.role_in_case === "origin");
    expect(list.indexOf(`>‹${origin?.value.estate}›<`)).toBeGreaterThan(0);
    expect(list.indexOf(`>‹${origin?.value.estate}›<`)).toBeLessThan(list.indexOf("Created by it"));
    expect(list).not.toContain("…");
    expect(caseParts(...(Object.values(await snapAt(SIGN_AT, false)).slice(0, 2) as [LiveSnapshot, Case]))).toContain(
      '<ol class="lineage-list"',
    );
    expect(CASE_CSS).toMatch(
      /@media \(max-width:639px\)\{\.lineage-wrap\{display:none\}main ol\.lineage-list\{display:block\}\}/,
    );
  });

  it("draws contained nodes at full contrast with a dashed border and a check, never faded", async () => {
    const { c } = await snapAt(420, true);
    const svg = swarmSvg(c);
    expect(svg).toContain("✓ contained");
    expect(CASE_CSS).not.toMatch(/opacity:\.45/);
    expect(CASE_CSS).toMatch(/\.lineage \.ln-held rect\{stroke:var\(--signed\);stroke-dasharray/);
  });
});

describe("the guided path's anchors (C1)", () => {
  it("keeps #more-head, #more-lineage, #evidence and adds proof and result", async () => {
    const { s, c } = await snapAt(SIGN_AT, false);
    const page = caseParts(s, c);
    for (const a of [
      'id="more-head"',
      'id="more-lineage"',
      'id="evidence"',
      'data-tour="proof"',
      'data-tour="result"',
    ]) {
      expect(page).toContain(a);
    }
    const done = await snapAt(420, true);
    expect(caseParts(done.s, done.c).match(/data-tour="result"/g)?.length).toBeGreaterThanOrEqual(2);
  });
});
