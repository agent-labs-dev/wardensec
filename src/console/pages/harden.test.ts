import { describe, expect, it } from "vitest";
import { contested, fix, suppressionRow, tighten, withHarden } from "../__fixtures__/harden.js";
import { ALICE, consoleHarness, HIGH, VIEWER } from "../__fixtures__/signing.js";
import { readSnapshot } from "../model/cases.js";
import { dumpViolations } from "../words/plain.js";
import { hardenBody, hardenRowHtml, SIGN_FORMS_PER_ROW } from "./harden.js";

// (item 5; A3.4): every unsigned proposal with what a signature does, its statements, the second model's state, the
// replay count of a tightening, and Sign through the existing draft form; the contested tick box on a contested
// suppression. The page never decides anything: it draws what the snapshot holds.

const FID = HIGH.finding_id;
const text = (h: string) => h.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

async function page(
  rows: Parameters<typeof withHarden>[0],
  who: string | null = ALICE,
  state?: Parameters<typeof withHarden>[1],
) {
  const h = await consoleHarness();
  const snap = await withHarden(rows, state);
  h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
  return { h, snap, res: await h.get(who ?? VIEWER, "/harden") };
}

describe("the rows", () => {
  it("nests each proposal and its sections under the page or the embedding view", async () => {
    const row = suppressionRow([FID]);
    const snap = await withHarden([row]);
    const outline = (html: string) => html.match(/<h[1-4]/g);
    expect(outline(hardenBody(snap, "tok"))).toEqual(["<h1", "<h2", "<h3", "<h3"]);
    expect(outline(hardenRowHtml(row, snap, "tok"))).toEqual(["<h3", "<h4", "<h4"]);
  });

  it("say what a signature does, the statements, and the refuter state for each kind", async () => {
    const { res } = await page([suppressionRow([FID]), tighten(), fix([FID])]);
    expect(res.status).toBe(200);
    const t = text(res.body);
    expect(t).toContain("Quiet a finding");
    expect(t).toContain("A signature quiets the finding for the days shown");
    expect(t).toContain("Tighten a rule");
    expect(t).toContain("A signature changes the setting to the value shown");
    expect(t).toContain("Fix your account");
    expect(t).toContain("Nothing to sign here");
    expect(t).toContain("This network was used on 22 of 30 days.");
    expect(t).toContain("Checked: code confirmed the cited facts and found no counter-evidence.");
    expect(t).toContain("Not checked: no second review ran on this proposal.");
    expect(res.body).toContain('data-refuter="checked"');
  });

  it("show a tightening's replay count and a fix's template words", async () => {
    const { res } = await page([tighten({ replay_count: 2 }), tighten({ replay_count: 0 }), fix([FID])]);
    const t = text(res.body);
    expect(t).toContain("it would have raised 2 more findings");
    expect(t).toContain("it would have raised nothing more");
    expect(t).toContain("Turn on Block Public Access for");
  });

  it("show a contested row with the counter-fact kinds and no 'Checked'", async () => {
    const { res } = await page([contested([FID])]);
    const t = text(res.body);
    expect(t).toContain("Contested: code found evidence against this proposal. Code confirmed 2 counter-facts.");
    expect(t).toMatch(/Counter-evidence: first_use , query \./);
    expect(t).not.toContain("Checked: code confirmed");
    expect(res.body).toContain('data-refuter="contested"');
  });

  it("fence an estate name a model's statement carries and never print markup", async () => {
    const hostile = '<img src=x onerror="1">';
    const snap = await withHarden([
      suppressionRow([FID], { why: [[{ estate: hostile }]], subject: { estate: hostile } }),
    ]);
    const body = hardenBody(snap, "tok");
    expect(body).not.toContain(hostile);
    expect(body).toContain("‹");
    expect(body).not.toMatch(/\son[a-z]+="/);
  });
});

describe("Sign goes through the existing draft form", () => {
  it("draws, for an approver, one draft form per finding with the intent, the proposal and the days, and no tick on an uncontested row", async () => {
    const { res, snap } = await page([suppressionRow([FID])]);
    expect(res.body).toContain('action="/authority/suppress/draft"');
    expect(res.body).toContain(`name="finding" value="${FID}"`);
    expect(res.body).toContain(`name="proposal" value="${snap.harden?.[0]?.id}"`);
    expect(res.body).toContain('name="days" value="7"');
    expect(res.body).toMatch(/name="intent" value="[^"]+"/);
    expect(res.body).not.toContain("read_counter_evidence");
  });

  it("draws the required tick box on a contested row, word for word", async () => {
    const { res } = await page([contested([FID])]);
    expect(res.body).toContain('<input type="checkbox" name="read_counter_evidence" value="1" required>');
    expect(text(res.body)).toContain("I read the counter-evidence");
  });

  it("draws a tightening's form on the policy draft route and none for a fix", async () => {
    const { res } = await page([tighten(), fix([FID])]);
    expect(res.body).toContain('action="/authority/policy.change/draft"');
    expect(res.body).toContain('name="key" value="rules.shadow_days"');
    expect(res.body).toContain('name="v" value="3"');
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main.match(/<form/g)).toHaveLength(1);
  });

  it("draws at most five forms for one row and counts the rest", async () => {
    const ids = ["1", "2", "3", "4", "5", "6", "7"].map((c) => `f/${c.repeat(10)}`);
    const { res } = await page([suppressionRow(ids)]);
    expect(SIGN_FORMS_PER_ROW).toBe(5);
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main.match(/<form/g)).toHaveLength(5);
    expect(text(res.body)).toContain("2 more");
  });

  it("draws no form and no intent for a reader, and still says what a signature does", async () => {
    const { res } = await page([suppressionRow([FID]), contested([FID]), tighten()], null);
    expect(res.status).toBe(200);
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).not.toContain("<form");
    expect(main).not.toContain('name="intent"');
    expect(text(res.body)).toContain("A signature quiets the finding");
  });
});

describe("the page names what is missing and what the agent state does (A3.4)", () => {
  it("says so with no live source, an unread one and no proposals written yet, never an empty list", async () => {
    const h = await consoleHarness();
    expect(text((await h.get(ALICE, "/harden")).body)).toContain("The agents are not running yet");
    h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.reject(new Error("down")) };
    expect(text((await h.get(ALICE, "/harden")).body)).toContain("could not read the agents");
    const snap = await withHarden([]);
    delete snap.harden;
    h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    expect(text((await h.get(ALICE, "/harden")).body)).toContain("The agents propose nothing right now.");
    const empty = await withHarden([]);
    h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(empty) };
    expect(text((await h.get(ALICE, "/harden")).body)).toContain("The agents propose nothing right now.");
  });

  it("shows no proposal in rules-only, marks rows not cross-checked when the refuter is down, and keeps contested", async () => {
    const rules = await page([suppressionRow([FID])], ALICE, "rules_only");
    expect(rules.res.body).not.toContain('class="proposal');
    expect(text(rules.res.body)).toContain("The agents are off (rules-only), so there are no proposals.");
    const down = await page([suppressionRow([FID]), contested([FID])], ALICE, "refuter_unavailable");
    const t = text(down.res.body);
    expect(t).toContain("Not cross-checked: the review returned no verdict.");
    expect(t).toContain("Contested: code found evidence against this proposal.");
    expect(t).not.toContain("Checked: code confirmed");
    const tripped = await page([suppressionRow([FID])], ALICE, "tripped");
    expect(text(tripped.res.body)).toContain("No new proposals; the ones below were made before.");
    expect(tripped.res.body).toContain('class="proposal');
  });

  it("keeps page coherence: an h1, no raw dump, owned by Risks on the rail, one link from Risks", async () => {
    const { res, h } = await page([suppressionRow([FID]), contested([FID]), tighten(), fix([FID])]);
    expect(res.body).toMatch(/<main[^>]*>[\s\S]*<h1[ >]/);
    expect(dumpViolations(res.body)).toEqual([]);
    expect(res.body).toContain("<title>Harden · Warden AI</title>");
    const marked = [...res.body.matchAll(/<a href="([^"]+)" aria-current="(?:page|true)"/g)].map((m) => m[1]);
    expect(marked).toEqual(["/harden"]);
    const risks = (await h.get(ALICE, "/posture")).body;
    expect(risks.slice(risks.indexOf("<main"))).toContain('href="/harden"');
  });
});

describe("the snapshot seam", () => {
  it("accepts a row set and refuses a contested row without its counter-facts or its tick", async () => {
    const good = await withHarden([suppressionRow([FID]), contested([FID]), tighten(), fix([FID])]);
    expect(readSnapshot(good).ok).toBe(true);
    for (const bad of [
      contested([FID], { counter: [] }),
      contested([FID], { requires_counter_ack: false }),
      suppressionRow([FID], { requires_counter_ack: true }),
      suppressionRow([FID], { subject: null }),
      tighten({ replay_count: null }),
      suppressionRow([FID], { counter: ["Not A Kind"] }),
    ]) {
      expect(readSnapshot(await withHarden([bad])).ok, JSON.stringify(bad.kind)).toBe(false);
    }
  });
});
