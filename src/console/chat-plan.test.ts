import { describe, expect, it } from "vitest";
import { planSeal } from "../verifier/plan/challenge.js";
import { fix, suppressionRow } from "./__fixtures__/harden.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { HIGH } from "./__fixtures__/signing.js";
import { CHAT_PROPOSALS_MAX, chatSignControlHtml, chatSignHref, proposalsForCase, proposalsHtml } from "./chat-plan.js";
import { estate, type LiveSnapshot, type PlanView, say } from "./model/cases.js";
import { responseSection } from "./pages/case-response.js";
import { CHAT_PLAN_WORDS as W } from "./words/chat-plan.js";

// the chat's plan and proposal rows. Review the plan is the page the case page's Response section links as Full plan
// (/defend/plans/<id>), above the same six seal words of the same plan_hash, so the signer page and the warrant words are
// the ones every other sign path shows; the chat itself holds no form that signs or records.

const HOSTILE = '<img src=x onerror="alert(1)">';

async function attack(seconds = 20): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  const s = structuredClone(await sc.snapshot());
  // The case's own open finding, the one a patch drafts a fix for.
  const c = s.cases[0];
  if (c !== undefined && c.findings.length === 0) c.findings = [HIGH.finding_id as never];
  return s;
}

function drafted(s: LiveSnapshot): PlanView {
  const p = s.plans.find((x) => x.stage === "contain" && x.execution.state === "drafted");
  if (p === undefined) throw new Error("fixture has no drafted plan");
  return p;
}

const hrefs = (h: string) => [...h.matchAll(/href="([^"]*)"/g)].map((m) => m[1]);

describe("Sign from the chat", () => {
  it("links to the plan's own page, the one the case's Response section links to", async () => {
    const s = await attack();
    const p = drafted(s);
    const c = s.cases.find((x) => x.case_id === p.case_id);
    if (c === undefined) throw new Error("fixture has no case for its plan");
    const now = Date.parse(s.at);
    const chat = chatSignControlHtml("keeper", p, now);
    const section = responseSection(s, c, now, { intent: (f) => `tok:${f}` });
    expect(chatSignHref(p.plan_id)).toBe(`/defend/plans/${p.plan_id}`);
    expect(hrefs(chat)).toEqual([`/defend/plans/${p.plan_id}`]);
    // The case's Response section links the same page as its Full plan, beside the hand-off into the signer.
    expect(hrefs(section)).toContain(`/defend/plans/${p.plan_id}`);
    expect(hrefs(section)).toContain(`/defend/plans/${p.plan_id}/sign`);
    // The same six words of the same plan_hash: what the signer page shows before the passkey ceremony.
    const seal = planSeal(p.plan_sha256).words.join(" ");
    expect(chat).toContain(seal);
    expect(chat.match(/class="button primary"/g)).toHaveLength(1);
  });

  it("holds no form, no intent and no decide or sign route: the chat cannot sign or record anything", async () => {
    const s = await attack();
    const html = chatSignControlHtml("keeper", drafted(s), Date.parse(s.at));
    expect(html).not.toMatch(/<form|name="intent"|\/decide|\/sign"|method=/);
  });

  it("offers no Sign to a viewer, for a signed plan, an expired one, or a plan id of the wrong shape", async () => {
    const s = await attack();
    const p = drafted(s);
    const now = Date.parse(s.at);
    expect(chatSignControlHtml("viewer", p, now)).toBe(`<p class="plan-sign-note">${W.viewer_signs}</p>`);
    const signed = { ...p, execution: { ...p.execution, signed_at: s.at, state: "signed" as const } };
    expect(chatSignControlHtml("keeper", signed, now)).toBe("");
    const late = Date.parse(p.plan.expires_at) + 1;
    expect(chatSignControlHtml("keeper", p, late)).toContain(W.expired);
    expect(chatSignControlHtml("keeper", p, late)).not.toContain("href=");
    expect(chatSignControlHtml("keeper", { ...p, plan_id: "not-a-ulid" }, now)).toBe("");
    expect(chatSignHref("../../x")).toBeNull();
  });
});

describe("proposal rows drafted inline", () => {
  it("shows the HARDEN rows over this case's findings, in code's order, capped, and none of another case's", async () => {
    const s = await attack();
    const c = s.cases[0];
    expect(c?.findings.length).toBeGreaterThan(0);
    const mine = c?.findings[0] ?? "";
    s.harden = [
      fix([mine], { id: "1".repeat(64) as never }),
      suppressionRow(["F-elsewhere-0000000000000001"], { id: "2".repeat(64) as never }),
      fix([mine], { id: "3".repeat(64) as never }),
      fix([mine], { id: "4".repeat(64) as never }),
      fix([mine], { id: "5".repeat(64) as never }),
    ];
    const rows = proposalsForCase(s, c?.case_id ?? "");
    expect(rows.map((r) => r.id[0])).toEqual(["1", "3", "4", "5"]);
    const html = proposalsHtml(s, c?.case_id ?? "");
    expect(html.match(/class="proposal harden-row/g)).toHaveLength(CHAT_PROPOSALS_MAX);
    expect(html).toContain(W.proposals_head);
    expect(html).toContain(W.proposals_more(rows.length - CHAT_PROPOSALS_MAX));
    expect(html).toContain(`href="/harden#h-${"1".repeat(16)}"`);
    expect(html).not.toContain("2".repeat(16));
  });

  it("draws each row read-only, with its estate strings fenced: Harden's draft forms sign it, not the chat", async () => {
    const s = await attack();
    const c = s.cases[0];
    const mine = c?.findings[0] ?? "";
    s.harden = [
      fix([mine], { fix: say`Turn on Block Public Access for ${estate(HOSTILE)}.` }),
      suppressionRow([mine], { id: "e".repeat(64) as never }),
    ];
    const html = proposalsHtml(s, c?.case_id ?? "");
    expect(html).not.toContain(HOSTILE);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/<form|name="intent"|class="primary"|class="button primary"/);
  });

  it("says nothing when the case has no rows, and says the rows are not written yet when Harden has none at all", async () => {
    const s = await attack();
    const id = s.cases[0]?.case_id ?? "";
    s.harden = [];
    expect(proposalsHtml(s, id)).toBe("");
    delete s.harden;
    expect(proposalsHtml(s, id)).toContain(W.proposals_none_written);
    expect(proposalsHtml(s, "f".repeat(64))).toBe("");
  });
});
