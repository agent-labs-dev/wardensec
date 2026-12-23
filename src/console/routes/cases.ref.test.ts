import { describe, expect, it } from "vitest";
import { MODEL_FOUND_CASE_WORDS } from "../../model/case-index.js";
import { caseRef } from "../../notify/case-notice.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { type Case, type LiveSnapshot, say } from "../model/cases.js";

// A case mail names its case by the short reference; that address leads straight to the case.

// The scenario builds its snapshot from its clock, so the cases and the snapshot they go into come from one build.
const WALL = Date.UTC(2026, 10, 1, 12);
const suspected = async () =>
  structuredClone(await new DemoScenario("suspected", { wall: () => WALL }).snapshot()) as LiveSnapshot;

async function withCases(s: LiveSnapshot, cases: readonly Case[]) {
  const h = await consoleHarness();
  const snap = { ...s, cases: [...cases] };
  h.deps.live = { version: () => Promise.resolve(snap.version), snapshot: () => Promise.resolve(snap) };
  return { h };
}

describe("the case address a mail names", () => {
  it("leads to the one case with that short reference", async () => {
    const s = await suspected();
    const c = s.cases[0] as Case;
    const { h } = await withCases(s, [c]);
    const res = await h.get(ALICE, `/c/${caseRef(c.case_id)}`);
    expect(res.status).toBe(303);
    expect(String(res.headers.location ?? "")).toBe(`/c/${c.case_id}`);
  });

  it("resolves a model-found short address and labels its JSON export", async () => {
    const s = await suspected();
    const baseline = s.cases[0] as Case;
    const estateText = "<team>&\u2028\u2029";
    const advisory = {
      ...baseline,
      case_id: `${baseline.case_id.slice(0, 8)}${"a".repeat(56)}`,
      origin: "model-found" as const,
      headline: say`${MODEL_FOUND_CASE_WORDS}`,
      could_not_check: [[{ estate: estateText }]],
    };
    const { h } = await withCases({ ...s, advisory_cases: [advisory] }, [baseline]);
    const ref = caseRef(advisory.case_id);
    const baselineLink = await h.get(ALICE, `/c/${ref}`);
    expect(baselineLink.headers.location).toBe(`/c/${baseline.case_id}`);
    const advisoryLink = await h.get(ALICE, `/c/m-${advisory.case_id.slice(0, 8)}`);
    expect(advisoryLink.status).toBe(303);
    expect(advisoryLink.headers.location).toBe(`/c/${advisory.case_id}`);
    const page = await h.get(ALICE, `/c/${advisory.case_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(MODEL_FOUND_CASE_WORDS);
    const exported = await h.get(ALICE, `/c/${advisory.case_id}?format=json`);
    expect(exported.status).toBe(200);
    expect(exported.headers["content-disposition"]).toBe('attachment; filename="model-found-case.json"');
    expect(exported.headers["content-type"]).toMatch(/^application\/json/);
    expect(exported.body).not.toMatch(/[<>&\u2028\u2029]/);
    expect(JSON.parse(exported.body)).toMatchObject({
      case_id: advisory.case_id,
      origin: "model-found",
      could_not_check: [[{ estate: estateText }]],
    });
  });

  it("leads to Cases when no case or two cases carry it", async () => {
    const s = await suspected();
    const c = s.cases[0] as Case;
    const twin = { ...c, case_id: `${c.case_id.slice(0, 8)}${"f".repeat(56)}` };
    for (const cases of [[], [c, twin]]) {
      const { h } = await withCases(s, cases);
      const res = await h.get(ALICE, `/c/${caseRef(c.case_id)}`);
      expect(res.status).toBe(303);
      expect(String(res.headers.location ?? "")).toBe("/cases");
    }
  });
});
