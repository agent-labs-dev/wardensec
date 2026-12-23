import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import type { Case, LiveSnapshot } from "../model/cases.js";
import { CASE_PAGE_WORDS as PW } from "../words/case-response.js";
import { caseParts } from "./case.js";

// "How this was worked out" says whether a second opinion worked on this case, and when none did, whether one is set
// up on this install: the case's own models say the first, the Agents settings the second.

async function suspected(): Promise<{ s: LiveSnapshot; c: Case }> {
  const wall = Date.parse("2026-11-13T01:15:46Z");
  const sc = new DemoScenario("suspected", { wall: () => wall });
  const s = structuredClone(await sc.snapshot());
  return { s, c: s.cases[0] as Case };
}

const withoutRefuter = (c: Case) => {
  c.agent.models = c.agent.models.filter((m) => !m.startsWith("refuter:"));
};

function worked(s: LiveSnapshot, c: Case): string {
  const page = caseParts(s, c);
  const at = page.indexOf('data-part="worked"');
  return page.slice(at, page.indexOf("</div></details>", at));
}

describe("the second opinion on a case", () => {
  it("set up on the install and not used on this case: says so, never that none is set up", async () => {
    const { s, c } = await suspected();
    withoutRefuter(c);
    expect(s.agents_view?.roles.find((r) => r.role === "refuter")?.model).toBeTruthy();
    const html = worked(s, c);
    expect(html).toContain(PW.second_opinion_unused);
    expect(html).not.toContain(PW.second_opinion_none);
  });

  it("not set up on the install: says none is set up", async () => {
    const { s, c } = await suspected();
    withoutRefuter(c);
    for (const r of s.agents_view?.roles ?? []) if (r.role === "refuter") r.model = null;
    const html = worked(s, c);
    expect(html).toContain(PW.second_opinion_none);
    expect(html).not.toContain(PW.second_opinion_unused);
  });

  it("settings not read yet: says only that none worked on this case", async () => {
    const { s, c } = await suspected();
    withoutRefuter(c);
    delete s.agents_view;
    const html = worked(s, c);
    expect(html).toContain(PW.second_opinion_unknown);
    expect(html).not.toContain(PW.second_opinion_none);
  });

  it("never says the sentences are from code alone, since the narrative is the agent's, checked by code", () => {
    for (const w of [PW.second_opinion_none, PW.second_opinion_unused, PW.second_opinion_unknown]) {
      expect(w).not.toContain("from code alone");
      expect(w).toMatch(
        /, so no second model checked these sentences; code checked each against the records it cites\.$/,
      );
    }
  });

  it("used on this case: names it", async () => {
    const { s, c } = await suspected();
    const html = worked(s, c);
    expect(html).toContain(PW.worked_refuted_none);
    expect(html).not.toContain(PW.second_opinion_unused);
  });
});
