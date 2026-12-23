import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { type Case, type LiveSnapshot, sentenceText } from "../model/cases.js";
import { dateTimeWords } from "../words/when.js";
import { caseParts } from "./case.js";
import { casesParts } from "./cases.js";

// Two listed cases with one title keep that title; each says, on one muted line of its own, what tells it apart: when
// it opened and its short id. The line is the record's own, so it never changes as the list around it changes.

async function listed(): Promise<{ s: LiveSnapshot; a: Case; b: Case }> {
  const s = structuredClone(await new DemoScenario("suspected").snapshot());
  const a = s.cases[0] as Case;
  // A twin from the same scan, opened the same minute; a later check touched each.
  a.updated_at = "2026-11-13T09:00:00Z";
  const b = {
    ...structuredClone(a),
    case_id: "e".repeat(64),
    actors: a.actors.map((actor) =>
      actor.role_in_case === "origin" ? { ...actor, value: { estate: "second-reader" } } : actor,
    ),
  };
  s.cases = [a, b];
  return { s, a, b };
}

const twinLine = (html: string, id: string): string | null => {
  const at = html.indexOf(`data-k="${id}"`);
  if (at === -1) return null;
  const row = html.slice(at, html.indexOf("</li>", at));
  return /<p class="case-twin[^"]*">([^<]*)<\/p>/.exec(row)?.[1] ?? null;
};

describe("two listed cases with one title", () => {
  it("keep the title and each carry a line of their own that tells them apart", async () => {
    const { s, a, b } = await listed();
    const html = casesParts(s);
    const la = twinLine(html, a.case_id);
    const lb = twinLine(html, b.case_id);
    expect(la).toMatch(/^Opened \d{1,2} \w{3} \d{4}, \d\d:\d\d UTC · .+ · case [0-9a-f]{8}$/);
    // The line names when the case opened, never when a check last touched it.
    expect(a.updated_at).not.toBe(a.opened_at);
    expect(la).toContain(`Opened ${dateTimeWords(Date.parse(a.opened_at))} · `);
    expect(la).toContain(` · case ${a.case_id.slice(0, 8)}`);
    expect(lb).toContain("second-reader");
    expect(la).not.toContain(dateTimeWords(Date.parse(a.updated_at)));
    expect(lb).not.toBeNull();
    expect(la).not.toBe(lb);
    expect(sentenceText(a.headline)).toBe(sentenceText(b.headline));
    // The case page says the same line under its title.
    expect(caseParts(s, a)).toContain(`<p class="case-twin muted">${la}</p>`);
  });

  it("never change: a twin closed, or a third added, leaves each line as it was", async () => {
    const { s, a, b } = await listed();
    const before = twinLine(casesParts(s), a.case_id);
    const closed = { ...s, cases: [a, { ...b, status: "closed" as const }] };
    expect(twinLine(casesParts(closed), a.case_id)).toBe(before);
    const third = { ...s, cases: [a, b, { ...structuredClone(a), case_id: "d".repeat(64) }] };
    expect(twinLine(casesParts(third), a.case_id)).toBe(before);
  });

  it("a case whose title no other listed case shares carries no such line", async () => {
    const { s, a } = await listed();
    const alone = { ...s, cases: [a] };
    expect(twinLine(casesParts(alone), a.case_id)).toBeNull();
    expect(caseParts(alone, a)).not.toContain('class="case-twin');
  });
});
