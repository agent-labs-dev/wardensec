import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { type Case, type LiveSnapshot, sentenceText } from "../model/cases.js";
import { caseParts } from "./case.js";

// A case's "What we cannot see" line about a trail gap: when the gap was, never a time still to come, with its date
// when the gap was not today.

async function suspectedAt(iso: string): Promise<{ s: LiveSnapshot; c: Case }> {
  const wall = Date.parse(iso);
  const sc = new DemoScenario("suspected", { wall: () => wall });
  const s = structuredClone(await sc.snapshot());
  return { s, c: s.cases[0] as Case };
}

const gapLine = (c: Case): string =>
  c.could_not_check.map(sentenceText).find((t) => t.includes("the trail has no record")) ?? "";

const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");

describe("the demo case's trail gap", () => {
  it("ends before the role's first record, so it never reads as a time still to come", async () => {
    const { s, c } = await suspectedAt("2026-11-13T01:15:46Z");
    const line = gapLine(c);
    expect(line).toMatch(/from (\d\d:\d\d) to (\d\d:\d\d) UTC/);
    const [, , to] = line.match(/from (\d\d:\d\d) to (\d\d:\d\d) UTC/) ?? [];
    const first = c.timeline[0]?.at ?? s.at;
    expect(`2026-11-13T${to}:00Z` <= first).toBe(true);
    expect(`2026-11-13T${to}:00Z` <= s.at).toBe(true);
    expect(line).not.toMatch(/\d{4}/);
  });

  it("names its date when the gap was not today", async () => {
    const { s, c } = await suspectedAt("2026-11-13T00:10:00Z");
    expect(gapLine(c)).toMatch(/from 12 Nov 2026, \d\d:\d\d UTC to /);
    expect(text(caseParts(s, c))).toMatch(/the trail has no record from 12 Nov 2026, \d\d:\d\d UTC/);
  });
});
