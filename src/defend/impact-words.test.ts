import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CONSUMER_KINDS, PLAN_ACTION_IDS } from "../verifier/plan/records.js";
import {
  ADMIN_WORDS,
  CONSUMER_WORDS,
  IMPACT_WORDS,
  NOT_SELF_UNDONE,
  STOPS_IDENTITY,
  TARGET_NOUNS,
} from "./impact-words.js";

describe("what a step costs, in words", () => {
  it("has one sentence and one noun for every action a plan can hold, and no other", () => {
    expect(Object.keys(IMPACT_WORDS).sort()).toEqual([...PLAN_ACTION_IDS].sort());
    expect(Object.keys(TARGET_NOUNS).sort()).toEqual([...PLAN_ACTION_IDS].sort());
    expect(Object.keys(CONSUMER_WORDS).sort()).toEqual([...CONSUMER_KINDS].sort());
    for (const words of Object.values(IMPACT_WORDS)) expect(words).toMatch(/^[A-Z].+\.$/);
  });

  it("counts the same actions as cutting an identity off that the judge counts", () => {
    const judge = readFileSync(join(import.meta.dirname, "..", "verifier", "judge", "response-plan.ts"), "utf8");
    const listed = /const DISABLES: ReadonlySet<string> = new Set\(\[([^\]]+)\]\)/.exec(judge)?.[1] ?? "";
    expect([...listed.matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort()).toEqual([...STOPS_IDENTITY].sort());
  });

  it("says which steps do not come back by themselves in the step's own sentence", () => {
    for (const id of PLAN_ACTION_IDS)
      expect(IMPACT_WORDS[id].includes("does not come back by itself"), id).toBe(NOT_SELF_UNDONE.includes(id));
  });

  it("never says a step is safe, and leaves no place for an account unfilled where none is named", () => {
    const all = [...Object.values(IMPACT_WORDS), ...Object.values(ADMIN_WORDS)].join(" ");
    expect(all).not.toMatch(/\b(safe|harmless|no impact|no risk)\b|—/i);
    for (const k of ["checked", "keys", "action_accounts", "action_key"] as const)
      expect(ADMIN_WORDS[k]).not.toContain("{");
  });
});
