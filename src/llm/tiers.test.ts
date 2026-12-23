import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CONVERSE_MAX_RESPONSE_BYTES } from "../awslite/svc/bedrock-runtime.js";
import { modelsLock } from "../model/__fixtures__/samples.js";
import { DRAFTING_ROLES, ModelsLock, makerOf } from "../model/config.js";
import { PROMPT_LEAK_PLACEHOLDER, PROMPT_VERSION, systemPrompt, T2_PROMPT, T3_PROMPT } from "./prompts.js";
import { loadModelPrices } from "./spend.js";
import {
  estimateTokens,
  JSON_SCHEMAS,
  lockProblems,
  roleIds,
  rungCostUsd,
  T2Output,
  T3Output,
  tierBudget,
} from "./tiers.js";

// The request is built from a static system turn and a sealed user turn.

function zodKeys(schema: typeof T2Output | typeof T3Output): string[] {
  return Object.keys(schema.shape).sort();
}

function jsonKeys(schema: Record<string, unknown>): string[] {
  return Object.keys(schema.properties as Record<string, unknown>).sort();
}

describe("tiers", () => {
  it("keeps the JSON schemas strict and in step with the zod mirrors", () => {
    for (const [tier, mirror] of [
      ["t2", T2Output],
      ["t3", T3Output],
    ] as const) {
      const js = JSON_SCHEMAS[tier];
      expect(js.additionalProperties).toBe(false);
      expect((js.required as string[]).sort()).toEqual(jsonKeys(js));
      expect(jsonKeys(js)).toEqual(zodKeys(mirror));
    }
    const t2 = JSON_SCHEMAS.t2.properties as Record<
      string,
      { items?: { properties: Record<string, unknown>; required: string[] } }
    >;
    expect(Object.keys(t2.ranking?.items?.properties ?? {}).sort()).toEqual(["ev", "fid", "rank", "why"]);
    expect(Object.keys(t2.correlations?.items?.properties ?? {}).sort()).toEqual([
      "claim",
      "confidence",
      "ev",
      "gid",
      "hypothesis",
    ]);
  });

  it("ships the prompt text byte-identical to the .txt source and stamps the prompt version", () => {
    const t2 = readFileSync(new URL("./prompts/t2.txt", import.meta.url), "utf8");
    const t3 = readFileSync(new URL("./prompts/t3.txt", import.meta.url), "utf8");
    expect(T2_PROMPT).toBe(t2);
    expect(T3_PROMPT).toBe(t3);
    expect(T2_PROMPT.startsWith(`wardensec prompt ${PROMPT_VERSION} / tier T2`)).toBe(true);
    expect(modelsLock().prompt_version).toBe(PROMPT_VERSION);
    expect(systemPrompt("t2", "ref-abc")).toContain("ref-abc");
    expect(systemPrompt("t2", "ref-abc")).not.toContain(PROMPT_LEAK_PLACEHOLDER);
  });

  it("rejects an output outside the strict shape", () => {
    expect(
      T2Output.safeParse({
        ranking: [],
        correlations: [],
        candidate_links: [],
        severity_adjust: [],
        summary: "",
        first_action: "R-04",
        extra: 1,
      }).success,
    ).toBe(false);
    expect(
      T3Output.safeParse({
        verdicts: [{ claim_id: "c-01", verdict: "maybe", deciding_evidence_id: "e/9Qa2Ttz7Kx1m", reason: "" }],
      }).success,
    ).toBe(false);
  });
});

describe("the shipped models.lock (version 3)", () => {
  const lock = ModelsLock.parse(JSON.parse(readFileSync(new URL("../../models.lock", import.meta.url), "utf8")));
  const prices = loadModelPrices();

  it("is one Bedrock allowlist per role, at the prompt version the code carries", () => {
    expect(lock.lock_version).toBe(3);
    expect(lock.provider).toBe("bedrock");
    // Watch's four agent roles, and the Proof swarm's attacker class, which no agent job can name.
    expect(Object.keys(lock.roles).sort()).toEqual(["attacker", "hunt", "lead", "refuter", "triage"]);
    expect(lock.prompt_version).toBe(PROMPT_VERSION);
    expect(lock.roles.triage.escalate_to).toBe("lead");
    expect([lock.roles.lead.class, lock.roles.triage.class, lock.roles.hunt.class]).toEqual([
      "opus",
      "haiku",
      "sonnet",
    ]);
  });

  it("gives the refuter a maker no drafting role has, and prices every allowed id: the build fails otherwise", () => {
    expect(lockProblems(lock, prices)).toEqual([]);
    const drafters = new Set(DRAFTING_ROLES.flatMap((r) => lock.roles[r].allow.map(makerOf)));
    expect([...drafters]).toEqual(["anthropic"]);
    for (const id of lock.roles.refuter.allow) expect(drafters.has(makerOf(id)), id).toBe(false);
    // The check bites: an unpriced id, and a refuter of a drafting maker (which the schema refuses on its own).
    const unpriced = structuredClone(lock);
    unpriced.roles.hunt.allow = [...unpriced.roles.hunt.allow, "anthropic.claude-unpriced-v1:0"];
    expect(lockProblems(unpriced, prices)).toEqual([
      "hunt: anthropic.claude-unpriced-v1:0 has no price row in data/model-prices.json",
    ]);
    const same = structuredClone(lock);
    same.roles.refuter.allow = ["anthropic.claude-haiku-4-5-20251001-v1:0"];
    expect(lockProblems(same, prices)).toContain(
      "refuter: anthropic.claude-haiku-4-5-20251001-v1:0 has a drafting role's maker",
    );
    expect(ModelsLock.safeParse(same).success).toBe(false);
  });

  it("keeps every role's answer inside Converse's response cap and one call under the run cap", () => {
    const RUN_CAP_USD = 1;
    for (const [role, spec] of Object.entries(lock.roles)) {
      expect(4 * spec.max_out, role).toBeLessThanOrEqual(CONVERSE_MAX_RESPONSE_BYTES);
      for (const id of spec.allow) {
        const row = prices.models[id];
        if (row === undefined) throw new Error(`${id} has no price row`);
        const perCall = (spec.max_in * row.input + spec.max_out * row.output) / 1_000_000;
        expect(perCall, `${id} at the ${role} caps`).toBeLessThan(RUN_CAP_USD);
      }
    }
  });

  it("budgets each tier by its role: T2 is the lead, T3 the refuter", () => {
    expect(tierBudget(lock, "t2")).toEqual({ max_in: lock.roles.lead.max_in, max_out: lock.roles.lead.max_out });
    expect(tierBudget(lock, "t3")).toEqual({ max_in: lock.roles.refuter.max_in, max_out: lock.roles.refuter.max_out });
  });

  it("prices a stage rung from the list price of the role's model", () => {
    const ids = roleIds(lock, "t3");
    expect(ids.primary).toBe(lock.roles.refuter.allow[0]);
    expect(ids.fallback).toBe(lock.roles.refuter.allow[1]);
    const row = prices.models[ids.primary];
    if (row === undefined) throw new Error("no row");
    const payload = { a: "x".repeat(198) };
    expect(rungCostUsd(lock, "t3", false, payload, prices)).toBeCloseTo(
      (estimateTokens(payload) * row.input + lock.roles.refuter.max_out * row.output) / 1_000_000,
      12,
    );
  });
});
